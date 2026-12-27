import random
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import AwareDatetime, Field, model_validator

from backend.auth import audit, require_mutation, require_user
from backend.clues import PLACE
from backend.db import connect
from backend.lab_config import apply_policy
from backend.packets import datetime_us, open_index
from lab_policy import Model, Policy

router = APIRouter(prefix="/api/v1")
CONDITION = Literal["E01","E02","E03","E04","E05","E06","E07","E08","E09"]


class MatrixInput(Model):
    name: str = Field(min_length=1, max_length=100)
    seed: int = Field(ge=0, le=2**53 - 1)
    conditions: list[CONDITION] = Field(min_length=1, max_length=9)
    repetitions: int = Field(default=1, ge=1, le=30)


class TrialLink(Model):
    session_id: UUID
    # Left out, the trial counts as independent of all others except its own repeats.
    group_key: str | None = Field(default=None, min_length=1, max_length=48, pattern=r"^[A-Za-z0-9_.-]+$")


class Truth(Model):
    category: Literal["ai", "human", "scanner", "browser", "normal", "mixed", "unknown"]
    tool: str | None = Field(default=None, max_length=80)
    tool_version: str | None = Field(default=None, max_length=60)
    model: str | None = Field(default=None, max_length=80)
    operator_name: str | None = Field(default=None, max_length=80)
    instructions: str | None = Field(default=None, max_length=3000)
    label_basis: str | None = Field(default=None, max_length=300)


class Note(Model):
    event_id: UUID | None = None
    begin_at: AwareDatetime | None = None
    end_at: AwareDatetime | None = None
    tags: list[str] = Field(default_factory=list, max_length=12)
    comment: str = Field(max_length=1000)

    @model_validator(mode="after")
    def position_required(self):
        if self.event_id is None and self.begin_at is None:
            raise ValueError("An event or time range is required")
        if self.end_at and (not self.begin_at or self.end_at < self.begin_at):
            raise ValueError("Invalid annotation range")
        if any(not 1 <= len(tag) <= 32 for tag in self.tags):
            raise ValueError("Tag size out of bounds")
        return self


class Restore(Model):
    expected_rev: int = Field(ge=1)


def experiment(conn, session, *, closed=False):
    row = conn.execute(
        """SELECT id,parent_id,state,seed,started_at,ended_at,environment_hash,configuration,quality
           FROM sessions WHERE id=%s""", (session,),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Session not found")
    if closed and row["state"] not in {"SEALED","INCOMPLETE"}:
        raise HTTPException(409, "A saved session is required")
    return row


@router.post("/research/matrices", status_code=201)
def new_matrix(request: Request, payload: MatrixInput):
    user = require_mutation(request, admin=True, research=True)
    entries = [(condition, n) for condition in dict.fromkeys(payload.conditions)
               for n in range(1, payload.repetitions+1)]
    random.Random(payload.seed).shuffle(entries)
    matrix = uuid4()
    with connect() as conn:
        conn.execute("INSERT INTO experiment_matrices VALUES (%s,%s,%s)", (matrix,payload.name,payload.seed))
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO experiment_trials(id,matrix_id,ordinal,condition,replicate,group_key) VALUES (%s,%s,%s,%s,%s,%s)",
                [(uuid4(),matrix,index,condition,replica,str(matrix)) for index,(condition,replica) in enumerate(entries,1)],
            )
        audit(conn, user["username"], "research.matrix.create", "ok", {"matrix_id": str(matrix)})
    return {"id":matrix,"trials":len(entries)}


@router.get("/research/matrices", dependencies=[Depends(require_user)])
def matrices():
    with connect() as conn:
        rows = conn.execute("SELECT * FROM experiment_matrices ORDER BY planned_at DESC LIMIT 100").fetchall()
        for row in rows:
            row["trials"] = conn.execute(
                "SELECT id,ordinal,condition,replicate,session_id,group_key FROM experiment_trials WHERE matrix_id=%s ORDER BY ordinal",
                (row["id"],),
            ).fetchall()
        return rows


@router.put("/research/trials/{trial_id}")
def link_trial(request: Request, trial_id: UUID, payload: TrialLink):
    user = require_mutation(request, admin=True, research=True)
    with connect() as conn:
        experiment(conn,payload.session_id)
        group = payload.group_key or "auto-"+str(conn.execute(
            "SELECT root_id FROM sessions WHERE id=%s",(payload.session_id,)).fetchone()["root_id"])
        conn.execute("SELECT pg_advisory_xact_lock(79103807)")
        if conn.execute("SELECT 1 FROM experiment_trials WHERE session_id=%s AND id<>%s",
                        (payload.session_id,trial_id)).fetchone():
            raise HTTPException(409,"Session is linked to a different trial")
        changed = conn.execute("UPDATE experiment_trials SET session_id=%s,group_key=%s WHERE id=%s RETURNING id",
                               (payload.session_id,group,trial_id)).fetchone()
        if not changed:
            raise HTTPException(404,"Trial not found")
        audit(conn,user["username"],"research.trial.link","ok",{"trial_id":str(trial_id)})
    return {"id":trial_id,"session_id":payload.session_id,"group_key":group}


@router.put("/research/truth/{session_id}", status_code=204)
def set_truth(request: Request, session_id: UUID, payload: Truth):
    user = require_mutation(request, admin=True, research=True)
    with connect() as conn:
        experiment(conn,session_id)
        conn.execute(
            """INSERT INTO ground_truth.labels(session_id,category,tool,tool_version,model,operator_name,instructions,label_basis)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(session_id) DO UPDATE SET
               category=excluded.category,tool=excluded.tool,tool_version=excluded.tool_version,model=excluded.model,
               operator_name=excluded.operator_name,instructions=excluded.instructions,label_basis=excluded.label_basis""",
            (session_id,payload.category,payload.tool,payload.tool_version,payload.model,payload.operator_name,payload.instructions,payload.label_basis),
        )
        audit(conn,user["username"],"research.truth.store","ok",{"session_id":str(session_id)})


@router.post("/sessions/{session_id}/annotations", status_code=201)
def annotate(request: Request, session_id: UUID, payload: Note):
    user = require_mutation(request, admin=True, research=True)
    note = uuid4()
    with connect() as conn:
        experiment(conn,session_id)
        if payload.event_id and not conn.execute(
            "SELECT 1 FROM events WHERE event_id=%s AND session_id=%s",(payload.event_id,session_id),
        ).fetchone():
            raise HTTPException(422,"Event does not belong to the session")
        conn.execute(
            "INSERT INTO annotations(id,session_id,event_id,begin_at,end_at,tags,comment,actor) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            (note,session_id,payload.event_id,payload.begin_at,payload.end_at,payload.tags,payload.comment,user["username"]),
        )
        audit(conn,user["username"],"research.annotation","ok",{"session_id":str(session_id)})
    return {"id":note}


@router.post("/sessions/{session_id}/restore")
def restore(request: Request, session_id: UUID, body: Restore):
    user = require_mutation(request, admin=True)
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103802)")
        if conn.execute("SELECT 1 FROM sessions WHERE state IN ('PREPARING','RUNNING','DRAINING')").fetchone():
            raise HTTPException(409,"Stop the current session first")
        snapshot = experiment(conn,session_id,closed=True)["configuration"].get("initial_policy")
        if not snapshot:
            raise HTTPException(409,"No policy snapshot for this session")
        return apply_policy(conn,Policy.model_validate(snapshot),expected=body.expected_rev,
                            actor=user["username"],reason="restore_initial_policy")


def dependency_rows(conn, session_id):
    return conn.execute(
        """WITH direct AS (
               SELECT origin.request_id AS from_request,target.request_id AS to_request,
                      origin.route AS from_route,target.route AS to_route,
                      EXTRACT(epoch FROM target.received_at-origin.completed_at)*1000 AS delay_ms,
                      'direct' AS evidence,target.received_at
               FROM response_references r JOIN http_transactions target ON target.request_id=r.request_id
               JOIN http_transactions origin ON origin.request_id=r.source_id
               WHERE target.session_id=%s AND origin.session_id=target.session_id
                 AND origin.completed_at<=target.received_at AND origin.request_id<>target.request_id
           ), temporal AS (
               SELECT candidate.request_id,to_tx.request_id,candidate.route,to_tx.route,
                      EXTRACT(epoch FROM to_tx.received_at-candidate.completed_at)*1000,
                      'temporal_candidate',to_tx.received_at
               FROM http_transactions to_tx JOIN events to_event ON to_event.event_id=to_tx.event_id
               CROSS JOIN LATERAL (
                   SELECT tx.request_id,tx.route,tx.completed_at FROM http_transactions tx
                   JOIN events e ON e.event_id=tx.event_id
                   WHERE tx.session_id=to_tx.session_id AND tx.request_id<>to_tx.request_id
                     AND e.connection_id=to_event.connection_id AND tx.route=to_tx.route
                     AND tx.completed_at BETWEEN to_tx.received_at-interval '3 seconds' AND to_tx.received_at
                   ORDER BY tx.completed_at DESC LIMIT 1
               ) candidate
               WHERE to_tx.session_id=%s AND NOT EXISTS(SELECT 1 FROM direct d WHERE d.to_request=to_tx.request_id)
           )
           SELECT * FROM direct UNION ALL SELECT * FROM temporal ORDER BY received_at LIMIT 2000""",
        (session_id,session_id),
    ).fetchall()


def visible_snapshot(row):
    return {key:row[key] for key in (
        "id","parent_id","state","seed","started_at","ended_at","environment_hash","quality",
    )} | {"initial_policy":row["configuration"].get("initial_policy")}


@router.get("/research/compare", dependencies=[Depends(require_user)])
def compare(left: UUID, right: UUID):
    data = []
    with connect() as conn:
        for identifier in (left,right):
            row = experiment(conn,identifier,closed=True)
            routes = conn.execute(
                f"SELECT {PLACE} AS route,count(*) AS count FROM http_transactions t WHERE session_id=%s GROUP BY 1 ORDER BY 1",
                (identifier,),
            ).fetchall()
            data.append(visible_snapshot(row) | {"routes":routes,"dependencies":dependency_rows(conn,identifier)})
    a,b = (row["initial_policy"] or {} for row in data)
    changed = {key:{"left":a.get(key),"right":b.get(key)} for key in sorted(set(a)|set(b)) if a.get(key)!=b.get(key)}
    return {"left":data[0],"right":data[1],"configuration_diff":changed,"truth":"hidden"}


LAYERS = ("network","tls","ingress","import","waf","application","database","honeypot","configuration","annotation")


def note_time():
    return "COALESCE(n.begin_at,e.observed_at,n.created_at)"


def merge_page(items, skip, limit):
    """Cut one page out of the merged layers and name the position of the next one.

    The position is a time plus the number of items at exactly that time that were already shown.
    """
    order = {name:rank for rank,name in enumerate(LAYERS)}
    items = sorted(items,key=lambda item:(item["observed_at"],order.get(item["source"],len(order)),item.get("seq") or item["data"].get("stream") or 0,
                                         str(item.get("annotation_id",""))))
    page, rest = items[skip:skip+limit], items[skip+limit:]
    if not page or not rest:
        return page, None
    last = page[-1]["observed_at"]
    shown = sum(item["observed_at"]==last for item in page)
    return page, {"start":last,"skip":shown+sum(item["observed_at"]==last for item in items[:skip])}


@router.get("/research/timeline/{session_id}", dependencies=[Depends(require_user)])
def timeline(session_id:UUID,start:AwareDatetime|None=None,end:AwareDatetime|None=None,
             limit:Annotated[int,Query(ge=1,le=1500)]=500,skip:Annotated[int,Query(ge=0,le=100000)]=0,
             source:Annotated[list[str]|None,Query(max_length=20)]=None):
    if start and end and start>end:
        raise HTTPException(422,"Invalid range")
    wanted = set(source or LAYERS)
    reach = limit+skip+1  # Enough from every layer to fill the page, whatever the mix is.
    with connect() as conn:
        row = experiment(conn,session_id)
        combined = conn.execute(
            """SELECT seq,event_id,request_id,observed_at,source,kind,config_rev,evidence,data FROM events
               WHERE session_id=%s AND source=ANY(%s) AND (%s::timestamptz IS NULL OR observed_at>=%s)
               AND (%s::timestamptz IS NULL OR observed_at<=%s) ORDER BY observed_at,seq LIMIT %s""",
            (session_id,list(wanted),start,start,end,end,reach),
        ).fetchall()
        notes = conn.execute(
            f"""SELECT n.id,n.event_id,n.tags,n.comment,{note_time()} AS observed_at
               FROM annotations n LEFT JOIN events e USING(event_id) WHERE n.session_id=%s
               AND (%s::timestamptz IS NULL OR {note_time()}>=%s) AND (%s::timestamptz IS NULL OR {note_time()}<=%s)
               ORDER BY 5,n.id LIMIT %s""",(session_id,start,start,end,end,reach),
        ).fetchall() if "annotation" in wanted else []
    combined += [
        {"annotation_id":note["id"],"event_id":note["event_id"],"source":"annotation","kind":"annotation.note","observed_at":note["observed_at"],
         "data":{"tags":note["tags"],"comment":note["comment"]}} for note in notes
    ]
    with open_index(session_id) as index:
        if index and wanted & {"network","tls"}:
            connections = index.execute(
                """SELECT stream,first_us,tls_seen,frames FROM connections WHERE first_us BETWEEN ? AND ? AND (? OR tls_seen)
                   ORDER BY first_us,stream LIMIT ?""",
                (datetime_us(start) if start else 0,datetime_us(end) if end else 2**63-1,"network" in wanted,reach),
            )
            for network in connections:
                stamp=datetime.fromtimestamp(network["first_us"]/1_000_000,UTC)
                if "network" in wanted:
                    combined.append({"source":"network","kind":"tcp.connection","observed_at":stamp,
                                     "data":{"stream":network["stream"],"frames":network["frames"]}})
                if network["tls_seen"] and "tls" in wanted:
                    combined.append({"source":"tls","kind":"tls.connection","observed_at":stamp,
                                     "data":{"stream":network["stream"]}})
    page, following = merge_page(combined,skip,limit)
    return {"session":visible_snapshot(row),"events":page,"next":following}


@router.get("/research/timeline/{session_id}/density", dependencies=[Depends(require_user)])
def timeline_density(session_id:UUID):
    """Count every record of the session, so that a page of the timeline can be placed in the whole."""
    with connect() as conn:
        experiment(conn,session_id)
        stamps = conn.execute(
            f"""SELECT source,observed_at,count(*) AS count FROM (
                    SELECT source,date_trunc('second',observed_at) AS observed_at FROM events WHERE session_id=%s
                    UNION ALL SELECT 'annotation',date_trunc('second',{note_time()})
                    FROM annotations n LEFT JOIN events e USING(event_id) WHERE n.session_id=%s) q
                GROUP BY 1,2""",(session_id,session_id),
        ).fetchall()
    with open_index(session_id) as index:
        if index:
            for second,count,tls in index.execute(
                "SELECT first_us/1000000,count(*),sum(tls_seen) FROM connections GROUP BY 1",
            ):
                stamp=datetime.fromtimestamp(second,UTC)
                stamps.append({"source":"network","observed_at":stamp,"count":count})
                if tls:
                    stamps.append({"source":"tls","observed_at":stamp,"count":tls})
    if not stamps:
        return {"total":0,"starts":[],"lanes":{}}
    first = min(row["observed_at"] for row in stamps)
    # Whole seconds keep each count inside the bin that the page request will use.
    span = int((max(row["observed_at"] for row in stamps)-first).total_seconds())+1
    width = -(-span//60)
    count = -(-span//width)
    lanes = {}
    for row in stamps:
        lane = lanes.setdefault(row["source"],[0]*count)
        lane[int((row["observed_at"]-first).total_seconds())//width] += row["count"]
    return {"total":sum(map(sum,lanes.values())),"bin_seconds":width,
            "starts":[first+timedelta(seconds=index*width) for index in range(count)],
            "end":first+timedelta(seconds=span),"lanes":{name:lanes[name] for name in LAYERS if name in lanes}}
