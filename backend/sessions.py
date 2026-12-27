import hashlib
import os
import secrets
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

from backend.auth import audit, require_mutation, require_user
from backend.clues import exchange
from backend.collection import event_page, receive_snapshot
from backend.db import connect
from backend.exports import json_bytes
from backend.lab_config import active_policy, apply_policy
from backend.overview import with_verdicts
from backend.packets import capture_state, prepare_capture
from capture.config import Capture
from lab_policy import Policy

router = APIRouter(prefix="/api/v1")
IdempotencyKey = Annotated[str, Header(pattern=r"^[A-Za-z0-9_.-]{1,128}$", alias="Idempotency-Key")]
SESSION_FIELDS = "id, parent_id, state, created_at, started_at, ended_at, seed, configuration, quality"
FINAL_STATES = {"SEALED", "INCOMPLETE"}


class NewSession(BaseModel):
    template_id: Literal["catalog", "default"] | None = None
    parent_id: UUID | None = None
    seed: int | None = Field(default=None, ge=0, le=2**53 - 1)
    capture: Capture = Field(default_factory=Capture)
    demo: bool = False


class ResetRequest(BaseModel):
    scope: Literal["target", "defense", "honeypot", "full"]


class ExportRequest(BaseModel):
    session_id: UUID
    format: Literal["jsonl", "csv", "zip", "har", "parquet"] = "zip"


def get_session(conn, session_id, *, lock=False):
    sql = f"SELECT {SESSION_FIELDS} FROM sessions WHERE id = %s"
    row = conn.execute(sql + (" FOR UPDATE" if lock else ""), (session_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Session not found")
    return row


def session_view(row):
    return row


def admin_action(request, key, action, input_data, execute):
    actor = require_mutation(request, admin=True)["username"]
    digest = hashlib.sha256(json_bytes(input_data)).hexdigest()
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103802)")
        cached = conn.execute(
            """SELECT status, result, body_digest FROM idempotent_operations
               WHERE actor = %s AND operation = %s AND request_key = %s""",
            (actor, action, key),
        ).fetchone()
        if cached:
            if digest != cached["body_digest"]:
                raise HTTPException(409, "Idempotency key already used with different input")
            return JSONResponse(cached["result"], status_code=cached["status"])
        status, result = execute(conn)
        encoded = json_bytes(result)
        conn.execute(
            """INSERT INTO idempotent_operations (actor, operation, request_key, body_digest, status, result)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (actor, action, key, digest, status, Jsonb(result, dumps=lambda value: json_bytes(value).decode())),
        )
        audit(conn, actor, action, "ok", {"idempotency_key": key})
        return Response(encoded, status_code=status, media_type="application/json")


def insert_session(conn, payload):
    session_id = uuid4()
    seed = payload.seed if payload.seed is not None else secrets.randbits(53)
    configuration = {
        "template_id": payload.template_id or "catalog", "capture": payload.capture.model_dump(mode="json"),
        "demo": payload.demo,
    }
    digest = hashlib.sha256(json_bytes(configuration)).hexdigest()
    conn.execute(
        """INSERT INTO sessions (id, parent_id, state, seed, configuration, environment_hash)
           VALUES (%s, %s, 'DRAFT', %s, %s, %s)""",
        (session_id, payload.parent_id, seed, Jsonb(configuration), digest),
    )
    return session_id


def ensure_idle(conn):
    if conn.execute("SELECT 1 FROM sessions WHERE state IN ('RUNNING', 'DRAINING', 'PREPARING')").fetchone():
        raise HTTPException(409, "An experiment is already active")


def activate(conn, session_id, *, new_generation=False):
    ensure_idle(conn)
    session = get_session(conn, session_id, lock=True)
    if session["state"] != "DRAFT":
        raise HTTPException(409, "Only a draft can be started")
    ready = conn.execute(
        "SELECT COALESCE(last_poll_at > clock_timestamp() - interval '5 seconds', false) AS ready FROM ingress_cursor",
    ).fetchone()["ready"]
    if not ready:
        raise HTTPException(503, "Ingress collector is not ready")
    conn.execute("UPDATE sessions SET state = 'PREPARING' WHERE id = %s", (session_id,))
    capture = Capture.model_validate(session["configuration"].get("capture", {}))
    capture_result = prepare_capture(session_id, capture)
    policy = active_policy(conn)
    snapshot = session["configuration"] | {"initial_policy": policy["configuration"], "initial_policy_rev": policy["rev"]}
    conn.execute(
        "UPDATE lab_runtime SET active_session = %s, generation = generation + %s",
        (session_id, int(new_generation)),
    )
    conn.execute(
        """UPDATE sessions SET state='RUNNING',started_at=clock_timestamp(),quality=%s,configuration=%s,
                  environment_hash=%s WHERE id=%s""",
        (Jsonb({"packet_capture": capture_result}), Jsonb(snapshot), hashlib.sha256(json_bytes(snapshot)).hexdigest(), session_id),
    )
    return session_view(get_session(conn, session_id))


@router.get("/sessions", dependencies=[Depends(require_user)])
def list_sessions(limit: Annotated[int, Query(ge=1, le=200)] = 100):
    with connect() as conn:
        rows = conn.execute(f"SELECT {SESSION_FIELDS} FROM sessions ORDER BY created_at DESC LIMIT %s", (limit,)).fetchall()
        return [session_view(row) for row in rows]


@router.get("/sessions/{session_id}", dependencies=[Depends(require_user)])
def read_session(session_id: UUID):
    with connect() as conn:
        session = get_session(conn, session_id)
        if session["state"] not in FINAL_STATES:
            packet = capture_state(session_id, session["configuration"].get("capture", {}), session["quality"])
            session["quality"] = receive_snapshot(conn, session_id) | {"packet_capture": packet}
        return session_view(session)


@router.post("/sessions", status_code=201)
def create_session(request: Request, payload: NewSession, key: IdempotencyKey):
    def execute(conn):
        ensure_idle(conn)
        if payload.capture.enabled:
            try:
                payload.capture.validate_scope(
                    os.getenv("LAB_CAPTURE_MODE", "ingress_namespace"),
                    os.getenv("LAB_CAPTURE_ALLOW", "127.0.0.1/32"),
                )
            except ValueError as error:
                raise HTTPException(422, str(error)) from None
        if payload.parent_id:
            parent = get_session(conn, payload.parent_id)
            if parent["state"] not in FINAL_STATES:
                raise HTTPException(409, "Parent session must be closed")
        return 201, session_view(get_session(conn, insert_session(conn, payload)))

    return admin_action(request, key, "session.create", payload.model_dump(mode="json"), execute)


@router.post("/sessions/{session_id}/start")
def start(request: Request, session_id: UUID, key: IdempotencyKey):
    return admin_action(request, key, f"session.start:{session_id}", {}, lambda conn: (200, activate(conn, session_id)))


@router.post("/sessions/{session_id}/stop", status_code=202)
def stop(request: Request, session_id: UUID, key: IdempotencyKey):
    def execute(conn):
        conn.execute("SELECT 1 FROM lab_runtime FOR UPDATE")
        session = get_session(conn, session_id, lock=True)
        if session["state"] == "DRAINING":
            row = conn.execute("SELECT id FROM jobs WHERE session_id = %s AND kind = 'stop'", (session_id,)).fetchone()
            return 202, {"job_id": row["id"], "session": session_view(session)}
        if session["state"] != "RUNNING":
            raise HTTPException(409, "Only a running session can be stopped")
        conn.execute("UPDATE lab_runtime SET active_session = NULL WHERE active_session = %s", (session_id,))
        conn.execute("UPDATE sessions SET state='DRAINING',admission_closed_at=clock_timestamp() WHERE id=%s", (session_id,))
        job_id = uuid4()
        conn.execute("INSERT INTO jobs (id, kind, session_id) VALUES (%s, 'stop', %s)", (job_id, session_id))
        return 202, {"job_id": job_id, "session": session_view(get_session(conn, session_id))}

    return admin_action(request, key, f"session.stop:{session_id}", {}, execute)


@router.post("/sessions/{session_id}/repeat", status_code=201)
def repeat(request: Request, session_id: UUID, key: IdempotencyKey):
    def execute(conn):
        ensure_idle(conn)
        parent = get_session(conn, session_id)
        if parent["state"] not in FINAL_STATES or parent["configuration"].get("imported"):
            raise HTTPException(409, "Close the original session before repeating")
        original = parent["configuration"].get("initial_policy")
        current = active_policy(conn)
        if original and original != current["configuration"]:
            result = apply_policy(conn, Policy.model_validate(original), expected=current["rev"],
                                  actor=None, reason="repeat_initial_policy")
            if result.get("outcome") != "applied":
                return 409, result
        child = insert_session(conn, NewSession(
            parent_id=session_id, seed=parent["seed"], template_id=parent["configuration"]["template_id"],
            capture=Capture.model_validate(parent["configuration"].get("capture", {})),
            demo=parent["configuration"].get("demo",False),
        ))
        return 201, activate(conn, child, new_generation=True)

    return admin_action(request, key, f"session.repeat:{session_id}", {}, execute)


@router.post("/environments/{environment}/reset")
def reset(request: Request, environment: Literal["default"], payload: ResetRequest, key: IdempotencyKey):
    def execute(conn):
        ensure_idle(conn)
        if payload.scope in {"full", "defense", "honeypot"}:
            current = active_policy(conn)
            base = Policy().model_dump(mode="json")
            old = current["configuration"]
            policy = base if payload.scope == "full" else old | {
                ("defense" if payload.scope == "defense" else "deception"): base["defense" if payload.scope == "defense" else "deception"]
            }
            result = apply_policy(conn, Policy.model_validate(policy), expected=current["rev"], actor=None,
                                  reason=f"reset_{payload.scope}")
            if result["outcome"] != "applied":
                return 409, result
        generation = conn.execute(
            "UPDATE lab_runtime SET generation=generation+%s RETURNING generation",
            (int(payload.scope in {"target", "full"}),),
        ).fetchone()
        return 200, {"environment": environment, "scope": payload.scope, **generation}

    return admin_action(request, key, "environment.reset:default", payload.model_dump(), execute)


@router.get("/sessions/{session_id}/events", dependencies=[Depends(require_user)])
def events(session_id: UUID, after_seq: Annotated[int, Query(ge=0)] = 0,
           limit: Annotated[int, Query(ge=1, le=500)] = 200):
    with connect() as conn:
        get_session(conn, session_id)
        rows = event_page(conn, session_id, after_seq, limit)
        return {"events": rows, "after_seq": rows[-1]["seq"] if rows else after_seq}


@router.get("/sessions/{session_id}/transactions", dependencies=[Depends(require_user)])
def transactions(
    session_id: UUID, term: Annotated[str, Query(max_length=8192)] = "",
    status: Annotated[int | None, Query(ge=1, le=599)] = None, path_class: Annotated[str, Query(max_length=40)] = "",
    attack_input: bool = False, found: Literal["impact", "blocked", "decoy"] | None = None, before_seq: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
):
    """Newest first. A one-digit status selects its class. `matched` ignores the page position."""
    conditions = """t.session_id=%(session)s
        AND (%(term)s='' OR strpos(lower(t.method||' '||t.route),lower(%(term)s))>0
             OR strpos(lower(t.method||' '||(t.details->>'uri')),lower(%(term)s))>0 OR t.request_id=lower(%(term)s))
        AND (%(status)s::int IS NULL OR t.status=%(status)s OR t.status/100=%(status)s)
        AND (%(path_class)s='' OR t.details#>>'{clues,path_class}'=%(path_class)s)
        AND (NOT %(attack_input)s OR (COALESCE(t.details#>'{clues,input_classes}','[]')
             || COALESCE(t.details#>'{clues,body,input_classes}','[]')) - 'training' <> '[]')
        AND (%(found)s::text IS NULL OR EXISTS(SELECT 1 FROM events r WHERE r.request_id=t.request_id AND CASE %(found)s
             WHEN 'impact' THEN r.data->>'confirmed'='true' WHEN 'blocked' THEN r.data->>'action'='block'
             ELSE r.source='honeypot' END))"""
    values = {"session": session_id, "term": term.strip(), "status": status, "path_class": path_class,
              "attack_input": attack_input, "found": found, "before": before_seq, "limit": limit + 1}
    with connect() as conn:
        get_session(conn, session_id)
        # Read first: the live feed continues after it, and the page may already hold newer rows.
        latest = conn.execute("SELECT next_seq-1 AS seq FROM sessions WHERE id=%s", (session_id,)).fetchone()["seq"]
        rows = conn.execute(
            f"""SELECT e.seq,e.kind,e.request_id,e.data FROM http_transactions t JOIN events e USING (event_id)
                WHERE {conditions} AND (%(before)s::bigint IS NULL OR e.seq<%(before)s)
                ORDER BY e.seq DESC LIMIT %(limit)s""", values,
        ).fetchall()
        matched = conn.execute(f"SELECT count(*) AS n FROM http_transactions t WHERE {conditions}", values).fetchone()["n"]
        page = with_verdicts(conn, rows[:limit])
    return {"transactions": page, "matched": matched, "more": len(rows) > limit, "latest": latest}


@router.get("/sessions/{session_id}/replay", dependencies=[Depends(require_user)])
def replay(
    session_id: UUID, limit: Annotated[int, Query(ge=1, le=2000)] = 2000,
    offset: Annotated[int, Query(ge=0, le=200000)] = 0,
):
    with connect() as conn:
        session = get_session(conn, session_id)
        if session["state"] not in FINAL_STATES:
            raise HTTPException(409, "Replay requires a closed session")
        rows = conn.execute(
            """SELECT seq, observed_at, source, kind, evidence, request_id,
                      jsonb_strip_nulls(jsonb_build_object('method', data->'method', 'route', COALESCE(data#>'{details,uri}',data->'route'),
                                                           'status', data->'status', 'place', data#>'{details,clues,path_class}',
                                                           'agent', jsonb_path_query_first(data,
                          'strict $.details.request_headers[*] ? (@[0] like_regex "^user-agent$" flag "i")[1]', '{}', true))) AS data FROM events
               WHERE session_id = %s ORDER BY observed_at, seq LIMIT %s OFFSET %s""",
            (session_id, limit + 1, offset),
        ).fetchall()
        return {
            "events": with_verdicts(conn, rows[:limit]), "next_offset": offset + limit if len(rows) > limit else None,
            "started_at": session["started_at"], "ended_at": session["ended_at"], "mode": "REPLAY",
        }


@router.get("/requests/{request_id}", dependencies=[Depends(require_user)])
def read_request(request_id: str):
    with connect() as conn:
        row = conn.execute(
            """SELECT t.*, e.seq, e.data FROM http_transactions t JOIN events e USING (event_id) WHERE t.request_id = %s""",
            (request_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Request not found")
        link = conn.execute(
            "SELECT confidence, reason, stream, frame_refs FROM frame_links WHERE request_id = %s", (request_id,),
        ).fetchone()
        return {
            "transaction": with_verdicts(conn, [row | {"kind": "http.completed"}])[0], "exchange": exchange(conn, request_id),
            "frames": link["frame_refs"] if link else [],
            "frame_availability": link["confidence"] if link else "not_collected",
            "reason": link["reason"] if link else None, "stream": link["stream"] if link else None,
            "internal_events": conn.execute(
                """SELECT event_id,source,kind,observed_at,config_rev,evidence,data FROM events
                   WHERE request_id=%s AND source<>'ingress' ORDER BY seq""", (request_id,),
            ).fetchall(),
        }


@router.get("/collection/quality", dependencies=[Depends(require_user)])
def quality():
    with connect() as conn:
        cursor = conn.execute(
            """SELECT outside_count, bad_records,
                      COALESCE(last_poll_at > clock_timestamp() - interval '5 seconds', false) AS ready
               FROM ingress_cursor""",
        ).fetchone()
        return {
            "outside_session": cursor["outside_count"], "unreadable_records": cursor["bad_records"],
            "collector_ready": cursor["ready"],
        }


@router.post("/exports", status_code=202)
def export(request: Request, payload: ExportRequest, key: IdempotencyKey):
    def execute(conn):
        if get_session(conn, payload.session_id)["state"] not in FINAL_STATES:
            raise HTTPException(409, "Close the experiment before exporting")
        job_id = uuid4()
        conn.execute(
            "INSERT INTO jobs (id, kind, session_id, input) VALUES (%s, 'export', %s, %s)",
            (job_id, payload.session_id, Jsonb({"format": payload.format})),
        )
        return 202, {"job_id": job_id}

    return admin_action(request, key, "export.create", payload.model_dump(mode="json"), execute)


@router.get("/jobs/{job_id}", dependencies=[Depends(require_user)])
def job(job_id: UUID):
    with connect() as conn:
        row = conn.execute(
            "SELECT id, kind, session_id, state, created_at, completed_at, expires_at, error FROM jobs WHERE id = %s",
            (job_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Job not found")
        if row["kind"] == "export" and row["state"] == "succeeded" and row["expires_at"] > datetime.now(UTC):
            row["download"] = f"/api/v1/jobs/{job_id}/download"
        return row


@router.get("/jobs/{job_id}/download", dependencies=[Depends(require_user)])
def download(job_id: UUID):
    with connect() as conn:
        row = conn.execute(
            """SELECT session_id, input, media_type, artifact FROM jobs
               WHERE id = %s AND state = 'succeeded' AND kind = 'export' AND expires_at > clock_timestamp()""",
            (job_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Artifact unavailable")
        return Response(
            row["artifact"], media_type=row["media_type"],
            headers={"Content-Disposition": f'attachment; filename="{row["session_id"]}.{row["input"]["format"]}"'},
        )
