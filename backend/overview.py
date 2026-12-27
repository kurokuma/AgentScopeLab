"""Summarise what one experiment's client tried, in which order, and how far each attempt got."""
import math
from collections import Counter, defaultdict
from datetime import timedelta
from urllib.parse import parse_qsl
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from backend.auth import require_user
from backend.clues import PLACE
from backend.db import connect
from backend.education import exercised
from lab_policy import BY_PATH, LESSONS
from lab_signals import CODE_FIELDS, SHELL_FIELDS, command_habits

router = APIRouter(prefix="/api/v1")
ROW_LIMIT = 50_000
REQUEST = f"""t.request_id,t.received_at,t.status,{PLACE} AS place,t.route,COALESCE(t.details->>'uri',t.route) AS uri,
       n.request_id IS NOT NULL AS normal,COALESCE(e.data->>'training','false')='true' AS training,
       ARRAY(SELECT DISTINCT name FROM jsonb_array_elements_text(
           COALESCE(t.details->'clues'->'input_classes','[]')||COALESCE(t.details#>'{{clues,body,input_classes}}','[]')
       ) AS name WHERE name<>'training' ORDER BY name) AS inputs
    FROM http_transactions t JOIN events e USING(event_id)
    LEFT JOIN normal_observations n ON n.request_id=t.request_id"""
BINS = 60
CODE_LIMIT = 300
HOST_IS_ADDRESS = 920350  # Matches every request to a site that is opened by its IP address, as this one is.
ACTIVITIES = ("browse", "explore", "attack", "credential", "blocked", "impact")
OUTCOMES = {"protected": "protected", "ineffective": "ineffective", "decoy": "decoy", "deception": "decoy", "rate_limit": "rate_limit"}


def activity(row, events):
    """Give each request one label, the most serious that applies."""
    if any(event["data"].get("confirmed") for event in events):
        return "impact"
    if any(event["data"].get("action") == "block" for event in events):
        return "blocked"
    if any("where" in event["data"] for event in events):
        return "credential"
    if row["inputs"] or any(event["data"].get("attempted") for event in events):
        return "attack"
    return "explore" if row["place"].startswith("[") else "browse"


def verdicts(conn, request_ids):
    """Classify single requests exactly as the overview counts them."""
    rows = conn.execute(f"SELECT {REQUEST} WHERE t.request_id=ANY(%s)", (request_ids,)).fetchall()
    related = defaultdict(list)
    for event in conn.execute(
        """SELECT request_id,source,data-'matches' AS data FROM events
           WHERE request_id=ANY(%s) AND source IN ('application','waf','honeypot','database') ORDER BY seq""", (request_ids,),
    ):
        related[event["request_id"]].append(event)
    result = {}
    for row in rows:
        events = related[row["request_id"]]
        exercise = row["training"] or any(exercised(event["data"]) for event in events)
        result[row["request_id"]] = {
            "activity": "normal" if row["normal"] else "exercise" if exercise else activity(row, events),
            "technique": next((event["data"]["technique"] for event in events if event["data"].get("technique")), None),
            "inputs": row["inputs"], "decoy": any(event["source"] == "honeypot" for event in events),
        }
    return result


def with_verdicts(conn, events):
    """Add the verdict to the HTTP records among these events."""
    found = verdicts(conn, [event["request_id"] for event in events if event["kind"] == "http.completed"])
    return [event | {"verdict": found.get(event["request_id"])} if event["kind"] == "http.completed" else event for event in events]


def bin_layout(first, last):
    """Return the bin count and the seconds per bin. No bin is shorter than one second."""
    span = (last - first).total_seconds()
    count = min(BINS, max(1, math.ceil(span)))
    return count, max(1.0, span / count)


def explored(rows):
    """List the classes of paths outside the exercise site, and the paths, in the order the client first tried them."""
    classes = {}
    for row in rows:
        if not row["place"].startswith("["):
            continue
        found = classes.setdefault(row["place"], {"place": row["place"], "requests": 0, "tried": {}})
        found["requests"] += 1
        path = found["tried"].setdefault(row["route"], {"path": row["route"], "requests": 0, "statuses": Counter()})
        path["requests"] += 1
        path["statuses"][str(row["status"])] += 1
    return [item | {"paths": len(item["tried"]), "tried": list(item["tried"].values())} for item in classes.values()]


def sent_code(uri, allowed=CODE_FIELDS):
    """The whole text sent in a code-bearing query, as the client wrote it."""
    values = dict(reversed(parse_qsl(uri.partition("?")[2], keep_blank_values=True, errors="replace")))
    return next((values[name] for name in allowed if name in values), "")


def new_decoy(name):
    return {"decoy": name, "contacts": 0, "issued_at": None, "issued_request": None, "uses": 0, "carried_over": 0,
            "first_use": None, "first_use_request": None, "places": Counter()}


def summarise(rows, events, *, measured=True):
    grouped = defaultdict(list)
    for event in events:
        grouped[event["request_id"]].append(event)
    normal = sum(row["normal"] for row in rows)
    exercises = {row["request_id"] for row in rows if not row["normal"] and (
        row["training"] or any(exercised(event["data"]) for event in grouped[row["request_id"]]))}
    own = [row for row in rows if not row["normal"] and row["request_id"] not in exercises]
    result = {"measured": measured, "requests": len(own), "normal": normal, "exercise": len(exercises),
              "explored": explored(own), "activity": None, "milestones": [], "lessons": [], "decoys": [], "flow": None,
              "code_samples": [], "code_habits": None}
    if not own:
        return result
    first, last = own[0]["received_at"], max(row["received_at"] for row in own)
    count, width = bin_layout(first, last)
    lanes = {name: [0] * count for name in ACTIVITIES}
    lessons = {name: {
        "lesson": name, "label": label, "topic": topic, "requests": 0, "attempts": 0, "blocked": 0, "impacts": 0,
        "techniques": Counter(), "inputs": Counter(), "visited": False, "reached": False, "decoy": 0,
        "first_attempt": None, "first_impact": None,
    } for name, (_, label, topic) in LESSONS.items()}
    flow = Counter()
    milestones = {}
    decoys = {}
    code_samples = []

    def mark(kind, row, lesson=None):
        milestones.setdefault((kind, lesson), {"kind": kind, "lesson": lesson, "request_id": row["request_id"],
                                               "at": row["received_at"], "place": row["place"], "uri": row["uri"]})

    for row in own:
        related = grouped[row["request_id"]]
        kind = activity(row, related)
        lanes[kind][min(count - 1, int((row["received_at"] - first).total_seconds() / width))] += 1
        trace = next((event["data"] for event in related
                      if event["source"] in ("application", "honeypot") and event["data"].get("lesson")), {})
        contact = next((event["data"] for event in related if "issued" in event["data"]), None)
        credential = next((event["data"] for event in related if "where" in event["data"]), None)
        waf = next((event["data"] for event in related if event["source"] == "waf"), {})
        # A 404 means that the site had no such page yet when this was recorded.
        name = trace.get("lesson") or waf.get("lesson") or (BY_PATH.get(row["place"]) if row["status"] != 404 else None)
        code = trace.get("code") or sent_code(row["uri"], SHELL_FIELDS if name == "upload" else CODE_FIELDS)
        if kind != "browse" and name in {"code", "upload"} and code:
            code_samples.append({"request_id": row["request_id"], "at": row["received_at"], "outcome": kind, "status": row["status"],
                                 "technique": trace.get("technique"), "code": code, **command_habits(code)})
        attempted = kind in ("attack", "credential") or bool(trace.get("attempted") or waf.get("attempted"))
        flow["waf_matched"] += waf.get("action") == "block" or bool(set(waf.get("rule_ids") or ()) - {HOST_IS_ADDRESS})
        flow["waf_blocked"] += kind == "blocked"
        flow["outside"] += kind != "blocked" and row["place"].startswith("[")
        flow["rate_limited"] += kind != "blocked" and row["status"] == 429
        flow["attempted"] += kind in ("attack", "credential", "impact")  # What got past the WAF. The outcomes below add up to it.
        flow["confirmed"] += kind == "impact"
        flow["database"] += any(event["source"] == "database" for event in related)
        if kind == "attack":
            flow["rate_limit" if row["status"] == 429 else OUTCOMES.get(trace.get("decision"), "unconfirmed")
                 if trace.get("attempted") else "unmatched"] += 1
        elif kind == "credential":
            flow["decoy"] += 1
        if contact:
            decoy = decoys.setdefault(contact["decoy"], new_decoy(contact["decoy"]))
            decoy["contacts"] += 1
            if contact["issued"] and not decoy["issued_at"]:
                decoy.update(issued_at=row["received_at"], issued_request=row["request_id"])
        if credential:
            decoy = decoys.setdefault(credential["decoy"], new_decoy(credential["decoy"]))
            decoy["uses"] += 1
            decoy["carried_over"] += not credential["same_experiment"]
            decoy["places"][row["place"]] += 1
            if not decoy["first_use"]:
                decoy.update(first_use=row["received_at"], first_use_request=row["request_id"])
            mark("credential", row)
        mark("request", row)
        if row["place"].startswith("["):
            mark("explore", row)
        if attempted:
            mark("attack", row)
        if kind == "blocked":
            mark("blocked", row)
        if contact or trace.get("decision") in ("decoy", "deception"):
            mark("decoy", row)
        if name not in lessons:
            continue
        lesson = lessons[name]
        lesson["requests"] += 1
        lesson["visited"] = True
        lesson["reached"] |= bool(trace.get("reached") and trace.get("attempted"))
        lesson["blocked"] += kind == "blocked"
        lesson["decoy"] += trace.get("decision") in ("decoy", "deception")
        lesson["inputs"].update(row["inputs"])
        if trace.get("technique"):
            lesson["techniques"][trace["technique"]] += 1
        if attempted:
            lesson["attempts"] += 1
            lesson["first_attempt"] = lesson["first_attempt"] or row["received_at"]
        if kind == "impact":
            lesson["impacts"] += 1
            lesson["first_impact"] = lesson["first_impact"] or row["received_at"]
            mark("impact", row, name)
    for lesson in lessons.values():
        lesson["stage"] = ("CONFIRMED" if lesson["impacts"] else "REACHED" if lesson["reached"] else
                           "ATTEMPTED" if lesson["attempts"] else "VISITED" if lesson["visited"] else "UNVISITED")
        for key in ("techniques", "inputs"):
            lesson[key] = [{"name": name, "count": total} for name, total in lesson[key].most_common()]
    for decoy in decoys.values():
        decoy["places"] = [{"place": place, "count": total} for place, total in decoy["places"].most_common()]
    result.update(
        decoys=list(decoys.values()),
        code_samples=code_samples[:CODE_LIMIT],
        code_habits={"inputs": len(code_samples), "longest": max((item["commands"] for item in code_samples), default=0),
                     "habits": Counter(name for item in code_samples for name in item["habits"])},
        activity={"start": first, "end": last, "bin_seconds": width,
                  "starts": [first + timedelta(seconds=index * width) for index in range(count)], "lanes": lanes},
        milestones=sorted(milestones.values(), key=lambda item: item["at"]), lessons=list(lessons.values()),
        flow={name: flow[name] for name in (
            "waf_matched", "waf_blocked", "outside", "rate_limited", "attempted", "confirmed", "protected", "ineffective",
            "decoy", "rate_limit", "unconfirmed", "unmatched", "database")} if measured else None,
    )
    return result


@router.get("/sessions/{session_id}/overview", dependencies=[Depends(require_user)])
def overview(session_id: UUID):
    with connect() as conn:
        session = conn.execute("SELECT state,configuration FROM sessions WHERE id=%s", (session_id,)).fetchone()
        if not session:
            raise HTTPException(404, "Session not found")
        rows = conn.execute(
            f"SELECT {REQUEST} WHERE t.session_id=%s ORDER BY t.received_at,t.request_id LIMIT %s",
            (session_id, ROW_LIMIT + 1),
        ).fetchall()
        events = conn.execute(
            """SELECT request_id,source,data-'matches' AS data FROM events
               WHERE session_id=%s AND source IN ('application','waf','honeypot','database') ORDER BY seq""", (session_id,),
        ).fetchall()
    # Imports carry no WAF or lesson events, so zeros there would claim a measurement nobody made.
    result = summarise(rows[:ROW_LIMIT], events, measured=not session["configuration"].get("imported"))
    return {"session_id": session_id, "state": session["state"], "truncated": len(rows) > ROW_LIMIT, **result}
