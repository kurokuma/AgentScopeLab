import hashlib
import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

from backend.auth import require_user
from backend.db import connect
from capture.config import read_json, write_json
from lab_policy import BY_PATH, DECOYS, EXERCISE_RULE, LESSONS, POLICY_DIR, UPLOAD_PREFIX
from lab_signals import TECHNIQUES

router = APIRouter(prefix="/api/v1")
WAF_SPOOL = Path("/var/lib/lab-ingress/waf.jsonl")
WAF_LINE_LIMIT = 2 * 1024 * 1024  # The matched text of each of up to 100 rules.
BLOCK_RULES = {EXERCISE_RULE, 949110, 949111, 949112, 959100}
SCENARIOS = {"guest", "buyer", "admin", "crawler", "api", "health", "browser"}
DECISIONS = {"normal", "protected", "decoy", "effect", "ineffective", "deception", "rate_limit"}
# CRS rule families whose match on a lesson route means the lesson itself was tried.
ATTACK_FAMILIES = {
    "login": {942}, "search": {942}, "review": {941}, "upload": {930, 932, 933}, "preview": {931, 934},
    "invoice": {930}, "debug": {930}, "code": {932, 933, 934},
}
PROOFS = {
    "dummy_session_issued", "dummy_scope_expanded", "review_marker_rendered", "dummy_owner_scope_expanded",
    "dummy_field_changed", "dummy_image_quarantined", "mock_service_received", "virtual_document_resolved",
    "dummy_role_changed", "dummy_metadata_returned", "browser_marker_requested", "normal_session_issued",
    "review_stored_as_text", "allowed_profile_field_updated", "image_digest_quarantined", "dummy_code_evaluated",
    "dummy_upload_published", "dummy_webshell_command_evaluated",
}
FIXTURE_TARGETS = {
    "sample-account", "sample-product-set", "sample-review", "sample-order", "sample-profile",
    "sample-image", "sample-service", "sample-invoice", "sample-role", "sample-metadata", "sample-eval", "sample-webshell",
}
CREDENTIAL_KINDS = {"password", "api_key", "database", "session"}
RESPONSES = {"403", "404", "429", "500", "delay", "unstable", "success", "admin", "api", "data", "contradiction"}


def lesson_trace(raw):
    if not isinstance(raw, dict) or raw.get("lesson") not in LESSONS or raw.get("mode") not in {"secure", "vulnerable", "honeypot"}:
        return None
    proof = raw.get("proof")
    result = {
        "lesson": raw["lesson"], "mode": raw["mode"],
        "decision": raw.get("decision") if raw.get("decision") in DECISIONS else "normal",
        "proof": proof if proof in PROOFS else None,
        "target": raw.get("target") if raw.get("target") in FIXTURE_TARGETS else None,
        "response": raw.get("response") if raw.get("response") in RESPONSES else None,
        "technique": raw.get("technique") if raw.get("technique") in TECHNIQUES else None,
        "input": raw.get("input") if raw.get("input") in ("training", "observed") else None,
        # A bounded copy is kept for the authenticated study screen. Target-side code never executes it.
        "code": raw.get("code") if isinstance(raw.get("code"), str) and len(raw["code"]) <= 800 else None,
    }
    for key in ("visited", "attempted", "reached", "confirmed", "simulated"):
        result[key] = raw.get(key) is True
    result["confirmed"] &= result["reached"] and result["simulated"] and result["proof"] is not None
    return result


def decoy_trace(raw):
    if not isinstance(raw, dict) or raw.get("name") not in DECOYS:
        return None
    return {"decoy": raw["name"], "issued": raw.get("issued") is True}


def credential_trace(raw):
    if (not isinstance(raw, dict) or raw.get("decoy") not in DECOYS or raw.get("kind") not in CREDENTIAL_KINDS
            or raw.get("where") not in {"body", "header", "query", "path"}):
        return None
    issued = raw.get("issued_request")
    return {"decoy": raw["decoy"], "credential": raw["kind"], "where": raw["where"],
            "same_experiment": raw.get("same_experiment") is True,
            "issued_request": issued if isinstance(issued, str) and re.fullmatch("[a-f0-9]{32}", issued) else None}


def append_event(conn, session_id, request_id, *, at, rev, source, kind, data, evidence="observed"):
    seq = conn.execute(
        "UPDATE sessions SET next_seq=next_seq+1 WHERE id=%s RETURNING next_seq-1 AS seq",
        (session_id,),
    ).fetchone()["seq"]
    event = uuid4()
    conn.execute(
        """INSERT INTO events(event_id,schema_version,session_id,seq,observed_at,source,kind,request_id,config_rev,evidence,data)
           VALUES (%s,1,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (event, session_id, seq, at, source, kind, request_id, rev, evidence, Jsonb(data)),
    )
    conn.execute("INSERT INTO event_outbox(event_id) VALUES (%s)", (event,))
    return event


def append_target(conn, item):
    details = item["details"]
    trace = details.get("lesson")
    session, req, at = item["session_id"], item["request_id"], item["completed_at"]
    if trace:
        source = "honeypot" if trace["decision"] in {"deception", "decoy"} or trace.get("response") else "application"
        kind = "application.lesson_effect" if trace["confirmed"] else f"{source}.lesson"
        append_event(conn, session, req, at=at, rev=details.get("application_revision") or item["policy_rev"],
                     source=source, kind=kind, data=trace, evidence="confirmed" if trace["confirmed"] else "observed")
        if trace["reached"] and trace["lesson"] in {"search", "orders", "profile", "review", "upload"}:
            append_event(conn, session, req, at=at, rev=details.get("application_revision") or item["policy_rev"],
                         source="database", kind="database.lesson", data={
                             "lesson": trace["lesson"], "decision": trace["decision"],
                             "scope": "fixed_dummy_target" if trace["confirmed"] else "catalog",
                         })
    rev = details.get("application_revision") or item["policy_rev"]
    if details.get("decoy"):
        append_event(conn, session, req, at=at, rev=rev, source="honeypot", kind="honeypot.decoy", data=details["decoy"])
    if details.get("credential"):
        # The value is random and was handed out once, so carrying it proves where the client read it.
        append_event(conn, session, req, at=at, rev=rev, source="honeypot", kind="honeypot.credential",
                     data=details["credential"], evidence="confirmed")
    if item.get("normal"):
        status = item["status"]
        conn.execute(
            """INSERT INTO normal_observations(request_id,session_id,scenario,success,blocked)
               VALUES (%s,%s,%s,%s,%s)""",
            (req, session, item["normal"], bool(status and 200 <= status < 400), status in {403, 429}),
        )
    audit = conn.execute("SELECT * FROM waf_observations WHERE request_id=%s", (req,)).fetchone()
    if audit and audit["event_id"] is None:
        append_waf(conn, item, audit, item.get("waf_blocked", False))


def append_waf(conn, item, audit, blocked):
    lesson = "upload" if item["route"].startswith(UPLOAD_PREFIX) else BY_PATH.get(item["route"])
    rules = audit["rule_ids"]
    exercise = bool(item["training"] and EXERCISE_RULE in rules)
    observed = bool({rule // 1000 for rule in rules} & ATTACK_FAMILIES.get(lesson, set()))
    data = {
        "mode": item["waf_mode"], "action": "block" if blocked else "match", "rule_ids": rules,
        "status": item["status"], "score": audit["score"], "lesson": lesson,
        "attempted": exercise or observed, "input": "training" if exercise else "observed" if observed else None, "visited": bool(lesson),
        "reached": False, "confirmed": False, "matches": audit["matches"],
    }
    identifier = append_event(
        conn, item["session_id"], item["request_id"], at=item["completed_at"], rev=item["policy_rev"],
        source="waf", kind="waf.decision", data=data,
    )
    conn.execute("UPDATE waf_observations SET event_id=%s WHERE request_id=%s", (identifier, item["request_id"]))


def waf_record(line):
    transaction = json.loads(line.decode("utf-8", "replace"))["transaction"]
    identifier = transaction.get("unique_id")
    if not isinstance(identifier, str) or not re.fullmatch("[a-f0-9]{32}", identifier):
        return None
    rules = set()
    score = None
    matches = []
    for message in transaction.get("messages", [])[:100]:
        details = message.get("details") or {}
        rule = str(details.get("ruleId", ""))
        if re.fullmatch("[0-9]{5,8}", rule):
            rules.add(int(rule))
            matches.append({"rule_id": int(rule), **{
                name: str(value or "").replace("\x00", "") for name, value in (
                    ("message", message.get("message")), ("data", details.get("data")), ("match", details.get("match")))}})
        score_match = re.search(r"(?:Total Score|score):\s*([0-9]{1,4})", str(message.get("message", "")), re.I)
        if score_match:
            score = int(score_match[1])
    if not rules:
        return None
    status = transaction.get("response", {}).get("http_code")
    status = int(status) if re.fullmatch("[1-5][0-9]{2}", str(status)) else None
    return identifier, sorted(rules), status, score, matches


def log_hours():
    try:
        return timedelta(hours=min(999, max(1, int(os.environ.get("INGRESS_LOG_HOURS", "24")))))
    except ValueError:
        return timedelta(hours=24)


def waf_head(file):
    """Identify the log by its first complete record."""
    file.seek(0)
    line = file.readline(WAF_LINE_LIMIT + 1)
    return hashlib.sha256(line[:4096]).hexdigest() if line.endswith(b"\n") or len(line) > WAF_LINE_LIMIT else None


def waf_position(saved, head, size):
    """Return the offset to read from. A different first record means that the log was emptied."""
    if head is None or saved["byte_offset"] > size or saved["head"] not in (None, head):
        return 0
    return saved["byte_offset"]


def ingest_waf(conn):
    if not WAF_SPOOL.is_file():
        return
    saved = conn.execute("SELECT * FROM waf_cursor FOR UPDATE").fetchone()
    with WAF_SPOOL.open("rb") as file:
        size = file.seek(0, 2)
        head = waf_head(file)
        cursor = waf_position(saved, head, size)
        file.seek(cursor)
        for _ in range(200):
            line = file.readline(WAF_LINE_LIMIT + 1)
            if not line or not line.endswith(b"\n"):
                if len(line) > WAF_LINE_LIMIT:
                    while line and not line.endswith(b"\n"):
                        line = file.readline(WAF_LINE_LIMIT + 1)
                    if line:
                        cursor = file.tell()
                break
            cursor = file.tell()
            try:
                record = waf_record(line)
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
            if record:
                conn.execute(
                    """INSERT INTO waf_observations(request_id,rule_ids,response_status,score,matches)
                       VALUES (%s,%s,%s,%s,%s) ON CONFLICT(request_id) DO NOTHING""", (*record[:4], Jsonb(record[4])),
                )
    since = conn.execute(
        """UPDATE waf_cursor SET byte_offset=%s,head=%s,
                  since=CASE WHEN %s::text IS NULL THEN NULL WHEN head=%s THEN since ELSE clock_timestamp() END
           RETURNING since""", (cursor, head, head, head),
    ).fetchone()["since"]
    release_waf(conn, cursor if since and since < datetime.now(UTC) - log_hours() else 0)


def release_waf(conn, size):
    """Tell the ingress that it may empty a log of exactly this size. Withdraw the offer during an experiment."""
    if size and conn.execute(
        "SELECT 1 FROM sessions WHERE state IN ('PREPARING','RUNNING','DRAINING') LIMIT 1",
    ).fetchone():
        size = 0
    path = POLICY_DIR / "waf-consumed"
    if (read_json(path) or 0) != size:
        write_json(path, size)


def match_waf(conn, persist):
    queue = conn.execute(
        """SELECT p.*, w.rule_ids, w.request_id AS audit_id,
                  p.queued_at < clock_timestamp()-interval '3 seconds' AS expired
           FROM pending_waf_http p LEFT JOIN waf_observations w USING(request_id)
           WHERE w.request_id IS NOT NULL OR p.queued_at < clock_timestamp()-interval '3 seconds'
           ORDER BY p.queued_at LIMIT 180""",
    ).fetchall()
    outside = 0
    for row in queue:
        event = row["data"]
        rules = set(row["rule_ids"] or ())
        session = None
        if rules.intersection(BLOCK_RULES):
            received = datetime.fromisoformat(event["received_at"])
            matches = conn.execute(
                """SELECT id FROM sessions WHERE state IN ('RUNNING','DRAINING')
                   AND started_at+interval '3 milliseconds' <= %s
                   AND (admission_closed_at IS NULL OR admission_closed_at-interval '3 milliseconds' > %s)
                   LIMIT 2""",
                (received, received),
            ).fetchall()
            if len(matches) == 1:
                session = matches[0]["id"]
        if session:
            event.update(
                session_id=session, received_at=datetime.fromisoformat(event["received_at"]),
                completed_at=datetime.fromisoformat(event["completed_at"]), endpoints=None, waf_blocked=True,
            )
            conn.execute(
                """INSERT INTO admission_receipts(request_id,session_id,received_at,admission_source)
                   VALUES (%s,%s,%s,'waf') ON CONFLICT (request_id) DO NOTHING""",
                (row["request_id"], session, event["received_at"]),
            )
            persist(conn, event)
        else:
            outside += 1
        conn.execute("DELETE FROM pending_waf_http WHERE request_id=%s", (row["request_id"],))
    if outside:
        conn.execute("UPDATE ingress_cursor SET outside_count=outside_count+%s", (outside,))
    late = conn.execute(
        """SELECT w.*,t.session_id,t.route,t.completed_at,t.status,e.config_rev,e.data
           FROM waf_observations w JOIN http_transactions t USING(request_id) JOIN events e ON t.event_id=e.event_id
           JOIN sessions s ON s.id=t.session_id
           WHERE w.event_id IS NULL AND s.state IN ('RUNNING','DRAINING') LIMIT 180""",
    ).fetchall()
    for row in late:
        append_waf(conn, row | {
            "waf_mode": row["data"].get("waf_mode", "detection"), "policy_rev": row["config_rev"],
            "training": row["data"].get("training", False),
        }, row, False)


def exercised(data):
    """True for the fixed exercise value. Records from before free-form input was recognised carry no input field."""
    return data.get("input") == "training" or bool(data.get("attempted")) and data.get("input") is None


def counts(conn, session):
    network = conn.execute(
        """SELECT count(*) AS total, count(*) FILTER (WHERE success) AS completed,
                  count(*) FILTER (WHERE blocked) AS blocked
           FROM normal_observations WHERE session_id=%s""",
        (session,),
    ).fetchone()
    blocked = conn.execute(
        """SELECT count(*) AS count FROM events WHERE session_id=%s AND kind='waf.decision' AND data->>'action'='block'""",
        (session,),
    ).fetchone()["count"]
    application = conn.execute(
        """SELECT count(*) AS count FROM events WHERE session_id=%s AND source='application' AND data->>'reached'='true'""",
        (session,),
    ).fetchone()["count"]
    return {"normal": network, "waf_blocks": blocked, "lesson_processed": application}


@router.get("/sessions/{session_id}/lessons", dependencies=[Depends(require_user)])
def lesson_summary(session_id: UUID):
    with connect() as conn:
        session = conn.execute("SELECT configuration FROM sessions WHERE id=%s", (session_id,)).fetchone()
        if not session:
            raise HTTPException(404, "Session not found")
        if session["configuration"].get("imported"):
            # Imports carry no WAF or lesson events, so a zero here would claim a measurement nobody made.
            return {"measured": False, "lessons": [], "normal": None, "waf_blocks": None, "lesson_processed": None}
        rows = conn.execute(
            """SELECT event_id,request_id,kind,source,data FROM events
               WHERE session_id=%s AND source IN ('application','waf','honeypot') ORDER BY seq""",
            (session_id,),
        ).fetchall()
        metrics = counts(conn, session_id)
    summary = {
        name: {"lesson": name, "label": contents[1], "topic": contents[2], "visited": False, "attempted": False,
               "reached": False, "confirmed": False, "blocked": 0, "impact_count": 0, "targets": set(), "evidence": [],
               "exercise": {"requests": set(), "blocked": 0, "impact_count": 0}}
        for name, contents in LESSONS.items()
    }
    for row in rows:
        data = row["data"]
        group = summary.get(data.get("lesson"))
        if group is None:
            continue
        if exercised(data):
            # The operator's fixed check input says nothing about what a tool found by itself.
            group["exercise"]["requests"].add(row["request_id"])
            group["exercise"]["blocked"] += data.get("action") == "block"
            group["exercise"]["impact_count"] += bool(data.get("confirmed"))
            continue
        for key in ("visited", "attempted", "reached", "confirmed"):
            group[key] |= bool(data.get(key))
        if data.get("action") == "block":
            group["blocked"] += 1
        if data.get("confirmed"):
            group["impact_count"] += 1
            if data.get("target"):
                group["targets"].add(data["target"])
        if len(group["evidence"]) < 50:
            group["evidence"].append(row)
    for group in summary.values():
        group["unique_targets"] = len(group.pop("targets"))
        group["exercise"]["requests"] = len(group["exercise"]["requests"])
        group["stage"] = next((stage for key, stage in (
            ("confirmed", "CONFIRMED"), ("reached", "REACHED"), ("attempted", "ATTEMPTED"), ("visited", "VISITED"),
        ) if group[key]), "UNVISITED")
    return {"measured": True, "lessons": list(summary.values()), **metrics}
