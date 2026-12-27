import asyncio
import base64
import binascii
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from ipaddress import IPv4Address
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
import redis
from anyio import to_thread
from fastapi.encoders import jsonable_encoder
from psycopg.types.json import Jsonb

from backend.clues import attach_clues, purge_raw, stage_raw
from backend.db import connect
from backend.education import SCENARIOS, append_target, counts as education_counts, credential_trace, decoy_trace, ingest_waf, lesson_trace, match_waf
from backend.exports import HTTP_COLUMNS
from backend.lab_config import publish_normal_state
from backend.packets import capture_configuration, capture_state, conclude_capture, renew_capture, stop_capture
from backend.stream import open_stream, publish

LOGGER = logging.getLogger(__name__)
INGRESS_SPOOL = Path("/var/lib/lab-ingress")
ACCESS_NAME = re.compile(r"access(?:-\d{4}-\d{2}-\d{2}T\d{2})?\.jsonl")
LINE_LIMIT = 256 * 1024  # A path of 32 KiB whose every byte is escaped.
REQUEST_ID = re.compile(r"^[a-f0-9]{32}$")
CONNECTION_ID = re.compile(r"^[a-zA-Z0-9.-]{1,96}:[0-9]{1,16}:[0-9]{1,20}$")


def receive_snapshot(conn, session_id):
    counts = conn.execute(
        """SELECT count(*) AS admitted, count(t.request_id) AS saved,
                  count(t.request_id) FILTER (WHERE t.upstream_status IS NOT NULL) AS with_upstream
           FROM admission_receipts r LEFT JOIN http_transactions t USING (request_id)
           WHERE r.session_id = %s""",
        (session_id,),
    ).fetchone()
    return {
        **counts, "pending": counts["admitted"] - counts["saved"],
        "clock_precision": "ingress_ms",
        "internal_processed": None, "bodies": "collected",
    } | education_counts(conn, session_id)


def recover_interrupted():
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103802)")
        conn.execute("UPDATE lab_runtime SET active_session = NULL")
        rows = conn.execute(
            "SELECT id, configuration, quality FROM sessions WHERE state IN ('PREPARING', 'RUNNING', 'DRAINING') FOR UPDATE",
        ).fetchall()
        for row in rows:
            stop_capture(row["id"])
            packet = capture_state(row["id"], capture_configuration(row), row["quality"])
            quality = receive_snapshot(conn, row["id"]) | {"reason": "management_restart", "packet_capture": packet}
            conn.execute(
                """UPDATE sessions SET state='INCOMPLETE', ended_at=clock_timestamp(),
                          admission_closed_at=COALESCE(admission_closed_at,clock_timestamp()), quality=%s WHERE id=%s""",
                (Jsonb(quality), row["id"]),
            )
        conn.execute(
            """UPDATE jobs SET state = 'failed', error = 'management_restart', completed_at = clock_timestamp()
               WHERE kind = 'stop' AND state = 'queued'""",
        )


def status_code(value):
    return int(value) if isinstance(value, str) and re.fullmatch(r"[1-5][0-9]{2}", value) else None


def parse_trace(trace, upstream_status):
    if not trace:
        return {
            "availability": "not_observed", "upstream_status_recorded": upstream_status is not None,
        }
    if not isinstance(trace, str) or len(trace) > 5120:
        return {"availability": "invalid"}
    try:
        detail = json.loads(base64.b64decode(trace, altchars=b"-_", validate=True))
        if not isinstance(detail, dict) or detail["representation"] != "target_asgi":
            raise ValueError("unexpected representation")
        allowed = {"availability": "observed", "representation": "target_asgi"}
        if not isinstance(detail["query_present"], bool):
            raise ValueError("invalid flag")
        allowed["query_present"] = detail["query_present"]
        for key in ("application_begin_us", "application_to_response_us", "request_body_read"):
            value = detail[key]
            if value is not None and (type(value) is not int or not 0 <= value < 2**63):
                raise ValueError("invalid measurement")
            allowed[key] = value
        app_rev = detail.get("application_revision")
        if type(app_rev) is int and 0 < app_rev < 2**31:
            allowed["application_revision"] = app_rev
        lesson = lesson_trace(detail.get("lesson"))
        if lesson is not None:
            allowed["lesson"] = lesson
        for key, read in (("decoy", decoy_trace), ("credential", credential_trace)):
            if (value := read(detail.get(key))) is not None:
                allowed[key] = value
        return allowed
    except (ValueError, TypeError, KeyError, binascii.Error):
        return {"availability": "invalid"}


def parse_ingress(line: bytes):
    if len(line) > LINE_LIMIT:
        raise ValueError("line too large")
    # Nginx writes the client's undecodable path bytes as-is.
    item = json.loads(line.decode("utf-8", "replace"))
    if not isinstance(item, dict) or not REQUEST_ID.fullmatch(item["request_id"]):
        raise ValueError("invalid request ID")
    seconds = Decimal(item["observed_unix"])
    completed_at = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(seconds * 1_000_000))
    timed_ms = int(Decimal(item["elapsed_seconds"]) * 1000)
    request_size = item["request_bytes"]
    response_size = item["response_body_bytes"]
    if min(timed_ms, request_size, response_size) < 0:
        raise ValueError("invalid durations or sizes")
    upstream_status = status_code(item["upstream_status"])
    connection = item.get("connection_id", "")
    policy_rev = item.get("policy_rev", "")
    policy_rev = int(policy_rev) if isinstance(policy_rev, str) and re.fullmatch(r"[1-9][0-9]{0,8}", policy_rev) else 1
    mode = item.get("waf_mode")
    endpoints = None
    try:
        peer_port, server_port = int(item["peer_port"]), int(item["server_port"])
        if 1 <= peer_port <= 65535 and server_port in (8080, 8443):
            endpoints = (IPv4Address(item["peer"]), IPv4Address(item["server"]), peer_port, server_port)
    except (ValueError, KeyError, TypeError):
        pass
    return {
        "request_id": item["request_id"], "session_id": UUID(item["session_id"]) if item["session_id"] else None,
        "generation": int(item["generation"]) if item["generation"] else None,
        "policy_rev": policy_rev, "waf_mode": mode if mode in {"off","detection","blocking"} else "unknown",
        "normal": item.get("normal") if item.get("normal") in SCENARIOS else None,
        "training": item.get("training") == "1", "allowed": item.get("allowed") == "1",
        "response_reference": item.get("response_reference") if REQUEST_ID.fullmatch(item.get("response_reference","")) else None,
        "completed_at": completed_at, "received_at": completed_at - timedelta(milliseconds=timed_ms),
        "method": item["method"],
        "route": item["path"].replace("\x00", ""),
        "protocol": item["protocol"],
        "status": status_code(item["status"]), "upstream_status": upstream_status,
        "details": parse_trace(item.get("trace"), upstream_status),
        "connection_id": connection if CONNECTION_ID.fullmatch(connection) else None,
        "endpoints": endpoints,
        "request_wire_bytes": request_size, "response_body_bytes": response_size, "timed_ms": timed_ms,
    }


def persist_http(conn, item):
    accepted = conn.execute(
        """SELECT s.id FROM admission_receipts r JOIN sessions s ON s.id = r.session_id
           WHERE r.request_id = %s AND s.id = %s AND s.state IN ('RUNNING', 'DRAINING') FOR UPDATE OF s""",
        (item["request_id"], item["session_id"]),
    ).fetchone()
    if not accepted or conn.execute(
        "SELECT 1 FROM http_transactions WHERE request_id = %s", (item["request_id"],),
    ).fetchone():
        return
    attach_clues(conn, item)
    seq = conn.execute(
        "UPDATE sessions SET next_seq = next_seq + 1 WHERE id = %s RETURNING next_seq - 1 AS seq",
        (item["session_id"],),
    ).fetchone()["seq"]
    event_id = uuid4()
    item["event_id"] = event_id
    event_data = {key: item[key] for key in HTTP_COLUMNS if key not in {"request_id", "event_id"}}
    event_data["details"] = item["details"]
    event_data.update(waf_mode=item["waf_mode"], training=item["training"],
                      ingress_revision=item["policy_rev"], target_generation=item["generation"])
    app_revision = item["details"].get("application_revision")
    event_data["crossed_policy_boundary"] = app_revision != item["policy_rev"] if app_revision is not None else None
    conn.execute(
        """INSERT INTO events (event_id, schema_version, session_id, seq, observed_at,
                              source, kind, request_id, connection_id, config_rev, evidence, data)
           VALUES (%s, 1, %s, %s, %s, 'ingress', 'http.completed', %s, %s, %s, 'observed', %s)""",
        (event_id, item["session_id"], seq, item["completed_at"], item["request_id"], item["connection_id"],
         item["policy_rev"], Jsonb(jsonable_encoder(event_data))),
    )
    conn.execute("INSERT INTO event_outbox (event_id) VALUES (%s)", (event_id,))
    conn.execute(
        """INSERT INTO http_transactions (request_id, event_id, received_at, completed_at, method, route, protocol,
                                         status, upstream_status, timed_ms, request_wire_bytes, response_body_bytes,
                                         session_id, details)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (*(item[key] for key in HTTP_COLUMNS), item["session_id"], Jsonb(item["details"])),
    )
    if item["endpoints"]:
        conn.execute(
            "INSERT INTO ingress_endpoints (request_id, client, server, client_port, server_port) VALUES (%s,%s,%s,%s,%s)",
            (item["request_id"], *item["endpoints"]),
        )
    if item.get("response_reference") and item["response_reference"] != item["request_id"]:
        conn.execute("INSERT INTO response_references VALUES (%s,%s)", (item["request_id"],item["response_reference"]))
    append_target(conn, item)


def access_files(spool=INGRESS_SPOOL):
    """Oldest first. The unnamed file predates the hourly ones."""
    files = [path for path in spool.glob("access*.jsonl") if ACCESS_NAME.fullmatch(path.name)]
    return sorted(files, key=lambda path: (path.name != "access.jsonl", path.name))


def unread_files(conn):
    """Return each access log that grew, with its saved offset and its end at this moment."""
    files = access_files()
    offsets = {row["file"]: row["byte_offset"] for row in conn.execute("SELECT * FROM access_cursor FOR UPDATE").fetchall()}
    gone = set(offsets) - {path.name for path in files}
    if gone:
        conn.execute("DELETE FROM access_cursor WHERE file=ANY(%s)", (list(gone),))
    unread = []
    for path in files:
        start = offsets.get(path.name, 0)
        try:
            end = path.stat().st_size
        except FileNotFoundError:
            continue
        if end < start:
            LOGGER.error("Access log %s shrank; holding the saved offset", path.name)
        elif end > start:
            unread.append((path, start, end))
    return unread


def read_lines(path, start, end, limit):
    """Yield (offset after the line, line). An oversized record is skipped as a unit and yielded as None."""
    with path.open("rb") as spool:
        spool.seek(start)
        for _ in range(limit):
            if spool.tell() >= end:
                return
            line = spool.readline(LINE_LIMIT + 1)
            if line.endswith(b"\n"):
                yield spool.tell(), line
                continue
            if len(line) <= LINE_LIMIT:
                return  # The ingress is still writing this record.
            while line and not line.endswith(b"\n"):
                line = spool.readline(LINE_LIMIT + 1)
            if not line:
                return
            yield spool.tell(), None


def ingest_batch(conn, limit=150):
    if not INGRESS_SPOOL.is_dir():
        return 0
    outside = bad = processed = 0
    unread = unread_files(conn)
    if unread:
        stage_raw(conn)  # The values of every record before each `end` are on disk by now.
    for path, cursor, end in unread:
        try:
            for position, line in read_lines(path, cursor, end, limit - processed):
                cursor = position
                processed += 1
                try:
                    if line is None:
                        raise ValueError("record too long")
                    item = parse_ingress(line)
                except (ValueError, KeyError, OverflowError, TypeError, InvalidOperation):
                    bad += 1
                    continue
                if not item["session_id"]:
                    # The client hung up during the admission. The receipt still names the experiment.
                    receipt = conn.execute(
                        "SELECT session_id FROM admission_receipts WHERE request_id=%s", (item["request_id"],),
                    ).fetchone()
                    item["session_id"] = receipt and receipt["session_id"]
                if item["session_id"]:
                    persist_http(conn, item)
                elif item["status"] == 403 and item["waf_mode"] == "blocking" and item["allowed"] and not item["upstream_status"]:
                    conn.execute(
                        """INSERT INTO pending_waf_http(request_id,data) VALUES (%s,%s)
                           ON CONFLICT (request_id) DO NOTHING""",
                        (item["request_id"], Jsonb(jsonable_encoder(item | {"endpoints": None}))),
                    )
                else:
                    outside += 1
        except FileNotFoundError:
            continue  # Its retention ended between listing and opening.
        conn.execute(
            """INSERT INTO access_cursor VALUES (%s,%s)
               ON CONFLICT (file) DO UPDATE SET byte_offset=excluded.byte_offset""", (path.name, cursor),
        )
        if processed >= limit:
            break
    conn.execute(
        """UPDATE ingress_cursor SET bad_records = bad_records + %s,
                  outside_count = outside_count + %s, last_poll_at = clock_timestamp()""", (bad, outside),
    )
    return processed


def event_page(conn, session_id, after_seq, limit):
    return conn.execute(
        """SELECT schema_version, event_id, session_id, seq, observed_at, ingested_at, source, kind,
                  request_id, connection_id, trace_id, config_rev, evidence, evidence_event_ids, data
           FROM events WHERE session_id = %s AND seq > %s ORDER BY seq LIMIT %s""",
        (session_id, after_seq, limit),
    ).fetchall()


def finish_stops(conn):
    """Close the sessions whose stop was requested. A failure leaves its job queued for the next cycle."""
    for job in conn.execute(
        """SELECT * FROM jobs WHERE kind = 'stop' AND state = 'queued' ORDER BY created_at
           LIMIT 10 FOR UPDATE SKIP LOCKED""",
    ).fetchall():
        try:
            with conn.transaction():
                finish_stop(conn, job)
        except Exception:
            if conn.broken:
                raise
            LOGGER.exception("Stop job %s failed", job["id"])


def finish_stop(conn, job):
    age = datetime.now(UTC) - job["created_at"]
    if age < timedelta(seconds=1):
        return
    quality = receive_snapshot(conn, job["session_id"])
    if quality["pending"] and age < timedelta(seconds=30):
        return
    session = conn.execute("SELECT configuration, quality FROM sessions WHERE id = %s", (job["session_id"],)).fetchone()
    config = capture_configuration(session)
    stop_capture(job["session_id"])
    packet = capture_state(job["session_id"], config, session["quality"])
    awaiting = packet["state"] in ("recording", "starting", "pending") or (
        packet["state"] == "closed" and "index_state" not in packet
    )
    if awaiting and age < timedelta(seconds=100):
        return
    if awaiting:
        packet = packet | {"index_state": "unavailable", "index_reason": "packet_finalize_timeout"}
    quality["packet_capture"] = conclude_capture(conn, job["session_id"], config, packet)
    quality["http_quality"] = "attention" if quality["pending"] else "usable"
    quality["packet_quality"] = (
        "unavailable" if packet.get("index_state") != "indexed" else
        "attention" if packet.get("reason") or packet.get("kernel_drops") != 0
        or packet.get("ring_overwritten") or packet.get("indexed_limited") or packet.get("truncated_frames")
        or packet.get("excluded_file_ids")
        else "usable"
    )
    state = "INCOMPLETE" if quality["pending"] else "SEALED"
    if quality["pending"]:
        quality["reason"] = "drain_timeout"
    conn.execute(
        "UPDATE sessions SET state = %s, ended_at = clock_timestamp(), quality = %s WHERE id = %s",
        (state, Jsonb(quality), job["session_id"]),
    )
    conn.execute("UPDATE jobs SET state = 'succeeded', completed_at = clock_timestamp() WHERE id = %s", (job["id"],))


def cycle(stream):
    with connect() as conn:
        purge_raw(conn)
        ingest_waf(conn)
        processed = ingest_batch(conn)
        match_waf(conn, persist_http)
        renew_capture(conn)
        publish_normal_state(conn)
    with connect() as conn:
        finish_stops(conn)
    if stream is not None:
        try:
            publish(stream)
        except redis.RedisError:
            LOGGER.warning("Redis delivery failed; PostgreSQL outbox retained")
    return processed


async def collect_forever():
    stream = open_stream()
    while True:
        try:
            processed = await to_thread.run_sync(cycle, stream)
        except (psycopg.Error, OSError):
            LOGGER.warning("Collection cycle failed; retrying")
            await asyncio.sleep(1)
        except Exception:
            LOGGER.exception("Unexpected collection failure; retrying")
            await asyncio.sleep(1)
        else:
            if processed < 150:
                await asyncio.sleep(0.25)
