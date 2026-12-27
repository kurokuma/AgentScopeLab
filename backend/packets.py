import collections
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta

from psycopg.types.json import Jsonb

from capture.config import CONTROL, INDEX, RAW, Capture, read_json, write_json

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
LEASE_SECONDS = 12
TIME_TOLERANCE_US = 1_000_000


def command_file(session_id):
    return CONTROL / f"{session_id}.json"


def recorder_ready():
    data = read_json(RAW / "recorder.json")
    return bool(data and time.time() - data["at"] < 8)


def prepare_capture(session_id, options):
    if not options.enabled:
        return {"state": "not_requested"}
    if not recorder_ready():
        return {"state": "unavailable", "reason": "recorder_unavailable"}
    path = command_file(session_id)
    write_json(path, {"action": "start", "until": time.time() + LEASE_SECONDS, "options": options.model_dump(mode="json")})
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        status = read_json(RAW / str(session_id) / "status.json")
        if status and status["state"] != "starting":
            return public_status(status)
        time.sleep(0.1)
    stop_capture(session_id)
    return {"state": "unavailable", "reason": "recorder_start_timeout"}


def stop_capture(session_id):
    path = command_file(session_id)
    current = read_json(path)
    if current and current.get("action") == "start":
        write_json(path, {"action": "stop"})


def renew_capture(conn):
    for row in conn.execute(
        "SELECT id FROM sessions WHERE state IN ('RUNNING', 'DRAINING') AND configuration->'capture'->>'enabled' = 'true'",
    ).fetchall():
        path = command_file(row["id"])
        state = read_json(path)
        if state and state.get("action") == "start" and state["until"] - time.time() < LEASE_SECONDS / 2:
            write_json(path, state | {"until": time.time() + LEASE_SECONDS})


def public_status(data):
    return {key: value for key, value in data.items() if key in {
        "state", "reason", "interface", "observation_point", "began_at", "ended_at", "clock",
        "clock_offset_us", "kernel_drops", "ring_overwritten", "expires_unix", "storage_limit_mib",
        "minimum_free_mib", "retention_hours", "free_at_open_mib",
    }}


def capture_state(session_id, config, current=None):
    if not config.get("enabled"):
        return {"state": "not_requested"}
    raw = read_json(RAW / str(session_id) / "status.json")
    indexed = read_json(INDEX / f"{session_id}.json")
    if config.get("external_capture"):
        return {"state": "indexed" if indexed and indexed["state"] == "indexed" else "unavailable" if indexed else "pending",
                "observation_point":"external_import", "index_state":indexed["state"] if indexed else None,
                **({key:indexed[key] for key in ("frames","truncated_frames","indexed_limited","first_us","last_us","index_version")
                    if key in indexed} if indexed else {})}
    if not raw:
        return (current or {}).get("packet_capture") or {"state": "pending"}
    data = public_status(raw)
    data["file_count"] = len(raw.get("files", []))
    data["bytes"] = sum(file["bytes"] for file in raw.get("files", []))
    if indexed:
        data.update({key: indexed[key] for key in (
            "frames", "truncated_frames", "indexed_limited", "first_us", "last_us", "index_version", "excluded_file_ids",
        ) if key in indexed})
        data["index_state"] = indexed["state"]
        if indexed.get("reason"):
            data["index_reason"] = indexed["reason"]
    return data


@contextmanager
def open_index(session_id):
    path = INDEX / f"{session_id}.sqlite"
    if not path.is_file():
        yield None
        return
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)) as database:
        database.row_factory = sqlite3.Row
        yield database


def datetime_us(value):
    return (value - EPOCH) // timedelta(microseconds=1)


def frame_ref(row, role):
    return {
        "file_id": row["file"], "frame": row["local_frame"], "merged_frame": row["number"],
        "at_us": row["time_us"], "role": role,
    }


def correlate(database, row, *, capture_server=None):
    if row["client"] is None:
        return "unmatched", "ingress_endpoint_unavailable", None, []
    client, server = str(row["client"]), capture_server or str(row["server"])
    peer = (client, server, row["client_port"], row["server_port"])
    received, completed = datetime_us(row["received_at"]), datetime_us(row["completed_at"])
    lower, upper = received - TIME_TOLERANCE_US, completed + TIME_TOLERANCE_US
    streams = database.execute(
        """SELECT stream, tls_seen FROM connections
           WHERE client=? AND server=? AND client_port=? AND server_port=?
             AND first_us <= ? AND last_us >= ? LIMIT 3""",
        (*peer, upper, lower),
    ).fetchall()
    if not streams:
        return "unmatched", "capture_tuple_or_window_missing", None, []
    if len(streams) != 1:
        return "candidate", "multiple_connection_generations", None, []
    stream, tls_seen = streams[0]
    if row["server_port"] == 8443 or tls_seen:
        frames = database.execute(
            """SELECT * FROM frames WHERE stream=? AND time_us BETWEEN ? AND ?
               ORDER BY abs(time_us - ?) LIMIT 8""",
            (stream, lower, upper, received),
        ).fetchall()
        return "connection_only", "encrypted_payload", stream, [frame_ref(frame, "connection") for frame in frames]
    if row["protocol"] != "HTTP/1.1" and row["protocol"] != "HTTP/1.0":
        frames = database.execute(
            "SELECT * FROM frames WHERE stream=? AND time_us BETWEEN ? AND ? ORDER BY number LIMIT 8",
            (stream, lower, upper),
        ).fetchall()
        return "connection_only", "multiplexed_or_unsupported_protocol", stream, [
            frame_ref(frame, "connection") for frame in frames
        ]
    responses = database.execute(
        """SELECT * FROM frames WHERE response_id=? AND stream=? AND source=? AND destination=?
           AND source_port=? AND destination_port=? AND time_us BETWEEN ? AND ? LIMIT 2""",
        (row["request_id"], stream, server, client, row["server_port"], row["client_port"], lower, upper),
    ).fetchall()
    if len(responses) == 1 and responses[0]["http_status"] == row["status"]:
        response = responses[0]
        request = database.execute(
            """SELECT * FROM frames WHERE number=? AND stream=? AND source=? AND destination=?
               AND source_port=? AND destination_port=? AND method=? AND time_us BETWEEN ? AND ?""",
            (response["http_request_frame"], stream, *peer, row["method"], lower, upper),
        ).fetchone()
        if request and request["number"] < response["number"]:
            return "exact", "ingress_response_id_and_http_pair", stream, [
                frame_ref(request, "request"), frame_ref(response, "response"),
            ]
    frames = database.execute(
        """SELECT * FROM frames WHERE stream=? AND source=? AND destination=? AND method=?
           AND time_us BETWEEN ? AND ? ORDER BY abs(time_us - ?) LIMIT 8""",
        (stream, client, server, row["method"], lower, upper, received),
    ).fetchall()
    return "candidate", "tuple_and_time_only", stream, [frame_ref(frame, "candidate") for frame in frames]


def conclude_capture(conn, session_id, config, state):
    if state.get("index_state") != "indexed":
        return state
    counts = collections.Counter({"exact": 0, "candidate": 0, "connection_only": 0, "unmatched": 0})
    result = []
    with open_index(session_id) as index:
        if index is None:
            return state | {"index_state": "unavailable", "index_reason": "index_missing"}
        rows = conn.execute(
            """SELECT t.request_id, t.received_at, t.completed_at, t.protocol, t.method, t.status,
                      a.client, a.server, a.client_port, a.server_port
               FROM http_transactions t LEFT JOIN ingress_endpoints a USING (request_id)
               WHERE t.session_id = %s""",
            (session_id,),
        )
        capture_server = config.get("server") if state.get("observation_point") == "linux_host" else None
        for row in rows:
            confidence, reason, stream, references = correlate(index, row, capture_server=capture_server)
            counts[confidence] += 1
            result.append((row["request_id"], confidence, reason, stream, Jsonb(references)))
    with conn.cursor() as cursor:
        cursor.executemany(
            """INSERT INTO frame_links (request_id, confidence, reason, stream, frame_refs)
               VALUES (%s, %s, %s, %s, %s) ON CONFLICT (request_id) DO NOTHING""",
            result,
        )
    return state | {"correlation": dict(counts)}


def capture_configuration(session):
    return session["configuration"].get("capture", {})
