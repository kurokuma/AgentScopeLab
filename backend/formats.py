import io
import json
from datetime import UTC
from urllib.parse import parse_qsl

import pyarrow as pa
import pyarrow.parquet as pq

from backend.network import CONNECTION_PUBLIC
from backend.packets import open_index

HTTP_SCHEMA = pa.schema([
    ("request_id", pa.string()), ("event_id", pa.string()),
    ("received_at", pa.timestamp("us", tz="UTC")), ("completed_at", pa.timestamp("us", tz="UTC")),
    ("method", pa.string()), ("route", pa.string()), ("protocol", pa.string()),
    ("status", pa.int16()), ("upstream_status", pa.int16()), ("timed_ms", pa.int64()),
    ("request_wire_bytes", pa.int64()), ("response_body_bytes", pa.int64()),
    ("frame_confidence", pa.string()), ("frame_reason", pa.string()), ("packet_stream", pa.int64()),
    ("frame_refs_json", pa.string()), ("details_json", pa.string()), ("uri", pa.string()), ("content_type", pa.string()),
    ("request_body", pa.string()), ("request_body_encoding", pa.string()),
    ("response_body", pa.string()), ("response_body_encoding", pa.string()),
])
NETWORK_INTS = frozenset(
    "stream client_port server_port first_us last_us frames syn_seen fin_count reset_count retransmissions "
    "bytes_to_server bytes_to_client tls_seen ttl tcp_window rtt_us mss window_scale sack_permitted tcp_timestamps".split(),
)
NETWORK_SCHEMA = pa.schema([
    (field.strip(), pa.int64() if field.strip() in NETWORK_INTS else pa.string())
    for field in CONNECTION_PUBLIC.split(",")
])


def parquet_bytes(rows, schema):
    output = io.BytesIO()
    table = pa.Table.from_pylist(rows, schema=schema)
    pq.write_table(table, output, compression="zstd")
    return output.getvalue()


def http_parquet(rows):
    return parquet_bytes([
        row | {
            "event_id": str(row["event_id"]), "frame_refs_json": json.dumps(row["frame_refs"]),
            "details_json": json.dumps(row["details"], ensure_ascii=False),
        }
        for row in rows
    ], HTTP_SCHEMA)


def network_parquet(session_id):
    with open_index(session_id) as db:
        if db is None:
            return None
        rows = [dict(row) for row in db.execute(f"SELECT {CONNECTION_PUBLIC} FROM connections ORDER BY stream")]
    return parquet_bytes(rows, NETWORK_SCHEMA)


def har_headers(details, name):
    return [{"name": key, "value": value if value is not None else ""} for key, value in details.get(name) or []]


def header(details, group, wanted):
    return next((value for name, value in details.get(group) or [] if name.lower() == wanted and value is not None), "")


def har_cookies(text):
    return [{"name": name.strip(), "value": value} for name, separator, value in
            (part.partition("=") for part in text.split(";")) if separator]


def har_body(row, name, media):
    text, encoding = row[name], row[f"{name}_encoding"]
    return {"mimeType": media} | ({} if text is None else {"text": text}) | ({"encoding": "base64"} if encoding == "base64" else {})


def har(rows):
    entries = []
    for row in rows:
        details, uri = row["details"], row["uri"] or row["route"]
        host = header(details, "request_headers", "host") or "unknown.invalid"
        scheme = "https" if row["server_port"] == 8443 or host.endswith(":8443") else "http"
        request = {
            "method": row["method"], "url": f"{scheme}://{host}{uri}", "httpVersion": row["protocol"],
            "cookies": har_cookies(header(details, "request_headers", "cookie")), "headers": har_headers(details, "request_headers"),
            "queryString": [{"name": name, "value": value} for name, value in parse_qsl(uri.partition("?")[2], keep_blank_values=True)],
            "headersSize": -1, "bodySize": -1,
        }
        if row["request_body"] is not None:
            request["postData"] = har_body(row, "request_body", row["content_type"] or "")
        entries.append({
            "startedDateTime": row["received_at"].astimezone(UTC).isoformat(timespec="microseconds"),
            "time": row["timed_ms"],
            "request": request,
            "response": {
                "status": row["status"] or 0, "statusText": "", "httpVersion": row["protocol"],
                "headers": har_headers(details, "response_headers"), "cookies": [],
                "redirectURL": header(details, "response_headers", "location"),
                "content": {"size": row["response_body_bytes"]} | har_body(
                    row, "response_body", header(details, "response_headers", "content-type")),
                "headersSize": -1, "bodySize": row["response_body_bytes"],
            },
            "cache": {}, "timings": {"blocked": -1, "dns": -1, "connect": -1, "send": -1, "wait": -1, "receive": -1, "ssl": -1},
            "_timingsUnavailable": True, "_clues": details.get("clues"),
            "_requestId": row["request_id"], "_packetConfidence": row["frame_confidence"],
            "_packetReason": row["frame_reason"], "_packetFrames": row["frame_refs"],
        })
    return {"log": {"version": "1.2", "creator": {"name": "AgentScope Lab", "version": "0.3.0"}, "entries": entries}}
