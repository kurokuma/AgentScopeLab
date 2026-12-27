import csv
import hashlib
import io
import json
import zipfile

from fastapi.encoders import jsonable_encoder

from backend.clues import body_fields
from backend.formats import har, http_parquet, network_parquet

HTTP_COLUMNS = (
    "request_id", "event_id", "received_at", "completed_at", "method", "route", "protocol",
    "status", "upstream_status", "timed_ms", "request_wire_bytes", "response_body_bytes",
)
EXPORT_COLUMNS = (*HTTP_COLUMNS, "frame_confidence", "frame_reason", "packet_stream", "uri")
# Files of the specified layout that the standard ZIP never carries, and why.
OMITTED = {
    "configuration/config_history.jsonl": "stored_as:events/configuration.jsonl",
    "network/tls_fingerprints.jsonl": "stored_in:network/connections.parquet",
    "http/requests.jsonl": "stored_in:http/transactions.jsonl",
    "http/responses.jsonl": "stored_in:http/transactions.jsonl",
    "analytics/metrics.json": "not_computed_by_export",
    "analytics/request_diff.jsonl": "not_computed_by_export",
    "analytics/dependencies.json": "not_computed_by_export",
    "analytics/transitions.json": "not_computed_by_export",
    "analytics/behavior_clusters.json": "requires_multiple_sessions",
    "research/evaluation.json": "contains_truth_labels",
}


def json_bytes(value):
    return json.dumps(jsonable_encoder(value), ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def jsonl(rows):
    return b"".join(json_bytes(row) + b"\n" for row in rows)


def safe_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        return "'" + value
    return value


def csv_bytes(transactions):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=EXPORT_COLUMNS)
    writer.writeheader()
    for row in transactions:
        writer.writerow({key: safe_cell(row[key]) for key in EXPORT_COLUMNS})
    return output.getvalue().encode("utf-8")


def create_artifact(conn, job):
    session_id = job["session_id"]
    session = conn.execute(
        "SELECT id, parent_id, state, started_at, ended_at, seed, quality, configuration FROM sessions WHERE id = %s",
        (session_id,),
    ).fetchone()
    rows = conn.execute(
        f"""SELECT {', '.join('t.' + column for column in HTTP_COLUMNS)}, t.details,
                   COALESCE(l.confidence, 'unmatched') AS frame_confidence,
                   COALESCE(l.reason, %s) AS frame_reason, l.stream AS packet_stream,
                   COALESCE(l.frame_refs, '[]'::jsonb) AS frame_refs, e.server_port,
                   t.details->>'uri' AS uri, r.content_type, r.request_body, r.response_body
            FROM http_transactions t LEFT JOIN frame_links l USING (request_id)
                 LEFT JOIN raw_requests r USING (request_id) LEFT JOIN ingress_endpoints e USING (request_id)
            WHERE t.session_id = %s ORDER BY t.received_at, t.request_id LIMIT 100001""",
        (
            "capture_not_requested" if session["quality"].get("packet_capture", {}).get("state") == "not_requested"
            else "packet_index_unavailable",
            session_id,
        ),
    ).fetchall()
    if len(rows) > 100_000:
        raise ValueError("transaction_limit")
    rows = [body_fields(row) for row in rows]
    output_format = job["input"]["format"]
    if output_format == "jsonl":
        return "application/x-ndjson", jsonl(rows)
    if output_format == "csv":
        return "text/csv; charset=utf-8", csv_bytes(rows)
    if output_format == "har":
        return "application/json", json_bytes(har(rows))
    if output_format == "parquet":
        return "application/vnd.apache.parquet", http_parquet(rows)
    connections = network_parquet(session_id)
    packet_quality = session["quality"].get("packet_capture", {"state": "not_requested"})
    unavailable = {"raw_packet_files": "requires_explicit_extract"}
    omitted = dict(OMITTED)
    if connections is None:
        reason = packet_quality.get("index_reason") or packet_quality["state"]
        omitted["network/connections.parquet"] = omitted["network/tls_fingerprints.jsonl"] = reason
    initial = session["configuration"].get("initial_policy")
    if initial is None:
        omitted["configuration/initial_config.json"] = (
            "not_in_imported_data" if session["configuration"].get("imported") else "session_never_started"
        )
    files = {
        "manifest.json": json_bytes({
            "schema_version": 1, "session_id": session_id, "started_at": session["started_at"],
            "ended_at": session["ended_at"], "transactions": len(rows), "masking": "none",
            "missing": session["quality"], "filters": {},
            "unavailable": unavailable, "omitted": dict(sorted(omitted.items())),
        }),
        "metadata.json": json_bytes({key: value for key, value in session.items() if key != "configuration"}),
        "http/transactions.jsonl": jsonl(rows),
        "http/traffic.har": json_bytes(har(rows)),
        "http/traffic.parquet": http_parquet(rows),
        "network/capture_statistics.json": json_bytes(packet_quality),
        "network/frame_links.jsonl": jsonl([
            {key: row[key] for key in ("request_id", "frame_confidence", "frame_reason", "packet_stream", "frame_refs")}
            for row in rows
        ]),
        "research/timeline.csv": csv_bytes(rows),
        "research/quality.json": json_bytes(session["quality"]),
    }
    for source, filename in (
        ("waf", "waf"), ("application", "application"), ("database", "database"),
        ("honeypot", "honeypot"), ("configuration", "configuration"),
    ):
        event_rows = conn.execute(
            """SELECT seq,request_id,source,kind,observed_at,config_rev,evidence,data FROM events
               WHERE session_id=%s AND source=%s ORDER BY seq""",
            (session_id, source),
        ).fetchall()
        files[f"events/{filename}.jsonl"] = jsonl(event_rows)
    actual_normal = conn.execute(
        "SELECT request_id,scenario,success,blocked FROM normal_observations WHERE session_id=%s ORDER BY request_id",
        (session_id,),
    ).fetchall()
    files["events/normal_traffic.jsonl"] = jsonl(actual_normal)
    files["research/annotations.jsonl"] = jsonl(conn.execute(
        "SELECT event_id,begin_at,tags,comment,created_at FROM annotations WHERE session_id=%s ORDER BY created_at,id", (session_id,),
    ).fetchall())
    if initial is not None:
        files["configuration/initial_config.json"] = json_bytes({
            "policy": initial, "policy_rev": session["configuration"].get("initial_policy_rev"),
            "template_id": session["configuration"].get("template_id"), "seed": session["seed"],
        })
    if connections is not None:
        files["network/connections.parquet"] = connections
    files["checksums.sha256"] = "".join(
        f"{hashlib.sha256(content).hexdigest()}  {name}\n" for name, content in files.items()
    ).encode("utf-8")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(f"{session_id}/{name}", content)
    return "application/zip", output.getvalue()
