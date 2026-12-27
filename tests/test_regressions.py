import hashlib
import io
import json
import time
import zipfile
from datetime import datetime
from uuid import uuid4

import pytest

from backend import collection
from backend.education import waf_record
from backend.evaluate import masked_exclusion
from backend.imports import MALFORMED, rows_of_log, rows_of_zip
from backend.sql_worker import execute


def access_log_line(path: bytes):
    item = {
        "request_id": "a" * 32, "session_id": str(uuid4()), "generation": "1", "observed_unix": "1790000000.250",
        "elapsed_seconds": "0.010", "request_bytes": 90, "response_body_bytes": 12, "status": "404",
        "upstream_status": "404", "method": "GET", "path": "PATH", "protocol": "HTTP/1.1",
    }
    return json.dumps(item).encode().replace(b"PATH", path) + b"\n"


def test_undecodable_path_is_kept():
    item = collection.parse_ingress(access_log_line(b"/\xff\xfe"))
    assert (item["route"], item["status"], item["method"]) == ("/\ufffd\ufffd", 404, "GET")
    assert collection.parse_ingress(access_log_line(b"/products"))["route"] == "/products"


def test_undecodable_waf_record_keeps_its_rules():
    record = {"transaction": {"unique_id": "b" * 32, "request": {"uri": "PATH"}, "response": {"http_code": 403},
                              "messages": [{"message": "x", "details": {"ruleId": "920100", "data": "found\x00 it", "match": "m"}}]}}
    line = json.dumps(record).encode().replace(b"PATH", b"/\xff\xfe")
    assert waf_record(line) == ("b" * 32, [920100], 403, None,
                                [{"rule_id": 920100, "message": "x", "data": "found it", "match": "m"}])


def archive_bytes():
    root = str(uuid4())
    row = {"received_at": "2026-12-26T05:30:00+00:00", "completed_at": "2026-12-26T05:30:01+00:00", "status": 200,
           "route": "/products", "method": "GET", "protocol": "HTTP/1.1", "timed_ms": 1000}
    files = {"manifest.json": b'{"schema_version":1}', "http/transactions.jsonl": json.dumps(row).encode() + b"\n"}
    files["checksums.sha256"] = "".join(
        f"{hashlib.sha256(content).hexdigest()}  {name}\n" for name, content in files.items()).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(f"{root}/{name}", content)
    return output.getvalue()


def test_every_damaged_archive_byte_is_a_known_rejection():
    good = archive_bytes()
    assert rows_of_zip(good)[0]["route"] == "/products"
    for position in range(len(good)):
        for value in (0x00, 0xff, good[position] ^ 1):
            damaged = bytearray(good)
            damaged[position] = value
            try:
                rows_of_zip(bytes(damaged))
            except MALFORMED:
                pass


def test_external_logs_tolerate_unexpected_field_types():
    raw = b"\n".join((
        b'{"event_type":"alert","alert":"text","timestamp":5,"proto":"tcp"}',
        b'{"event_type":["alert"],"alert":{"action":["blocked"]}}',
        b'{"event_type":"alert","alert":{"action":"blocked"},"timestamp":"2026-12-26T05:30:00+00:00"}',
    ))
    first, second, third = rows_of_log(raw, "suricata")
    assert first == (None, "alert", "TCP", None)
    assert second == (None, "unknown", None, None)
    assert third[0] is not None and third[3] == "blocked"
    assert rows_of_log(b'{"ts":1e400}', "zeek")[0][0] is None
    with pytest.raises(MALFORMED):
        rows_of_log(b"[" * 200_000, "zeek")


def test_sql_worker_loads_the_row_limit_within_the_time_limit():
    rows = [["s", str(n), "GET", "/products", 200 if n % 2 else None, n, "2026-12-26T05:30:00+00:00"] for n in range(20_000)]
    began = time.monotonic()
    result = json.loads(execute({"query": "SELECT count(*), count(status), max(duration_ms) FROM traffic", "rows": rows}))
    assert result["rows"] == [[20_000, 10_000, 19_999]]
    assert time.monotonic() - began < 6
    assert json.loads(execute({"query": "SELECT count(*) FROM traffic", "rows": []}))["rows"] == [[0]]


def test_exclusions_do_not_expose_truth_before_reveal():
    masked = masked_exclusion({"A:10": {"one": "mixed_session", "two": "no_observation"}})
    assert masked == {"A:10": {"one": "withheld_until_reveal", "two": "withheld_until_reveal"}}


def test_sql_worker_preserves_every_column():
    row = ["s", "r", "GET", "/a'\"\\日本", None, 7, "2026-12-26T05:30:00.142300+00:00", "other", "a" * 16, None, "sqli,xss", "curl", "/a?b='1", "curl/8"]
    result = json.loads(execute({"query": "SELECT * FROM traffic", "rows": [row]}))
    assert result["columns"] == ["session_id", "request_id", "method", "route", "status", "duration_ms", "received_at",
                                 "path_class", "path_ref", "query_ref", "input_classes", "agent_family", "uri", "user_agent"]
    assert result["rows"][0][:6] == row[:6]
    assert result["rows"][0][7:] == row[7:]
    assert datetime.fromisoformat(result["rows"][0][6]) == datetime.fromisoformat(row[6])
