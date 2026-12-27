import io
import sqlite3
import struct
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from backend.packets import correlate
from capture import recorder
from capture.config import Capture, read_json, write_json
from capture.indexer import INDEX_SCHEMA, aggregate
from capture.pcapng import blocks, copy_frames, frame_count


def test_capture_scope_cannot_include_management_or_other_clients():
    capture = Capture(enabled=True, client="172.29.246.10", ports=[8080, 8443])
    capture.validate_scope("ingress_namespace", "172.29.246.10/32")
    assert "3000" not in capture.bpf()
    assert "src host 172.29.246.10" in capture.bpf()
    with pytest.raises(ValueError, match="ingress ACL"):
        capture.validate_scope("ingress_namespace", "172.29.246.20/32")
    with pytest.raises(ValueError, match="specific interface"):
        capture.validate_scope("linux_host", "172.29.246.10/32")
    with pytest.raises(ValidationError):
        Capture(enabled=True, client="172.29.246.10", ports=[3000])


def pcap_block(kind, content):
    size = 12 + len(content)
    assert size % 4 == 0
    return struct.pack("<II", kind, size) + content + struct.pack("<I", size)


def test_pcapng_subset_omits_secrets_blocks_and_preserves_exact_frames(tmp_path):
    source = tmp_path / "source.pcapng"
    section = pcap_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = pcap_block(1, struct.pack("<HHI", 1, 0, 65535))
    secret = pcap_block(0x0000000A, b"KEYS")
    frame1 = pcap_block(6, struct.pack("<IIIII", 0, 0, 4, 4, 4) + b"aaaa")
    frame2 = pcap_block(6, struct.pack("<IIIII", 0, 0, 8, 4, 4) + b"bbbb")
    source.write_bytes(section + interface + secret + frame1 + frame2)
    assert frame_count(source) == 2
    subset = io.BytesIO()
    copy_frames(source, subset, {2})
    assert subset.getvalue() == section + interface + frame2
    source.write_bytes(source.read_bytes()[:-1])
    with pytest.raises(ValueError, match="incomplete"):
        list(blocks(source))


def test_matching_across_split_files_and_never_exact_when_ambiguous():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(INDEX_SCHEMA)
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    evidence = {
        "client": "192.0.2.10", "server": "192.0.2.20", "client_port": 32000, "server_port": 8080,
        "received_at": epoch + timedelta(seconds=10), "completed_at": epoch + timedelta(seconds=11),
        "request_id": "a" * 32, "protocol": "HTTP/1.1", "method": "GET", "status": 200,
    }

    def frame(number, file, stream, ts, direction, *, method=None, response_id=None, request_frame=None, tls=0):
        source, destination = ("192.0.2.10", "192.0.2.20") if direction == "request" else ("192.0.2.20", "192.0.2.10")
        sport, dport = (32000, 8443 if tls else 8080) if direction == "request" else (8443 if tls else 8080, 32000)
        db.execute(
            """INSERT INTO frames (number,file,local_frame,time_us,wire_bytes,captured_bytes,stream,
                                   source,destination,source_port,destination_port,syn,ack,fin,reset,
                                   retransmission,tls_seen,method,http_status,http_request_frame,response_id)
               VALUES (?,?,1,?,60,60,?,?,?,?,?,0,1,0,0,0,?,?,?,?,?)""",
            (number, file, ts, stream, source, destination, sport, dport, tls, method,
             200 if response_id else None, request_frame, response_id),
        )

    frame(1, 1, 0, 10_000_000, "request", method="GET")
    frame(2, 2, 0, 11_000_000, "response", response_id="a" * 32, request_frame=1)
    frame(3, 2, 1, 10_000_000, "request", tls=1)
    aggregate(db)
    quality, _, stream, references = correlate(db, evidence)
    assert (quality, stream) == ("exact", 0)
    assert [(item["file_id"], item["frame"]) for item in references] == [(1, 1), (2, 1)]
    assert correlate(db, evidence | {"protocol": "HTTP/2.0"})[0] == "connection_only"
    assert correlate(db, evidence | {"server_port": 8443})[:2] == ("connection_only", "encrypted_payload")
    assert correlate(db, evidence | {"client_port": 32001})[0] == "unmatched"
    frame(4, 2, 0, 11_030_000, "response", response_id="a" * 32, request_frame=1)
    assert correlate(db, evidence)[0] == "candidate"
    frame(5, 2, 2, 11_040_000, "request", method="GET")
    db.execute("DELETE FROM connections")
    aggregate(db)
    assert correlate(db, evidence)[:2] == ("candidate", "multiple_connection_generations")


def test_retention_removes_only_expired_closed_capture(tmp_path, monkeypatch):
    monkeypatch.setattr(recorder, "RAW", tmp_path)
    monkeypatch.setattr(recorder.time, "time", lambda: 1000)
    for identifier, state, expires in (
        ("expired", "closed", 999), ("kept", "closed", 1001), ("active", "recording", None),
    ):
        directory = tmp_path / identifier
        directory.mkdir()
        (directory / "capture_00001_20261225100000.pcapng").write_bytes(b"fixture")
        write_json(directory / "status.json", {"state": state, "expires_unix": expires})
    recorder.prune_expired()
    assert read_json(tmp_path / "expired/status.json")["state"] == "expired"
    assert not list((tmp_path / "expired").glob("*.pcapng"))
    assert list((tmp_path / "kept").glob("*.pcapng"))
    assert list((tmp_path / "active").glob("*.pcapng"))


def test_insufficient_disk_does_not_start_capture_or_remove_other_files(tmp_path, monkeypatch):
    monkeypatch.setattr(recorder, "RAW", tmp_path)
    monkeypatch.setattr(recorder.shutil, "disk_usage", lambda _path: SimpleNamespace(free=0))
    monkeypatch.setattr(recorder.subprocess, "Popen", lambda *_, **__: pytest.fail("capture started on full disk"))
    prior = tmp_path / "old"
    prior.mkdir()
    recorded = prior / "capture_00001_20261225100000.pcapng"
    recorded.write_bytes(b"untouched")
    session = tmp_path / "new"
    session.mkdir()
    options = Capture(enabled=True, client="192.0.2.10")
    recorder.archive(session, tmp_path / "command.json", options, "ingress_namespace")
    assert read_json(session / "status.json")["reason"] == "insufficient_space"
    assert recorded.read_bytes() == b"untouched"
