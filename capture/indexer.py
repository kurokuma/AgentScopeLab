import csv
import ipaddress
import logging
import re
import sqlite3
import subprocess
import tempfile
import time
from bisect import bisect_left
from decimal import Decimal
from itertools import accumulate
from pathlib import Path
from uuid import UUID

from capture.config import INDEX, RAW, read_json, write_json
from capture.pcapng import frame_count

LOG = logging.getLogger(__name__)
IMPORTS = Path("/var/lib/lab-packet-imports")
SEGMENT = re.compile(r"capture_\d+_\d+\.pcapng")
MAX_FRAMES = 200_000
FIELDS = """
frame.number frame.time_epoch frame.len frame.cap_len tcp.stream ip.src ip.dst tcp.srcport tcp.dstport
tcp.flags.syn tcp.flags.ack tcp.flags.fin tcp.flags.reset tcp.len tcp.analysis.retransmission
tcp.analysis.fast_retransmission tcp.analysis.ack_rtt ip.ttl tcp.window_size_value tcp.options.mss_val
tcp.options.wscale.shift tcp.options.sack_perm tcp.options.timestamp.tsval tls.handshake.type
tls.record.version tls.handshake.version tls.handshake.extensions.supported_version tls.handshake.extensions_alpn_str
tls.handshake.ja3 tls.handshake.ja4 http.request.method http.response.code http.request_in http.response.line
http2.streamid
""".split()
REQUEST_TOKEN = re.compile(r"x-request-id:\s*([0-9a-f]{32})", re.I)
INDEX_SCHEMA = """
CREATE TABLE files (
    ordinal INTEGER PRIMARY KEY, filename TEXT NOT NULL, bytes INTEGER NOT NULL, frames INTEGER, availability TEXT NOT NULL
);
CREATE TABLE frames (
    number INTEGER PRIMARY KEY, file INTEGER NOT NULL, local_frame INTEGER NOT NULL, time_us INTEGER NOT NULL,
    wire_bytes INTEGER NOT NULL, captured_bytes INTEGER NOT NULL, stream INTEGER, source TEXT, destination TEXT,
    source_port INTEGER, destination_port INTEGER, syn INTEGER, ack INTEGER, fin INTEGER, reset INTEGER,
    payload_bytes INTEGER, retransmission INTEGER, rtt_us INTEGER, ttl INTEGER, tcp_window INTEGER,
    tls_seen INTEGER NOT NULL, tls_version TEXT, alpn TEXT, ja3 TEXT, ja4 TEXT, method TEXT,
    mss INTEGER, window_scale INTEGER, sack_permitted INTEGER, tcp_timestamps INTEGER, alpn_offered TEXT,
    http_status INTEGER, http_request_frame INTEGER, response_id TEXT, http2_streams TEXT
);
CREATE INDEX frames_by_stream ON frames (stream, number);
CREATE INDEX frames_by_time ON frames (time_us);
CREATE INDEX frames_by_http_id ON frames (response_id) WHERE response_id IS NOT NULL;
CREATE TABLE connections (
    stream INTEGER PRIMARY KEY, client TEXT, server TEXT, client_port INTEGER, server_port INTEGER,
    first_us INTEGER NOT NULL, last_us INTEGER NOT NULL, frames INTEGER NOT NULL, syn_seen INTEGER NOT NULL,
    fin_count INTEGER NOT NULL, reset_count INTEGER NOT NULL, retransmissions INTEGER NOT NULL,
    bytes_to_server INTEGER NOT NULL, bytes_to_client INTEGER NOT NULL, tls_seen INTEGER NOT NULL,
    ttl INTEGER, tcp_window INTEGER, rtt_us INTEGER, tls_version TEXT, alpn TEXT, ja3 TEXT, ja4 TEXT,
    mss INTEGER, window_scale INTEGER, sack_permitted INTEGER, tcp_timestamps INTEGER, alpn_offered TEXT
);
CREATE INDEX connections_by_tuple ON connections (client, server, client_port, server_port);
"""


def supported_fields():
    output = subprocess.check_output(["tshark", "-G", "fields"], text=True, encoding="utf-8", errors="replace", timeout=30)
    available = {parts[2] for row in output.splitlines() if (parts := row.split("\t"))[0] == "F" and len(parts) > 2}
    return [field for field in FIELDS if field in available]


def microseconds(value):
    return int(Decimal(value) * 1_000_000)


def number(value):
    return int(value) if re.fullmatch(r"[0-9]+", value) else None


def ip(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def safe_enum(value, pattern):
    return value if re.fullmatch(pattern, value) else None


def unpack(values, cumulative, ordinals):
    def get(field):
        return values.get(field, "")

    merged_frame = int(get("frame.number"))
    ordinal = bisect_left(cumulative, merged_frame)
    previous = cumulative[ordinal - 1] if ordinal else 0
    line_parts = get("http.response.line").split("|")
    tokens = [
        match[1].lower() for line in line_parts
        if (match := REQUEST_TOKEN.fullmatch(line.strip().removesuffix(r"\r\n").strip()))
    ]
    http_status = number(get("http.response.code"))
    request_frame = number(get("http.request_in"))
    token = tokens[0] if len(tokens) == 1 and http_status and request_frame else None
    flags = [int(get(f"tcp.flags.{name}") == "1") for name in ("syn", "ack", "fin", "reset")]
    tls = get("tls.record.version")
    hello_types = get("tls.handshake.type").split("|")
    negotiated = (get("tls.handshake.extensions.supported_version") or get("tls.handshake.version")) if "2" in hello_types else ""
    observed_alpn = get("tls.handshake.extensions_alpn_str")
    client_syn = get("tcp.flags.syn") == "1" and get("tcp.flags.ack") == "0"
    return (
        merged_frame, ordinals[ordinal], merged_frame - previous, microseconds(get("frame.time_epoch")),
        int(get("frame.len")), int(get("frame.cap_len")), number(get("tcp.stream")),
        ip(get("ip.src")), ip(get("ip.dst")), number(get("tcp.srcport")), number(get("tcp.dstport")),
        *flags, number(get("tcp.len")),
        int(bool(get("tcp.analysis.retransmission") or get("tcp.analysis.fast_retransmission"))),
        microseconds(get("tcp.analysis.ack_rtt").split("|", 1)[0]) if get("tcp.analysis.ack_rtt") else None,
        number(get("ip.ttl")), number(get("tcp.window_size_value")), int(bool(tls or get("tls.handshake.type"))),
        safe_enum(negotiated, r"0x030[0-4]"),
        safe_enum(observed_alpn, r"h2|http/1\.1|h3") if "2" in hello_types or "8" in hello_types else None,
        safe_enum(get("tls.handshake.ja3"), r"[0-9a-f]{32}"),
        safe_enum(get("tls.handshake.ja4"), r"[a-z0-9_]{1,64}"),
        safe_enum(get("http.request.method"), r"[A-Z]{2,16}"),
        number(get("tcp.options.mss_val")) if client_syn else None,
        number(get("tcp.options.wscale.shift")) if client_syn else None,
        int(bool(get("tcp.options.sack_perm"))) if client_syn else None,
        int(bool(get("tcp.options.timestamp.tsval"))) if client_syn else None,
        safe_enum(observed_alpn, r"(?:h2|http/1\.1|h3)(?:\|(?:h2|http/1\.1|h3))*") if "1" in hello_types else None,
        http_status, request_frame, token, safe_enum(get("http2.streamid"), r"[0-9|]{1,120}"),
    )


def aggregate(db):
    db.execute("""
        INSERT INTO connections
        WITH anchors AS (
            SELECT stream, min(number) AS number FROM frames
            WHERE stream IS NOT NULL AND (source_port IN (8080,8443) OR destination_port IN (8080,8443))
            GROUP BY stream
        ), endpoints AS (
            SELECT f.stream,
                   CASE WHEN f.destination_port IN (8080,8443) THEN f.source ELSE f.destination END client,
                   CASE WHEN f.destination_port IN (8080,8443) THEN f.destination ELSE f.source END server,
                   CASE WHEN f.destination_port IN (8080,8443) THEN f.source_port ELSE f.destination_port END client_port,
                   CASE WHEN f.destination_port IN (8080,8443) THEN f.destination_port ELSE f.source_port END server_port
            FROM anchors a JOIN frames f ON a.number = f.number
        )
        SELECT f.stream, e.client, e.server, e.client_port, e.server_port, min(time_us), max(time_us),
               count(*), max(CASE WHEN syn=1 AND ack=0 THEN 1 ELSE 0 END), sum(fin), sum(reset),
               sum(retransmission),
               sum(CASE WHEN destination=e.server AND destination_port=e.server_port THEN wire_bytes ELSE 0 END),
               sum(CASE WHEN source=e.server AND source_port=e.server_port THEN wire_bytes ELSE 0 END),
               max(tls_seen),
               min(CASE WHEN source=e.client AND source_port=e.client_port THEN ttl END),
               min(CASE WHEN source=e.client AND source_port=e.client_port AND syn=1 AND ack=0 THEN tcp_window END),
               min(rtt_us), max(tls_version), max(alpn), max(ja3), max(ja4), max(mss), max(window_scale),
               max(sack_permitted), max(tcp_timestamps), max(alpn_offered)
        FROM frames f JOIN endpoints e USING (stream) GROUP BY f.stream
    """)


def analyze(session, manifest, destination, fields):
    entries = manifest.get("files", [])
    if not entries or len(entries) > 1200:
        raise ValueError("no bounded file list")
    kept = []
    records = []
    for ordinal, entry in enumerate(entries, 1):
        filename = entry["name"]
        if not SEGMENT.fullmatch(filename):
            raise ValueError("invalid capture filename")
        source = session / filename
        try:
            if source.is_symlink() or not source.is_file() or source.stat().st_size != entry["bytes"]:
                raise ValueError("capture file changed")
            count = frame_count(source)
        except (OSError, ValueError):
            records.append((ordinal, filename, entry["bytes"], None, "unavailable"))
        else:
            records.append((ordinal, filename, entry["bytes"], count, "indexed"))
            kept.append((ordinal, source, count))
    if not kept:
        raise ValueError("no valid packet segments")
    ordinals, sources, counts_by_file = zip(*kept)
    cumulative = list(accumulate(counts_by_file))
    with tempfile.TemporaryDirectory() as work, sqlite3.connect(destination) as db:
        db.executescript(INDEX_SCHEMA)
        db.executemany("INSERT INTO files VALUES (?,?,?,?,?)", records)
        merged = Path(work) / "capture.pcapng"
        metadata = Path(work) / "fields.tsv"
        subprocess.run(
            ["mergecap", "-a", "-w", str(merged), *map(str, sources)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
        # No payload dump or name resolution. Port 8443 is explicitly decoded as TLS.
        with metadata.open("wb") as output:
            subprocess.run(
                ["tshark", "-n", "-2", "-r", str(merged), "-c", str(MAX_FRAMES), "-d", "tcp.port==8080,http",
                 "-d", "tcp.port==8443,tls", "-T", "fields", "-E", "quote=d", "-E", "aggregator=|",
                 *(argument for field in fields for argument in ("-e", field))],
                stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=65,
            )
        parsed = 0
        with metadata.open(encoding="utf-8", errors="replace", newline="") as rows:
            for row in csv.reader(rows, delimiter="\t"):
                if len(row) != len(fields):
                    raise ValueError("invalid decoder row")
                values = unpack(dict(zip(fields, row)), cumulative, ordinals)
                if values[0] != parsed + 1 or values[0] > cumulative[-1]:
                    raise ValueError("merged frame mapping disagrees with original files")
                db.execute("INSERT INTO frames VALUES (" + ",".join("?" * len(values)) + ")", values)
                parsed += 1
                if parsed == MAX_FRAMES:
                    break
        if parsed != min(cumulative[-1], MAX_FRAMES):
            raise ValueError("capture and decoder frame counts differ")
        aggregate(db)
        counts = db.execute("SELECT count(*), sum(captured_bytes < wire_bytes) FROM frames").fetchone()
        first, last = db.execute("SELECT min(time_us), max(time_us) FROM frames").fetchone()
    return {
        "frames": counts[0], "truncated_frames": counts[1] or 0, "indexed_limited": cumulative[-1] > MAX_FRAMES,
        "first_us": first, "last_us": last, "index_version": 1, "decoder_fields": fields,
        "excluded_file_ids": [record[0] for record in records if record[-1] == "unavailable"],
    }


def drop_index(session):
    for suffix in ("sqlite", "json"):
        (INDEX / f"{session}.{suffix}").unlink(missing_ok=True)


def main():
    fields = supported_fields()
    while True:
        for directory in RAW.iterdir():
            if not directory.is_dir():
                continue
            try:
                session = str(UUID(directory.name))
            except ValueError:
                continue
            manifest = read_json(directory / "status.json")
            outcome = INDEX / f"{session}.json"
            if manifest and manifest.get("state") == "deleted":
                drop_index(session)
            if not manifest or manifest.get("state") != "closed" or outcome.exists():
                continue
            partial = INDEX / f".{session}.sqlite"
            partial.unlink(missing_ok=True)
            try:
                summary = analyze(directory, manifest, partial, fields)
                partial.replace(INDEX / f"{session}.sqlite")
                write_json(outcome, {"state": "indexed", **summary})
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
                partial.unlink(missing_ok=True)
                LOG.warning("Packet index could not be created")
                write_json(outcome, {"state": "unavailable", "reason": "packet_decode_failed"})
        if IMPORTS.is_dir():
            for directory in IMPORTS.iterdir():
                request = read_json(directory / "request.json")
                if not request:
                    continue
                try:
                    identifier = str(UUID(directory.name))
                except ValueError:
                    continue
                if request.get("state") == "deleted":
                    drop_index(identifier)
                    continue
                outcome = INDEX / f"{identifier}.json"
                if outcome.exists():
                    continue
                temporary_index = INDEX / f".{identifier}.sqlite"
                temporary_index.unlink(missing_ok=True)
                try:
                    with tempfile.TemporaryDirectory() as temporary_dir:
                        folder = Path(temporary_dir)
                        filename = "capture_00001_20000101000000.pcapng"
                        source = directory / "source.pcap"
                        file = folder / filename
                        subprocess.run(["editcap","-F","pcapng",str(source),str(file)],check=True,timeout=25,
                                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                        converted = analyze(folder,{"files":[{"name":filename,"bytes":file.stat().st_size}]},temporary_index,fields)
                    temporary_index.replace(INDEX / f"{identifier}.sqlite")
                    write_json(outcome,{"state":"indexed",**converted})
                except (OSError,ValueError,sqlite3.Error,subprocess.SubprocessError):
                    temporary_index.unlink(missing_ok=True)
                    write_json(outcome,{"state":"unavailable","reason":"external_decode_failed"})
        time.sleep(0.35)


if __name__ == "__main__":
    main()
