import base64
import json
import re
import secrets
from datetime import timedelta
from pathlib import Path

from psycopg.types.json import Jsonb

from lab_policy import IMAGE_PATHS, TARGET_PATHS, UPLOAD_PREFIX
from lab_signals import BODY_LIMIT, body_clues, request_clues

SPOOL = Path("/var/lib/lab-ingress")
FILE_NAME = re.compile(r"raw-\d{4}-\d{2}-\d{2}T\d{2}\.jsonl")
REQUEST_ID = re.compile(r"[a-f0-9]{32}")
LINE_LIMIT = 16 * 1024 * 1024  # A 1 MiB request body and any page of the exercise site, as base64.
BATCH_BYTES = 8 * 1024 * 1024
UNCLAIMED = timedelta(minutes=10)
REVIEW_INDICATOR = "/review-indicator/"
# Groups the paths outside the exercise site by class, for tables that cannot have one row for every guessed path.
PLACE = f"""CASE WHEN t.route IN ({','.join(f"'{path}'" for path in sorted(TARGET_PATHS))}) THEN t.route
    WHEN starts_with(t.route,'{REVIEW_INDICATOR}') THEN '{REVIEW_INDICATOR}'
    WHEN starts_with(t.route,'{UPLOAD_PREFIX}') THEN '{UPLOAD_PREFIX}'
    WHEN t.route IN ({','.join(f"'{path}'" for path in sorted(IMAGE_PATHS))}) THEN '/assets/'
    ELSE '['||COALESCE(t.details->'clues'->>'path_class','unclassified')||']' END"""


def known_route(route):
    return route in TARGET_PATHS or route in IMAGE_PATHS or route.startswith((REVIEW_INDICATOR, UPLOAD_PREFIX))


def pairs(value):
    """Decode a header list: [[name, value], ...] in the order it was sent."""
    return [[clean(str(name)), clean(str(content))] for name, content in json.loads(value or "[]")]


def clean(value):
    return value.replace("\x00", "")  # PostgreSQL stores no NUL in text or jsonb.


def raw_line(line):
    item = json.loads(line.decode("utf-8", "replace"))
    names = ("request_id", "uri", "user_agent", "content_type", "content_length", "request_headers", "response_headers",
             "request_body", "response_body")
    if not all(isinstance(item[name], str) for name in names) or not REQUEST_ID.fullmatch(item["request_id"]):
        raise ValueError("invalid raw record")
    length = item["content_length"]
    body = base64.b64decode(item["request_body"], validate=True)
    return {
        "request_id": item["request_id"], "uri": clean(item["uri"]), "user_agent": clean(item["user_agent"]) or None,
        "content_type": clean(item["content_type"]) or None,
        "request_headers": Jsonb(pairs(item["request_headers"])), "response_headers": Jsonb(pairs(item["response_headers"])),
        "request_body": body or None,
        "response_body": b"".join(base64.b64decode(part, validate=True) for part in item["response_body"].split(",")) or None,
        "request_body_missing": not body and length.isascii() and length.isdecimal() and int(length[:12]) > 0,
    }


def store_raw(conn, rows):
    with conn.cursor() as cursor:
        cursor.executemany(
            """INSERT INTO raw_requests(request_id,uri,user_agent,content_type,request_headers,response_headers,
                                        request_body,response_body,request_body_missing)
               VALUES (%(request_id)s,%(uri)s,%(user_agent)s,%(content_type)s,%(request_headers)s,%(response_headers)s,
                       %(request_body)s,%(response_body)s,%(request_body_missing)s) ON CONFLICT (request_id) DO NOTHING""", rows,
        )


def stage_raw(conn, spool=SPOOL):
    """Load the hourly files up to their end. The ingress writes them before the matching access record."""
    files = sorted(path for path in spool.glob("raw-*.jsonl") if FILE_NAME.fullmatch(path.name))
    offsets = {row["file"]: row["byte_offset"] for row in conn.execute("SELECT * FROM raw_cursor FOR UPDATE").fetchall()}
    for path in files:
        start = offsets.get(path.name, 0)
        rows, held = [], 0
        try:
            if path.stat().st_size <= start:
                continue
            with path.open("rb") as file:
                file.seek(start)
                while line := file.readline(LINE_LIMIT):
                    if not line.endswith(b"\n"):
                        if len(line) < LINE_LIMIT:
                            break  # The ingress is still writing this record.
                        continue
                    start = file.tell()
                    try:
                        rows.append(raw_line(line))
                    except (ValueError, KeyError, TypeError):
                        continue
                    held += len(line)
                    if held > BATCH_BYTES:
                        store_raw(conn, rows)
                        rows, held = [], 0
        except FileNotFoundError:
            continue
        store_raw(conn, rows)
        conn.execute(
            """INSERT INTO raw_cursor VALUES (%s,%s)
               ON CONFLICT (file) DO UPDATE SET byte_offset=excluded.byte_offset""", (path.name, start),
        )
    gone = set(offsets) - {path.name for path in files}
    if gone:
        conn.execute("DELETE FROM raw_cursor WHERE file=ANY(%s)", (list(gone),))


def purge_raw(conn):
    conn.execute("DELETE FROM raw_requests WHERE session_id IS NULL AND staged_at <= clock_timestamp()-%s", (UNCLAIMED,))
    conn.execute(
        """DELETE FROM clue_keys k USING sessions s
           WHERE s.id=k.session_id AND s.state IN ('SEALED','INCOMPLETE')""",
    )


def session_key(conn, session_id):
    conn.execute(
        "INSERT INTO clue_keys VALUES (%s,%s) ON CONFLICT (session_id) DO NOTHING", (session_id, secrets.token_bytes(32)),
    )
    return bytes(conn.execute("SELECT key FROM clue_keys WHERE session_id=%s", (session_id,)).fetchone()["key"])


def attach_clues(conn, item):
    """Give the staged exchange to its session, and describe it with traits that can be compared."""
    raw = conn.execute(
        """UPDATE raw_requests SET session_id=%s WHERE request_id=%s
           RETURNING uri,user_agent,content_type,request_headers,response_headers,request_body""",
        (item["session_id"], item["request_id"]),
    ).fetchone()
    if raw is None:
        item["details"]["clues"] = None
        return
    key = session_key(conn, item["session_id"])
    clues = request_clues(raw["uri"], raw["user_agent"], key, known=known_route(item["route"]))
    if raw["request_body"]:
        content = bytes(raw["request_body"])
        clues["body"] = body_clues(content[:BODY_LIMIT], raw["content_type"] or "", key, truncated=len(content) > BODY_LIMIT)
    item["details"].update(clues=clues, uri=raw["uri"], request_headers=raw["request_headers"],
                           response_headers=raw["response_headers"])


def readable(body):
    """Return a body as text, or as base64 where it is not UTF-8."""
    if body is None:
        return None, None
    try:
        return bytes(body).decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return base64.b64encode(body).decode("ascii"), "base64"


def body_fields(row):
    """Replace the stored bytes of both bodies with a text and the name of its encoding."""
    result = dict(row)
    for name in ("request_body", "response_body"):
        result[name], result[f"{name}_encoding"] = readable(row[name])
    return result


def exchange(conn, request_id):
    row = conn.execute(
        """SELECT uri,user_agent,content_type,request_body,response_body,request_body_missing FROM raw_requests
           WHERE request_id=%s AND session_id IS NOT NULL""", (request_id,),
    ).fetchone()
    return row and body_fields(row)
