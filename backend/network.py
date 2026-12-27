import json
import re
import sqlite3
import tempfile
import time
import zipfile
from collections import defaultdict
from functools import partial
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import AwareDatetime, BaseModel, Field, model_validator
from starlette.background import BackgroundTask

from backend.auth import audit, require_mutation, require_user
from backend.db import connect
from backend.packets import capture_state, datetime_us, open_index
from capture.config import MIB, RAW
from capture.pcapng import copy_frames

router = APIRouter(prefix="/api/v1")
SEGMENT = re.compile(r"capture_\d+_\d+\.pcapng")
CLOSE_STATES = {"SEALED", "INCOMPLETE"}
CONNECTION_PUBLIC = """stream, client, server, client_port, server_port, first_us, last_us, frames, syn_seen, fin_count,
                       reset_count, retransmissions, bytes_to_server, bytes_to_client, tls_seen,
                       ttl, tcp_window, rtt_us, tls_version, alpn, ja3, ja4, mss, window_scale, sack_permitted,
                       tcp_timestamps, alpn_offered"""
FRAME_PUBLIC = """number, file AS file_id, local_frame AS frame, time_us, wire_bytes, captured_bytes, stream,
                  source, destination, source_port, destination_port, syn, ack, fin, reset, payload_bytes, retransmission,
                  rtt_us, ttl, tcp_window, tls_seen, tls_version, alpn, http_status, method, http2_streams"""


class Extract(BaseModel):
    mode: Literal["request", "stream", "range", "around_request"]
    confirm_raw: Literal[True]
    request_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")
    stream: int | None = Field(default=None, ge=0)
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None

    @model_validator(mode="after")
    def required_selector(self):
        if self.mode in {"request", "around_request"} and self.request_id is None:
            raise ValueError("request selector required")
        if self.mode == "stream" and self.stream is None:
            raise ValueError("stream selector required")
        if self.mode == "range" and (self.start is None or self.end is None or self.end < self.start):
            raise ValueError("valid time range required")
        return self


def experiment(conn, session_id):
    row = conn.execute("SELECT state, configuration, quality FROM sessions WHERE id = %s", (session_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Session not found")
    return row


@router.get("/sessions/{session_id}/network", dependencies=[Depends(require_user)])
def network(session_id: UUID, offset: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=250)] = 100):
    with connect() as conn:
        session = experiment(conn, session_id)
        status = capture_state(session_id, session["configuration"].get("capture", {}), session["quality"])
        persisted = session["quality"].get("packet_capture", {})
        if persisted.get("correlation") is not None:
            status["correlation"] = persisted["correlation"]
        status["quality"] = session["quality"].get("packet_quality")
    with open_index(session_id) as index:
        if index is None:
            return {"capture": status, "total_connections": None, "connections": [], "files": []}
        return {
            "capture": status,
            "connections": [
                dict(row) for row in index.execute(
                    f"SELECT {CONNECTION_PUBLIC} FROM connections ORDER BY stream LIMIT ? OFFSET ?", (limit, offset),
                )
            ],
            "total_connections": index.execute("SELECT count(*) FROM connections").fetchone()[0],
            "files": [dict(row) for row in index.execute("SELECT * FROM files ORDER BY ordinal")],
        }


@router.get("/sessions/{session_id}/network/frames", dependencies=[Depends(require_user)])
def frames(session_id: UUID, stream: Annotated[int | None, Query(ge=0)] = None,
           after: Annotated[int, Query(ge=0)] = 0, limit: Annotated[int, Query(ge=1, le=500)] = 100):
    with connect() as conn:
        experiment(conn, session_id)
    with open_index(session_id) as index:
        if index is None:
            return {"frames": [], "indexed": False}
        query = f"SELECT {FRAME_PUBLIC} FROM frames WHERE number > ?"
        if stream is not None:
            rows = index.execute(query + " AND stream=? ORDER BY number LIMIT ?", (after, stream, limit))
        else:
            rows = index.execute(query + " ORDER BY number LIMIT ?", (after, limit))
        return {"frames": [dict(row) for row in rows], "indexed": True}


@router.get("/sessions/{session_id}/network/files/{file_id}/frames/{frame}", dependencies=[Depends(require_user)])
def frame_details(session_id: UUID, file_id: int, frame: int):
    with connect() as conn:
        experiment(conn, session_id)
    with open_index(session_id) as index:
        row = index.execute(
            f"SELECT {FRAME_PUBLIC} FROM frames WHERE file=? AND local_frame=?", (file_id, frame),
        ).fetchone() if index else None
        if row is None:
            raise HTTPException(404, "Frame not indexed")
        return dict(row)


def extraction_rows(index, selector, link):
    columns = "file, local_frame, captured_bytes"
    if selector.mode == "request":
        references = link.get("frame_refs") or []
        if not references:
            return []
        parameters = [ref["merged_frame"] for ref in references]
        slots = ",".join("?" for _ in parameters)
        return index.execute(f"SELECT {columns} FROM frames WHERE number IN ({slots}) ORDER BY number", parameters)
    if selector.mode == "stream":
        return index.execute(f"SELECT {columns} FROM frames WHERE stream=? ORDER BY number", (selector.stream,))
    if selector.mode == "around_request":
        selected = datetime_us(link["received_at"])
        earliest, latest = selected - 30_000_000, selected + 30_000_000
    else:
        earliest, latest = datetime_us(selector.start), datetime_us(selector.end)
    return index.execute(f"SELECT {columns} FROM frames WHERE time_us BETWEEN ? AND ? ORDER BY number", (earliest, latest))


def write_extraction(archive, index, session_id, numbers, stream):
    manifest = {"session_id": str(session_id), "files": [], "contains_raw_packets": True, "mode": stream}
    for ordinal, local_frames in numbers.items():
        file = index.execute("SELECT filename FROM files WHERE ordinal=?", (ordinal,)).fetchone()
        if not file or not SEGMENT.fullmatch(file["filename"]):
            raise ValueError("unavailable original")
        source = RAW / str(session_id) / file["filename"]
        if source.is_symlink():
            raise ValueError("invalid original")
        filename = f"selected-{ordinal:04}.pcapng"
        with archive.open(filename, "w") as output:
            copy_frames(source, output, set(local_frames))
        manifest["files"].append({
            "file_id": ordinal, "source_name": file["filename"], "output_name": filename,
            "original_frames": local_frames, "output_frames": list(range(1, len(local_frames) + 1)),
        })
    archive.writestr("frame-map.json", json.dumps(manifest, separators=(",", ":")))


@router.post("/sessions/{session_id}/network/extract")
def extract(session_id: UUID, selector: Extract, request: Request):
    actor = require_mutation(request, admin=True)
    with connect() as conn:
        session = experiment(conn, session_id)
        status = capture_state(session_id, session["configuration"].get("capture", {}), session["quality"])
        if session["state"] not in CLOSE_STATES or status.get("state") != "closed":
            raise HTTPException(409, "Raw capture unavailable")
        if status.get("expires_unix") and status["expires_unix"] <= time.time():
            raise HTTPException(410, "Raw capture expired")
        link = {}
        if selector.request_id:
            link = conn.execute(
                """SELECT t.received_at, f.frame_refs FROM http_transactions t LEFT JOIN frame_links f USING (request_id)
                   WHERE t.request_id=%s AND t.session_id=%s""",
                (selector.request_id, session_id),
            ).fetchone()
            if link is None:
                raise HTTPException(404, "Request not found in session")

    binary = tempfile.SpooledTemporaryFile(max_size=8 * MIB)
    try:
        with open_index(session_id) as index:
            if index is None:
                raise HTTPException(409, "Packet index unavailable")
            numbers = defaultdict(list)
            size = 0
            for row in extraction_rows(index, selector, link):
                size += row["captured_bytes"] + 64
                if size > 64 * MIB:
                    raise HTTPException(413, "Select a smaller range")
                numbers[row["file"]].append(row["local_frame"])
            if not numbers:
                raise HTTPException(404, "No selected frames")
            with zipfile.ZipFile(binary, "w", compression=zipfile.ZIP_STORED) as archive:
                write_extraction(archive, index, session_id, numbers, selector.mode)
        with connect() as conn:
            audit(conn, actor["username"], "capture.extract", "ok", {
                "session_id": str(session_id), "selector": selector.mode,
                "frame_count": sum(map(len, numbers.values())),
            })
        binary.seek(0)
    except (OSError, ValueError, sqlite3.Error) as error:
        binary.close()
        raise HTTPException(410, "Original capture unavailable") from error
    except BaseException:
        binary.close()
        raise
    return StreamingResponse(
        iter(partial(binary.read, 256 * 1024), b""), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{session_id}-selected-pcapng.zip"'},
        background=BackgroundTask(binary.close),
    )
