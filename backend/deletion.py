import logging
import shutil
from pathlib import Path
from uuid import UUID

import redis
from fastapi import APIRouter, HTTPException, Request

from backend.auth import audit, require_mutation, require_user
from backend.db import connect
from backend.packets import command_file
from backend.stream import open_stream
from capture.config import RAW, read_json, write_json
from lab_policy import Model

router = APIRouter(prefix="/api/v1")
LOGGER = logging.getLogger(__name__)
IMPORTS = Path("/var/lib/lab-packet-imports")
DELETABLE = {"DRAFT", "SEALED", "INCOMPLETE"}
EVALUATIONS = "SELECT id FROM jobs WHERE kind='evaluation' AND input->'session_ids' ? %(text)s"
ANALYSES = "SELECT id FROM analysis_runs WHERE parameters->'session_ids' ? %(text)s"


class Deletion(Model):
    confirm_id: UUID


def impact(conn, session_id):
    """Count what goes away. Evaluations and analyses hold the results of every session they compared."""
    return conn.execute(
        f"""SELECT s.state,
                   (SELECT count(*) FROM http_transactions WHERE session_id=s.id) AS transactions,
                   (SELECT count(*) FROM events WHERE session_id=s.id) AS events,
                   (SELECT count(*) FROM annotations WHERE session_id=s.id) AS annotations,
                   (SELECT count(*) FROM jobs WHERE session_id=s.id AND kind='export') AS exports,
                   (SELECT count(*) FROM ({EVALUATIONS}) e) AS evaluations,
                   (SELECT count(*) FROM ({ANALYSES}) a) AS analyses,
                   (SELECT count(*) FROM ground_truth.labels WHERE session_id=s.id) AS labels,
                   (SELECT count(*) FROM sessions c WHERE c.parent_id=s.id) AS repeats
            FROM sessions s WHERE s.id=%(id)s""", {"id": session_id, "text": str(session_id)},
    ).fetchone()


def ensure_deletable(conn, session_id, state):
    if state not in DELETABLE:
        raise HTTPException(409, "Stop the experiment before deleting it")
    if conn.execute(
        f"""SELECT 1 FROM jobs WHERE state IN ('queued','running')
            AND (session_id=%(id)s OR id IN ({EVALUATIONS})) LIMIT 1""", {"id": session_id, "text": str(session_id)},
    ).fetchone():
        raise HTTPException(409, "A job is still using this experiment")


def delete_rows(conn, session_id):
    names = {"id": session_id, "text": str(session_id)}
    # The trigger that keeps events append-only lets only this session's events go, only in this transaction.
    conn.execute("SELECT set_config('lab.deleting_session', %(text)s, true)", names)
    conn.execute("SELECT set_config('statement_timeout', '50s', true)")
    requests = "SELECT request_id FROM admission_receipts WHERE session_id=%(id)s"
    for statement in (
        f"DELETE FROM evaluation_runs WHERE id IN ({EVALUATIONS})",
        f"DELETE FROM jobs WHERE session_id=%(id)s OR id IN ({EVALUATIONS})",
        f"DELETE FROM analysis_runs WHERE id IN ({ANALYSES})",
        """UPDATE presentation SET session_id=NULL,cursor=0,paused=true,revision=revision+1
           WHERE session_id=%(id)s""",
        "UPDATE experiment_trials SET session_id=NULL,group_key=matrix_id::text WHERE session_id=%(id)s",
        "UPDATE policy_revisions SET session_id=NULL WHERE session_id=%(id)s",
        "UPDATE sessions SET parent_id=NULL WHERE parent_id=%(id)s",
        "DELETE FROM annotations WHERE session_id=%(id)s",
        "DELETE FROM imported_logs WHERE session_id=%(id)s",
        "DELETE FROM clue_keys WHERE session_id=%(id)s",
        "DELETE FROM raw_requests WHERE session_id=%(id)s",
        "DELETE FROM normal_observations WHERE session_id=%(id)s",
        f"DELETE FROM response_references WHERE request_id IN ({requests})",
        f"DELETE FROM frame_links WHERE request_id IN ({requests})",
        f"DELETE FROM ingress_endpoints WHERE request_id IN ({requests})",
        f"DELETE FROM waf_observations WHERE request_id IN ({requests})",
        "DELETE FROM http_transactions WHERE session_id=%(id)s",
        "DELETE FROM admission_receipts WHERE session_id=%(id)s",
        "DELETE FROM event_outbox o USING events e WHERE e.event_id=o.event_id AND e.session_id=%(id)s",
        "DELETE FROM events WHERE session_id=%(id)s",
        # Stored replies repeat the session, including the capture addresses.
        """DELETE FROM idempotent_operations WHERE right(operation,37)=':'||%(text)s OR result->>'id'=%(text)s
           OR result->>'parent_id'=%(text)s OR result#>>'{session,id}'=%(text)s""",
        "DELETE FROM sessions WHERE id=%(id)s",
    ):
        conn.execute(statement, names)


def delete_files(session_id):
    """Remove what this process owns and ask the recorder and the indexer to remove the rest."""
    folder = IMPORTS / str(session_id)
    if folder.is_dir():
        shutil.rmtree(folder)
        folder.mkdir(mode=0o750)
        write_json(folder / "request.json", {"state": "deleted"})
    if command_file(session_id).exists() or read_json(RAW / str(session_id) / "status.json"):
        write_json(command_file(session_id), {"action": "delete"})


def forget_stream(session_id):
    stream = open_stream()
    if stream is not None:
        with stream:
            stream.delete(f"lab:events:{session_id}")


@router.get("/sessions/{session_id}/deletion")
def preview(request: Request, session_id: UUID):
    if require_user(request)["role"] != "admin":
        raise HTTPException(403, "Administrator required")
    with connect() as conn:
        counts = impact(conn, session_id)
    if counts is None:
        raise HTTPException(404, "Session not found")
    return counts


@router.delete("/sessions/{session_id}")
def delete_session(request: Request, session_id: UUID, payload: Deletion):
    user = require_mutation(request, admin=True)
    if payload.confirm_id != session_id:
        raise HTTPException(422, "Confirm the experiment to delete")
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103802)")
        conn.execute("SELECT 1 FROM sessions WHERE id=%s FOR UPDATE", (session_id,))
        counts = impact(conn, session_id)
        if counts is None:
            raise HTTPException(404, "Session not found")
        ensure_deletable(conn, session_id, counts["state"])
        delete_rows(conn, session_id)
        audit(conn, user["username"], "session.delete", "ok", {"session_id": str(session_id), **counts})
        # Before the commit, so a failure here keeps the session and its deletion can be repeated.
        delete_files(session_id)
    try:
        forget_stream(session_id)
    except redis.RedisError:
        LOGGER.warning("Redis kept the event references of a deleted session")
    return {"deleted": session_id, **counts}
