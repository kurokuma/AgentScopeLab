"""Run exports and evaluations outside the collecting process. Compose starts exactly one worker."""
import logging
import time

import psycopg

from backend.db import connect
from backend.evaluate import run_evaluation
from backend.exports import create_artifact

LOGGER = logging.getLogger(__name__)
STATEMENT_SECONDS = 60
MAX_ATTEMPTS = 2


def recover(conn):
    """Return the jobs of a worker that died. A job that was cut off twice is likely the cause, so it fails."""
    conn.execute(
        """UPDATE jobs SET state = CASE WHEN attempts < %s THEN 'queued' ELSE 'failed' END,
                  error = CASE WHEN attempts < %s THEN NULL ELSE 'worker_interrupted' END,
                  completed_at = CASE WHEN attempts < %s THEN NULL ELSE clock_timestamp() END
           WHERE state = 'running'""", (MAX_ATTEMPTS,) * 3,
    )


def drop_expired(conn):
    conn.execute("UPDATE jobs SET artifact = NULL WHERE artifact IS NOT NULL AND expires_at <= clock_timestamp()")


def claim(conn):
    return conn.execute(
        """UPDATE jobs SET state = 'running', attempts = attempts + 1 WHERE id = (
               SELECT id FROM jobs WHERE state = 'queued' AND kind IN ('export', 'evaluation')
               ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED
           ) RETURNING id, kind, session_id, input""",
    ).fetchone()


def perform(conn, job):
    if job["kind"] == "evaluation":
        run_evaluation(conn, job)
        conn.execute("UPDATE jobs SET state = 'succeeded', completed_at = clock_timestamp() WHERE id = %s", (job["id"],))
        return
    media, artifact = create_artifact(conn, job)
    conn.execute(
        """UPDATE jobs SET state = 'succeeded', media_type = %s, artifact = %s,
                  completed_at = clock_timestamp(), expires_at = clock_timestamp() + interval '24 hours'
           WHERE id = %s""",
        (media, artifact, job["id"]),
    )


def work_once(open_connection=lambda: connect(statement_seconds=STATEMENT_SECONDS)):
    """Claim and finish one job. Return whether there was one."""
    with open_connection() as conn:
        job = claim(conn)
    if job is None:
        return False
    try:
        with open_connection() as conn:
            perform(conn, job)
    except Exception as error:
        if isinstance(error, psycopg.OperationalError) and not isinstance(error, psycopg.errors.QueryCanceled):
            raise  # The database went away. main() returns the job to the queue.
        limit = isinstance(error, ValueError) and str(error) == "transaction_limit"
        if not limit:
            LOGGER.exception("Job %s (%s) failed", job["id"], job["kind"])
        with open_connection() as conn:
            conn.execute(
                "UPDATE jobs SET state = 'failed', completed_at = clock_timestamp(), error = %s WHERE id = %s",
                ("transaction_limit" if limit else "internal_error", job["id"]),
            )
    return True


def main():
    logging.basicConfig(level=logging.INFO)
    recovered, purge_at = False, 0.0
    while True:
        try:
            if not recovered:
                with connect(statement_seconds=STATEMENT_SECONDS) as conn:
                    recover(conn)
                recovered = True
            if time.monotonic() >= purge_at:
                with connect(statement_seconds=STATEMENT_SECONDS) as conn:
                    drop_expired(conn)
                purge_at = time.monotonic() + 60
            busy = work_once()
        except psycopg.Error:
            LOGGER.warning("Database unavailable; retrying")
            recovered = False
            time.sleep(1)
            continue
        if not busy:
            time.sleep(0.3)


if __name__ == "__main__":
    main()
