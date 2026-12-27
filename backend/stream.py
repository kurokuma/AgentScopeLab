import os

import redis
from redis.exceptions import ResponseError

from backend.db import connect


def publish(stream):
    with connect() as conn:
        rows = conn.execute(
            """SELECT e.event_id, e.session_id, e.seq FROM event_outbox o JOIN events e USING (event_id)
               WHERE o.sent_at IS NULL ORDER BY e.session_id, e.seq LIMIT 150 FOR UPDATE OF o SKIP LOCKED""",
        ).fetchall()
        for event in rows:
            stream_name = f"lab:events:{event['session_id']}"
            entry_id = f"{event['seq']}-0"
            value = str(event["event_id"])
            try:
                stream.xadd(stream_name, {"event_id": value}, id=entry_id)
            except ResponseError:
                saved = stream.xrange(stream_name, min=entry_id, max=entry_id, count=1)
                if not saved or saved[0][1].get(b"event_id") != value.encode():
                    raise
            conn.execute(
                "UPDATE event_outbox SET sent_at = clock_timestamp(), attempts = attempts + 1 WHERE event_id = %s",
                (event["event_id"],),
            )


def open_stream():
    url = os.getenv("REDIS_URL")
    return redis.Redis.from_url(url, socket_timeout=1, socket_connect_timeout=1, retry_on_timeout=False) if url else None
