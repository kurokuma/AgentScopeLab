import os
from pathlib import Path

import psycopg
from psycopg.rows import dict_row


def connect(*, statement_seconds=5):
    return psycopg.connect(
        host=os.environ["POSTGRES_HOST"],
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=3,
        options=f"-c statement_timeout={statement_seconds * 1000} -c timezone=UTC",
        row_factory=dict_row,
    )


def migrate():
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103801)")
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)")
        installed = {row["name"] for row in conn.execute("SELECT name FROM schema_migrations")}
        for path in sorted(Path(__file__).with_name("migrations").glob("*.sql")):
            if path.name not in installed:
                conn.execute(path.read_text(encoding="utf-8"))
                conn.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (path.name,))
