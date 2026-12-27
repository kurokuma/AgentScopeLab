import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from uuid import UUID

import psycopg
from anyio import to_thread
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from backend.auth import (
    COOKIE_NAME,
    SESSION_SECONDS,
    audit,
    csrf_token,
    identity,
    issue_cookie,
    known_origin,
    read_accounts,
    require_mutation,
    require_origin,
    require_user,
    token_digest,
    validate_origins,
)
from backend.analytics_api import router as analytics_router
from backend.collection import collect_forever, event_page, recover_interrupted
from backend.db import connect, migrate
from backend.deletion import router as deletion_router
from backend.education import router as education_router
from backend.evaluate import router as evaluation_router
from backend.imports import router as imports_router
from backend.lab_config import ensure_policy, router as policy_router
from backend.network import router as network_router
from backend.research import router as research_router
from backend.overview import router as overview_router, with_verdicts
from backend.presentation import router as presentation_router
from backend.passwords import password_verifier
from backend.sessions import router as sessions_router

API = "/api/v1"
LOGGER = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(application: FastAPI):
    application.state.origins = validate_origins(os.environ["LAB_ORIGIN"])
    application.state.accounts = read_accounts(os.environ["LAB_ACCOUNTS_FILE"])
    application.state.dummy_salt = secrets.token_bytes(16)
    await to_thread.run_sync(migrate)
    await to_thread.run_sync(ensure_policy)
    await to_thread.run_sync(recover_interrupted)
    collector = asyncio.create_task(collect_forever())
    try:
        yield
    finally:
        collector.cancel()
        try:
            await collector
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="AgentScope Lab",
    version="0.9.0",
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)
app.include_router(sessions_router)
app.include_router(deletion_router)
app.include_router(network_router)
app.include_router(policy_router)
app.include_router(education_router)
app.include_router(overview_router)
app.include_router(research_router)
app.include_router(evaluation_router)
app.include_router(analytics_router)
app.include_router(imports_router)
app.include_router(presentation_router)


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=48)
    password: str = Field(min_length=1, max_length=256)


@app.exception_handler(psycopg.Error)
async def database_error(_request: Request, _error: psycopg.Error):
    LOGGER.error("Management database operation failed", exc_info=False)
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


@app.post(f"{API}/auth/login", dependencies=[Depends(require_origin)])
def login(credentials: Credentials, request: Request, response: Response):
    account = request.app.state.accounts.get(credentials.username)
    salt = account.salt if account else request.app.state.dummy_salt
    verifier = password_verifier(credentials.password, salt)
    if account is None or not secrets.compare_digest(verifier, account.verifier):
        with connect() as conn:
            audit(conn, credentials.username if account else None, "auth.login", "denied")
        raise HTTPException(401, "Invalid credentials")

    token = secrets.token_urlsafe(32)
    csrf = csrf_token()
    with connect() as conn:
        previous_token = request.cookies.get(COOKIE_NAME)
        if previous_token and len(previous_token) <= 128:
            conn.execute(
                "UPDATE login_sessions SET revoked_at = clock_timestamp() WHERE token_hash = %s",
                (token_digest(previous_token),),
            )
        conn.execute("DELETE FROM login_sessions WHERE expires_at <= clock_timestamp()")
        conn.execute(
            """INSERT INTO login_sessions (token_hash, username, role, csrf_token, expires_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (token_digest(token), credentials.username, account.role, csrf,
             datetime.now(UTC) + timedelta(seconds=SESSION_SECONDS)),
        )
        audit(conn, credentials.username, "auth.login", "ok")
    issue_cookie(response, token)
    return {"username": credentials.username, "role": account.role, "csrf_token": csrf}


@app.get(f"{API}/auth/me")
def whoami(user: dict = Depends(require_user)):
    return user


@app.post(f"{API}/auth/logout", status_code=204)
def logout(request: Request):
    user = require_mutation(request)
    with connect() as conn:
        conn.execute(
            "UPDATE login_sessions SET revoked_at = clock_timestamp() WHERE token_hash = %s",
            (token_digest(request.cookies[COOKIE_NAME]),),
        )
        audit(conn, user["username"], "auth.logout", "ok")
    response = Response(status_code=204)
    response.delete_cookie(COOKIE_NAME, secure=True, httponly=True, samesite="strict")
    return response


@app.get("/readyz", include_in_schema=False)
def ready():
    with connect() as conn:
        conn.execute("SELECT 1")
    return {"status": "ready"}


@app.get("/internal/metrics", include_in_schema=False)
def metrics_endpoint():
    # This route is outside the public management proxy's /api/v1 path.
    with connect() as conn:
        rows = conn.execute("SELECT state,count(*) AS count FROM sessions GROUP BY state").fetchall()
        waiting = conn.execute("SELECT count(*) AS n FROM event_outbox WHERE sent_at IS NULL").fetchone()["n"]
        bad = conn.execute("SELECT bad_records FROM ingress_cursor").fetchone()["bad_records"]
    lines = ["# TYPE agentscope_sessions gauge"]
    lines.extend(f'agentscope_sessions{{state="{row["state"]}"}} {row["count"]}' for row in rows)
    lines += ["# TYPE agentscope_outbox_pending gauge",f"agentscope_outbox_pending {waiting}",
              "# TYPE agentscope_ingress_unreadable_total counter",f"agentscope_ingress_unreadable_total {bad}"]
    return Response("\n".join(lines)+"\n",media_type="text/plain")


def health_snapshot(conn):
    conn.execute("SELECT 1")
    last_check = conn.execute(
        "SELECT max(observed_at) AS at FROM audit_log WHERE action = 'health.check' AND outcome = 'ok'",
    ).fetchone()
    return {
        "status": "ready",
        "components": [
            {"id": "api", "status": "ready"},
            {"id": "postgres", "status": "ready"},
        ],
        "checked_at": datetime.now(UTC),
        "last_audited_check_at": last_check["at"],
    }


@app.get(f"{API}/health", dependencies=[Depends(require_user)])
def health():
    with connect() as conn:
        return health_snapshot(conn)


@app.get(f"{API}/connection", dependencies=[Depends(require_user)])
def connection():
    """Host names under which this computer is published, for the addresses shown to the experimenter."""
    return {"hosts": sorted(urlsplit(origin).hostname for origin in app.state.origins)}


@app.post(f"{API}/health/checks")
def record_health_check(request: Request):
    user = require_mutation(request, admin=True)
    with connect() as conn:
        audit(conn, user["username"], "health.check", "ok")
        return health_snapshot(conn)


@app.get(f"{API}/openapi.json", dependencies=[Depends(require_user)], include_in_schema=False)
def openapi():
    return app.openapi()


def session_exists(session_id: UUID) -> bool:
    with connect() as conn:
        return conn.execute("SELECT 1 FROM sessions WHERE id = %s", (session_id,)).fetchone() is not None


def live_batch(session_id: UUID, after_seq: int):
    with connect() as conn:
        return with_verdicts(conn, event_page(conn, session_id, after_seq, 200))


@app.websocket(f"{API}/live/{{session_id}}")
async def live(websocket: WebSocket, session_id: UUID, after_seq: int = 0):
    if not known_origin(websocket):
        await websocket.close(code=1008)
        return
    try:
        user = await to_thread.run_sync(identity, websocket)
        if after_seq < 0 or user is None or not await to_thread.run_sync(session_exists, session_id):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        await websocket.send_json({"type": "ready", "after_seq": after_seq})
        verify_at = time.monotonic() + 5
        heartbeat_at = time.monotonic() + 15
        while True:
            if time.monotonic() >= verify_at:
                if not await to_thread.run_sync(identity, websocket):
                    await websocket.close(code=1008)
                    return
                verify_at = time.monotonic() + 5
            rows = await to_thread.run_sync(live_batch, session_id, after_seq)
            if rows:
                after_seq = rows[-1]["seq"]
                await websocket.send_json({"type": "events", "events": jsonable_encoder(rows), "after_seq": after_seq})
            if time.monotonic() >= heartbeat_at:
                await websocket.send_json({"type": "heartbeat", "after_seq": after_seq})
                heartbeat_at = time.monotonic() + 15
            try:
                message = await asyncio.wait_for(websocket.receive(), timeout=0.25)
            except TimeoutError:
                continue
            if message["type"] == "websocket.disconnect":
                return
    except WebSocketDisconnect:
        return
    except psycopg.Error:
        await websocket.close(code=1013)
