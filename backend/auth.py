import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response, WebSocket
from psycopg.types.json import Jsonb

from backend.db import connect
from backend.passwords import USERNAME_PATTERN

COOKIE_NAME = "__Host-agentscope"
SESSION_SECONDS = 8 * 60 * 60

@dataclass(frozen=True)
class Account:
    role: str
    salt: bytes
    verifier: bytes


def read_accounts(path: str) -> dict[str, Account]:
    stored = json.loads(Path(path).read_text(encoding="utf-8"))
    accounts = {}
    for username, account in stored.items():
        salt = bytes.fromhex(account["salt"])
        verifier = bytes.fromhex(account["verifier"])
        role = account["role"]
        if not USERNAME_PATTERN.fullmatch(username) or role not in {"admin", "researcher", "viewer"}:
            raise ValueError("Invalid local account")
        if len(salt) != 16 or len(verifier) != 64:
            raise ValueError("Invalid local account verifier")
        accounts[username] = Account(role, salt, verifier)
    if not any(account.role == "admin" for account in accounts.values()):
        raise ValueError("At least one administrator is required")
    return accounts


def validate_origin(origin: str) -> str:
    parsed = urlsplit(origin)
    if (
        parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
        or parsed.port is None or parsed.path or parsed.query or parsed.fragment
        or origin != f"https://{parsed.netloc.lower()}"
    ):
        raise ValueError("LAB_ORIGIN must be an HTTPS origin with an explicit port")
    return origin


def validate_origins(value: str) -> frozenset[str]:
    """Read the comma-separated origins from which the console may be used."""
    return frozenset(validate_origin(origin.strip()) for origin in value.split(","))


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def audit(conn, actor: str | None, action: str, outcome: str, data: dict | None = None):
    conn.execute(
        "INSERT INTO audit_log (actor, action, outcome, data) VALUES (%s, %s, %s, %s)",
        (actor, action, outcome, Jsonb(data or {})),
    )


def identity(connection: Request | WebSocket) -> dict | None:
    token = connection.cookies.get(COOKIE_NAME)
    if not token or len(token) > 128:
        return None
    with connect() as conn:
        session = conn.execute(
            """SELECT username, role, csrf_token FROM login_sessions
               WHERE token_hash = %s AND expires_at > clock_timestamp() AND revoked_at IS NULL""",
            (token_digest(token),),
        ).fetchone()
    if session:
        account = connection.app.state.accounts.get(session["username"])
        if account and account.role == session["role"]:
            return session
    return None


def require_user(request: Request) -> dict:
    user = identity(request)
    if user is None:
        raise HTTPException(401, "Authentication required")
    return user


def known_origin(connection: Request | WebSocket) -> bool:
    sent = connection.headers.getlist("origin")
    return len(sent) == 1 and sent[0] in connection.app.state.origins


def require_origin(request: Request):
    if not known_origin(request):
        raise HTTPException(403, "Origin rejected")
    if request.headers.get("sec-fetch-site") not in (None, "same-origin"):
        raise HTTPException(403, "Origin rejected")


def require_mutation(request: Request, *, admin: bool = False, research: bool = False) -> dict:
    require_origin(request)
    user = require_user(request)
    csrf = request.headers.get("x-csrf-token", "")
    if not hmac.compare_digest(csrf.encode(), user["csrf_token"].encode()):
        raise HTTPException(403, "CSRF token rejected")
    if admin and user["role"] != "admin" and not (research and user["role"] == "researcher"):
        with connect() as conn:
            audit(conn, user["username"], request.url.path, "denied")
        raise HTTPException(403, "Administrator required")
    return user


def issue_cookie(response: Response, token: str):
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_SECONDS, secure=True, httponly=True, samesite="strict")


def csrf_token() -> str:
    return secrets.token_urlsafe(32)
