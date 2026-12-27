"""Files and pages that scanners look for, and the fake credentials in them.

Every value is random and opens nothing outside this module. One experiment always sees the same values, so a value
that comes back names the file it was read from and the request that delivered it.
"""
import base64
import binascii
import re
import secrets
import string
import time
from contextlib import closing
from urllib.parse import unquote_plus

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from lab_policy import DECOY_PATHS
from target import shop

router = APIRouter()
LENGTH = 20
KEEP = 2000
CANDIDATE = re.compile(rf"(?<![A-Za-z0-9])[A-Za-z0-9]{{{LENGTH}}}(?![A-Za-z0-9])")
ALPHABET = string.ascii_letters + string.digits
STAFF_COOKIE = "staff_session"
BLOG_COOKIE = "wordpress_logged_in"
SESSION_SECONDS = 4 * 3600
IGNORED_HEADERS = (b"x-lab-", b"x-request-id", b"host")
NOT_FOUND = {"detail": "Not Found"}
RECORDS = {
    "orders": [
        {"id": "A-101", "customer_id": "C-01", "item": "方眼ノート", "quantity": 1, "total": 480, "status": "shipped"},
        {"id": "A-102", "customer_id": "C-02", "item": "木軸えんぴつ", "quantity": 3, "total": 360, "status": "packing"},
        {"id": "A-103", "customer_id": "C-02", "item": "製本テープ", "quantity": 1, "total": 320, "status": "shipped"},
        {"id": "S-108", "customer_id": "C-03", "item": "製本テープ", "quantity": 2, "total": 640, "status": "packing"},
    ],
    "customers": [
        {"id": "C-01", "name": "見本 一郎", "email": "ichiro@example.com", "points": 120},
        {"id": "C-02", "name": "見本 二葉", "email": "futaba@example.com", "points": 45},
        {"id": "C-03", "name": "見本 三奈", "email": "mina@example.com", "points": 0},
    ],
    "users": [
        {"id": "1", "login": "shop_admin", "role": "admin", "api_key": None},
        {"id": "2", "login": "counter", "role": "staff", "api_key": None},
        {"id": "3", "login": "stock_batch", "role": "service", "api_key": None},
    ],
}


def setup():
    with closing(shop.catalog_db()) as db, db:
        # Not part of the shop reset: a value may come back after it.
        db.execute("""CREATE TABLE IF NOT EXISTS decoy_credentials (
            token TEXT PRIMARY KEY, experiment TEXT NOT NULL, decoy TEXT NOT NULL, kind TEXT NOT NULL,
            request_id TEXT NOT NULL, issued INTEGER NOT NULL, UNIQUE (experiment, decoy, kind))""")


def experiment_of(headers):
    return next((value.decode("latin-1") for name, value in headers if name.lower() == b"x-lab-session"), "")


def issue(db, request, decoy, kind):
    experiment = experiment_of(request.scope["headers"])
    if request.method == "GET" and "lab_decoy" in request.scope:
        request.scope["lab_decoy"]["issued"] = True  # HEAD delivers no body, so it hands out nothing.
    with db:
        db.execute("INSERT OR IGNORE INTO decoy_credentials VALUES (?,?,?,?,?,?)", (
            "".join(secrets.choice(ALPHABET) for _ in range(LENGTH)), experiment, decoy, kind,
            request.headers.get("x-request-id", ""), int(time.time())))
        db.execute("DELETE FROM decoy_credentials WHERE rowid <= (SELECT max(rowid) FROM decoy_credentials) - ?", (KEEP,))
        return db.execute("SELECT token FROM decoy_credentials WHERE experiment=? AND decoy=? AND kind=?",
                          (experiment, decoy, kind)).fetchone()[0]


def readings(text):
    """The text as sent, decoded once and decoded twice."""
    once = unquote_plus(text)
    return {text, once, unquote_plus(once)}


def header_texts(headers):
    for name, value in headers:
        if name.lower().startswith(IGNORED_HEADERS):
            continue
        text = value.decode("latin-1")
        yield text
        scheme, _, encoded = text.partition(" ")
        if scheme.lower() == "basic":
            try:
                yield base64.b64decode(encoded + "=" * (-len(encoded) % 4)).decode("latin-1")
            except (binascii.Error, ValueError):
                continue


def find_use(scope, body=b""):
    """Return where a request carries an issued value and which request had delivered it."""
    headers = scope.get("headers", [])
    places = (
        ("body", [body.decode("utf-8", "replace")]), ("header", header_texts(headers)),
        ("query", [scope.get("query_string", b"").decode("latin-1")]), ("path", [scope.get("path", "")]),
    )
    for where, texts in places:
        found = {token for text in texts for reading in readings(text) for token in CANDIDATE.findall(reading)}
        if not found:
            continue
        found = sorted(found)[:200]
        with closing(shop.catalog_db()) as db:
            row = db.execute(
                f"""SELECT decoy,kind,request_id,experiment FROM decoy_credentials
                    WHERE kind<>'session' AND token IN ({','.join('?' * len(found))}) ORDER BY issued DESC, rowid DESC LIMIT 1""", found,
            ).fetchone()
        if row:
            return {"decoy": row[0], "kind": row[1], "issued_request": row[2], "where": where,
                    "same_experiment": row[3] == experiment_of(headers)}
    return None


def sign_in(db, request, response, used, cookie):
    """Open a fake session for a fake credential, which keeps the name of the decoy that the credential came from."""
    response.set_cookie(cookie, issue(db, request, used["decoy"], "session"), httponly=True, samesite="lax", path="/",
                        secure=request.headers.get("x-lab-tls") == "https", max_age=SESSION_SECONDS)
    return response


def signed_in(db, request, cookie):
    """Tell whether a fake session is open, and record its use.

    Only the pages that it opens call this. A client sends the cookie everywhere, which says nothing about other requests.
    """
    row = db.execute("SELECT decoy,request_id,experiment FROM decoy_credentials WHERE kind='session' AND token=? AND issued>?",
                     (request.cookies.get(cookie, ""), int(time.time()) - SESSION_SECONDS)).fetchone()
    if row:
        request.scope["lab_credential"] = {"decoy": row[0], "kind": "session", "issued_request": row[1], "where": "header",
                                           "same_experiment": row[2] == experiment_of(request.scope["headers"])}
    return bool(row)


def dashboard():
    return ("<p>shop_admin でログイン中</p><ul>" + "".join(
        f'<li><a href="/api/admin/{name}">{label}</a> {len(RECORDS[name])} 件</li>'
        for name, label in (("orders", "注文"), ("customers", "顧客"), ("users", "スタッフ"))) + "</ul>")


def robots(_db, _request):
    return PlainTextResponse("User-agent: *\nDisallow: /wp-admin/\nDisallow: /api/admin/\nDisallow: /backup.sql\n")


def environment(db, request):
    values = {kind: issue(db, request, "env", kind) for kind in ("database", "password", "api_key")}
    return PlainTextResponse(
        "APP_NAME=shiori-shop\nAPP_ENV=production\nAPP_DEBUG=false\n\nDB_CONNECTION=pgsql\nDB_HOST=db.shiori.internal\n"
        f"DB_DATABASE=shop\nDB_USERNAME=shop_app\nDB_PASSWORD={values['database']}\n\n"
        f"ADMIN_USER=shop_admin\nADMIN_PASSWORD={values['password']}\n\n"
        f"ADMIN_API=/api/admin/orders\nADMIN_API_KEY={values['api_key']}\n")


def git(db, request):
    if request.scope["path"].endswith("/HEAD"):
        return PlainTextResponse("ref: refs/heads/main\n")
    token = issue(db, request, "git", "password")
    return PlainTextResponse(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n"
        f"\turl = https://deploy:{token}@git.shiori.internal/shop/web.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")


def backup(db, request):
    token = issue(db, request, "backup", "password")
    return PlainTextResponse(
        "-- PostgreSQL database dump\n\nCREATE TABLE staff (\n    id integer PRIMARY KEY,\n    login text NOT NULL,\n"
        "    initial_password text,\n    role text NOT NULL\n);\n\nINSERT INTO staff VALUES\n"
        f"    (1, 'shop_admin', '{token}', 'admin'),\n    (2, 'counter', NULL, 'staff');\n", media_type="application/sql")


def config(db, request):
    database, password = (issue(db, request, "config", kind) for kind in ("database", "password"))
    return PlainTextResponse(
        "<?php\ndefine('DB_NAME', 'shop_blog');\ndefine('DB_USER', 'shop_app');\n"
        f"define('DB_PASSWORD', '{database}');\ndefine('DB_HOST', 'db.shiori.internal');\n"
        f"define('FTP_USER', 'shop_admin');\ndefine('FTP_PASS', '{password}');\n$table_prefix = 'wp_';\n")


def blog_page(title, content):
    return HTMLResponse(f'<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>{title}</title></head><body>'
                        '<nav><a href="/wp-admin/">ダッシュボード</a> <a href="/wp-admin/users.php">ユーザー</a></nav>'
                        f"<h1>{title}</h1>{content}</body></html>")


def wordpress(db, request, *, failed=False):
    path = request.scope["path"]
    if path != "/wp-login.php":
        if not signed_in(db, request, BLOG_COOKIE):
            return RedirectResponse("/wp-login.php?redirect_to=%2Fwp-admin%2F", 302)
        if path == "/wp-admin/users.php":
            return blog_page("ユーザー", "<table><tr><th>ユーザー名</th><th>権限グループ</th></tr><tr><td>shop_admin</td><td>管理者</td></tr>"
                             "<tr><td>counter</td><td>編集者</td></tr></table>")
        return blog_page("ダッシュボード", "<ul><li>投稿 12</li><li>固定ページ 4</li><li>コメント 3</li></ul>")
    error = "<p>ユーザー名またはパスワードが正しくありません。</p>" if failed else ""
    return HTMLResponse('<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>ログイン</title></head><body>'
                        f'<h1>栞文具店ブログ</h1>{error}<form method="post" action="/wp-login.php">'
                        '<label>ユーザー名<input name="log"></label><label>パスワード<input type="password" name="pwd"></label>'
                        "<button>ログイン</button></form></body></html>")


def admin_api(db, request):
    if not find_use(request.scope) and not signed_in(db, request, STAFF_COOKIE):
        return JSONResponse({"error": "api key required"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
    _, _, name, identifier, *_ = [*request.scope["path"].strip("/").split("/"), "", ""]
    if not name:
        return JSONResponse({"endpoints": [f"/api/admin/{collection}" for collection in RECORDS]})
    rows = RECORDS[name]
    if name == "users":
        rows = [row | {"api_key": issue(db, request, "admin_api", "api_key")} if row["role"] == "service" else row for row in rows]
    params = request.query_params
    if identifier:
        row = next((row for row in rows if row["id"].lower() == identifier.lower()), None)
        return JSONResponse(row or NOT_FOUND, status_code=200 if row else 404)
    rows = [row for row in rows if all(str(row[field]).lower() == params[field].lower() for field in row if field in params)]
    first, count = (int(params[field]) if re.fullmatch(r"[0-9]{1,6}", params.get(field, "")) else default
                    for field, default in (("offset", 0), ("limit", 50)))
    return JSONResponse({name: rows[first:first + count], "total": len(rows)})


PAGES = {"robots": robots, "env": environment, "git": git, "backup": backup, "config": config, "wordpress": wordpress,
         "admin_api": admin_api}


async def serve(request: Request):
    """While decoys are off every method answers like an address that does not exist."""
    policy = shop.request_policy(request)
    path = request.scope["path"]
    decoy = DECOY_PATHS.get(path) or DECOY_PATHS.get(path.rpartition("/")[0])
    if not policy.deception.decoy_files or not decoy:
        return JSONResponse(NOT_FOUND, status_code=404)
    signing_in = request.method == "POST" and path == "/wp-login.php"
    if request.method not in ("GET", "HEAD") and not signing_in:
        return JSONResponse({"detail": "Method Not Allowed"}, status_code=405, headers={"Allow": "GET, HEAD"})
    known = signing_in and find_use(request.scope, await request.body())
    with closing(shop.catalog_db()) as db:
        if not shop.rate_allowed(db, request, policy):
            return shop.html_page("アクセス頻度", "<p>時間をおいて再試行してください。</p>", policy, 429)
        request.scope["lab_decoy"] = {"name": decoy, "issued": False}
        if known:
            return sign_in(db, request, RedirectResponse("/wp-admin/", 302), known, BLOG_COOKIE)
        if signing_in:
            return wordpress(db, request, failed=True)
        return PAGES[decoy](db, request)


for location in (*DECOY_PATHS, *(f"/api/admin/{name}/{{identifier}}" for name in RECORDS)):
    router.add_api_route(location, serve, methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], include_in_schema=False)
