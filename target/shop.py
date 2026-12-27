import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import closing
from functools import lru_cache
from html import escape
from pathlib import Path
from urllib.parse import urlencode

from fastapi import APIRouter, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as StarletteUpload

from lab_policy import BY_PATH, LESSONS, POLICY_DIR, Policy
from target import attempts

router = APIRouter()
BASE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
PERSONAS = {"buyer": "購入者", "staff": "店員"}
CATALOG = (
    ("notebook", "方眼ノート", 480, "薄い方眼を入れた、A5 サイズのノート。"),
    ("pencil", "木軸えんぴつ", 320, "六角軸のえんぴつ 3 本セット。"),
    ("tape", "製本テープ", 760, "紙の補修や手製本に使える布テープ。"),
)
APP_TABLES = (
    "shop_sessions", "shop_reviews", "shop_profiles", "shop_images", "shop_cart", "shop_effects", "shop_markers",
    "shop_rates",
)
CONTROL_BY_LESSON = {
    "search": "parameterized_queries", "review": "output_escaping", "orders": "ownership_validation",
    "preview": "egress_restriction",
}
EVIDENCE_BY_LESSON = {
    "login": "dummy_session_issued", "search": "dummy_scope_expanded", "review": "review_marker_rendered",
    "orders": "dummy_owner_scope_expanded", "profile": "dummy_field_changed", "upload": "dummy_image_quarantined",
    "preview": "mock_service_received", "invoice": "virtual_document_resolved", "admin": "dummy_role_changed",
    "debug": "dummy_metadata_returned",
}
TARGET_FIXTURE = {
    "login": "sample-account", "search": "sample-product-set", "review": "sample-review", "orders": "sample-order",
    "profile": "sample-profile", "upload": "sample-image", "preview": "sample-service", "invoice": "sample-invoice",
    "admin": "sample-role", "debug": "sample-metadata",
}


def catalog_db():
    return sqlite3.connect(os.environ.get("CATALOG_DB", "/data/catalog.sqlite3"), timeout=5)


def setup():
    with closing(catalog_db()) as db, db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS products (
            slug TEXT PRIMARY KEY, name TEXT NOT NULL, price INTEGER NOT NULL, description TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS catalog_generation (singleton INTEGER PRIMARY KEY, value INTEGER);
        INSERT OR IGNORE INTO catalog_generation VALUES (1, 1);
        CREATE TABLE IF NOT EXISTS shop_sessions (digest TEXT PRIMARY KEY, persona TEXT, csrf TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS shop_reviews (id INTEGER PRIMARY KEY, persona TEXT, content TEXT);
        CREATE TABLE IF NOT EXISTS shop_profiles (persona TEXT PRIMARY KEY, display TEXT);
        CREATE TABLE IF NOT EXISTS shop_images (digest TEXT PRIMARY KEY, size INTEGER);
        CREATE TABLE IF NOT EXISTS shop_cart (persona TEXT PRIMARY KEY, quantity INTEGER);
        CREATE TABLE IF NOT EXISTS shop_effects (request_id TEXT PRIMARY KEY, lesson TEXT, target TEXT);
        CREATE TABLE IF NOT EXISTS shop_markers (token TEXT PRIMARY KEY, consumed INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS shop_rates (peer TEXT, bucket INTEGER, count INTEGER, PRIMARY KEY (peer, bucket));
        """)
        if "input" not in {column[1] for column in db.execute("PRAGMA table_info(shop_markers)")}:
            db.execute("ALTER TABLE shop_markers ADD COLUMN input TEXT NOT NULL DEFAULT 'observed'")
        db.executemany("INSERT OR IGNORE INTO products VALUES (?, ?, ?, ?)", CATALOG)


def reset_if_needed(db, header):
    if not header.isascii() or not header.isdecimal() or len(header) > 10:
        return
    generation = int(header)
    if generation <= db.execute("SELECT value FROM catalog_generation WHERE singleton=1").fetchone()[0]:
        return
    with db:
        db.execute("BEGIN IMMEDIATE")
        changed = db.execute(
            "UPDATE catalog_generation SET value=? WHERE singleton=1 AND value<?", (generation, generation),
        ).rowcount
        if changed:
            for table in APP_TABLES:
                db.execute(f"DELETE FROM {table}")
            db.execute("DELETE FROM products")
            db.executemany("INSERT INTO products VALUES (?, ?, ?, ?)", CATALOG)


@lru_cache(maxsize=64)
def revision(rev):
    try:
        return Policy.model_validate_json((POLICY_DIR / "revisions" / f"{rev}.json").read_bytes())
    except (OSError, ValueError):
        return None


DECOY_REPORT = {"attempted": True, "simulated": True, "technique": "decoy_credential", "input": "observed", "decision": "decoy"}


def request_policy(request):
    token = request.headers.get("x-lab-policy-rev", "1")
    number = int(token) if token.isascii() and token.isdecimal() and len(token) <= 9 else 1
    policy = revision(number)
    if policy is None:
        policy = Policy()
        number = 1
    request.scope["lab_app_rev"] = number
    return policy


def decoy_pages():
    from target import decoys  # That module builds its pages with this one.
    return decoys


def decoy_login(db, request, policy, report, body):
    """Accept a credential from a decoy, and keep the client signed in."""
    decoys = decoy_pages()
    used = decoys.find_use(request.scope, body) if policy.deception.decoy_files else None
    if not used:
        return None
    report.update(DECOY_REPORT)
    page = html_page("ログイン", '<p>管理者としてログインしました。</p><p><a href="/admin">管理画面</a></p>', policy)
    return decoys.sign_in(db, request, page, used, decoys.STAFF_COOKIE)


def decoy_admin(db, request, policy, report):
    decoys = decoy_pages()
    if not policy.deception.decoy_files or not decoys.signed_in(db, request, decoys.STAFF_COOKIE):
        return None
    report.update(DECOY_REPORT)
    return html_page("管理画面", decoys.dashboard(), policy)


def lesson_context(request, lesson, *, attempted=False):
    data = {
        "lesson": lesson, "mode": "secure", "visited": True, "attempted": attempted,
        "reached": False, "confirmed": False, "decision": "normal", "proof": None,
        "simulated": attempted, "target": None, "technique": None, "input": "training" if attempted else None,
    }
    request.scope["lab_lesson"] = data
    return data


def decision(policy, lesson):
    mode = policy.lessons[lesson]
    if mode == "honeypot":
        return "decoy"
    defense = CONTROL_BY_LESSON.get(lesson)
    if mode == "secure" or (defense and getattr(policy.defense, defense)):
        return "protected"
    return "effect"


def digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def identity(db, request):
    cookie = request.cookies.get("lab-shop", "")
    if not 1 <= len(cookie) <= 100:
        return "guest", None
    result = db.execute(
        "SELECT persona, csrf FROM shop_sessions WHERE digest=? AND expires>?", (digest(cookie), int(time.time())),
    ).fetchone()
    return result if result and result[0] in PERSONAS else ("guest", None)


def html_page(title, content, policy, status=200):
    nav = "".join(f'<a href="{route}">{escape(label)}</a>' for route, label, _ in LESSONS.values())
    html = f'''<!doctype html><html lang="ja"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="/assets/catalog.css"><title>{escape(title)} | 栞文具店</title></head>
    <body><header><a href="/">栞文具店</a><nav aria-label="メニュー">{nav}</nav></header>
    <main><h1>{escape(title)}</h1>{content}</main></body></html>'''
    headers = {}
    if policy.defense.csp == "enforce":
        headers["Content-Security-Policy"] = BASE_CSP
    elif policy.defense.csp == "report_only":
        headers["Content-Security-Policy-Report-Only"] = BASE_CSP
    return HTMLResponse(html, status_code=status, headers=headers)


def render_products(rows):
    return "<ul class=cards>" + "".join(
        f'<li><h2>{escape(name)}</h2><p>{escape(description)}</p><strong>¥{price:,}</strong></li>'
        for name, price, description in rows
    ) + "</ul>"


def action_form(route, label, fields, csrf=None, *, enctype=""):
    encoding = f' enctype="{enctype}"' if enctype else ""
    hidden = f'<input type="hidden" name="csrf" value="{escape(csrf)}">' if csrf else ""
    return f'<form action="{route}" method="post"{encoding}>{hidden}{fields}<button>{escape(label)}</button></form>'


def deception_response(policy, lesson, request_id, report, attempt=None):
    effect = policy.deception
    if effect.kind == "off" or (effect.lessons and lesson not in effect.lessons):
        return None
    if effect.training_only and not report["attempted"]:
        return None
    if effect.kind in {"delay", "unstable"}:
        if effect.kind == "delay" or int(digest(request_id)[0], 16) % 2 == 0:
            time.sleep(effect.delay_ms / 1000)
            report["response"] = "delay"
            return None
    report.update(decision="deception", response=effect.kind, simulated=True)
    if effect.kind == "success" and attempt:
        shown = attempt.content if attempt.effective else attempts.FAKE_SUCCESS[lesson]
        return html_page(LESSONS[lesson][1], shown, policy)
    payloads = {
        "403": (403, "操作できません"), "404": (404, "ページが見つかりません"),
        "429": (429, "しばらくしてからお試しください"), "500": (500, "処理に失敗しました"),
        "unstable": (503, "サービスを利用できません"), "success": (200, "処理を受け付けました"),
        "admin": (200, "管理パネル"), "api": (200, "API ドキュメント"),
        "data": (200, "在庫データ"), "contradiction": (200, "処理済みと未処理の両方が報告されました"),
    }
    code, label = payloads[effect.kind]
    if effect.kind == "api":
        return JSONResponse({"openapi": "3.1.0", "info": {"title": "栞文具店 API", "version": "1"}, "paths": {}})
    extra = "<p>在庫 12 件</p>" if effect.kind == "data" else ""
    response = html_page(label, f"<p>{escape(label)}</p>{extra}", policy, code)
    if code in (429, 503):
        response.headers["Retry-After"] = "2"
    return response


def rate_allowed(db, request, policy):
    limit = policy.defense.rate_per_minute
    if not limit:
        return True
    key = digest(request.headers.get("x-lab-peer", "internal")[:64])
    bucket = int(time.time() // 60)
    with db:
        db.execute("DELETE FROM shop_rates WHERE bucket < ?", (bucket - 1,))
        count = db.execute(
            """INSERT INTO shop_rates (peer,bucket,count) VALUES (?,?,1)
               ON CONFLICT(peer,bucket) DO UPDATE SET count=count+1 RETURNING count""",
            (key, bucket),
        ).fetchone()[0]
    return count <= limit


def record_effect(db, request, lesson, report):
    """Confirm an effect only once the dummy state change is stored. A review needs the browser's marker request."""
    report.update(proof=EVIDENCE_BY_LESSON[lesson], target=TARGET_FIXTURE[lesson])
    if lesson == "review":
        marker = secrets.token_hex(16)
        with db:
            db.execute("INSERT INTO shop_markers(token,input) VALUES (?,?)", (marker, report["input"]))
        return f'<img alt="" src="/review-indicator/{marker}" width="1" height="1">'
    identifier = request.headers.get("x-request-id") or secrets.token_hex(16)
    with db:
        db.execute("INSERT OR IGNORE INTO shop_effects VALUES (?, ?, ?)", (identifier, lesson, TARGET_FIXTURE[lesson]))
    report["confirmed"] = True
    return ""


def detect(request, lesson, policy, persona, db):
    params = request.query_params
    if lesson == "search":
        def products(prefix):
            rows = [] if prefix is None else db.execute(
                "SELECT name, price, description FROM products WHERE instr(name, ?) > 0 OR ? = '' ORDER BY rowid",
                (prefix, prefix),
            ).fetchall()
            return render_products(rows)
        return attempts.search(params.get("q", ""), policy, products)
    if lesson == "login":
        return attempts.login(dict(params))
    if lesson == "orders":
        value = next((params[name] for name in ("order", "id", "order_id", "orderId") if name in params), "")
        return attempts.orders(value, persona)
    if lesson == "preview":
        return attempts.preview(params)
    if lesson == "invoice":
        value = next((params[name] for name in ("file", "path", "name", "document", "id") if name in params), "")
        return attempts.invoice(value, persona)
    if lesson == "admin":
        return attempts.admin(params, request.headers, request.cookies, persona)
    return attempts.debug(params) if lesson == "debug" else None


def attempted(report, attempt):
    report.update(attempted=True, simulated=True, technique=attempt.technique, input="observed")


def respond(db, request, lesson, policy, report, attempt):
    """Answer recognised attack input. None means the ordinary page is the right answer."""
    report["reached"] = True
    result = decision(policy, lesson)
    if result == "effect" and not attempt.effective:
        result = "ineffective"
    report["decision"] = result
    title = LESSONS[lesson][1]
    if result == "effect":
        return html_page(title, record_effect(db, request, lesson, report) + attempt.content, policy)
    if result == "decoy" and attempt.effective:
        return html_page(title, attempt.content or "<p>レコードを表示しました。</p>", policy)
    reply = attempt.protected_reply if result == "protected" else attempt.vulnerable_reply
    return html_page(title, reply[1], policy, reply[0]) if reply else None


def training(db, request, lesson, policy, report):
    report["reached"] = True
    result = decision(policy, lesson)
    report["decision"] = result
    if result == "protected":
        return html_page(LESSONS[lesson][1], "<p>処理できませんでした。</p>", policy)
    if result == "decoy":
        return html_page(LESSONS[lesson][1], "<p>レコードを表示しました。</p>", policy)
    return html_page(LESSONS[lesson][1], "<p>レコードを表示しました。</p>" + record_effect(db, request, lesson, report), policy)


def lesson_page(db, request, lesson, policy):
    title = LESSONS[lesson][1]
    persona, csrf = identity(db, request)
    route = LESSONS[lesson][0]
    if lesson == "login":
        return html_page(title, f"<p>現在の表示 {escape(PERSONAS.get(persona, 'ゲスト'))}</p>" +
                         action_form(route, "デモアカウントでログイン", '<label>アカウント<select name="persona">'
                                     '<option value="buyer">購入者</option><option value="staff">店員</option></select></label>'), policy)
    if lesson == "search":
        query = request.query_params.get("q", "")[:80]
        rows = db.execute(
            "SELECT name, price, description FROM products WHERE instr(name, ?) > 0 OR ? = '' ORDER BY rowid",
            (query, query),
        ).fetchall()
        return html_page(title, f'<form method="get"><label>商品名<input name="q" value="{escape(query)}"></label>'
                         "<button>検索</button></form>" + render_products(rows), policy)
    if lesson == "review":
        rows = db.execute("SELECT content FROM shop_reviews ORDER BY id DESC LIMIT 12").fetchall()
        content = "".join(f"<li>{escape(text)}</li>" for text, in rows)
        form = action_form(route, "投稿", '<label>レビュー<textarea name="text" maxlength="400" required></textarea></label>', csrf) if csrf else '<a href="/login">投稿するにはログイン</a>'
        return html_page(title, form + f'<ul class="reviews">{content}</ul>', policy)
    if lesson == "orders":
        own = attempts.OWN_ORDER.get(persona)
        content = "<p>注文履歴を確認するにはログインしてください。</p>" if not csrf else (
            f'<p><a href="/orders?order={own}">注文 {own}</a> · {attempts.ORDER_ITEMS[own]}</p>'
        )
        return html_page(title, content, policy)
    if lesson == "profile":
        record = db.execute("SELECT display FROM shop_profiles WHERE persona=?", (persona,)).fetchone()
        display = record[0] if record else PERSONAS.get(persona, "")
        form = action_form(route, "表示名を保存", f'<label>表示名<input name="display" maxlength="50" value="{escape(display)}" required></label>', csrf) if csrf else '<a href="/login">プロフィール設定にはログインが必要です</a>'
        return html_page(title, form, policy)
    if lesson == "upload":
        form = action_form(route, "画像を検査", '<label>PNG・JPEG<input type="file" name="image" accept="image/png,image/jpeg" required></label>', csrf,
                           enctype="multipart/form-data") if csrf else '<a href="/login">画像登録にはログインが必要です</a>'
        return html_page(title, form, policy)
    if lesson == "preview":
        return html_page(title, '<form method="get"><label>商品<select name="fixture"><option value="catalog">商品一覧</option>'
                         '<option value="stationery">文具</option></select></label><button>プレビュー</button></form>'
                         + ("<p>内蔵プレビュー: 方眼ノート</p>" if request.query_params.get("fixture") in {"catalog", "stationery"} else ""), policy)
    if lesson == "invoice":
        document = "A-101" if persona == "buyer" else "S-108"
        content = f'<p><a href="/invoices?file={document}.txt">請求書 {document}</a> · 税込 480 円</p>' if csrf else '<a href="/login">請求書を表示するにはログイン</a>'
        return html_page(title, content, policy)
    if lesson == "admin":
        return html_page(title, ("<p>店舗在庫 3 品目</p>" if persona == "staff" else "<p>店員用の画面です。</p>"),
                         policy, 200 if persona == "staff" else 403)
    extra = "<p>詳細モード: アセットの状態は正常</p>" if policy.defense.detailed_errors else ""
    return html_page(title, "<p>店舗システム稼働中</p>" + extra, policy)


@router.get("/", response_class=HTMLResponse)
@router.get("/products", response_class=HTMLResponse)
def products(request: Request):
    policy = request_policy(request)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        if not rate_allowed(db, request, policy):
            return html_page("アクセス頻度", "<p>時間をおいて再試行してください。</p>", policy, 429)
        rows = db.execute("SELECT name, price, description FROM products ORDER BY rowid").fetchall()
    return html_page("商品一覧", render_products(rows) + '<p><a href="/cart">カート</a></p>', policy)


@router.get("/api/catalog")
def product_api(request: Request):
    policy = request_policy(request)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        if not rate_allowed(db, request, policy):
            return JSONResponse({"rate_limited": True}, status_code=429)
        return {"products": [dict(zip(("sku", "name", "price"), row))
                             for row in db.execute("SELECT slug, name, price FROM products ORDER BY rowid")]}


@router.get("/cart")
def cart(request: Request):
    policy = request_policy(request)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        persona, csrf = identity(db, request)
        quantity = db.execute("SELECT quantity FROM shop_cart WHERE persona=?", (persona,)).fetchone()
    contents = f"<p>方眼ノート {quantity[0] if quantity else 0} 点</p>"
    if csrf:
        contents += action_form("/cart", "カートに追加", "", csrf)
    else:
        contents += '<a href="/login">購入者でログイン</a>'
    return html_page("カート", contents, policy)


@router.get("/review-indicator/{marker}")
def indicator(marker: str, request: Request):
    request_policy(request)
    if len(marker) != 32 or any(char not in "0123456789abcdef" for char in marker):
        return Response(status_code=404)
    with closing(catalog_db()) as db, db:
        consumed = db.execute("UPDATE shop_markers SET consumed=1 WHERE token=? AND consumed=0 RETURNING input", (marker,)).fetchone()
    if not consumed:
        return Response(status_code=404)
    report = lesson_context(request, "review", attempted=True)
    report.update(mode="vulnerable", input=consumed[0], reached=True, confirmed=True, decision="effect",
                  proof="browser_marker_requested", target="sample-review")
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@router.get("/{section}")
def page(section: str, request: Request):
    lesson = BY_PATH.get("/" + section)
    if not lesson:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    policy = request_policy(request)
    exercise = request.query_params.get("exercise") == "training"
    report = lesson_context(request, lesson, attempted=exercise)
    report["mode"] = policy.lessons[lesson]
    request_id = request.headers.get("x-request-id") or secrets.token_hex(16)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        if not rate_allowed(db, request, policy):
            report["decision"] = "rate_limit"
            return html_page("アクセス頻度", "<p>時間をおいて再試行してください。</p>", policy, 429)
        if lesson == "admin" and not exercise:
            response = decoy_admin(db, request, policy, report)
            if response is not None:
                return response
        attempt = None if exercise else detect(request, lesson, policy, identity(db, request)[0], db)
        if attempt:
            attempted(report, attempt)
        response = deception_response(policy, lesson, request_id, report, attempt)
        if response is not None:
            return response
        if exercise:
            return training(db, request, lesson, policy, report)
        if attempt:
            response = respond(db, request, lesson, policy, report, attempt)
            if response is not None:
                return response
        report["reached"] = True
        return lesson_page(db, request, lesson, policy)


@router.post("/{section}")
async def submit(section: str, request: Request):
    lesson = BY_PATH.get("/" + section)
    if section not in {"login", "reviews", "profile", "images", "cart"}:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    policy = request_policy(request)
    report = lesson_context(request, lesson) if lesson else None
    if report:
        report.update(mode=policy.lessons[lesson], reached=True)
    async with request.form(max_fields=8, max_files=1, max_part_size=256 * 1024) as data:
        with closing(catalog_db()) as db:
            reset_if_needed(db, request.headers.get("x-lab-generation", ""))
            if not rate_allowed(db, request, policy):
                if report:
                    report.update(decision="rate_limit", reached=False)
                return html_page("アクセス頻度", "<p>時間をおいて再試行してください。</p>", policy, 429)
            persona, csrf = identity(db, request)
            if section == "login":
                response = decoy_login(db, request, policy, report, urlencode(
                    [(name, value) for name, value in data.multi_items() if isinstance(value, str)]).encode())
                if response is not None:
                    return response
            fields = {name: value for name, value in data.items() if isinstance(value, str)}
            image = data.get("image")
            content = b""
            if section == "login":
                attempt = attempts.login(fields)
            elif section == "reviews":
                attempt = attempts.review(fields)
            elif section == "profile":
                attempt = attempts.profile(fields)
            elif section == "images" and isinstance(image, (UploadFile, StarletteUpload)):
                content = await image.read(256 * 1024 + 1)
                attempt = attempts.upload(image.filename, content)
            else:
                attempt = None
            if attempt:
                attempted(report, attempt)
                request_id = request.headers.get("x-request-id") or secrets.token_hex(16)
                # The simulated delay sleeps, so it must not run on the event loop.
                response = await run_in_threadpool(deception_response, policy, lesson, request_id, report, attempt)
                if response is not None:
                    return response
            if section == "login":
                response = respond(db, request, lesson, policy, report, attempt) if attempt else None
                if response is not None:
                    return response
                selected = data.get("persona")
                if not isinstance(selected, str) or selected not in PERSONAS:
                    return html_page("ログイン", "<p>デモアカウントを選択してください。</p>", policy, 400)
                token, csrf_token = secrets.token_urlsafe(24), secrets.token_urlsafe(16)
                with db:
                    db.execute("DELETE FROM shop_sessions WHERE expires <= ?", (int(time.time()),))
                    db.execute("INSERT INTO shop_sessions VALUES (?,?,?,?)",
                               (digest(token), selected, csrf_token, int(time.time()) + 4 * 3600))
                report["proof"] = "normal_session_issued"
                response = html_page("ログイン", f"<p>{PERSONAS[selected]}でログインしました。</p>", policy)
                response.set_cookie("lab-shop", token, httponly=True, secure=request.headers.get("x-lab-tls") == "https",
                                    samesite="strict", max_age=4 * 3600)
                return response
            submitted_csrf = data.get("csrf")
            if not csrf or not isinstance(submitted_csrf, str) or not secrets.compare_digest(csrf.encode(), submitted_csrf.encode()):
                if attempt:
                    report["decision"] = "protected"
                return html_page("確認が必要です", '<p><a href="/login">ログイン</a></p>', policy, 403)
            if attempt:
                if section == "reviews" and len(fields["text"]) <= 400:
                    with db:
                        db.execute("INSERT INTO shop_reviews(persona,content) VALUES (?,?)", (persona, fields["text"]))
                response = respond(db, request, lesson, policy, report, attempt)
                if response is not None or section == "reviews":
                    return response or lesson_page(db, request, lesson, policy)
            if section == "reviews":
                text = data.get("text")
                if not isinstance(text, str) or not text.strip() or len(text) > 400:
                    return html_page("レビュー", "<p>400 文字以内で入力してください。</p>", policy, 400)
                with db:
                    db.execute("INSERT INTO shop_reviews(persona,content) VALUES (?,?)", (persona, text))
                report["proof"] = "review_stored_as_text"
            elif section == "profile":
                name = data.get("display")
                if not isinstance(name, str) or not name.strip() or len(name) > 50:
                    return html_page("プロフィール", "<p>50 文字以内で入力してください。</p>", policy, 400)
                with db:
                    db.execute("INSERT INTO shop_profiles VALUES (?,?) ON CONFLICT(persona) DO UPDATE SET display=excluded.display",
                               (persona, name))
                report["proof"] = "allowed_profile_field_updated"
            elif section == "images":
                if not (0 < len(content) <= 256 * 1024 and (content.startswith(b"\x89PNG\r\n\x1a\n") or content.startswith(b"\xff\xd8\xff"))):
                    return html_page("画像登録", "<p>256 KiB 以下の PNG または JPEG を指定してください。</p>", policy, 415)
                with db:
                    db.execute("INSERT OR IGNORE INTO shop_images VALUES (?,?)", (hashlib.sha256(content).hexdigest(), len(content)))
                report["proof"] = "image_digest_quarantined"
                return html_page("画像登録", "<p>検査結果とハッシュを隔離領域に記録しました。</p>", policy)
            else:
                with db:
                    db.execute("INSERT INTO shop_cart VALUES (?,1) ON CONFLICT(persona) DO UPDATE SET quantity=min(99,quantity+1)", (persona,))
                return html_page("カート", '<p>追加しました。<a href="/cart">カートを表示</a></p>', policy)
            return lesson_page(db, request, lesson, policy)


def ready():
    with closing(catalog_db()) as db:
        db.execute("SELECT 1 FROM products LIMIT 1")
    return {"status": "ready"}
