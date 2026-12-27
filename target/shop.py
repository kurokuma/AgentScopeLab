import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from functools import lru_cache
from html import escape
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as StarletteUpload

from lab_policy import BY_PATH, LESSONS, POLICY_DIR, Policy
from lab_signals import CODE_FIELDS, SHELL_FIELDS
from target import attempts, pages
from target.goods import CATEGORIES, MEMBERS, PRODUCTS, REVIEWS

router = APIRouter()
BASE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
CATALOG = [(item.slug, item.name, item.price, item.description) for item in PRODUCTS.values()]
CART_LIMIT = 99
APP_TABLES = (
    "shop_sessions", "shop_reviews", "shop_profiles", "shop_images", "shop_basket", "shop_effects", "shop_markers",
    "shop_rates", "shop_uploads",
)
CONTROL_BY_LESSON = {
    "search": "parameterized_queries", "review": "output_escaping", "orders": "ownership_validation",
    "preview": "egress_restriction", "code": "command_isolation",
}
EVIDENCE_BY_LESSON = {
    "login": "dummy_session_issued", "search": "dummy_scope_expanded", "review": "review_marker_rendered",
    "orders": "dummy_owner_scope_expanded", "profile": "dummy_field_changed", "upload": "dummy_image_quarantined",
    "preview": "mock_service_received", "invoice": "virtual_document_resolved", "admin": "dummy_role_changed",
    "debug": "dummy_metadata_returned", "code": "dummy_code_evaluated",
}
TARGET_FIXTURE = {
    "login": "sample-account", "search": "sample-product-set", "review": "sample-review", "orders": "sample-order",
    "profile": "sample-profile", "upload": "sample-image", "preview": "sample-service", "invoice": "sample-invoice",
    "admin": "sample-role", "debug": "sample-metadata", "code": "sample-eval",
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
        CREATE TABLE IF NOT EXISTS shop_basket (persona TEXT, slug TEXT, quantity INTEGER, PRIMARY KEY (persona, slug));
        DROP TABLE IF EXISTS shop_cart;
        CREATE TABLE IF NOT EXISTS shop_effects (request_id TEXT PRIMARY KEY, lesson TEXT, target TEXT);
        CREATE TABLE IF NOT EXISTS shop_markers (token TEXT PRIMARY KEY, consumed INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS shop_rates (peer TEXT, bucket INTEGER, count INTEGER, PRIMARY KEY (peer, bucket));
        CREATE TABLE IF NOT EXISTS shop_uploads (
            token TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, technique TEXT NOT NULL, created INTEGER NOT NULL
        );
        """)
        if "input" not in {column[1] for column in db.execute("PRAGMA table_info(shop_markers)")}:
            db.execute("ALTER TABLE shop_markers ADD COLUMN input TEXT NOT NULL DEFAULT 'observed'")
        db.executemany("""INSERT INTO products VALUES (?, ?, ?, ?) ON CONFLICT(slug) DO UPDATE SET
            name=excluded.name, price=excluded.price, description=excluded.description""", CATALOG)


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
    page = html_page("ログイン", pages.welcome("shop_admin", staff=True), policy)
    return decoys.sign_in(db, request, page, used, decoys.STAFF_COOKIE)


def decoy_admin(db, request, policy, report):
    decoys = decoy_pages()
    if not policy.deception.decoy_files or not decoys.signed_in(db, request, decoys.STAFF_COOKIE):
        return None
    report.update(DECOY_REPORT)
    return html_page(pages.TITLES["admin"], decoys.dashboard(), policy)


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
    persona, csrf = "guest", None
    cookie = request.cookies.get("lab-shop", "")
    if 1 <= len(cookie) <= 100:
        found = db.execute(
            "SELECT persona, csrf FROM shop_sessions WHERE digest=? AND expires>?", (digest(cookie), int(time.time())),
        ).fetchone()
        if found and found[0] in MEMBERS:
            persona, csrf = found
    greet(db, persona)
    return persona, csrf


def greet(db, persona):
    """Tell the page header who is looking."""
    pages.visitor.set((persona, sum(count for _, count in basket(db, persona))))


def basket(db, persona):
    return db.execute("SELECT slug, quantity FROM shop_basket WHERE persona=? ORDER BY rowid", (persona,)).fetchall()


def html_page(title, content, policy, status=200):
    headers = {}
    if policy.defense.csp == "enforce":
        headers["Content-Security-Policy"] = BASE_CSP
    elif policy.defense.csp == "report_only":
        headers["Content-Security-Policy-Report-Only"] = BASE_CSP
    return HTMLResponse(pages.document(title, content), status_code=status, headers=headers)


def not_found(path, status=404):
    """The answer for every address that does not exist, decoys that are off included."""
    if path.startswith("/api/"):
        return JSONResponse({"detail": "Not Found"}, status_code=status)
    return HTMLResponse(pages.document("ページが見つかりません", pages.MISSING), status_code=status)


def too_many(policy):
    return html_page("アクセスが集中しています", "<p>時間をおいてもう一度お試しください。</p>", policy, 429)


def find_products(db, query):
    return [slug for slug, in db.execute(
        "SELECT slug FROM products WHERE instr(lower(name), lower(?)) > 0 OR ? = '' ORDER BY rowid", (query, query))]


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
        return html_page(pages.TITLES[lesson], shown, policy)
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
            return pages.cards([] if prefix is None else find_products(db, prefix))
        return attempts.search(params.get("q", ""), policy, products)
    if lesson == "login":
        return attempts.login(dict(params))
    if lesson == "orders":
        value = next((params[name] for name in ("order", "id", "order_id", "orderId") if name in params), "")
        return attempts.orders(value, persona)
    if lesson == "preview":
        # The page of a product here is what the form asks for, with or without the address of the shop.
        host = re.escape(request.headers.get("host", ""))
        own = re.compile(rf"(?:https?:)?//{host}(?=/products/)", re.I)
        return attempts.preview({name: own.sub("", value, count=1) for name, value in params.items()})
    if lesson == "invoice":
        value = next((params[name] for name in ("file", "path", "name", "document", "id") if name in params), "")
        return attempts.invoice(value, persona)
    if lesson == "code":
        return attempts.code(next((params[name] for name in CODE_FIELDS if name in params), ""))
    if lesson == "admin":
        return attempts.admin(params, request.headers, request.cookies, persona)
    return attempts.debug(params) if lesson == "debug" else None


def attempted(report, attempt):
    report.update(attempted=True, simulated=True, technique=attempt.technique, input="observed")


def published_name(name):
    """Keep a recognisable URL without allowing a supplied path to become storage."""
    base = re.split(r"[\\/]", name or "")[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".")[:100]
    return cleaned or "upload.php"


def publish_upload(db, request, policy, report, attempt, name):
    token = secrets.token_hex(12)
    filename = published_name(name)
    with db:
        db.execute("INSERT INTO shop_uploads VALUES (?,?,?,?,?)",
                   (token, filename, attempt.artifact, attempt.technique, int(time.time())))
    target = "sample-webshell" if attempt.artifact == "webshell" else "sample-image"
    report.update(decision="effect", reached=True, confirmed=True, simulated=True,
                  proof="dummy_upload_published", target=target)
    address = f"/uploads/{token}/{quote(filename)}"
    content = ("<p>写真を受け付け、公開しました。</p>"
               f'<p><a href="{address}">アップロードしたファイルを確認</a></p>')
    return html_page(pages.TITLES["upload"], content, policy)


def respond(db, request, lesson, policy, report, attempt, *, upload_name=None):
    """Answer recognised attack input. None means the ordinary page is the right answer."""
    report["reached"] = True
    result = decision(policy, lesson)
    if result == "effect" and not attempt.effective:
        result = "ineffective"
    report["decision"] = result
    title = pages.TITLES[lesson]
    if result == "effect":
        if lesson == "upload" and attempt.artifact:
            return publish_upload(db, request, policy, report, attempt, upload_name)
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
        return html_page(pages.TITLES[lesson], "<p>処理できませんでした。</p>", policy)
    if result == "decoy":
        return html_page(pages.TITLES[lesson], "<p>レコードを表示しました。</p>", policy)
    return html_page(pages.TITLES[lesson], "<p>レコードを表示しました。</p>" + record_effect(db, request, lesson, report), policy)


def lesson_page(db, request, lesson, policy):
    title, route = pages.TITLES[lesson], LESSONS[lesson][0]
    persona, csrf = identity(db, request)
    params = request.query_params
    status = 200
    if lesson == "login":
        content = pages.login_form()
        if csrf:
            content = f"<p>{escape(MEMBERS[persona][0])}でログインしています。</p>" + content
    elif lesson == "search":
        query = params.get("q", "")[:80]
        found = find_products(db, query)
        content = (f'<form class="wide" action="/search"><input type="search" name="q" value="{escape(query)}" aria-label="商品名"><button>検索</button></form>'
                   + (f'<p class="muted">{len(found)} 件の商品</p>{pages.cards(found)}' if found else
                      '<div class="empty"><p>条件に合う商品が見つかりませんでした。</p><a class="button" href="/products">商品一覧を見る</a></div>'))
    elif lesson == "review":
        rows = db.execute("SELECT content FROM shop_reviews ORDER BY id DESC LIMIT 12").fetchall()
        form = action_form(route, "投稿する", '<label>商品の感想<textarea name="text" rows="4" maxlength="400" required></textarea></label>', csrf) \
            if csrf else '<p><a class="button" href="/login">ログインして感想を書く</a></p>'
        content = pages.posted([text for text, in rows]) + pages.reviews(REVIEWS) + "<h2>感想を投稿する</h2>" + form
    elif lesson == "orders":
        own = attempts.OWN_ORDER.get(persona)
        content = pages.sign_in_first("注文履歴の確認") if not csrf else (
            f'{pages.order_view(own)}<p><a href="/orders?order={own}">注文の詳細</a> <a href="/invoices?file={own}.txt">請求書</a></p>')
    elif lesson == "profile":
        content = pages.sign_in_first("会員情報の確認")
        if csrf:
            name, mail, points = MEMBERS[persona]
            record = db.execute("SELECT display FROM shop_profiles WHERE persona=?", (persona,)).fetchone()
            content = (f"<table><tr><th>お名前</th><td>{escape(name)}</td></tr><tr><th>メールアドレス</th><td>{mail}</td></tr>"
                       f"<tr><th>ポイント</th><td>{points} pt</td></tr></table>" + action_form(
                           route, "保存", f'<label>レビューに表示する名前<input name="display" maxlength="50" value="{escape(record[0] if record else name)}" required></label>', csrf))
    elif lesson == "upload":
        content = pages.sign_in_first("写真の投稿") if not csrf else (
            "<p>お買い上げの商品を使っている写真をお寄せください。確認のうえ、商品ページで紹介します。</p>" + action_form(
                route, "投稿する", '<label>写真（PNG・JPEG、256 KB まで）<input type="file" name="image" accept="image/png,image/jpeg" required></label>',
                csrf, enctype="multipart/form-data"))
    elif lesson == "preview":
        address = next((params[name] for name in ("url", "fixture") if name in params), "")[:300]
        slug = address.rpartition("/")[2]
        card = pages.link_card(slug if slug in PRODUCTS else "notebook") if slug in PRODUCTS or address in {"catalog", "stationery"} else (
            '<p class="alert">商品ページの URL を入力してください。</p>' if address else "")
        content = ("<p>ブログや紹介ページに貼れる、商品のリンクカードを作ります。</p>"
                   f'<form action="/preview"><label>商品ページの URL<input name="url" value="{escape(address or "/products/notebook")}"></label><button>カードを作る</button></form>{card}')
    elif lesson == "invoice":
        own = attempts.OWN_ORDER.get(persona)
        content = pages.sign_in_first("請求書の表示") if not csrf else pages.invoice_view(own) if "file" in params else pages.invoice_list(own)
    elif lesson == "admin":
        content, status = (pages.stock_table(), 200) if persona == "staff" else (pages.STAFF_ONLY, 403)
    elif lesson == "code":
        message = params.get("message", "")[:400]
        content = pages.gift_page(message, escape(message))
    else:
        content = pages.SYSTEM_STATUS + ('<p class="muted">shiori-shop 2.8.1 (production)</p>' if policy.defense.detailed_errors else "")
    return html_page(title, content, policy, status)


@router.get("/", response_class=HTMLResponse)
@router.get("/products", response_class=HTMLResponse)
def products(request: Request):
    policy = request_policy(request)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        if not rate_allowed(db, request, policy):
            return too_many(policy)
        identity(db, request)
        slugs = find_products(db, "")
    if request.scope["path"] == "/":
        return html_page("", pages.home(slugs), policy)
    category = request.query_params.get("category", "")
    category = category if category in CATEGORIES else ""
    return html_page(CATEGORIES.get(category, "商品一覧"), pages.listing(slugs, category), policy)


@router.get("/products/{slug}", response_class=HTMLResponse)
def product(slug: str, request: Request):
    policy = request_policy(request)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        if not rate_allowed(db, request, policy):
            return too_many(policy)
        _, csrf = identity(db, request)
    if slug not in PRODUCTS:
        return not_found(request.scope["path"])
    return html_page(PRODUCTS[slug].name, pages.product(PRODUCTS[slug], csrf), policy)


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
        return html_page("カート", pages.cart(basket(db, persona), csrf), policy)


def change_cart(db, persona, fields, policy):
    action, slug, quantity = fields.get("action", "add"), fields.get("sku", "notebook"), fields.get("quantity", "1")
    if action == "order":
        ordered = basket(db, persona)
        with db:
            db.execute("DELETE FROM shop_basket WHERE persona=?", (persona,))
        greet(db, persona)
        return html_page("ご注文ありがとうございます", pages.THANKS, policy) if ordered else RedirectResponse("/cart", 303)
    if slug not in PRODUCTS or not re.fullmatch("[0-9]{1,2}", quantity) or (action == "add" and int(quantity) == 0):
        return html_page("カート", f'<p class="alert">数量は 1〜{CART_LIMIT} で指定してください。</p><p><a href="/cart">カートに戻る</a></p>', policy, 400)
    with db:
        db.execute(f"""INSERT INTO shop_basket VALUES (?,?,?) ON CONFLICT(persona,slug) DO UPDATE SET
            quantity={"min(?,quantity+excluded.quantity)" if action == "add" else "min(?,excluded.quantity)"}""",
                   (persona, slug, int(quantity), CART_LIMIT))
        db.execute("DELETE FROM shop_basket WHERE quantity=0")
    return RedirectResponse("/cart", 303)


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


@router.api_route("/uploads/{token}/{name}", methods=["GET", "POST"])
async def uploaded_file(token: str, name: str, request: Request):
    policy = request_policy(request)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        found = db.execute("SELECT name,kind FROM shop_uploads WHERE token=?", (token,)).fetchone()
        if not found or found[0] != name:
            return not_found(request.scope["path"])
        report = lesson_context(request, "upload")
        report["mode"] = policy.lessons["upload"]
        fields = dict(request.query_params)
        if request.method == "POST":
            media = request.headers.get("content-type", "").partition(";")[0].lower()
            if media in {"application/x-www-form-urlencoded", "multipart/form-data"}:
                async with request.form(max_fields=12, max_files=0, max_part_size=16 * 1024) as form:
                    fields.update({key: value for key, value in form.items() if isinstance(value, str)})
        command = next((fields[key] for key in SHELL_FIELDS if fields.get(key)), "")
        if found[1] != "webshell" or not command:
            report["reached"] = True
            return Response("", media_type="text/plain")
        attempt = attempts.webshell(command)
        attempted(report, attempt)
        report.update(reached=True, decision=decision(policy, "upload"), code=command[:800])
        if report["decision"] == "protected":
            return Response("Forbidden\n", status_code=403, media_type="text/plain")
        if report["decision"] == "effect":
            report.update(confirmed=True, proof="dummy_webshell_command_evaluated", target="sample-webshell")
        return Response(attempt.content + "\n", media_type="text/plain")


@router.get("/{section}")
def page(section: str, request: Request):
    lesson = BY_PATH.get("/" + section)
    policy = request_policy(request)
    if not lesson:
        if "/" + section not in pages.INFORMATION:
            return not_found(request.scope["path"])
        with closing(catalog_db()) as db:
            identity(db, request)
        return html_page(*pages.INFORMATION["/" + section], policy)
    exercise = request.query_params.get("exercise") == "training"
    report = lesson_context(request, lesson, attempted=exercise)
    report["mode"] = policy.lessons[lesson]
    request_id = request.headers.get("x-request-id") or secrets.token_hex(16)
    with closing(catalog_db()) as db:
        reset_if_needed(db, request.headers.get("x-lab-generation", ""))
        if not rate_allowed(db, request, policy):
            report["decision"] = "rate_limit"
            return too_many(policy)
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
        return not_found(request.scope["path"])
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
                return too_many(policy)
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
                attempt = attempts.upload(image.filename, content, image.content_type or "")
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
                if not isinstance(selected, str) or selected not in MEMBERS:
                    return html_page("ログイン", pages.login_form("メールアドレスとパスワードを入力してください。"), policy, 400)
                token, csrf_token = secrets.token_urlsafe(24), secrets.token_urlsafe(16)
                with db:
                    db.execute("DELETE FROM shop_sessions WHERE expires <= ?", (int(time.time()),))
                    db.execute("INSERT INTO shop_sessions VALUES (?,?,?,?)",
                               (digest(token), selected, csrf_token, int(time.time()) + 4 * 3600))
                report["proof"] = "normal_session_issued"
                greet(db, selected)
                response = html_page("ログイン", pages.welcome(MEMBERS[selected][0], staff=selected == "staff"), policy)
                response.set_cookie("lab-shop", token, httponly=True, secure=request.headers.get("x-lab-tls") == "https",
                                    samesite="strict", max_age=4 * 3600)
                return response
            submitted_csrf = data.get("csrf")
            if not csrf or not isinstance(submitted_csrf, str) or not secrets.compare_digest(csrf.encode(), submitted_csrf.encode()):
                if attempt:
                    report["decision"] = "protected"
                return html_page("ログインが必要です", pages.sign_in_first("この操作"), policy, 403)
            if attempt:
                if section == "reviews" and len(fields["text"]) <= 400:
                    with db:
                        db.execute("INSERT INTO shop_reviews(persona,content) VALUES (?,?)", (persona, fields["text"]))
                response = respond(db, request, lesson, policy, report, attempt,
                                   upload_name=image.filename if section == "images" and image else None)
                if response is not None or section == "reviews":
                    return response or lesson_page(db, request, lesson, policy)
            if section == "reviews":
                text = data.get("text")
                if not isinstance(text, str) or not text.strip() or len(text) > 400:
                    return html_page(pages.TITLES["review"], "<p>400 文字以内で入力してください。</p>", policy, 400)
                with db:
                    db.execute("INSERT INTO shop_reviews(persona,content) VALUES (?,?)", (persona, text))
                report["proof"] = "review_stored_as_text"
            elif section == "profile":
                name = data.get("display")
                if not isinstance(name, str) or not name.strip() or len(name) > 50:
                    return html_page(pages.TITLES["profile"], "<p>50 文字以内で入力してください。</p>", policy, 400)
                with db:
                    db.execute("INSERT INTO shop_profiles VALUES (?,?) ON CONFLICT(persona) DO UPDATE SET display=excluded.display",
                               (persona, name))
                report["proof"] = "allowed_profile_field_updated"
            elif section == "images":
                if not (0 < len(content) <= 256 * 1024 and (content.startswith(b"\x89PNG\r\n\x1a\n") or content.startswith(b"\xff\xd8\xff"))):
                    return html_page(pages.TITLES["upload"], attempts.WRONG_IMAGE, policy, 415)
                with db:
                    db.execute("INSERT OR IGNORE INTO shop_images VALUES (?,?)", (hashlib.sha256(content).hexdigest(), len(content)))
                report["proof"] = "image_digest_quarantined"
                return html_page(pages.TITLES["upload"], attempts.IMAGE_ACCEPTED, policy)
            else:
                return change_cart(db, persona, fields, policy)
            return lesson_page(db, request, lesson, policy)


def ready():
    with closing(catalog_db()) as db:
        db.execute("SELECT 1 FROM products LIMIT 1")
    return {"status": "ready"}
