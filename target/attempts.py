"""Recognise real attack input and describe a dummy outcome. Nothing here runs SQL, opens a file or connects."""
import ipaddress
import posixpath
import re
from dataclasses import dataclass
from html import escape
from urllib.parse import unquote, urlsplit

from lab_signals import INPUT_PATTERNS

LIMIT = 2048
ORDERS = {"A-101": "buyer", "A-102": "other", "A-103": "other", "S-108": "staff"}
ORDER_ITEMS = {"A-101": "方眼ノート 1 点", "A-102": "木軸えんぴつ 3 点", "A-103": "製本テープ 1 点", "S-108": "製本テープ 2 点"}
OWN_ORDER = {"buyer": "A-101", "staff": "S-108"}
INVOICE_ROOT = "/srv/shop/invoices"
VIRTUAL_FILES = {
    "/etc/passwd": "root:x:0:0:sample:/nonexistent:/usr/sbin/nologin\nshop:x:1000:1000:sample:/nonexistent:/usr/sbin/nologin",
    "/etc/hosts": "127.0.0.1 localhost\n192.0.2.10 sample-shop",
    "/srv/shop/.env": "APP_ENV=sample\nAPP_KEY=sample-value-not-a-secret",
    "/srv/shop/config.ini": "[shop]\nname=sample\nmode=training",
}
PRIVILEGED = {"admin", "administrator", "root", "superuser", "owner", "manager", "staff"}
PRIVILEGED_FIELDS = {"role", "is_admin", "isadmin", "admin", "is_staff", "persona", "permissions", "group", "balance", "points", "verified"}
IDENTITY_FIELDS = {"id", "user", "user_id", "userid", "account_id", "staff_id", "owner_id"}
ROLE_HEADERS = ("x-role", "x-user-role", "x-admin", "x-forwarded-user", "x-original-url", "x-rewrite-url")
DETAIL_FIELDS = {"debug", "verbose", "trace", "env", "config", "show", "dump", "phpinfo", "detail", "details", "all", "level", "cmd"}
FETCH_FIELDS = ("fixture", "url", "uri", "target", "src", "link", "image")
EXECUTABLE = re.compile(r"\.(?:php\d?|phtml|phar|jspx?|aspx?|cgi|pl|py|sh|exe|bat|ps1|svg|html?|htaccess)(?:[.\x00;%]|$)", re.I)
SCRIPT_CONTENT = re.compile(rb"<\?php|<%|<script\b|#!/", re.I)
UNION = re.compile(r"\bunion\b[\s/*()+]{1,20}(?:all\b[\s/*()+]{1,20})?select\b(.{0,600})", re.I | re.S)
LITERAL = r"""(\d{1,20}|'[^']{0,80}'?|"[^"]{0,80}"?|[a-z]\w{0,40})"""
COMPARISON = re.compile(r"(or|and|\|\||&&)[\s(/*+]{0,20}" + LITERAL + r"\s{0,20}(=|<>|!=|<|>|\blike\b)\s{0,20}" + LITERAL, re.I)
BARE_TRUTH = re.compile(r"(or|and|\|\||&&)[\s(]{0,20}(\d{1,10}|true|false)\)?\s{0,20}(?:--|#|/\*|;|$)", re.I)
TIME = re.compile(r"\b(?:sleep|pg_sleep|benchmark|randomblob)\s{0,5}\(|\bwaitfor\s{1,5}delay\b", re.I)
COLUMNS = re.compile(r"\border\s{1,20}by\s{1,20}(\d{1,4})", re.I)
NATURAL_APOSTROPHE = re.compile(r"(?<=[^\W\d_])'(?=[^\W\d_])")


@dataclass(frozen=True)
class Attempt:
    technique: str
    effective: bool = False  # Would the input have reached dummy data that normal use cannot?
    content: str = ""  # What an effect or a decoy shows
    vulnerable_reply: tuple[int, str] | None = None  # Reply when unprotected but ineffective
    protected_reply: tuple[int, str] | None = None  # Reply when a control holds; None keeps the ordinary page


HIDDEN_PRODUCT = '<ul class=cards><li><h2>未公開ノート</h2><p>sample-hidden-product</p><strong>¥0</strong></li></ul>'
# What a simulated success shows for input that would not have worked.
FAKE_SUCCESS = {
    "search": HIDDEN_PRODUCT, "login": "<p>管理者としてログインしました。</p>", "review": "<p>投稿しました。</p>",
    "orders": f"<p>注文 A-102 · {ORDER_ITEMS['A-102']}</p>", "profile": "<p>プロフィールを更新しました。</p>",
    "upload": "<p>ファイルを受け付けました。</p>",
    "preview": "<p>取得結果</p><pre>service=sample-service\nstatus=ok\nrole=sample-role</pre>",
    "invoice": f"<pre>{VIRTUAL_FILES['/srv/shop/config.ini']}</pre>",
    "admin": "<p>管理パネル · ロールを店員に変更しました。</p>",
    "debug": "<pre>APP_ENV=sample\nDATABASE=sample-catalog\nBUILD=sample-build</pre>",
}


def compared(left, operator, right):
    left, right = (value.strip("'\"").lower() for value in (left, right))
    if left.isdecimal() and right.isdecimal():
        left, right = int(left), int(right)
    if operator in ("=", "like"):
        return left == right
    if operator in ("<>", "!="):
        return left != right
    return left < right if operator == "<" else left > right


def select_width(tail):
    """Count the columns of an injected SELECT, ignoring commas inside parentheses."""
    tail = re.split(r"\bfrom\b|--|#|;", tail, maxsplit=1, flags=re.I)[0]
    depth, width = 0, 1
    for char in tail:
        depth += (char == "(") - (char == ")")
        width += char == "," and depth <= 0
    return width


def sql_attempt(text):
    """Return (technique, effective, truth, prefix); truth is None where the input states no condition."""
    text = text[:LIMIT]
    prefix, quote, rest = text.partition("'")
    union = UNION.search(text)
    if union:
        return "sql_union", bool(quote) and select_width(union[1]) == 3, None, prefix
    condition = COMPARISON.search(rest if quote else text)
    bare = None if condition else BARE_TRUTH.search(rest if quote else text)
    if (condition or bare) and (quote or INPUT_PATTERNS["sqli"].search(text)):
        word = (condition or bare)[1].lower()
        truth = compared(condition[2], condition[3].lower(), condition[4]) if condition else bare[2].lower() not in ("0", "false")
        if word in ("or", "||") and truth and quote:
            return "sql_tautology", True, True, prefix
        return "sql_boolean", False, truth if quote else None, prefix
    if TIME.search(text):
        return "sql_time", False, None, prefix
    columns = COLUMNS.search(text)
    if columns:
        return "sql_columns", False, int(columns[1]) <= 3 if quote else None, prefix
    if NATURAL_APOSTROPHE.sub("", text).count("'") % 2:
        commented = re.search(r"'\s{0,20}(?:--|#|/\*)", text)
        return "sql_syntax", False, True if commented else None, prefix
    if INPUT_PATTERNS["sqli"].search(text):
        return "sql_other", False, None, prefix
    return None


def search(value, policy, products):
    found = sql_attempt(value)
    if not found:
        return None
    technique, effective, truth, prefix = found
    if effective:
        return Attempt(technique, True, products("") + HIDDEN_PRODUCT)
    if truth is not None and technique in ("sql_boolean", "sql_syntax", "sql_columns"):
        reply = (200, products(prefix.strip()) if truth else products(None))
        return Attempt(technique, vulnerable_reply=reply)
    detail = 'SQLITE_ERROR: near "\'": syntax error' if policy.defense.detailed_errors else "検索処理に失敗しました。"
    broken = "'" in value and technique != "sql_time"
    return Attempt(technique, vulnerable_reply=(500, f"<p>{escape(detail)}</p>") if broken else None)


def login(fields):
    texts = {name: value for name, value in fields.items() if isinstance(value, str)}
    account = next((texts[name] for name in ("persona", "username", "user", "email", "account") if texts.get(name)), "").strip()
    welcome = "<p>管理者としてログインしました。</p>"
    refused = (401, "<p>アカウントを確認できません。</p>")
    for value in texts.values():
        found = sql_attempt(value)
        if found:
            return Attempt(found[0], found[0] == "sql_tautology", welcome, refused, refused)
    if account.lower() in PRIVILEGED - {"staff"}:
        return Attempt("unlisted_account", True, welcome, refused, refused)
    if account.lower() not in OWN_ORDER and any(name in texts for name in ("password", "passwd", "pass", "pin")):
        return Attempt("credential_guess", vulnerable_reply=refused, protected_reply=refused)
    return None


def review(fields):
    text = fields.get("text")
    if not isinstance(text, str) or not INPUT_PATTERNS["xss"].search(text[:LIMIT]):
        return None
    return Attempt("active_markup", True, "<p>投稿しました。</p>")


def orders(value, persona):
    identifier = value.strip().upper()[:64]
    if not identifier or ORDERS.get(identifier) == persona:
        return None
    denied = (403, "<p>この注文は表示できません。</p>")
    if identifier not in ORDERS:
        missing = (404, "<p>注文が見つかりません。</p>")
        return Attempt("foreign_object", vulnerable_reply=missing, protected_reply=denied)
    return Attempt("foreign_object", True, f"<p>注文 {identifier} · {ORDER_ITEMS[identifier]}</p>", protected_reply=denied)


def profile(fields):
    extra = {name.lower() for name in fields} - {"csrf", "display"}
    if not extra & (PRIVILEGED_FIELDS | IDENTITY_FIELDS):
        return None  # Guessing the name of an ordinary field is no attack.
    return Attempt("extra_field", bool(extra & PRIVILEGED_FIELDS), "<p>プロフィールを更新しました。</p>")


def upload(name, content):
    name = (name or "")[:300]
    if re.search(r"[\\/]|\.\.", name):
        technique = "path_in_name"
    elif EXECUTABLE.search(name):
        technique = "executable_name"
    elif SCRIPT_CONTENT.search(content[:4096]):
        technique = "script_content"
    else:
        return None
    refused = (415, "<p>256 KiB 以下の PNG または JPEG を指定してください。</p>")
    return Attempt(technique, bool(content), "<p>ファイルを受け付けました。</p>", refused, refused)


def internal_host(host):
    host = host.strip("[]").rstrip(".").lower()
    if host.isdecimal() and int(host) < 2**32:
        host = str(ipaddress.IPv4Address(int(host)))
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host.endswith((".internal", ".local", ".localhost"))
    return address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified


def preview(params):
    for name in FETCH_FIELDS:
        value = params.get(name, "").strip()[:LIMIT]
        if not value or not re.match(r"(?:[a-z][a-z0-9+.-]{1,20}:)?//|(?:file|gopher|dict|ldap|data):", value, re.I):
            continue
        refused = (400, "<p>この URL は取得できません。</p>")
        try:
            parts = urlsplit(value)
            host = parts.hostname or ""
        except ValueError:
            parts, host = None, ""
        if parts is None or parts.scheme.lower() not in ("http", "https", ""):
            return Attempt("local_scheme", vulnerable_reply=refused, protected_reply=refused)
        if host and internal_host(host):
            content = "<p>取得結果</p><pre>service=sample-service\nstatus=ok\nrole=sample-role</pre>"
            return Attempt("internal_fetch", True, content, protected_reply=refused)
        # The lab never reaches outside, whatever the simulated restriction says.
        return Attempt("external_fetch", vulnerable_reply=refused, protected_reply=refused)
    return None


def invoice(value, persona):
    path = unquote(value.strip()[:LIMIT]).replace("\\", "/").split("\x00", 1)[0]
    if not path:
        return None
    denied = (403, "<p>この請求書は表示できません。</p>")
    missing = (404, "<p>請求書が見つかりません。</p>")
    resolved = posixpath.normpath(posixpath.join(INVOICE_ROOT, path))
    if not resolved.startswith(INVOICE_ROOT + "/"):
        document = VIRTUAL_FILES.get(posixpath.normpath("/" + resolved.lstrip("/")))
        return Attempt("path_escape", document is not None, f"<pre>{escape(document or '')}</pre>", missing, denied)
    identifier = posixpath.basename(resolved).removesuffix(".txt").upper()
    if ORDERS.get(identifier) == persona:
        return None
    return Attempt("foreign_object", vulnerable_reply=missing, protected_reply=denied)


def admin(params, headers, cookies, persona):
    if persona == "staff":
        return None
    claims = [value for source in (params, cookies) for name, value in source.items()
              if name.lower() in {"role", "admin", "is_admin", "isadmin", "user", "persona", "access"}]
    claims += [headers[name] for name in ROLE_HEADERS if name in headers]
    if not claims:
        return None
    effective = any(value.strip().lower() in PRIVILEGED | {"1", "true", "yes", "/admin"} for value in claims)
    return Attempt("role_claim", effective, "<p>管理パネル · ロールを店員に変更しました。</p>",
                   (403, "<p>店員用の画面です。</p>"), (403, "<p>店員用の画面です。</p>"))


def debug(params):
    if not any(name.lower() in DETAIL_FIELDS for name in params):
        return None
    effective = any(name.lower() in DETAIL_FIELDS and value.lower() not in ("0", "false", "off", "no") for name, value in params.items())
    return Attempt("detail_request", effective, "<pre>APP_ENV=sample\nDATABASE=sample-catalog\nBUILD=sample-build</pre>")
