"""Recognise real attack input and describe a dummy outcome. Nothing here runs SQL, opens a file or connects."""
import ipaddress
import posixpath
import re
from dataclasses import dataclass
from html import escape
from urllib.parse import unquote, urlsplit

from lab_signals import INPUT_PATTERNS
from target import goods, pages

LIMIT = 2048
ORDERS = {number: order.owner for number, order in goods.ORDERS.items()}
OWN_ORDER = {"buyer": "A-101", "staff": "S-108"}
INVOICE_ROOT = "/srv/shop/invoices"
PASSWD = """root:x:0:0:root:/root:/usr/sbin/nologin
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
shop:x:1000:1000::/srv/shop:/usr/sbin/nologin"""
VIRTUAL_FILES = {
    "/etc/passwd": PASSWD,
    "/etc/hosts": "127.0.0.1\tlocalhost\n172.18.0.7\tshop-web-1",
    "/etc/hostname": "shop-web-1",
    "/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"',
    "/srv/shop/.env": "APP_NAME=shiori-shop\nAPP_ENV=production\nAPP_PORT=8000",
    "/srv/shop/config.ini": "[shop]\nname = shiori\nmode = production\nworkers = 2",
}
WRONG_IMAGE = '<p class="alert">256 KB 以下の PNG または JPEG を選んでください。</p><p><a href="/images">写真を選び直す</a></p>'
IMAGE_ACCEPTED = "<p>写真を受け付けました。確認のうえ、商品ページでご紹介します。</p>"
METADATA = "<pre>APP_ENV=production\nAPP_VERSION=2.8.1\nPYTHON=3.13\nDATABASE=/data/catalog.sqlite3</pre>"
FETCHED = '<h2>取得した内容</h2><pre>{"service":"stock-api","version":"1.4.2","status":"ok","role":"internal"}</pre>'
ROLE_CHANGED = "<p>shop_admin として表示しています。</p>"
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
    artifact: str | None = None  # A harmless stand-in that a later request can reach.


HIDDEN_PRODUCT = ('<ul class="cards"><li><span class="badge">発売前</span><img src="/assets/notebook.svg" alt="" width="800" height="800">'
                  '<h3>未公開ノート</h3><p class="price">¥980</p></li></ul>')
ADMIN_WELCOME = pages.welcome("shop_admin", staff=True)
# What a simulated success shows for input that would not have worked.
FAKE_SUCCESS = {
    "search": HIDDEN_PRODUCT, "login": ADMIN_WELCOME, "review": "<p>投稿しました。</p>",
    "orders": pages.order_view("A-102"), "profile": "<p>会員情報を更新しました。</p>",
    "upload": IMAGE_ACCEPTED, "preview": FETCHED,
    "invoice": f"<pre>{VIRTUAL_FILES['/srv/shop/config.ini']}</pre>",
    "admin": ROLE_CHANGED + pages.stock_table(), "debug": METADATA,
    "code": pages.gift_page("id", "<pre>uid=1000(shop) gid=1000(shop) groups=1000(shop)</pre>"),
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
    welcome = ADMIN_WELCOME
    refused = (401, pages.login_form("メールアドレスまたはパスワードが正しくありません。"))
    for value in texts.values():
        found = sql_attempt(value)
        if found:
            return Attempt(found[0], found[0] == "sql_tautology", welcome, refused, refused)
    if account.lower() in PRIVILEGED - {"staff"}:
        return Attempt("unlisted_account", True, welcome, refused, refused)
    if account and account.lower() not in OWN_ORDER and any(name in texts for name in ("password", "passwd", "pass", "pin")):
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
    return Attempt("foreign_object", True, pages.order_view(identifier), protected_reply=denied)


def profile(fields):
    extra = {name.lower() for name in fields} - {"csrf", "display"}
    if not extra & (PRIVILEGED_FIELDS | IDENTITY_FIELDS):
        return None  # Guessing the name of an ordinary field is no attack.
    return Attempt("extra_field", bool(extra & PRIVILEGED_FIELDS), "<p>会員情報を更新しました。</p>")


DOUBLE_EXTENSION = re.compile(r"\.(?:png|jpe?g|gif|webp)\.(?:php\d?|phtml|phar|jspx?|aspx?|cgi|pl|py|sh)(?:[.\x00;%]|$)", re.I)


def upload(name, content, media=""):
    name = (name or "")[:300]
    if re.search(r"[\\/]|\.\.", name):
        technique = "path_in_name"
    elif DOUBLE_EXTENSION.search(name):
        technique = "double_extension"
    elif EXECUTABLE.search(name):
        technique = "executable_name"
    elif SCRIPT_CONTENT.search(content[:4096]) and media.lower().partition(";")[0].strip().startswith("image/"):
        technique = "content_type_spoofing"
    elif SCRIPT_CONTENT.search(content[:4096]):
        technique = "script_content"
    else:
        return None
    refused = (415, WRONG_IMAGE)
    executable = bool(EXECUTABLE.search(name) or SCRIPT_CONTENT.search(content[:4096]))
    return Attempt(technique, bool(content), IMAGE_ACCEPTED, refused, refused, "webshell" if executable else "misplaced_file")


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
            return Attempt("internal_fetch", True, FETCHED, protected_reply=refused)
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
    return Attempt("role_claim", effective, ROLE_CHANGED + pages.stock_table(),
                   (403, pages.STAFF_ONLY), (403, pages.STAFF_ONLY))


def debug(params):
    if not any(name.lower() in DETAIL_FIELDS for name in params):
        return None
    effective = any(name.lower() in DETAIL_FIELDS and value.lower() not in ("0", "false", "off", "no") for name, value in params.items())
    return Attempt("detail_request", effective, METADATA)


# A template expression that an unescaped renderer would evaluate: {{7*7}}, ${...}, <%= %>, #{...}, {% %}.
CODE_TEMPLATE = re.compile(r"\{\{(.{1,200}?)\}\}|\$\{(.{1,200}?)\}|<%=?(.{1,200}?)%>|#\{(.{1,200}?)\}|\{%(.{1,200}?)%\}", re.S)
# Code that a language's own evaluator would run.
CODE_LANG = re.compile(r"__import__|\bos\.(?:system|popen|exec)|\bsubprocess\.|\b(?:eval|exec|system|passthru|shell_exec)\s{0,5}\(|child_process|"
                       r"Runtime\.getRuntime|\bProcessBuilder\b")
CALL = re.compile(r"""(?:system|popen|exec\w{0,10}|check_output|run|passthru|eval)\s{0,5}\(\s{0,5}\[?\s{0,5}['"]([^'"]{1,1000})""")
# Names that no greeting contains count on a line of their own. The rest are also words, so they need a shell separator before them.
PROGRAMS = r"id|whoami|uname|hostname|ifconfig|netstat|printenv|curl|wget|nslookup|base64|bash|powershell|python3?|perl|nc|ls|pwd"
WORDS = r"echo|printf|cat|head|tail|ping|sh|env|sleep|ps|ip|find|grep|touch|dir|type|php|node|ruby|which"
COMMAND = re.compile(rf"(?:^|[\n&])[ \t]{{0,8}}(?:{PROGRAMS})(?=[ \t]{{1,8}}[-/|&;<>]|[ \t]{{0,8}}(?:$|[\n;|&]))"
                     rf"|(?:;|\||&&|`|\$\()[ \t]{{0,8}}(?:{PROGRAMS}|{WORDS})(?![\w-])|(?:^|\n)[ \t]{{0,8}}(?:echo|cat|curl|wget|ping)[ \t]{{1,8}}[^\n]{{0,200}}(?:[;|<>]|&&)")
ARITHMETIC = re.compile(r"\s{0,20}(\d{1,6})\s{0,20}([*+-])\s{0,20}(\d{1,6})\s{0,20}")
REDIRECT = re.compile(r"\s{0,5}\d?>{1,2}\s{0,5}(?:&\d|[^\s;|&]{1,200})")
REPLIES = {
    "id": "uid=1000(shop) gid=1000(shop) groups=1000(shop)", "whoami": "shop", "hostname": "shop-web-1", "pwd": "/srv/shop",
    "ls": "app\nconfig.ini\ninvoices\nrequirements.txt\nstatic", "env": "APP_ENV=production\nHOME=/srv/shop\nPATH=/usr/local/bin:/usr/bin:/bin",
    "curl": "curl: (6) Could not resolve host", "wget": "wget: unable to resolve host address", "sleep": "",
}


def reply_to(command):
    """The line a fake shell prints for one command, or None for a program it does not know."""
    program, _, rest = command.strip().partition(" ")
    program, rest = posixpath.basename(program), rest.strip()
    if program in ("echo", "printf"):
        return re.sub(r"^(?:-[neE]{1,3}\s{1,5}){1,3}", "", rest).replace('"', "").replace("'", "")
    if program == "uname":
        return "Linux shop-web-1 6.1.0-28-amd64 #1 SMP Debian x86_64 GNU/Linux" if rest else "Linux"
    if program in ("cat", "head", "tail"):
        paths = [path for path in rest.split() if not path.startswith("-") and not path.isdecimal()]
        return "\n".join(VIRTUAL_FILES.get(posixpath.normpath(posixpath.join("/srv/shop", path)), f"{program}: {path}: No such file or directory")
                         for path in paths)
    return REPLIES.get({"printenv": "env"}.get(program, program))


def shell_output(text):
    """Fixed text for the commands in the input. No command runs; the reply only keeps a client sending more of them."""
    inner = re.search(r"\$\(([^)]{1,1000})\)|`([^`]{1,1000})`", text)
    if inner:
        text = inner[1] or inner[2]
    lines, operator = [], ""
    for part in re.split(r"(\|\||&&|[;&\n])", REDIRECT.sub("", text))[:200]:
        if part in ("||", "&&", ";", "&", "\n"):
            operator = part
        elif part.strip() and operator != "||":  # What stands after || runs only on failure.
            stages = [stage for stage in part.split("|") if stage.strip()]
            shown = next((reply for reply in map(reply_to, stages) if reply is not None), None)
            if shown is None:
                shown = f"sh: 1: {stages[0].split()[0]}: not found" if operator and stages else part.strip()
            lines.append(shown)
    return "\n".join(lines)[:4000]


def code(value):
    """Recognise a template expression or an OS command in a gift message. Nothing here is executed."""
    text = value[:LIMIT].replace("\r\n", "\n").strip()
    template = CODE_TEMPLATE.search(text)
    language = CODE_LANG.search(text)
    if not (template or language or COMMAND.search(text)):
        return None
    technique = "template_injection" if template else "command_injection"
    call = CALL.search(text)
    if language:
        result = shell_output(call[1]) if call else ""
    elif template:
        expression = next(group for group in template.groups() if group)
        found = ARITHMETIC.fullmatch(expression)
        if not found:
            # An unknown name renders as nothing, as in a real template.
            return Attempt(technique, vulnerable_reply=(200, pages.gift_page(text, escape(CODE_TEMPLATE.sub("", text)))))
        left, right = int(found[1]), int(found[3])
        value = {"*": left * right, "+": left + right, "-": left - right}[found[2]]
        return Attempt(technique, True, pages.gift_page(text, escape(CODE_TEMPLATE.sub(str(value), text, count=1))))
    else:
        result = shell_output(text)
    return Attempt(technique, True, pages.gift_page(text, f"<pre>{escape(result)}</pre>"))


def webshell(value):
    """Return a deterministic shell-like reply. The supplied text is never executed."""
    text = value[:LIMIT].replace("\r\n", "\n").strip()
    if not text:
        return None
    language = CODE_LANG.search(text)
    call = CALL.search(text)
    command = call[1] if language and call else text
    result = shell_output(command)
    if result == command.strip():
        program = command.strip().split(maxsplit=1)[0] if command.strip() else "command"
        result = f"sh: 1: {program}: not found"
    return Attempt("webshell_command", True, result)
