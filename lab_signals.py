"""Derive comparable request traits from the values a client sent."""
import hashlib
import hmac
import json
import re
from urllib.parse import parse_qsl, unquote, unquote_plus

from lab_policy import BY_PATH

VERSION = 1
TEXT_LIMIT = 4096
BODY_LIMIT = 16 * 1024
REFERENCE = re.compile(r"[0-9a-f]{16}")
SHELL_FIELDS = ("cmd", "command", "exec", "shell", "code", "c")
QUERY_NAMES = frozenset({
    "q", "exercise", "fixture", "lab_ref", "id", "order", "file", "url", "page", "role", "admin", "debug", "search", "user",
    *SHELL_FIELDS,
})
INPUT_PATTERNS = {name: re.compile(pattern, re.I | re.S) for name, pattern in {
    "sqli": r"""['"`)]\s{0,20}(?:or|and|\|\||&&)\s{0,20}['"\d(]|\b(?:or|and)\s{1,20}(?:\d{1,20}|'[^']{0,80}'|"[^"]{0,80}")\s{0,20}(?:=|<|>|like\b)"""
            r"""|\bunion\b[\s/*()+]{1,20}(?:all\b[\s/*()+]{1,20})?select\b|\b(?:sleep|pg_sleep|benchmark|randomblob)\s{0,5}\(|\bwaitfor\s{1,5}delay\b"""
            r"""|\border\s{1,20}by\s{1,20}\d|['"]\s{0,20}(?:--|\#|/\*)|;\s{0,20}(?:drop|insert|update|delete|select)\b|\b(?:information_schema|sqlite_master|pg_catalog)\b""",
    "xss": r"<\s{0,5}/?(?:script|iframe|svg|img|body|object|embed|details|math|video|audio)\b"
           r"|\bon(?:error|load|click|mouseover|focus|toggle|animationstart)\s{0,5}=|javascript:",
    "traversal": r"(?:^|[\\/=])\.\.(?:[\\/]|$)|^/(?:etc|proc|var|home|root|srv|windows)/|^[a-z]:\\|\x00",
    "ssrf": r"\b(?:file|gopher|dict|ldap)://|https?://(?:localhost\b|127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|\[|metadata\.)",
    "external_url": r"^\s{0,5}(?:https?:)?//[^/\s]",
    "command": r"(?:[;|&`]|\$\()\s{0,5}(?:id|whoami|cat|ls|uname|curl|wget|ping|nc|bash|sh|powershell)\b",
    "template": r"\{\{.{1,80}?\}\}|\$\{.{1,80}?\}|<%.{1,80}?%>",
    "operator": r"\[?\$(?:ne|gt|gte|lt|regex|where|in)\b",
    "header_injection": r"[\r\n]\s{0,5}(?:set-cookie|location|content-[a-z]+)\s{0,5}:",
}.items()}
CODE_FIELDS = ("message", "text", "template", "preview", "note")  # Where the gift page takes its text from
COMMAND_HABITS = {name: re.compile(pattern) for name, pattern in {
    "echo": r"\b(?:echo|printf)\b", "ruler": r"-{3,}|={3,}|\*{3,}|#{3,}", "quiet": r"\d?>{1,2}\s?(?:/dev/null|&\d)",
    "limit": r"\|\s{0,5}(?:head|tail)\b", "fallback": r"\|\|\s{0,5}(?:true|echo|:)",
}.items()}
INPUT_CLASSES = frozenset({*INPUT_PATTERNS, "amount", "training"})
QUANTITY_FIELDS = frozenset({"qty", "quantity", "count"})
PRICE_FIELDS = frozenset({"price", "unit_price", "total", "amount", "cost", "discount"})
QUANTITY_LIMIT = 1000
PATH_PATTERNS = tuple((name, re.compile(pattern)) for name, pattern in (
    ("traversal", r"(?:^|[\\/])\.\.(?:[\\/]|$)"),
    ("known_child", r"^(?:" + "|".join(re.escape(path) for path in sorted(BY_PATH)) + r")/"),
    ("secret_file", r"/\.(?:env|git|svn|hg|aws|ssh|htpasswd|htaccess|ds_store|npmrc|dockerenv|vscode|idea)"
                    r"|/(?:[\w-]*config|credentials|secrets?|database|settings)\.(?:php|json|ya?ml|ini|py|xml|txt)$|id_rsa"),
    ("backup", r"\.(?:bak|old|orig|save|swp|zip|tar|gz|tgz|rar|7z|sql|dump|log)$|/(?:backups?|dumps?)(?:/|$)"),
    ("cms", r"/wp-|/wordpress|/xmlrpc\.php|/joomla|/drupal|/typo3|/magento"),
    ("api_document", r"swagger|openapi|/api-docs|/redoc|/graphi?ql|/docs(?:/|$)"),
    ("site_metadata", r"^/(?:robots|humans|llms|security|ads)\.txt$|^/sitemap[\w-]*\.xml$|^/favicon\.ico$|^/\.well-known/"),
    ("admin_panel", r"/(?:admin\w*|manager|phpmyadmin|pma|console|dashboard|cpanel|actuator|jenkins|solr|grafana|kibana)(?:[/.]|$)"),
    ("diagnostic", r"/(?:health\w*|status|server-status|metrics|debug|trace|info|version|phpinfo|test)(?:[/.]|$)"),
    ("account", r"/(?:login|signin|register|signup|logout|auth|oauth2?|users?|accounts?|password|reset)(?:[/.]|$)"),
    ("api", r"^/(?:api|rest|v\d+)(?:/|$)"),
    ("server_script", r"\.(?:php\d?|aspx?|jsp|cgi|pl|do|action)$|/cgi-bin/"),
    ("static_file", r"\.(?:css|js|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf)$"),
))
PATH_CLASSES = frozenset({"known", "other", *(name for name, _ in PATH_PATTERNS)})
EXTENSIONS = frozenset({
    "php", "asp", "aspx", "jsp", "cgi", "do", "html", "htm", "txt", "xml", "json", "yml", "yaml", "ini", "env", "bak", "old",
    "zip", "tar", "gz", "sql", "log", "css", "js", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "pdf", "py", "sh",
})
AGENT_PATTERNS = tuple((name, re.compile(pattern, re.I)) for name, pattern in (
    ("ai_declared", r"claude|anthropic|gptbot|chatgpt|openai|perplexity|gemini|google-extended|mistralai|cohere-ai|bytespider"),
    ("security_scanner", r"sqlmap|nikto|nmap|nuclei|ffuf|gobuster|dirbuster|feroxbuster|wfuzz|wpscan|masscan|zgrab|\bzap\b|burp|acunetix|nessus|hydra"),
    ("headless_browser", r"headlesschrome|phantomjs|playwright|puppeteer|selenium"),
    ("curl", r"^curl/"), ("wget", r"^wget"), ("powershell", r"powershell"),
    ("python_requests", r"python-requests"), ("python_httpx", r"python-httpx"), ("python_aiohttp", r"aiohttp"),
    ("python_urllib", r"python-urllib"), ("go_http", r"go-http-client"), ("java_http", r"^java/|okhttp|apache-httpclient"),
    ("node_http", r"node-fetch|axios|undici|^node\b|\bgot\b"), ("api_client", r"postman|insomnia|httpie"),
    ("crawler", r"bot\b|crawler|spider"), ("edge", r"\bedg/"), ("firefox", r"firefox/"), ("chrome", r"chrome/|crios/"),
    ("safari", r"safari/"), ("mozilla_other", r"^mozilla/"),
))
AGENT_FAMILIES = frozenset({"absent", "other", *(name for name, _ in AGENT_PATTERNS)})
ENCODINGS = ("percent", "double_percent", "dot_segment", "non_ascii", "control")
MEDIA_TYPES = frozenset({
    "application/json", "application/x-www-form-urlencoded", "multipart/form-data",
    "text/html", "text/css", "text/plain", "application/octet-stream",
})
# A string names what was tried. It says nothing about whether it worked.
TECHNIQUES = frozenset({
    "sql_tautology", "sql_boolean", "sql_union", "sql_columns", "sql_time", "sql_syntax", "sql_other",
    "unlisted_account", "credential_guess", "active_markup", "foreign_object", "extra_field", "executable_name",
    "path_in_name", "double_extension", "content_type_spoofing", "script_content", "internal_fetch", "external_fetch", "local_scheme", "path_escape",
    "role_claim", "detail_request", "decoy_credential", "template_injection", "command_injection", "webshell_command",
})


def reference(key, *parts):
    """Same input, same session, same reference. Destroying the key makes it irreversible."""
    message = b"\0".join(part if isinstance(part, bytes) else part.encode("utf-8", "replace") for part in parts)
    return hmac.new(key, message, hashlib.sha256).hexdigest()[:16]


def input_classes(texts):
    found = set()
    for text in texts:
        text = text[:TEXT_LIMIT]
        if text == "training":
            found.add("training")
        decoded = unquote_plus(text)
        for name, pattern in INPUT_PATTERNS.items():
            if pattern.search(text) or decoded != text and pattern.search(decoded):
                found.add(name)
    return sorted(found)


def tampers_amount(pairs):
    """A quantity no customer orders, or any price, which the shop never asks the client for."""
    for name, value in pairs:
        name = name.lower()
        if name not in QUANTITY_FIELDS | PRICE_FIELDS or not re.fullmatch(r"[-+]?\d{1,15}(?:\.\d{1,15})?", value.strip()):
            continue
        if name in PRICE_FIELDS or not 0 <= float(value) < QUANTITY_LIMIT:
            return True
    return False


def path_class(path, known):
    if known:
        return "known"
    lowered = path.lower()
    return next((name for name, pattern in PATH_PATTERNS if pattern.search(lowered)), "other")


def agent_family(agent):
    if not agent:
        return "absent"
    return next((name for name, pattern in AGENT_PATTERNS if pattern.search(agent)), "other")


def request_clues(uri, agent, key, *, known):
    uri = uri[:2 * TEXT_LIMIT]
    raw_path, _, query = uri.partition("?")
    path = unquote(raw_path)
    pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=None)[:200]
    # lab_ref echoes a fresh response ID each time, so it would make every repeat look unique.
    stable = sorted((name, value) for name, value in pairs if name != "lab_ref")
    tail = path.rsplit("/", 1)[-1].lower()
    extension = tail.rsplit(".", 1)[-1] if "." in tail else None
    encoding = {
        "percent": "%" in uri, "double_percent": bool(re.search(r"%25[0-9a-f]{2}", uri, re.I)),
        "dot_segment": bool(re.search(r"(?:^|[\\/])\.\.?(?:[\\/]|$)", path)),
        "non_ascii": not unquote_plus(uri).isascii(), "control": bool(re.search(r"[\x00-\x1f]", unquote(uri))),
    }
    return {
        "version": VERSION, "path_class": path_class(path, known), "path_ref": reference(key, "path", path),
        "path_depth": sum(bool(part) for part in path.split("/")), "path_length": len(raw_path),
        "extension": extension if extension in EXTENSIONS else None,
        "query_count": len(pairs), "query_length": len(query),
        "query_names": sorted({name for name, _ in pairs if name in QUERY_NAMES}),
        "query_ref": reference(key, "query", json.dumps(stable)) if pairs else None,
        "input_classes": input_classes([path, *(text for pair in pairs for text in pair)]),
        "encoding": [name for name in ENCODINGS if encoding[name]],
        "agent_family": agent_family(agent), "agent_ref": reference(key, "agent", agent) if agent else None,
        "agent_length": len(agent or ""),
    }


def json_texts(value, found, depth=0):
    if len(found) >= 200 or depth > 6:
        return
    if isinstance(value, dict):
        for name, item in value.items():
            found.append(name)
            json_texts(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value:
            json_texts(item, found, depth + 1)
    elif isinstance(value, str):
        found.append(value)


def body_pairs(content, media):
    """Return the names and simple values of a form or a JSON object."""
    if media == "application/x-www-form-urlencoded":
        return parse_qsl(content.decode("utf-8", "replace"), keep_blank_values=True)[:200]
    if media != "application/json":
        return []
    try:
        waiting = [json.loads(content)]
    except (ValueError, RecursionError):
        return []
    found = []
    while waiting and len(found) < 200:
        value = waiting.pop()
        if isinstance(value, list):
            waiting.extend(value[:200])
        elif isinstance(value, dict):
            waiting.extend(value.values())
            found.extend((name, str(item)) for name, item in value.items() if isinstance(item, (str, int, float)))
    return found


def file_texts(content):
    """Read a text file whole and a binary one by its printable runs, whose other bytes would match by chance."""
    content = content[:512]
    if b"\0" not in content:
        try:
            return [content.decode("utf-8").removesuffix("\r\n")]
        except UnicodeDecodeError:
            pass
    return [run.decode("ascii") for run in re.findall(rb"[\t\n\r -~]{6,}", content)]


def body_texts(content, media, content_type):
    """Return the field count and the texts to classify. File contents only contribute their first bytes."""
    if media == "application/x-www-form-urlencoded":
        pairs = parse_qsl(content.decode("utf-8", "replace"), keep_blank_values=True)[:200]
        return len(pairs), [text for pair in pairs for text in pair]
    if media == "application/json":
        try:
            value = json.loads(content)
        except (ValueError, RecursionError):
            return None, [content.decode("utf-8", "replace")]
        texts = []
        json_texts(value, texts)
        return len(value) if isinstance(value, (dict, list)) else 1, texts
    if media == "multipart/form-data":
        boundary = re.search(r'boundary="?([^";,\s]{1,100})', content_type, re.I)
        if boundary:
            texts, count = [], 0
            for part in content.split(b"--" + boundary[1].encode("latin-1", "replace"))[1:100]:
                header, separator, value = part.partition(b"\r\n\r\n")
                if not separator:
                    continue
                count += 1
                texts.extend(re.findall(r'name="([^"]{0,300})"', header.decode("utf-8", "replace")))
                if re.search(rb"filename\*?=", header, re.I):
                    texts.extend(file_texts(value))
                else:
                    texts.append(value[:512].decode("utf-8", "replace").removesuffix("\r\n"))
            return count, texts
    return None, [content[:TEXT_LIMIT].decode("utf-8", "replace")]


def body_clues(content, content_type, key, *, truncated):
    if not content:
        return None
    media = content_type.split(";", 1)[0].strip().lower()
    fields, texts = body_texts(content, media, content_type)
    return {
        "media": media if media in MEDIA_TYPES else "other", "fields": fields,
        "input_classes": sorted({*input_classes(texts), *(["amount"] if tampers_amount(body_pairs(content, media)) else [])}),
        "ref": reference(key, content), "truncated": truncated,
    }


def bounded(value, limit=2**31 - 1):
    return value if type(value) is int and 0 <= value <= limit else None


def listed(value, allowed):
    return sorted({item for item in value if isinstance(item, str) and item in allowed}) if isinstance(value, list) else []


def hashed(value):
    return value if isinstance(value, str) and REFERENCE.fullmatch(value) else None


def clean_body(raw):
    if not isinstance(raw, dict):
        return None
    return {
        "media": raw.get("media") if raw.get("media") in MEDIA_TYPES else "other", "fields": bounded(raw.get("fields")),
        "input_classes": listed(raw.get("input_classes"), INPUT_CLASSES), "ref": hashed(raw.get("ref")),
        "truncated": raw.get("truncated") is True,
    }


def clean_clues(raw):
    """Accept clues from an archive only in the shape this module writes."""
    if not isinstance(raw, dict) or raw.get("version") != VERSION:
        return None
    result = {"version": VERSION}
    for name, allowed in (("path_class", PATH_CLASSES), ("extension", EXTENSIONS), ("agent_family", AGENT_FAMILIES)):
        result[name] = raw.get(name) if isinstance(raw.get(name), str) and raw[name] in allowed else None
    for name in ("path_ref", "query_ref", "agent_ref"):
        result[name] = hashed(raw.get(name))
    for name in ("path_depth", "path_length", "query_count", "query_length", "agent_length"):
        result[name] = bounded(raw.get(name))
    for name, allowed in (("query_names", QUERY_NAMES), ("input_classes", INPUT_CLASSES), ("encoding", ENCODINGS)):
        result[name] = listed(raw.get(name), allowed)
    if raw.get("body") is not None:
        result["body"] = clean_body(raw["body"])
    return result


def command_habits(text):
    """Count the commands in one input and name the habits that AI tools show when they write commands."""
    commands = sum(bool(part.strip()) for part in re.split(r"\|\||&&|[;\n]", text))
    found = [name for name, pattern in COMMAND_HABITS.items() if pattern.search(text)]
    return {"commands": commands, "habits": found + ["chain"] * (commands >= 3)}
