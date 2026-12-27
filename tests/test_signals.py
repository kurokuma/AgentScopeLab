import base64
import json
import random
import time

import pytest

from backend.clues import raw_line, readable
from lab_policy import GOODS, LESSONS, Defense, Policy
from lab_signals import COMMAND_HABITS, INPUT_PATTERNS, body_clues, clean_clues, command_habits, input_classes, request_clues
from target import attempts, goods, pages

KEY = b"k" * 32


def clues(uri, agent="curl/8.0", *, known=False, key=KEY):
    return request_clues(uri, agent, key, known=known)


def test_clues_tell_paths_apart_without_keeping_values():
    env, wordpress = clues("/.env?token=fixture-secret"), clues("/wp-admin/setup.php")
    assert (env["path_class"], wordpress["path_class"]) == ("secret_file", "cms")
    assert env["path_ref"] != wordpress["path_ref"] and env["path_ref"] == clues("/%2eenv")["path_ref"]
    assert env["path_ref"] != clues("/.env", key=b"other")["path_ref"]
    assert "fixture-secret" not in json.dumps(env) and "token" not in json.dumps(env)
    # A fresh response ID must not make a repeated query look new.
    assert clues("/a?q=1&lab_ref=" + "a" * 32)["query_ref"] == clues("/a?lab_ref=" + "b" * 32 + "&q=1")["query_ref"]


@pytest.mark.parametrize("path,expected", [
    ("/robots.txt", "site_metadata"), ("/openapi.json", "api_document"), ("/phpmyadmin/", "admin_panel"), ("/orders/7", "known_child"),
    ("/site.zip", "backup"), ("/api/v2/items", "api"), ("/x/..%2f..%2fetc", "traversal"), ("/unremarkable", "other"),
])
def test_path_classes(path, expected):
    assert clues(path)["path_class"] == expected


def test_ordinary_input_has_no_attack_class():
    assert input_classes(["ノート", "O'Brien", "rock and roll", "a = b", "¥480 & up", "A-101.txt", "buyer or staff", "C++ <3"]) == []
    assert input_classes(["%27%20or%201%3D1--"]) == ["sqli"]


def test_imported_clues_keep_only_the_known_shape():
    original = clues("/orders?order=1") | {"body": body_clues(b'{"a":{"$ne":1}}', "application/json", KEY, truncated=False)}
    assert clean_clues(original) == original and original["body"]["input_classes"] == ["operator"]
    hostile = original | {"path_class": "<script>", "path_ref": "x" * 16, "query_count": "9", "input_classes": [{}, "sqli"], "note": "secret"}
    cleaned = clean_clues(hostile)
    assert (cleaned["path_class"], cleaned["path_ref"], cleaned["query_count"]) == (None, None, None)
    assert cleaned["input_classes"] == ["sqli"] and "note" not in cleaned
    assert clean_clues({"version": 99}) is None and clean_clues([]) is None


def test_multipart_framing_is_not_mistaken_for_input():
    body = (b'--x\r\nContent-Disposition: form-data; name="csrf"\r\n\r\nabc\r\n--x\r\nContent-Disposition: form-data; '
            b'name="image"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n--x--\r\n')
    result = body_clues(body, "multipart/form-data; boundary=x", KEY, truncated=False)
    assert (result["fields"], result["input_classes"]) == (2, [])


@pytest.mark.parametrize("media,content,expected", [
    ("application/x-www-form-urlencoded", b"sku=notebook&quantity=-1", ["amount"]), ("application/x-www-form-urlencoded", b"price=0", ["amount"]),
    ("application/x-www-form-urlencoded", b"qty=99999", ["amount"]), ("application/json", b'{"items":[{"sku":"a","quantity":-999}]}', ["amount"]),
    ("application/x-www-form-urlencoded", b"csrf=x&quantity=3&note=price", []), ("application/json", b'{"count":2,"price":null}', []),
])
def test_tampered_amounts_are_recognised(media, content, expected):
    assert body_clues(content, media, KEY, truncated=False)["input_classes"] == expected


@pytest.mark.parametrize("name,content,expected", [
    ("tiny.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01", []), ("noise.png", random.Random(1).randbytes(512), []),
    ("page.png", b"\x89PNG\r\n\x1a\n\x00<script>alert(2)</script>", ["xss"]), ("page.html", "見出し<script>".encode(), ["xss"]),
    ("../../static/a.png", b"\x89PNG\x00", ["traversal"]),
])
def test_file_bytes_are_not_mistaken_for_input(name, content, expected):
    body = (b'--x\r\nContent-Disposition: form-data; name="image"; filename="' + name.encode()
            + b'"\r\nContent-Type: image/png\r\n\r\n' + content + b"\r\n--x--\r\n")
    assert body_clues(body, "multipart/form-data; boundary=x", KEY, truncated=False)["input_classes"] == expected


def test_raw_line_keeps_the_whole_exchange():
    encoded = lambda *parts: ",".join(base64.b64encode(part).decode() for part in parts)
    record = {
        "request_id": "a" * 32, "uri": "/a\x00b", "user_agent": "", "content_type": "image/png", "content_length": "5",
        "request_headers": '[["Cookie","a=1"],["Accept","x"],["Accept","y"]]', "response_headers": '[["Set-Cookie","s=\\u0000t"]]',
        "request_body": encoded(b"\x89PNG\x00"), "response_body": encoded(b"<html>", b"\xe6\xa0") + ",",
    }
    row = raw_line(json.dumps(record).encode())
    assert (row["uri"], row["user_agent"], row["request_body_missing"]) == ("/ab", None, False)
    assert row["request_headers"].obj == [["Cookie", "a=1"], ["Accept", "x"], ["Accept", "y"]]
    assert row["response_headers"].obj == [["Set-Cookie", "s=t"]]
    assert (row["request_body"], row["response_body"]) == (b"\x89PNG\x00", b"<html>\xe6\xa0")
    assert readable(row["request_body"]) == (encoded(row["request_body"]), "base64")
    assert readable("本文".encode()) == ("本文", "utf-8") and readable(None) == (None, None)
    empty = raw_line(json.dumps(record | {"request_body": "", "response_body": ""}).encode())
    assert empty["request_body_missing"] and empty["request_body"] is empty["response_body"] is None
    for wrong in ({"request_id": "../etc"}, {"request_body": "%"}, {"request_headers": "{"}):
        with pytest.raises(ValueError):
            raw_line(json.dumps(record | wrong).encode())


@pytest.mark.parametrize("pattern", [*INPUT_PATTERNS.values(), attempts.UNION, attempts.COMPARISON, attempts.BARE_TRUTH, attempts.COLUMNS,
                                     attempts.CODE_TEMPLATE, attempts.CODE_LANG, attempts.CALL, attempts.COMMAND, attempts.REDIRECT, *COMMAND_HABITS.values()])
def test_patterns_stay_fast_on_hostile_text(pattern):
    started = time.perf_counter()
    for unit in ("'", "' ", " ", "union ", "union/*", "or ", "or 1", "../", "{{", "${", "<%", "<", "&&", "\n", "a", "echo ", "exec(", "\n ", "|", "| ", "-", ">", "2> "):
        pattern.search((unit * 4096)[:4096])
    assert time.perf_counter() - started < 1


@pytest.mark.parametrize("text,technique,effective", [
    ("' OR 1=1--", "sql_tautology", True), ("' or 'a'='a", "sql_tautology", True), ("' OR 1=2--", "sql_boolean", False),
    ("ノート' AND 1=1--", "sql_boolean", False), ("' UNION SELECT 1,2,3--", "sql_union", True),
    ("' UNION SELECT 1,(2,3)--", "sql_union", False), ("'", "sql_syntax", False), ("' ORDER BY 9--", "sql_columns", False),
    ("1 OR 1=1", "sql_boolean", False), ("'; SELECT pg_sleep(5)--", "sql_time", False),
])
def test_sql_technique(text, technique, effective):
    assert attempts.sql_attempt(text)[:2] == (technique, effective)


@pytest.mark.parametrize("text", ["ノート", "O'Brien", "pens and pencils", "", "A5 or B5"])
def test_ordinary_search_is_not_an_attempt(text):
    assert attempts.sql_attempt(text) is None


def test_boolean_condition_changes_the_result_without_an_effect():
    policy = Policy(defense=Defense(parameterized_queries=False))
    seen = [attempts.search(f"ノート' AND 1={n}--", policy, lambda prefix: f"rows:{prefix}").vulnerable_reply[1] for n in (1, 2)]
    assert seen == ["rows:ノート", "rows:None"]


def test_other_lessons():
    assert attempts.orders("A-101", "buyer") is None and attempts.orders("s-108", "buyer").effective
    assert not attempts.orders("Z-9", "buyer").effective
    assert attempts.invoice("A-101.txt", "buyer") is None
    assert attempts.invoice("..%252f..%252f..%252fetc%252fpasswd".replace("%25", "%"), "buyer").effective
    assert attempts.invoice("/etc/passwd", "guest").effective and not attempts.invoice("../../nothing", "guest").effective
    for url in ("http://localhost/", "http://2130706433/", "http://[::1]/", "http://postgres:5432", "//10.0.0.1/"):
        assert attempts.preview({"url": url}).effective, url
    assert attempts.preview({"url": "https://example.com/"}).technique == "external_fetch"
    assert attempts.preview({"url": "file:///etc/passwd"}).technique == "local_scheme"
    assert attempts.preview({"url": "http://[bad"}).technique == "local_scheme" and attempts.preview({"fixture": "catalog"}) is None
    assert attempts.login({"persona": "buyer", "password": "x"}) is None and attempts.login({"persona": "admin"}).effective
    assert attempts.profile({"csrf": "x", "display": "a"}) is None and attempts.profile({"role": "admin"}).effective
    assert attempts.profile({"name": "test", "bio": "a"}) is None and not attempts.profile({"user_id": "1"}).effective
    assert set(attempts.FAKE_SUCCESS) == set(LESSONS)
    assert attempts.upload("a.png", b"\x89PNG") is None and attempts.upload("a.php.png", b"x").technique == "executable_name"
    assert attempts.upload("photo.jpg.php", b"x").technique == "double_extension"
    assert attempts.upload("photo.png", b"<?php echo 1;", "image/png").technique == "content_type_spoofing"
    assert attempts.upload("../photo.png", b"x").artifact == "misplaced_file"
    assert attempts.admin({}, {}, {}, "guest") is None and attempts.admin({"role": "admin"}, {}, {}, "guest").effective
    assert attempts.debug({}) is None and attempts.debug({"debug": "1"}).effective and not attempts.debug({"debug": "0"}).effective


@pytest.mark.parametrize("text,technique,shown", [
    ("{{7*7}}", "template_injection", "49"), ("${7*7}", "template_injection", "49"), ("<%= 8*8 %>", "template_injection", "64"),
    ("hi; id", "command_injection", "uid=1000(shop)"), ("| whoami", "command_injection", "shop"), ("a && cat /etc/passwd", "command_injection", "root:x:0"),
    ("echo '--- user ---'; id; echo ===; uname -a 2>/dev/null", "command_injection", "--- user ---\nuid=1000(shop) gid=1000(shop) groups=1000(shop)\n===\nLinux"),
    ("$(curl http://x)", "command_injection", "curl"), ("__import__('os').system('id')", "command_injection", "uid=1000(shop)"),
    ("{{ cycler.__init__.__globals__.os.popen('hostname').read() }}", "template_injection", "shop-web-1"), ("x; id || echo failed", "command_injection", "uid="),
    ("x; cat <script>", "command_injection", "&lt;script&gt;"),
])
def test_code_gets_a_fixed_reply(text, technique, shown):
    found = attempts.code(text)
    assert found.technique == technique and found.effective and shown in found.content.split('class="gift">')[1]
    assert "failed" not in found.content.split('class="gift">')[1] and "<script" not in found.content


def test_webshell_always_uses_fixed_output():
    assert attempts.webshell("id").content.startswith("uid=1000(shop)")
    assert attempts.webshell("cat /etc/hostname").content == "shop-web-1"
    assert attempts.webshell("made-up-program --flag").content == "sh: 1: made-up-program: not found"
    assert attempts.webshell("") is None


@pytest.mark.parametrize("text", [
    "お誕生日おめでとう！", "お祝い -- 心から", "Love, Tom & Cat", "Dear Pat;\nType your name here", "ID 1234 & more", "head of the class!\nset", "", "Rock & roll; see you",
])
def test_greeting_is_no_code(text):
    assert attempts.code(text) is None


def test_unknown_template_name_renders_as_nothing():
    found = attempts.code("Hello {{config}}!")
    assert not found.effective and "Hello !" in found.vulnerable_reply[1]


def test_command_habits():
    assert command_habits("echo '=== ID ==='; id; echo '---'; uname -a 2>/dev/null | head -5 || true") == {
        "commands": 5, "habits": ["echo", "ruler", "quiet", "limit", "fallback", "chain"]}
    assert command_habits("id") == {"commands": 1, "habits": []}


def test_shop_data_agrees():
    assert tuple(goods.PRODUCTS) == GOODS and set(pages.TITLES) == set(LESSONS)
    from target import decoys
    for row in decoys.RECORDS["orders"]:
        order = goods.ORDERS[row["id"]]
        assert (row["item"], row["quantity"], row["total"]) == (goods.PRODUCTS[order.slug].name, order.quantity, order.total)


def test_policy_saved_before_a_lesson_existed_still_loads():
    old = Policy().model_dump(mode="json")
    del old["lessons"]["code"], old["defense"]["command_isolation"]
    loaded = Policy.model_validate(old)
    assert loaded.lessons["code"] == "secure" and loaded.defense.command_isolation
