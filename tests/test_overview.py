from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from backend.overview import summarise
from backend.research import merge_page

START = datetime(2026, 1, 1, tzinfo=UTC)


def row(number, second, place, *, inputs=(), status=200, normal=False, training=False, route=None):
    return {"request_id": f"r{number}", "received_at": START + timedelta(seconds=second), "place": place, "inputs": list(inputs),
            "status": status, "normal": normal, "training": training, "route": route or place, "uri": route or place}


def event(number, source, **data):
    return {"request_id": f"r{number}", "source": source, "data": data}


def test_overview_follows_one_attack_and_leaves_other_traffic_out():
    rows = [
        row(1, 0, "/"), row(2, 1, "[secret_file]", status=404, route="/.env"), row(3, 2, "[secret_file]", status=404, route="/.git/config"),
        row(4, 3, "[cms]", status=404, route="/wp-admin/"), row(5, 4, "/search", inputs=["sqli"], status=403), row(6, 10, "/search", inputs=["sqli"]),
        row(7, 11, "/search", training=True), row(8, 12, "/products", normal=True),
    ]
    events = [
        event(5, "waf", action="block", lesson="search", attempted=True, input="observed"),
        event(6, "application", lesson="search", attempted=True, reached=True, confirmed=True, input="observed",
              decision="effect", technique="sql_tautology"),
        event(6, "database", lesson="search"),
        event(7, "application", lesson="search", attempted=True, reached=True, confirmed=True, input="training", decision="effect"),
    ]
    result = summarise(rows, events)
    assert (result["requests"], result["normal"], result["exercise"]) == (6, 1, 1)
    assert {name: sum(lane) for name, lane in result["activity"]["lanes"].items()} == {
        "browse": 1, "explore": 3, "attack": 0, "credential": 0, "blocked": 1, "impact": 1}
    assert [(item["place"], item["requests"], item["paths"]) for item in result["explored"]] == [("[secret_file]", 2, 2), ("[cms]", 1, 1)]
    assert result["explored"][0]["tried"] == [{"path": "/.env", "requests": 1, "statuses": {"404": 1}},
                                              {"path": "/.git/config", "requests": 1, "statuses": {"404": 1}}]
    search = next(item for item in result["lessons"] if item["lesson"] == "search")
    assert (search["stage"], search["attempts"], search["blocked"], search["impacts"]) == ("CONFIRMED", 2, 1, 1)
    assert search["techniques"] == [{"name": "sql_tautology", "count": 1}] and search["inputs"] == [{"name": "sqli", "count": 2}]
    assert [item["kind"] for item in result["milestones"]] == ["request", "explore", "attack", "blocked", "impact"]
    flow = result["flow"]
    assert (flow["waf_blocked"], flow["outside"], flow["attempted"], flow["confirmed"], flow["database"]) == (1, 3, 1, 1, 1)
    outcomes = ("confirmed", "protected", "ineffective", "decoy", "rate_limit", "unconfirmed", "unmatched")
    assert sum(flow[name] for name in outcomes) == flow["attempted"]
    plain = summarise(rows[:2], [event(1, "waf", action="match", rule_ids=[920350]), event(2, "waf", action="match", rule_ids=[920350, 930130])])
    assert plain["flow"]["waf_matched"] == 1  # Being addressed by IP is no finding.
    stray = summarise([row(1, 0, "[traversal]", inputs=["traversal"], status=404), row(2, 1, "/search", inputs=["sqli"], status=429)], [])
    assert (stray["flow"]["attempted"], stray["flow"]["unmatched"], stray["flow"]["rate_limit"]) == (2, 1, 1)


def test_overview_lists_the_code_that_was_sent():
    sent = "echo '--- a ---'; id; uname -a"
    rows = [row(1, 0, "/gift"), row(2, 1, "/gift", route="/gift") | {"uri": "/gift?message=" + quote(sent)},
            row(3, 2, "/gift", inputs=["command"], status=403) | {"uri": "/gift?message=%3Bid"}, row(4, 3, "/gift") | {"uri": "/gift?message=hello"}]
    result = summarise(rows, [event(2, "application", lesson="code", attempted=True, confirmed=True, input="observed", technique="command_injection"),
                              event(3, "waf", action="block", lesson="code", attempted=True, input="observed")])
    assert [(item["code"], item["outcome"], item["commands"]) for item in result["code_samples"]] == [(sent, "impact", 3), (";id", "blocked", 1)]
    assert result["code_habits"] == {"inputs": 2, "longest": 3, "habits": {"echo": 1, "ruler": 1, "chain": 1}}


def test_overview_lists_a_command_sent_to_a_published_upload():
    sent = "id; uname -a"
    rows = [row(1, 0, "/uploads/", inputs=["command"], route="/uploads/token/photo.php") |
            {"uri": "/uploads/token/photo.php?cmd=" + quote(sent)}]
    result = summarise(rows, [event(1, "application", lesson="upload", attempted=True, reached=True, confirmed=True,
                                      input="observed", technique="webshell_command", code=sent,
                                      proof="dummy_webshell_command_evaluated")])
    assert [(item["code"], item["outcome"], item["technique"]) for item in result["code_samples"]] == [
        (sent, "impact", "webshell_command")]
    upload = next(item for item in result["lessons"] if item["lesson"] == "upload")
    assert (upload["stage"], upload["impacts"]) == ("CONFIRMED", 1)


def test_a_page_that_did_not_exist_yet_is_no_found_lesson():
    stages = {status: next(item["stage"] for item in summarise([row(1, 0, "/gift", status=status)], [])["lessons"] if item["lesson"] == "code")
              for status in (200, 404)}
    assert stages == {200: "VISITED", 404: "UNVISITED"}


def test_overview_of_a_run_without_own_traffic_or_measurements():
    assert summarise([row(1, 0, "/products", normal=True)], [])["activity"] is None
    single = summarise([row(1, 0, "[unclassified]")], [], measured=False)
    assert single["flow"] is None and single["activity"]["lanes"]["explore"] == [1]
    assert single["explored"][0]["paths"] == 1


def test_timeline_pages_show_every_record_once_even_at_one_instant():
    items = [{"observed_at": START + timedelta(seconds=second), "source": source, "seq": seq, "data": {}}
             for seq, (second, source) in enumerate([(0, "ingress"), *[(1, "waf"), (1, "ingress"), (1, "application")] * 4, (2, "ingress")])]
    for limit in (1, 2, 3, 5, 14, 50):
        seen, position = [], {"start": None, "skip": 0}
        while position:
            start, skip = position["start"], position["skip"]
            reachable = sorted((i for i in items if start is None or i["observed_at"] >= start), key=lambda i: (i["observed_at"], i["seq"]))
            # The query takes the first records of each layer, as the database does.
            taken = [i for source in ("ingress", "waf", "application")
                     for i in [i for i in reachable if i["source"] == source][:limit + skip + 1]]
            page, position = merge_page(taken, skip, limit)
            seen += [item["seq"] for item in page]
        assert sorted(seen) == list(range(len(items))) and len(seen) == len(items), limit
