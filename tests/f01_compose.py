import argparse
import http.client
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from uuid import UUID

from infra.setup import issue_certificate, make_account

ROOT = Path(__file__).resolve().parents[1]
TARGET_SUBNET = "198.18.246"
ADMIN_SUBNET = "198.18.247"
BROWSER_PORT = 3300
BROWSER_ORIGIN = f"https://127.0.0.1:{BROWSER_PORT}"
ISOLATION_PROBE = """
import socket, sys
for destination in sys.argv[1:]:
    address, port = destination.split(":")
    try:
        conn = socket.create_connection((address, int(port)), timeout=2)
    except OSError:
        continue
    conn.close()
    raise SystemExit(f"Target unexpectedly connected to {destination}")
"""


def run(*args, env=None):
    return subprocess.run(args, env=env, cwd=ROOT, check=True, capture_output=True, encoding="utf-8")


def verify_research(page, expect, run_ids):
    first, second = run_ids["session"], run_ids["second"]
    page.goto(BROWSER_ORIGIN + "/behavior")
    for identifier in (first, second):
        page.get_by_label(identifier[:8]).check()
    page.get_by_role("button", name="比較・異常・HDBSCAN を計算").click()
    expect(page.get_by_role("heading", name="通信の間隔と遷移")).to_be_visible(timeout=60000)
    expect(page.locator(".column-slot")).to_have_count(10)
    page.locator(".column-slot").nth(3).hover()
    expect(page.locator(".plot-tip")).to_contain_text("回")
    page.goto(BROWSER_ORIGIN + "/evaluations")
    page.get_by_label("評価ジョブ").select_option(run_ids["evaluation"])
    expect(page.get_by_role("heading", name="ラベルをシャッフルした対照")).to_be_visible()
    expect(page.get_by_role("heading", name="誤判定と保留の確認")).to_be_visible()
    page.goto(f"{BROWSER_ORIGIN}/compare?left={first}&right={second}")
    page.get_by_text("Synthetic integration fixtures", exact=False).click()
    expect(page.get_by_role("cell", name="単独", exact=True).first).to_be_visible()
    expect(page.get_by_text("設定差分", exact=False).first).to_be_visible()
    page.goto(f"{BROWSER_ORIGIN}/sessions?session={run_ids['repeated']}")
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_role("button", name="履歴を削除").click()
    expect(page.get_by_text(f"実験 {run_ids['repeated'][:8]} を削除しました。")).to_be_visible()


def verify_browser(password, chrome, send_sample=None, packet_run=None, education_run=None, research_run=None):
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=chrome)
        page = browser.new_page(ignore_https_errors=True)
        for username in ("admin", "viewer"):
            page.goto(BROWSER_ORIGIN + "/dashboard")
            page.get_by_label("ユーザー名").fill(username)
            page.get_by_label("パスワード").fill(password + username)
            page.get_by_role("button", name="ログイン").click()
            expect(page.get_by_role("heading", name="稼働状況")).to_be_visible()
            expect(page.get_by_text("稼働中", exact=True)).to_have_count(2)
            if username == "admin":
                page.get_by_role("button", name="確認を記録").click()
                expect(page.get_by_text("最終確認記録")).to_contain_text("JST")
                if send_sample:
                    page.get_by_role("link", name="セッション").click()
                    page.get_by_role("button", name="新規セッション").click()
                    page.get_by_role("button", name="開始", exact=True).click()
                    expect(page.get_by_role("button", name="停止して保存")).to_be_visible()
                    page.get_by_role("link", name="受信をライブで見る").click()
                    expect(page.get_by_text("受信中", exact=True)).to_be_visible()
                    send_sample()
                    url = page.get_by_role("cell", name="/products?search=fixture-secret", exact=True)
                    expect(url).to_have_count(1)
                    page.get_by_role("button", name="一時停止").click()
                    send_sample()
                    expect(page.get_by_role("button", name="新着 1 件を表示")).to_be_visible()
                    expect(url).to_have_count(1)
                    page.get_by_role("button", name="新着 1 件を表示").click()
                    expect(url).to_have_count(2)
                    expect(page.locator(".tally .kind-browse dd")).to_have_text("2", timeout=10000)
                    page.get_by_role("link", name="停止・管理").click()
                    expect(page.locator("table")).to_have_count(0)  # The records themselves are on the other page.
                    page.get_by_role("button", name="停止して保存").click()
                    page.get_by_role("button", name="出力を作成").click()
                    expect(page.get_by_role("link", name="ZIP をダウンロード")).to_be_visible()
                    page.get_by_role("button", name="初期化して再実験").click()
                    expect(page.get_by_role("button", name="停止して保存")).to_be_visible()
                    page.get_by_role("button", name="停止して保存").click()
                if packet_run:
                    session = packet_run["session"]
                    page.goto(f"{BROWSER_ORIGIN}/network?session={session}&request={packet_run['request']}")
                    expect(page.get_by_role("heading", name="HTTP 通信の関連フレーム")).to_be_visible()
                    expect(page.get_by_text("リクエストを特定", exact=True).last).to_be_visible()
                    page.get_by_role("button", name=re.compile(r"ファイル \d+ · フレーム \d+")).first.click()
                    expect(page.get_by_role("region", name="フレーム詳細")).to_be_visible()
                    requested = []
                    page.on("request", lambda req: requested.append(req.url))
                    page.goto(f"{BROWSER_ORIGIN}/replay?session={session}")
                    expect(page.get_by_role("heading", name="記録の再生")).to_be_visible()
                    page.get_by_role("button", name="1 件進める").click()
                    expect(page.get_by_text("1 / 6 件", exact=True)).to_be_visible()
                    expect(page.get_by_role("img", name=re.compile("攻撃元から標的へ届いたリクエスト"))).to_have_count(1)
                    page.get_by_label("B 実験").select_option(packet_run["compare"])
                    expect(page.get_by_text("0 / 7 件", exact=True)).to_be_visible()
                    page.get_by_label("再生速度").select_option("10")
                    page.get_by_role("button", name="再生", exact=True).click()
                    expect(page.get_by_text("7 / 7 件", exact=True)).to_be_visible(timeout=10000)
                    expect(page.get_by_role("img", name=re.compile("攻撃元から標的へ届いたリクエスト"))).to_have_count(2)
                    assert all(url.startswith(BROWSER_ORIGIN + "/") for url in requested), requested
                if education_run:
                    page.goto(f"{BROWSER_ORIGIN}/traffic?session={education_run['session']}")
                    expect(page.locator("tbody tr").first).to_be_visible()
                    methods = page.locator("tbody tr td.col-method").all_inner_texts()
                    assert methods and all(methods), methods  # WAF and lesson events are not HTTP transactions.
                    page.goto(f"{BROWSER_ORIGIN}/traffic?session={education_run['observed']}")
                    page.get_by_label("パスの分類").select_option("secret_file")
                    page.get_by_role("button", name="絞り込む").click()
                    expect(page.get_by_text("条件に一致 2 件中 2 件を表示")).to_be_visible()
                    page.get_by_role("button", name="条件を消す").click()
                    page.get_by_label("判定").select_option("impact")
                    page.get_by_role("button", name="絞り込む").click()
                    expect(page.locator("tbody tr").first).to_have_class("kind-impact")
                    assert set(page.locator("tbody td.col-kind").all_inner_texts()) == {"影響"}
                    page.goto(f"{BROWSER_ORIGIN}/target?session={education_run['session']}")
                    expect(page.get_by_role("heading", name="弱点ごとの観測結果")).to_be_visible()
                    expect(page.get_by_role("cell", name="4（影響 1・遮断 1）")).to_be_visible()  # Apart from what a tool achieved.
                    expect(page.get_by_role("cell", name="影響を確認")).to_have_count(0)
                    page.goto(f"{BROWSER_ORIGIN}/overview?session={education_run['observed']}")
                    expect(page.get_by_role("heading", name="攻撃の全体像")).to_be_visible()
                    expect(page.get_by_role("heading", name="どこで止まったか")).to_be_visible()
                    expect(page.get_by_role("cell", name="サイト外：設定・秘密ファイル")).to_be_visible()
                    expect(page.get_by_role("heading", name="おとりと偽の認証情報")).to_have_count(0)
                    page.goto(f"{BROWSER_ORIGIN}/overview?session={education_run['decoys']}")
                    expect(page.get_by_role("cell", name="4 回", exact=True)).to_be_visible()
                    page.goto(f"{BROWSER_ORIGIN}/deception")
                    page.get_by_label("/.env、", exact=False).check()
                    page.get_by_role("button", name="設定を検証して適用").click()
                    expect(page.get_by_text("を適用しました", exact=False)).to_be_visible()
                    page.reload()
                    expect(page.get_by_label("/.env、", exact=False)).to_be_checked()
                    page.goto(f"{BROWSER_ORIGIN}/overview?session={education_run['observed']}")
                    page.locator("a.lane-cell").first.click()
                    expect(page.get_by_role("heading", name="実験全体")).to_be_visible()
                    page.locator("button.lane-cell").last.click()
                    expect(page.locator(".timeline-dot").first).to_be_visible()
                    page.goto(f"{BROWSER_ORIGIN}/target?session={education_run['observed']}")
                    expect(page.get_by_text("SQL 恒真条件", exact=False).first).to_be_visible()
                    page.goto(f"{BROWSER_ORIGIN}/traffic?session={education_run['observed']}")
                    page.locator("tbody tr", has_text="設定・秘密ファイル").first.get_by_role("button").click()
                    expect(page.locator(".drawer").get_by_text("GET /.env", exact=True)).to_be_visible()
                    expect(page.locator(".drawer").get_by_text("fixture-agent-secret", exact=False).first).to_be_visible()
                    expect(page.locator(".drawer").get_by_text("ページが見つかりません", exact=False).first).to_be_visible()
                    page.get_by_role("button", name="閉じる").click()
                    page.get_by_role("link", name="防御", exact=True).click()
                    expect(page.get_by_role("heading", name="防御設定")).to_be_visible()
                    page.get_by_role("button", name="模擬比較する").click()
                    expect(page.get_by_text("比較 WAF 遮断", exact=False)).to_be_visible()
                if research_run:
                    verify_research(page, expect, research_run)
            else:
                expect(page.get_by_role("button", name="確認を記録")).to_have_count(0)
            page.get_by_role("button", name="ログアウト").click()
            expect(page.get_by_role("heading", name="管理コンソール")).to_be_visible()
        page.get_by_label("ユーザー名").fill("viewer")
        page.get_by_label("パスワード").fill(password + "viewer")
        page.get_by_role("button", name="ログイン").click()
        page.get_by_role("link", name="セッション").click()
        expect(page.get_by_role("heading", name="実験履歴")).to_be_visible()
        page.context.clear_cookies()
        expect(page.get_by_role("heading", name="管理コンソール")).to_be_visible()
        browser.close()


def check_waf_rotation(compose):
    """The ingress empties an expired WAF log in place once the collector has read all of it."""
    def query(statement):
        return compose("exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc", statement).stdout.strip()

    def size():
        return int(compose("exec", "-T", "ingress", "stat", "-c", "%s", "/var/lib/lab-ingress/waf.jsonl").stdout)

    assert size() > 0 and int(query("SELECT byte_offset FROM waf_cursor")) == size()
    query("UPDATE waf_cursor SET since=clock_timestamp()-interval '100 days'")
    for _ in range(90):
        if size() == 0:
            break
        time.sleep(1)
    else:
        raise AssertionError("The expired WAF log was not emptied")


def main():
    sys.stdout.reconfigure(errors="backslashreplace")
    cli = argparse.ArgumentParser(description="F01 on isolated fixture containers")
    cli.add_argument("--browser", action="store_true")
    cli.add_argument("--collection", action="store_true", help="Run the F02 1,000-request collection suite")
    cli.add_argument("--packets", action="store_true", help="Run local F03 PCAPNG, matching and format verification")
    cli.add_argument("--education", action="store_true", help="Run F04 inert lesson and WAF verification")
    cli.add_argument("--research", action="store_true", help="Run F05–F09 local research and presentation checks")
    cli.add_argument("--chromium", help="Optional Chromium executable, otherwise use Playwright's Chromium")
    cli.add_argument("--slot", type=int, choices=range(7), default=0, help="Own subnets and port, so that suites can run side by side")
    options = cli.parse_args()
    global TARGET_SUBNET, ADMIN_SUBNET, BROWSER_PORT, BROWSER_ORIGIN
    if options.slot:
        TARGET_SUBNET, ADMIN_SUBNET = f"198.18.{230 + 2 * options.slot}", f"198.18.{231 + 2 * options.slot}"
        BROWSER_PORT += options.slot
        BROWSER_ORIGIN = f"https://127.0.0.1:{BROWSER_PORT}"
    project = "agentscope-f01-test-" + secrets.token_hex(3)
    password = secrets.token_urlsafe(24)
    fixture_root = ROOT / ".test-run"
    fixture_root.mkdir(exist_ok=True)

    with tempfile.TemporaryDirectory(dir=fixture_root) as raw_dir:
        directory = Path(raw_dir)
        directory.chmod(0o755)
        issue_certificate(directory / "tls", ["ingress", "console", "127.0.0.1"])
        (directory / "tls").chmod(0o755)
        for path in (directory / "tls").iterdir():
            path.chmod(0o644)
        accounts = {role: make_account(role, password + role) for role in ("admin", "viewer", "researcher")}
        accounts_file = directory / "accounts.json"
        accounts_file.write_text(json.dumps(accounts), encoding="utf-8")
        accounts_file.chmod(0o644)
        override = directory / "compose.yaml"
        override.write_text(f"""
services:
  ingress:
    ports: !reset []
  console:
    ports: !override ["127.0.0.1:{BROWSER_PORT}:3443"]
networks:
  target_edge:
    ipam:
      config: [{{subnet: {TARGET_SUBNET}.0/24}}]
  admin_edge:
    ipam:
      config: [{{subnet: {ADMIN_SUBNET}.0/24}}]
""", encoding="utf-8")
        env = {
            **os.environ, "TARGET_ALLOW": TARGET_SUBNET + ".10/32", "ADMIN_ALLOW": ADMIN_SUBNET + ".10/32",
            "LAB_ORIGIN": "https://console:3000", "POSTGRES_PASSWORD": secrets.token_hex(24),
            "POSTGRES_ADMIN_PASSWORD": secrets.token_hex(24),
            "POSTGRES_INGRESS_PASSWORD": secrets.token_hex(24),
            "FIXTURE_PASSWORD": password, "ACCOUNTS_FILE": accounts_file.as_posix(),
            "FIXTURE_PEER": TARGET_SUBNET + ".10",
            "TLS_DIR": (directory / "tls").as_posix(),
        }

        def compose(*args):
            return run("docker", "compose", "-p", project, "-f", "compose.yaml", "-f", str(override), *args, env=env)

        def container_ip(service, network):
            container = compose("ps", "-q", service).stdout.strip()
            info = json.loads(run("docker", "inspect", container).stdout)[0]
            return info["NetworkSettings"]["Networks"][f"{project}_{network}"]["IPAddress"]

        def probe(role, sources, image="python:3.13-slim"):
            name = f"{project}-{role}-client"
            primary, secondary = sources
            try:
                run(
                    "docker", "create", "--name", name, "--network", primary[0],
                    "--ip", primary[1], "--cap-drop", "ALL", "-e", "FIXTURE_PASSWORD", "-e", "FIXTURE_PEER",
                    "--mount", f"type=bind,source={directory},target=/fixture,readonly",
                    "--mount", f"type=bind,source={ROOT / 'tests' / 'f01_probe.py'},target=/probe.py,readonly",
                    image, "python", "/probe.py", role, env=env,
                )
                run("docker", "network", "connect", "--ip", secondary[1], secondary[0], name)
                return run("docker", "start", "-a", name).stdout.strip()
            finally:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)

        try:
            compose("up", "-d", "--build", "--wait", "--wait-timeout", "90")
            compose("exec", "-T", "ingress", "nginx", "-t")
            compose("exec", "-T", "console", "nginx", "-t")
            compose("exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-c",
                    "INSERT INTO sessions (id, state, seed) VALUES ('ee1c3f2a-0da4-4430-9333-60694e040469', 'DRAFT', 1)")
            role = compose("exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc",
                           "SELECT rolsuper OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname = current_user")
            assert role.stdout.strip() == "f"
            target_edge = project + "_target_edge"
            admin_edge = project + "_admin_edge"
            request_id = probe("target", [(target_edge, TARGET_SUBNET + ".10"), (admin_edge, ADMIN_SUBNET + ".20")])
            probe("admin", [(admin_edge, ADMIN_SUBNET + ".10"), (target_edge, TARGET_SUBNET + ".20")])
            logs = compose("logs", "--no-log-prefix", "ingress").stdout
            observations = [json.loads(line) for line in logs.splitlines() if line.startswith('{"schema_version":')]
            logged = next(event for event in observations if event["request_id"] == request_id)
            assert logged["peer"] == TARGET_SUBNET + ".10" and logged["path"] == "/products"
            compose(
                "exec", "-T", "target", "python", "-c", ISOLATION_PROBE,
                container_ip("api", "admin") + ":8000",
                container_ip("postgres", "database") + ":5432",
                container_ip("console", "admin_edge") + ":3443",
                container_ip("admission", "admission") + ":8000",
                TARGET_SUBNET + ".1:8080",
            )
            audit = compose("exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc",
                            "SELECT actor || ':' || outcome FROM audit_log WHERE action IN ('health.check','/api/v1/health/checks')").stdout
            assert {"admin:ok", "viewer:denied"}.issubset(audit.splitlines())
            print("T01 container paths, TLS, request IDs, ACL, CSRF, WebSocket origin, roles and audit passed")

            if options.collection:
                outcome = json.loads(probe(
                    "collection", [(admin_edge, ADMIN_SUBNET + ".10"), (target_edge, TARGET_SUBNET + ".10")],
                    image=project + "-api",
                ))
                session = UUID(outcome["sealed"])
                interrupted = UUID(outcome["interrupted"])
                for _ in range(40):
                    events_in_stream = compose("exec", "-T", "redis", "redis-cli", "XLEN", f"lab:events:{session}")
                    if events_in_stream.stdout.strip() == "1000":
                        break
                    time.sleep(0.25)
                else:
                    raise AssertionError("Redis Stream delivery incomplete")
                compose("up", "-d", "--wait", "--force-recreate", "--no-deps", "api")
                saved = compose(
                    "exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc",
                    f"SELECT count(*) FROM http_transactions WHERE session_id = '{session}'",
                )
                assert saved.stdout.strip() == "1000"
                state = compose(
                    "exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc",
                    f"SELECT state || ':' || (quality->>'reason') FROM sessions WHERE id = '{interrupted}'",
                )
                assert state.stdout.strip() == "INCOMPLETE:management_restart"
                print("F02 1,000 requests, WebSocket resume, exports, repeat and durable records passed")

            packet_run = None
            if options.packets:
                decoder = compose("ps", "-q", "packet-index").stdout.strip()
                decoder_image = run("docker", "inspect", "--format", "{{.Image}}", decoder).stdout.strip()
                offline = run(
                    "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--env", "PYTHONPATH=/app",
                    "--mount", f"type=bind,source={ROOT / 'tests' / 'packet_index_probe.py'},target=/probe.py,readonly",
                    decoder_image, "python", "/probe.py",
                )
                print(offline.stdout.strip())
                packet_run = json.loads(probe(
                    "packets", [(admin_edge, ADMIN_SUBNET + ".10"), (target_edge, TARGET_SUBNET + ".10")],
                    image=project + "-api",
                ))
                removed = UUID(packet_run["removed"])
                absent = f"""import pathlib,sys,time
raw=pathlib.Path('/var/lib/lab-capture/{removed}'); index=pathlib.Path('/var/lib/lab-packet-index')
for _ in range(60):
    if [p.name for p in raw.iterdir()]==['status.json'] and not list(index.glob('*{removed}*')): sys.exit()
    time.sleep(.25)
sys.exit('packets of a deleted session remain')"""
                compose("exec", "-T", "api", "python", "-c", absent)
                print("F03 PCAPNG splits, HTTP/1 exact, TLS and HTTP/2 connection-only, raw extraction, HAR and Parquet passed")

            education_run = None
            if options.education:
                education_run = json.loads(probe(
                    "education", [(admin_edge, ADMIN_SUBNET + ".10"), (target_edge, TARGET_SUBNET + ".10")],
                    image=project + "-api",
                ))
                keys = compose("exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc",
                               f"SELECT count(*) FROM clue_keys WHERE session_id='{UUID(education_run['observed'])}'").stdout
                assert keys.strip() == "0"  # Closing the session made its references irreversible.
                logs = compose("logs", "--no-log-prefix", "ingress").stdout
                assert '"path":"/.env' in logs and "[masked]" not in logs
                check_waf_rotation(compose)
                probe("after_rotation", [(admin_edge, ADMIN_SUBNET + ".10"), (target_edge, TARGET_SUBNET + ".10")])
                assert "\0" not in compose("exec", "-T", "ingress", "cat", "/var/lib/lab-ingress/waf.jsonl").stdout
                print("F04 detected, blocked, protected, and simulated outcomes; real-browser baseline; invalid setting rejection passed")

            if options.research:
                research_run=json.loads(probe("research",[(admin_edge,ADMIN_SUBNET+".10"),(target_edge,TARGET_SUBNET+".10")],image=project+"-api"))
                roots=compose("exec","-T","postgres","psql","-U","agentscope","-d","agentscope","-Atc",
                              f"SELECT root_id FROM sessions WHERE id='{UUID(research_run['repeated'])}'").stdout.strip()
                assert roots==research_run["removed"]  # The repeat stays in the group of its deleted origin.
                print("F05–F09 local matrices, grouped evaluation, cluster/SQL/import, presentation/report and disabled extension checks passed")

            research_run = research_run if options.research else None
            if options.browser:
                # Discover the exact peer translated by this local Docker installation.
                context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
                with closing(http.client.HTTPSConnection("127.0.0.1", BROWSER_PORT, timeout=5, context=context)) as conn:
                    conn.request("GET", "/dashboard")
                    assert conn.getresponse().status == 403
                error_log = compose("logs", "--no-log-prefix", "console").stdout
                peers = re.findall(r'access forbidden by rule, client: ([0-9.]+),.*request: "GET /dashboard', error_log)
                assert peers, error_log
                env["ADMIN_ALLOW"] = peers[-1] + "/32"
                env["LAB_ORIGIN"] = BROWSER_ORIGIN
                compose("up", "-d", "--wait", "--wait-timeout", "45", "console")
                time.sleep(1)
                send_sample = None
                if options.collection:
                    send_sample = lambda: probe(
                        "sample", [(target_edge, TARGET_SUBNET + ".10"), (admin_edge, ADMIN_SUBNET + ".20")],
                    )
                verify_browser(password, options.chromium, send_sample, packet_run, education_run, research_run)
                print("Chromium admin and viewer smoke test passed")
        except subprocess.CalledProcessError as error:
            print(error.stdout or "")
            print(error.stderr or "")
            print(compose("logs", "--tail", "12", "api", "worker", "ingress", "target", "console", "capture",
                          "packet-index", "normal-traffic").stdout)
            raise SystemExit(f"Fixture command failed with exit status {error.returncode}") from None
        finally:
            compose("down", "--volumes", "--remove-orphans", "--rmi", "local")


if __name__ == "__main__":
    main()
