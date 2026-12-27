"""Sets up, builds, checks and tests AgentScope Lab with one command. Needs Python 3.11+ and Docker."""

import argparse
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import venv
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENV, LOCAL, VENV = ROOT / ".env", ROOT / ".local", ROOT / ".venv"
ENGINE, COMPOSE = (28, 0), (2, 24)  # Engine 28.0 brought the isolated gateway mode of the internal networks.
CHROMES = [
    "C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium",
]


class Failure(Exception):
    pass


def say(text):
    print(text, flush=True)


def capture(*command, check=True):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
    if check and result.returncode:
        raise Failure(f"{' '.join(command[:4])} が失敗しました。\n{(result.stderr or result.stdout).strip()[-1500:]}")
    return result.stdout.strip()


def show(*command, failed):
    if subprocess.run(command, cwd=ROOT).returncode:
        raise Failure(failed)


def compose(*arguments, check=True):
    return capture("docker", "compose", *arguments, check=check)


def version(text):
    return tuple(int(part) for part in re.findall(r"\d+", text)[:2])


def settings():
    return dict(line.split("=", 1) for line in ENV.read_text(encoding="utf-8").splitlines() if "=" in line and line[0] != "#")


def configuration():
    return json.loads(compose("config", "--format", "json"))


def published(config):
    """The port of this computer behind each port of the ingress and the console."""
    return {port["target"]: int(port["published"]) for name in ("ingress", "console")
            for port in config["services"][name].get("ports", [])}


def check_docker():
    if not shutil.which("docker"):
        raise Failure("docker が見つかりません。Docker Desktop（Linux では Docker Engine）を入れてください。")
    engine = capture("docker", "version", "--format", "{{.Server.Version}}", check=False)
    if not engine:
        raise Failure("Docker に接続できません。Docker Desktop を起動し、起動が終わってからもう一度実行してください。")
    plugin = capture("docker", "compose", "version", "--short", check=False)
    for name, found, needed in (("Docker Engine", engine, ENGINE), ("Docker Compose", plugin, COMPOSE)):
        if version(found) < needed:
            raise Failure(f"{name} {'.'.join(map(str, needed))} 以上が必要です（現在: {found or 'なし'}）。")
    say(f"Docker {engine}、Compose {plugin}")


def python_tools(*requirements):
    """A virtual environment in .venv, so that nothing is installed into the Python of this computer."""
    python = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        say("Python の作業環境（.venv）を作ります。")
        try:
            venv.create(VENV, with_pip=True, clear=VENV.exists())
        except (OSError, subprocess.CalledProcessError) as error:
            raise Failure("仮想環境を作れません。Debian・Ubuntu では python3-venv を入れてください。") from error
    show(str(python), "-m", "pip", "install", "-q", "--disable-pip-version-check",
         *(part for name in requirements for part in ("-r", name)), failed="Python の部品を取得できませんでした。")
    return str(python)


def own_project(name):
    """Another copy with the same project name would take over the containers and the records of the first one."""
    for project in json.loads(capture("docker", "compose", "ls", "--all", "--format", "json") or "[]"):
        files = [Path(path).resolve().parent for path in project["ConfigFiles"].split(",")]
        if project["Name"] == name and ROOT not in files and (files[0] / "compose.yaml").exists():
            raise Failure(f"別のフォルダー（{files[0]}）の AgentScope Lab がこの PC にあります。"
                          "記録を混ぜないため中止しました。そちらを使ってください。")


def idle():
    """An experiment that is being recorded is never interrupted."""
    if "postgres" not in compose("ps", "--status", "running", "--services", check=False).split():
        return
    active = compose("exec", "-T", "postgres", "psql", "-U", "agentscope", "-d", "agentscope", "-Atc",
                     "SELECT count(*) FROM sessions WHERE state IN ('PREPARING','RUNNING','DRAINING')", check=False)
    if active.isdigit() and int(active):
        raise Failure("記録中の実験があります。管理画面の［セッション］で［停止して保存］を押してから、もう一度実行してください。")


def free_ports(config):
    if compose("ps", "--status", "running", "--services", "ingress", "console"):
        return
    for port in published(config).values():
        with closing(socket.socket()) as probe:
            if os.name != "nt":
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                raise Failure(f"{port} 番ポートをほかのプログラムが使っています。終了してからもう一度実行してください。") from None


def lan_address():
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as probe:
        try:
            probe.connect(("192.0.2.1", 9))  # Chooses the network card. A UDP connect sends nothing.
            return probe.getsockname()[0]
        except OSError:
            raise Failure("LAN のアドレスを調べられません。--lan 192.168.x.x のように指定してください。") from None


def share_secrets(config):
    """On Linux the containers read these files with their own group. Docker Desktop needs no change."""
    if os.name == "nt" or sys.platform == "darwin":
        return
    script = ("chgrp 101 /l/tls /l/tls/server.crt /l/tls/server.key && chmod 750 /l/tls && chmod 640 /l/tls/server.crt /l/tls/server.key"
              " && chgrp 10001 /l/accounts.json && chmod 640 /l/accounts.json")
    capture("docker", "run", "--rm", "--network", "none", "--user", "0", "--entrypoint", "sh",
            "--mount", f"type=bind,source={LOCAL},target=/l", config["services"]["redis"]["image"], "-c", script)


def visit(port, path, tls, method="GET", body=None, headers=None):
    if tls:
        context = ssl.create_default_context(cafile=str(LOCAL / "ca.crt")) if (LOCAL / "ca.crt").exists() else ssl.create_default_context()
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=15, context=context)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    with closing(conn):
        conn.request(method, path, body, headers or {})
        reply = conn.getresponse()
        reply.read()
        return reply.status


def pages(ports):
    return ("ingress", "TARGET_ALLOW", ports[8080], False), ("console", "ADMIN_ALLOW", ports[3443], True)


def replaceable(value):
    """Only the first-run value or the gateway of a Docker network. A range that somebody chose stays."""
    return value == "127.0.0.1/32" or bool(re.fullmatch(r"(172\.(1[6-9]|2\d|3[01])|192\.168|10\.\d+)\.\d+\.1/32", value))


def allow_this_computer(ports):
    """Docker changes the sender of a local request. The address it shows is read from the refusal of a request sent here."""
    if (LOCAL / "lab.nft").exists():
        return  # This setup tells terminals apart. This computer need not be one of them.
    values, changes = settings(), {}
    for service, key, port, tls in pages(ports):
        mark = f"/lab-check-{secrets.token_hex(8)}"
        if visit(port, mark, tls) != 403:
            continue
        lines = [line for line in compose("logs", "--no-log-prefix", "--tail", "200", service).splitlines() if mark in line]
        peer = re.search(r'"peer":"([\d.]+)"|client: ([\d.]+),', "\n".join(lines))
        if not peer or not replaceable(values.get(key, "")):
            raise Failure(f"この PC からの接続が拒否されました。.env の {key} を確認してください。")
        changes[key] = f"{peer[1] or peer[2]}/32"
    if not changes:
        return
    say("Docker が使う接続元アドレスを .env に設定します。")
    lines = [f"{key}={changes[key]}" if (key := line.split("=", 1)[0]) in changes else line
             for line in ENV.read_text(encoding="utf-8").splitlines()]
    temporary = ENV.with_name(".env.new")
    temporary.touch(mode=0o600)
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temporary.replace(ENV)
    launch()


def launch():
    show("docker", "compose", "up", "-d", "--wait", "--wait-timeout", "240", "--quiet-pull",
         failed="起動が完了しませんでした。docker compose logs --tail=50 で原因を確認してください。")


def verify(ports, sign_in=False):
    if (LOCAL / "lab.nft").exists():
        say("コンテナの起動を確認しました。画面は、許可した端末から開いて確認してください。")
        return
    for name, _, port, tls in pages(ports):
        status = visit(port, "/dashboard" if tls else "/products", tls)
        if status != 200:
            raise Failure(f"{name} の応答が {status} です。" + ("setup をもう一度実行してください。" if status == 403 else ""))
    say("やられサイトと管理画面の応答を確認しました。")
    login = LOCAL / "local-login.txt"
    password = re.search(r"^admin: (.+)$", login.read_text(encoding="utf-8"), re.M) if sign_in and login.exists() else None
    if password:
        status = visit(ports[3443], "/api/v1/auth/login", True, "POST", json.dumps({"username": "admin", "password": password[1].strip()}), {
            "Content-Type": "application/json", "Origin": settings()["LAB_ORIGIN"].split(",")[0].strip(), "Idempotency-Key": secrets.token_hex(16)})
        if status == 401:
            say("local-login.txt のパスワードではログインできません。パスワードを変えた場合は問題ありません。")
        elif status != 200:
            raise Failure(f"管理者ログインの応答が {status} でした。")
        else:
            say("管理者でログインできることを確認しました。")


def addresses():
    values = settings()
    origins = [origin.strip() for origin in values["LAB_ORIGIN"].split(",")]
    hosts = [origin.split("//")[1].rsplit(":", 1)[0] for origin in origins]
    say("\n管理画面      " + "\n              ".join(f"{origin}/dashboard" for origin in origins))
    say("やられサイト  " + "\n              ".join(f"http://{host}:8080/  https://{host}:8443/" for host in hosts))
    if (LOCAL / "local-login.txt").exists():
        say(f"ログイン      {LOCAL / 'local-login.txt'}")
    if values.get("ADMIN_BIND") != "127.0.0.1":
        say("公開範囲      LAN（ログイン画面にも LAN から到達できます）")


def setup(args):
    check_docker()
    if ENV.exists() != LOCAL.exists():
        raise Failure(".env と .local の片方だけがあります。両方そろえて戻すか、新しく始めるなら残っている方を別の場所へ移してください。")
    if args.lan and (LOCAL / "lab.nft").exists():
        raise Failure("Linux で端末を分ける構成です。--lan は使えません。")
    first = not ENV.exists()
    name = os.environ.get("COMPOSE_PROJECT_NAME") or "agentscope-lab"
    own_project(name)
    if first and f"{name}_postgres_data" in capture("docker", "volume", "ls", "-q").split():
        raise Failure("前の環境の記録が Docker に残っています。続けて使うには、そのときの .env と .local をこのフォルダーに戻してください。"
                      "新しい .env ではデータベースのパスワードが合わないため、中止しました。")
    if not first:
        idle()
    python = python_tools("infra/requirements.txt")
    if first:
        show(python, "-m", "infra.local_preview", failed="初期設定を作れませんでした。")
    else:
        say("今ある設定とログイン情報をそのまま使います。")
    if args.lan:
        host, values = args.lan if args.lan != "auto" else lan_address(), settings()
        origins = [origin.strip() for origin in values["LAB_ORIGIN"].split(",")]
        if f"https://{host}:3000" not in origins or {values.get("TARGET_BIND"), values.get("ADMIN_BIND")} != {"0.0.0.0"}:
            show(python, "-m", "infra.setup", "--publish", host, failed="LAN 公開の設定に失敗しました。")
    config = configuration()
    free_ports(config)
    build()
    share_secrets(config)
    launch()
    restart_web(first)
    allow_this_computer(published(config))
    verify(published(config), sign_in=True)
    say("\nセットアップが完了しました。")
    addresses()


def restart_web(first):
    """A certificate that --publish replaced is read again only when the web servers start."""
    if not first:
        compose("restart", "ingress", "console")
        launch()


def build():
    say("イメージをビルドします。初回は部品の取得に時間がかかります。")
    show("docker", "compose", "build", failed="ビルドに失敗しました。直前の表示を確認してください。")


def ready():
    if not ENV.exists():
        raise Failure("まだセットアップしていません。先に setup を実行してください。")
    check_docker()
    config = configuration()
    own_project(config["name"])
    return config


def update(args):
    config = ready()
    idle()
    build()
    idle()  # The build takes a while. An experiment may have started meanwhile.
    launch()
    verify(published(config))
    say("更新が完了しました。設定と記録はそのままです。")


def start(args):
    config = ready()
    launch()
    verify(published(config))
    addresses()


def stop(args):
    ready()
    idle()
    show("docker", "compose", "stop", failed="停止できませんでした。")
    say("停止しました。記録は残っています。")


def status(args):
    ready()
    say(compose("ps", "--all", "--format", "table {{.Service}}\t{{.Status}}"))
    addresses()


def test(args):
    check_docker()
    python = python_tools("infra/requirements.txt", "tests/requirements.txt")
    chrome = next((path for path in CHROMES if Path(path).exists()), None)
    if not chrome:
        show(python, "-m", "playwright", "install", "chromium", failed="試験用のブラウザーを取得できませんでした。")
    logs = ROOT / ".test-run"
    logs.mkdir(exist_ok=True)
    say("試験用のイメージを用意します。")
    image = capture("docker", "build", "-q", "-f", "backend/Dockerfile", ".")
    unit = ("pip install -q --target /tmp/t -r tests/requirements.txt -r infra/requirements.txt -r target/requirements.txt"
            " && PYTHONPATH=/src:/tmp/t python -m pytest -q -p no:cacheprovider tests")
    browser = ["--browser", *(["--chromium", chrome] if chrome else [])]
    suites = {
        "単体試験": ["docker", "run", "--rm", "--user", "0", "--workdir", "/src", "--entrypoint", "sh",
                 "--mount", f"type=bind,source={ROOT},target=/src,readonly", image, "-c", unit],
        "統合試験 1": [python, "-m", "tests.f01_compose", "--slot", "1", "--education", *browser],
        "統合試験 2": [python, "-m", "tests.f01_compose", "--slot", "2", "--research", "--packets", "--collection", *browser],
    }
    say("3 組の試験を同時に実行します。普段使う環境とは別のコンテナを使います。")
    running = {}
    for number, (title, command) in enumerate(suites.items()):
        with (logs / f"test-{number}.log").open("wb") as log:
            running[title] = (subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                               env={**os.environ, "PYTHONIOENCODING": "utf-8"}), Path(log.name))
    failed = False
    for title, (process, log) in running.items():
        passed = process.wait() == 0
        failed |= not passed
        say(f"{'合格' if passed else '失敗'}  {title}")
        if not passed:
            say(log.read_text(encoding="utf-8", errors="replace")[-3000:])
    if failed:
        raise Failure(f"試験に失敗しました。全文は {logs} にあります。")


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="lab", description="AgentScope Lab のセットアップと運用")
    commands = parser.add_subparsers(dest="command", required=True, metavar="コマンド")
    for name, action, text in (
        ("setup", setup, "初回の設定、ビルド、起動、確認をまとめて行う（何度実行してもよい）"),
        ("start", start, "起動する"), ("stop", stop, "停止する（記録は残る）"),
        ("update", update, "ソースを変えたあとにビルドして反映する"),
        ("status", status, "状態と URL を表示する"), ("test", test, "すべての試験を実行する"),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.set_defaults(action=action)
        if name == "setup":
            command.add_argument("--lan", nargs="?", const="auto", metavar="IP",
                                 help="同じ LAN の端末にも公開する。IP を省くとこの PC のアドレスを調べる")
    args = parser.parse_args()
    os.chdir(ROOT)
    try:
        args.action(args)
    except Failure as error:
        raise SystemExit(f"\n中止: {error}") from None
    except OSError as error:
        raise SystemExit(f"\n中止: 接続またはファイルの操作に失敗しました（{error}）。") from None
    except KeyboardInterrupt:
        raise SystemExit("\n中断しました。") from None


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11 以上が必要です。")
    main()
