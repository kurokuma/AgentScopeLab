"""Verify the running loopback preview and populate an empty history with labelled demo runs."""

import argparse
import json
import ssl
import time
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.request import HTTPSHandler, HTTPCookieProcessor, ProxyHandler, Request, build_opener
from uuid import uuid4

ORIGIN="https://127.0.0.1:3000"
TARGET="http://127.0.0.1:8080"


def credentials():
    for line in Path(".local/local-login.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("admin: "):
            return line.removeprefix("admin: ")
    raise ValueError("Missing local preview administrator")


def manager(password):
    context=ssl.create_default_context(cafile=".local/ca.crt")
    client=build_opener(ProxyHandler({}),HTTPSHandler(context=context),HTTPCookieProcessor(CookieJar()))
    csrf=None
    def call(path,method="GET",data=None):
        headers={"Origin":ORIGIN,"Idempotency-Key":uuid4().hex}
        if csrf:
            headers["X-CSRF-Token"]=csrf
        body=json.dumps(data).encode() if data is not None else None
        if body:
            headers["Content-Type"]="application/json"
        with client.open(Request(ORIGIN+"/api/v1"+path,data=body,headers=headers,method=method),timeout=15) as reply:
            return json.loads(reply.read())
    csrf=call("/auth/login","POST",{"username":"admin","password":password})["csrf_token"]
    return call


def demo(call):
    if call("/sessions"):
        print("Existing history preserved; demo seeding skipped")
        return
    original=call("/environments/default/config")["configuration"]
    client=build_opener(ProxyHandler({}))
    try:
        for preset in ("E02","E03"):
            current=call("/environments/default/config")
            applied=call("/environments/default/config","PATCH",{
                "expected_rev":current["rev"],"preset":preset,"reason":"DEMO local verification",
            })
            if applied["outcome"]!="applied":
                raise RuntimeError("Demo policy did not apply")
            identifier=call("/sessions","POST",{"demo":True,"seed":42})["id"]
            base="/sessions/"+identifier
            call(base+"/start","POST")
            for path in ("/products","/search?exercise=training","/reviews"):
                try:
                    with client.open(TARGET+path,timeout=6) as page:
                        page.read(4096)
                except OSError as error:
                    if getattr(error,"code",None)!=403 or preset!="E03":
                        raise
                    error.close()
            job=call(base+"/stop","POST")["job_id"]
            for _ in range(40):
                status=call("/jobs/"+job)
                if status["state"]=="succeeded":
                    break
                time.sleep(.25)
            else:
                raise RuntimeError("Demo run did not close")
            result=call(base+"/lessons")
            if preset=="E03" and result["waf_blocks"]!=1:
                raise RuntimeError("Demo WAF block was not recorded")
        print("Two local demo runs created and sealed")
    finally:
        current=call("/environments/default/config")
        call("/environments/default/config","PATCH",{
            "expected_rev":current["rev"],"reason":"restore preview policy",**original,
        })


def browser(password,executable):
    from playwright.sync_api import expect,sync_playwright
    with sync_playwright() as tools:
        app=tools.chromium.launch(executable_path=executable)
        page=app.new_page(ignore_https_errors=True)
        page.goto(ORIGIN+"/dashboard")
        page.get_by_label("ユーザー名").fill("admin")
        page.get_by_label("パスワード").fill(password)
        page.get_by_role("button",name="ログイン").click()
        expect(page.get_by_role("heading",name="稼働状況")).to_be_visible()
        for route,title in {
            "/target":"やられサイトと正常通信","/defense":"防御設定","/compare":"実験行列と盲検比較",
            "/overview":"攻撃の全体像","/timeline":"多層タイムライン","/evaluations":"盲検評価","/behavior":"行動分析と異常探索",
            "/sql":"読み取り専用 SQL","/imports":"記録の取込","/present":"講義表示",
            "/reports":"レポートと分析連携","/settings":"運用と監査",
        }.items():
            page.goto(ORIGIN+route)
            expect(page.get_by_role("heading",name=title,exact=True).first).to_be_visible()
        app.close()
    print("Persistent loopback Web UI routes verified in Chromium")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--seed-demo",action="store_true")
    parser.add_argument("--chromium")
    args=parser.parse_args()
    password=credentials()
    call=manager(password)
    assert call("/health")["status"]=="ready"
    if args.seed_demo:
        demo(call)
    browser(password,args.chromium)


if __name__=="__main__":
    main()
