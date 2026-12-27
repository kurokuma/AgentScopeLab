import json
import logging
import random
import time
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from playwright.sync_api import Error as BrowserError, sync_playwright

ORIGIN = "http://127.0.0.1:8086"
STATE = Path("/var/lib/lab-defense/normal.json")
RATES = {"off": 0, "low": 6, "medium": 18, "high": 48}
PAGES = {
    "guest": ["/products", "/search?q=%E3%83%8E%E3%83%BC%E3%83%88"],
    "buyer": ["/products", "/orders", "/invoices", "/cart"],
    "admin": ["/admin", "/debug"],
    "crawler": ["/", "/products", "/search"],
    "api": ["/api/catalog"],
    "health": ["/healthz"],
}
LOG = logging.getLogger(__name__)


def normal_request(scenario, user_agent):
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
    headers = {"X-Lab-Normal-Scenario": scenario, "User-Agent": user_agent}

    def visit(path, data=None):
        request = Request(ORIGIN + path, headers=headers, data=data)
        try:
            with opener.open(request, timeout=5) as response:
                response.read(256 * 1024)
        except HTTPError as error:
            error.close()

    if scenario in {"buyer", "admin"}:
        persona = "buyer" if scenario == "buyer" else "staff"
        visit("/login", urlencode({"persona": persona}).encode())
    for path in PAGES[scenario]:
        visit(path)


def browser_request():
    with sync_playwright() as tools:
        browser = tools.chromium.launch(
            executable_path="/usr/bin/chromium",
            args=[
                "--no-sandbox", "--disable-dev-shm-usage", "--disable-background-networking",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            ],
            timeout=12000,
        )
        context = browser.new_context(extra_http_headers={"X-Lab-Normal-Scenario": "browser"})
        # Pictures would multiply the normal requests of one visit.
        context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(ORIGIN + "/")
                      and route.request.resource_type != "image" else route.abort())
        page = context.new_page()
        page.goto(ORIGIN + "/products", timeout=6000, wait_until="load")
        browser.close()


def configuration():
    try:
        return json.loads(STATE.read_bytes())
    except (OSError, ValueError):
        return None


def main():
    last = None
    any_after = 0.0
    rng = random.Random()
    while True:
        state = configuration()
        if not state or not state["session"] or state["normal"]["level"] == "off":
            time.sleep(.25)
            continue
        config = state["normal"]
        signature = (state["session"], state["rev"])
        if signature != last:
            rng.seed(config["seed"] ^ state["session_seed"])
            any_after = time.monotonic()
            last = signature
        if time.monotonic() < any_after:
            time.sleep(.25)
            continue
        scenario = rng.choice(config["scenarios"])
        try:
            if scenario == "browser":
                browser_request()
            else:
                normal_request(scenario, "Mozilla/5.0" if scenario in {"guest", "buyer", "admin"} else "CatalogClient/1.0")
        except (OSError, URLError, BrowserError):
            LOG.warning("Normal scenario did not complete: %s", scenario)
        any_after = time.monotonic() + 60 / RATES.get(config["level"], config["rate_per_minute"])


if __name__ == "__main__":
    main()
