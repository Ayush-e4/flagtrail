"""End to end: the showcase (Coppervale and Pinewick) on a real Flagsmith, watched by flagtrail.

    export COMPOSE_FILE=compose.yaml:compose.showcase.yaml
    docker compose down -v && docker compose up -d --build --wait
    E2E_SHOWCASE=1 uv run pytest tests/e2e/test_showcase_stack.py -v

Its own stack: the other e2e files expect the plain demo (Demo Shop as project 1).
Tests run in order and tell one story; the last one rigs the experiment for good.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

import pytest
from test_stack import FLAGSMITH, TIMEOUT, checkpoint_size, http, in_flagtrail, sql

pytestmark = pytest.mark.skipif(os.environ.get("E2E_SHOWCASE") != "1",
                                reason="needs the showcase stack: E2E_SHOWCASE=1")
APPS = f"http://localhost:{os.environ.get('SHOWCASE_PORT', '8090')}"
EMAIL = os.environ.get("DEMO_ADMIN_EMAIL", "emily@coppervale.demo")
PASSWORD = os.environ.get("DEMO_ADMIN_PASSWORD", "flagtrail-demo-password")
LIMIT = ("(SELECT fs.id FROM features_featurestate fs JOIN features_feature f ON f.id = fs.feature_id "
         "JOIN projects_project p ON p.id = f.project_id WHERE f.name = 'daily_transfer_limit' "
         "AND p.name = 'Coppervale' AND fs.feature_segment_id IS NULL AND fs.identity_id IS NULL)")
SPLIT = ("(SELECT fs.id FROM features_featurestate fs JOIN features_feature f ON f.id = fs.feature_id "
         "WHERE f.name = 'lounge_chair_price' AND fs.feature_segment_id IS NOT NULL)")
CV, PW = "Coppervale/Production", "Pinewick/Production"
EXPERIMENT = "Arlo lounge chair price"


def results(page: Any) -> list[dict[str, Any]]:
    """Flagsmith lists some things as pages ({"results": [...]}) and some as plain lists."""
    return list(page["results"]) if isinstance(page, dict) else list(page)


def page(path: str, form: dict[str, str] | None = None) -> tuple[int, str]:
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(f"{APPS}{path}", data=data, method="POST" if form is not None else "GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class Showcase:
    def __init__(self) -> None:
        secret = lambda name: in_flagtrail("cat", f"/secrets/{name}").stdout.strip()  # noqa: E731
        self.fs_token, self.ft_token = secret("flagsmith-token"), secret("api-token")
        self.key = secret("trusted-keys")
        self.projects = {p["name"]: p for p in results(self.fs("GET", "projects/"))}
        self.envs = {name: results(self.fs("GET", f"environments/?project={p['id']}"))[0]
                     for name, p in self.projects.items()}
        self.start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def fs(self, method: str, path: str, body: Any = None) -> Any:
        return http(method, f"{FLAGSMITH}/{path}", self.fs_token, "Token", body)

    def ft(self, path: str) -> Any:
        return http("GET", f"http://localhost:{os.environ.get('FLAGTRAIL_PORT', '8080')}{path}",
                    self.ft_token, "Bearer")

    def size(self) -> int:
        return int(self.ft("/api/entries?limit=1")["size"])

    def since(self, start: int) -> list[dict[str, Any]]:
        return [e for e in self.ft("/api/entries?limit=500")["entries"] if e["seq"] >= start]

    def wait_for(self, what: str, check: Any) -> Any:
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            found = check()
            if found:
                return found
            time.sleep(1)
        pytest.fail(f"timed out after {TIMEOUT:.0f}s waiting for {what}")

    def alerts(self, start: int, code: str, project: str) -> list[dict[str, Any]]:
        return [e for e in self.since(start) if e["kind"] == "flagtrail.alert"
                and e["data"].get("code") == code and project in json.dumps(e["data"])]

    def sealed(self) -> None:
        size = self.size()
        self.wait_for("the trail to be signed", lambda: checkpoint_size() >= size)


@pytest.fixture(scope="module")
def show() -> Showcase:
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if page("/healthz")[0] == 200:
                return Showcase()
        except OSError:
            pass
        time.sleep(1)
    pytest.fail("the showcase apps never came up")


def ft_cli(*args: str) -> str:
    return in_flagtrail("flagtrail", *args).stdout


def test_every_page_answers(show: Showcase) -> None:
    for path in ("/", "/coppervale", "/coppervale/send", "/coppervale/cards", "/coppervale/payees",
                 "/coppervale/statements", "/coppervale/statements.csv", "/pinewick",
                 "/pinewick/p/tern-side-table", "/pinewick/shop/lighting", "/pinewick/search?q=oak",
                 "/pinewick/bag", "/pinewick/orders", "/pinewick/orders/PW-10482"):
        assert page(path)[0] == 200, path
    assert page("/pinewick/p/no-such-thing")[0] == 404
    assert "Made for illustration" in page("/")[1]


def test_the_limit_is_raised_in_the_database_and_caught(show: Showcase) -> None:
    send = {"payee": "calder", "amount": "120000", "method": "wire", "source": "operating"}
    status, body = page("/coppervale/send", send)
    assert status == 422 and "daily transfer limit of $50,000" in body
    start = show.size()
    sql(f"UPDATE features_featurestatevalue SET integer_value = 500000 WHERE feature_state_id = {LIMIT}")
    show.wait_for("the app to serve the raised limit", lambda: "$500,000" in page("/coppervale")[1])
    assert page("/coppervale/send", send)[0] == 303  # the money goes
    time.sleep(6)
    sql(f"UPDATE features_featurestatevalue SET integer_value = 50000 WHERE feature_state_id = {LIMIT}")
    show.wait_for("the app to serve $50,000 again", lambda: "$500,000" not in page("/coppervale")[1])
    show.wait_for("two silent-change alerts", lambda: len(show.alerts(start, "SILENT_CHANGE", "Coppervale")) >= 2)
    show.sealed()
    out = ft_cli("blast", CV, "daily_transfer_limit", "--last", "15m")
    assert re.search(r"value 500000: 34 identities", out), out
    assert "✓ complete" in out


def test_the_experiment_is_clean_while_it_runs(show: Showcase) -> None:
    in_flagtrail("sh", "-c", f'flagtrail experiment "{PW}" "{EXPERIMENT}" -o /tmp/x1.json')
    out = in_flagtrail("sh", "-c", 'flagtrail check /tmp/x1.json --key "$(cat /secrets/trusted-keys)" '
                       f'--origin demo.flagtrail.local/flagsmith --experiment "{EXPERIMENT}"', check=False)
    assert out.returncode == 0 and "✓ CLEAN" in out.stdout, out.stdout + out.stderr
    assert '"1290" 50% / "1490" 50%' in out.stdout


def test_the_extension_shows_it_inside_flagsmith_and_explains_it(show: Showcase) -> None:
    sync_api = pytest.importorskip("playwright.sync_api")
    import test_extension_stack as ext
    from test_extension_stack import EXT, ROW, _badge

    with sync_api.sync_playwright() as p, tempfile.TemporaryDirectory() as profile:
        ctx = p.chromium.launch_persistent_context(
            profile, headless=True, viewport={"width": 1400, "height": 900}, channel="chromium",
            args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
        worker = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        dashboard = f"http://localhost:{os.environ.get('FLAGSMITH_PORT', '8000')}"
        worker.evaluate("c => chrome.storage.local.clear().then(() => chrome.storage.local.set(c))", {
            "flagsmith": dashboard, "flagtrail": f"http://localhost:{os.environ.get('FLAGTRAIL_PORT', '8080')}",
            "token": show.ft_token, "origin": ext.ORIGIN, "keys": [show.key]})
        env = show.envs["Coppervale"]
        pg = ctx.new_page()
        pg.goto(f"{dashboard}/project/{show.projects['Coppervale']['id']}/environment/{env['api_key']}/features")
        pg.wait_for_selector("input[type=password], [data-test=features-page]", timeout=30_000)
        if pg.locator("input[type=password]").count():
            pg.fill("input[type=email], input[name=email]", EMAIL)
            pg.locator("input[type=password]").fill(PASSWORD)
            pg.keyboard.press("Enter")
            pg.wait_for_selector("[data-test=features-page]", timeout=30_000)
        pg.wait_for_selector(".flagtrail-banner", timeout=30_000)
        assert "flagtrail-bad" in str(pg.locator(".flagtrail-banner").get_attribute("class"))
        assert _badge(pg, "daily_transfer_limit").startswith("🚨 silent change")
        row = pg.locator(ROW, has=pg.locator(".font-weight-medium span", has_text="daily_transfer_limit"))
        row.locator(".font-weight-medium span").first.click()
        pg.wait_for_selector(".create-feature-modal .flagtrail-panel", timeout=10_000)
        before = show.size()
        pg.click(".flagtrail-panel .flagtrail-link")
        pg.fill(".flagtrail-panel .flagtrail-textarea", "Raised for a vendor emergency, ticket OPS-12")
        pg.click(".flagtrail-panel .flagtrail-explain .flagtrail-button")
        pg.wait_for_selector(f"text=Explained by {EMAIL} (verified by Flagsmith)", timeout=45_000)
        said = [e for e in show.since(before) if e["kind"] == "flagtrail.explanation"]
        assert [(e["data"]["by"], e["data"]["by_verified"]) for e in said] == [(EMAIL, True)]
        ctx.close()


def test_the_compliance_report_names_every_exception(show: Showcase) -> None:
    org = show.projects["Coppervale"]["organisation"]
    bot = show.fs("POST", f"organisations/{org}/master-api-keys/", {"name": "ci-bot", "is_admin": True})
    key = show.envs["Coppervale"]["api_key"]
    features = {f["name"]: f["id"] for f in results(show.fs(
        "GET", f"projects/{show.projects['Coppervale']['id']}/features/?page_size=100"))}
    wire = next(s for s in results(show.fs("GET", f"environments/{key}/featurestates/"))
                if s["feature"] == features["same_day_wire"])
    start = show.size()
    http("PATCH", f"{FLAGSMITH}/environments/{key}/featurestates/{wire['id']}/", bot["key"], "Api-Key",
         {"enabled": False})
    show.wait_for("the bot's change", lambda: any(
        e["kind"] == "flagsmith.snapshot" and "same_day_wire" in json.dumps(e["data"].get("changes"))
        for e in show.since(start)))
    time.sleep(25)  # the change's verdict settles
    show.sealed()
    r = json.loads(ft_cli("compliance", CV, "--from", show.start, "--json"))
    kinds = {x["kind"] for x in r["exceptions"]}
    assert {"API_KEY", "SILENT"} <= kinds, kinds
    explained = [x for x in r["exceptions"] if x["kind"] == "SILENT" and x.get("explained_by")]
    assert explained and explained[0]["explained_by"][0]["by"] == EMAIL


def test_a_rigged_split_is_caught(show: Showcase) -> None:
    start = show.size()
    sql(f"UPDATE multivariate_multivariatefeaturestatevalue SET percentage_allocation = 90 "
        f"WHERE feature_state_id IN {SPLIT}")
    show.wait_for("the rigging's alert", lambda: show.alerts(start, "SILENT_CHANGE", "Pinewick"))
    show.sealed()
    in_flagtrail("sh", "-c", f'flagtrail experiment "{PW}" "{EXPERIMENT}" -o /tmp/x2.json')
    out = in_flagtrail("sh", "-c", 'flagtrail check /tmp/x2.json --key "$(cat /secrets/trusted-keys)" '
                       f'--origin demo.flagtrail.local/flagsmith --experiment "{EXPERIMENT}"', check=False)
    assert out.returncode == 1 and "✗ NOT CLEAN" in out.stdout, out.stdout
    assert '"weight":50}] → [{"value":"1490","weight":90}]' in out.stdout
