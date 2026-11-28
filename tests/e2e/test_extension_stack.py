"""End to end in a real browser: the extension inside a real Flagsmith dashboard.

Chromium loads extension/ unpacked, pinned to the stack's verifier key. Someone
flips checkout_button straight in Flagsmith's database; the admin toggles
new_pricing in the dashboard API. On Flagsmith's own features page the banner
must turn red, checkout_button's row must say "silent change" and new_pricing's
must name the admin; the edit panel must verify the flag's full history in the
browser. Pinned to the wrong key, the extension must refuse to vouch for anything.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
Needs Playwright's Chromium: uv run playwright install chromium.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from typing import Any

import pytest
from test_postmortem_stack import _flipped
from test_stack import FLAGTRAIL, ROOT, Stack, checkpoint_size, in_flagtrail, sql
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
sync_api = pytest.importorskip("playwright.sync_api")
DASHBOARD = f"http://localhost:{os.environ.get('FLAGSMITH_PORT', '8000')}"
EXT = ROOT / "extension"
ORIGIN = "demo.flagtrail.local/flagsmith"
EMAIL, PASSWORD = "admin@flagtrail.demo", "flagtrail-demo-password"
ROW = "[data-test^=feature-item-]"
SILENT = "checkout_button"


@pytest.fixture(scope="module")
def browser(stack: Stack) -> Iterator[Any]:
    if not (EXT / "vendor" / "flagtrail.js").is_file():
        npm = shutil.which("npm")  # the full path: on Windows it is npm.cmd
        if not npm:
            pytest.skip("npm is needed to build the extension")
        subprocess.run([npm, "install", "--silent"], cwd=EXT, check=True)
        subprocess.run([npm, "run", "build"], cwd=EXT, check=True, capture_output=True)
    with sync_api.sync_playwright() as p, tempfile.TemporaryDirectory() as profile:
        try:
            ctx = p.chromium.launch_persistent_context(
                profile, headless=True, viewport={"width": 1400, "height": 900},
                channel="chromium",  # full Chromium: the headless shell can't load extensions
                executable_path=os.environ.get("CHROMIUM") or None,
                args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
        except sync_api.Error as exc:
            pytest.skip(f"no Chromium for Playwright ({str(exc).splitlines()[0]})")
        worker = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        ctx.worker = worker  # type: ignore[attr-defined]
        yield ctx
        ctx.close()


def _configure(ctx: Any, stack: Stack, key: str) -> None:
    ctx.worker.evaluate("c => chrome.storage.local.clear().then(() => chrome.storage.local.set(c))", {
        "flagsmith": DASHBOARD, "flagtrail": FLAGTRAIL, "token": stack.ft_token,
        "origin": ORIGIN, "keys": [key]})


def _features(ctx: Any, stack: Stack) -> Any:
    page = ctx.new_page()
    features = f"{DASHBOARD}/project/1/environment/{stack.envs['Development']['api_key']}/features"
    page.goto(features)
    login = page.locator("input[type=password]")
    page.wait_for_selector("input[type=password], [data-test=features-page]", timeout=30_000)
    if login.count():  # the first visit; the profile keeps the session after that
        page.fill("input[type=email], input[name=email]", EMAIL)
        login.fill(PASSWORD)
        page.keyboard.press("Enter")
        page.wait_for_selector("[data-test=features-page]", timeout=30_000)
    page.wait_for_selector(".flagtrail-banner", timeout=30_000)
    return page


def _badge(page: Any, flag: str) -> str:
    row = page.locator(ROW, has=page.locator(".font-weight-medium span", has_text=flag)).first
    return str(row.locator(".flagtrail-badge").inner_text(timeout=10_000))


def _alert_about(stack: Stack, start: int, flag: str) -> bool:
    """This flag's own SILENT_CHANGE alert, not a late one from an earlier test."""
    return any(e["kind"] == "flagtrail.alert" and e["data"].get("code") == "SILENT_CHANGE"
               and f"flags.{flag}." in json.dumps(e["data"]) for e in stack.since(start))


def _flip_silently(stack: Stack) -> None:
    start = stack.size()
    fs = stack.v1_state("Development", SILENT)["id"]
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {int(fs)}")
    stack.wait_for("the silent edit", lambda: _flipped(stack, start, SILENT))
    stack.wait_for("its alert", lambda: _alert_about(stack, start, SILENT))


@pytest.fixture
def silent_edit(stack: Stack) -> Iterator[None]:
    """Someone flips SILENT in Flagsmith's database, and afterwards flips it back the
    same way: Flagsmith's history never saw the first flip, so a later dashboard
    toggle back would go unaudited (and be a real silent change, upsetting later tests)."""
    _flip_silently(stack)
    yield
    _flip_silently(stack)


@pytest.mark.usefixtures("silent_edit")
def test_flagsmith_shows_what_flagtrail_can_prove(stack: Stack, browser: Any) -> None:
    key = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    _configure(browser, stack, key)
    middle = stack.size()
    fs = stack.v1_state("Development", "new_pricing")
    dev = stack.envs["Development"]["api_key"]
    stack.fs("PATCH", f"environments/{dev}/featurestates/{fs['id']}/", {"enabled": not fs["enabled"]})
    stack.wait_for("the admin's change", lambda: stack.change_seen(middle, "Development", "new_pricing"))
    size = stack.size()
    stack.wait_for("it to be signed", lambda: checkpoint_size() >= size)
    time.sleep(1)

    page = _features(browser, stack)
    banner = page.locator(".flagtrail-banner")
    assert "flagtrail-bad" in str(banner.get_attribute("class"))
    text = banner.inner_text()
    assert "nobody reported" in text and f"flags.{SILENT}.enabled" in text
    assert "Verified in this browser" in text
    assert _badge(page, SILENT).startswith("🚨 silent change")
    assert _badge(page, "new_pricing").startswith("✓ proven · changed")
    assert EMAIL in _badge(page, "new_pricing")
    assert page.locator(f"{ROW}[data-flagtrail-row=bad]").count() >= 1

    row = page.locator(ROW, has=page.locator(".font-weight-medium span", has_text=SILENT))
    row.locator(".font-weight-medium span").first.click()
    panel = page.wait_for_selector(".create-feature-modal .flagtrail-panel", timeout=10_000)
    assert "silent · nobody" in panel.inner_text()
    page.click(".flagtrail-panel .flagtrail-button")
    page.wait_for_selector(".flagtrail-attest.flagtrail-ok", timeout=30_000)
    assert "nothing about this flag could have been left out" in panel.inner_text()
    with page.expect_download() as got:
        page.click("text=Download proof")
    assert got.value.suggested_filename == f"flagtrail-attestation-{SILENT}.json"

    # Explain it from the panel: signed with the admin's own Flagsmith session, so verified.
    before = stack.size()
    page.click(".flagtrail-panel .flagtrail-link")
    page.fill(".flagtrail-panel .flagtrail-textarea", "Fixed checkout in SQL during the outage, OPS-12")
    page.click(".flagtrail-panel .flagtrail-explain .flagtrail-button")
    page.wait_for_selector("text=Explained by admin@flagtrail.demo (verified by Flagsmith)", timeout=45_000)
    said = [e for e in stack.since(before) if e["kind"] == "flagtrail.explanation"]
    assert [(e["data"]["by"], e["data"]["by_verified"]) for e in said] == [(EMAIL, True)]
    assert "OPS-12" in said[0]["data"]["text"]
    page.close()


def test_pinned_to_another_key_it_vouches_for_nothing(stack: Stack, browser: Any) -> None:
    from flagtrail.ledger.keys import Signer
    _configure(browser, stack, Signer.generate("someone-else").verifier().encode())
    page = _features(browser, stack)
    banner = page.locator(".flagtrail-banner")
    assert "flagtrail-bad" in str(banner.get_attribute("class"))
    assert "could not verify" in banner.inner_text()
    assert page.locator(".flagtrail-badge").count() == 0
    page.goto(f"{FLAGTRAIL}/")  # flagtrail's own dashboard is not Flagsmith: nothing drawn
    page.wait_for_timeout(2000)
    assert page.locator(".flagtrail-ui").count() == 0
    page.close()
