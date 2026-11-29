"""End to end in a real browser: the Console, flagtrail's own web UI, against the demo stack.

Signed in with the API token and pinned to the stack's verifier key, the Console must prove
entries in the browser; someone flips a flag straight in Flagsmith's database and it must turn
red and open the incident with a proven blast radius; its tamper lab must catch a rewrite; and
pinned to another key it must refuse to show anything at all.

Same stack as test_stack.py, and runs before it (that file's last test tampers with the trail).
Needs Playwright's Chromium: uv run playwright install chromium.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from typing import Any

import pytest
from test_postmortem_stack import _flipped
from test_stack import FLAGTRAIL, TIMEOUT, Stack, in_flagtrail, sql
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
sync_api = pytest.importorskip("playwright.sync_api")
FLAG, ENV = "maintenance_mode", "Production"


@pytest.fixture(scope="module")
def page(stack: Stack) -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=True, executable_path=os.environ.get("CHROMIUM") or None)
        except sync_api.Error as exc:
            pytest.skip(f"no Chromium for Playwright ({str(exc).splitlines()[0]})")
        page = browser.new_context(viewport={"width": 1400, "height": 900}).new_page()
        page.set_default_timeout(TIMEOUT * 1000)
        errors: list[str] = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.errors = errors  # type: ignore[attr-defined]
        _sign_in(page, stack)
        yield page
        browser.close()


def _sign_in(page: Any, stack: Stack) -> None:
    expect = sync_api.expect
    page.goto(f"{FLAGTRAIL}/")
    page.get_by_label("API token").fill(stack.ft_token)
    page.get_by_role("button", name="Sign in").click()
    key = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    expect(page.get_by_label("Verifier key")).to_have_value(key)  # what we pin is the key we deployed
    page.get_by_role("button", name="Pin and continue").click()
    expect(page.get_by_text("Verified in this browser")).to_be_visible()


def _settle(stack: Stack, start: int, quiet: float = 45.0) -> None:
    """Wait until this test's alerts stop arriving. Strict mode reports database writes with no
    audit record (HIDDEN_WRITE) only after its audit window closes, which can be after the test
    ends: left alone, those alerts land in the next test's "nothing happened" window."""
    seen, since = None, time.monotonic()
    deadline = since + TIMEOUT + quiet
    while time.monotonic() < deadline:
        now = stack.alerts(start)
        if now != seen:
            seen, since = now, time.monotonic()
        elif time.monotonic() - since >= quiet:
            return
        time.sleep(1)
    pytest.fail("this test's alerts never stopped arriving")


def _flips(stack: Stack, start: int) -> int:
    return sum(1 for e in stack.since(start) if e["kind"] == "flagsmith.snapshot" and any(
        str(c.get("path", "")).startswith(f"flags.{FLAG}.") for c in e["data"].get("changes", [])))


def test_every_entry_is_proven_in_the_browser(stack: Stack, page: Any) -> None:
    page.goto(f"{FLAGTRAIL}/#/log?seq=0")
    sync_api.expect(page.get_by_text("Proven: included in the signed log")).to_be_visible()
    assert not page.errors, page.errors


def test_a_silent_change_turns_it_red_and_opens_a_proven_incident(stack: Stack, page: Any) -> None:
    expect = sync_api.expect
    start = stack.size()
    row = int(stack.v1_state(ENV, FLAG)["id"])
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {row}")
    try:
        stack.wait_for("the silent edit", lambda: _flipped(stack, start, FLAG))
        stack.wait_for_alert(start, "SILENT_CHANGE")
        page.goto(f"{FLAGTRAIL}/#/log")
        page.reload()
        banner = page.get_by_role("alert").filter(has_text="Flagsmith never reported")
        expect(banner).to_be_visible()
        banner.get_by_role("link", name="Open incident").click()
        expect(page.get_by_text("Every line proven")).to_be_visible()  # the demo has no identities to re-evaluate
        expect(page.get_by_text(f"{FLAG}: off → on").or_(page.get_by_text(f"{FLAG}: on → off")).first).to_be_visible()

        env_id = stack.envs[ENV]["id"]
        page.goto(f"{FLAGTRAIL}/#/flags?environment={env_id}&flag={FLAG}")
        expect(page.get_by_text("Silent change").first).to_be_visible()
        page.goto(f"{FLAGTRAIL}/#/compliance?environment={env_id}")
        expect(page.get_by_role("button", name="Download report")).to_be_visible()
    finally:
        sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {row}")
        stack.wait_for("the flag back", lambda: _flips(stack, start) >= 2)
        _settle(stack, start)
    assert not page.errors, page.errors


def test_the_tamper_lab_catches_a_rewrite(page: Any) -> None:
    page.goto(f"{FLAGTRAIL}/#/integrity")
    row = page.locator(".attack").filter(has_text="Rewrite history")
    row.get_by_role("button", name="Try it").click()
    sync_api.expect(page.get_by_text("Caught:")).to_be_visible()


def test_pinned_to_another_key_it_trusts_nothing(page: Any) -> None:
    from flagtrail.ledger.keys import Signer
    other = Signer.generate("someone-else").verifier().encode()
    page.evaluate("k => { const p = JSON.parse(localStorage.getItem('flagtrail.pin')); "
                  "p.keys = [k]; localStorage.setItem('flagtrail.pin', JSON.stringify(p)); }", other)
    page.reload()
    sync_api.expect(page.get_by_text("doesn’t sign with the key you pinned")).to_be_visible()
    assert page.get_by_text("Verified in this browser").count() == 0
