"""End to end: what reaches people. With the demo stack's inbox (Mailpit) as the
email channel, an honest change arrives as a change-feed email naming who made it,
and a silent database edit as a critical alert, with the entry that proves it.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

import pytest
from test_postmortem_stack import _flipped
from test_stack import Stack, in_flagtrail, sql
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
MAILPIT = f"http://localhost:{os.environ.get('MAILPIT_PORT', '8025')}/api/v1"


def _mail() -> list[dict[str, Any]]:
    with urllib.request.urlopen(f"{MAILPIT}/messages?limit=200", timeout=10) as r:
        return list(json.loads(r.read())["messages"] or [])


def _body(mail_id: str) -> str:
    with urllib.request.urlopen(f"{MAILPIT}/message/{mail_id}", timeout=10) as r:
        return str(json.loads(r.read())["Text"])


def _subject(stack: Stack, what: str, words: str, about: str = "") -> str:
    """The body of an email with ``words`` in its subject and ``about`` in its body
    (other tests on this stack make changes too)."""
    def find() -> str | None:
        return next((b for m in _mail() if words in m["Subject"]
                     for b in [_body(m["ID"])] if about in b), None)
    return str(stack.wait_for(what, find))


def test_people_hear_about_changes_and_silent_edits(stack: Stack) -> None:
    start = stack.size()
    key = stack.envs["Development"]["api_key"]
    fs = stack.v1_state("Development", "checkout_button")
    stack.fs("PATCH", f"environments/{key}/featurestates/{fs['id']}/", {"enabled": not fs["enabled"]})
    feed = _subject(stack, "the change-feed email", "admin@flagtrail.demo changed Demo Shop / "
                    "Development", "flags.checkout_button.enabled")
    assert "Made by: admin@flagtrail.demo" in feed

    banner = stack.v1_state("Development", "maintenance_mode")["id"]
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {int(banner)}")
    stack.wait_for("the silent edit", lambda: _flipped(stack, start, "maintenance_mode"))
    alert = _subject(stack, "the alert email", "CRITICAL: Silent change in Demo Shop / Development",
                     "flags.maintenance_mode.enabled")
    assert "flagtrail prove" in alert

    test = in_flagtrail("flagtrail", "notify", "test", "--channel", "email", check=False)
    assert test.returncode == 0 and "✓ email: delivered" in test.stdout, test.stdout + test.stderr
    _subject(stack, "the test email", "Test: silent change")
