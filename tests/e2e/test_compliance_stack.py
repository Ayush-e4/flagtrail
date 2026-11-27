"""End to end against a real Flagsmith: the change-management report.

Three changes to Development: an admin toggles new_checkout in the dashboard API,
a CI job toggles it back with a master API key, and someone flips banner_text
straight in Flagsmith's database. The report, made in the flagtrail container
and checked here, must name the admin, flag the API key change and the silent
edit as exceptions, and pass the record-integrity and monitoring controls.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from test_postmortem_stack import _flipped
from test_stack import FLAGSMITH, ROOT, Stack, checkpoint_size, http, in_flagtrail, sql
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
ORIGIN = "demo.flagtrail.local/flagsmith"
ENV = "Demo Shop/Development"


def _toggle(stack: Stack, token: str, scheme: str) -> None:
    key = stack.envs["Development"]["api_key"]
    fs = stack.v1_state("Development", "new_checkout")
    http("PATCH", f"{FLAGSMITH}/environments/{key}/featurestates/{fs['id']}/", token, scheme,
         {"enabled": not fs["enabled"]})


def test_the_change_management_report(stack: Stack, tmp_path: Path) -> None:
    org = stack.fs("GET", "organisations/")["results"][0]["id"]
    bot = stack.fs("POST", f"organisations/{org}/master-api-keys/", {"name": "ci-bot", "is_admin": True})
    start = stack.size()
    since = stack.since(start - 1)[-1]["at"]
    time.sleep(0.01)
    _toggle(stack, stack.fs_token, "Token")
    stack.wait_for("the admin's change", lambda: stack.change_seen(start, "Development", "new_checkout"))
    middle = stack.size()
    _toggle(stack, bot["key"], "Api-Key")
    stack.wait_for("the bot's change", lambda: stack.change_seen(middle, "Development", "new_checkout"))
    banner = stack.v1_state("Development", "banner_text")["id"]
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {int(banner)}")
    stack.wait_for("the silent edit", lambda: _flipped(stack, start, "banner_text"))
    assert "SILENT_CHANGE" in stack.wait_for_alert(start, "SILENT_CHANGE")
    size = stack.size()
    stack.wait_for("the period to be signed", lambda: checkpoint_size() >= size)

    made = in_flagtrail("sh", "-c", f"flagtrail compliance '{ENV}' --from {since} -o /tmp/co.json "
                        "--csv /tmp/co.csv --json", check=False)
    assert made.returncode == 0, made.stdout + made.stderr
    r = json.loads(made.stdout)
    who = [(c["flag"], c["verdict"], c["attribution"]) for c in r["changes"]]
    assert ("new_checkout", "reported", "person") in who, who
    assert ("new_checkout", "reported", "api_key") in who, who
    assert ("banner_text", "silent", None) in who, who
    assert "admin@flagtrail.demo" in r["summary"]["people"]
    kinds = {x["kind"] for x in r["exceptions"]}
    assert {"API_KEY", "SILENT"} <= kinds, r["exceptions"]
    status = {c["id"]: c["status"] for c in r["controls"]}
    assert status["change_process"] == status["attribution"] == "exceptions"
    assert status["record_integrity"] == status["monitoring"] == "passed", r["exceptions"]

    rows = list(csv.DictReader(io.StringIO(in_flagtrail("cat", "/tmp/co.csv").stdout)))
    assert {"person", "api_key"} <= {row["attribution"] for row in rows}
    (tmp_path / "co.json").write_text(in_flagtrail("cat", "/tmp/co.json").stdout, encoding="utf-8")
    trusted = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    py = subprocess.run(["uv", "run", "flagtrail", "check", str(tmp_path / "co.json"), "--key",
                         trusted, "--origin", ORIGIN, "--env", ENV], cwd=ROOT,
                        capture_output=True, encoding="utf-8")
    assert py.returncode == 0 and "# Change-management report" in py.stdout, py.stdout + py.stderr
