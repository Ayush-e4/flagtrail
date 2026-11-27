"""End to end against a real Flagsmith: a postmortem tells the incident as it happened.

An honest change through Flagsmith's API and a direct database edit, in the same
window: the postmortem made in the flagtrail container (and checked here, in
Python and in TypeScript) names who made the first and marks the second silent.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from test_stack import ROOT, Stack, checkpoint_size, in_flagtrail, sql
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
ORIGIN = "demo.flagtrail.local/flagsmith"
ENV = "Demo Shop/Development"


def _flipped(stack: Stack, start: int, flag: str) -> bool:
    return any(e["kind"] == "flagsmith.snapshot" and any(
        str(c.get("path", "")).startswith(f"flags.{flag}.") for c in e["data"].get("changes", []))
        for e in stack.since(start))


def test_postmortem_names_the_author_and_the_silent_edit(stack: Stack, tmp_path: Path) -> None:
    start = stack.size()
    since = stack.since(start - 1)[-1]["at"]
    time.sleep(0.01)
    key = stack.envs["Development"]["api_key"]
    fs = stack.v1_state("Development", "new_checkout")
    stack.fs("PATCH", f"environments/{key}/featurestates/{fs['id']}/", {"enabled": not fs["enabled"]})
    stack.wait_for("the honest change", lambda: stack.change_seen(start, "Development", "new_checkout"))
    banner = stack.v1_state("Development", "banner_text")["id"]
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {int(banner)}")
    stack.wait_for("the silent edit", lambda: _flipped(stack, start, "banner_text"))
    assert "SILENT_CHANGE" in stack.wait_for_alert(start, "SILENT_CHANGE")
    size = stack.size()
    stack.wait_for("the incident to be signed", lambda: checkpoint_size() >= size)

    made = in_flagtrail("flagtrail", "postmortem", ENV, "--from", since, "--json", check=False)
    assert made.returncode == 0, made.stdout + made.stderr
    r = json.loads(made.stdout)
    verdicts = {c["flag"]: c["verdict"] for c in r["changes"]}
    assert verdicts.get("new_checkout") == "reported" and verdicts.get("banner_text") == "silent"
    assert "admin@flagtrail.demo" in r["summary"]["actors"]
    assert "SILENT_CHANGE" in [a["code"] for a in r["alerts"]]

    bundle = in_flagtrail("flagtrail", "postmortem", ENV, "--from", since, "-o", "/tmp/pm.json",
                          check=False)
    assert bundle.returncode == 0 and "**SILENT: nobody reported it**" in bundle.stdout
    (tmp_path / "pm.json").write_text(in_flagtrail("cat", "/tmp/pm.json").stdout, encoding="utf-8")
    trusted = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    py = subprocess.run(["uv", "run", "flagtrail", "check", str(tmp_path / "pm.json"), "--key",
                         trusted, "--origin", ORIGIN, "--env", ENV], cwd=ROOT,
                        capture_output=True, encoding="utf-8")
    assert py.returncode == 0 and "✓ complete" in py.stdout, py.stdout + py.stderr
    cli = ROOT / "js/dist/cli.js"
    if not cli.exists() or shutil.which("node") is None:
        pytest.skip("JS verifier not built")
    js = subprocess.run(["node", str(cli), str(tmp_path / "pm.json"), "--key", trusted,
                         "--origin", ORIGIN], capture_output=True, encoding="utf-8")
    assert js.returncode == 0 and "SILENT" in js.stdout, js.stdout + js.stderr
