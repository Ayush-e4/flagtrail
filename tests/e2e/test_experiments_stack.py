"""End to end against a real Flagsmith: an experiment run by the book verifies as
clean, and one whose hypothesis is edited in the database mid-run does not.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_stack import ROOT, Stack, checkpoint_size, in_flagtrail, sql
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
ORIGIN = "demo.flagtrail.local/flagsmith"
ENV = "Demo Shop/Development"


def _changed(stack: Stack, start: int, path: str) -> bool:
    return any(e["kind"] == "flagsmith.snapshot" and any(
        str(c.get("path", "")).startswith(path) for c in e["data"].get("changes", []))
        for e in stack.since(start))


def _experiment(stack: Stack, name: str, hypothesis: str) -> int:
    dev = stack.envs["Development"]["api_key"]
    feature = {f["name"]: f for f in stack.fs("GET", "projects/1/features/?page_size=100")["results"]}[
        "checkout_button"]
    metric = stack.fs("GET", f"environments/{dev}/experiment-metrics/")["results"][0]
    start = stack.size()
    x = stack.fs("POST", f"environments/{dev}/experiments/", {
        "feature": feature["id"], "name": name, "hypothesis": hypothesis,
        "metrics": [{"metric": metric["id"], "expected_direction": "increase"}],
        "experiment_rollout": {
            "enabled": True, "rollout_percentage": 100,
            "feature_state_value": {"type": "string", "value": "blue"},
            "multivariate_feature_state_values": [{
                "multivariate_feature_option": feature["multivariate_options"][0]["id"],
                "percentage_allocation": 50}]}})
    stack.wait_for("the plan in the trail", lambda: _changed(stack, start, f"experiments.{x['id']}"))
    return int(x["id"])


def _move(stack: Stack, xid: int, action: str, status: str) -> None:
    start = stack.size()
    stack.fs("POST", f"environments/{stack.envs['Development']['api_key']}/experiments/{xid}/{action}/")
    stack.wait_for(f"status {status}", lambda: _changed(stack, start, f"experiments.{xid}.status"))


def _verdicts(stack: Stack, tmp: Path, experiment: str) -> tuple[Any, Any]:
    size = stack.size()
    stack.wait_for("the run to be signed", lambda: checkpoint_size() >= size)
    (tmp / "x.json").write_text(in_flagtrail("flagtrail", "experiment", ENV, experiment).stdout, encoding="utf-8")
    key = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    py = subprocess.run(["uv", "run", "flagtrail", "check", str(tmp / "x.json"), "--key", key,
                         "--origin", ORIGIN, "--experiment", experiment], cwd=ROOT,
                        capture_output=True, encoding="utf-8")
    cli = ROOT / "js/dist/cli.js"
    js = None
    if cli.exists() and shutil.which("node") is not None:
        js = subprocess.run(["node", str(cli), str(tmp / "x.json"), "--key", key, "--origin", ORIGIN,
                             "--experiment", experiment], capture_output=True, encoding="utf-8")
    return py, js


def test_an_experiment_run_by_the_book_is_clean(stack: Stack, tmp_path: Path) -> None:
    start = stack.size()
    name = f"Bigger button {start}"  # unique, so the name picks one experiment on a reused stack
    xid = _experiment(stack, name, "A bigger green button raises purchases by 3%")
    _move(stack, xid, "start", "running")
    _move(stack, xid, "complete", "completed")
    assert not stack.alerts(start)  # an honest run raises nothing
    py, js = _verdicts(stack, tmp_path, name)
    assert py.returncode == 0 and "✓ CLEAN" in py.stdout, py.stdout + py.stderr
    assert '"blue" 50% / "green" 50%' in py.stdout
    assert js is None or (js.returncode == 0 and "✓ CLEAN" in js.stdout), js and js.stdout
    for private in ("admin@flagtrail.demo", "maintenance_mode", "Production"):
        assert private not in (tmp_path / "x.json").read_text(encoding="utf-8"), private


@pytest.mark.parametrize("edit", ["UPDATE experimentation_experiment SET hypothesis = "
                                  "'Green raises purchases by 30%' WHERE id = {xid}"])
def test_a_plan_edited_in_the_database_is_caught(stack: Stack, tmp_path: Path, edit: str) -> None:
    xid = _experiment(stack, "Green button", "Green raises purchases by 3%")
    _move(stack, xid, "start", "running")
    start = stack.size()
    sql(edit.format(xid=xid))
    assert "SILENT_CHANGE" in stack.wait_for_alert(start, "SILENT_CHANGE")
    _move(stack, xid, "complete", "completed")
    py, js = _verdicts(stack, tmp_path, str(xid))
    assert py.returncode == 1 and "✗ NOT CLEAN" in py.stdout and "plan changed" in py.stdout, py.stdout
    assert js is None or (js.returncode == 1 and "plan changed" in js.stdout), js and js.stdout
