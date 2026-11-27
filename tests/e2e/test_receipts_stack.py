"""End to end against a real Flagsmith: a receipt says what Flagsmith itself serves.

For identities with and without traits, a segment override and identity overrides,
the receipt made inside the flagtrail container (and checked here, in Python and in
TypeScript) must give the outcome Flagsmith's own API gives the same identity.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

import pytest
from test_stack import FLAGSMITH, ROOT, Stack, checkpoint_size, http, in_flagtrail
from test_stack import stack as stack  # the shared fixture

from flagtrail.ledger import Verifier
from flagtrail.receipt import verify_receipt

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
ORIGIN = "demo.flagtrail.local/flagsmith"
ENV = "Demo Shop/Development"
PINNED = {"pinned-a": (False, "pinned"), "007": (True, "agent")}
PEOPLE: list[tuple[str, dict[str, Any]]] = [("pinned-a", {"plan": "pro"}), ("007", {}), ("pro-1", {"plan": "pro"}),
          ("big-1", {"seats": 60}), ("small-1", {"seats": 10, "plan": "free"}),
          *((f"customer-{i}", {}) for i in range(12))]


def _setup(stack: Stack, tag: int) -> str:
    """A multivariate flag, a segment override on it, and two identities set by hand."""
    dev = stack.envs["Development"]
    name = f"receipt_flag_{tag}"
    f = stack.fs("POST", "projects/1/features/", {
        "name": name, "type": "MULTIVARIATE", "initial_value": "standard",
        "multivariate_options": [{"type": "unicode", "string_value": v,
                                  "default_percentage_allocation": 25}
                                 for v in ("discount", "premium")]})
    seg = stack.fs("POST", "projects/1/segments/", {
        "name": f"pro_{tag}", "project": 1, "rules": [{"type": "ALL", "conditions": [], "rules": [
            {"type": "ANY", "rules": [], "conditions": [
                {"operator": "EQUAL", "property": "plan", "value": "pro"},
                {"operator": "GREATER_THAN_INCLUSIVE", "property": "seats", "value": "50"}]}]}]})
    stack.fs("POST", f"environments/{dev['api_key']}/features/{f['id']}/create-segment-override/", {
        "feature_segment": {"segment": seg["id"]}, "enabled": True,
        "feature_state_value": {"type": "unicode", "string_value": "pro"}})
    for who, (on, value) in PINNED.items():
        base = f"environments/{dev['api_key']}/identities/"
        found = [i for i in stack.fs("GET", f"{base}?q={who}")["results"] if i["identifier"] == who]
        ident = found[0] if found else stack.fs("POST", base, {"identifier": who})
        stack.fs("POST", f"environments/{dev['api_key']}/identities/{ident['id']}/featurestates/",
                 {"feature": f["id"], "enabled": on, "feature_state_value": value})
    return name


def _flagsmith(stack: Stack, flag: str, who: str, traits: dict[str, Any]) -> tuple[bool, Any]:
    """What Flagsmith's own API serves this identity (remote evaluation)."""
    r = http("POST", f"{FLAGSMITH}/identities/", "", "", {
        "identifier": who, "traits": [{"trait_key": k, "trait_value": v} for k, v in traits.items()]},
        headers={"X-Environment-Key": stack.envs["Development"]["api_key"]})
    fs = next(x for x in r["flags"] if x["feature"]["name"] == flag)
    return fs["enabled"], fs["feature_state_value"]


def _receipt(flag: str, who: str, traits: dict[str, Any], at: str) -> dict[str, Any]:
    args = [a for k, v in traits.items() for a in ("--trait", f"{k}={json.dumps(v)}")]
    return dict(json.loads(in_flagtrail("flagtrail", "receipt", ENV, flag, who, "--at", at,
                                        *args).stdout))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def test_receipts_say_what_flagsmith_serves(stack: Stack, tmp_path: Any) -> None:
    flag = _setup(stack, stack.size())
    key = Verifier.parse(in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip().split(",")[0])

    def recorded() -> str | None:  # the trail has a signed snapshot with the overrides
        size, at = stack.size(), _now()
        if checkpoint_size() < size:
            return None
        try:
            r = verify_receipt(_receipt(flag, "pinned-a", {}, at), key)
        except subprocess.CalledProcessError:
            return None  # the flag isn't in a signed snapshot yet
        last = r["served"][-1]["served"] if r["served"] else None
        # complete too: a snapshot written just after `at` can show the override
        # while the snapshot in force at `at` is still the one without the flag
        return at if r["complete"] and last and last["reason"] == "IDENTITY_OVERRIDE" else None
    at = stack.wait_for("the overrides in a signed snapshot", recorded)
    cli = ROOT / "js/dist/cli.js"
    for who, traits in PEOPLE:
        bundle = _receipt(flag, who, traits, at)
        r = verify_receipt(bundle, key, expect={"identity": who, "flag": flag})
        assert r["complete"], (who, r["problems"])
        got = r["served"][-1]["served"]
        assert (got["enabled"], got["value"]) == _flagsmith(stack, flag, who, traits), (who, got)
        if who in PINNED:
            assert got["reason"] == "IDENTITY_OVERRIDE"
        if cli.exists() and shutil.which("node"):
            (tmp_path / "r.json").write_text(json.dumps(bundle), encoding="utf-8")
            js = subprocess.run(["node", str(cli), str(tmp_path / "r.json"), "--key", key.encode(),
                                 "--origin", ORIGIN, "--json"], capture_output=True, encoding="utf-8")
            assert json.loads(js.stdout)["served"] == r["served"], who
    text = json.dumps(_receipt(flag, "customer-1", {}, at))
    for secret in ("pinned-a", '"pinned"', '"agent"'):
        assert secret not in text, secret  # nobody else is in someone's receipt
