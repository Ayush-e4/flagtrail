"""End to end against a real Flagsmith: a blast radius counts what Flagsmith serves.

new_pricing is toggled for a few seconds. Over every identity Flagsmith holds
(read from its identities API, with their traits), the blast radius made in the
flagtrail container must count exactly what Flagsmith's own API serves them,
before and during the toggle.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import json
import os
import time
from collections import Counter
from typing import Any

import pytest
from test_stack import FLAGSMITH, Stack, checkpoint_size, http, in_flagtrail
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
ENV = "Demo Shop/Development"
FLAG = "new_pricing"
PEOPLE = {f"blast-{i}": {"plan": "enterprise"} if i % 3 == 0 else {"seats": i} for i in range(12)}


def _served(stack: Stack) -> Counter[str]:
    """What Flagsmith's own API serves every identity it holds, with its stored traits."""
    key = stack.envs["Development"]["api_key"]
    who = stack.fs("GET", f"environments/{key}/identities/?page_size=100")["results"]
    out: Counter[str] = Counter()
    for ident in who:
        r = http("GET", f"{FLAGSMITH}/identities/?identifier={ident['identifier']}", "", "",
                 headers={"X-Environment-Key": key})
        fs = next(x for x in r["flags"] if x["feature"]["name"] == FLAG)
        value = None if fs["feature_state_value"] == "" else fs["feature_state_value"]
        out[json.dumps({"enabled": fs["enabled"], "value": value})] += 1
    return out


def _counts(period: dict[str, Any]) -> Counter[str]:
    return Counter({json.dumps({"enabled": s["enabled"], "value": s["value"]}): s["identities"]
                    for s in period["served"]})


def _toggle(stack: Stack) -> None:
    start = stack.size()
    fs = stack.v1_state("Development", FLAG)
    key = stack.envs["Development"]["api_key"]
    stack.fs("PATCH", f"environments/{key}/featurestates/{fs['id']}/", {"enabled": not fs["enabled"]})
    stack.wait_for("the toggle in the trail", lambda: stack.change_seen(start, "Development", FLAG))


def test_blast_radius_counts_what_flagsmith_serves(stack: Stack) -> None:
    key = stack.envs["Development"]["api_key"]
    for who, traits in PEOPLE.items():  # identities with traits, as an app's SDK creates them
        http("POST", f"{FLAGSMITH}/identities/", "", "", {
            "identifier": who, "traits": [{"trait_key": k, "trait_value": v} for k, v in traits.items()]},
            headers={"X-Environment-Key": key})
    start = stack.since(stack.size() - 1)[-1]["at"]
    before = _served(stack)
    _toggle(stack)
    during = _served(stack)
    time.sleep(2)
    _toggle(stack)
    size = stack.size()
    stack.wait_for("the toggle to be signed", lambda: checkpoint_size() >= size)
    end = stack.since(size - 1)[-1]["at"]

    made = in_flagtrail("flagtrail", "blast", ENV, FLAG, "--from", start, "--to", end, "--json",
                        check=False)
    assert made.returncode == 0, made.stdout + made.stderr
    r = json.loads(made.stdout)
    assert r["complete"], r["problems"]
    assert r["population"]["identities"] == sum(before.values()) >= len(PEOPLE)
    periods = [_counts(p) for p in r["periods"]]
    assert periods[0] == before and during in periods, (periods, before, during)
    assert before != during and r["changed"] > 0

    text = in_flagtrail("flagtrail", "blast", ENV, FLAG, "--from", start, "--to", end).stdout
    assert "identities were served something different" in text and "✓ complete" in text
