"""End to end against a real Flagsmith: the time machine serves what Flagsmith served.

Records what Flagsmith's own API serves a set of identities (every flag, with
traits), changes new_pricing, then asks the flagtrail container for the
environment as it was before the change. Flagsmith's SDK, evaluating that
document, must serve each identity exactly what Flagsmith served it then.

Runs before test_stack.py (whose last test tampers with the trail); same stack.
"""

from __future__ import annotations

import json
import os
from typing import Any

import pytest
from flag_engine.engine import get_evaluation_result
from flagsmith import mappers
from test_blast_stack import _toggle
from test_stack import FLAGSMITH, Stack, checkpoint_size, http, in_flagtrail
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
ENV = "Demo Shop/Development"
PEOPLE = {f"tm-{i}": {"plan": "enterprise"} if i % 4 == 0 else {"seats": i} for i in range(16)}


def _value(v: Any) -> Any:
    return None if v == "" else v


def _served(stack: Stack) -> dict[str, dict[str, Any]]:
    """What Flagsmith's API serves each identity, every flag."""
    key = stack.envs["Development"]["api_key"]
    out = {}
    for who, traits in PEOPLE.items():
        r = http("POST", f"{FLAGSMITH}/identities/", "", "", {
            "identifier": who, "traits": [{"trait_key": k, "trait_value": v} for k, v in traits.items()]},
            headers={"X-Environment-Key": key})
        out[who] = {f["feature"]["name"]: [f["enabled"], _value(f["feature_state_value"])]
                    for f in r["flags"]}
    return out


def _sdk(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """What Flagsmith's SDK serves each identity from a document (local evaluation)."""
    out = {}
    for who, traits in PEOPLE.items():
        ctx = mappers.map_context_and_identity_data_to_context(
            mappers.map_environment_document_to_context(doc), who, traits)  # type: ignore[arg-type]
        mine = mappers.map_environment_document_to_identity_overrides_segments(doc).get(who)  # type: ignore[arg-type]
        if mine:
            ctx["segments"]["identity_overrides"] = mine  # type: ignore[index]
        out[who] = {k: [r["enabled"], _value(r["value"])]
                    for k, r in get_evaluation_result(ctx)["flags"].items()}  # type: ignore[arg-type]
    return out


def test_the_time_machine_serves_what_flagsmith_served(stack: Stack) -> None:
    before = _served(stack)  # also creates the identities, with their traits
    size = stack.size()
    stack.wait_for("the trail to be signed", lambda: checkpoint_size() >= size)
    at = stack.since(size - 1)[-1]["at"]
    _toggle(stack)
    after = _served(stack)
    assert before != after

    made = in_flagtrail("sh", "-c", f"flagtrail replay '{ENV}' --at {at} -o /tmp/tm.json "
                        ">/dev/null && cat /tmp/tm.json", check=False)
    assert made.returncode == 0, made.stdout + made.stderr
    doc = json.loads(made.stdout)
    assert doc["api_key"] == stack.envs["Development"]["api_key"]
    assert _sdk(doc) == before

    text = in_flagtrail("flagtrail", "replay", ENV, "--at", at, "--json").stdout
    assert json.loads(text)["until"] is not None  # the toggle replaced that snapshot
    _toggle(stack)  # put it back for the tests that follow
