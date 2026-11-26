"""Experiment proof vectors (deterministic salts): both verifiers must agree exactly."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from gen_vectors_v2 import SNAPSHOT, counter_rand

from flagtrail.experiment import experiment_proof, verify_experiment
from flagtrail.ledger import Ledger, ProofError, Signer
from flagtrail.ledger.disclose import commit

T = "2026-11-26T01:00:{:02d}.000000Z"
ROLLOUT = "experiment-7-rollout"
RULES = {"rules": [{"conditions": [{"operator": "PERCENTAGE_SPLIT", "property_": "$.identity.key",
                                    "value": "100.0"}], "rules": [], "type": "ALL"}]}
PLAN = {"name": "Green button", "flag": "btn", "hypothesis": "Green raises purchases",
        "status": "created", "created_at": "2026-11-26T00:59:00Z", "started_at": None,
        "ended_at": None, "metrics": {"3": {
            "name": "purchase", "aggregation": "occurrence", "direction": "up",
            "expected_direction": "increase", "definition": {"event": "purchase", "version": 1},
            "description": ""}}}


def _flags(weight: int | None = None, placed: dict[str, Any] | None = None) -> dict[str, Any]:
    btn: dict[str, Any] = {"enabled": True, "value": "blue", "type": "MULTIVARIATE",
                           "variants": [{"value": "green", "weight": 0}]}
    if weight is not None:
        btn["segment_overrides"] = {ROLLOUT: {"enabled": True, "priority": 0, "value": "blue",
                                              "variants": [{"value": "green", "weight": weight}]}}
    if placed:
        btn["identity_overrides"] = placed
    return {"btn": btn, "other": {"enabled": False, "value": "x", "type": "STANDARD",
                                  "identity_overrides": {"carol@example.com": {"enabled": True}}}}


def _snap(env_id: int, flags: dict[str, Any], status: str | None, *, seen: bool = True,
          **plan: Any) -> dict[str, Any]:
    state: dict[str, Any] = {"flags": flags, "segments": {"beta": {"rules": []}},
                             "settings": {"use_identity_overrides_in_local_eval": seen}}
    if status is not None:
        state["experiments"] = {"7": {**PLAN, **plan, "status": status},
                                "8": {**PLAN, "name": "Secret test", "flag": "other"}}
    if "segment_overrides" in flags["btn"]:
        state["segments"][ROLLOUT] = RULES
    name = "Production" if env_id == 2 else "Development"
    return {"environment": name, "environment_id": env_id, "project": "Shop", "state": state,
            "changes": [{"op": "x"}], "fields": {f: sorted(v) for f, v in flags.items()}}


def _ledger(tmp: Path, name: str, signer: Signer, steps: list[dict[str, Any]]) -> Ledger:
    ledger = Ledger.open(tmp / f"{name}.db", origin="vectors.flagtrail.dev/exp", signer=signer)
    ledger.rand = counter_rand()
    for i, data in enumerate(steps):
        ledger.append(data.pop("_kind", SNAPSHOT), data, at=T.format(i))
    ledger.checkpoint()
    return ledger


def _case(name: str, bundle: dict[str, Any], key: Any) -> dict[str, Any]:
    bundle = json.loads(json.dumps(bundle))
    try:
        return {"name": name, "bundle": bundle, "result": verify_experiment(bundle, key)}
    except ProofError:
        return {"name": name, "bundle": bundle, "error": True}


def _hide(ledger: Ledger, bundle: dict[str, Any], paths: Any) -> dict[str, Any]:
    b = copy.deepcopy(bundle)
    for item in b["attestation"]["entries"]:
        e = ledger.get(item["index"])
        if e.kind == SNAPSHOT and e.data["environment_id"] == 2:
            item["disclosures"] = []
            commit(e.salted, paths(e), item["disclosures"])
    return b


def experiment_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    key = signer.verifier()
    clean = _ledger(tmp, "clean", signer, [
        _snap(2, _flags(), "created"), _snap(1, _flags(), None),
        _snap(2, _flags(50), "running", started_at="2026-11-26T01:00:02Z"),
        {"_kind": "flagsmith.audit", "actor": "bob", "log": "Experiment 'Green button' running"},
        _snap(2, {**_flags(50), "other": {"enabled": True, "value": "y", "type": "STANDARD"}},
              "running", started_at="2026-11-26T01:00:02Z"),
        _snap(2, _flags(50), "completed", ended_at="2026-11-26T01:00:05Z"),
        {"_kind": "flagtrail.heartbeat", "size": 6}])
    rigged = _ledger(tmp, "rigged", signer, [
        _snap(2, _flags(), "created"), _snap(2, _flags(50), "running"),
        _snap(2, _flags(50), "running", hypothesis="Green changes nothing"),
        _snap(2, _flags(70, {"dave@example.com": {"enabled": True}}), "running",
              hypothesis="Green changes nothing"),
        _snap(2, _flags(70), "completed", hypothesis="Green changes nothing")])
    late = _ledger(tmp, "late", signer, [_snap(2, _flags(50), "running"),
                                         _snap(2, _flags(50), "completed")])
    blind = _ledger(tmp, "blind", signer, [  # hand placements can't be seen
        _snap(2, _flags(), "created", seen=False), _snap(2, _flags(50), "running", seen=False),
        _snap(2, _flags(50), "completed", seen=False)])
    ok = experiment_proof(clean, "2", "Green button")
    base = [("environment",), ("environment_id",), ("project",), ("fields", "btn"),
            ("state", "flags", "btn")]
    cases = [_case("clean", ok, key),
             _case("rigged", experiment_proof(rigged, "2", "7"), key),
             _case("late", experiment_proof(late, "2", "7"), key),
             _case("blind", experiment_proof(blind, "2", "7"), key)]
    hidden_later = _hide(clean, ok, lambda e: [*base, *(
        [("state", "experiments", "7")] if e.seq == 0 else [])])
    partial = _hide(clean, ok, lambda e: [*base, ("state", "experiments", "7", "status")])
    cut = copy.deepcopy(ok)
    cut["attestation"]["entries"] = cut["attestation"]["entries"][:3]
    cut["attestation"]["window"]["to"] = cut["attestation"]["window"]["from"]
    swapped = copy.deepcopy(ok)
    swapped["experiment_id"] = "8"
    bad_id = {**copy.deepcopy(ok), "experiment_id": "7a"}
    cases += [_case("hidden_later", hidden_later, key), _case("partial", partial, key),
              _case("cut_short", cut, key), _case("other_experiment", swapped, key),
              _case("bad_id", bad_id, key), _case("all_hidden", _hide(clean, ok, lambda e: base), key)]
    for ledger in (clean, rigged, late, blind):
        ledger.close()
    assert cases[0]["result"]["clean"] and not cases[1]["result"]["clean"]
    return {"verifier": key.encode(), "origin": "vectors.flagtrail.dev/exp", "cases": cases}
