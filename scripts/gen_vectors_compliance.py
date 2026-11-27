"""Change-management report vectors (deterministic salts): both verifiers must agree exactly."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from gen_vectors_pm import _alert, _audit, _change, _flags, _hook, _ledger, _rewrite, _snap

import flagtrail.postmortem as pm
from flagtrail.cli_compliance import lines
from flagtrail.compliance import compliance, verify_compliance
from flagtrail.ledger import ProofError, Signer

ORIGIN = "vectors.flagtrail.dev/pm"  # gen_vectors_pm's ledgers


def _t(minutes: int) -> str:
    return f"2026-11-26T{2 + minutes // 60:02d}:{minutes % 60:02d}:00.000000Z"


def _quarter() -> list[tuple[str, dict[str, Any]]]:
    """Production: alice toggles checkout, a CI key toggles it back, an unnamed webhook
    turns search on, someone sets checkout's value in the database, Flagsmith's audit
    log is edited, and the recorder is down for 40 minutes."""
    beat = {"_kind": "flagtrail.heartbeat", "size": 0}
    s: list[tuple[int, dict[str, Any]]] = [
        (-2, _snap(2, _flags(), None, [])), (-1, _snap(1, _flags(), None, [])), (0, beat),
        (3, _hook(2, "checkout", "alice@example.com", {"enabled": True, "value": None})),
        (4, _audit(2, "alice@example.com", "Flag state updated for feature: checkout")),
        (5, _snap(2, _flags(True), 0, [3, 4])), (8, beat),
        (11, _hook(2, "checkout", "ci-bot", {"enabled": False, "value": None})),
        (12, _audit(2, "unknown", "Flag state updated for feature: checkout")),
        (13, _snap(2, _flags(False), 5, [7, 8])),
        (16, _hook(2, "search", "unknown", {"enabled": True, "value": None})),
        (17, _snap(2, _flags(False, True), 9, [10])),
        (20, _snap(1, _flags(search=True), 1, [])),
        (23, _snap(2, _flags(False, True, "v2"), 11, [])),
        (24, _alert("SILENT_CHANGE", 13, {"snapshot": 13, "changes": [
            _change("flags.checkout.value", None, "v2")]})),
        (27, _alert("FLAGSMITH_AUDIT_HISTORY_CHANGED", None, {})), (30, beat),
        (72, beat), (75, _snap(2, _flags(False, True, "v2"), 13, [])), (78, beat),
    ]
    return [(_t(m), d) for m, d in s]


def _case(name: str, bundle: dict[str, Any], key: Any, max_gap_us: int | None = None) -> dict[str, Any]:
    bundle = json.loads(json.dumps(bundle))
    kw = {} if max_gap_us is None else {"max_gap_us": max_gap_us}
    out: dict[str, Any] = {"name": name, "bundle": bundle, **kw}
    try:
        result = verify_compliance(bundle, key, **kw)
    except ProofError:
        return {**out, "error": True}
    return {**out, "result": result, "markdown": lines(result)}


def _edit(bundle: dict[str, Any], fn: Any) -> dict[str, Any]:
    b = copy.deepcopy(bundle)
    fn(b)
    return b


def compliance_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    key = signer.verifier()
    ledger = _ledger(tmp, "quarter", signer, _quarter())
    start, end = _t(0), _t(76)
    whole = compliance(ledger, "Production", start, end)
    keep = pm.MAX_ENTRIES
    pm.MAX_ENTRIES = 9  # split the period into parts that join up
    try:
        split = compliance(ledger, "Production", start, end)
        open_ended = compliance(ledger, "Shop/Production", start)
    finally:
        pm.MAX_ENTRIES = keep
    assert len(split["parts"]) > 2, len(split["parts"])
    dev = compliance(ledger, "Development", start, end)
    first = split["parts"][0]
    hidden = _rewrite(ledger, first, 3, [("environment_id",), ("project",)])  # actor withheld
    cases = [
        _case("whole", whole, key), _case("split", split, key), _case("open_ended", open_ended, key),
        _case("tight_monitoring", split, key, 60 * 1_000_000),
        _case("short", compliance(ledger, "2", _t(10), _t(20)), key),
        _case("development", dev, key),
        _case("withheld_actor", _edit(split, lambda b: b["parts"].__setitem__(0, hidden)), key),
        _case("dropped_part", _edit(split, lambda b: b["parts"].pop(1)), key),
        _case("reordered", _edit(split, lambda b: b["parts"].reverse()), key),
        _case("cut_short", _edit(split, lambda b: b["parts"].pop()), key),
        _case("no_parts", _edit(split, lambda b: b.update(parts=[])), key),
        _case("wrong_period", _edit(split, lambda b: b["period"].update({"from": _t(1)})), key),
        _case("period_extra_key", _edit(split, lambda b: b["period"].update({"x": 1})), key),
        _case("other_environment", _edit(split, lambda b: b["parts"].append(dev["parts"][0])), key),
        _case("not_a_report", _edit(split, lambda b: b.update(format="x")), key),
    ]
    ledger.close()  # Windows can't delete the temp directory while the database is open
    return {"origin": ORIGIN, "verifier": key.encode(), "cases": cases}
