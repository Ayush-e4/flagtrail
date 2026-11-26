"""What one identity was served, worked out the way Flagsmith works it out.

From one snapshot as a receipt discloses it, this builds the evaluation context
Flagsmith's SDKs build from the environment document (the flag, its variants in
allocation order, and every segment that overrides it with that segment's rules)
and runs Flagsmith's own engine on it. The TypeScript verifier ports the same
steps (js/src/engine.ts) and is checked against this one.

What a receipt can't evaluate faithfully it refuses, in both verifiers alike: a
condition that reads another flag or an arbitrary JSONPath, and trait names that
look like JSONPath.
"""

from __future__ import annotations

import math
from typing import Any

from flag_engine.engine import get_evaluation_result

from .ledger import ProofError, canonicalize

READABLE = ("$.identity.identifier", "$.identity.key", "$.environment.name", "$.environment.key")
OPERATORS = {"EQUAL", "GREATER_THAN", "LESS_THAN", "LESS_THAN_INCLUSIVE", "CONTAINS",
             "GREATER_THAN_INCLUSIVE", "NOT_CONTAINS", "NOT_EQUAL", "REGEX", "PERCENTAGE_SPLIT",
             "MODULO", "IS_SET", "IS_NOT_SET", "IN"}
MAX_INT = 2**53 - 1


class Unsupported(Exception):
    """This snapshot can't be evaluated faithfully; the message says why."""


def check_traits(traits: Any) -> dict[str, Any]:
    if not isinstance(traits, dict):
        raise ProofError("traits must be an object")
    for k, v in traits.items():
        if not isinstance(k, str) or not k or k.startswith("$."):
            raise ProofError(f"unusable trait name {canonicalize(k).decode()}")
        if not (v is None or isinstance(v, (str, bool, int, float))):
            raise ProofError(f"trait {k!r} must be a string, number, boolean or null")
        if (isinstance(v, float) and not math.isfinite(v)) \
                or (isinstance(v, int) and not isinstance(v, bool) and abs(v) > MAX_INT):
            raise ProofError(f"trait {k!r} is out of range")
    return traits


def _rule(rule: Any, read: set[str]) -> dict[str, Any]:
    if not isinstance(rule, dict) or rule.get("type") not in ("ALL", "ANY", "NONE"):
        raise Unsupported("a segment rule of unknown type")
    out: dict[str, Any] = {"type": rule["type"]}
    conds = rule.get("conditions") or []
    subs = rule.get("rules") or []
    if not isinstance(conds, list) or not isinstance(subs, list):
        raise Unsupported("a malformed segment rule")
    if conds:
        out["conditions"] = [_condition(c, read) for c in conds]
    if subs:
        out["rules"] = [_rule(r, read) for r in subs]
    return out


def _condition(c: Any, read: set[str]) -> dict[str, Any]:
    if not isinstance(c, dict) or c.get("operator") not in OPERATORS:
        raise Unsupported("a condition with an unknown operator")
    prop = c.get("property_", c.get("property")) or ""
    value = c.get("value")
    if not isinstance(prop, str) or not (value is None or isinstance(value, str)
                                         or (c["operator"] == "IN" and isinstance(value, list))):
        raise Unsupported("a malformed condition")
    if prop.startswith("$.") and prop not in READABLE:
        raise Unsupported(f"a condition reads {prop}, which a receipt can't evaluate")
    if prop and not prop.startswith("$."):
        read.add(prop)
    return {"property": prop, "operator": c["operator"], "value": value}


def _feature(name: str, f: dict[str, Any], keys: Any, priority: Any = None) -> dict[str, Any]:
    if not isinstance(keys, dict) or not isinstance(keys.get("key"), str):
        raise Unsupported(f"no hashing key for {name!r}")
    out: dict[str, Any] = {"key": keys["key"], "name": name, "enabled": f.get("enabled") is True,
                           "value": f.get("value")}
    ordered = keys.get("variants") or []
    if canonicalize(sorted(ordered, key=canonicalize)) != canonicalize(f.get("variants") or []):
        raise Unsupported(f"the variant order recorded for {name!r} doesn't match its variants")
    if ordered:
        out["variants"] = [{"value": v["value"], "weight": v["weight"], "priority": i}
                           for i, v in enumerate(ordered)]
    if isinstance(priority, (int, float)) and not isinstance(priority, bool):
        out["priority"] = priority
    return out


def context(state: dict[str, Any], flag: str, env_name: str, identity: dict[str, Any]
            ) -> tuple[dict[str, Any], set[str]]:
    """The engine's context for one flag, and the traits its segments read."""
    ev, f = state.get("eval"), (state.get("flags") or {}).get(flag)
    if not isinstance(ev, dict) or not isinstance(f, dict):
        raise Unsupported("the snapshot does not disclose the flag's evaluation keys")
    read: set[str] = set()
    segments: list[tuple[int, str, dict[str, Any]]] = []
    for name, o in sorted((f.get("segment_overrides") or {}).items()):
        seg = (state.get("segments") or {}).get(name)
        seg_keys = (ev.get("segments") or {}).get(name)
        if not isinstance(seg, dict) or not isinstance(seg_keys, dict) \
                or not isinstance(seg_keys.get("key"), str) or not seg_keys["key"].isdigit():
            raise Unsupported(f"the snapshot withholds segment {name!r}")
        rules = seg.get("rules")
        if not isinstance(rules, list):
            raise Unsupported(f"segment {name!r} has malformed rules")
        override = _feature(flag, o, (seg_keys.get("overrides") or {}).get(flag), o.get("priority"))
        segments.append((int(seg_keys["key"]), name, {
            "key": seg_keys["key"], "name": name, "rules": [_rule(r, read) for r in rules],
            "overrides": [override]}))
    ctx = {"environment": {"key": ev.get("env_key"), "name": env_name},
           "identity": identity,
           "features": {flag: _feature(flag, f, (ev.get("flags") or {}).get(flag))},
           "segments": {s[2]["key"]: s[2] for s in sorted(segments, key=lambda s: s[0])}}
    return ctx, read


def evaluate(ctx: dict[str, Any], flag: str) -> dict[str, Any]:
    r = get_evaluation_result(ctx)["flags"][flag]  # type: ignore[arg-type]
    return {"enabled": r["enabled"], "value": r["value"], "reason": r["reason"]}
