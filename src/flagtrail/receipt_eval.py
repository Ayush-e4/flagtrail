"""What one identity was served, worked out the way Flagsmith works it out.

From one snapshot as a receipt discloses it, this builds the evaluation context
Flagsmith's SDKs build from the environment document (the flag, its variants in
allocation order, and every segment that overrides it with that segment's rules)
and runs Flagsmith's own engine on it. The TypeScript verifier ports the same
steps (js/src/receipt-eval.ts, js/src/engine.ts) and must agree word for word.

What a receipt can't evaluate the same way everywhere it refuses, in both
verifiers alike (receipt_portable.py): a condition that reads another flag or an
arbitrary JSONPath, and the edge cases where Python and JavaScript differ.
"""

from __future__ import annotations

import math
import re
from typing import Any

from flag_engine.engine import get_evaluation_result

from .attest_verify import _q
from .ledger import ProofError, canonicalize
from .receipt_portable import MAX_INT, Unsupported, check_condition, text_ok

READABLE = ("$.identity.identifier", "$.identity.key", "$.environment.name", "$.environment.key")
OPERATORS = {"EQUAL", "GREATER_THAN", "LESS_THAN", "LESS_THAN_INCLUSIVE", "CONTAINS",
             "GREATER_THAN_INCLUSIVE", "NOT_CONTAINS", "NOT_EQUAL", "REGEX", "PERCENTAGE_SPLIT",
             "MODULO", "IS_SET", "IS_NOT_SET", "IN"}
_ID = re.compile(r"[0-9]{1,15}")

__all__ = ["Unsupported", "check_traits", "context", "evaluate"]


def _get(o: Any, k: str) -> Any:
    return o.get(k) if isinstance(o, dict) else None


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-be")  # JavaScript's string order


def check_traits(traits: Any) -> dict[str, Any]:
    """The stated traits, with whole numbers as integers (5.0 is 5, as in JSON)."""
    if not isinstance(traits, dict):
        raise ProofError("traits must be an object")
    out: dict[str, Any] = {}
    for k, v in traits.items():
        if not isinstance(k, str) or not k or k.startswith("$.") or not text_ok(k):
            raise ProofError(f"unusable trait name {_q(k)}")
        if isinstance(v, float) and math.isfinite(v) and v.is_integer():
            v = int(v)
        if not (v is None or isinstance(v, (str, bool, int, float))):
            raise ProofError(f"trait {_q(k)} must be a string, number, boolean or null")
        if (isinstance(v, float) and not math.isfinite(v)) \
                or (isinstance(v, int) and not isinstance(v, bool) and abs(v) > MAX_INT):
            raise ProofError(f"trait {_q(k)} is out of range")
        if isinstance(v, str) and not text_ok(v):
            raise ProofError(f"trait {_q(k)} has characters a receipt can't evaluate")
        out[k] = v
    return out


def _rule(rule: Any, read: set[str], ascii_only: bool) -> dict[str, Any]:
    if not isinstance(rule, dict) or _get(rule, "type") not in ("ALL", "ANY", "NONE"):
        raise Unsupported("a segment rule of unknown type")
    conds, subs = rule.get("conditions") or [], rule.get("rules") or []
    if not isinstance(conds, list) or not isinstance(subs, list):
        raise Unsupported("a malformed segment rule")
    out: dict[str, Any] = {"type": rule["type"]}
    if conds:
        out["conditions"] = [_condition(c, read, ascii_only) for c in conds]
    if subs:
        out["rules"] = [_rule(r, read, ascii_only) for r in subs]
    return out


def _condition(c: Any, read: set[str], ascii_only: bool) -> dict[str, Any]:
    if not isinstance(c, dict) or not isinstance(c.get("operator"), str) \
            or c["operator"] not in OPERATORS:
        raise Unsupported("a condition with an unknown operator")
    op, prop, value = c["operator"], c.get("property_") or "", c.get("value")
    if not isinstance(prop, str) or not (value is None or isinstance(value, str)
                                         or (op == "IN" and isinstance(value, list))):
        raise Unsupported("a malformed condition")
    if prop.startswith("$.") and prop not in READABLE:
        raise Unsupported(f"a condition reads {prop}, which a receipt can't evaluate")
    check_condition(op, value, ascii_only)
    if prop and not prop.startswith("$."):
        read.add(prop)
    return {"property": prop, "operator": op, "value": value}


def _weight(w: Any) -> bool:
    return isinstance(w, (int, float)) and not isinstance(w, bool) and 0 <= w <= 100


def _feature(name: str, f: dict[str, Any], keys: Any, priority: Any = None) -> dict[str, Any]:
    if not isinstance(keys, dict) or not isinstance(keys.get("key"), str):
        raise Unsupported(f"no hashing key for {_q(name)}")
    ordered = _get(keys, "variants") or []
    if not isinstance(ordered, list) or not all(
            isinstance(v, dict) and set(v) == {"value", "weight"} and _weight(v["weight"])
            for v in ordered):
        raise Unsupported(f"malformed variants for {_q(name)}")
    if canonicalize(sorted(ordered, key=canonicalize)) != canonicalize(_get(f, "variants") or []):
        raise Unsupported(f"the variant order recorded for {_q(name)} doesn't match its variants")
    out: dict[str, Any] = {"key": keys["key"], "name": name, "enabled": f.get("enabled") is True,
                           "value": f.get("value")}
    if ordered:
        out["variants"] = [{"value": v["value"], "weight": v["weight"], "priority": i}
                           for i, v in enumerate(ordered)]
    if isinstance(priority, (int, float)) and not isinstance(priority, bool):
        out["priority"] = priority
    return out


def context(state: dict[str, Any], flag: str, env_name: Any, identity: dict[str, Any]
            ) -> tuple[dict[str, Any], set[str]]:
    """The engine's context for one flag, and the traits its segments read."""
    ev, f = _get(state, "eval"), _get(_get(state, "flags"), flag)
    if not isinstance(ev, dict) or not isinstance(f, dict):
        raise Unsupported("the snapshot does not disclose the flag's evaluation keys")
    env_key = ev.get("env_key")
    if not isinstance(env_key, str) or not isinstance(env_name, str) \
            or not text_ok(env_key) or not text_ok(env_name):
        raise Unsupported("the environment's name or key has characters a receipt can't evaluate")
    texts = [env_key, env_name, identity["identifier"], identity["key"],
             *(v for v in identity["traits"].values() if isinstance(v, str))]
    ascii_only = all(t.isascii() for t in texts)
    read: set[str] = set()
    segments: list[tuple[int, dict[str, Any]]] = []
    overrides = f.get("segment_overrides") or {}
    if not isinstance(overrides, dict):
        raise Unsupported("malformed segment overrides")
    for name, o in sorted(overrides.items(), key=lambda kv: _utf16(kv[0])):
        seg = _get(_get(state, "segments"), name)
        seg_keys = _get(_get(ev, "segments"), name)
        if not isinstance(seg, dict) or not isinstance(seg_keys, dict) \
                or not isinstance(seg_keys.get("key"), str) or not _ID.fullmatch(seg_keys["key"]):
            raise Unsupported(f"the snapshot withholds segment {_q(name)}")
        rules = seg.get("rules")
        if not isinstance(rules, list) or not isinstance(o, dict):
            raise Unsupported(f"segment {_q(name)} has malformed rules")
        override = _feature(flag, o, _get(seg_keys.get("overrides"), flag), o.get("priority"))
        segments.append((int(seg_keys["key"]), {
            "key": seg_keys["key"], "name": name, "rules": [_rule(r, read, ascii_only) for r in rules],
            "overrides": [override]}))
    ctx = {"environment": {"key": env_key, "name": env_name}, "identity": identity,
           "features": {flag: _feature(flag, f, _get(ev.get("flags"), flag))},
           "segments": {s["key"]: s for _, s in sorted(segments, key=lambda s: s[0])}}
    return ctx, read


def evaluate(ctx: dict[str, Any], flag: str) -> dict[str, Any]:
    r = get_evaluation_result(ctx)["flags"][flag]  # type: ignore[arg-type]
    return {"enabled": r["enabled"], "value": r["value"], "reason": r["reason"]}
