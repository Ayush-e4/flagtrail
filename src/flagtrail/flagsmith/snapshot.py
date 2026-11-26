"""Turn a Flagsmith environment document into a stable state, and diff two states.

The document is what SDKs evaluate, so a snapshot records what users were
actually served, whatever the audit log says. That includes changes the
audit log garbles (identity overrides logged as UNKNOWN, v2 versions with no
details) and changes made directly in the database that it never sees.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..ledger.canonical import canonicalize


def _value(fs: dict[str, Any]) -> Any:
    v = fs.get("feature_state_value")
    return None if v == "" else v


def _mv(fs: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for mv in fs.get("multivariate_feature_state_values") or []:
        opt = mv.get("multivariate_feature_option") or {}
        out.append({"value": opt.get("value"), "weight": mv.get("percentage_allocation")})
    return sorted(out, key=lambda m: canonicalize(m))


def _flag(fs: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"enabled": bool(fs.get("enabled")), "value": _value(fs)}
    mv = _mv(fs)
    if mv:
        out["variants"] = mv
    return out


def _ordered(fs: dict[str, Any]) -> list[dict[str, Any]]:
    """Variants in the order Flagsmith allocates them (by id), which decides who gets what."""
    mvs = sorted(fs.get("multivariate_feature_state_values") or [],
                 key=lambda mv: str(mv.get("id") or mv.get("mv_fs_value_uuid")).zfill(40))
    return [{"value": (mv.get("multivariate_feature_option") or {}).get("value"),
             "weight": mv.get("percentage_allocation")} for mv in mvs]


def _key(fs: dict[str, Any]) -> dict[str, Any]:
    """What Flagsmith hashes an identity with to pick a variant: the state's seed."""
    out: dict[str, Any] = {"key": str(fs.get("django_id") or fs.get("featurestate_uuid"))}
    if fs.get("multivariate_feature_state_values"):
        out["variants"] = _ordered(fs)
    return out


def keys(doc: dict[str, Any]) -> dict[str, Any]:
    """Everything beyond the served state needed to work out what one identity gets:
    hashing seeds, variant order, segment ids, and the key identities are hashed with."""
    flags = {fs["feature"]["name"]: _key(fs) for fs in doc.get("feature_states") or []}
    segments: dict[str, Any] = {}
    for seg in (doc.get("project") or {}).get("segments") or []:
        overrides = {fs["feature"]["name"]: _key(fs) for fs in seg.get("feature_states") or []}
        segments[seg["name"]] = {"key": str(seg.get("id")), "overrides": overrides}
    return {"env_key": doc.get("api_key"), "flags": flags, "segments": segments}


def normalize(doc: dict[str, Any]) -> dict[str, Any]:
    flags: dict[str, Any] = {}
    for fs in doc.get("feature_states") or []:
        name = fs["feature"]["name"]
        flags[name] = {**_flag(fs), "type": fs["feature"].get("type", "STANDARD")}

    segments: dict[str, Any] = {}
    for seg in (doc.get("project") or {}).get("segments") or []:
        segments[seg["name"]] = {"rules": seg.get("rules") or []}
        for fs in seg.get("feature_states") or []:
            flag = flags.setdefault(fs["feature"]["name"], {})
            override = _flag(fs)
            fseg = fs.get("feature_segment")
            if isinstance(fseg, dict) and fseg.get("priority") is not None:
                override["priority"] = fseg["priority"]  # which override wins is behaviour too
            flag.setdefault("segment_overrides", {})[seg["name"]] = override

    for ident in doc.get("identity_overrides") or []:
        who = ident.get("identifier") or str(ident.get("identity_uuid"))
        for fs in ident.get("identity_features") or []:
            flag = flags.setdefault(fs["feature"]["name"], {})
            flag.setdefault("identity_overrides", {})[who] = _flag(fs)

    return {
        "environment": {"id": doc.get("id"), "name": doc.get("name")},
        "flags": flags,
        "segments": segments,
        "eval": keys(doc),
        "settings": {k: doc.get(k) for k in (
            "allow_client_traits", "hide_disabled_flags", "hide_sensitive_data",
            "use_identity_composite_key_for_hashing", "use_identity_overrides_in_local_eval",
        )},
    }


def state_hash(state: dict[str, Any]) -> str:
    return hashlib.sha256(canonicalize(state)).hexdigest()


def diff(old: dict[str, Any] | None, new: dict[str, Any]) -> list[dict[str, Any]]:
    """A flat, human-readable list of changes between two normalized states."""
    if old is None:
        return [{"op": "baseline", "path": "", "after": len(new.get("flags", {}))}]
    if "eval" in new and ("eval" not in old or old["eval"].get("index_key")
                          != new["eval"].get("index_key")):
        # Keys first recorded, or the index re-keyed: the same identities, hashed afresh.
        old = {**old, "eval": new.get("eval")}
    if "experiments" in new and "experiments" not in old:
        # The first snapshot that can see experiments records them as a baseline: they
        # were there before (or experimentation was just switched on), not just made.
        old = {**old, "experiments": new["experiments"]}
    changes: list[dict[str, Any]] = []
    _walk(old, new, "", changes)
    return changes


def _walk(a: Any, b: Any, path: str, out: list[dict[str, Any]]) -> None:
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            sub = f"{path}.{key}" if path else key
            if key not in a:
                out.append({"op": "added", "path": sub, "after": b[key]})
            elif key not in b:
                out.append({"op": "removed", "path": sub, "before": a[key]})
            else:
                _walk(a[key], b[key], sub, out)
    elif a != b:
        out.append({"op": "changed", "path": path, "before": a, "after": b})


def describe(change: dict[str, Any]) -> str:
    """One line a human can read: 'flags.checkout_v2.enabled: false → true'."""
    op, path = change["op"], change["path"]
    if op == "baseline":
        return f"baseline snapshot ({change['after']} flags)"
    if op == "changed":
        return f"{path}: {_short(change['before'])} → {_short(change['after'])}"
    if op == "added":
        return f"{path} added ({_short(change['after'])})"
    return f"{path} removed (was {_short(change['before'])})"


def _short(v: Any) -> str:
    text = canonicalize(v).decode()
    return text if len(text) <= 60 else text[:57] + "..."
