"""The time machine: a past environment, proven, as Flagsmith's own SDKs read it.

``past()`` finds the snapshot an environment was serving at a moment, checks it
is in the signed log (from the inclusion proof, not the database row), and
rebuilds the environment document Flagsmith served then: every flag, variant
(in allocation order, with its hashing key), segment with its rules and
priorities, identity override and setting. An SDK pointed at it (see
timemachine_serve.py), or given it as an offline file, serves what users got
then, so a bug can be reproduced against the state that caused it.

Feature ids are renumbered (the trail keys flags by name); names, states,
values, variant splits and segment matching are exact.
"""

from __future__ import annotations

import uuid
from typing import Any

from .flagsmith.snapshot import state_hash
from .ledger import Ledger
from .ledger.proofs import ProofError, verify_inclusion_bundle
from .queries import _entries, resolve_environment, state_at
from .recorder import SNAPSHOT

NAMESPACE = uuid.UUID("5f1a9d2e-7c1b-4b8e-9a51-6c0f2d7e8b31")  # for keys Flagsmith keyed by uuid


def _fs(name: str, ids: dict[str, int], served: dict[str, Any], key: Any, ftype: str
        ) -> dict[str, Any]:
    """One feature state, as it sits in an environment document."""
    key = key if isinstance(key, dict) else {}
    k = str(key["key"]) if key.get("key") is not None else None
    variants = key.get("variants") or []
    out: dict[str, Any] = {
        "feature": {"id": ids[name], "name": name, "type": ftype},
        "enabled": served.get("enabled") is True, "feature_state_value": served.get("value"),
        "django_id": int(k) if k and k.isdigit() else None,
        "featurestate_uuid": k if k and not k.isdigit() else str(uuid.uuid5(NAMESPACE, f"{name}/{k}")),
        "multivariate_feature_state_values": [
            {"id": n + 1, "percentage_allocation": v["weight"],
             "multivariate_feature_option": {"id": n + 1, "value": v["value"]}}
            for n, v in enumerate(variants)],  # ids in allocation order: the SDK sorts by them
    }
    if served.get("priority") is not None:
        out["feature_segment"] = {"priority": served["priority"]}
    return out


def document(state: dict[str, Any], project: Any = None, updated_at: str | None = None
             ) -> dict[str, Any]:
    """The environment document a snapshot's state was taken from, rebuilt."""
    env, flags, ev = state["environment"], state.get("flags") or {}, state.get("eval") or {}
    ids = {name: n + 1 for n, name in enumerate(sorted(flags))}
    keys = ev.get("flags") or {}
    segments: dict[str, dict[str, Any]] = {}
    for name, seg in sorted((state.get("segments") or {}).items()):
        sk = (ev.get("segments") or {}).get(name) or {}
        segments[name] = {"id": int(sk["key"]) if str(sk.get("key", "")).isdigit() else None,
                          "name": name, "rules": seg.get("rules") or [], "feature_states": []}
    people: dict[str, list[dict[str, Any]]] = {}
    states = []
    for name in sorted(flags):
        f, ftype = flags[name], flags[name].get("type", "STANDARD")
        states.append(_fs(name, ids, f, keys.get(name), ftype))
        for seg, o in sorted((f.get("segment_overrides") or {}).items()):
            if seg in segments:
                key = ((ev.get("segments") or {}).get(seg) or {}).get("overrides", {}).get(name)
                segments[seg]["feature_states"].append(_fs(name, ids, o, key, ftype))
        for who, o in sorted((f.get("identity_overrides") or {}).items()):
            people.setdefault(who, []).append(
                {**_fs(name, ids, o, {"key": f"identity/{who}"}, ftype),
                 "multivariate_feature_state_values": []})
    settings = state.get("settings") or {}
    return {
        "id": env.get("id"), "name": env.get("name"), "api_key": ev.get("env_key"),
        "feature_states": states, "updated_at": updated_at,
        "project": {"name": project, "segments": list(segments.values()),
                    "hide_disabled_flags": settings.get("hide_disabled_flags")},
        "identity_overrides": [{"identifier": who, "environment_api_key": ev.get("env_key"),
                                "identity_features": fs} for who, fs in sorted(people.items())],
        **{k: v for k, v in settings.items() if v is not None},
    }


def _until(ledger: Ledger, env_id: str, seq: int) -> str | None:
    """When the next snapshot of the environment replaced this one, if one did."""
    nxt = None
    for e in _entries(ledger, kind=SNAPSHOT):
        if e.seq <= seq:
            break
        if str((e.data if isinstance(e.data, dict) else {}).get("environment_id")) == env_id:
            nxt = e.at
    return nxt


def past(ledger: Ledger, environment: str, at: str, *verifiers: Any) -> dict[str, Any]:
    """The environment as served at ``at``, checked against the signed log."""
    found = state_at(ledger, environment, at)
    if found is None:
        raise ValueError("no snapshot of that environment at or before that time")
    seq = found["snapshot_seq"]
    if found["proof"] is None:
        raise ValueError(f"snapshot {seq} isn't covered by a signed checkpoint yet; "
                         "try again after the next one")
    entry = verify_inclusion_bundle(found["proof"], *verifiers)
    data = entry.get("data")
    env_id = resolve_environment(ledger, environment)
    if entry.get("kind") != SNAPSHOT or entry.get("redacted") or not isinstance(data, dict) \
            or str(data.get("environment_id")) != env_id \
            or state_hash(data["state"]) != data.get("state_hash"):
        raise ProofError(f"snapshot {seq} doesn't match what the signed log holds")
    notes = []
    if (data["state"].get("settings") or {}).get("use_identity_composite_key_for_hashing") \
            is not True:
        notes.append("this environment hashes identities by Flagsmith's internal id in remote "
                     "evaluation: percentage splits there may differ; local evaluation is exact")
    return {
        "environment": {"id": data["environment_id"], "name": data.get("environment"),
                        "project": data.get("project")},
        "at": found["as_of"], "snapshot": seq, "snapshot_at": entry["at"],
        "until": _until(ledger, env_id, seq), "state_hash": data["state_hash"],
        "checkpoint": found["proof"]["tree_size"], "notes": notes,
        "document": document(data["state"], data.get("project"), entry["at"]),
    }
