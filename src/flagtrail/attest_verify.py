"""Checking an attestation (see attest.py): pure, offline, and fail closed.

Mirrors js/src/attest.ts; tests/vectors/disclosure.json holds both to the same
answers. Pass ``expect`` (the question you asked) so a bundle that answers a
different question, for another flag, environment or period, is refused.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .ledger import ProofError, canonicalize, verify_inclusion_bundle
from .ledger.canonical import MAX_SAFE_INT
from .ledger.proofs import INCLUSION_FORMAT

FORMAT = "flagtrail-attestation-v1"
MAX_ENTRIES = 5000
SNAPSHOT = "flagsmith.snapshot"
OVERRIDES = ("segment_overrides", "identity_overrides")  # the only fields that may be withheld
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", re.ASCII)  # the trail's own format


def verify_attestation(bundle: Any, *verifiers: Any,
                       expect: dict[str, Any] | None = None) -> dict[str, Any]:
    """The flag's proven timeline, or ProofError (and only ProofError).

    ``expect`` may hold ``flag``, ``environment`` (id, name or "Project/Name"),
    ``from`` and ``to`` (any ISO 8601; ``to`` None means "until now")."""
    result, _ = open_attestation(bundle, verifiers)
    if expect:
        _bind(result, expect)
    return result


def open_attestation(bundle: Any, verifiers: tuple[Any, ...], counted: tuple[str, ...] = ()
                     ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The result plus every proven entry as disclosed. ``counted`` names override
    groups shown only as a count (experiment proofs: how many users were placed by
    hand, never who)."""
    try:
        entries: list[dict[str, Any]] = []
        return _verify(bundle, verifiers, counted, entries), entries
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ProofError(f"malformed attestation: {exc}") from exc


def _bind(r: dict[str, Any], expect: dict[str, Any]) -> None:
    from .queries import parse_time

    env = r["environment"]
    names = {str(env["id"]), str(env["name"]), f"{env['project']}/{env['name']}"}
    asked = {"flag": r["flag"] if "flag" not in expect else expect["flag"],
             "environment": expect.get("environment")}
    if asked["flag"] != r["flag"]:
        raise ProofError(f"this attestation is about flag {_q(r['flag'])}, not {_q(asked['flag'])}")
    if asked["environment"] is not None and str(asked["environment"]).strip() not in names:
        raise ProofError(f"this attestation is about {env['project']}/{env['name']}, not "
                         f"{asked['environment']}")
    for key in ("from", "to"):
        if key in expect:
            want = parse_time(expect[key]) if expect[key] else None
            if want != r["window"][key]:
                raise ProofError(f"this attestation covers {key} {r['window'][key]}, not {want}")


def _q(text: Any) -> str:
    return json.dumps(text, ensure_ascii=False)  # as JSON.stringify quotes it


def _same(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b


def _window(b: dict[str, Any]) -> dict[str, Any]:
    w = b.get("window")
    start, end = (w.get("from"), w.get("to")) if isinstance(w, dict) else (None, None)
    if not isinstance(w, dict) or "to" not in w or not isinstance(start, str) or not TIME.fullmatch(start) \
            or not (end is None or (isinstance(end, str) and TIME.fullmatch(end) and end >= start)):
        raise ProofError("an attestation needs a window: from (and to, or null), in the "
                         "trail's time format")
    return {"from": start, "to": end}


def _verify(b: Any, verifiers: tuple[Any, ...], counted: tuple[str, ...],
            entries: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail attestation")
    items, flag, env_id = b["entries"], b["flag"], b["environment_id"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ENTRIES:
        raise ProofError(f"an attestation holds 1 to {MAX_ENTRIES} entries")
    if not isinstance(flag, str) or type(env_id) not in (int, str) \
            or (type(env_id) is int and abs(env_id) > MAX_SAFE_INT):
        raise ProofError("malformed attestation header")
    window = _window(b)
    timeline: list[dict[str, Any]] = []
    problems: list[str] = []
    for n, item in enumerate(items):
        if not isinstance(item, dict) or not _same(item.get("index"), items[0].get("index") + n):
            raise ProofError("entries must be consecutive, with nothing left out")
        e = verify_inclusion_bundle({
            "format": INCLUSION_FORMAT, "origin": b["origin"], "index": item["index"],
            "tree_size": b["tree_size"], "entry": item["entry"], "proof": item["proof"],
            "checkpoint": b["checkpoint"], "disclosures": item.get("disclosures", [])}, *verifiers)
        if e["v"] != 2:
            raise ProofError("attestations cover format v2 entries only")
        if entries and e["at"] < entries[-1]["at"]:
            problems.append(f"entry {e['seq']} is dated before the entry preceding it")
        entries.append(e)
        point = _point(e, n, flag, env_id, problems, counted)
        if point is not None and (not timeline or _state(timeline[-1]) != _state(point)):
            timeline.append(point)
    first, last = entries[0], entries[-1]
    log_end = last["seq"] == b["tree_size"] - 1
    if first["at"] > window["from"]:
        problems.append("the proof starts after the window does")
    if window["to"] is None and not log_end:
        problems.append("the proof stops before the end of the signed log")
    if window["to"] is not None and last["at"] <= window["to"] and not log_end:
        problems.append("the proof stops before the window ends")
    data = first["data"]
    return {
        "origin": b["origin"], "flag": flag, "signed_size": b["tree_size"],
        "environment": {"id": env_id, "name": data.get("environment"),
                        "project": data.get("project")},
        "covers": {"from": first["at"], "to": last["at"], "log_end": log_end},
        "window": window, "complete": not problems, "problems": problems,
        "timeline": timeline, "entries_checked": len(entries),
        # their contents stay hidden, but the auditor learns something was flagged
        "alerts_in_period": sum(e["kind"] == "flagtrail.alert" for e in entries),
    }


def _state(point: dict[str, Any]) -> bytes:
    """Compared canonically, as the TypeScript verifier does (so true != 1)."""
    return canonicalize({k: v for k, v in point.items() if k not in ("seq", "at")})


def _point(e: dict[str, Any], n: int, flag: str, env_id: Any, problems: list[str],
           counted: tuple[str, ...] = ()) -> dict[str, Any] | None:
    """One snapshot of the environment -> the flag's disclosed state in it."""
    if e["kind"] != SNAPSHOT or not isinstance(e["data"], dict):
        if n == 0:
            raise ProofError("an attestation must start at a snapshot")
        return None
    data = e["data"]
    if "environment_id" not in data:
        if n == 0:
            raise ProofError("the first snapshot does not disclose its environment")
        problems.append(f"snapshot {e['seq']} does not disclose its environment")
        return None
    if not _same(data["environment_id"], env_id):
        if n == 0:
            raise ProofError("the first snapshot is of another environment")
        return None
    if n == 0 and not ("environment" in data and "project" in data):
        raise ProofError("the first snapshot does not disclose its environment's name and project")
    seq, at = e["seq"], e["at"]
    state = data.get("state")
    flags = state.get("flags") if isinstance(state, dict) else None
    f = flags.get(flag) if isinstance(flags, dict) else None
    fields = data.get("fields")
    names = fields.get(flag) if isinstance(fields, dict) else None
    if not isinstance(f, dict) or not isinstance(names, list) \
            or not all(isinstance(k, str) for k in names):
        problems.append(f"snapshot {seq} does not disclose {_q(flag)} and its fields: it was "
                        "deleted, or whoever made this attestation withheld it")
        return {"seq": seq, "at": at, "disclosed": False}
    withheld = []
    for k in names:
        if k in f:
            continue
        if k in OVERRIDES:
            withheld.append(k)
        else:
            problems.append(f"snapshot {seq} withholds {_q(flag)}'s {_q(k)}")
    if any(k not in names for k in f):
        problems.append(f"snapshot {seq} shows {_q(flag)} fields its field list doesn't name")
    counts = {k: len(f[k]) for k in counted if isinstance(f.get(k), dict)}
    for r in e["redacted"]:
        p = r["path"]
        if len(p) == 4 and p[:3] == ["state", "flags", flag] and p[3] in counts:
            counts[p[3]] += r["hidden"]  # shown as a count: the members stay hidden
        elif len(p) > 3 and p[:3] == ["state", "flags", flag] and p[3] in f:
            problems.append(f"snapshot {seq} withholds part of {_q(flag)}'s {_q(p[3])}")
    point = {"seq": seq, "at": at, "disclosed": True,
             "state": {k: v for k, v in f.items() if k not in counts}, "withheld": sorted(withheld)}
    return {**point, "counts": counts} if counted else point
