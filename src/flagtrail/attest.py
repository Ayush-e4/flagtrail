"""Attestations: prove one flag's served history over a window, and nothing else.

    flagtrail attest Production new_checkout --from 2026-11-26T02:00Z --to 2026-11-26T03:00Z

The bundle holds every entry of the log from the last snapshot of the
environment before the window, through the first entry after it, each with an
inclusion proof against one signed checkpoint. It discloses:

* for snapshots of that environment: its id and name, and the flag's
  environment-level fields (``enabled``, ``value``, ``type``, ``variants``);
  overrides only if asked, since identity overrides name customers;
* for snapshots of other environments: only which environment they are;
* for everything else: only the kind and time each body shows anyway.

Because the entries are contiguous and every snapshot's environment is
proven, the verifier knows no change to the flag was left out. Hidden data is
salted digests (``ledger/disclose.py``), so nothing else can be read or guessed.
"""

from __future__ import annotations

import json
from typing import Any

from .ledger import Ledger, ProofError, canonicalize, disclose, verify_inclusion_bundle
from .ledger.canonical import MAX_SAFE_INT
from .ledger.disclose import Path
from .ledger.proofs import INCLUSION_FORMAT, _b64, _covering_checkpoint
from .queries import parse_time, resolve_environment
from .recorder import SNAPSHOT

FORMAT = "flagtrail-attestation-v1"
MAX_ENTRIES = 5000
FIELDS = ("enabled", "value", "type", "variants", "segment_overrides", "identity_overrides")


def _paths(flag: str, segments: bool, identities: bool) -> list[Path]:
    keep = [f for f in FIELDS if (f != "segment_overrides" or segments)
            and (f != "identity_overrides" or identities)]
    return [("environment",), ("environment_id",), ("project",),
            *(("state", "flags", flag, f) for f in keep)]


def attestation(ledger: Ledger, environment: str, flag: str, start: str, end: str | None = None,
                *, segments: bool = False, identities: bool = False) -> dict[str, Any]:
    start, end = parse_time(start), parse_time(end) if end else None
    if end is not None and end < start:
        raise ValueError("the window ends before it starts")
    env_id = resolve_environment(ledger, environment)
    note, cp = _covering_checkpoint(ledger, 1)
    first = next((e for e in ledger.entries(0, cp.size, kind=SNAPSHOT, newest_first=True)
                  if e.at <= start and str(e.data.get("environment_id")) == env_id), None)
    if first is None:
        raise ProofError(f"no signed snapshot of {environment!r} at or before {start}")
    items: list[dict[str, Any]] = []
    for e in ledger.entries(first.seq, cp.size):
        if len(items) >= MAX_ENTRIES:
            raise ProofError(f"the window spans more than {MAX_ENTRIES} entries; ask for a "
                             "shorter one")
        if e.salted is None:
            raise ProofError(f"entry {e.seq} predates selective disclosure (format v1), so it "
                             "can't be included without revealing it; choose a later window")
        reveal: list[Path] = []
        if e.kind == SNAPSHOT:
            mine = str(e.data.get("environment_id")) == env_id
            reveal = _paths(flag, segments, identities) if mine else [("environment_id",)]
        shown: list[str] = []
        disclose.commit(e.salted, reveal, shown)
        items.append({"index": e.seq, "entry": e.body.decode(), "disclosures": shown,
                      "proof": _b64(ledger.tree.inclusion_proof(e.seq, cp.size))})
        if end is not None and e.at > end:
            break
    return {"format": FORMAT, "origin": cp.origin, "tree_size": cp.size, "checkpoint": note,
            "environment_id": first.data["environment_id"], "flag": flag,
            "window": {"from": start, "to": end}, "entries": items}


def verify_attestation(bundle: Any, *verifiers: Any) -> dict[str, Any]:
    """The flag's proven timeline, or ProofError (and only ProofError)."""
    try:
        return _verify(bundle, verifiers)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ProofError(f"malformed attestation: {exc}") from exc


def _q(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)  # as JSON.stringify quotes it


def _same(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b


def _verify(b: Any, verifiers: tuple[Any, ...]) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail attestation")
    items, flag, env_id = b["entries"], b["flag"], b["environment_id"]
    window = b.get("window", {})
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ENTRIES:
        raise ProofError(f"an attestation holds 1 to {MAX_ENTRIES} entries")
    if not isinstance(flag, str) or type(env_id) not in (int, str) or not isinstance(window, dict) \
            or (type(env_id) is int and abs(env_id) > MAX_SAFE_INT) \
            or any(window.get(k) is not None and not isinstance(window[k], str)
                   for k in ("from", "to")):
        raise ProofError("malformed attestation header")
    timeline: list[dict[str, Any]] = []
    problems: list[str] = []
    entries: list[dict[str, Any]] = []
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
        point = _point(e, n, flag, env_id, problems)
        if point is not None and (not timeline or _state(timeline[-1]) != _state(point)):
            timeline.append(point)
    first, last = entries[0], entries[-1]
    reaches_end = last["seq"] == b["tree_size"] - 1
    if window.get("from") is not None and first["at"] > window["from"]:
        problems.append("the proof starts after the window does")
    if window.get("to") is not None and last["at"] <= window["to"] and not reaches_end:
        problems.append("the proof stops before the window ends")
    data = first["data"]
    return {
        "origin": b["origin"], "flag": flag, "signed_size": b["tree_size"],
        "environment": {"id": env_id, "name": data.get("environment"),
                        "project": data.get("project")},
        "covers": {"from": first["at"], "to": last["at"], "log_end": reaches_end},
        "window": window, "complete": not problems, "problems": problems,
        "timeline": timeline, "entries_checked": len(entries),
        # their contents stay hidden, but the auditor learns something was flagged
        "alerts_in_period": sum(e["kind"] == "flagtrail.alert" for e in entries),
    }


def _state(point: dict[str, Any]) -> bytes:
    """Compared canonically, as the TypeScript verifier does (so true != 1)."""
    return canonicalize({k: v for k, v in point.items() if k not in ("seq", "at")})


def _point(e: dict[str, Any], n: int, flag: str, env_id: Any,
           problems: list[str]) -> dict[str, Any] | None:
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
    state = data.get("state")
    flags = state.get("flags") if isinstance(state, dict) else None
    f = flags.get(flag) if isinstance(flags, dict) else None
    if not isinstance(f, dict):
        problems.append(f"snapshot {e['seq']} does not disclose {_q(flag)}: it was deleted, or "
                        "whoever made this attestation withheld it")
        return {"seq": e["seq"], "at": e["at"], "disclosed": False}
    if "enabled" not in f or "value" not in f:
        problems.append(f"snapshot {e['seq']} withholds {_q(flag)}'s enabled state or value")
    hidden = sum(r["hidden"] for r in e["redacted"] if r["path"] == ["state", "flags", flag])
    return {"seq": e["seq"], "at": e["at"], "disclosed": True,
            **{k: f[k] for k in FIELDS if k in f}, "withheld_fields": hidden}
