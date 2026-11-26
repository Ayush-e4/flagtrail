"""Read-side questions people ask the trail: point in time, history, evidence export."""

from __future__ import annotations

import contextlib
from typing import Any

from .ledger import Ledger, Report, inclusion_bundle
from .ledger.proofs import ProofError, consistency_bundle
from .recorder import SNAPSHOT


def summarize(entry_dict: dict[str, Any]) -> dict[str, Any]:
    """Drop the bulky full state from snapshot entries for list views."""
    data = entry_dict.get("data")
    if entry_dict.get("kind") == SNAPSHOT and isinstance(data, dict):
        entry_dict = {**entry_dict, "data": {k: v for k, v in data.items() if k != "state"}}
    return entry_dict


def state_at(ledger: Ledger, environment: str, time: str) -> dict[str, Any] | None:
    """What did ``environment`` serve at ``time`` (ISO 8601, UTC)? With proof."""
    best = None
    for e in ledger.entries(kind=SNAPSHOT):
        if e.at > time:
            break
        if environment in (e.data.get("environment"), str(e.data.get("environment_id"))):
            best = e
    if best is None:
        return None
    try:
        proof: dict[str, Any] | None = inclusion_bundle(ledger, best.seq)
    except ProofError:
        proof = None
    return {"environment": best.data["environment"], "as_of": time, "snapshot_seq": best.seq,
            "snapshot_at": best.at, "state": best.data["state"], "proof": proof}


def flag_history(ledger: Ledger, flag: str, environment: str | None = None,
                 limit: int = 50) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    prefix = f"flags.{flag}"
    for e in ledger.entries():
        d = e.data if isinstance(e.data, dict) else {}
        if environment and environment not in (d.get("environment"), str(d.get("environment_id"))):
            continue
        if e.kind == "flagsmith.flag" and d.get("feature") == flag:
            out.append(e.to_dict())
        elif e.kind == SNAPSHOT:
            hits = [c for c in d.get("changes", []) if c.get("path", "").startswith(prefix)]
            if hits:
                out.append({**summarize(e.to_dict()), "data": {**d, "changes": hits, "state": None}})
        elif e.kind == "flagsmith.audit" and f"'{flag}'" in str(d.get("log")):
            out.append(e.to_dict())
    return out[-limit:]


def evidence_pack(ledger: Ledger, report: Report, verifier_keys: list[str],
                  start: str | None = None, end: str | None = None) -> dict[str, Any]:
    """Everything an auditor needs to check a period offline, in one JSON file."""
    entries = [e for e in ledger.entries()
               if (start is None or e.at >= start) and (end is None or e.at <= end)]
    checkpoints = [n for _, n in ledger.store.checkpoints()]
    proofs = []
    for e in entries:
        with contextlib.suppress(ProofError):  # entries not sealed yet have no proof
            proofs.append(inclusion_bundle(ledger, e.seq))
    consistency = []
    if len(checkpoints) > 1:
        consistency.append(consistency_bundle(ledger, checkpoints[0], checkpoints[-1]))
    return {
        "format": "flagtrail-evidence-v1",
        "origin": ledger.origin,
        "period": {"from": start, "to": end},
        "verifier_keys": verifier_keys,
        "verification": report.to_dict(),
        "entry_count": len(entries),
        "inclusion_proofs": proofs,
        "consistency_proofs": consistency,
        "latest_checkpoint": checkpoints[-1] if checkpoints else None,
    }
