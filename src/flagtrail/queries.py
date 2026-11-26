"""Read-side questions people ask the trail: point in time, history, evidence export."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
from typing import Any

from .ledger import Entry, Ledger, Report, inclusion_bundle
from .ledger.proofs import ProofError, consistency_bundle
from .recorder import SNAPSHOT


def summarize(entry_dict: dict[str, Any]) -> dict[str, Any]:
    """Drop the bulky full state from snapshot entries for list views."""
    data = entry_dict.get("data")
    if entry_dict.get("kind") == SNAPSHOT and isinstance(data, dict):
        entry_dict = {**entry_dict, "data": {k: v for k, v in data.items() if k != "state"}}
    return entry_dict


MAX_SCAN = 200_000      # entries a single history query may read
MAX_EXPORT = 10_000     # entries in one evidence pack; ask for a narrower period beyond


def parse_time(value: str) -> str:
    """Any ISO 8601 time -> the trail's own UTC format, so comparisons are exact."""
    try:
        t = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"not an ISO 8601 time: {value[:40]!r}") from None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _entries(ledger: Ledger, **filters: Any) -> Any:
    """Newest first, skipping rows too damaged to parse (the audit reports those)."""
    for row in ledger.store.rows(newest_first=True, limit=MAX_SCAN, **filters):
        try:
            yield Entry.from_body(row.body)
        except (ValueError, KeyError, TypeError, RecursionError):
            continue


def state_at(ledger: Ledger, environment: str, time: str) -> dict[str, Any] | None:
    """What did ``environment`` serve at ``time`` (ISO 8601)? With proof."""
    time = parse_time(time)
    best = None
    for e in _entries(ledger, kind=SNAPSHOT):
        d = e.data if isinstance(e.data, dict) else {}
        if e.at <= time and environment in (d.get("environment"), str(d.get("environment_id"))):
            best = e
            break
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
    prefix = f"flags.{flag}."
    for e in _entries(ledger):
        if len(out) >= limit:
            break
        d = e.data if isinstance(e.data, dict) else {}
        if environment and environment not in (d.get("environment"), str(d.get("environment_id"))):
            continue
        if e.kind == "flagsmith.flag" and d.get("feature") == flag:
            out.append(e.to_dict())
        elif e.kind == SNAPSHOT:
            hits = [c for c in d.get("changes", []) if isinstance(c, dict)
                    and (str(c.get("path", "")) + ".").startswith(prefix)]
            if hits:
                out.append({**summarize(e.to_dict()), "data": {**d, "changes": hits, "state": None}})
        elif e.kind == "flagsmith.audit" and f"'{flag}'" in str(d.get("log")):
            out.append(e.to_dict())
    return out[::-1]


def evidence_pack(ledger: Ledger, report: Report, verifier_keys: list[str],
                  start: str | None = None, end: str | None = None) -> dict[str, Any]:
    """Everything an auditor needs to check a period offline, in one JSON file."""
    start = parse_time(start) if start else None
    end = parse_time(end) if end else None
    entries = []
    for e in ledger.entries():
        if (start is None or e.at >= start) and (end is None or e.at <= end):
            entries.append(e)
            if len(entries) > MAX_EXPORT:
                raise OverflowError(f"more than {MAX_EXPORT} entries in that period; "
                                    "export a narrower --from/--to range")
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


def state_diff(ledger: Ledger, environment: str, start: str,
               end: str | None = None) -> dict[str, Any] | None:
    """What changed in what ``environment`` served between two moments, and what was
    reported or alerted in between: the first question of every flag incident."""
    from .flagsmith.snapshot import describe, diff

    end = parse_time(end) if end else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    start = parse_time(start)
    if start > end:
        raise ValueError("the start time is after the end time")
    before, after = state_at(ledger, environment, start), state_at(ledger, environment, end)
    if before is None or after is None:
        return None
    changes = diff(before["state"], after["state"])
    reported: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    for e in _entries(ledger):
        if e.at < start or len(reported) + len(alerts) >= MAX_EXPORT:
            break
        d = e.data if isinstance(e.data, dict) else {}
        if e.at > end:
            continue
        if e.kind == "flagtrail.alert":
            alerts.append({"seq": e.seq, "at": e.at, "code": d.get("code"), "title": d.get("title")})
        elif e.kind == "flagsmith.flag" and environment in (d.get("environment"),
                                                             str(d.get("environment_id"))):
            reported.append({"seq": e.seq, "at": e.at, "actor": d.get("actor"),
                             "feature": d.get("feature"), "after": d.get("after")})
    side = ("snapshot_seq", "snapshot_at")
    return {"environment": after["environment"],
            "from": {"time": start, **{k: before[k] for k in side}},
            "to": {"time": end, **{k: after[k] for k in side}},
            "changes": changes, "summary": [describe(c) for c in changes],
            "reported": reported[::-1], "alerts": alerts[::-1]}
