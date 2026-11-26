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
        entry_dict = {**entry_dict, "data": {k: v for k, v in data.items()
                                             if k not in ("state", "fields")}}
    return entry_dict


MAX_SCAN = 200_000      # entries a single history query may read
MAX_EXPORT = 10_000     # entries in one evidence pack; ask for a narrower period beyond


def parse_time(value: str) -> str:
    """Any ISO 8601 time -> the trail's own UTC format, so comparisons are exact."""
    try:
        t = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (ValueError, OverflowError):  # 9999-12-31T23:59-05:00 overflows when made UTC
        raise ValueError(f"not a usable ISO 8601 time: {value[:40]!r}") from None


def _entries(ledger: Ledger, **filters: Any) -> Any:
    """Newest first, skipping rows too damaged to parse (the audit reports those)."""
    for row in ledger.store.rows(newest_first=True, limit=MAX_SCAN, **filters):
        try:
            yield Entry.from_row(row)
        except (ValueError, KeyError, TypeError, RecursionError):
            continue


def resolve_environment(ledger: Ledger, environment: str) -> str:
    """A numeric id, a name, or "Project/Name" -> the environment's id.

    Every Flagsmith project has a "Production", so a bare name shared by several
    projects is refused rather than silently mixing their histories.
    """
    environment = environment.strip()
    if environment.isdigit():
        return environment
    project, _, name = environment.rpartition("/")
    for want_project, want_name in ((project.strip(), name.strip()), ("", environment)):
        found: dict[str, str] = {}
        for e in _entries(ledger, kind=SNAPSHOT):
            d = e.data if isinstance(e.data, dict) else {}
            if d.get("environment") == want_name and want_project in ("", d.get("project")):
                found.setdefault(str(d.get("environment_id")), f"{d.get('project')}/{want_name}")
        if len(found) > 1:
            names = ", ".join(sorted(found.values()))
            raise ValueError(f"{environment!r} matches several environments ({names}); "
                             "name it as 'Project/Environment' or by its numeric id")
        if found:
            return next(iter(found))
    return environment  # unknown: queries find nothing


def state_at(ledger: Ledger, environment: str, time: str) -> dict[str, Any] | None:
    """What did ``environment`` serve at ``time`` (ISO 8601)? With proof."""
    time = parse_time(time)
    env_id = resolve_environment(ledger, environment)
    best = None
    for e in _entries(ledger, kind=SNAPSHOT):
        d = e.data if isinstance(e.data, dict) else {}
        if e.at <= time and str(d.get("environment_id")) == env_id:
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
    env_id = resolve_environment(ledger, environment) if environment else None
    for e in _entries(ledger):
        if len(out) >= limit:
            break
        d = e.data if isinstance(e.data, dict) else {}
        if env_id is not None and str(d.get("environment_id")) != env_id:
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

