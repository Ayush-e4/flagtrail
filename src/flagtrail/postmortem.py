"""Postmortems: what happened to one environment over a window, every claim proven.

    flagtrail postmortem Production --from 2026-11-26T02:00Z --to 2026-11-26T03:00Z

The bundle holds every entry of the log from the last snapshot of the
environment at or before the window, until SETTLE seconds after it (alerts
about a change arrive a little after it), each with an inclusion proof against
one signed checkpoint. It discloses:

* snapshots of the environment: everything it served (flags, segments,
  settings, experiments), with identity overrides only as a count, plus which
  reports the recorder linked to the snapshot;
* Flagsmith's reports about the environment (or its project, or no environment
  in particular): in full, except which customer an identity-level change was for;
* alerts that concern the environment: in full, except the values in each
  change (the verifier recomputes those from the snapshots);
* everything else: which environment it is about, or only its kind and time.

postmortem_verify.py derives the postmortem from that alone.
"""

from __future__ import annotations

from typing import Any

from . import explain_proof as ex
from .attest_verify import SNAPSHOT
from .ledger import Entry, Ledger, ProofError, disclose
from .ledger.disclose import ANY, NOTHING, Path
from .ledger.proofs import _b64, _covering_checkpoint
from .postmortem_rules import (
    ALERT,
    COUNTED,
    EXPLAINED,
    FORMAT,
    MAX_ENTRIES,
    REPORTS,
    alert_concerns,
    report_scope,
    settle,
)
from .postmortem_verify import verify_postmortem
from .queries import parse_time, resolve_environment

SCOPE: list[Path] = [("environment_id",), ("project",)]


def _snapshot(e: Entry) -> list[Path]:
    if "fields" not in e.data:
        raise ProofError(f"snapshot {e.seq} predates attestations; choose a later window")
    out: list[Path] = [(k,) for k in ("environment", "environment_id", "project", "fields",
                                      "explained_by", "previous")]
    out += [("state", k) for k in ("segments", "settings", "experiments")]
    out.append(("state", "flags", NOTHING))
    for f, flag in e.data["state"]["flags"].items():
        out.append(("state", "flags", f, NOTHING))
        out += [("state", "flags", f, k, NOTHING) if k == COUNTED else ("state", "flags", f, k)
                for k in flag]
    return out


def _report(data: dict[str, Any]) -> list[Path]:
    """In full, but for which customer an identity-level change was for."""
    out: list[Path] = []
    for k, v in data.items():
        if k in ("before", "after") and isinstance(v, dict) and "identity" in v:
            out += [(k, NOTHING), *((k, sub) for sub in v if sub != "identity")]
        else:
            out.append((k,))
    return out


def _alert(data: dict[str, Any]) -> list[Path]:
    """In full, but for the values in each change."""
    out: list[Path] = [(k,) for k in data if k != "context"]
    ctx = data.get("context")
    if isinstance(ctx, dict):
        out.append(("context", NOTHING))
        for k in ctx:
            out += [("context", k, NOTHING), ("context", k, ANY, "path"), ("context", k, ANY, "op")
                    ] if k == "changes" else [("context", k)]
    return out


def earliest(ledger: Ledger, environment: str) -> str | None:
    """When the trail first saw the environment (a window can't start earlier)."""
    env_id = resolve_environment(ledger, environment)
    return next((e.at for e in ledger.entries(kind=SNAPSHOT)
                 if str(e.data.get("environment_id")) == env_id), None)


def postmortem(ledger: Ledger, environment: str, start: str,
               end: str | None = None) -> dict[str, Any]:
    start, end = parse_time(start), parse_time(end) if end else None
    if end is not None and end < start:
        raise ValueError("the window ends before it starts")
    env_id = resolve_environment(ledger, environment)
    note, cp = _covering_checkpoint(ledger, 1)
    first = next((e for e in ledger.entries(0, cp.size, kind=SNAPSHOT, newest_first=True)
                  if e.at <= start and str(e.data.get("environment_id")) == env_id), None)
    if first is None:
        raise ProofError(f"no signed snapshot of {environment!r} at or before {start}")
    try:
        stop = settle(end) if end is not None else None
    except OverflowError:
        raise ValueError("the window ends too late to be a time") from None
    entries: list[Entry] = []
    for e in ledger.entries(first.seq, cp.size):
        if len(entries) >= MAX_ENTRIES:
            raise ProofError(f"the window spans more than {MAX_ENTRIES} entries; ask for a "
                             "shorter one")
        if e.salted is None:
            raise ProofError(f"entry {e.seq} predates selective disclosure (format v2); "
                             "choose a later window")
        entries.append(e)
        if stop is not None and e.at > stop:
            break
    eid, project = first.data["environment_id"], first.data["project"]
    mine = {e.seq for e in entries if (e.kind in (SNAPSHOT, EXPLAINED, ex.KIND)
                                       and e.data.get("environment_id") == eid)
            or (e.kind in REPORTS and report_scope(e.data, eid, project) is not None)}
    lo, hi = entries[0].seq, entries[-1].seq
    items = []
    for e in entries:
        reveal: list[Path] | None
        if e.kind == SNAPSHOT:
            reveal = _snapshot(e) if e.seq in mine else [("environment_id",)]
        elif e.kind in REPORTS:
            reveal = _report(e.data) if e.seq in mine else SCOPE
        elif e.kind in (EXPLAINED, ex.KIND):
            reveal = None if e.seq in mine else [("environment_id",)]  # None: all of it
        elif e.kind == ALERT:
            reveal = _alert(e.data) if alert_concerns(e.data, eid, mine, lo, hi) else [
                ("code",), ("severity",), ("about",), ("context", "groups", ANY, "environment_id")]
        else:
            reveal = []
        shown: list[str] = []
        disclose.commit(e.salted, reveal, shown)
        items.append({"index": e.seq, "entry": e.body.decode(), "disclosures": shown,
                      "proof": _b64(ledger.tree.inclusion_proof(e.seq, cp.size))})
    return {"format": FORMAT, "origin": cp.origin, "tree_size": cp.size, "checkpoint": note,
            "environment_id": eid, "window": {"from": start, "to": end}, "entries": items,
            "explanations": ex.later(ledger, cp.size, eid, lo, hi)}


__all__ = ["FORMAT", "earliest", "postmortem", "verify_postmortem"]
