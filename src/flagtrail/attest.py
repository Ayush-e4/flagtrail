"""Attestations: prove one flag's served history over a window, and nothing else.

    flagtrail attest Production new_checkout --from 2026-11-26T02:00Z --to 2026-11-26T03:00Z

The bundle holds every entry of the log from the last snapshot of the
environment before the window, through the first entry after it, each with an
inclusion proof against one signed checkpoint. It discloses:

* for snapshots of that environment: its id and name, the names of the flag's
  fields, and every field in full except overrides, which are disclosed only
  if asked (identity overrides name customers). Because the field names are
  committed, the verifier knows exactly what was withheld;
* for snapshots of other environments: only which environment they are;
* for everything else: only the kind and time each body shows anyway.

Because the entries are contiguous and every snapshot's environment is
proven, the verifier knows no change to the flag was left out. Hidden data is
salted digests (``ledger/disclose.py``), so nothing else can be read or guessed.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .attest_verify import FORMAT, MAX_ENTRIES, OVERRIDES, SNAPSHOT, verify_attestation
from .ledger import Entry, Ledger, ProofError, disclose
from .ledger.disclose import Path
from .ledger.proofs import _b64, _covering_checkpoint
from .queries import parse_time, resolve_environment


def _paths(e: Entry, flag: str, segments: bool, identities: bool,
           count: tuple[str, ...] = ()) -> list[Path]:
    """The environment, the flag's field list, and every field of the flag in full,
    except override groups that weren't asked for, or are only ``count``ed. Keys are
    literal: a flag named "*" is just a name."""
    if "fields" not in e.data:
        raise ProofError(f"snapshot {e.seq} predates attestations; choose a later window")
    skip = {k for k, on in zip(OVERRIDES, (segments, identities), strict=True) if not on}
    fields = e.data["state"]["flags"].get(flag, {})
    return [("environment",), ("environment_id",), ("project",), ("fields", flag),
            *(("state", "flags", flag, k) for k in fields if k not in skip and k not in count),
            *(("state", "flags", flag, k, disclose.NOTHING) for k in fields if k in count)]


def attestation(ledger: Ledger, environment: str, flag: str, start: str, end: str | None = None,
                *, segments: bool = False, identities: bool = False, count: tuple[str, ...] = (),
                extra: Callable[[Entry], list[Path]] | None = None) -> dict[str, Any]:
    """``count`` and ``extra`` are for proofs built on attestations (experiments):
    override groups shown only as a count, and more to open in each snapshot."""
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
            reveal = [*_paths(e, flag, segments, identities, count),
                      *(extra(e) if extra else [])] if mine else [("environment_id",)]
        shown: list[str] = []
        disclose.commit(e.salted, reveal, shown)
        items.append({"index": e.seq, "entry": e.body.decode(), "disclosures": shown,
                      "proof": _b64(ledger.tree.inclusion_proof(e.seq, cp.size))})
        if end is not None and e.at > end:
            break
    return {"format": FORMAT, "origin": cp.origin, "tree_size": cp.size, "checkpoint": note,
            "environment_id": first.data["environment_id"], "flag": flag,
            "window": {"from": start, "to": end}, "entries": items}


__all__ = ["FORMAT", "MAX_ENTRIES", "attestation", "verify_attestation"]
