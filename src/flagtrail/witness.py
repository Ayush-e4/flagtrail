"""Remote witness: hold a running flagtrail to the history it already showed you.

    flagtrail witness --url https://flagtrail.example.com --state witness.checkpoint

Each run fetches the latest signed checkpoint (public, no token needed) and
checks three things:

* it is signed by a pinned key, for the pinned log;
* it is not smaller than, or different at the same size from, the last
  checkpoint this witness accepted;
* a consistency proof shows the new tree extends the old one.

Then it remembers the new checkpoint. The state file lives with the auditor,
for example committed to a git repository by a scheduled CI job. Whoever owns
the flagtrail host then can't roll back or rewrite anything this witness has
seen, even by rewriting every anchor on that host.
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .ledger import Checkpoint, ProofError, Verifier, WitnessFile, verify_consistency_bundle
from .ledger.proofs import CONSISTENCY_FORMAT

Fetch = Callable[[str], bytes]  # path (with query) -> response body


@dataclass(frozen=True)
class Result:
    ok: bool
    code: str      # FIRST_SEEN | UNCHANGED | EXTENDED, or a problem code
    message: str
    size: int | None = None


def _fail(code: str, message: str, size: int | None = None) -> Result:
    return Result(False, code, message, size)


@contextlib.contextmanager
def exclusive(state: Path) -> Iterator[None]:
    """One witness run per state file at a time. Without it, a slow run could save an
    older checkpoint over a newer one, and the witness would forget what it saw."""
    with open(state.with_name(state.name + ".lock"), "a") as fh:
        try:
            import fcntl
        except ImportError:  # pragma: no cover - non-POSIX
            yield
            return
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def witness(fetch: Fetch, state: WitnessFile, verifiers: list[Verifier], origin: str) -> Result:
    if not verifiers or not origin:
        raise ValueError("a witness needs pinned trust: --key/FLAGTRAIL_TRUSTED_KEYS and "
                         "--origin/FLAGTRAIL_ORIGIN")
    with exclusive(state.path):
        return _witness(fetch, state, verifiers, origin)


def _witness(fetch: Fetch, state: WitnessFile, verifiers: list[Verifier], origin: str) -> Result:
    if not verifiers or not origin:
        raise ValueError("a witness needs pinned trust: --key/FLAGTRAIL_TRUSTED_KEYS and "
                         "--origin/FLAGTRAIL_ORIGIN")
    try:
        note = fetch("/api/checkpoint").decode("utf-8")
        new = Checkpoint.verify(note, *verifiers)
    except (ValueError, UnicodeDecodeError) as exc:
        return _fail("CHECKPOINT_FORGED", f"the latest checkpoint is not validly signed: {exc}")
    if new.origin != origin:
        return _fail("ORIGIN_MISMATCH", f"the server serves log {new.origin!r}, not {origin!r}")

    held = state.newest()
    if held is not None and held.text is None:
        return _fail("WITNESS_UNREADABLE", held.error or "the witness state file is unreadable")
    if held is None:
        state.publish(note)
        return Result(True, "FIRST_SEEN", f"now witnessing {origin} at size {new.size}", new.size)
    try:
        old = Checkpoint.verify(held.text or "", *verifiers)
    except ValueError as exc:
        return _fail("WITNESS_UNREADABLE", f"the saved checkpoint no longer verifies: {exc}")

    if new.size < old.size:
        return _fail("LOG_ROLLED_BACK", f"the log shrank from {old.size} to {new.size} entries "
                     "since this witness last saw it", new.size)
    if new.size == old.size:
        if new.root != old.root:
            return _fail("HISTORY_REWRITTEN", f"two different signed logs of size {new.size}: "
                         "history was rewritten (a fork)", new.size)
        return Result(True, "UNCHANGED", f"size {new.size}, unchanged since the last check", new.size)
    if old.size == 0:  # every log extends the empty log
        state.publish(note)
        return Result(True, "EXTENDED", f"size 0 → {new.size}", new.size)
    try:
        reply = json.loads(fetch(f"/api/consistency?from={old.size}&to={new.size}"))
        bundle = {"format": CONSISTENCY_FORMAT, "old": held.text, "new": note,
                  "proof": reply["proof"]}
        verify_consistency_bundle(bundle, *verifiers)
    except (ProofError, ValueError, KeyError, TypeError) as exc:
        return _fail("HISTORY_REWRITTEN", f"the log at size {new.size} does not extend the one this "
                     f"witness saw at size {old.size}: {exc}", new.size)
    state.publish(note)
    return Result(True, "EXTENDED", f"size {old.size} → {new.size}, append-only", new.size)
