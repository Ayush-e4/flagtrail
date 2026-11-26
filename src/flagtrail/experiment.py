"""Experiment proofs: show an experiment was run the way it was planned.

    flagtrail experiment Development "Green button"

The proof is an attestation of the experiment's flag from the first snapshot
that shows the experiment (its registration) until the one that shows it
completed, or the end of the signed log while it still runs. Each snapshot of
the environment also opens the experiment's record (plan and status) and its
rollout segment, and shows identity overrides on the flag only as a count.
Everything else stays as salted digests. experiment_verify.py turns it into a
verdict.
"""

from __future__ import annotations

from typing import Any

from .attest import attestation
from .attest_verify import SNAPSHOT
from .experiment_verify import COUNTED, ENDED, FORMAT, LOCAL_EVAL, verify_experiment
from .ledger import Entry, Ledger, ProofError
from .ledger.disclose import Path
from .ledger.proofs import _covering_checkpoint
from .queries import resolve_environment


def _experiments(e: Entry) -> dict[str, Any]:
    state = e.data.get("state")
    xs = state.get("experiments") if isinstance(state, dict) else None
    return xs if isinstance(xs, dict) else {}


def _resolve(snapshots: list[Entry], wanted: str) -> str:
    """An experiment id, or a name that names exactly one experiment."""
    wanted = wanted.strip()
    ids = {xid for e in snapshots for xid in _experiments(e)}
    if wanted in ids:
        return wanted
    named = {xid for e in snapshots for xid, x in _experiments(e).items() if x.get("name") == wanted}
    if len(named) > 1:
        raise ProofError(f"several experiments are named {wanted!r} ({', '.join(sorted(named))}); "
                         "use the id")
    if not named:
        raise ProofError(f"no recorded experiment {wanted!r} in this environment")
    return named.pop()


def experiment_proof(ledger: Ledger, environment: str, experiment: str) -> dict[str, Any]:
    env_id = resolve_environment(ledger, environment)
    _, cp = _covering_checkpoint(ledger, 1)
    snapshots = [e for e in ledger.entries(0, cp.size, kind=SNAPSHOT)
                 if str(e.data.get("environment_id")) == env_id]
    xid = _resolve(snapshots, experiment)
    seen = [e for e in snapshots if xid in _experiments(e)]
    first = seen[0]
    done = next((e for e in seen if _experiments(e)[xid].get("status") == ENDED), None)
    flag = _experiments(first)[xid].get("flag")
    if not isinstance(flag, str):
        raise ProofError(f"experiment {xid} names no flag")
    rollout = f"experiment-{xid}-rollout"

    def extra(e: Entry) -> list[Path]:
        state = e.data.get("state") or {}
        out: list[Path] = [("state", "settings", LOCAL_EVAL)]  # can hand placements be seen?
        if xid in _experiments(e):
            out.append(("state", "experiments", xid))
        if rollout in (state.get("segments") or {}):
            out.append(("state", "segments", rollout))
        return out

    att = attestation(ledger, environment, flag, first.at, done.at if done else None,
                      segments=True, count=COUNTED, extra=extra)
    return {"format": FORMAT, "experiment_id": xid, "attestation": att}


__all__ = ["FORMAT", "experiment_proof", "verify_experiment"]
