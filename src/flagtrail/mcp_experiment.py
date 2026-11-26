"""The MCP tool for experiments: fetch a proof, check it here, explain the verdict."""

from __future__ import annotations

from typing import Any

from .experiment import verify_experiment
from .ledger import ProofError


def experiment_integrity(tools: Any, environment: str, experiment: str) -> dict[str, Any]:
    if not tools.verifiers or not tools.origin:
        return dict(tools.NO_TRUST)
    from .mcp_tools import TrailAPIError

    try:
        bundle = tools.client.get("/api/experiments/proof", environment=environment,
                                  experiment=experiment)
    except TrailAPIError as exc:
        if exc.code not in (404, 422):
            raise
        return {"verified": False, "reason": str(exc)}
    try:
        att = bundle.get("attestation") if isinstance(bundle, dict) else None
        if not isinstance(att, dict) or att.get("origin") != tools.origin:
            raise ProofError("experiment proof is for another log")
        r = verify_experiment(bundle, *tools.verifiers,  # bound to the question asked
                              expect={"experiment": experiment, "environment": environment})
        witnessed, note = tools._witnessed(att["checkpoint"])
    except (ProofError, ValueError, AttributeError, TypeError, KeyError) as exc:
        return {"verified": False, "reason": f"EXPERIMENT PROOF REJECTED: {exc}"}
    if r["clean"]:
        meaning = ("clean: the plan was recorded before the start, and neither it nor what "
                   "users were served changed " + ("until it completed" if r["ended"] else
                                                   "so far; it is still running"))
    else:
        meaning = "NOT clean: report the deviations and problems; don't trust the result as run"
    keep = ("experiment", "environment", "clean", "pre_registered", "registered", "started",
            "ended", "plan", "events", "deviations", "problems", "alerts_in_period",
            "entries_checked", "served_at_start")
    return {"verified": True, "witnessed": witnessed, **{k: r[k] for k in keep},
            "meaning": meaning + ("" if witnessed else f". Not witnessed: {note}")}
