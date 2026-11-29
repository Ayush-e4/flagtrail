"""The MCP tool for blast radius: who got what, and for how long, checked here."""

from __future__ import annotations

from typing import Any

from .blast import verify_blast
from .ledger import ProofError
from .mcp_window import from_first_snapshot


@from_first_snapshot
def blast_radius(tools: Any, environment: str, flag: str, start: str,
                 end: str | None = None) -> dict[str, Any]:
    if not tools.verifiers or not tools.origin:
        return dict(tools.NO_TRUST)
    from .mcp_tools import TrailAPIError

    try:
        bundle = tools.client.get("/api/blast", environment=environment, flag=flag,
                                  **{"from": start}, to=end)
    except TrailAPIError as exc:
        if exc.code not in (404, 422):
            raise
        return {"verified": False, "reason": str(exc)}
    try:
        att = bundle.get("attestation") if isinstance(bundle, dict) else None
        if not isinstance(att, dict) or att.get("origin") != tools.origin:
            raise ProofError("blast radius is for another log")
        r = verify_blast(bundle, *tools.verifiers, expect={  # bound to the question asked
            "flag": flag, "environment": environment, "from": start, "to": end})
        witnessed, note = tools._witnessed(att["checkpoint"])
    except (ProofError, ValueError, AttributeError, TypeError, KeyError) as exc:
        return {"verified": False, "reason": f"BLAST RADIUS REJECTED: {exc}"}
    meaning = ("complete: every identity in the population was evaluated at every snapshot "
               "as Flagsmith does" if r["complete"] else
               "INCOMPLETE: report the problems; some identities couldn't be evaluated")
    meaning += (f". The population is {r['population']['identities']} identities from "
                f"{r['population']['source']}: only those Flagsmith knows, with today's traits, "
                "so say it is a lower bound for users who never identified")
    keep = ("flag", "environment", "window", "population", "outcomes", "changed", "unevaluated",
            "traits_unstated", "complete", "problems", "alerts_in_period", "entries_checked")
    return {"verified": True, "witnessed": witnessed, **{k: r[k] for k in keep},
            "periods": r["periods"][:100], "durations": "microseconds",
            "meaning": meaning + ("" if witnessed else f". Not witnessed: {note}")}
