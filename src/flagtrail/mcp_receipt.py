"""The MCP tool for receipts: what one identity was served, checked here."""

from __future__ import annotations

from typing import Any

from .ledger import ProofError
from .mcp_window import from_first_snapshot
from .receipt import verify_receipt


@from_first_snapshot
def served_to(tools: Any, environment: str, flag: str, identity: str, start: str,
              end: str | None = None, traits: dict[str, Any] | None = None) -> dict[str, Any]:
    if not tools.verifiers or not tools.origin:
        return dict(tools.NO_TRUST)
    from .mcp_tools import TrailAPIError

    try:
        bundle = tools.client.get("/api/receipts", environment=environment, flag=flag,
                                  identity=identity, **{"from": start}, to=end)
    except TrailAPIError as exc:
        if exc.code not in (404, 422):
            raise
        return {"verified": False, "reason": str(exc)}
    try:
        att = bundle.get("attestation") if isinstance(bundle, dict) else None
        if not isinstance(att, dict) or att.get("origin") != tools.origin:
            raise ProofError("receipt is for another log")
        # traits aren't signed: a receipt states them, so state the ones the caller gave
        who = bundle.get("identity")
        if isinstance(who, dict):
            bundle["identity"] = {**who, "traits": dict(traits or {})}
        r = verify_receipt(bundle, *tools.verifiers,  # bound to the question asked
                           expect={"identity": identity, "flag": flag, "environment": environment})
        witnessed, note = tools._witnessed(att["checkpoint"])
    except (ProofError, ValueError, AttributeError, TypeError, KeyError) as exc:
        return {"verified": False, "reason": f"RECEIPT REJECTED: {exc}"}
    meaning = ("complete: every snapshot in the period was evaluated as Flagsmith does, and no "
               "override for this identity was left out" if r["complete"] else
               "INCOMPLETE: report the problems; some snapshots couldn't be evaluated")
    if r["traits_unstated"]:
        meaning += (". The flag's segments read traits that weren't given, so they were "
                    f"evaluated as not set: {', '.join(r['traits_unstated'])}; ask for them if "
                    "the answer matters")
    keep = ("identity", "flag", "environment", "window", "served", "traits_used",
            "traits_unstated", "complete", "problems", "alerts_in_period", "entries_checked")
    return {"verified": True, "witnessed": witnessed, **{k: r[k] for k in keep},
            "meaning": meaning + ("" if witnessed else f". Not witnessed: {note}")}
