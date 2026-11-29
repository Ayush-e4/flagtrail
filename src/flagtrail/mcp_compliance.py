"""The MCP tool for change-management reports: fetch one, check it here, hand the agent
the controls, exceptions and population of changes as proven facts."""

from __future__ import annotations

from typing import Any

from .compliance import verify_compliance
from .ledger import ProofError
from .mcp_window import from_first_snapshot

MAX_ITEMS = 200  # per list, so one answer stays readable


@from_first_snapshot
def compliance_report(tools: Any, environment: str, start: str,
                      end: str | None = None) -> dict[str, Any]:
    if not tools.verifiers or not tools.origin:
        return dict(tools.NO_TRUST)
    from .mcp_tools import TrailAPIError

    try:
        bundle = tools.client.get("/api/compliance", environment=environment,
                                  **{"from": start}, to=end)
    except TrailAPIError as exc:
        if exc.code not in (404, 422):
            raise
        return {"verified": False, "reason": str(exc)}
    try:
        parts = bundle.get("parts") if isinstance(bundle, dict) else None
        if not isinstance(parts, list) or not parts or any(
                not isinstance(p, dict) or p.get("origin") != tools.origin for p in parts):
            raise ProofError("report is for another log")
        r = verify_compliance(bundle, *tools.verifiers,  # bound to the question asked
                              expect={"environment": environment, "from": start, "to": end})
        witnessed, note = tools._witnessed(parts[-1]["checkpoint"])
    except (ProofError, ValueError, AttributeError, TypeError, KeyError) as exc:
        return {"verified": False, "reason": f"COMPLIANCE REPORT REJECTED: {exc}"}
    s = r["summary"]
    meaning = (f"{s['changes']} change(s) in the period, {s['exceptions']} exception(s), "
               f"{s['controls_passed']} of {s['controls_assessed']} controls passed. Report "
               "controls as evidence for the clauses named, not as certification; cite #seq "
               "numbers for each exception")
    if not r["complete"]:
        meaning = "INCOMPLETE: lead with the problems; the evidence has gaps. " + meaning
    keep = ("environment", "period", "summary", "controls", "gaps", "complete", "problems",
            "entries_checked", "parts")
    return {"verified": True, "witnessed": witnessed, **{k: r[k] for k in keep},
            **{k: r[k][:MAX_ITEMS] for k in ("exceptions", "changes")},
            "truncated": any(len(r[k]) > MAX_ITEMS for k in ("exceptions", "changes")),
            "meaning": meaning + ("" if witnessed else f". Not witnessed: {note}")}
