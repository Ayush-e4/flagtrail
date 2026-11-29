"""The MCP tool for postmortems: fetch one, check it here, hand the agent proven facts."""

from __future__ import annotations

from typing import Any

from .ledger import ProofError
from .mcp_window import from_first_snapshot
from .postmortem import verify_postmortem

MAX_ITEMS = 200  # per list, so one answer stays readable


@from_first_snapshot
def postmortem(tools: Any, environment: str, start: str, end: str | None = None) -> dict[str, Any]:
    if not tools.verifiers or not tools.origin:
        return dict(tools.NO_TRUST)
    from .mcp_tools import TrailAPIError

    try:
        bundle = tools.client.get("/api/postmortem", environment=environment,
                                  **{"from": start}, to=end)
    except TrailAPIError as exc:
        if exc.code not in (404, 422):
            raise
        return {"verified": False, "reason": str(exc)}
    try:
        if not isinstance(bundle, dict) or bundle.get("origin") != tools.origin:
            raise ProofError("postmortem is for another log")
        r = verify_postmortem(bundle, *tools.verifiers,  # bound to the question asked
                              expect={"environment": environment, "from": start, "to": end})
        witnessed, note = tools._witnessed(bundle["checkpoint"])
    except (ProofError, ValueError, AttributeError, TypeError, KeyError) as exc:
        return {"verified": False, "reason": f"POSTMORTEM REJECTED: {exc}"}
    truncated = any(len(r[k]) > MAX_ITEMS for k in ("changes", "reports", "alerts"))
    s = r["summary"]
    bad = s["silent"] + s["uncorroborated"]
    meaning = (f"{s['changes']} change(s) to what was served, {bad} never properly reported "
               "by Flagsmith. Write the postmortem from these facts only, and cite the "
               "snapshot, report and alert numbers (#seq) for each claim")
    if not r["complete"]:
        meaning = "INCOMPLETE: lead with the problems; something about the window is missing. " \
            + meaning
    keep = ("environment", "window", "summary", "alerts_elsewhere", "complete", "problems",
            "entries_checked", "baseline")
    return {"verified": True, "witnessed": witnessed, **{k: r[k] for k in keep},
            **{k: r[k][:MAX_ITEMS] for k in ("changes", "reports", "alerts")},
            "truncated": truncated,
            "meaning": meaning + ("" if witnessed else f". Not witnessed: {note}")}
