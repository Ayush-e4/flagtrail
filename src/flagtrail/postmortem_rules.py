"""What a postmortem must disclose: shared by the generator and both verifiers.

Mirrors js/src/postmortem.ts. An alert or report that concerns the
environment must be disclosed; one that doesn't shows only which environment
it is about.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .attest_verify import _same

FORMAT = "flagtrail-postmortem-v1"
MAX_ENTRIES = 5000
SETTLE = 120  # seconds after the window in which alerts about it still arrive
REPORTS = ("flagsmith.flag", "flagsmith.audit")
ALERT = "flagtrail.alert"
EXPLAINED = "flagtrail.explained"  # reports linked to a snapshot after it was written
COUNTED = "identity_overrides"  # shown only as a count: they name customers
SNAPSHOT_HIDDEN = 2  # state_hash, changes (recomputed here instead)
STATE_HIDDEN = 2     # state.environment, state.eval (keys and the identity index)


def settle(end: str) -> str:
    """``end`` plus SETTLE seconds, in the trail's time format."""
    t = datetime.strptime(end, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return (t + timedelta(seconds=SETTLE)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def report_scope(data: Any, env_id: Any, project: Any) -> str | None:
    """How a Flagsmith report relates to the environment: "environment", "project"
    (project-wide, such as a segment), "unscoped" (v2 publishes name no environment),
    or None (another environment's)."""
    if not isinstance(data, dict):
        return None
    eid = data.get("environment_id")
    if eid is not None:
        return "environment" if _same(eid, env_id) else None
    p = data.get("project")
    if p is None:
        return "unscoped"
    return "project" if _same(p, project) else None


def alert_concerns(data: Any, env_id: Any, mine: set[int], first: int, last: int) -> bool:
    """Alerts about another environment's entries, or naming only other environments'
    tables, don't concern this one. Everything else does: tampering with the trail
    concerns everyone, and so does an alert about an entry outside the proof."""
    if not isinstance(data, dict):
        return True
    ctx = data.get("context")
    groups = ctx.get("groups") if isinstance(ctx, dict) else None
    if isinstance(groups, list) and groups and all(isinstance(g, dict) for g in groups):
        return any(g.get("environment_id") is None or _same(g.get("environment_id"), env_id)
                   for g in groups)
    about = data.get("about")
    if type(about) is int and first <= about <= last:
        return about in mine
    return True
