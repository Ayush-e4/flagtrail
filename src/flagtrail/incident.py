"""Incident questions that span a window of time: what changed, and why."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .flagsmith.snapshot import describe, diff
from .ledger import Ledger
from .queries import MAX_EXPORT, MAX_SCAN, _entries, parse_time, resolve_environment, state_at

ALERT = "flagtrail.alert"


def _env_ids(d: dict[str, Any]) -> set[str]:
    """Environments an alert names in its context (strict-mode alerts list table groups)."""
    groups = (d.get("context") or {}).get("groups") if isinstance(d.get("context"), dict) else None
    return {str(g.get("environment_id")) for g in groups or [] if isinstance(g, dict)}


def state_diff(ledger: Ledger, environment: str, start: str,
               end: str | None = None) -> dict[str, Any] | None:
    """What changed in what ``environment`` served between two moments, and what was
    reported or alerted in between: the first question of every flag incident.

    Alerts are included when they concern this environment or no environment in
    particular (tampering with the trail concerns everyone). ``truncated`` says
    when the window held more than one answer can carry; the oldest are kept,
    since those are closest to where the incident began.
    """
    end = parse_time(end) if end else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    start = parse_time(start)
    if start > end:
        raise ValueError("the start time is after the end time")
    env_id = resolve_environment(ledger, environment)
    before, after = state_at(ledger, env_id, start), state_at(ledger, env_id, end)
    if before is None or after is None:
        return None

    mine: set[int] = set()  # entries about this environment, for alerts that point at one
    reported: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    scanned, reached_start = 0, False
    for e in _entries(ledger):  # newest first
        scanned += 1
        if e.at < start:
            reached_start = True
            break
        if e.at > end:
            continue
        d = e.data if isinstance(e.data, dict) else {}
        if str(d.get("environment_id")) == env_id:
            mine.add(e.seq)
        if e.kind == "flagsmith.flag" and str(d.get("environment_id")) == env_id:
            reported.append({"seq": e.seq, "at": e.at, "actor": d.get("actor"),
                             "feature": d.get("feature"), "after": d.get("after")})
        elif e.kind == ALERT:
            alerts.append({"seq": e.seq, "at": e.at, "code": d.get("code"), "title": d.get("title"),
                           "_about": d.get("about"), "_envs": _env_ids(d)})
    truncated = not reached_start and scanned >= MAX_SCAN

    def concerns_me(a: dict[str, Any]) -> bool:
        about, envs = a.pop("_about"), a.pop("_envs")
        if envs:
            return env_id in envs
        if isinstance(about, int):
            return about in mine
        return True

    alerts = [a for a in alerts if concerns_me(a)]
    reported.reverse()
    alerts.reverse()
    if len(reported) + len(alerts) > MAX_EXPORT:
        truncated = True
        reported, alerts = reported[:MAX_EXPORT // 2], alerts[:MAX_EXPORT // 2]
    changes = diff(before["state"], after["state"])
    side = ("snapshot_seq", "snapshot_at")
    return {"environment": after["environment"], "environment_id": env_id,
            "from": {"time": start, **{k: before[k] for k in side}},
            "to": {"time": end, **{k: after[k] for k in side}},
            "changes": changes, "summary": [describe(c) for c in changes],
            "reported": reported, "alerts": alerts, "truncated": truncated}
