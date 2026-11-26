"""Cross-check Flagsmith against its own audit table.

Two jobs, both read-only against Flagsmith's database:

* :class:`Reconciler` keeps the audit table honest: a baseline sealed at first
  contact, every later row checked field by field, and periodic deep checks
  that the pre-baseline history wasn't rewritten either.
* :class:`Corroborator` keeps webhooks honest. Flagsmith stores the webhook
  secret in its own database, so anyone with database access can sign a
  convincing webhook. A signed webhook therefore only *claims* a change; the
  claim stands once Flagsmith's audit table shows the same change.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from .alerts import Alert
from .flagsmith.client import Environment
from .flagsmith.reconcile import Discrepancy, compare, history_digest
from .flagsmith.scope import EXPERIMENT, METRIC, SEGMENTS, SETTINGS, logical, project_wide, scope, unexplained

log = logging.getLogger("flagtrail.reconcile")
BASELINE = "flagsmith.audit_baseline"


class Corroborator:
    def __init__(self, source: Any, slack_seconds: float = 30.0) -> None:
        self.source = source
        self.slack = slack_seconds  # clock skew between flagtrail and Flagsmith's database
        # each audit record backs at most one claimed change, or for a project-wide one
        # (a segment, a new flag) one in each environment, since it changes them all
        self.used: set[int | tuple[int, int]] = set()

    def confirmed(self, env: Environment, since: float, needed: set[str]) -> set[str]:
        """Scopes in ``needed`` that unused audit records show changing in ``env``."""
        start = datetime.fromtimestamp(since - self.slack, timezone.utc)
        out: set[str] = set()
        for r in self.source.rows_since(start):
            s = scope({"log": r.log, "object_type": r.object_type, "object_id": r.object_id})
            wide = r.environment_id is None or bool(s and project_wide(s))
            mark: int | tuple[int, int] = (r.id, env.id) if wide else r.id
            if mark in self.used:
                continue
            if wide:
                if r.project_id != env.project_id:
                    continue
            elif r.environment_id != env.id:
                continue
            if s in needed and s not in out:
                out.add(s)
                self.used.add(mark)
        return out


def candidate_scopes(changes: list[dict[str, Any]]) -> set[str]:
    out: set[str] = set()
    for c in changes:
        parts = logical(str(c.get("path", ""))).split(".")
        if parts[0] == "flags" and len(parts) > 1:
            out.add(parts[1])
        if parts[0] == "segments" or "segment_overrides" in parts:
            out.add(SEGMENTS)
        if parts[0] in ("settings", "environment"):
            out.add(SETTINGS)
        if parts[0] == "segments" and len(parts) >= 2 and parts[1].startswith("experiment-"):
            out.add(f"{EXPERIMENT}{parts[1][11:-8]}")  # experiment-<id>-rollout
        if parts[0] == "experiments" and len(parts) > 1:
            out.add(f"{EXPERIMENT}{parts[1]}")
            if len(parts) > 3 and parts[2] == "metrics":
                out.add(f"{METRIC}{parts[3]}")
    return out


def judge_claims(recorder: Any, claims: list[Any], now: float) -> list[Any]:
    """Alert on reported changes Flagsmith's audit table doesn't back up."""
    out = []
    for c in claims:
        env = recorder.environments.get(c.env_id)
        try:
            confirmed = (recorder.corroborator.confirmed(env, c.since, candidate_scopes(c.changes))
                         if env else set())
        except Exception as exc:  # database unreachable: try again next round, never guess
            log.error("could not corroborate snapshot %s: %s", c.seq, exc)
            c.deadline = now + recorder.grace
            with recorder.lock:
                recorder.claims.append(c)
            continue
        left = unexplained(c.changes, confirmed)
        if left:
            c.changes = left
            with recorder.lock:
                out.append(recorder.alert_changes(
                    "UNCORROBORATED_CHANGE", "Uncorroborated change", c,
                    "A signed webhook reported this change, but Flagsmith's audit log has "
                    "no record of it; the webhook may be forged"))
    return out


class Reconciler:
    def __init__(self, source: Any, recorder: Any, deep_every: int = 20,
                 delivery_delay: float = 60.0) -> None:
        self.source = source
        self.delivery_delay = delivery_delay
        self.recorder = recorder
        self.ledger = recorder.ledger
        self.deep_every = deep_every
        self.reported: set[tuple[str, Any]] = set()
        self.baseline: dict[str, Any] | None = None
        self.runs = 0
        for e in self.ledger.entries(kind="flagtrail.alert"):
            ctx = e.data.get("context") or {}
            if "audit_id" in ctx:
                self.reported.add((e.data["code"], ctx["audit_id"]))
            if "history_digest" in ctx:
                self.reported.add((e.data["code"], ctx["history_digest"]))
        for e in self.ledger.entries(kind=BASELINE):
            self.baseline = e.data
            break

    def run(self) -> None:
        if self.baseline is None:
            self._take_baseline()
            return
        floor = int(self.baseline["floor"])
        recorded = dict(self.recorder.audit_ids)
        first = min([floor, *recorded])
        for d in compare(recorded, self.source.rows_from(first), first):
            if d.code == "FLAGSMITH_AUDIT_MISSED" and (d.audit_id < floor or self._recent(d)):
                continue  # pre-baseline rows are covered by the digest; recent ones may be in flight
            self._report(d)
        self.runs += 1
        if self.runs % self.deep_every == 0:
            self.deep_check()

    def _recent(self, d: Discrepancy) -> bool:
        """A row younger than the delivery delay may still arrive by webhook."""
        try:
            created = datetime.fromisoformat(str((d.current or {}).get("created")).replace("Z", "+00:00"))
        except ValueError:
            return False
        return (datetime.now(timezone.utc) - created).total_seconds() < self.delivery_delay

    def _take_baseline(self) -> None:
        rows = self.source.rows_from(0)
        count, digest = history_digest(rows)
        data = {"floor": max((r.id for r in rows), default=0) + 1, "count": count,
                "digest": digest}
        self.ledger.append(BASELINE, data)
        self.baseline = data
        log.info("sealed a baseline of %d Flagsmith audit records", count)

    def deep_check(self) -> None:
        """Re-hash everything before the baseline: rows there must never change."""
        assert self.baseline is not None
        count, digest = history_digest(self.source.rows_below(int(self.baseline["floor"])))
        if digest == self.baseline["digest"] or ("FLAGSMITH_AUDIT_HISTORY_CHANGED", digest) \
                in self.reported:
            return
        self.reported.add(("FLAGSMITH_AUDIT_HISTORY_CHANGED", digest))
        self.recorder.raise_alert(Alert(
            "FLAGSMITH_AUDIT_HISTORY_CHANGED", "critical",
            "Flagsmith audit history from before flagtrail was installed has changed",
            f"{self.baseline['count']} records were sealed at install time; there are now "
            f"{count}, and their contents differ. Records were deleted, edited or back-dated "
            "(or a retention job ran).",
            context={"history_digest": digest, "baseline": self.baseline, "count": count}))

    def _report(self, d: Discrepancy) -> None:
        key = (d.code, d.audit_id)
        if key in self.reported:
            return
        self.reported.add(key)
        if d.code == "FLAGSMITH_AUDIT_MISSED" and d.current:
            rec = {**d.current, "source": "reconcile"}
            self.ledger.append("flagsmith.audit", rec)
            self.recorder.audit_ids[d.audit_id] = rec
        severity = "warning" if d.code == "FLAGSMITH_AUDIT_MISSED" else "critical"
        self.recorder.raise_alert(Alert(d.code, severity, d.message, context={
            "audit_id": d.audit_id, "recorded": d.recorded, "current": d.current}))
