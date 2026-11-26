"""Optional strict mode: catch writes to Flagsmith's flag tables that Flagsmith never audited.

Snapshots see what is served at each poll, so a value changed and changed back
between two polls is invisible to them. Row versions are not: every committed
write leaves a new ``xmin``. A write is fine when Flagsmith's audit table has
a record for that environment (or its project) around the same time. A write
with no such record is a ``HIDDEN_WRITE``: direct SQL, a script, or a
flip-and-revert.

Enable with ``FLAGTRAIL_ROW_WATCH=1``. It needs the same read-only database
connection as reconciliation, plus SELECT on the flag tables.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .alerts import Alert
from .flagsmith.rows import Group

log = logging.getLogger("flagtrail.rows")


@dataclass
class Pending:
    start: float  # wall time of the previous poll: the write happened after this
    end: float    # wall time of the poll that saw it
    deadline: float
    groups: list[Group] = field(default_factory=list)


class RowWatch:
    def __init__(self, rows: Any, audit: Any, recorder: Any, *, grace: float = 20.0,
                 slack: float = 30.0, bulk: int = 50) -> None:
        self.rows = rows          # PostgresRowSource
        self.audit = audit        # PostgresAuditSource (for rows_since)
        self.recorder = recorder
        self.grace = grace        # time for Flagsmith's audit record to appear
        self.slack = slack        # clock skew between flagtrail and Flagsmith
        self.bulk = bulk          # more changed groups than this: a restore or migration
        self.last: dict[Group, tuple[int, str]] | None = None
        self.last_at = 0.0
        self.pending: list[Pending] = []

    def poll(self) -> None:
        current, now = self.rows.fingerprints(), time.time()
        previous, since = self.last, self.last_at
        self.last, self.last_at = current, now
        if previous is None:
            log.info("row watch started on %d table groups", len(current))
            return
        changed = sorted((g for g in set(current) | set(previous)
                          if current.get(g) != previous.get(g)),
                         key=lambda g: (g.table, g.environment_id or 0))
        if not changed:
            return
        if len(changed) > self.bulk:
            self.recorder.raise_alert(Alert(
                "BULK_REWRITE", "warning", "Most of Flagsmith's flag tables were rewritten at once",
                f"{len(changed)} table groups changed in one poll. That looks like a restore, "
                "VACUUM FULL, migration or upgrade. Snapshots still check what is served."))
            return
        self.pending.append(Pending(since, now, time.monotonic() + self.grace, changed))

    def judge(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        due = [p for p in self.pending if p.deadline <= now]
        if not due:
            return
        start = datetime.fromtimestamp(min(p.start for p in due) - self.slack, timezone.utc)
        records = self.audit.rows_since(start)  # if this fails, nothing is judged or dropped
        self.pending = [p for p in self.pending if p.deadline > now]
        for p in due:
            lo, hi = p.start - self.slack, p.end + self.grace + self.slack
            window = [r for r in records if lo <= _ts(r.created) <= hi]
            hidden = [g for g in p.groups if not any(_covers(r, g) for r in window)]
            if hidden:
                self._alert(p, hidden)

    def _alert(self, p: Pending, hidden: list[Group]) -> None:
        envs = self.recorder.environments
        def where(g: Group) -> str:
            env = envs.get(g.environment_id) if g.environment_id is not None else None
            return f"{g.table} in {env.project_name} / {env.name}" if env else (
                f"{g.table} (environment {g.environment_id})" if g.environment_id is not None
                else f"{g.table} (project-wide)")
        spots = ", ".join(where(g) for g in hidden[:6])
        when = f"{_iso(p.start)} and {_iso(p.end)}"
        self.recorder.raise_alert(Alert(
            "HIDDEN_WRITE", "critical", "Flagsmith data was written without an audit record",
            f"Rows were written between {when} ({spots}) and Flagsmith has no audit record "
            "for them. If the served flags look unchanged, a value was changed and changed back.",
            context={"from": _iso(p.start), "to": _iso(p.end),
                     "groups": [g.__dict__ for g in hidden[:50]]}))


def _covers(record: Any, g: Group) -> bool:
    if g.environment_id is not None:
        return record.environment_id == g.environment_id or (
            record.environment_id is None and record.project_id == g.project_id)
    if g.project_id is not None:
        return bool(record.project_id == g.project_id)
    return True  # segment rules and conditions: any audit record in the window


def _ts(value: str) -> float:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%H:%M:%S UTC")
