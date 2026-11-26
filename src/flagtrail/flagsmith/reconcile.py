"""Reconcile Flagsmith's own audit table against what flagtrail recorded.

flagtrail keeps a sealed copy of every audit record Flagsmith ever sent, so it
can check Flagsmith's ``audit_auditlog`` table for records that were:

* deleted (someone covering their tracks),
* edited after the fact,
* never delivered by webhook (missed events get recorded now).

It needs a **read-only** Postgres role on the Flagsmith database. The SQL it
runs is a single SELECT and it never writes to Flagsmith.

    CREATE ROLE flagtrail_ro LOGIN PASSWORD '...';
    GRANT SELECT ON audit_auditlog TO flagtrail_ro;
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

QUERY = (
    "SELECT id, created_date, log, author_id, master_api_key_id, environment_id, "
    "project_id, related_object_type, related_object_id "
    "FROM audit_auditlog WHERE id >= %s ORDER BY id"
)


@dataclass(frozen=True)
class AuditRow:
    id: int
    created: str
    log: str
    actor: str
    environment_id: int | None
    project_id: int | None
    object_type: str | None
    object_id: int | None


@dataclass(frozen=True)
class Discrepancy:
    code: str  # FLAGSMITH_AUDIT_DELETED | FLAGSMITH_AUDIT_EDITED | FLAGSMITH_AUDIT_MISSED
    audit_id: int
    message: str
    recorded: dict[str, Any] | None = None
    current: dict[str, Any] | None = None


class PostgresAuditSource:
    """Reads Flagsmith's audit table. Requires the ``postgres`` extra (psycopg)."""

    def __init__(self, dsn: str) -> None:
        try:
            import psycopg  # noqa: F401
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("install flagtrail[postgres] to enable reconciliation") from exc
        self.dsn = dsn

    def rows_from(self, first_id: int) -> list[AuditRow]:
        import psycopg

        with psycopg.connect(self.dsn, autocommit=True) as conn:
            conn.read_only = True
            cur = conn.execute(QUERY, (first_id,))
            return [AuditRow(
                id=r[0], created=r[1].isoformat().replace("+00:00", "Z"), log=r[2],
                actor=f"user #{r[3]}" if r[3] else (f"API key {r[4]}" if r[4] else "unknown"),
                environment_id=r[5], project_id=r[6], object_type=r[7], object_id=r[8],
            ) for r in cur.fetchall()]


def compare(recorded: dict[int, dict[str, Any]], current: Iterable[AuditRow],
            first_id: int) -> list[Discrepancy]:
    """``recorded`` maps audit id -> the data flagtrail sealed for it."""
    out: list[Discrepancy] = []
    live = {r.id: r for r in current}
    for audit_id, rec in sorted(recorded.items()):
        if audit_id < first_id:
            continue
        row = live.get(audit_id)
        if row is None:
            out.append(Discrepancy(
                "FLAGSMITH_AUDIT_DELETED", audit_id,
                f"Flagsmith audit record #{audit_id} was deleted: \"{rec.get('log')}\"",
                recorded=rec))
        elif row.log != rec.get("log"):
            out.append(Discrepancy(
                "FLAGSMITH_AUDIT_EDITED", audit_id,
                f"Flagsmith audit record #{audit_id} was edited: "
                f"\"{rec.get('log')}\" is now \"{row.log}\"",
                recorded=rec, current={"log": row.log}))
    for audit_id, row in live.items():
        if audit_id not in recorded:
            out.append(Discrepancy(
                "FLAGSMITH_AUDIT_MISSED", audit_id,
                f"Flagsmith audit record #{audit_id} never arrived by webhook: \"{row.log}\"",
                current=row.__dict__))
    return out
