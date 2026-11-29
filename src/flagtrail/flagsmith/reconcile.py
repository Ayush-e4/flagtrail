"""Reconcile Flagsmith's own audit table against what flagtrail recorded.

flagtrail keeps a sealed copy of every audit record it has seen, so it can
check Flagsmith's ``audit_auditlog`` table for records that were:

* deleted (someone covering their tracks),
* edited after the fact (any field: text, time, author, environment, object),
* never delivered by webhook (missed events get recorded now),
* inserted or changed *below* the baseline taken when flagtrail started.

It needs a **read-only** Postgres role on the Flagsmith database. It only
ever runs SELECTs and never writes to Flagsmith.

    CREATE ROLE flagtrail_ro LOGIN PASSWORD '...';
    GRANT SELECT ON audit_auditlog TO flagtrail_ro;
    -- optional: name the API key behind a change (two columns only, never the hashed key)
    GRANT SELECT (id, name) ON api_keys_masterapikey TO flagtrail_ro;
    -- strict mode (FLAGTRAIL_ROW_WATCH=1) also reads row versions of the flag tables:
    GRANT SELECT ON features_featurestate, features_featurestatevalue,
        features_featuresegment, multivariate_multivariatefeaturestatevalue,
        environments_environment, features_feature, segments_segment,
        segments_segmentrule, segments_condition TO flagtrail_ro;
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from ..ledger.canonical import canonicalize

COLUMNS = ("id, created_date, log, author_id, master_api_key_id, environment_id, "
           "project_id, related_object_type, related_object_id")
# Fields compared between the sealed copy and the live row. ``actor`` is left
# out: webhooks name users by email, the table by id; ``author_id`` covers it.
# Every query is fixed here; callers only pick one by name and pass parameters.
_QUERIES = {name: f"SELECT {COLUMNS} FROM audit_auditlog WHERE {where} ORDER BY id"  # noqa: S608
            for name, where in (("from", "id >= %s"), ("below", "id < %s"),
                                ("since", "created_date >= %s"))}
COMPARED = ("created", "log", "author_id", "environment_id", "project_id",
            "object_type", "object_id")
# Flagsmith's audit webhook leaves the author empty for a change made with an API key
# (Flagsmith#8261), though the row knows the key. Reads the key's name, never its hash.
_KEY_NAME = ("SELECT k.name FROM audit_auditlog a JOIN api_keys_masterapikey k "
             "ON k.id = a.master_api_key_id WHERE a.id = %s AND a.author_id IS NULL")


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
    author_id: int | None = None

    def record(self) -> dict[str, Any]:
        d = asdict(self)
        d["audit_id"] = d.pop("id")
        return d


@dataclass(frozen=True)
class Discrepancy:
    code: str  # FLAGSMITH_AUDIT_DELETED | FLAGSMITH_AUDIT_EDITED | FLAGSMITH_AUDIT_MISSED
    audit_id: int
    message: str
    recorded: dict[str, Any] | None = None
    current: dict[str, Any] | None = None


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _row(r: tuple[Any, ...]) -> AuditRow:
    actor = f"user #{r[3]}" if r[3] else (f"API key {r[4]}" if r[4] else "unknown")
    return AuditRow(id=r[0], created=_iso(r[1]), log=r[2], actor=actor, environment_id=r[5],
                    project_id=r[6], object_type=r[7], object_id=r[8], author_id=r[3])


class PostgresAuditSource:
    """Reads Flagsmith's audit table. Requires the ``postgres`` extra (psycopg)."""

    def __init__(self, dsn: str) -> None:
        try:
            import psycopg  # noqa: F401
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("install flagtrail[postgres] to enable reconciliation") from exc
        self.dsn = dsn

    def _select(self, query: str, args: tuple[Any, ...]) -> list[AuditRow]:
        import psycopg

        with psycopg.connect(self.dsn, autocommit=True, connect_timeout=10) as conn:
            conn.read_only = True
            cur = conn.execute(_QUERIES[query], args)
            return [_row(r) for r in cur.fetchall()]

    def rows_from(self, first_id: int) -> list[AuditRow]:
        return self._select("from", (first_id,))

    def rows_below(self, floor: int) -> list[AuditRow]:
        return self._select("below", (floor,))

    def rows_since(self, when: datetime) -> list[AuditRow]:
        return self._select("since", (when,))

    def key_actor(self, audit_id: int) -> str | None:
        """"API key NAME" for an audit record made with an organisation API key, else None.
        Needs ``GRANT SELECT (id, name) ON api_keys_masterapikey``; callers treat any
        error as "no name"."""
        import psycopg

        with psycopg.connect(self.dsn, autocommit=True, connect_timeout=3) as conn:
            conn.read_only = True
            row = conn.execute(_KEY_NAME, (audit_id,)).fetchone()
        return f"API key {row[0]}" if row and row[0] else None


def history_digest(rows: Iterable[AuditRow]) -> tuple[int, str]:
    """(count, sha256) over every field of every row: any change shows."""
    h, n = hashlib.sha256(), 0
    for r in sorted(rows, key=lambda r: r.id):
        h.update(canonicalize(r.record()) + b"\n")
        n += 1
    return n, h.hexdigest()


def _same(field: str, a: Any, b: Any) -> bool:
    if field == "created" and isinstance(a, str) and isinstance(b, str):
        try:
            return datetime.fromisoformat(a.replace("Z", "+00:00")) == \
                datetime.fromisoformat(b.replace("Z", "+00:00"))
        except ValueError:
            return a == b
    return bool(a == b)


def edits(rec: dict[str, Any], row: AuditRow) -> dict[str, tuple[Any, Any]]:
    """Fields that differ, only where the sealed copy recorded the field."""
    live = row.record()
    return {f: (rec[f], live[f]) for f in COMPARED
            if rec.get(f) is not None and not _same(f, rec[f], live[f])}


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
                f"Flagsmith audit record #{audit_id} was deleted: {rec.get('log')!r}",
                recorded=rec))
            continue
        changed = edits(rec, row)
        if changed:
            what = ", ".join(f"{f} {a!r} is now {b!r}" for f, (a, b) in changed.items())
            out.append(Discrepancy("FLAGSMITH_AUDIT_EDITED", audit_id,
                                   f"Flagsmith audit record #{audit_id} was edited: {what}",
                                   recorded=rec, current=row.record()))
    for audit_id, row in live.items():
        if audit_id not in recorded:
            out.append(Discrepancy(
                "FLAGSMITH_AUDIT_MISSED", audit_id,
                f"Flagsmith audit record #{audit_id} never arrived by webhook: {row.log!r}",
                current=row.record()))
    return out
