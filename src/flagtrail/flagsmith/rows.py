"""Row-version fingerprints of the Flagsmith tables that decide what SDKs are served.

Postgres stamps every committed write with a new transaction id (``xmin``) on
the row it writes. The id stays even if the value is set straight back, and
VACUUM doesn't change it. So fingerprinting ``id:xmin`` per table and
environment shows *that* a row was written, even a change undone within a
second. Snapshots of served state can never see that.

Read-only, one query, aggregated per (table, environment), so the result stays
small however many identity overrides exist. The role needs SELECT on the
tables below (see docs).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_ENV = "LEFT JOIN environments_environment e ON e.id = {env}"
_GROUPS = [
    # (name, FROM clause, environment column, project column)
    ("featurestate", "features_featurestate t", "t.environment_id", "e.project_id"),
    ("featurestatevalue", "features_featurestatevalue t JOIN features_featurestate fs "
     "ON fs.id = t.feature_state_id", "fs.environment_id", "e.project_id"),
    ("featuresegment", "features_featuresegment t", "t.environment_id", "e.project_id"),
    ("multivariatevalue", "multivariate_multivariatefeaturestatevalue t JOIN "
     "features_featurestate fs ON fs.id = t.feature_state_id", "fs.environment_id", "e.project_id"),
    ("environment", "environments_environment t", "t.id", "t.project_id"),
    ("feature", "features_feature t", "NULL::int", "t.project_id"),
    ("segment", "segments_segment t", "NULL::int", "t.project_id"),
    ("segmentrule", "segments_segmentrule t", "NULL::int", "NULL::int"),
    ("condition", "segments_condition t", "NULL::int", "NULL::int"),
]


def _query() -> str:
    parts = []
    for name, src, env, project in _GROUPS:
        join = "" if name == "environment" else " " + _ENV.format(env=env)
        # Every piece is a module constant above; nothing comes from input.
        parts.append(
            f"SELECT '{name}', {env}, {project}, count(*), "  # noqa: S608
            f"md5(string_agg(t.id::text || ':' || t.xmin::text, ',' ORDER BY t.id)) "
            f"FROM {src}{join} GROUP BY 2, 3")
    return "\nUNION ALL\n".join(parts)


QUERY = _query()  # built only from the constants above


@dataclass(frozen=True)
class Group:
    table: str
    environment_id: int | None
    project_id: int | None


class PostgresRowSource:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def fingerprints(self) -> dict[Group, tuple[int, str]]:
        import psycopg

        with psycopg.connect(self.dsn, autocommit=True, connect_timeout=10) as conn:
            conn.read_only = True
            rows: list[tuple[Any, ...]] = conn.execute(QUERY).fetchall()
        return {Group(r[0], r[1], r[2]): (int(r[3]), str(r[4])) for r in rows}
