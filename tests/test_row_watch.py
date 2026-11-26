"""Strict mode: writes to Flagsmith's flag tables that no audit record covers."""

import time

import pytest
from conftest import FakeAuditSource, now_iso

from flagtrail.config import Config
from flagtrail.flagsmith.reconcile import AuditRow
from flagtrail.flagsmith.rows import QUERY, Group
from flagtrail.recorder import ALERT
from flagtrail.row_watch import RowWatch

LATER = time.monotonic() + 3600
FS_PROD = Group("featurestate", 2, 1)
ENV_PROD = Group("environment", 2, 1)
RULES = Group("segmentrule", None, None)


class FakeRows:
    def __init__(self):
        self.prints = {FS_PROD: (6, "a"), ENV_PROD: (1, "b"), RULES: (2, "c")}

    def fingerprints(self):
        return dict(self.prints)

    def write(self, group):
        n, h = self.prints.get(group, (0, ""))
        self.prints[group] = (n, h + "'")


def codes(rt):
    return [e.data["code"] for e in rt.ledger.entries(kind=ALERT)]


@pytest.fixture
def watch(runtime):
    runtime.recorder.snapshot_all()  # learn the environments
    rows, audit = FakeRows(), FakeAuditSource([])
    w = RowWatch(rows, audit, runtime.recorder, grace=0)
    w.poll()  # baseline: never alerts
    return w, rows, audit, runtime


def test_unaudited_write_is_a_hidden_write(watch):
    w, rows, _, rt = watch
    rows.write(FS_PROD)  # UPDATE ...; UPDATE ... back again: values identical, xmin not
    w.poll()
    w.judge(LATER)
    assert codes(rt) == ["HIDDEN_WRITE"]
    [alert] = list(rt.ledger.entries(kind=ALERT))
    assert "Production" in alert.data["detail"] and "changed back" in alert.data["detail"]


def test_audited_write_is_fine(watch):
    w, rows, audit, rt = watch
    rows.write(FS_PROD)
    rows.write(ENV_PROD)  # Flagsmith touches the environment row on every change
    audit.rows.append(AuditRow(40, now_iso(), "Flag state updated for feature: x", "user #1", 2, 1,
                               "FEATURE_STATE", 5, 1))
    w.poll()
    w.judge(LATER)
    assert codes(rt) == []


def test_audit_record_in_another_environment_does_not_cover(watch):
    w, rows, audit, rt = watch
    rows.write(FS_PROD)
    audit.rows.append(AuditRow(41, now_iso(), "x", "user #1", 1, 1, "FEATURE_STATE", 5, 1))
    w.poll()
    w.judge(LATER)
    assert codes(rt) == ["HIDDEN_WRITE"]


def test_old_audit_record_does_not_cover_a_new_write(watch):
    w, rows, audit, rt = watch
    audit.rows.append(AuditRow(42, now_iso(-600), "x", "user #1", 2, 1, "FEATURE_STATE", 5, 1))
    rows.write(FS_PROD)
    w.poll()
    w.judge(LATER)
    assert codes(rt) == ["HIDDEN_WRITE"]


def test_new_and_deleted_rows_count_as_writes(watch):
    w, rows, _, rt = watch
    del rows.prints[RULES]
    rows.write(Group("featuresegment", 2, 1))
    w.poll()
    w.judge(LATER)
    [alert] = list(rt.ledger.entries(kind=ALERT))
    assert {g["table"] for g in alert.data["context"]["groups"]} == {"featuresegment", "segmentrule"}


def test_bulk_rewrite_is_one_warning(watch):
    w, rows, _, rt = watch
    w.bulk = 2
    for g in list(rows.prints):
        rows.write(g)
    w.poll()
    w.judge(LATER)
    assert codes(rt) == ["BULK_REWRITE"]


def test_judging_waits_for_the_audit_record(watch):
    w, rows, _, rt = watch
    w.grace = 60
    rows.write(FS_PROD)
    w.poll()
    w.judge()  # too early: the audit record may not exist yet
    assert codes(rt) == [] and len(w.pending) == 1


def test_audit_outage_keeps_pending_writes(watch):
    w, rows, _, _ = watch

    class Down:
        def rows_since(self, when):
            raise ConnectionError("down")

    w.audit = Down()
    rows.write(FS_PROD)
    w.poll()
    with pytest.raises(ConnectionError):
        w.judge(LATER)
    assert len(w.pending) == 1  # judged on the next round, never silently dropped


def test_row_watch_requires_database(tmp_path):
    from flagtrail.runtime import Runtime
    from flagtrail.trail_init import init_trail

    cfg = Config(data_dir=tmp_path / "d", key_file=tmp_path / "d" / "k", origin="t/rows",
                 anchor_dirs=[str(tmp_path / "a")], row_watch=True)
    cfg.trusted_keys = [init_trail(cfg, "t/rows").verifier.encode()]
    with pytest.raises(ValueError, match="DATABASE_URL"):
        Runtime.build(cfg)


def test_query_is_read_only_and_aggregated():
    q = QUERY.upper()
    assert q.count("SELECT") == 9 and "GROUP BY" in q
    assert not any(w in q for w in ("INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP"))
