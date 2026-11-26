"""Reconciliation against Flagsmith's audit table: every field, a sealed baseline."""

from conftest import FakeAuditSource, now_iso

from flagtrail.flagsmith.reconcile import AuditRow, compare
from flagtrail.recorder import ALERT


def codes(rt):
    return [e.data["code"] for e in rt.ledger.entries(kind=ALERT)]


def audit_row(i, log, *, env=2, kind="FEATURE_STATE", created=None, author=1):
    return AuditRow(i, created or now_iso(), log, f"user #{author}", env, 1, kind, 7, author)


def test_reconcile_compares_every_field():
    rec = {14: {"audit_id": 14, "log": "x", "created": "2026-11-26T01:00:00Z", "author_id": 1,
                "environment_id": 2, "object_type": "FEATURE_STATE", "object_id": 7}}
    same = AuditRow(14, "2026-11-26T01:00:00.000000Z", "x", "user #1", 2, 1, "FEATURE_STATE", 7, 1)
    assert compare(rec, [same], 0) == []  # same instant, different spelling
    moved = AuditRow(14, "2026-11-26T01:00:00Z", "x", "user #2", 2, 1, "FEATURE_STATE", 7, 2)
    [d] = compare(rec, [moved], 0)
    assert d.code == "FLAGSMITH_AUDIT_EDITED" and "author_id" in d.message


def test_baseline_then_missed_rows_recorded_without_any_webhook(runtime):
    source = FakeAuditSource([audit_row(1, "old one"), audit_row(2, "old two")])
    runtime.watcher.audit_source = source
    runtime.watcher.reconcile()
    assert [e.data["floor"] for e in runtime.ledger.entries(kind="flagsmith.audit_baseline")] == [3]
    source.rows.append(audit_row(4, "just now: its webhook may still be in flight"))
    runtime.watcher.reconcile()
    assert codes(runtime) == []
    source.rows.append(audit_row(3, "made while webhooks were off", created=now_iso(-120)))
    runtime.watcher.reconcile()
    assert codes(runtime) == ["FLAGSMITH_AUDIT_MISSED"]
    assert 3 in runtime.recorder.audit_ids


def test_rewrite_below_baseline_is_caught_by_deep_check(runtime):
    source = FakeAuditSource([audit_row(1, "old one"), audit_row(2, "old two")])
    runtime.watcher.audit_source = source
    runtime.watcher.reconcile()
    source.rows[0] = audit_row(1, "old one, reworded")
    runtime.watcher.reconciler.deep_check()
    runtime.watcher.reconciler.deep_check()  # once, not every cycle
    assert codes(runtime) == ["FLAGSMITH_AUDIT_HISTORY_CHANGED"]
    source.rows.insert(0, audit_row(0, "backfilled"))
    runtime.watcher.reconciler.deep_check()
    assert codes(runtime).count("FLAGSMITH_AUDIT_HISTORY_CHANGED") == 2


