"""Experiments are recorded with the flags they test, and quiet edits to them alert."""

import time

import pytest
from conftest import now_iso, signed

from flagtrail.flagsmith.experiments import normalize

LATER = time.monotonic() + 3600


def _experiment(**kw):
    return {"id": 7, "name": "Green button", "hypothesis": "Green raises purchases",
            "status": "running", "feature": {"id": 4, "name": "checkout_v2"},
            "metrics": [{"id": 1, "metric": 3, "metric_name": "purchase", "aggregation": "occurrence",
                         "direction": "up", "expected_direction": "increase"}],
            "created_at": "2026-11-26T10:00:00Z", "updated_at": "2026-11-26T10:00:00Z",
            "started_at": "2026-11-26T10:00:01Z", "ended_at": None, **kw}


METRIC = {"id": 3, "name": "purchase", "description": "", "aggregation": "occurrence",
          "direction": "up", "definition": {"version": 1, "event": "purchase"}}


@pytest.fixture
def running(runtime):
    runtime.fake.exps["prod-key"] = [_experiment()]
    runtime.fake.metric_defs["prod-key"] = [dict(METRIC)]
    runtime.recorder.snapshot_all()
    return runtime


def _audit(kind, oid, log="Experiment 'Green button' updated for environment Production"):
    return {"event_type": "AUDIT_LOG_CREATED", "data": {
        "id": 900 + oid, "created_date": now_iso(), "log": log, "author": {"id": 1},
        "environment": {"id": 2, "name": "Production"}, "project": {"id": 1, "name": "Explore Project"},
        "related_object_type": kind, "related_object_id": oid}}


def _edit(rt, change, webhook=None):
    change(rt.fake.exps["prod-key"][0], rt.fake.metric_defs["prod-key"][0])
    if webhook:
        rt.recorder.ingest_webhook(*signed(webhook))
    rt.recorder.snapshot_all()
    return [a.data["code"] for a in rt.recorder.flush_suspects(LATER)]


def test_the_plan_is_part_of_the_snapshot(running):
    data = running.ledger.get(running.ledger.size - 1).data
    exp = data["state"]["experiments"]["7"]
    assert exp["hypothesis"] == "Green raises purchases" and exp["flag"] == "checkout_v2"
    assert exp["metrics"]["3"]["expected_direction"] == "increase"
    assert exp["metrics"]["3"]["definition"] == {"version": 1, "event": "purchase"}


def test_a_reported_edit_is_explained(running):
    assert _edit(running, lambda e, m: e.update(hypothesis="Green changes nothing"),
                 _audit("EXPERIMENT", 7)) == []


def test_a_quiet_edit_of_the_plan_alerts(running):
    assert _edit(running, lambda e, m: e.update(hypothesis="Green changes nothing")) == ["SILENT_CHANGE"]


def test_an_edit_reported_for_another_experiment_alerts(running):
    assert _edit(running, lambda e, m: e["metrics"].clear(), _audit("EXPERIMENT", 8)) == ["SILENT_CHANGE"]


def test_metric_definitions_are_covered_by_their_own_audit_record(running):
    swap = lambda e, m: m.update(definition={"version": 1, "event": "add_to_cart"})  # noqa: E731
    assert _edit(running, swap, _audit("METRIC", 3, "Metric 'purchase' updated")) == []
    swap2 = lambda e, m: m.update(definition={"version": 1, "event": "page_view"})  # noqa: E731
    assert _edit(running, swap2, _audit("METRIC", 4, "Metric 'other' updated")) == ["SILENT_CHANGE"]


def test_bookkeeping_fields_are_not_changes(running):
    size = running.ledger.size
    assert _edit(running, lambda e, m: e.update(updated_at="2026-11-27T00:00:00Z")) == []
    assert running.ledger.size == size


def test_switching_experimentation_on_is_a_baseline_not_an_alert(runtime):
    runtime.recorder.snapshot_all()
    runtime.fake.exps["prod-key"] = [_experiment()]
    runtime.recorder.snapshot_all()
    assert runtime.recorder.flush_suspects(LATER) == []
    assert "7" in runtime.ledger.get(runtime.ledger.size - 1).data["state"]["experiments"]


def test_normalize_ignores_malformed_items():
    assert normalize([{"id": "x"}, {"id": True}, "junk"], []) == {}  # type: ignore[list-item]


def _rows(oid, env=2):
    from flagtrail.flagsmith.reconcile import AuditRow
    return [AuditRow(50, now_iso(), "Experiment 'Green button' updated for environment Production",
                     "user #1", env, 1, "EXPERIMENT", oid, 1)]


@pytest.mark.parametrize("rows, expected", [
    (lambda: _rows(7), []),                                  # Flagsmith's audit table agrees
    (lambda: [], ["UNCORROBORATED_CHANGE"]),                 # a signed webhook, but no record
    (lambda: _rows(8), ["UNCORROBORATED_CHANGE"]),           # a record of another experiment
])
def test_a_reported_plan_edit_must_be_in_flagsmiths_audit_table(running, rows, expected):
    from conftest import FakeAuditSource

    from flagtrail.reconciler import Corroborator
    running.recorder.corroborator = Corroborator(FakeAuditSource(rows()))
    assert _edit(running, lambda e, m: e.update(hypothesis="Green changes nothing"),
                 _audit("EXPERIMENT", 7)) == expected
