"""Phase 2 regressions: Flagsmith itself (or its database) is not trusted blindly."""

import copy
import time

from conftest import FakeAuditSource, flag_webhook, now_iso, signed
from fastapi.testclient import TestClient

from flagtrail.flagsmith import snapshot as snap
from flagtrail.flagsmith.reconcile import AuditRow
from flagtrail.reconciler import Corroborator
from flagtrail.recorder import ALERT, Recorder
from flagtrail.server.app import create_app

LATER = time.monotonic() + 3600


def codes(rt):
    return [e.data["code"] for e in rt.ledger.entries(kind=ALERT)]


def flip(rt, feature="checkout_v2", *, webhook=None):
    """Snapshot, flip ``feature`` in Production, optionally webhook, snapshot again."""
    rec = rt.recorder
    rec.snapshot_all()
    on = rt.fake.toggle("prod-key", feature)
    if webhook is not None:
        rec.ingest_webhook(*signed(webhook(on)))
    rec.snapshot_all()
    return rec.flush_suspects(LATER)


def audit_row(i, log, *, env=2, kind="FEATURE_STATE", created=None, author=1):
    return AuditRow(i, created or now_iso(), log, f"user #{author}", env, 1, kind, 7, author)


# -- replay ------------------------------------------------------------------


def test_duplicate_webhook_is_acknowledged_but_not_recorded(runtime):
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", True))
    client = TestClient(create_app(runtime, start_watcher=False))
    first = client.post("/webhooks/flagsmith", content=raw, headers={"X-Flagsmith-Signature": sig})
    size = runtime.ledger.size
    again = client.post("/webhooks/flagsmith", content=raw, headers={"X-Flagsmith-Signature": sig})
    assert first.status_code == again.status_code == 202
    assert again.json() == {"duplicate": True} and runtime.ledger.size == size


def test_duplicate_detection_survives_restart(runtime):
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", True))
    assert runtime.recorder.ingest_webhook(raw, sig) is not None
    fresh = Recorder(runtime.ledger, None, webhook_secret=runtime.recorder.webhook_secret)
    assert fresh.ingest_webhook(raw, sig) is None


def test_replayed_old_webhook_explains_nothing(runtime):
    def old(on):
        body = flag_webhook(2, "Production", "checkout_v2", on)
        body["data"]["timestamp"] = now_iso(-3600)
        return body

    alerts = flip(runtime, webhook=old)
    assert [a.data["code"] for a in alerts] == ["SILENT_CHANGE"]
    assert "STALE_WEBHOOK" in codes(runtime)


def test_future_dated_webhook_explains_nothing(runtime):
    def future(on):
        body = flag_webhook(2, "Production", "checkout_v2", on)
        body["data"]["timestamp"] = now_iso(+3600)
        return body

    assert [a.data["code"] for a in flip(runtime, webhook=future)] == ["SILENT_CHANGE"]


# -- scope -------------------------------------------------------------------


def _audit_event(log, kind=None):
    return lambda on: {"event_type": "AUDIT_LOG_CREATED", "data": {
        "id": 900, "created_date": now_iso(), "log": log, "author": {"id": 1},
        "environment": {"id": 2, "name": "Production"}, "project": {"id": 1, "name": "Explore Project"},
        "related_object_type": kind, "related_object_id": 1}}


def test_vague_audit_event_is_not_a_wildcard(runtime):
    alerts = flip(runtime, webhook=_audit_event("Something happened"))
    assert [a.data["code"] for a in alerts] == ["SILENT_CHANGE"]


def test_environment_event_explains_settings_only(runtime):
    alerts = flip(runtime, webhook=_audit_event("Environment updated: Production", "ENVIRONMENT"))
    assert [a.data["code"] for a in alerts] == ["SILENT_CHANGE"]
    from flagtrail.flagsmith.scope import SETTINGS, covered
    assert covered([{"path": "settings.hide_disabled_flags"}], {SETTINGS})


def test_segment_priority_change_is_captured(runtime):
    doc = copy.deepcopy(runtime.fake.docs["prod-key"])
    seg = doc["project"]["segments"][0]
    fs = copy.deepcopy(doc["feature_states"][0])
    seg["feature_states"] = [{**fs, "feature_segment": {"priority": 0}}]
    before = snap.normalize(doc)
    seg["feature_states"][0]["feature_segment"]["priority"] = 1
    changes = snap.diff(before, snap.normalize(doc))
    assert [c["path"] for c in changes] == [
        f"flags.{fs['feature']['name']}.segment_overrides.{seg['name']}.priority"]


# -- corroboration -----------------------------------------------------------


def test_forged_webhook_without_audit_record_is_uncorroborated(runtime):
    runtime.recorder.corroborator = Corroborator(FakeAuditSource([]))
    alerts = flip(runtime, webhook=lambda on: flag_webhook(2, "Production", "checkout_v2", on))
    assert [a.data["code"] for a in alerts] == ["UNCORROBORATED_CHANGE"]


def test_genuine_change_is_corroborated(runtime):
    rows = [audit_row(20, "Flag state updated for feature: checkout_v2")]
    runtime.recorder.corroborator = Corroborator(FakeAuditSource(rows))
    assert flip(runtime, webhook=lambda on: flag_webhook(2, "Production", "checkout_v2", on)) == []


def test_audit_record_in_another_environment_does_not_corroborate(runtime):
    rows = [audit_row(20, "Flag state updated for feature: checkout_v2", env=1)]
    runtime.recorder.corroborator = Corroborator(FakeAuditSource(rows))
    alerts = flip(runtime, webhook=lambda on: flag_webhook(2, "Production", "checkout_v2", on))
    assert [a.data["code"] for a in alerts] == ["UNCORROBORATED_CHANGE"]


def test_corroboration_outage_retries_instead_of_guessing(runtime):
    class Down:
        def rows_since(self, when):
            raise ConnectionError("database unreachable")

    runtime.recorder.corroborator = Corroborator(Down())
    assert flip(runtime, webhook=lambda on: flag_webhook(2, "Production", "checkout_v2", on)) == []
    assert len(runtime.recorder.claims) == 1  # still pending, not silently accepted


def test_one_audit_record_backs_only_one_change(runtime):
    """Live regression: a genuine audit record must not also vouch for a forged webhook."""
    rows = [audit_row(20, "Flag state updated for feature: checkout_v2")]
    runtime.recorder.corroborator = Corroborator(FakeAuditSource(rows))
    hook = lambda on: flag_webhook(2, "Production", "checkout_v2", on)  # noqa: E731
    assert flip(runtime, webhook=hook) == []  # genuine change uses record 20
    alerts = flip(runtime, webhook=hook)  # forged follow-up finds no unused record
    assert [a.data["code"] for a in alerts] == ["UNCORROBORATED_CHANGE"]


def test_webhook_cannot_explain_the_opposite_change(runtime):
    """A forged "True -> False" webhook must not explain a flag that went false -> true."""
    rec = runtime.recorder
    rec.snapshot_all()
    on = runtime.fake.toggle("prod-key", "checkout_v2")
    rec.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", not on)))
    rec.snapshot_all()
    assert [a.data["code"] for a in rec.flush_suspects(LATER)] == ["SILENT_CHANGE"]


def test_report_goes_to_the_change_it_triggered_not_an_older_one(runtime):
    """Live regression: an unaudited change, then a genuine one. The genuine change's
    webhooks must explain the genuine change, leaving the unaudited one flagged."""
    rows = [audit_row(30, "Flag state updated for feature: checkout_v2")]
    runtime.recorder.corroborator = Corroborator(FakeAuditSource(rows))
    rec, fake = runtime.recorder, runtime.fake
    rec.grace = 60
    rec.snapshot_all()
    fake.toggle("prod-key", "checkout_v2")  # change Flagsmith never audited
    [unaudited] = rec.snapshot_all()
    on = fake.toggle("prod-key", "checkout_v2")  # genuine change...
    rec.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", on)))  # ...and its webhook
    [genuine] = rec.snapshot_all()
    assert genuine.data["explained_by"]
    alerts = rec.flush_suspects(LATER)
    assert [(a.data["code"], a.data["about"]) for a in alerts] == [("SILENT_CHANGE", unaudited.seq)]


def test_one_webhook_pair_explains_only_the_newest_matching_change(runtime):
    """Live regression: SQL edit, unaudited change, then a genuine audited change whose
    webhooks arrive after its snapshot. Only the genuine change may be explained."""
    rows = [audit_row(30, "Flag state updated for feature: checkout_v2")]
    runtime.recorder.corroborator = Corroborator(FakeAuditSource(rows))
    rec, fake = runtime.recorder, runtime.fake
    rec.grace = 60
    rec.snapshot_all()
    [sql] = (fake.toggle("prod-key", "checkout_v2"), rec.snapshot_all())[1]
    [unaudited] = (fake.toggle("prod-key", "checkout_v2"), rec.snapshot_all())[1]
    on = fake.toggle("prod-key", "checkout_v2")
    [genuine] = rec.snapshot_all()  # the poll beats the webhooks
    rec.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", on)))
    assert rec.snapshot_all() == []
    got = sorted((a.data["about"], a.data["code"]) for a in rec.flush_suspects(LATER))
    assert got == [(sql.seq, "SILENT_CHANGE"), (unaudited.seq, "SILENT_CHANGE")]
    assert genuine.seq not in [a for a, _ in got]


def _experiment_starts(rt, seg_name, exp_id=7):
    """Flagsmith adds the experiment's rollout segment to the project (every environment)."""
    rec = rt.recorder
    rec.snapshot_all()
    for doc in rt.fake.docs.values():
        doc.setdefault("project", {}).setdefault("segments", []).append(
            {"name": seg_name, "rules": [{"type": "ALL", "rules": [], "conditions": [
                {"operator": "PERCENTAGE_SPLIT", "property_": "$.identity.key", "value": "100.0"}]}]})
    event = _audit_event("Experiment 'Green' running for environment Production", "EXPERIMENT")(True)
    event["data"]["related_object_id"] = exp_id
    rec.ingest_webhook(*signed(event))
    rec.snapshot_all()
    return [a.data["code"] for a in rec.flush_suspects(LATER)]


def test_experiment_event_explains_its_rollout_segment_in_every_environment(runtime):
    assert _experiment_starts(runtime, "experiment-7-rollout") == []


def test_experiment_event_explains_nothing_else(runtime):
    assert _experiment_starts(runtime, "experiment-8-rollout") == ["SILENT_CHANGE"] * 2
    from flagtrail.flagsmith.scope import covered
    assert not covered([{"path": "flags.checkout_v2.enabled"}], {"@experiment:7"})
    assert not covered([{"path": "segments.beta_users"}], {"@experiment:7"})


def test_a_new_segment_is_corroborated_in_every_environment(runtime):
    """Live regression: a segment belongs to the project, so creating one changes every
    environment's state, and Flagsmith writes one audit record (no environment) for it.
    That record must back the change in each environment, not only the first."""
    rows = [audit_row(40, "New Segment created: vip", env=None, kind="SEGMENT")]
    runtime.recorder.corroborator = Corroborator(FakeAuditSource(rows))
    rec = runtime.recorder
    rec.snapshot_all()
    for key in ("dev-key", "prod-key"):
        runtime.fake.docs[key]["project"]["segments"].append(
            {"id": 77, "name": "vip", "rules": [], "feature_states": []})
    hook = _audit_event("New Segment created: vip", "SEGMENT")(True)
    hook["data"]["environment"] = None
    rec.ingest_webhook(*signed(hook))
    changed = rec.snapshot_all()
    assert len(changed) == 2  # both environments saw it
    assert [a.data["code"] for a in rec.flush_suspects(LATER)] == []
    # but it still backs only one change per environment: a forged repeat doesn't pass
    runtime.fake.docs["prod-key"]["project"]["segments"][-1]["rules"] = [
        {"type": "ALL", "rules": [], "conditions": []}]
    rec.ingest_webhook(*signed({**hook, "data": {**hook["data"], "id": 901}}))
    rec.snapshot_all()
    assert [a.data["code"] for a in rec.flush_suspects(LATER)] == ["UNCORROBORATED_CHANGE"]
