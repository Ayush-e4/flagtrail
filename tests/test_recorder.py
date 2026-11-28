"""The recorder and watcher end to end, with a fake Flagsmith."""

import time

import pytest
from conftest import FakeAuditSource, flag_webhook, now_iso, signed

from flagtrail.flagsmith.webhooks import WebhookError
from flagtrail.recorder import ALERT, SNAPSHOT, Recorder


def kinds(rt):
    return [e.kind for e in rt.ledger.entries()]


def alerts(rt):
    return [e.data for e in rt.ledger.entries(kind=ALERT)]


def test_baseline_snapshots_then_no_duplicates(runtime):
    assert len(runtime.recorder.snapshot_all()) == 2
    assert runtime.recorder.snapshot_all() == []
    assert kinds(runtime) == [SNAPSHOT, SNAPSHOT]


def test_reported_change_is_explained(runtime):
    rec, fake = runtime.recorder, runtime.fake
    rec.snapshot_all()
    on = fake.toggle("prod-key", "checkout_v2")
    rec.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", on)))
    [snapshot] = rec.snapshot_all()
    assert snapshot.data["explained_by"] and snapshot.data["changes"][0]["path"] == "flags.checkout_v2.enabled"
    assert rec.flush_suspects(time.monotonic() + 60) == []


def test_silent_change_raises_alert(runtime):
    """A change in what users are served that Flagsmith never reported."""
    rec, fake = runtime.recorder, runtime.fake
    rec.snapshot_all()
    fake.toggle("prod-key", "checkout_v2")  # e.g. UPDATE features_featurestate ... in Postgres
    rec.snapshot_all()
    [alert] = rec.flush_suspects(time.monotonic() + 60)
    assert alert.data["code"] == "SILENT_CHANGE"
    assert "checkout_v2" in alert.data["detail"] and "Production" in alert.data["title"]


def test_webhook_for_other_flag_does_not_explain(runtime):
    rec, fake = runtime.recorder, runtime.fake
    rec.snapshot_all()
    fake.toggle("prod-key", "checkout_v2")
    rec.ingest_webhook(*signed(flag_webhook(2, "Production", "some_other_flag", True)))
    rec.snapshot_all()
    assert [a.data["code"] for a in rec.flush_suspects(time.monotonic() + 60)] == ["SILENT_CHANGE"]


def test_late_webhook_cancels_suspect(runtime):
    rec, fake = runtime.recorder, runtime.fake
    rec.grace = 60
    rec.snapshot_all()
    on = fake.toggle("prod-key", "checkout_v2")
    rec.snapshot_all()  # the poll beats the webhook
    rec.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", on)))
    assert rec.snapshot_all() == []  # the webhook wakes a snapshot: nothing new, so it explains the last
    assert rec.flush_suspects(time.monotonic() + 120) == []


def test_unsigned_webhook_rejected(runtime):
    body, _ = signed(flag_webhook(2, "Production", "x", True))
    with pytest.raises(WebhookError):
        runtime.recorder.ingest_webhook(body, "bad")
    assert runtime.ledger.size == 0


def test_restart_restores_state(runtime):
    runtime.recorder.snapshot_all()
    again = Recorder(runtime.ledger, runtime.fake, webhook_secret="x")
    assert set(again.states) == {1, 2}
    assert again.snapshot_all() == []


def test_watcher_seals_and_verifies(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.tick(force=True)  # verifies, then seals
    report = runtime.watcher.verify()
    assert report.ok and report.sealed_size == runtime.ledger.size
    assert list((runtime.config.data_dir.parent / "anchor").glob("*.checkpoint"))


def test_watcher_detects_own_tampering(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.tick(force=True)
    runtime.ledger.store.execute("UPDATE entries SET body = body || ' ' WHERE seq = 0")
    report = runtime.watcher.verify()
    assert not report.ok and 0 in report.tampered_seqs()


def test_watcher_refuses_to_seal_rewritten_history(runtime):
    from flagtrail.attacks import _read, _store
    from flagtrail.ledger.merkle import leaf_hash
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    body, data = _read(runtime.ledger.store, 0)  # rewrite entry 0 with fresh, valid hashes
    _store(runtime.ledger.store, 0, body["at"], body["kind"], {**data, "environment": "x"}, 2)
    runtime.ledger.tree = type(runtime.ledger.tree)(leaf_hash(r.body) for r in runtime.ledger.store.rows())
    runtime.ledger.append("x", {})
    assert runtime.watcher.seal() is None and runtime.watcher.sealing_blocked


def test_reconcile_deleted_flagsmith_audit_row(runtime):
    import json
    from pathlib import Path

    from flagtrail.flagsmith.reconcile import AuditRow
    body = json.loads((Path(__file__).parent / "fixtures" / "webhook_audit_log_created.json").read_text(encoding="utf-8"))
    body["data"]["created_date"] = now_iso()
    entry = runtime.recorder.ingest_webhook(*signed(body))
    audit_id = entry.data["audit_id"]
    runtime.watcher.audit_source = FakeAuditSource([])  # attacker deleted it from Postgres
    runtime.watcher.reconcile()  # first contact: baseline
    runtime.watcher.reconcile()
    runtime.watcher.reconcile()  # alerts once, not every cycle
    codes = [a["code"] for a in alerts(runtime)]
    assert codes == ["FLAGSMITH_AUDIT_DELETED"]
    runtime.watcher.audit_source.rows.append(
        AuditRow(audit_id + 1, now_iso(-120), "late", "u", 1, 1, "F", 1))
    runtime.watcher.reconcile()
    assert "FLAGSMITH_AUDIT_MISSED" in [a["code"] for a in alerts(runtime)]


def test_envless_version_event_does_not_hide_other_env_change(runtime):
    """Regression from the live run: v2 NEW_VERSION_PUBLISHED carries no environment."""
    import json
    from pathlib import Path
    rec, fake = runtime.recorder, runtime.fake
    rec.snapshot_all()
    body = json.loads((Path(__file__).parent / "fixtures" / "webhook_new_version_published.json").read_text(encoding="utf-8"))
    rec.ingest_webhook(*signed(body))  # legit publish of checkout_v2 (no env in payload)
    fake.toggle("dev-key", "checkout_v2")  # attacker edits Development directly
    rec.snapshot_all()
    assert [a.data["code"] for a in rec.flush_suspects(time.monotonic() + 60)] == ["SILENT_CHANGE"]


def test_segment_event_explains_only_segment_changes(runtime):
    from flagtrail.flagsmith.scope import covered as _covered
    seg = [{"path": "segments.beta_users.rules"}]
    flag = [{"path": "flags.checkout_v2.enabled"}]
    assert _covered(seg, {"@segments"}) and not _covered(flag, {"@segments"})
    assert _covered([{"path": "flags.x.segment_overrides.beta_users.enabled"}], {"@segments"})


def _hook(env_id, env, flag, on, who):
    body = flag_webhook(env_id, env, flag, on)
    body["data"]["changed_by"] = who
    return signed(body)


def test_a_second_late_report_still_names_who(runtime):
    """Flagsmith reports an API key's change twice: an audit record naming nobody, then
    a webhook naming the key. If the snapshot falls between them, the second is still
    linked to the change, so attribution names the key."""
    rec, fake = runtime.recorder, runtime.fake
    rec.snapshot_all()
    on = fake.toggle("prod-key", "checkout_v2")
    rec.ingest_webhook(*_hook(2, "Production", "checkout_v2", on, "unknown"))
    [snapshot] = rec.snapshot_all()  # the poll falls between the two reports
    second = rec.ingest_webhook(*_hook(2, "Production", "checkout_v2", on, "ci-bot"))
    assert rec.snapshot_all() == []
    [linked] = [e.data for e in rec.ledger.entries(kind="flagtrail.explained")]
    assert linked == {"environment_id": 2, "snapshot": snapshot.seq, "explained_by": [second.seq]}
    assert rec.flush_suspects(time.monotonic() + 60) == []


def test_a_late_report_never_vouches_for_a_silent_change(runtime):
    """A leftover report links only to changes it explains, never to a silent one."""
    rec, fake = runtime.recorder, runtime.fake
    rec.snapshot_all()
    on = fake.toggle("prod-key", "checkout_v2")
    rec.ingest_webhook(*_hook(2, "Production", "checkout_v2", on, "alice@example.com"))
    rec.snapshot_all()
    fake.toggle("prod-key", "new_search")  # silent, in the database
    rec.snapshot_all()
    rec.ingest_webhook(*_hook(2, "Production", "checkout_v2", not on, "mallory@example.com"))
    rec.snapshot_all()  # claims checkout_v2 went back: nothing it explains was observed
    assert [e.data for e in rec.ledger.entries(kind="flagtrail.explained")] == []
    assert [a.data["code"] for a in rec.flush_suspects(time.monotonic() + 60)] == ["SILENT_CHANGE"]
