"""Naming the API key behind a change Flagsmith's audit webhook leaves anonymous (Flagsmith#8261)."""

import json
from pathlib import Path

from conftest import signed

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "webhook_audit_log_created.json").read_text())


def _audit(author: bool, audit_id: int, system: bool = False) -> dict:
    body = json.loads(json.dumps(FIXTURE))
    body["data"]["id"] = audit_id
    body["data"]["is_system_event"] = system
    if not author:
        body["data"]["author"] = None
    return body


def _last_audit(rt) -> dict:
    return [e for e in rt.recorder.ledger.entries() if e.kind == "flagsmith.audit"][-1].data


def test_names_the_api_key_behind_an_anonymous_change(runtime):
    asked = []
    runtime.recorder.key_actor = lambda audit_id: asked.append(audit_id) or "API key ci-bot"
    runtime.recorder.ingest_webhook(*signed(_audit(author=False, audit_id=501)))
    assert _last_audit(runtime)["actor"] == "API key ci-bot"
    assert asked == [501]


def test_a_person_is_never_looked_up(runtime):
    runtime.recorder.key_actor = lambda audit_id: (_ for _ in ()).throw(AssertionError("asked"))
    runtime.recorder.ingest_webhook(*signed(_audit(author=True, audit_id=502)))
    assert _last_audit(runtime)["actor"] == "admin@example.com"


def test_system_events_and_failures_stay_unknown(runtime, caplog):
    runtime.recorder.key_actor = lambda audit_id: "API key ci-bot"
    runtime.recorder.ingest_webhook(*signed(_audit(author=False, audit_id=503, system=True)))
    assert _last_audit(runtime)["actor"] == "unknown"

    def boom(audit_id):
        raise PermissionError("permission denied for table api_keys_masterapikey")
    runtime.recorder.key_actor = boom
    for audit_id in (504, 505):  # the webhook is still recorded, and the warning is logged once
        assert runtime.recorder.ingest_webhook(*signed(_audit(author=False, audit_id=audit_id)))
        assert _last_audit(runtime)["actor"] == "unknown"
    assert sum("can't name API keys" in r.message for r in caplog.records) == 1


def test_no_database_means_no_lookup(runtime):
    assert runtime.recorder.key_actor is None  # the test runtime has no audit table
    runtime.recorder.ingest_webhook(*signed(_audit(author=False, audit_id=506)))
    assert _last_audit(runtime)["actor"] == "unknown"
