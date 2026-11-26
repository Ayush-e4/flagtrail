"""state_diff: what changed in what an environment served between two moments."""

import time

import pytest
from conftest import flag_webhook, signed
from fastapi.testclient import TestClient

from flagtrail.cli import main as cli
from flagtrail.queries import state_diff
from flagtrail.server.app import create_app


@pytest.fixture
def incident(runtime):
    runtime.recorder.snapshot_all()
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    time.sleep(0.01)
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", True))
    runtime.recorder.ingest_webhook(raw, sig)
    runtime.fake.toggle("prod-key", "checkout_v2")
    runtime.recorder.snapshot_all()
    return start


def test_diff_shows_served_changes_and_reports(runtime, incident):
    r = state_diff(runtime.ledger, "Production", incident)
    assert any(c["path"] == "flags.checkout_v2.enabled" for c in r["changes"])
    assert any("checkout_v2" in line for line in r["summary"])
    assert [x["feature"] for x in r["reported"]] == ["checkout_v2"]
    assert r["from"]["snapshot_seq"] < r["to"]["snapshot_seq"]


def test_diff_unchanged_environment_and_bad_input(runtime, incident):
    r = state_diff(runtime.ledger, "Development", incident)
    assert r["changes"] == [] and r["reported"] == []
    assert state_diff(runtime.ledger, "Production", "2000-01-01T00:00:00Z") is None
    with pytest.raises(ValueError):
        state_diff(runtime.ledger, "Production", "2999-01-01T00:00:00Z", "2998-01-01T00:00:00Z")


def test_diff_over_api_and_cli(runtime, incident, capsys, monkeypatch):
    client = TestClient(create_app(runtime, start_watcher=False))
    r = client.get("/api/diff", params={"environment": "Production", "from": incident})
    assert r.status_code == 200 and r.json()["changes"]
    assert client.get("/api/diff", params={"environment": "Production", "from": "nope"}).status_code == 422
    monkeypatch.setenv("FLAGTRAIL_DATA_DIR", str(runtime.config.data_dir))
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", runtime.config.trusted_keys[0])
    runtime.ledger.store.close()
    runtime._lock.close()
    assert cli(["diff", "Production", incident]) == 0
    out = capsys.readouterr().out
    assert "flags.checkout_v2.enabled" in out and "reported" in out
