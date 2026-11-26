"""state_diff: what changed in what an environment served between two moments."""

import time

import pytest
from conftest import flag_webhook, signed
from fastapi.testclient import TestClient

from flagtrail.cli import main as cli
from flagtrail.incident import state_diff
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


def add_second_project(runtime):
    import copy

    from flagtrail.flagsmith.client import Environment

    runtime.fake.docs["other-key"] = copy.deepcopy(runtime.fake.docs["prod-key"])
    runtime.fake.envs.append(Environment(3, "Production", "other-key", 2, "Other Project"))
    runtime.recorder.snapshot_all()


def test_shared_environment_names_are_refused_not_mixed(runtime, incident):
    add_second_project(runtime)
    with pytest.raises(ValueError, match="several environments"):
        state_diff(runtime.ledger, "Production", incident)
    r = state_diff(runtime.ledger, "Explore Project/Production", incident)
    assert r["environment_id"] == "2" and r["reported"]
    assert state_diff(runtime.ledger, "Other Project/Production", incident) is None  # watched later
    assert state_diff(runtime.ledger, "2", incident)["environment_id"] == "2"


def test_overflowing_times_are_rejected_cleanly(runtime, incident):
    client = TestClient(create_app(runtime, start_watcher=False))
    for t in ("9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00"):
        with pytest.raises(ValueError):
            state_diff(runtime.ledger, "Production", t)
        assert client.get("/api/at", params={"environment": "Production", "time": t}).status_code == 422
        assert client.get("/api/diff", params={"environment": "Production", "from": t}).status_code == 422


def test_alerts_are_filtered_to_the_environment(runtime, incident):
    from flagtrail.alerts import Alert

    dev = next(e.seq for e in runtime.ledger.entries() if e.kind == "flagsmith.snapshot"
               and e.data["environment_id"] == 1)
    runtime.recorder.raise_alert(Alert("SILENT_CHANGE", "critical", "dev only", seq=dev))
    runtime.recorder.raise_alert(Alert("HIDDEN_WRITE", "critical", "prod rows",
                                       context={"groups": [{"environment_id": 2}]}))
    runtime.recorder.raise_alert(Alert("TRAIL_TAMPERED", "critical", "global"))
    titles = [a["title"] for a in state_diff(runtime.ledger, "Production", incident)["alerts"]]
    assert "dev only" not in titles and {"prod rows", "global"} <= set(titles)
    r = state_diff(runtime.ledger, "Production", incident)
    assert r["truncated"] is False
