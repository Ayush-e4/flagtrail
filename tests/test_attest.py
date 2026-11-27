"""Attestations: a flag's complete served history, proven without revealing the rest."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from flagtrail.attest import attestation, verify_attestation
from flagtrail.cli import main as cli
from flagtrail.ledger import ProofError
from flagtrail.server.app import create_app


@pytest.fixture
def window(runtime):
    """Production: checkout_v2 on, then off, then on again; Development changes meanwhile.
    A customer-specific identity override exists the whole time."""
    runtime.fake.docs["prod-key"]["identity_overrides"] = [{"identifier": "alice@example.com",
        "identity_features": [{"feature": {"name": "checkout_v2"}, "enabled": False}]}]
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    time.sleep(0.01)
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    for key, feature in [("prod-key", "checkout_v2"), ("dev-key", "new_search"),
                         ("prod-key", "new_search"), ("prod-key", "checkout_v2")]:
        runtime.fake.toggle(key, feature)
        runtime.recorder.snapshot_all()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    return start, runtime.verifiers


def test_timeline_is_complete_and_private(runtime, window):
    start, keys = window
    bundle = json.loads(json.dumps(attestation(runtime.ledger, "Production", "checkout_v2", start)))
    text = json.dumps(bundle)
    for secret in ("alice", "Black Friday", "new_search", "Development", "banner_text"):
        assert secret not in text, secret
    r = verify_attestation(bundle, *keys)
    assert r["complete"], r["problems"]
    assert [p["state"]["enabled"] for p in r["timeline"]] == [True, False, True]
    assert r["environment"]["name"] == "Production" and r["covers"]["log_end"]
    assert all(p["withheld"] == ["identity_overrides"] for p in r["timeline"])
    assert r["alerts_in_period"] >= 2  # the toggles were silent changes; contents stay hidden


def test_overrides_only_when_asked(runtime, window):
    start, keys = window
    bundle = attestation(runtime.ledger, "Production", "checkout_v2", start, identities=True)
    r = verify_attestation(bundle, *keys)
    assert "alice@example.com" in r["timeline"][0]["state"]["identity_overrides"]
    assert r["timeline"][0]["withheld"] == []


def _resign(bundle):
    return json.loads(json.dumps(bundle))


@pytest.mark.parametrize("attack, match", [
    (lambda b: b["entries"].pop(2), "consecutive"),
    (lambda b: b["entries"].pop(0), "start at a snapshot|another environment|starts after"),
    (lambda b: b.update(environment_id=1), "another environment"),
    (lambda b: b.update(flag="new_search"), "does not disclose"),
    (lambda b: b["entries"][1].update(disclosures=[]), "does not disclose"),
    (lambda b: b["entries"][1].update(entry=b["entries"][2]["entry"]), "index|match"),
    (lambda b: b.update(tree_size=b["tree_size"] + 1), "index|match"),
    (lambda b: b.update(entries=[]), "1 to"),
])
def test_tampering_or_withholding_is_caught(runtime, window, attack, match):
    start, keys = window
    bundle = _resign(attestation(runtime.ledger, "Production", "checkout_v2", start))
    attack(bundle)
    try:
        r = verify_attestation(bundle, *keys)
    except ProofError as exc:
        assert __import__("re").search(match, str(exc)), exc
        return
    assert not r["complete"] and any(__import__("re").search(match, p) for p in r["problems"])


def test_withholding_one_snapshot_flag_is_reported(runtime, window):
    start, keys = window
    bundle = attestation(runtime.ledger, "Production", "checkout_v2", start)
    from flagtrail.recorder import SNAPSHOT
    later = [i for i, item in enumerate(bundle["entries"])
             if json.loads(item["entry"])["kind"] == SNAPSHOT and len(item["disclosures"]) > 1][1]
    item = bundle["entries"][later]
    seq = item["index"]
    entry = runtime.ledger.get(seq)
    from flagtrail.ledger import disclose
    shown = []
    disclose.commit(entry.salted, [("environment_id",)], shown)  # hide the flag's change
    item["disclosures"] = shown
    r = verify_attestation(bundle, *keys)
    assert not r["complete"]
    assert any(f"snapshot {seq} does not disclose" in p for p in r["problems"])


def test_refusals(runtime, window):
    start, _ = window
    with pytest.raises(ProofError, match="no signed snapshot"):
        attestation(runtime.ledger, "Production", "checkout_v2", "2000-01-01T00:00:00Z")
    with pytest.raises(ValueError, match="ends before"):
        attestation(runtime.ledger, "Production", "checkout_v2", start, "2000-01-01T00:00:00Z")


def test_window_end_stops_the_range(runtime, window):
    start, keys = window
    whole = attestation(runtime.ledger, "Production", "checkout_v2", start)
    second = json.loads(whole["entries"][2]["entry"])["at"]
    short = attestation(runtime.ledger, "Production", "checkout_v2", start, second)
    assert len(short["entries"]) < len(whole["entries"])
    r = verify_attestation(short, *keys)
    assert r["complete"] and not r["covers"]["log_end"]


def test_api_and_cli(runtime, window, tmp_path, capsys, monkeypatch):
    start, keys = window
    client = TestClient(create_app(runtime, start_watcher=False))
    got = client.get("/api/attest", params={"environment": "Production", "flag": "checkout_v2",
                                            "from": start})
    assert got.status_code == 200
    assert verify_attestation(got.json(), *keys)["complete"]
    assert client.get("/api/attest", params={"environment": "Production", "flag": "x",
                                             "from": "2000-01-01T00:00:00Z"}).status_code == 404
    proof = client.get("/api/entries/0/proof", params={"reveal": ["environment"]}).json()
    assert len(proof["disclosures"]) == 1
    assert client.get("/api/entries/0/proof", params={"reveal": ["a..b"]}).status_code == 422

    out = tmp_path / "a.json"
    out.write_text(got.text, encoding="utf-8")
    monkeypatch.setenv("FLAGTRAIL_ORIGIN", runtime.ledger.origin)
    capsys.readouterr()
    assert cli(["check", str(out), "--key", keys[0].encode()]) == 0
    text = capsys.readouterr().out
    assert "complete" in text and "withheld: identity_overrides" in text
    monkeypatch.setenv("FLAGTRAIL_DATA_DIR", str(runtime.config.data_dir))
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", keys[0].encode())
    runtime.ledger.store.close()
    runtime._lock.close()
    one = tmp_path / "one.json"
    assert cli(["prove", "0", "--reveal", "environment", "-o", str(one)]) == 0
    assert cli(["check", str(one), "--key", keys[0].encode()]) == 0
    assert "withheld" in capsys.readouterr().out
    assert cli(["attest", "Production", "checkout_v2", "--from", start, "-o",
                str(tmp_path / "b.json")]) == 0


def test_upgraded_trail_records_one_v2_baseline(runtime):
    """A trail written before v2 can't attest a window that starts at a v1 snapshot, so
    after an upgrade each environment gets one fresh, change-free v2 snapshot."""
    runtime.ledger.format_version = 1
    runtime.recorder.snapshot_all()
    runtime.ledger.format_version = 2
    runtime.recorder.states.clear()
    runtime.recorder._load()  # as after a restart on the new version
    size = runtime.ledger.size
    baselines = runtime.recorder.snapshot_all()
    assert len(baselines) == 2 and all(e.data["changes"] == [] for e in baselines)
    assert all(e.salted is not None for e in baselines)
    assert runtime.recorder.snapshot_all() == []  # once only
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    assert not [e for e in runtime.ledger.entries(size) if e.kind == "flagtrail.alert"]
    runtime.watcher.seal()
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    assert verify_attestation(attestation(runtime.ledger, "Production", "checkout_v2", start),
                              *runtime.verifiers)["complete"]
