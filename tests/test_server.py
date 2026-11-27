"""HTTP API, attack gallery and CLI."""


import pytest
from conftest import SECRET, flag_webhook, signed
from fastapi.testclient import TestClient

from flagtrail.attacks import ATTACKS, run_attack
from flagtrail.cli import main as cli
from flagtrail.server.app import create_app


@pytest.fixture
def client(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    runtime.watcher.verify()
    return TestClient(create_app(runtime, start_watcher=False))


def test_webhook_signed_and_unsigned(client, runtime):
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", True))
    r = client.post("/webhooks/flagsmith", content=raw, headers={"X-Flagsmith-Signature": sig})
    assert r.status_code == 202 and r.json()["kind"] == "flagsmith.flag"
    r = client.post("/webhooks/flagsmith", content=raw, headers={"X-Flagsmith-Signature": "nope"})
    assert r.status_code == 401
    r = client.post("/webhooks/flagsmith", content=b"x" * 2_000_000)
    assert r.status_code == 413


def test_status_entries_proof_checkpoint(client, runtime):
    s = client.get("/api/status").json()
    assert s["ok"] is True and s["size"] == 2 and s["verifier_keys"]
    entries = client.get("/api/entries").json()["entries"]
    assert [e["seq"] for e in entries] == [1, 0] and all(e["sealed"] for e in entries)
    assert "state" not in entries[0]["data"]
    proof = client.get("/api/entries/0/proof").json()
    assert proof["format"] == "flagtrail-inclusion-v1"
    assert client.get("/api/checkpoint").text.startswith("test.local/flagtrail\n")
    assert client.get("/api/entries/99").status_code == 404
    assert "flagtrail_verified 1" in client.get("/metrics").text


def test_point_in_time_and_history(client, runtime):
    later = "2999-01-01T00:00:00Z"
    r = client.get("/api/at", params={"environment": "Production", "time": later}).json()
    assert r["state"]["environment"]["name"] == "Production" and r["proof"]
    assert client.get("/api/at", params={"environment": "Production", "time": "2000-01-01T00:00:00Z"}).status_code == 404
    runtime.fake.toggle("prod-key", "checkout_v2")
    runtime.recorder.snapshot_all()
    h = client.get("/api/flags/checkout_v2/history").json()["history"]
    assert h and h[-1]["data"]["changes"][0]["path"].startswith("flags.checkout_v2")


def test_api_token_required_when_set(client, runtime):
    runtime.config.api_token = "t0ken"
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", headers={"Authorization": "Bearer t0ken"}).status_code == 200
    assert client.get("/healthz").status_code == 200


def test_export_pack(client):
    pack = client.get("/api/export").json()
    assert pack["format"] == "flagtrail-evidence-v1" and pack["verification"]["ok"]
    assert len(pack["inclusion_proofs"]) == 2


@pytest.mark.parametrize("name", list(ATTACKS))
def test_every_attack_is_detected_and_live_trail_untouched(runtime, name):
    for _ in range(3):
        runtime.fake.toggle("prod-key", "checkout_v2")
        runtime.recorder.snapshot_all()
        runtime.watcher.seal()
    before = runtime.ledger.root().hex()
    result = run_attack(runtime.ledger, name, runtime.verifiers, runtime.anchors)
    assert result["detected"], result
    assert runtime.ledger.root().hex() == before
    assert runtime.watcher.verify().ok


def test_attack_endpoint_disabled_outside_demo(client, runtime):
    runtime.config.demo = False
    assert client.post("/api/attacks/edit").status_code == 403


def test_cli_verify_prove_check(runtime, capsys, monkeypatch):
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    d = str(runtime.config.data_dir)
    key = runtime.verifiers[0].encode()
    monkeypatch.setenv("FLAGTRAIL_ANCHOR_DIRS", str(runtime.config.data_dir.parent / "anchor"))
    assert cli(["--data-dir", d, "verify", "--key", key]) == 2  # origin is required
    monkeypatch.setenv("FLAGTRAIL_ORIGIN", runtime.ledger.origin)
    assert cli(["--data-dir", d, "verify"]) == 2  # a pinned key is required
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", key)
    capsys.readouterr()
    assert cli(["--data-dir", d, "verify", "--key", key,
                "--anchor", str(runtime.config.data_dir.parent / "anchor")]) == 0
    assert "VERIFIED" in capsys.readouterr().out
    proof_file = runtime.config.data_dir / "p.json"
    assert cli(["--data-dir", d, "prove", "1", "-o", str(proof_file)]) == 0
    assert cli(["check", str(proof_file), "--key", key]) == 0
    assert "Production" in proof_file.read_text(encoding="utf-8")  # in a disclosure: v2 entries commit to it
    proof_file.write_bytes(proof_file.read_bytes().replace(b"Production", b"Productiom"))
    assert cli(["check", str(proof_file), "--key", key]) == 1
    runtime.ledger.store.execute("DELETE FROM entries WHERE seq = 0")
    assert cli(["--data-dir", d, "verify", "--key", key]) == 1
    assert "TAMPERING DETECTED" in capsys.readouterr().out


def test_cli_keygen_and_log(runtime, capsys):
    assert cli(["keygen", "--name", "ops"]) == 0
    out = capsys.readouterr().out
    assert "PRIVATE+KEY+ops+" in out and "\nops+" in out
    runtime.recorder.snapshot_all()
    assert cli(["--data-dir", str(runtime.config.data_dir), "log"]) == 0
    assert "snapshot" in capsys.readouterr().out
    assert SECRET  # fixture import sanity
