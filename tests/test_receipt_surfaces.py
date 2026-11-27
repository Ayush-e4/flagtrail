"""Receipts from the command line, the API and the MCP tool."""

import json

from fastapi.testclient import TestClient
from test_mcp import tools_for
from test_receipts import FLAG, _doc

from flagtrail.cli import main as cli
from flagtrail.mcp_receipt import served_to
from flagtrail.receipt import verify_receipt
from flagtrail.server.app import create_app


def _shop(runtime):
    runtime.fake.docs["dev-key"] = _doc(runtime.fake.docs["dev-key"])
    runtime.recorder.snapshot_all()
    runtime.ledger.checkpoint()
    runtime.watcher.seal()
    return runtime.ledger.get(runtime.ledger.size - 1).at


def test_the_api_serves_a_receipt_anyone_can_check(runtime):
    at = _shop(runtime)
    client = TestClient(create_app(runtime, start_watcher=False))
    q = {"environment": "Development", "flag": FLAG, "identity": "user-7", "from": at}
    r = client.get("/api/receipts", params=q)
    assert r.status_code == 200 and "flagtrail-receipt" in r.headers["content-disposition"]
    v = verify_receipt(r.json(), *runtime.verifiers)
    assert v["complete"] and v["served"][-1]["served"]["reason"] == "IDENTITY_OVERRIDE"
    assert client.get("/api/receipts", params={**q, "flag": "nope"}).status_code == 404
    assert client.get("/api/receipts", params={**q, "from": "soon"}).status_code == 422


def test_the_mcp_tool_states_the_traits_and_checks_locally(runtime):
    at = _shop(runtime)
    api = TestClient(create_app(runtime, start_watcher=False))
    r = served_to(tools_for(runtime, api), "Development", FLAG, "user-2", at, traits={"plan": "pro"})
    assert r["verified"] and r["complete"], r
    assert r["served"][-1]["served"]["reason"] == "TARGETING_MATCH; segment=pro_users"
    bare = served_to(tools_for(runtime, api), "Development", FLAG, "user-2", at)
    assert bare["traits_unstated"] == ["plan", "seats"] and "not set" in bare["meaning"]

    def swap(path, body):  # the server answers for someone else
        if path == "/api/receipts":
            body["identity"]["identifier"] = "user-9"
        return body
    lied = served_to(tools_for(runtime, api, tamper=swap), "Development", FLAG, "user-2", at)
    assert lied["verified"] is False and "REJECTED" in lied["reason"]
    assert served_to(tools_for(runtime, api, keys=[]), "Development", FLAG, "x", at)[
        "verified"] is False


def test_the_cli_makes_and_checks_a_receipt(runtime, tmp_path, monkeypatch, capsys):
    at = _shop(runtime)
    key = runtime.config.trusted_keys[0]
    monkeypatch.setenv("FLAGTRAIL_DATA_DIR", str(runtime.config.data_dir))
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", key)
    monkeypatch.setenv("FLAGTRAIL_ORIGIN", runtime.ledger.origin)
    runtime.ledger.store.close()
    runtime._lock.close()
    out = tmp_path / "r.json"
    assert cli(["receipt", "Development", FLAG, "user-3", "--at", at, "--trait", "seats=50",
                "--trait", "plan=free", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["identity"]["traits"] == {"seats": 50, "plan": "free"}
    capsys.readouterr()
    assert cli(["check", str(out), "--identity", "user-3", "--flag", FLAG]) == 0
    text = capsys.readouterr().out
    assert "in segment pro_users" in text and "seats=50" in text and "✓ complete" in text
    assert cli(["check", str(out), "--identity", "user-4"]) == 1
    assert "not \"user-4\"" in capsys.readouterr().out
    assert cli(["receipt", "Development", FLAG, "user-3", "--at", at, "-o", str(out)]) == 0
    assert cli(["check", str(out)]) == 0
    assert "evaluated as not set" in capsys.readouterr().out
