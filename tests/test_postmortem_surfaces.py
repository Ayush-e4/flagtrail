"""Postmortems from the command line, the API and the MCP tool."""

import json

from fastapi.testclient import TestClient
from test_mcp import tools_for
from test_postmortem import incident  # noqa: F401

from flagtrail.cli import main as cli
from flagtrail.mcp_postmortem import postmortem as mcp_postmortem
from flagtrail.postmortem import verify_postmortem
from flagtrail.server.app import create_app


def test_the_api_serves_a_postmortem_anyone_can_check(runtime, incident):  # noqa: F811
    start, keys = incident
    client = TestClient(create_app(runtime, start_watcher=False))
    r = client.get("/api/postmortem", params={"environment": "Production", "from": start})
    assert r.status_code == 200 and "flagtrail-postmortem" in r.headers["content-disposition"]
    assert verify_postmortem(r.json(), *keys)["summary"]["silent"] == 1
    assert client.get("/api/postmortem", params={"environment": "Production",
                                                 "from": "2000-01-01T00:00:00Z"}).status_code == 404
    assert client.get("/api/postmortem", params={"environment": "Production",
                                                 "from": "soon"}).status_code == 422


def test_the_mcp_tool_checks_locally(runtime, incident):  # noqa: F811
    start, _ = incident
    api = TestClient(create_app(runtime, start_watcher=False))
    r = mcp_postmortem(tools_for(runtime, api), "Production", start)
    assert r["verified"] and r["complete"], r
    assert r["summary"]["silent"] == 1 and "cite" in r["meaning"]

    def hide(path, body):  # the server drops the silent change's alert
        if path == "/api/postmortem":
            alerts = [i for i in body["entries"] if '"flagtrail.alert"' in i["entry"]]
            alerts[0]["disclosures"] = []
        return body
    lied = mcp_postmortem(tools_for(runtime, api, tamper=hide), "Production", start)
    assert lied["verified"] and not lied["complete"] and "INCOMPLETE" in lied["meaning"]

    def other(path, body):  # the server answers about another window
        if path == "/api/postmortem":
            body["window"]["from"] = "2001-01-01T00:00:00.000000Z"
        return body
    assert mcp_postmortem(tools_for(runtime, api, tamper=other), "Production", start)[
        "verified"] is False
    assert mcp_postmortem(tools_for(runtime, api, keys=[]), "Production", start)[
        "verified"] is False


def test_the_cli_writes_markdown_and_the_proof(runtime, incident, tmp_path, monkeypatch,  # noqa: F811
                                               capsys):
    start, keys = incident
    monkeypatch.setenv("FLAGTRAIL_DATA_DIR", str(runtime.config.data_dir))
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", keys[0].encode())
    monkeypatch.setenv("FLAGTRAIL_ORIGIN", runtime.ledger.origin)
    runtime.ledger.store.close()
    runtime._lock.close()
    out = tmp_path / "pm.json"
    capsys.readouterr()
    assert cli(["postmortem", "Production", "--last", "1h", "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "# Postmortem: Explore Project / Production" in text
    assert "**SILENT: nobody reported it**" in text and "`alice@example.com`" in text
    assert "✓ complete" in text
    assert cli(["check", str(out), "--env", "Production"]) == 0
    assert "SILENT_CHANGE" in capsys.readouterr().out
    assert cli(["check", str(out), "--env", "Development"]) == 1
    capsys.readouterr()
    assert cli(["postmortem", "Production", "--from", start, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["reported"] == 1
