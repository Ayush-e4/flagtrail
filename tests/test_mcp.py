"""MCP server: read-only tools over the flagtrail API, proofs checked locally."""

import asyncio
import json

import pytest
from conftest import flag_webhook, signed
from fastapi.testclient import TestClient

from flagtrail.ledger import Signer
from flagtrail.mcp_server import Tools, TrailAPIError, build_server
from flagtrail.server.app import create_app


class ApiOverTestClient:
    """TrailClient's interface, served by the real app in-process."""

    def __init__(self, tc, tamper=None):
        self.tc, self.tamper = tc, tamper

    def get(self, path, **params):
        r = self.tc.get(path, params={k: v for k, v in params.items() if v is not None})
        if r.status_code != 200:
            raise TrailAPIError(path, r.status_code, r.text)
        body = r.json()
        return self.tamper(path, body) if self.tamper else body


@pytest.fixture
def api(runtime):
    runtime.recorder.snapshot_all()
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", True))
    runtime.recorder.ingest_webhook(raw, sig)
    runtime.fake.toggle("prod-key", "checkout_v2")
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    runtime.watcher.verify()
    return TestClient(create_app(runtime, start_watcher=False))


def tools_for(runtime, api, **kw):
    origin = kw.pop("origin", runtime.config.origin)
    keys = kw.pop("keys", runtime.config.trusted_keys)
    return Tools(ApiOverTestClient(api, **kw), origin, keys)


def test_status_changes_history_and_state(runtime, api):
    t = tools_for(runtime, api)
    s = t.trail_status()
    assert s["intact"] is True and s["origin_matches_pinned"] is True and s["entries"] >= 3
    changes = t.recent_changes()
    assert changes[0]["feature"] == "checkout_v2" and changes[0]["environment"] == "Production"
    hist = t.flag_history("checkout_v2", "Production")
    assert {h["kind"] for h in hist} >= {"flagsmith.flag", "flagsmith.snapshot"}
    state = t.state_at("Production", "2999-01-01T00:00:00Z")
    assert "proof" not in state and state["snapshot_seq"] >= 0
    assert t.list_alerts() == []


def test_verify_entry_accepts_genuine_proofs(runtime, api):
    r = tools_for(runtime, api).verify_entry(1)
    assert r["verified"] is True and r["entry"]["seq"] == 1


def test_verify_entry_trusts_only_pinned_keys_and_origin(runtime, api):
    other = Signer.generate("other").verifier().encode()
    assert tools_for(runtime, api, keys=[other]).verify_entry(1)["verified"] is False
    assert tools_for(runtime, api, origin="evil/log").verify_entry(1)["verified"] is False
    unpinned = tools_for(runtime, api, keys=[]).verify_entry(1)
    assert unpinned["verified"] is False and "pinned" in unpinned["reason"]


def test_verify_entry_catches_a_lying_server(runtime, api):
    def lie(path, body):
        if path.endswith("/proof"):
            entry = json.loads(body["entry"])
            entry["data"] = {"forged": True}
            body["entry"] = json.dumps(entry)
        return body

    r = tools_for(runtime, api, tamper=lie).verify_entry(1)
    assert r["verified"] is False and "REJECTED" in r["reason"]


def test_verify_entry_unsealed_or_missing(runtime, api):
    r = tools_for(runtime, api).verify_entry(9999)
    assert r["verified"] is False and "no proof yet" in r["reason"]


def test_server_exposes_only_read_only_tools(runtime, api):
    server = build_server(tools_for(runtime, api))
    tools = asyncio.run(server.list_tools())
    assert {t.name for t in tools} == {"trail_status", "list_alerts", "recent_changes",
                                        "flag_history", "state_at", "get_entry", "verify_entry"}
    assert all(t.annotations.read_only_hint and not t.annotations.destructive_hint for t in tools)
    result = asyncio.run(server.call_tool("verify_entry", {"seq": 1}))
    assert result.is_error is False and '"verified": true' in result.content[0].text
