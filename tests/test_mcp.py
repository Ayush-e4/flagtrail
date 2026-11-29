"""MCP server: read-only tools over the flagtrail API, proofs checked locally."""

import asyncio
import json

import pytest
from conftest import flag_webhook, signed
from fastapi.testclient import TestClient

from flagtrail.ledger import Checkpoint, Signer
from flagtrail.mcp_server import Tools, TrailAPIError, TrailClient, build_server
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

    def raw(self, path):
        r = self.tc.get(path)
        if r.status_code != 200:
            raise TrailAPIError(path, r.status_code, r.text)
        return self.tamper(path, r.content) if self.tamper else r.content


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
    witness = kw.pop("witness", None)
    return Tools(ApiOverTestClient(api, **kw), origin, keys, witness)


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
                                        "flag_history", "state_at", "what_changed", "get_entry",
                                        "verify_entry", "proven_flag_timeline", "experiment_integrity",
                                        "postmortem", "blast_radius",
                                        "compliance_report", "served_to"}
    assert all(t.annotations.read_only_hint and not t.annotations.destructive_hint for t in tools)
    result = asyncio.run(server.call_tool("verify_entry", {"seq": 1}))
    assert result.is_error is False and '"verified": true' in result.content[0].text


def test_proven_flag_timeline(runtime, api):
    start = runtime.ledger.get(2).at  # after both baseline snapshots
    r = tools_for(runtime, api).proven_flag_timeline("Production", "checkout_v2", start)
    assert r["verified"] is True and r["complete"] is True, r
    assert [p["state"]["enabled"] for p in r["timeline"]] == [True, False]
    assert "Not witnessed" in r["meaning"]

    def lie(path, body):  # the server shows the later state as the earlier one
        if path == "/api/attest":
            snaps = [i for i in body["entries"] if i["disclosures"]]
            snaps[0]["disclosures"] = snaps[-1]["disclosures"]
        return body

    def hide(path, body):  # or withholds the starting snapshot's environment
        if path == "/api/attest":
            body["entries"][0]["disclosures"] = []
        return body

    for tamper in (lie, hide):
        r = tools_for(runtime, api, tamper=tamper).proven_flag_timeline("Production", "checkout_v2",
                                                                       start)
        assert r["verified"] is False and "REJECTED" in r["reason"], r
    assert tools_for(runtime, api, keys=[]).proven_flag_timeline("Production", "x", start)[
        "verified"] is False
    def other_question(path, body):  # a genuine attestation, about something else
        if path == "/api/attest":
            from flagtrail.attest import attestation
            late = runtime.ledger.get(runtime.ledger.size - 1).at
            return json.loads(json.dumps(attestation(runtime.ledger, "Development", "banner_text",
                                                     late)))
        return body

    r = tools_for(runtime, api, tamper=other_question).proven_flag_timeline(
        "Production", "checkout_v2", start)
    assert r["verified"] is False and "this attestation is about" in r["reason"], r
    # Asked from before flagtrail was watching: it answers from its first snapshot, and says so.
    early = tools_for(runtime, api).proven_flag_timeline("Production", "checkout_v2", "2000-01-01T00:00:00Z")
    assert early["verified"] is True and "started watching" in early["note"], early
    assert early["timeline"][0]["state"]["enabled"] is True


def test_history_keeps_the_evidence(runtime, api):
    hist = tools_for(runtime, api).flag_history("checkout_v2", "Production")
    snap = next(h for h in hist if h["kind"] == "flagsmith.snapshot")
    assert snap["changes"] and "explained_by" in snap


def test_unwitnessed_proofs_say_so(runtime, api):
    r = tools_for(runtime, api).verify_entry(1)
    assert r["verified"] is True and r["witnessed"] is False and "Not witnessed" in r["meaning"]


def test_witnessed_proofs_and_a_resigned_fork(runtime, api, tmp_path):
    state = str(tmp_path / "witness")
    first = tools_for(runtime, api, witness=state).verify_entry(1)
    assert first["verified"] is True and first["witnessed"] is False  # trust on first use, said so
    assert "just started" in first["meaning"]
    r = tools_for(runtime, api, witness=state).verify_entry(1)
    assert r["verified"] is True and r["witnessed"] is True
    # the host owner, holding the real key, serves a re-signed history of the same size
    fork = Checkpoint(runtime.config.origin, runtime.ledger.size, b"\x07" * 32).sign(runtime.ledger.signer)

    def lie(path, body):
        return fork.encode() if path == "/api/checkpoint" else body

    r = tools_for(runtime, api, witness=state, tamper=lie).verify_entry(1)
    assert r["verified"] is False and "HISTORY_REWRITTEN" in r["reason"]


def test_token_never_sent_over_remote_plain_http():
    with pytest.raises(ValueError, match="plain http"):
        TrailClient("http://flagtrail.example.com", "secret-token")
    TrailClient("http://127.0.0.1:8080", "secret-token")
    TrailClient("https://flagtrail.example.com", "secret-token")
    TrailClient("http://flagtrail.internal:8080", "secret-token", allow_http=True)
