"""Explanations over the API and the CLI: signed, attributed, and never a new verdict."""

import pytest
from fastapi.testclient import TestClient

from flagtrail import cli_explain
from flagtrail import explanations as ex
from flagtrail.server.app import create_app


def _silent_change(rt) -> int:
    """Flip a flag behind Flagsmith's back; the snapshot that saw it."""
    rt.recorder.snapshot_all()
    rt.fake.toggle("prod-key", "checkout_v2")
    rt.recorder.snapshot_all()
    rows = rt.ledger.store.rows(kind="flagsmith.snapshot", limit=50)
    seqs = [r.seq for r in rows if rt.ledger.get(r.seq).data.get("changes")]
    return max(seqs)


@pytest.fixture
def client(runtime):
    return TestClient(create_app(runtime, start_watcher=False))


def test_a_stated_name_is_recorded_unverified(runtime, client):
    about = _silent_change(runtime)
    r = client.post("/api/explanations", json={"about": about, "by": "ops@shop.com",
                                               "text": "Fixed checkout in SQL during the outage"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["about"] == about and body["by"] == "ops@shop.com" and body["by_verified"] is False
    entry = runtime.ledger.get(body["seq"])
    assert entry.kind == ex.KIND and entry.data["text"].startswith("Fixed checkout")


def test_a_flagsmith_session_verifies_who(runtime, client, monkeypatch):
    about = _silent_change(runtime)
    seen = []
    monkeypatch.setattr(ex, "verified_user", lambda c, token: seen.append(token) or "alice@shop.com")
    r = client.post("/api/explanations", json={"about": about, "by": "mallory", "text": "outage fix"},
                    headers={"X-Flagsmith-Session": "a" * 40})
    assert r.status_code == 201, r.text
    assert r.json()["by"] == "alice@shop.com" and r.json()["by_verified"] is True  # not "mallory"
    assert seen == ["a" * 40]
    assert "a" * 40 not in runtime.ledger.get(r.json()["seq"]).body.decode()  # token never stored


def test_a_session_flagsmith_refuses_is_forbidden(runtime, client, monkeypatch):
    about = _silent_change(runtime)

    def refuse(c, token):
        raise PermissionError("Flagsmith did not accept that session (HTTP 401)")
    monkeypatch.setattr(ex, "verified_user", refuse)
    size = runtime.ledger.size
    r = client.post("/api/explanations", json={"about": about, "text": "x"},
                    headers={"X-Flagsmith-Session": "b" * 40})
    assert r.status_code == 403 and runtime.ledger.size == size


@pytest.mark.parametrize("body", [
    {"text": "who am I?"},                                    # nobody named
    {"by": "ops", "text": "   "},                             # nothing said
    {"by": "ops", "text": "x", "paths": ["flags.nothing.enabled"]},  # not one of its changes
])
def test_bad_explanations_write_nothing(runtime, client, body):
    about = _silent_change(runtime)
    size = runtime.ledger.size
    assert client.post("/api/explanations", json={"about": about, **body}).status_code == 422
    assert runtime.ledger.size == size


def test_only_changes_can_be_explained(runtime, client):
    about = _silent_change(runtime)
    first = client.post("/api/explanations", json={"about": about, "by": "ops", "text": "x"})
    for seq in (first.json()["seq"], runtime.ledger.size + 5):  # an explanation; nothing at all
        r = client.post("/api/explanations", json={"about": seq, "by": "ops", "text": "x"})
        assert r.status_code == 422 and "not a change" in r.json()["detail"]


def test_the_api_token_guards_it(runtime, client):
    about = _silent_change(runtime)
    runtime.config.api_token = "t0ken"
    assert client.post("/api/explanations", json={"about": about, "by": "o", "text": "x"}
                       ).status_code == 401


def test_the_cli_posts_to_the_server(runtime, client, monkeypatch, capsys):
    about = _silent_change(runtime)
    posted = []

    def raw(self, path, payload=None):
        posted.append((self.base, path, payload))
        return client.post(path, json=payload).content
    monkeypatch.setattr(cli_explain.TrailClient, "raw", raw)
    parser = __import__("flagtrail.cli", fromlist=["build_parser"]).build_parser()
    args = parser.parse_args(["explain", str(about), "Outage fix, ticket OPS-12", "--by", "ops",
                              "--path", "flags.checkout_v2.enabled", "--url", "http://127.0.0.1:9"])
    assert args.fn(args) == 0
    assert posted[0][:2] == ("http://127.0.0.1:9", "/api/explanations")
    assert posted[0][2]["paths"] == ["flags.checkout_v2.enabled"]
    assert "ops (stated, not verified) explained" in capsys.readouterr().out
