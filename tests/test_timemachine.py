"""The time machine: a past environment, rebuilt from a signed snapshot, serves
what Flagsmith served then, to Flagsmith's own SDK (remote, local and offline)."""

import json
import os
import time

import pytest
from flag_engine.engine import get_evaluation_result
from flagsmith import Flagsmith, mappers
from flagsmith.offline_handlers import LocalFileHandler
from test_receipts import FLAG, _doc

from flagtrail.cli import main as cli
from flagtrail.ledger import ProofError
from flagtrail.timemachine import past
from flagtrail.timemachine_serve import flags, serve

PEOPLE = [("user-7", {"plan": "pro"}), ("user-8", {}), ("user-2", {"plan": "pro"}),
          *((f"customer-{i}", {"seats": i}) for i in range(40, 80))]


def _value(v):
    return None if v == "" else v


def _sdk(doc, identifier, traits):
    """Every flag, as Flagsmith's SDK evaluates this document locally."""
    ctx = mappers.map_context_and_identity_data_to_context(
        mappers.map_environment_document_to_context(doc), identifier, traits)
    mine = mappers.map_environment_document_to_identity_overrides_segments(doc).get(identifier)
    if mine:
        ctx["segments"]["identity_overrides"] = mine
    return {k: (r["enabled"], _value(r["value"])) for k, r in get_evaluation_result(ctx)["flags"].items()}


def _ours(doc, identifier, traits):
    return {f["feature"]["name"]: (f["enabled"], _value(f["feature_state_value"]))
            for f in flags(doc, identifier, traits)}


def _now(rt):
    rt.recorder.snapshot_all()
    rt.ledger.checkpoint()
    time.sleep(0.01)
    return rt.ledger.get(rt.ledger.size - 1).at


@pytest.fixture
def shop(runtime):
    runtime.fake.docs["dev-key"] = _doc(runtime.fake.docs["dev-key"])
    runtime.first = json.loads(json.dumps(runtime.fake.docs["dev-key"]))
    runtime.t1 = _now(runtime)
    runtime.fake.toggle("dev-key", FLAG)
    runtime.second = json.loads(json.dumps(runtime.fake.docs["dev-key"]))
    runtime.t2 = _now(runtime)
    return runtime


@pytest.fixture
def env(shop, monkeypatch):
    for name, value in (("FLAGTRAIL_DATA_DIR", str(shop.config.data_dir)),
                        ("FLAGTRAIL_ORIGIN", shop.ledger.origin)):
        monkeypatch.setenv(name, value)
    return shop


def _past(rt, at):
    return past(rt.ledger, "Development", at, rt.ledger.verifier())


def test_the_rebuilt_document_serves_what_flagsmith_served(shop):
    for at, original in ((shop.t1, shop.first), (shop.t2, shop.second)):
        doc = _past(shop, at)["document"]
        for who, traits in PEOPLE:
            want = _sdk(original, who, traits)
            assert _sdk(doc, who, traits) == want, who  # the SDK, on our document
            assert _ours(doc, who, traits) == want, who  # our remote evaluation
    assert _sdk(_past(shop, shop.t1)["document"], "user-1", {})[FLAG] \
        != _sdk(_past(shop, shop.t2)["document"], "user-1", {})[FLAG]


def test_it_says_which_signed_snapshot_it_is(shop):
    p = _past(shop, shop.t1)
    assert p["until"] is not None and p["snapshot_at"] <= shop.t1 < p["until"]
    assert p["checkpoint"] >= p["snapshot"] + 1 and p["environment"]["name"] == "Development"
    assert _past(shop, shop.t2)["until"] is None


def test_flagsmiths_sdk_against_the_server(env, tmp_path):
    shop = env
    p = _past(shop, shop.t1)
    server = serve(p, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.server_address[1]}/api/v1/"
    try:
        remote = Flagsmith(environment_key="any", api_url=url)
        local = Flagsmith(environment_key="ser.any", api_url=url, enable_local_evaluation=True)
        for who, traits in PEOPLE:
            want = _sdk(shop.first, who, traits)
            for sdk in (remote, local):
                got = {f.feature_name: (f.enabled, _value(f.value))
                       for f in sdk.get_identity_flags(who, traits=traits).all_flags()}
                assert got == want, (who, sdk is local)
        env = {f.feature_name: f.enabled for f in remote.get_environment_flags().all_flags()}
        assert env == {fs["feature"]["name"]: fs["enabled"] for fs in shop.first["feature_states"]}
        local.close()
    finally:
        server.shutdown()

    out = tmp_path / "env.json"
    assert cli(_cli(shop, "--at", shop.t1, "-o", str(out))) == 0
    offline = Flagsmith(offline_mode=True, offline_handler=LocalFileHandler(str(out)))
    got = {f.feature_name: (f.enabled, _value(f.value))
           for f in offline.get_identity_flags("user-7", traits={"plan": "pro"}).all_flags()}
    assert got == _sdk(shop.first, "user-7", {"plan": "pro"})


def _cli(rt, *args):
    return ["replay", "Development", *args, "--key", rt.config.trusted_keys[0]]


def test_cli(env, capsys):
    shop = env
    capsys.readouterr()
    assert cli(_cli(shop, "--at", shop.t1, "--json")) == 0
    assert json.loads(capsys.readouterr().out)["until"] is not None
    assert cli(_cli(shop, "--at", shop.t1, "-o", os.devnull)) == 0
    assert "served until" in capsys.readouterr().out


def test_a_tampered_snapshot_is_refused(shop):
    seq = _past(shop, shop.t1)["snapshot"]
    before = shop.ledger.get(seq).data
    shop.ledger.store.execute("UPDATE entries SET disclosures = replace(disclosures, "
                              "'\"enabled\",true', '\"enabled\",false') WHERE seq = ?", (seq,))
    assert shop.ledger.get(seq).data != before  # a reader now sees the lie
    with pytest.raises(ProofError):
        _past(shop, shop.t1)


def test_before_the_first_snapshot_and_unsigned(shop):
    with pytest.raises(ValueError, match="no snapshot"):
        _past(shop, "2000-01-01T00:00:00Z")
    shop.fake.toggle("dev-key", FLAG)
    shop.recorder.snapshot_all()  # not checkpointed yet
    with pytest.raises(ValueError, match="signed checkpoint"):
        _past(shop, "2999-01-01T00:00:00Z")


def test_the_server_wants_a_key_and_nothing_else(shop):
    import urllib.error
    import urllib.request
    server = serve(_past(shop, shop.t1), "127.0.0.1", 0)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        for path, code in (("/api/v1/flags/", 401), ("/api/v1/nope/", 404)):
            req = urllib.request.Request(base + path, headers={"X-Environment-Key": "k"}
                                         if code == 404 else {})
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(req)
            assert err.value.code == code
        with urllib.request.urlopen(base + "/replay") as r:
            assert r.headers["X-Flagtrail-Snapshot"] and "document" not in json.loads(r.read())
    finally:
        server.shutdown()


def test_api(shop):
    from fastapi.testclient import TestClient

    from flagtrail.server.app import create_app
    client = TestClient(create_app(shop, start_watcher=False))
    r = client.get("/api/replay", params={"environment": "Development", "at": shop.t1})
    assert r.status_code == 200, r.text
    assert r.json()["document"] == _past(shop, shop.t1)["document"]
    assert client.get("/api/replay", params={"environment": "Development",
                                             "at": "2000-01-01T00:00:00Z"}).status_code == 422
