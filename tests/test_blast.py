"""Blast radius: what a whole population was served over a window, and for how long,
checked against what Flagsmith's own SDK serves each identity."""

import json
import time

import pytest
from test_receipts import FLAG, _doc, _sdk

from flagtrail.blast import blast, verify_blast
from flagtrail.blast_verify import micros
from flagtrail.flagsmith import population
from flagtrail.ledger import ProofError

PEOPLE = [{"identifier": "user-7", "traits": {"plan": "pro"}}, {"identifier": "user-8"},
          {"identifier": "user-2", "traits": {"plan": "pro"}},
          *({"identifier": f"customer-{i}", "traits": {"seats": i}} for i in range(40, 70))]


def _each(doc):
    return {p["identifier"]: json.dumps(dict(zip(("enabled", "value"),
                                             _sdk(doc, p["identifier"], p.get("traits", {})),
                                             strict=True))) for p in PEOPLE}


def _outcomes(doc):
    out: dict = {}
    for k in _each(doc).values():
        out[k] = out.get(k, 0) + 1
    return out


@pytest.fixture
def outage(runtime):
    """checkout_v2 is toggled for everyone for a while, then back."""
    runtime.fake.docs["dev-key"] = _doc(runtime.fake.docs["dev-key"])
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    time.sleep(0.01)
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    before = _outcomes(runtime.fake.docs["dev-key"])
    runtime.first = _each(runtime.fake.docs["dev-key"])
    runtime.fake.toggle("dev-key", FLAG)
    time.sleep(0.05)
    runtime.recorder.snapshot_all()
    during = _outcomes(runtime.fake.docs["dev-key"])
    runtime.second = _each(runtime.fake.docs["dev-key"])
    time.sleep(0.05)
    runtime.fake.toggle("dev-key", FLAG)
    runtime.recorder.snapshot_all()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    end = runtime.ledger.get(runtime.ledger.size - 1).at
    return start, end, before, during


def _check(rt, bundle, **kw):
    return verify_blast(json.loads(json.dumps(bundle)), rt.ledger.verifier(), **kw)


def test_blast_radius_matches_flagsmiths_sdk(runtime, outage):
    start, end, before, during = outage
    r = _check(runtime, blast(runtime.ledger, "Development", FLAG, start, end, PEOPLE, "test"))
    assert r["complete"], r["problems"]
    assert r["population"] == {"source": "test", "identities": len(PEOPLE)}
    got = [{json.dumps({"enabled": s["enabled"], "value": s["value"]}): s["identities"]
            for s in p["served"]} for p in r["periods"]]
    assert got[:2] == [before, during]
    assert sum(p["us"] for p in r["periods"]) == micros(end) - micros(start)
    new = [k for k in during if k not in before]  # what only the change served
    assert new
    for o in r["outcomes"]:
        k = json.dumps({"enabled": o["enabled"], "value": o["value"]})
        if k in new:  # served exactly while the change lasted, to exactly these identities
            assert o["identities"] == during[k] and o["longest_us"] == r["periods"][1]["us"]
    # segments (and user-7's override) decide for most: only the rest feel the toggle
    assert r["changed"] == sum(runtime.first[i] != runtime.second[i] for i in runtime.first) > 0
    assert r["traits_used"] == ["plan", "seats"]


def test_it_names_nobody_outside_the_population(runtime, outage):
    start, end, _, _ = outage
    text = json.dumps(blast(runtime.ledger, "Development", FLAG, start, end,
                            [{"identifier": "customer-41", "traits": {"seats": 41}}], "test"))
    for secret in ("user-7", "user-8", "pinned", "new_search", "Production"):
        assert secret not in text, secret


def test_an_override_cannot_be_withheld(runtime, outage, monkeypatch):
    start, end, _, _ = outage
    import flagtrail.blast as module
    real = module.attestation

    def sneaky(*args, extra, **kw):
        return real(*args, extra=lambda e: [p for p in extra(e) if "user-7" not in p], **kw)
    monkeypatch.setattr(module, "attestation", sneaky)
    r = _check(runtime, blast(runtime.ledger, "Development", FLAG, start, end, PEOPLE, "test"))
    assert not r["complete"]
    assert any('withholds identity "user-7"\'s override' in p or "user-7" in p for p in r["problems"])


@pytest.mark.parametrize("attack, match", [
    (lambda b: b["population"]["identities"].append(dict(b["population"]["identities"][0])), "twice"),
    (lambda b: b["population"].update(identities=[]), "1 to"),
    (lambda b: b.update(index_proofs=None), "index proofs"),
    (lambda b: b["attestation"]["entries"].pop(1), "consecutive"),
])
def test_tampering_is_refused(runtime, outage, attack, match):
    start, end, _, _ = outage
    bundle = json.loads(json.dumps(blast(runtime.ledger, "Development", FLAG, start, end,
                                         PEOPLE[:3], "test")))
    attack(bundle)
    with pytest.raises(ProofError, match=match):
        verify_blast(bundle, runtime.ledger.verifier())


def test_a_missing_proof_makes_it_incomplete(runtime, outage):
    start, end, _, _ = outage
    bundle = json.loads(json.dumps(blast(runtime.ledger, "Development", FLAG, start, end,
                                         PEOPLE[:3], "test")))
    del bundle["index_proofs"]["user-2"]
    r = verify_blast(bundle, runtime.ledger.verifier())
    assert not r["complete"] and r["unevaluated"] == 1


def test_population_files(tmp_path):
    f = tmp_path / "p.jsonl"
    f.write_text('{"identifier": "a", "traits": {"plan": "pro"}}\n\n{"identifier": "b", "key": 7}\n', encoding="utf-8")
    assert population.from_file(str(f)) == [{"identifier": "a", "traits": {"plan": "pro"}},
                                            {"identifier": "b", "traits": {}, "key": "7"}]
    f.write_text('[{"identifier": "a"}, {"identifier": "a"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="twice"):
        population.from_file(str(f))


def test_api_cli_and_mcp(runtime, outage, tmp_path, monkeypatch, capsys):
    from fastapi.testclient import TestClient
    from test_mcp import tools_for

    from flagtrail.cli import main as cli
    from flagtrail.mcp_blast import blast_radius
    from flagtrail.server.app import create_app

    start, end, _, _ = outage
    client = TestClient(create_app(runtime, start_watcher=False))
    q = {"environment": "Development", "flag": FLAG, "from": start, "to": end}
    r = client.post("/api/blast", params=q, json={"identities": PEOPLE})
    assert r.status_code == 200, r.text
    assert verify_blast(r.json(), runtime.ledger.verifier())["population"]["identities"] == len(PEOPLE)
    assert client.post("/api/blast", params=q, json={"identities": []}).status_code == 422
    assert client.get("/api/blast", params=q).status_code == 422  # Flagsmith knows nobody yet
    assert blast_radius(tools_for(runtime, client), "Development", FLAG, start, end)[
        "verified"] is False
    runtime.fake.people["dev-key"] = [{"id": n, **p, "traits": p.get("traits", {})}
                                      for n, p in enumerate(PEOPLE)]
    m = blast_radius(tools_for(runtime, client), "Development", FLAG, start, end)
    assert m["verified"] and m["complete"] and m["population"]["identities"] == len(PEOPLE), m
    assert "lower bound" in m["meaning"]

    pop = tmp_path / "people.jsonl"
    pop.write_text("\n".join(json.dumps(p) for p in PEOPLE), encoding="utf-8")
    key = runtime.config.trusted_keys[0]
    for name, value in (("FLAGTRAIL_DATA_DIR", str(runtime.config.data_dir)),
                        ("FLAGTRAIL_TRUSTED_KEYS", key), ("FLAGTRAIL_ORIGIN", runtime.ledger.origin)):
        monkeypatch.setenv(name, value)
    runtime.ledger.store.close()
    runtime._lock.close()
    out = tmp_path / "b.json"
    capsys.readouterr()
    assert cli(["blast", "Development", FLAG, "--from", start, "--to", end, "--population",
                str(pop), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert f"{len(PEOPLE)} identities, stated by file:" in text and "✓ complete" in text
    assert cli(["check", str(out), "--flag", FLAG]) == 0
    assert cli(["check", str(out), "--flag", "other"]) == 1
