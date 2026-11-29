"""Change-management reports: every change in a period, who made it, every exception,
and the controls they test, from consecutive signed postmortems."""

import csv
import json
import time

import pytest
from conftest import flag_webhook, signed

import flagtrail.postmortem as pm_module
import flagtrail.recorder as recorder_module
from flagtrail.compliance import compliance, verify_compliance
from flagtrail.ledger import ProofError


def _hook(rt, flag, on, who):
    body = flag_webhook(2, "Production", flag, on)
    body["data"]["changed_by"] = who
    rt.recorder.ingest_webhook(*signed(body))


@pytest.fixture
def quarter(runtime):
    """Production: alice toggles checkout_v2, an API key toggles it back, someone flips
    new_search in the database; Development changes meanwhile."""
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    time.sleep(0.01)
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    _hook(runtime, "checkout_v2", runtime.fake.toggle("prod-key", "checkout_v2"), "alice@example.com")
    runtime.recorder.snapshot_all()
    runtime.watcher.heartbeat()
    _hook(runtime, "checkout_v2", runtime.fake.toggle("prod-key", "checkout_v2"), "API key 7")
    runtime.recorder.snapshot_all()
    runtime.fake.toggle("dev-key", "new_search")
    runtime.fake.toggle("prod-key", "new_search")  # nobody reports this one
    runtime.recorder.snapshot_all()
    runtime.watcher.heartbeat()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    return start


def _check(rt, bundle, **kw):
    return verify_compliance(json.loads(json.dumps(bundle)), *rt.verifiers, **kw)


def test_the_report(runtime, quarter):
    bundle = compliance(runtime.ledger, "Production", quarter)
    assert "Development" not in json.dumps(bundle)
    r = _check(runtime, bundle)
    assert r["complete"], r["problems"]
    got = [(c["flag"], c["verdict"], c["attribution"], c["actors"]) for c in r["changes"]]
    assert got == [("checkout_v2", "reported", "person", ["alice@example.com"]),
                   ("checkout_v2", "reported", "api_key", ["API key 7"]),
                   ("new_search", "silent", None, [])]
    assert [x["kind"] for x in r["exceptions"]] == ["API_KEY", "SILENT"]
    status = {c["id"]: (c["status"], c["exceptions"]) for c in r["controls"]}
    assert status == {"change_process": ("exceptions", 1), "attribution": ("exceptions", 1),
                      "record_integrity": ("passed", 0), "monitoring": ("passed", 0),
                      "approval": ("not_assessed", 0)}
    assert r["summary"]["people"] == ["alice@example.com"] and r["gaps"] == []
    assert any("SOC 2 CC8.1" in c["clauses"] for c in r["controls"])


def _nudge(stamp: str) -> str:
    """The same time with its last digit changed, whatever that digit was."""
    return stamp[:-2] + ("8" if stamp[-2] == "9" else "9") + stamp[-1]


def test_a_long_period_is_split_into_parts_that_join_up(runtime, quarter, monkeypatch):
    whole = _check(runtime, compliance(runtime.ledger, "Production", quarter))
    import flagtrail.postmortem_verify as pmv
    for module in (pm_module, pmv):  # entries here are milliseconds apart, far inside the
        monkeypatch.setattr(module, "settle", lambda end: end)  # 2 minutes a part reaches past
    monkeypatch.setattr(pm_module, "MAX_ENTRIES", 8)
    bundle = compliance(runtime.ledger, "Production", quarter)
    assert len(bundle["parts"]) >= 2  # how many depends on how the entries' times fall
    r = _check(runtime, bundle)
    assert r["complete"], r["problems"]
    for key in ("changes", "reports", "alerts", "exceptions", "controls"):
        assert r[key] == whole[key], key

    for attack, match in (
            (lambda b: b["parts"].pop(0), "join up"),
            (lambda b: b["parts"].reverse(), "join up"),
            (lambda b: b["parts"].pop(), "ends before"),
            (lambda b: b["period"].update({"from": _nudge(b["period"]["from"])}), "join up"),
            (lambda b: b.update(parts=[]), "1 to"),
    ):
        tampered = json.loads(json.dumps(bundle))
        attack(tampered)
        with pytest.raises(ProofError, match=match):
            verify_compliance(tampered, *runtime.verifiers)


def test_a_part_about_another_environment_is_refused(runtime, quarter):
    prod = compliance(runtime.ledger, "Production", quarter)
    dev = compliance(runtime.ledger, "Development", quarter)
    prod["parts"].append(dev["parts"][0])
    with pytest.raises(ProofError):
        verify_compliance(json.loads(json.dumps(prod)), *runtime.verifiers)
    with pytest.raises(ProofError, match="not Development"):
        _check(runtime, compliance(runtime.ledger, "Production", quarter),
               expect={"environment": "Development"})


def test_monitoring_gaps(runtime, quarter):
    r = _check(runtime, compliance(runtime.ledger, "Production", quarter), max_gap_us=1)
    assert r["gaps"] and all(g["us"] > 1 for g in r["gaps"])
    monitoring = next(c for c in r["controls"] if c["id"] == "monitoring")
    assert monitoring["status"] == "exceptions" and monitoring["exceptions"] == len(r["gaps"])


def test_an_unchanged_environment_is_snapshotted_daily(runtime, quarter, monkeypatch):
    size = runtime.ledger.size
    runtime.recorder.snapshot_all()
    assert runtime.ledger.size == size  # unchanged, and not a day old
    monkeypatch.setattr(recorder_module, "BASELINE_EVERY", 0.0)
    runtime.recorder.snapshot_all()
    fresh = [runtime.ledger.get(s) for s in range(size, runtime.ledger.size)]
    assert fresh and all(e.kind == recorder_module.SNAPSHOT and e.data["changes"] == [] for e in fresh)
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    r = _check(runtime, compliance(runtime.ledger, "Production", quarter))
    assert r["complete"] and len(r["changes"]) == 3  # a baseline is no change


def test_cli(runtime, quarter, tmp_path, monkeypatch, capsys):
    from flagtrail.cli import main as cli

    key = runtime.config.trusted_keys[0]
    for name, value in (("FLAGTRAIL_DATA_DIR", str(runtime.config.data_dir)),
                        ("FLAGTRAIL_TRUSTED_KEYS", key), ("FLAGTRAIL_ORIGIN", runtime.ledger.origin)):
        monkeypatch.setenv(name, value)
    proof, table = tmp_path / "proof.json", tmp_path / "changes.csv"
    capsys.readouterr()
    assert cli(["compliance", "Production", "--from", quarter, "-o", str(proof),
                "--csv", str(table)]) == 0
    text = capsys.readouterr().out
    for want in ("# Change-management report", "| Every change to what users were served",
                 "✗ 1 exception(s)", "– not assessed", "**SILENT**", "**API_KEY**",
                 "✓ complete", f"flagtrail check {proof}"):
        assert want in text, want
    rows = list(csv.DictReader(table.open()))
    assert [r["attribution"] for r in rows] == ["person", "api_key", ""]
    assert cli(["check", str(proof), "--env", "Production"]) == 0
    assert cli(["check", str(proof), "--env", "Development"]) == 1


def test_api_and_mcp(runtime, quarter):
    from fastapi.testclient import TestClient
    from test_mcp import tools_for

    from flagtrail.mcp_compliance import compliance_report
    from flagtrail.server.app import create_app

    client = TestClient(create_app(runtime, start_watcher=False))
    r = client.get("/api/compliance", params={"environment": "Production", "from": quarter})
    assert r.status_code == 200, r.text
    assert _check(runtime, r.json())["summary"]["changes"] == 3
    m = compliance_report(tools_for(runtime, client), "Production", quarter)
    assert m["verified"] and m["complete"] and m["summary"]["exceptions"] == 2, m
    assert "not as certification" in m["meaning"]
    bad = compliance_report(tools_for(runtime, client), "Development", quarter)
    assert bad["verified"] and bad["environment"]["name"] == "Development"


@pytest.mark.parametrize("said, want", [
    ([("flagsmith.flag", "alice@example.com"), ("flagsmith.audit", "alice@example.com")], "person"),
    ([("flagsmith.audit", "user #4")], "person"),
    ([("flagsmith.flag", "ci-bot"), ("flagsmith.audit", "unknown")], "api_key"),
    ([("flagsmith.audit", "API key ci-bot")], "api_key"),
    # a key named like a person: Flagsmith's audit record says nobody made the change
    ([("flagsmith.flag", "alice@example.com"), ("flagsmith.audit", "unknown")], "api_key"),
    # ...and the same once flagtrail has named the key from Flagsmith's audit table
    ([("flagsmith.flag", "alice@example.com"), ("flagsmith.audit", "API key alice@example.com")],
     "api_key"),
    ([("flagsmith.flag", "unknown")], "unknown"), ([], "unknown"),
])
def test_attribution(said, want):
    from flagtrail.compliance_controls import attribution
    assert attribution(said) == want


def test_an_explanation_names_who_but_the_exception_stays(runtime, quarter):
    """An explained silent change is still an exception: the auditor sees who explained it."""
    from flagtrail import explanations as ex
    from flagtrail.cli_compliance import _explained
    silent = next(c for c in _check(runtime, compliance(runtime.ledger, "Production", quarter))
                  ["changes"] if c["verdict"] == "silent")
    ex.record(runtime.recorder, silent["seq"], "Search fix during the outage, OPS-12",
              "ops@example.com", True)
    runtime.watcher.heartbeat()
    runtime.watcher.seal()
    r = _check(runtime, compliance(runtime.ledger, "Production", quarter))
    assert r["complete"], r["problems"]
    found = {x["kind"]: x for x in r["exceptions"]}
    assert set(found) == {"API_KEY", "SILENT"}  # explaining never clears the exception
    assert found["SILENT"]["explained_by"] == [{"by": "ops@example.com", "by_verified": True}]
    assert _explained(found["SILENT"]) == "; explained afterwards by `ops@example.com` (verified)"
    assert "explained_by" not in found["API_KEY"]
