"""Regression tests for attacks a review found against attestations and v2 rows."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from flagtrail.attest import SNAPSHOT, attestation, verify_attestation
from flagtrail.ledger import ProofError, audit, disclose
from flagtrail.ledger.canonical import canonicalize
from flagtrail.runtime import Runtime
from flagtrail.server.app import create_app

F = ("state", "flags", "checkout_v2")


def _variants(a, b):
    return [{"multivariate_feature_option": {"value": "A"}, "percentage_allocation": a},
            {"multivariate_feature_option": {"value": "B"}, "percentage_allocation": b}]


@pytest.fixture
def weights(runtime):
    """checkout_v2's A/B split goes from 50/50 to 100/0: a change only `variants` shows."""
    fs = next(f for f in runtime.fake.docs["prod-key"]["feature_states"]
              if f["feature"]["name"] == "checkout_v2")
    fs["multivariate_feature_state_values"] = _variants(50, 50)
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    time.sleep(0.01)
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    fs["multivariate_feature_state_values"] = _variants(100, 0)
    runtime.recorder.snapshot_all()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    return start


def _reveal(runtime, bundle, paths):
    """Play a dishonest prover: rebuild the environment's snapshot disclosures."""
    for item in bundle["entries"]:
        e = runtime.ledger.get(item["index"])
        if e.kind == SNAPSHOT and e.data["environment_id"] == 2:
            item["disclosures"] = []
            disclose.commit(e.salted, paths, item["disclosures"])
    return json.loads(json.dumps(bundle))


def test_honest_attestation_shows_the_split_change(runtime, weights):
    r = verify_attestation(attestation(runtime.ledger, "Production", "checkout_v2", weights),
                           *runtime.verifiers)
    assert r["complete"] and len(r["timeline"]) == 2


def _f(*rest):
    return (*F, *rest)


@pytest.mark.parametrize("paths, why", [
    ([_f("enabled"), _f("value"), _f("type"), _f("variants", disclose.ANY, "multivariate_feature_option")],
     "withholds part of"),                                        # the weights, deep inside variants
    ([_f("enabled"), _f("value"), _f("type")], "withholds"),      # variants entirely
    ([_f("enabled"), _f("value"), _f("type"), _f("variants")], "does not disclose"),  # no field list
])
def test_withholding_a_served_field_is_never_complete(runtime, weights, paths, why):
    base = [("environment",), ("environment_id",), ("project",)]
    fields = [] if why == "does not disclose" else [("fields", "checkout_v2")]
    bundle = _reveal(runtime, attestation(runtime.ledger, "Production", "checkout_v2", weights),
                     base + fields + paths)
    r = verify_attestation(bundle, *runtime.verifiers)
    assert not r["complete"] and any(why in p for p in r["problems"]), r["problems"]


def test_open_window_must_reach_the_end_of_the_log(runtime, weights):
    bundle = attestation(runtime.ledger, "Production", "checkout_v2", weights)
    bundle["entries"] = bundle["entries"][:1]
    r = verify_attestation(bundle, *runtime.verifiers)
    assert not r["complete"] and "end of the signed log" in r["problems"][0]


@pytest.mark.parametrize("window", [{"to": None}, {"from": "2026-11-26T10:00Z", "to": None},
                                    {"from": 5}, "x", {"from": "2026-11-26T10:00:00.000000Z",
                                                       "to": "2026-11-26T09:00:00.000000Z"}])
def test_window_must_be_exact(runtime, weights, window):
    bundle = attestation(runtime.ledger, "Production", "checkout_v2", weights)
    bundle["window"] = window
    with pytest.raises(ProofError, match="window"):
        verify_attestation(bundle, *runtime.verifiers)


def test_attestation_is_bound_to_the_question(runtime, weights):
    bundle = attestation(runtime.ledger, "Production", "checkout_v2", weights)
    keys = runtime.verifiers
    ok = {"flag": "checkout_v2", "environment": "Explore Project/Production", "from": weights,
          "to": None}
    assert verify_attestation(bundle, *keys, expect=ok)["complete"]
    assert verify_attestation(bundle, *keys, expect={**ok, "environment": "2"})["complete"]
    for wrong in ({"flag": "banner_text"}, {"environment": "Development"},
                  {"from": "2026-01-01T00:00:00Z"}, {"to": "2999-01-01T00:00:00Z"}):
        with pytest.raises(ProofError, match="this attestation"):
            verify_attestation(bundle, *keys, expect={**ok, **wrong})


def test_a_flag_named_star_is_a_name_not_a_wildcard(runtime, weights):
    text = json.dumps(attestation(runtime.ledger, "Production", "*", weights))
    for other in ("checkout_v2", "banner_text", "new_search", "Black Friday"):
        assert other not in text


def test_duplicate_keys_in_stored_data_fail_the_audit(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    row = runtime.ledger.store.get(0)
    tree = json.loads(row.disclosures)
    tree["_sd"].append(list(tree["_sd"][0]))  # same key twice
    runtime.ledger.store.execute("UPDATE entries SET disclosures = ? WHERE seq = 0",
                                 (canonicalize(tree),))
    report = audit(runtime.ledger.store, runtime.verifiers, origin=runtime.ledger.origin)
    assert any(f.code == "ENTRY_MODIFIED" and f.seq == 0 for f in report.findings)


@pytest.mark.parametrize("junk, code", [
    (None, 409), (b"{", 409), (b"[" * 5000 + b"]" * 5000, 409),
    (b"null", 200), (canonicalize({"_sd": []}), 200),  # readable, and flagged by the audit
])
def test_a_damaged_row_cannot_stop_startup(runtime, junk, code):
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    runtime.ledger.store.execute("UPDATE entries SET disclosures = ? WHERE seq = 0", (junk,))
    cfg = runtime.config
    runtime.ledger.close()
    runtime._lock.close()
    rt = Runtime.build(cfg)  # starts; the audit reports the row and signing stays blocked
    try:
        rt.watcher.startup()
        assert not rt.watcher.report.ok
        client = TestClient(create_app(rt, start_watcher=False))
        assert client.get("/api/entries/0").status_code == code
        assert client.get("/api/entries/0/proof").status_code in (code, 404)
    finally:
        rt.ledger.close()
        rt._lock.close()


def test_a_v1_ledger_does_not_rerecord_unchanged_state(runtime):
    runtime.ledger.format_version = 1
    runtime.recorder.states.clear()
    runtime.recorder.snapshot_all()
    size = runtime.ledger.size
    assert runtime.recorder.snapshot_all() == [] and runtime.ledger.size == size
