"""Receipts: what one identity was served, proven, and checked against what Flagsmith's
own SDK serves from the same environment document."""

import copy
import json

import pytest
from flag_engine.engine import get_evaluation_result
from flagsmith import mappers

from flagtrail.ledger import ProofError
from flagtrail.receipt import receipt, verify_receipt

FLAG = "checkout_v2"


def _doc(base):
    doc = copy.deepcopy(base)
    fs = next(f for f in doc["feature_states"] if f["feature"]["name"] == FLAG)
    fs.update(feature_state_value="control", multivariate_feature_state_values=[
        {"id": 11, "percentage_allocation": 30, "multivariate_feature_option": {"id": 2, "value": "b"}},
        {"id": 10, "percentage_allocation": 30, "multivariate_feature_option": {"id": 1, "value": "a"}}])

    def override(django_id, priority, value):
        return {"feature": fs["feature"], "enabled": True, "django_id": django_id,
                "feature_segment": {"priority": priority}, "feature_state_value": value,
                "featurestate_uuid": f"00000000-0000-0000-0000-0000000000{django_id}",
                "multivariate_feature_state_values": []}
    doc["project"]["segments"] += [
        {"id": 5, "name": "pro_users", "feature_states": [override(51, 0, "pro")], "rules": [
            {"type": "ALL", "rules": [{"type": "ANY", "rules": [], "conditions": [
                {"operator": "EQUAL", "property_": "plan", "value": "pro"},
                {"operator": "GREATER_THAN_INCLUSIVE", "property_": "seats", "value": "50"}]}],
             "conditions": []}]},
        {"id": 6, "name": "half", "feature_states": [override(61, 1, "half")], "rules": [
            {"type": "ALL", "rules": [], "conditions": [
                {"operator": "PERCENTAGE_SPLIT", "property_": None, "value": "50"}]}]}]
    doc["identity_overrides"] += [
        {"identifier": "user-7", "identity_features": [{**copy.deepcopy(fs), "enabled": False,
                                                        "feature_state_value": "pinned",
                                                        "multivariate_feature_state_values": []}]},
        {"identifier": "user-8", "identity_features": copy.deepcopy(
            doc["identity_overrides"][0]["identity_features"])}]
    return doc


def _sdk(doc, identifier, traits):
    """What Flagsmith's SDK serves this identity from this document (local evaluation)."""
    ctx = mappers.map_context_and_identity_data_to_context(
        mappers.map_environment_document_to_context(doc), identifier, traits)
    mine = mappers.map_environment_document_to_identity_overrides_segments(doc).get(identifier)
    if mine:
        ctx["segments"]["identity_overrides"] = mine
    r = get_evaluation_result(ctx)["flags"][FLAG]
    return r["enabled"], (None if r["value"] == "" else r["value"])


@pytest.fixture
def shop(runtime):
    runtime.fake.docs["dev-key"] = _doc(runtime.fake.docs["dev-key"])
    runtime.recorder.snapshot_all()
    runtime.ledger.checkpoint()
    return runtime


def _at(rt):
    return rt.ledger.get(rt.ledger.size - 1).at


def _verify(rt, bundle, **kw):
    return verify_receipt(json.loads(json.dumps(bundle)), rt.ledger.verifier(), **kw)


CASES = [("user-1", {}), ("user-7", {"plan": "pro"}), ("user-8", {}), ("user-2", {"plan": "pro"}),
         ("user-3", {"seats": 50}), ("user-3", {"seats": "49"}), ("user-4", {"plan": "free"})]


@pytest.mark.parametrize(("identifier", "traits"),
                         CASES + [(f"customer-{i}", {"seats": i}) for i in range(40, 60)])
def test_receipts_agree_with_flagsmiths_sdk(shop, identifier, traits):
    r = _verify(shop, receipt(shop.ledger, "Development", FLAG, identifier, _at(shop), traits=traits))
    assert r["complete"], r["problems"]
    got = r["served"][-1]["served"]
    assert (got["enabled"], got["value"]) == _sdk(shop.fake.docs["dev-key"], identifier, traits)


def test_the_reason_is_shown(shop):
    reasons = {i: _verify(shop, receipt(shop.ledger, "Development", FLAG, i, _at(shop), traits=t)
                          )["served"][-1]["served"]["reason"] for i, t in CASES[:4]}
    assert reasons["user-7"] == "IDENTITY_OVERRIDE"  # beats the pro segment it also matches
    assert reasons["user-2"] == "TARGETING_MATCH; segment=pro_users"
    r = _verify(shop, receipt(shop.ledger, "Development", FLAG, "user-3", _at(shop), traits={"seats": 1}))
    assert r["traits_used"] == ["plan", "seats"] and r["traits_unstated"] == ["plan"]


def test_a_receipt_reveals_no_one_else(shop):
    text = json.dumps(receipt(shop.ledger, "Development", FLAG, "user-1", _at(shop)))
    for secret in ("user-7", "user-8", "user-42", "pinned", "new_search", "Production"):
        assert secret not in text, secret


def test_an_override_cannot_be_withheld(shop, monkeypatch):
    import flagtrail.receipt as module
    real = module.attestation

    def sneaky(*args, extra, **kw):  # a prover that leaves the override out
        return real(*args, extra=lambda e: [p for p in extra(e) if "user-7" not in p], **kw)
    monkeypatch.setattr(module, "attestation", sneaky)
    r = _verify(shop, receipt(shop.ledger, "Development", FLAG, "user-7", _at(shop)))
    assert not r["complete"] and any("withholds this identity's override" in p for p in r["problems"])


def test_a_proof_for_someone_else_does_not_count(shop):
    b = receipt(shop.ledger, "Development", FLAG, "user-1", _at(shop))
    b["identity"]["identifier"] = "user-7"  # claim user-7 had no override, with user-1's proof
    r = _verify(shop, b)
    assert not r["complete"] and any("no valid index proof" in p for p in r["problems"])
    b2 = receipt(shop.ledger, "Development", FLAG, "user-1", _at(shop))
    b2["index_proofs"] = {}
    assert not _verify(shop, b2)["complete"]


def test_bound_to_the_question(shop):
    b = receipt(shop.ledger, "Development", FLAG, "user-1", _at(shop))
    assert _verify(shop, b, expect={"identity": "user-1", "flag": FLAG, "environment": "Development"})
    for wrong in ({"identity": "user-2"}, {"flag": "new_search"}, {"environment": "Production"}):
        with pytest.raises(ProofError):
            _verify(shop, b, expect=wrong)


def test_changes_over_time_are_shown(shop):
    start = _at(shop)
    seg = shop.fake.docs["dev-key"]["project"]["segments"][-2]
    seg["rules"][0]["rules"][0]["conditions"][0]["value"] = "free"  # free users now get "pro"
    shop.recorder.snapshot_all()
    shop.ledger.checkpoint()
    r = _verify(shop, receipt(shop.ledger, "Development", FLAG, "user-4", start, traits={"plan": "free"}))
    assert [s["served"]["value"] for s in r["served"]] == [_sdk(_doc_before(shop), "user-4", {
        "plan": "free"})[1], "pro"]


def _doc_before(rt):
    doc = copy.deepcopy(rt.fake.docs["dev-key"])
    doc["project"]["segments"][-2]["rules"][0]["rules"][0]["conditions"][0]["value"] = "pro"
    return doc


def test_conditions_a_receipt_cannot_evaluate_are_refused(shop):
    seg = shop.fake.docs["dev-key"]["project"]["segments"][-1]
    seg["rules"][0]["conditions"][0] = {"operator": "EQUAL", "property_": "$.flags.x.enabled",
                                        "value": "true"}
    shop.recorder.snapshot_all()
    shop.ledger.checkpoint()
    r = _verify(shop, receipt(shop.ledger, "Development", FLAG, "user-1", _at(shop)))
    assert not r["complete"] and r["served"][-1]["served"] is None
    assert any("$.flags.x.enabled" in p for p in r["problems"])


def test_vectors_are_current(tmp_path):
    """tests/vectors/receipt.json holds the TypeScript verifier to these verdicts: it
    must match what this code generates (run scripts/gen_vectors.py after a change)."""
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_receipt import receipt_vectors
    finally:
        sys.path.pop(0)
    fresh = json.loads(json.dumps(receipt_vectors(deterministic_signer(), tmp_path)))
    assert fresh == json.loads((root / "tests" / "vectors" / "receipt.json").read_text(encoding="utf-8"))
