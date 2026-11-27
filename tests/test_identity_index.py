"""Snapshots carry what it takes to work out one identity's flags, and a private index
of who has an override, without raising alerts of their own."""

import copy
import json
import time

import pytest
from conftest import FIX, now_iso, signed

from flagtrail.flagsmith import identities
from flagtrail.flagsmith import snapshot as snap
from flagtrail.ledger import vrf

LATER = time.monotonic() + 3600


@pytest.fixture
def recorded(runtime):
    runtime.recorder.snapshot_all()
    return runtime


def _latest(rt, env="Development"):
    snaps = [rt.ledger.get(i) for i in range(rt.ledger.size)]
    return [e for e in snaps if e.kind == "flagsmith.snapshot" and e.data["environment"] == env][-1]


def _alerts(rt):
    rt.recorder.snapshot_all()
    return [a.data["code"] for a in rt.recorder.flush_suspects(LATER)]


def test_snapshots_record_the_hashing_keys():
    doc = json.loads((FIX / "document_development.json").read_text(encoding="utf-8"))
    doc["feature_states"][0]["multivariate_feature_state_values"] = [
        {"id": 9, "percentage_allocation": 30, "multivariate_feature_option": {"value": "b"}},
        {"id": 8, "percentage_allocation": 20, "multivariate_feature_option": {"value": "a"}}]
    ev = snap.normalize(doc)["eval"]
    assert ev["env_key"] == doc["api_key"]
    assert ev["flags"]["checkout_v2"] == {"key": "1", "variants": [
        {"value": "a", "weight": 20}, {"value": "b", "weight": 30}]}  # by id: allocation order
    assert ev["segments"]["beta_users"] == {"key": "1", "overrides": {}}


def test_the_index_names_nobody(recorded):
    ev = _latest(recorded).data["state"]["eval"]
    sk = identities.secret(recorded.ledger.signer)
    assert ev["index_key"] == vrf.public_key(sk).hex()
    tags = ev["flags"]["new_search"]["identities"]
    assert tags == [identities.tag(vrf.output(sk, identities.alpha(1, "user-42")))]
    assert "user-42" not in json.dumps(ev)
    assert "identities" not in ev["flags"]["checkout_v2"]
    other_env = identities.tag(vrf.output(sk, identities.alpha(2, "user-42")))
    assert other_env != tags[0]  # an identity can't be linked across environments


def test_a_receipt_proof_opens_exactly_one_entry(recorded):
    sk = identities.secret(recorded.ledger.signer)
    pk = bytes.fromhex(_latest(recorded).data["state"]["eval"]["index_key"])
    pi = bytes.fromhex(identities.prove(sk, 1, "user-42"))
    beta = vrf.verify(pk, pi, identities.alpha(1, "user-42"))
    assert beta is not None and identities.tag(beta) in \
        _latest(recorded).data["state"]["eval"]["flags"]["new_search"]["identities"]
    assert vrf.verify(pk, pi, identities.alpha(1, "user-43")) is None


def test_upgrading_a_trail_raises_nothing(recorded):
    last = recorded.recorder.states[1]
    old = copy.deepcopy(last.state)
    old.pop("eval")  # as recorded before evaluation keys existed
    recorded.recorder.states[1] = type(last)(snap.state_hash(old), old, last.seq)
    assert _alerts(recorded) == []
    assert "eval" in _latest(recorded).data["state"]


def test_a_new_override_is_explained_by_its_webhook(recorded):
    doc = recorded.fake.docs["dev-key"]
    doc["identity_overrides"].append({"identifier": "user-77", "identity_features": [
        copy.deepcopy(doc["identity_overrides"][0]["identity_features"][0])]})
    body = json.loads((FIX / "webhook_flag_updated_identity.json").read_text(encoding="utf-8"))
    body["data"]["new_state"]["identity_identifier"] = "user-77"
    body["data"]["timestamp"] = now_iso()
    recorded.recorder.ingest_webhook(*signed(body))
    assert _alerts(recorded) == []
    assert len(_latest(recorded).data["state"]["eval"]["flags"]["new_search"]["identities"]) == 2


def test_a_quiet_override_still_alerts(recorded):
    doc = recorded.fake.docs["dev-key"]
    doc["identity_overrides"][0]["identifier"] = "user-99"
    assert _alerts(recorded) == ["SILENT_CHANGE"]


def test_a_quiet_reseed_alerts(recorded):
    recorded.fake.docs["dev-key"]["feature_states"][0]["django_id"] = 77  # reshuffles every split
    assert _alerts(recorded) == ["SILENT_CHANGE"]
