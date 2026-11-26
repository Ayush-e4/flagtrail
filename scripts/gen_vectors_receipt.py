"""Receipt vectors (deterministic salts): both verifiers must agree exactly.

Snapshots are made the way the recorder makes them (snapshot.normalize, then the
identity index), from a document whose segments use every condition operator.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from gen_vectors_v2 import SNAPSHOT, counter_rand

import flagtrail.receipt as receipt_module
from flagtrail.flagsmith import identities
from flagtrail.flagsmith import snapshot as snap
from flagtrail.ledger import Ledger, ProofError, Signer
from flagtrail.receipt import receipt, verify_receipt

T = "2026-11-26T02:00:{:02d}.000000Z"
FLAG = "pricing"


def _cond(op: str, prop: str | None, value: Any) -> dict[str, Any]:
    return {"operator": op, "property_": prop, "value": value}


def _segment(sid: int, name: str, priority: int, value: str, conds: list[dict[str, Any]],
             kind: str = "ALL", variants: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    fs = {"feature": {"id": 1, "name": FLAG, "type": "MULTIVARIATE"}, "enabled": True,
          "django_id": 100 + sid, "feature_segment": {"priority": priority},
          "feature_state_value": value, "featurestate_uuid": f"uuid-{sid}",
          "multivariate_feature_state_values": variants or []}
    return {"id": sid, "name": name, "feature_states": [fs],
            "rules": [{"type": "ALL", "conditions": [], "rules": [
                {"type": kind, "conditions": conds, "rules": []}]}]}


def document() -> dict[str, Any]:
    mv = lambda i, v, w: {"id": i, "percentage_allocation": w,  # noqa: E731
                          "multivariate_feature_option": {"id": i, "value": v}}
    flag = {"feature": {"id": 1, "name": FLAG, "type": "MULTIVARIATE"}, "enabled": True,
            "django_id": 7, "feature_segment": None, "feature_state_value": "standard",
            "featurestate_uuid": "uuid-7", "multivariate_feature_state_values": [
                mv(21, "discount", 25), mv(20, "premium", 33.3)]}
    other = {"feature": {"id": 2, "name": "secret_flag", "type": "STANDARD"}, "enabled": False,
             "django_id": 8, "feature_segment": None, "feature_state_value": None,
             "featurestate_uuid": "uuid-8", "multivariate_feature_state_values": []}
    segments = [
        _segment(3, "enterprise", 0, "enterprise", [
            _cond("EQUAL", "plan", "enterprise"), _cond("GREATER_THAN", "seats", "99")], "ANY"),
        _segment(4, "new_app", 1, "new-app", [
            _cond("GREATER_THAN_INCLUSIVE", "app_version", "2.1.0:semver"),
            _cond("NOT_EQUAL", "country", "DE")]),
        _segment(5, "staff", 2, "staff", [
            _cond("REGEX", "email", r"[a-z.]+@shop\.example$"), _cond("IS_SET", "email", None)]),
        _segment(6, "lists", 3, "lists", [
            _cond("IN", "country", "FR,ES,IT"), _cond("NOT_CONTAINS", "email", "test")]),
        _segment(9, "json_list", 4, "json-list", [_cond("IN", "$.identity.identifier",
                                                         '["vip-1","vip-2"]')]),
        _segment(10, "modulo", 5, "modulo", [_cond("MODULO", "visits", "3|1"),
                                            _cond("LESS_THAN", "score", "0.5")]),
        _segment(11, "rollout", 6, "rollout", [_cond("PERCENTAGE_SPLIT", "$.identity.key", "30")],
                 variants=[mv(31, "rollout-b", 50)]),
        _segment(12, "beta_off", 7, "beta", [_cond("IS_NOT_SET", "beta", None),
                                            _cond("CONTAINS", "tags", "beta")], "NONE"),
    ]
    over = lambda who, on, value: {"identifier": who, "identity_features": [  # noqa: E731
        {**copy.deepcopy(flag), "enabled": on, "feature_state_value": value,
         "multivariate_feature_state_values": []}]}
    return {"api_key": "envKey123", "id": 2, "name": "Production", "feature_states": [flag, other],
            "project": {"id": 1, "name": "Shop", "segments": segments},
            "identity_overrides": [over("pinned-1", False, "legacy"), over("pinned-2", True, "vip")],
            "use_identity_composite_key_for_hashing": True,
            "use_identity_overrides_in_local_eval": True}


def _append(ledger: Ledger, sk: bytes, doc: dict[str, Any], i: int) -> None:
    state = identities.index(snap.normalize(doc), sk, doc["id"])
    ledger.append(SNAPSHOT, {"environment": doc["name"], "environment_id": doc["id"],
                             "project": "Shop", "state": state, "changes": [{"op": "x"}],
                             "fields": {f: sorted(v) for f, v in state["flags"].items()}},
                  at=T.format(i))


CASES = [("anon-1", {}), ("anon-2", {"plan": "enterprise"}), ("anon-3", {"seats": 100}),
         ("anon-4", {"seats": "99"}), ("anon-5", {"app_version": "2.1.0-rc.1", "country": "FR"}),
         ("anon-6", {"app_version": "2.10.0", "country": "FR"}),
         ("anon-7", {"email": "ann.lee@shop.example"}), ("anon-8", {"email": "x@shop.example.org"}),
         ("anon-9", {"country": "ES", "email": "a@test.io"}), ("anon-10", {"country": "ES"}),
         ("vip-2", {}), ("anon-11", {"visits": 7, "score": 0.25}), ("anon-12", {"visits": "10"}),
         ("anon-13", {"tags": "beta,gamma", "beta": True}), ("anon-14", {"tags": "beta"}),
         ("pinned-1", {"plan": "enterprise"}), ("pinned-2", {}), ("4821", {"score": 0.5}),
         ("anon-15", {"score": 1.5, "visits": 4.0})]
CASES += [(f"customer-{i}", {}) for i in range(8)]


def receipt_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    key = signer.verifier()
    sk = identities.secret(signer)
    ledger = Ledger.open(tmp / "receipts.db", origin="vectors.flagtrail.dev/receipts", signer=signer)
    ledger.rand = counter_rand()
    doc = document()
    _append(ledger, sk, doc, 0)
    doc["project"]["segments"][0]["rules"][0]["rules"][0]["conditions"][0]["value"] = "business"
    _append(ledger, sk, doc, 1)  # "enterprise" now means plan=business
    doc["project"]["segments"][3]["rules"][0]["rules"][0]["conditions"].append(
        _cond("EQUAL", "$.flags.secret_flag.enabled", "true"))
    _append(ledger, sk, doc, 2)  # a condition a receipt can't evaluate
    ledger.checkpoint()
    start = T.format(0)
    cases = [_case(f"{i}:{json.dumps(t, sort_keys=True)}", receipt(
        ledger, "2", FLAG, i, start, traits=t), key) for i, t in CASES]
    swapped = receipt(ledger, "2", FLAG, "anon-1", start)
    swapped["identity"]["identifier"] = "pinned-1"
    no_proof = {**receipt(ledger, "2", FLAG, "pinned-1", start), "index_proofs": {}}
    cases += [_case("someone_elses_proof", swapped, key), _case("no_proof", no_proof, key),
              _case("withheld", _withheld(ledger, start), key)]
    for name, ident in (("bad_trait", {"identifier": "x", "traits": {"n": "٣"}}),
                        ("no_identity", {"traits": {}}), ("extra_field", {"identifier": "x", "who": 1})):
        bad = copy.deepcopy(swapped)
        bad["identity"] = ident
        cases.append(_case(name, bad, key))
    ledger.close()
    assert all("result" in c for c in cases[:len(CASES)])
    return {"verifier": key.encode(), "origin": "vectors.flagtrail.dev/receipts",
            **_shared(cases)}


def _shared(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Receipts for identities without an override prove the same attestation: store
    each one once, and refer to it as "@<n>"."""
    atts: list[Any] = []
    for c in cases:
        att = c["bundle"]["attestation"]
        if att not in atts:
            atts.append(att)
        c["bundle"]["attestation"] = f"@{atts.index(att)}"
    return {"attestations": atts, "cases": cases}


def expand(vectors: dict[str, Any], bundle: dict[str, Any]) -> dict[str, Any]:
    return {**bundle, "attestation": copy.deepcopy(vectors["attestations"][
        int(bundle["attestation"][1:])])}


def _withheld(ledger: Ledger, start: str) -> dict[str, Any]:
    real = receipt_module.attestation

    def sneaky(*args: Any, extra: Any, **kw: Any) -> Any:
        return real(*args, extra=lambda e: [p for p in extra(e) if "pinned-2" not in p], **kw)
    receipt_module.attestation = sneaky  # type: ignore[assignment]
    try:
        return receipt(ledger, "2", FLAG, "pinned-2", start)
    finally:
        receipt_module.attestation = real


def _case(name: str, bundle: dict[str, Any], key: Any) -> dict[str, Any]:
    bundle = json.loads(json.dumps(bundle))
    try:
        return {"name": name, "bundle": bundle, "result": verify_receipt(bundle, key)}
    except ProofError:
        return {"name": name, "bundle": bundle, "error": True}
