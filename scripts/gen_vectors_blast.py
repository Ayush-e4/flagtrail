"""Blast radius vectors (deterministic salts): both verifiers must agree exactly.

The receipt vectors' document (five of its segments, two identity overrides, a
percentage split), changed over four snapshots: a segment's meaning, the flag
itself and one override. Bundles share attestations, stored once as "@<n>".
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from gen_vectors_receipt import _append, _shared, document
from gen_vectors_v2 import counter_rand

import flagtrail.blast as blast_module
from flagtrail.blast import blast, verify_blast
from flagtrail.flagsmith import identities
from flagtrail.ledger import Ledger, ProofError, Signer

ORIGIN = "vectors.flagtrail.dev/blast"
FLAG = "pricing"
PEOPLE = [{"identifier": "anon-1"}, {"identifier": "anon-2", "traits": {"plan": "enterprise"}},
          {"identifier": "anon-3", "traits": {"seats": 100}},
          {"identifier": "anon-6", "traits": {"app_version": "2.10.0", "country": "FR"}},
          {"identifier": "anon-7", "traits": {"email": "ann.lee@shop.example"}},
          {"identifier": "pinned-1", "traits": {"plan": "enterprise"}}, {"identifier": "pinned-2"},
          {"identifier": "customer-0", "key": "4821"}, {"identifier": "customer-1", "key": 77},
          {"identifier": "customer-2"}, {"identifier": "vip-2", "traits": {"country": "ES"}}]
KEEP = {"enterprise", "new_app", "staff", "json_list", "rollout"}  # small, yet every kind of rule
CLOSED = ("2026-11-26T02:00:05.250000Z", "2026-11-26T02:00:30.000000Z")  # ends on a snapshot


def _trail(ledger: Ledger, sk: bytes) -> None:
    doc = document()
    doc["project"]["segments"] = [s for s in doc["project"]["segments"] if s["name"] in KEEP]
    _append(ledger, sk, doc, 0)
    doc["project"]["segments"][0]["rules"][0]["rules"][0]["conditions"][0]["value"] = "business"
    _append(ledger, sk, doc, 10)  # "enterprise" now means plan=business
    dev = {**copy.deepcopy(doc), "id": 1, "name": "Development", "identity_overrides": []}
    _append(ledger, sk, dev, 15)  # another environment: not counted
    doc["feature_states"][0]["enabled"] = False
    doc["identity_overrides"][0]["identity_features"][0]["feature_state_value"] = "legacy-2"
    _append(ledger, sk, doc, 20)  # the flag off, and pinned-1's override changed
    doc["feature_states"][0]["enabled"] = True
    _append(ledger, sk, doc, 30)
    ledger.checkpoint()


def blast_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    key = signer.verifier()
    ledger = Ledger.open(tmp / "blast.db", origin=ORIGIN, signer=signer)
    ledger.rand = counter_rand()
    _trail(ledger, identities.secret(signer))
    start = ledger.get(0).at

    def make(people: list[dict[str, Any]] = PEOPLE, window: tuple[str, str | None] = (start, None)
             ) -> dict[str, Any]:
        return json.loads(json.dumps(blast(ledger, "2", FLAG, *window, people, "vectors")))

    cases = [_case("open", make(), key), _case("closed", make(window=CLOSED), key),
             _case("one_identity", make(PEOPLE[5:6], CLOSED), key)]
    for name, attack in _attacks():
        bundle = make(window=CLOSED)
        attack(bundle)
        cases.append(_case(name, bundle, key))
    cases.append(_case("withheld", _withheld(lambda: make(window=CLOSED)), key))
    ledger.close()
    return {"verifier": key.encode(), "origin": ORIGIN, **_shared(cases)}


def _attacks() -> list[tuple[str, Any]]:
    def swap(b: dict[str, Any]) -> None:  # anon-1's proof for pinned-1
        b["index_proofs"]["pinned-1"] = b["index_proofs"]["anon-1"]

    return [
        ("duplicate", lambda b: b["population"]["identities"].append(
            dict(b["population"]["identities"][0]))),
        ("no_proof", lambda b: b["index_proofs"].pop("pinned-2")),
        ("someone_elses_proof", swap),
        ("empty", lambda b: b["population"].update(identities=[])),
        ("no_source", lambda b: b["population"].pop("source")),
        ("proofs_null", lambda b: b.update(index_proofs=None)),
        ("proofs_list", lambda b: b.update(index_proofs=[])),
        ("bad_trait", lambda b: b["population"]["identities"][1].update(traits={"n": "٣"})),
        ("no_identifier", lambda b: b["population"]["identities"][1].pop("identifier")),
        ("wrong_format", lambda b: b.update(format="flagtrail-receipt-v1")),
    ]


def _withheld(make: Any) -> dict[str, Any]:
    """An operator that leaves pinned-2's override out of the attestation."""
    real = blast_module.attestation

    def sneaky(*args: Any, extra: Any, **kw: Any) -> Any:
        return real(*args, extra=lambda e: [p for p in extra(e) if "pinned-2" not in p], **kw)
    blast_module.attestation = sneaky  # type: ignore[assignment]
    try:
        return make()  # type: ignore[no-any-return]
    finally:
        blast_module.attestation = real


def _case(name: str, bundle: dict[str, Any], key: Any) -> dict[str, Any]:
    try:
        return {"name": name, "bundle": bundle, "result": verify_blast(bundle, key)}
    except ProofError:
        return {"name": name, "bundle": bundle, "error": True}
