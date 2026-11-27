"""tests/vectors/blast.json holds the TypeScript verifier to the Python answers."""

import copy
import json
import sys
from pathlib import Path

import pytest

from flagtrail.blast import verify_blast
from flagtrail.blast_verify import micros
from flagtrail.ledger import ProofError, Verifier

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "blast.json").read_text(encoding="utf-8"))
BY = {c["name"]: c for c in VECTORS["cases"]}


def _expand(bundle):
    return {**bundle, "attestation": copy.deepcopy(
        VECTORS["attestations"][int(bundle["attestation"][1:])])}


def test_vectors_are_current(tmp_path):
    """They must match what this code generates (run scripts/gen_vectors.py after a change)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_blast import blast_vectors
    finally:
        sys.path.pop(0)
    assert json.loads(json.dumps(blast_vectors(deterministic_signer(), tmp_path))) == VECTORS


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_each_vector_verifies_to_its_answer(case):
    key = Verifier.parse(VECTORS["verifier"])
    if case.get("error"):
        with pytest.raises(ProofError):
            verify_blast(_expand(case["bundle"]), key)
    else:
        assert verify_blast(_expand(case["bundle"]), key) == case["result"]


def test_what_the_vectors_show():
    closed, open_ = BY["closed"]["result"], BY["open"]["result"]
    assert closed["complete"] and open_["complete"] and open_["window"]["to"] is None
    assert [p["us"] for p in closed["periods"]] == [4_750_000, 10_000_000, 10_000_000, 0]
    assert sum(p["us"] for p in closed["periods"]) == micros(CLOSED_TO) - micros(CLOSED_FROM)
    served = {(o["enabled"], o["value"]): o for o in closed["outcomes"]}
    assert served[(False, "legacy")]["first_at"] == CLOSED_FROM  # pinned-1's override, then
    assert (False, "legacy-2") in served and (True, "vip") in served  # changed; pinned-2's
    ent = served[(True, "enterprise")]  # anon-3 by seats throughout; anon-2 until plan=business
    assert ent["identities"] == 2 and ent["longest_us"] == 24_750_000
    assert ent["identity_us"] == 24_750_000 + 4_750_000
    assert any(len(p["served"]) > 1 for p in closed["periods"]) and closed["changed"] > 0
    for name, who in (("no_proof", "pinned-2"), ("someone_elses_proof", "pinned-1"),
                      ("withheld", "pinned-2")):
        r = BY[name]["result"]
        assert not r["complete"] and all(f'"{who}"' in p for p in r["problems"]), name
    for name in ("duplicate", "empty", "no_source", "proofs_null", "proofs_list", "bad_trait",
                 "no_identifier", "wrong_format"):
        assert BY[name].get("error"), name


CLOSED_FROM, CLOSED_TO = "2026-11-26T02:00:05.250000Z", "2026-11-26T02:00:30.000000Z"


@pytest.mark.parametrize("at, us", [
    ("1970-01-01T00:00:00.000001Z", 1), ("1969-12-31T23:59:59.500000Z", -500_000),
    ("9999-12-31T23:59:59.999999Z", 253_402_300_799_999_999),
    ("2026-11-26T02:00:05.250000Z", 1_795_658_405_250_000)])
def test_micros_is_exact(at, us):
    assert micros(at) == us
