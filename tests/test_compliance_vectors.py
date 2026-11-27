"""tests/vectors/compliance.json holds the TypeScript verifier to the Python answers."""

import json
import sys
from pathlib import Path

import pytest

from flagtrail.cli_compliance import lines
from flagtrail.compliance import verify_compliance
from flagtrail.ledger import ProofError, Verifier

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "compliance.json").read_text(encoding="utf-8"))


def test_vectors_are_current(tmp_path):
    """They must match what this code generates (run scripts/gen_vectors.py after a change)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_compliance import compliance_vectors
    finally:
        sys.path.pop(0)
    assert json.loads(json.dumps(compliance_vectors(deterministic_signer(), tmp_path))) == VECTORS


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_each_vector_verifies_to_its_answer(case):
    key = Verifier.parse(VECTORS["verifier"])
    kw = {"max_gap_us": case["max_gap_us"]} if "max_gap_us" in case else {}
    if case.get("error"):
        with pytest.raises(ProofError):
            verify_compliance(case["bundle"], key, **kw)
    else:
        r = verify_compliance(case["bundle"], key, **kw)
        assert r == case["result"] and lines(r) == case["markdown"]


def test_what_the_vectors_show():
    by = {c["name"]: c.get("result") for c in VECTORS["cases"]}
    assert by["split"]["parts"] > 2 and by["whole"]["parts"] == 1
    for key in ("changes", "reports", "alerts", "exceptions", "controls", "gaps", "summary"):
        assert by["split"][key] == by["whole"][key], key
    assert [c["attribution"] for c in by["whole"]["changes"]] == ["person", "api_key", "unknown", None]
    assert [g["us"] for g in by["whole"]["gaps"]] == [42 * 60 * 1_000_000]
    assert by["withheld_actor"]["complete"] is False
    for name in ("dropped_part", "reordered", "cut_short", "wrong_period", "other_environment"):
        assert by[name] is None, name
