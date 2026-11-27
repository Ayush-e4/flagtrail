"""tests/vectors/postmortem.json holds the TypeScript verifier to the Python answers."""

import json
import sys
from pathlib import Path

import pytest

from flagtrail.ledger import ProofError, Verifier
from flagtrail.postmortem import verify_postmortem

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "postmortem.json").read_text(encoding="utf-8"))


def test_vectors_are_current(tmp_path):
    """They must match what this code generates (run scripts/gen_vectors.py after a change)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_pm import postmortem_vectors
    finally:
        sys.path.pop(0)
    assert json.loads(json.dumps(postmortem_vectors(deterministic_signer(), tmp_path))) == VECTORS


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_each_vector_verifies_to_its_answer(case):
    key = Verifier.parse(VECTORS["verifier"])
    if case.get("error"):
        with pytest.raises(ProofError):
            verify_postmortem(case["bundle"], key)
    else:
        assert verify_postmortem(case["bundle"], key) == case["result"]


def test_what_the_vectors_show():
    by = {c["name"]: c.get("result") for c in VECTORS["cases"]}
    verdicts = {(c["seq"], ".".join(c["path"])): c["verdict"] for c in by["incident"]["changes"]}
    assert verdicts == {(5, "flags.checkout.enabled"): "reported",
                        (6, "flags.search.enabled"): "silent",
                        (14, "flags.checkout.identity_overrides"): "reported",
                        (14, "segments.beta.rules"): "reported",
                        (16, "flags.checkout.value"): "uncorroborated"}
    assert [r["scope"] for r in by["incident"]["reports"]] == [
        "environment", "environment", "project", "unscoped", "environment", "environment"]
    assert by["incident"]["alerts_elsewhere"] == 2  # Development's silent change and hidden write
    assert by["explained_late"]["changes"][0]["verdict"] == "reported"
    assert by["explained_late_withheld"]["changes"][0]["verdict"] == "unexplained"
    assert "withholds which reports explain" in by["explained_late_withheld"]["problems"][0]
    assert by["far_future"] is None and by["bad_date"] is None  # refused, as ProofError
