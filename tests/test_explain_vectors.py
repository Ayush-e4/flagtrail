"""tests/vectors/explanation.json: postmortems carrying people's explanations of
silent changes. Holds the TypeScript verifier to the Python answers."""

import json
import sys
from pathlib import Path

import pytest

from flagtrail.ledger import ProofError, Verifier
from flagtrail.postmortem import verify_postmortem

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "tests" / "vectors" / "explanation.json").read_text(encoding="utf-8"))


def test_vectors_are_current(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_explain import explanation_vectors
    finally:
        sys.path.pop(0)
    assert json.loads(json.dumps(explanation_vectors(deterministic_signer(), tmp_path))) == VECTORS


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
    closed = {c["flag"]: c for c in by["closed"]["changes"]}
    assert {c["verdict"] for c in closed.values()} == {"silent"}  # explaining never clears it
    assert [x["by"] for x in closed["search"]["explanations"]] == ["ops@example.com",
                                                                     "lead@example.com"]
    assert [x["by"] for x in closed["checkout"]["explanations"]] == ["lead@example.com"]
    assert closed["search"]["explanations"][0]["by_verified"] is True
    assert by["later_dropped"]["summary"]["explained"] == 1  # withholding only looks worse
    assert by["later_other_env"] == by["closed"]  # another environment's explanation is ignored
    assert not by["inline_withheld"]["complete"]
    for refused in ("later_not_explanation", "later_out_of_order", "later_inside_run",
                    "later_not_a_list", "later_forged"):
        assert by[refused] is None, refused
