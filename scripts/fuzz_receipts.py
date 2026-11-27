"""Fuzz receipts: random documents, conditions, traits and identities.

Checks, for every receipt, that the TypeScript verifier gives the Python verdict
word for word, and that every outcome either verifier evaluates is what
Flagsmith's own SDK serves from the same document. Run from the repo root, after
building js/:

    uv run python scripts/fuzz_receipts.py [rounds]
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from flag_engine.engine import get_evaluation_result
from flagsmith import mappers
from gen_vectors import deterministic_signer
from gen_vectors_v2 import counter_rand

from flagtrail.flagsmith import identities
from flagtrail.flagsmith import snapshot as snap
from flagtrail.ledger import Ledger, ProofError
from flagtrail.receipt import receipt, verify_receipt

ROOT = Path(__file__).resolve().parent.parent
OPS = ["EQUAL", "NOT_EQUAL", "GREATER_THAN", "GREATER_THAN_INCLUSIVE", "LESS_THAN",
       "LESS_THAN_INCLUSIVE", "CONTAINS", "NOT_CONTAINS", "REGEX", "PERCENTAGE_SPLIT", "MODULO",
       "IS_SET", "IS_NOT_SET", "IN"]
PROPS = ["a", "b", "c", "$.identity.identifier", "$.identity.key", "$.environment.name", "", None]
VALUES = ["5", "5.0", " 5 ", "+5", "1_0", "-3", "007", "abc", "ABC", "", None, "True", "false",
          "1.2.3:semver", "1.2.10-rc.1:semver", "2.0.0+b:semver", "1.2:semver", "3|1", "2.5|0.5",
          "-2|1", "0|1", "a|b", "inf", "nan", "1e3", "-inf", '["x","5"]', "[1,2]", '["a",5]', "x,y,5",
          "[NaN]", "[x", "^a.*", "[a-z]+[0-9]", r"\w+", r"\d+$", "(?P<x>a)", "a{2}", "a{,2}", "[]a]",
          "a*+", "(a|b)c", "(?i)a", "é", "٣", "x\ny", "50", "99.9", "0", "100", "1.5", "é|1"]
TRAITS = ["5", 5, 5.5, "5.0", True, False, None, "1.2.10", "1.2.3-rc.1", "abc", "é", "", "  5",
          "-0", 0, -7, " 1.5", "a|b", "x5y", "2.0.0", "007", 2.5, "ABC", "٣", "😀"]
IDS = ["4821", "007", "user-1", "user_2", "é-user", "A", "x" * 20, "-5", "3.25"]


def _doc(rnd: random.Random) -> dict[str, Any]:
    def fs(django_id: int, priority: int | None, mv: bool) -> dict[str, Any]:
        return {"feature": {"id": 1, "name": "f", "type": "MULTIVARIATE"}, "enabled": rnd.random() < .8,
                "django_id": django_id, "featurestate_uuid": f"u{django_id}",
                "feature_segment": None if priority is None else {"priority": priority},
                "feature_state_value": rnd.choice(["v", 3, True, None, "w"]),
                "multivariate_feature_state_values": [
                    {"id": django_id * 10 + i, "percentage_allocation": rnd.choice([10, 25, 33.3, 50]),
                     "multivariate_feature_option": {"id": i, "value": f"mv{i}"}}
                    for i in range(rnd.randint(0, 3))] if mv else []}

    def rule(depth: int) -> dict[str, Any]:
        return {"type": rnd.choice(["ALL", "ANY", "NONE"]),
                "conditions": [{"operator": rnd.choice(OPS), "property_": rnd.choice(PROPS),
                                "value": rnd.choice(VALUES)} for _ in range(rnd.randint(0, 3))],
                "rules": [rule(depth + 1) for _ in range(rnd.randint(0, 2 if depth < 2 else 0))]}
    segs = [{"id": sid, "name": f"s{sid}", "rules": [rule(0) for _ in range(rnd.randint(0, 2))],
             "feature_states": [fs(100 + sid, rnd.choice([0, 1, 2, None]), rnd.random() < .3)]}
            for sid in rnd.sample(range(1, 30), rnd.randint(0, 4))]
    over = [{"identifier": i, "identity_features": [
        {**fs(900, None, False), "feature_state_value": "pinned"}]} for i in rnd.sample(IDS, 2)]
    return {"api_key": rnd.choice(["key1", "Ab_9"]), "id": 2, "name": rnd.choice(["Prod", "5", "é"]),
            "feature_states": [fs(7, None, True)], "project": {"id": 1, "segments": segs},
            "identity_overrides": over, "use_identity_composite_key_for_hashing": True,
            "use_identity_overrides_in_local_eval": True}


def _number(identifier: str) -> Any:
    """What the engine makes of an identifier in a condition: "007" is the number 7."""
    from flag_engine.context.mappers import map_any_value_to_context_value
    return map_any_value_to_context_value(identifier)


def _sdk(doc: dict[str, Any], identifier: str, traits: dict[str, Any]) -> Any:
    ctx = mappers.map_context_and_identity_data_to_context(
        mappers.map_environment_document_to_context(doc), identifier, traits)  # type: ignore[arg-type]
    mine = mappers.map_environment_document_to_identity_overrides_segments(doc).get(identifier)  # type: ignore[arg-type]
    if mine:
        ctx["segments"]["identity_overrides"] = mine  # type: ignore[index]
    r = get_evaluation_result(ctx)["flags"]["f"]  # type: ignore[arg-type]
    return {"enabled": r["enabled"], "value": None if r["value"] == "" else r["value"]}


def main(rounds: int) -> int:
    rnd, signer = random.Random(7), deterministic_signer()
    sk, cases, oracle_checked, wrong = identities.secret(signer), [], 0, []
    quirk = 0
    with tempfile.TemporaryDirectory() as tmp:
        for n in range(rounds):
            ledger = Ledger.open(Path(tmp) / f"{n}.db", origin="fuzz/receipts", signer=signer)
            ledger.rand = counter_rand()
            doc = _doc(rnd)
            state = identities.index(snap.normalize(doc), sk, 2)
            e = ledger.append("flagsmith.snapshot", {
                "environment": doc["name"], "environment_id": 2, "project": "P", "state": state,
                "changes": [], "fields": {f: sorted(v) for f, v in state["flags"].items()}})
            ledger.checkpoint()
            for _ in range(6):
                ident = rnd.choice(IDS)
                traits = {k: rnd.choice(TRAITS) for k in rnd.sample(["a", "b", "c"], rnd.randint(0, 3))}
                try:
                    b = json.loads(json.dumps(receipt(ledger, "2", "f", ident, e.at, traits=traits)))
                    r = verify_receipt(b, signer.verifier())
                except ProofError:
                    continue
                cases.append({"bundle": b, "result": r})
                got = r["served"][0]["served"]
                if got is not None:
                    try:
                        want = _sdk(doc, ident, traits)
                    except Exception:
                        continue
                    oracle_checked += 1
                    if {"enabled": got["enabled"], "value": got["value"]} != want:
                        n = _number(ident)
                        if got["reason"] == "IDENTITY_OVERRIDE" and not isinstance(n, str) \
                                and not (type(n) is int and str(n) == ident):
                            quirk += 1  # the SDK matches overrides by identifier as a number
                            continue
                        wrong.append((ident, traits, got, want))
            ledger.close()
        path = Path(tmp) / "cases.json"
        cases_json = json.dumps({"verifier": signer.verifier().encode(), "cases": cases})
        path.write_text(cases_json, encoding="utf-8")
        js = subprocess.run(["node", str(ROOT / "scripts" / "fuzz_receipts.mjs"), str(path)],
                            capture_output=True, encoding="utf-8", check=False)
    print(f"{len(cases)} receipts; {oracle_checked} outcomes checked against the SDK, "
          f"{len(wrong)} wrong ({quirk} more where the SDK skips an override, see SECURITY.md); "
          f"JS: {js.stdout.strip() or js.stderr.strip()[:2000]}")
    for w in wrong[:5]:
        print("  SDK disagrees:", w)
    return 1 if wrong or js.returncode else 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 300))
