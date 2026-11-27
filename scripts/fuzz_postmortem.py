"""Fuzz postmortems: mutate honest bundles, check both verifiers give the same answer.

Run from the repo root, after building js/:

    uv run python scripts/fuzz_postmortem.py [rounds]
"""

from __future__ import annotations

import copy
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from gen_vectors import deterministic_signer
from gen_vectors_pm import postmortem_vectors

from flagtrail.ledger import ProofError, Verifier
from flagtrail.postmortem import verify_postmortem

ROOT = Path(__file__).resolve().parent.parent
TIMES = ["2026-11-26T02:00:00.000000Z", "2026-11-26T02:00:05.000000Z", "2026-11-26T02:00:30.000000Z",
         "2026-11-26T01:00:00.000000Z", "2026-11-26T03:00:00.000000Z", "2026-02-29T00:00:00.000000Z",
         "2024-02-29T23:59:59.000000Z", "0001-01-01T00:00:00.000000Z", "9999-12-31T23:58:00.000000Z",
         "2026-11-26T24:00:00.000000Z", "2026-11-26T02:00:60.000000Z", "2026-11-26T02:00:00Z"]


def _leaf(disclosure: str) -> bool:
    value = json.loads(disclosure)[-1]
    return not (isinstance(value, dict) and ("_sd" in value or "_sdl" in value))


def mutate(rnd: random.Random, bundle: dict[str, Any]) -> dict[str, Any]:
    b = copy.deepcopy(bundle)
    for _ in range(rnd.randint(1, 3)):
        roll = rnd.random()
        items = b.get("entries") if isinstance(b.get("entries"), list) else []
        if roll < 0.25 and items:  # withhold some disclosures of one entry
            item = rnd.choice(items)
            if isinstance(item, dict):
                item["disclosures"] = [d for d in item.get("disclosures", []) if rnd.random() < 0.8]
        elif roll < 0.5 and items:  # withhold leaves only: still a well-formed disclosure set
            item = rnd.choice(items)
            if isinstance(item, dict):
                item["disclosures"] = [d for d in item.get("disclosures", [])
                                       if not _leaf(d) or rnd.random() < 0.7]
        elif roll < 0.6 and items:
            items.pop(rnd.randrange(len(items)))
        elif roll < 0.68 and len(items) > 1:
            b["entries"] = items[: rnd.randint(1, len(items))]
        elif roll < 0.8:
            w = b["window"] if isinstance(b.get("window"), dict) else b.setdefault("x", {})
            w[rnd.choice(["from", "to"])] = rnd.choice([*TIMES, None])
        elif roll < 0.88:
            b["environment_id"] = rnd.choice([1, 2, "2", True, 2.5, None, [2]])
        elif roll < 0.94 and items:
            item = rnd.choice(items)
            ds = item.get("disclosures", []) if isinstance(item, dict) else []
            if ds:
                item["disclosures"] = [*ds, rnd.choice(ds)]  # a duplicate
        else:
            b[rnd.choice(["entries", "window", "tree_size", "origin"])] = rnd.choice([None, [], {}, 3, "x"])
    return b


def main(rounds: int) -> int:
    rnd = random.Random(7)
    with tempfile.TemporaryDirectory() as tmp:
        v = postmortem_vectors(deterministic_signer(), Path(tmp))
    key = Verifier.parse(v["verifier"])
    honest = [c["bundle"] for c in v["cases"] if "result" in c and c["result"]["complete"]]
    cases = []
    for _ in range(rounds):
        b = mutate(rnd, rnd.choice(honest))
        try:
            cases.append({"bundle": b, "result": verify_postmortem(json.loads(json.dumps(b)), key)})
        except ProofError:
            cases.append({"bundle": b, "error": True})
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump({"verifier": v["verifier"], "cases": cases}, f)
    errors = sum("error" in c for c in cases)
    incomplete = sum("result" in c and not c["result"]["complete"] for c in cases)
    print(f"{rounds} mutants: {errors} refused, {incomplete} incomplete, "
          f"{rounds - errors - incomplete} still complete")
    return subprocess.run(["node", str(ROOT / "scripts" / "fuzz_postmortem.mjs"), f.name]).returncode


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 500))
