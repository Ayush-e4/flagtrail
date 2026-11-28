"""Explanation vectors (deterministic salts): postmortems that carry people's
explanations of silent changes, inline and written later. Both verifiers must
agree exactly."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from gen_vectors_pm import _alert, _at, _case, _change, _edit, _flags, _ledger, _rewrite, _snap

from flagtrail.ledger import Ledger, Signer
from flagtrail.ledger.disclose import commit
from flagtrail.ledger.proofs import _b64
from flagtrail.postmortem import postmortem

EXPLANATION = "flagtrail.explanation"


def _why(env_id: int, about: int, paths: list[str] | None, by: str, verified: bool,
         text: str) -> dict[str, Any]:
    name = "Production" if env_id == 2 else "Development"
    return {"_kind": EXPLANATION, "about": about, "environment_id": env_id, "environment": name,
            "project": "Shop", "paths": paths, "by": by, "by_verified": verified, "text": text}


def _steps() -> list[tuple[str, dict[str, Any]]]:
    both = [_change("flags.checkout.enabled", False, True), _change("flags.search.enabled", False, True)]
    return [
        (_at(0, 0), _snap(2, _flags(), None, [])),
        (_at(0, 1), _snap(1, _flags(), None, [])),
        (_at(0, 2), _snap(2, _flags(True, True), 0, [])),  # two silent changes
        (_at(0, 3), _alert("SILENT_CHANGE", 2, {"snapshot": 2, "changes": both})),
        (_at(0, 4), _why(2, 2, ["flags.search.enabled"], "ops@example.com", True,
                         "Fixed search in the database during the outage")),
        (_at(0, 5), _snap(1, _flags(search=True), 1, [])),
        (_at(0, 6), _alert("SILENT_CHANGE", 5, {"snapshot": 5, "changes": both[1:]})),
        (_at(0, 7), _why(1, 5, None, "dev@example.com", False, "Testing in Development")),
        ("2026-11-26T02:03:00.000000Z", {"_kind": "flagtrail.heartbeat", "size": 8}),
        ("2026-11-26T02:05:00.000000Z", _why(2, 2, None, "lead@example.com", False,
                                             "Both were the <b>outage</b> fix\nticket OPS-12")),
        ("2026-11-26T02:06:00.000000Z", _why(1, 5, None, "dev@example.com", False, "later, other env")),
        ("2026-11-26T02:07:00.000000Z", {"_kind": "flagtrail.heartbeat", "size": 11}),
    ]


def _item(ledger: Ledger, seq: int) -> dict[str, Any]:
    shown: list[str] = []
    commit(ledger.get(seq).salted, None, shown)  # type: ignore[union-attr]
    return {"index": seq, "entry": ledger.get(seq).body.decode(),  # type: ignore[union-attr]
            "disclosures": shown, "proof": _b64(ledger.tree.inclusion_proof(seq, ledger.size))}


def explanation_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    key = signer.verifier()
    led = _ledger(tmp, "explain", signer, _steps())
    start, end = _at(0, 0), _at(0, 30)
    closed = postmortem(led, "Production", start, end)
    assert [i["index"] for i in closed["explanations"]] == [9]

    def extra(seqs: list[int]) -> Any:
        return lambda b: b.update(explanations=[_item(led, s) for s in seqs])

    def forged(b: dict[str, Any]) -> None:
        item = b["explanations"][0]  # the words live in the disclosures (format v2)
        item["disclosures"] = [d.replace("lead@example.com", "ceo@example.com")
                               for d in item["disclosures"]]
        assert any("ceo@" in d for d in item["disclosures"])

    cases = [
        _case("open", postmortem(led, "Production", start), key),
        _case("closed", closed, key),
        _case("development", postmortem(led, "Development", _at(0, 1), end), key),
        _case("later_dropped", _edit(closed, lambda b: b.update(explanations=[])), key),
        _case("later_absent", _edit(closed, lambda b: b.pop("explanations")), key),
        _case("later_other_env", _edit(closed, extra([9, 10])), key),
        _case("inline_withheld", _rewrite(led, closed, 4, [("environment_id",)]), key),
        _case("inline_no_env", _rewrite(led, closed, 4, []), key),
        _case("later_not_explanation", _edit(closed, extra([11])), key),
        _case("later_out_of_order", _edit(closed, extra([10, 9])), key),
        _case("later_inside_run", _edit(closed, extra([7])), key),
        _case("later_not_a_list", _edit(closed, lambda b: b.update(explanations={})), key),
        _case("later_forged", _edit(closed, forged), key),
    ]
    led.close()
    by = {c["name"]: c.get("result") for c in cases}
    assert by["closed"]["complete"] and by["closed"]["summary"]["explained"] == 2
    assert by["later_forged"] is None and by["later_inside_run"] is None
    return {"origin": "vectors.flagtrail.dev/pm", "verifier": key.encode(),
            "cases": json.loads(json.dumps(copy.deepcopy(cases)))}
