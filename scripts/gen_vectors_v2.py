"""Format v2 vectors: selective disclosure and attestations (deterministic salts)."""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from flagtrail.attest import attestation, verify_attestation
from flagtrail.ledger import Ledger, ProofError, Signer, inclusion_bundle, verify_inclusion_bundle
from flagtrail.ledger.canonical import canonicalize
from flagtrail.ledger.disclose import ANY, DisclosureError, commit, open_view, salt

SNAPSHOT = "flagsmith.snapshot"


def counter_rand() -> Callable[[int], bytes]:
    state = {"n": 0}

    def rand(size: int) -> bytes:
        state["n"] += 1
        return hashlib.sha256(f"salt {state['n']}".encode()).digest()[:size]
    return rand


def _snapshot(env_id: int, name: str, flags: dict[str, Any]) -> dict[str, Any]:
    return {"environment": name, "environment_id": env_id, "project": "Shop",
            "state": {"flags": flags}, "changes": [{"op": "x"}],
            "fields": {f: sorted(v) for f, v in flags.items()}}


def _rejects(fn: Callable[[], Any]) -> bool:
    try:
        fn()
    except (ProofError, DisclosureError):
        return True
    return False


def open_view_cases(rand: Callable[[int], bytes]) -> list[dict[str, Any]]:
    data = {"a": {"b": [1, {"c": None}], "d": "€"}, "e": True, "": 1.5, "__proto__": {"x": 1}}
    s = salt(data, rand)
    full: list[str] = []
    committed = commit(s, None, full)
    cases = []
    for reveal in (None, [], [("a", "b", "1")], [(ANY, "d")], [("__proto__",)], [("",)]):
        shown: list[str] = []
        commit(s, reveal, shown)
        view, redacted = open_view(committed, shown)
        cases.append({"committed": committed, "disclosures": shown, "view": view,
                      "redacted": redacted})
    bad = [
        (committed, [*full, full[0]]), (committed, [*full, "[1]"]), (committed, [*full[1:], "x"]),
        (committed, [full[0].replace("[", "[ ", 1)]), (committed, "x"), (committed, [7]),
        ({"_sd": list(reversed(committed["_sd"]))}, full),
        ({"_sd": committed["_sd"], "x": 1}, full), ([1], []), ({"_sdl": "x"}, []),
        ({"_sd": [*committed["_sd"], "AAAA"]}, full),
        (committed, [canonicalize(["AAAA", "e", True]).decode()]),
    ]
    for c, d in bad:
        assert _rejects(lambda c=c, d=d: open_view(c, d))
        cases.append({"committed": c, "disclosures": d, "error": True})
    return cases


def disclosure_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    rand = counter_rand()
    ledger = Ledger.open(tmp / "v2.db", origin="vectors.flagtrail.dev/v2", signer=signer)
    ledger.rand = rand
    flags = {"kill": {"enabled": True, "value": None, "variants": [{"v": "a", "weight": 50}],
                      "identity_overrides": {"alice@example.com": {"enabled": False}}},
             "other": {"enabled": False, "value": "x"}}
    t = "2026-11-26T00:00:{:02d}.000000Z"
    ledger.append(SNAPSHOT, _snapshot(2, "Production", flags), at=t.format(0))
    ledger.append(SNAPSHOT, _snapshot(1, "Development", flags), at=t.format(1))
    flags = copy.deepcopy(flags)
    flags["other"]["enabled"] = True
    ledger.append(SNAPSHOT, _snapshot(2, "Production", flags), at=t.format(2))
    ledger.append("flagsmith.flag", {"feature": "kill", "actor": "bob"}, at=t.format(3))
    flags = copy.deepcopy(flags)
    flags["kill"]["enabled"] = False
    ledger.append(SNAPSHOT, _snapshot(2, "Production", flags), at=t.format(4))
    ledger.append("flagtrail.heartbeat", {"size": 5}, at=t.format(5))
    ledger.checkpoint()
    key = signer.verifier()

    inclusion = []
    for seq, reveal in ((0, None), (0, [("environment",), ("state", "flags", "kill", "enabled")]),
                        (3, []), (4, [("state", "flags", ANY, "value")])):
        b = inclusion_bundle(ledger, seq, reveal)
        inclusion.append({"bundle": b, "entry": verify_inclusion_bundle(b, key)})

    att = attestation(ledger, "2", "kill", t.format(1), t.format(4))
    result = verify_attestation(att, key)
    assert result["complete"] and [p["state"]["enabled"] for p in result["timeline"]] == [True, False]
    deep = []  # a dishonest prover hiding the variant weights
    disclose_paths = [("environment",), ("environment_id",), ("project",), ("fields", "kill"),
                      ("state", "flags", "kill", "enabled"), ("state", "flags", "kill", "value"),
                      ("state", "flags", "kill", "variants", ANY, "v")]
    for i, item in enumerate(att["entries"]):
        e = ledger.get(item["index"])
        if e.kind == SNAPSHOT and e.data["environment_id"] == 2:
            shown: list[str] = []
            commit(e.salted, disclose_paths, shown)
            deep.append((i, shown))
    broken = []
    for name, mutate in [
        ("gap", lambda b: b["entries"].pop(1)),
        ("withheld", lambda b: b["entries"][4].update(disclosures=[])),
        ("first_hidden", lambda b: b["entries"][0].update(disclosures=[])),
        ("not_consecutive", lambda b: b["entries"][1].update(index=7)),
        ("hidden_weights", lambda b: [b["entries"][i].update(disclosures=d) for i, d in deep]),
        ("open_window_cut", lambda b: (b["window"].update(to=None), b["entries"].pop())),
        ("loose_window", lambda b: b["window"].update({"from": "2026-11-26T00:00Z"})),
        ("no_window_from", lambda b: b["window"].pop("from")),
        ("no_window_to", lambda b: b["window"].pop("to")),
        ("first_unnamed", lambda b: b["entries"][0].update(disclosures=[
            d for d in b["entries"][0]["disclosures"] if json.loads(d)[1:2] != ["environment"]])),
        ("other_env", lambda b: b.update(environment_id=1)),
        ("swapped_disclosures", lambda b: b["entries"][0].update(
            disclosures=b["entries"][2]["disclosures"])),
    ]:
        b = json.loads(json.dumps(att))
        mutate(b)
        try:
            out: dict[str, Any] = {"complete": verify_attestation(b, key)["complete"]}
        except ProofError:
            out = {"error": True}
        broken.append({"name": name, "bundle": b, **out})
    ledger.close()
    return {"verifier": key.encode(), "origin": "vectors.flagtrail.dev/v2",
            "open_view": open_view_cases(counter_rand()), "inclusion": inclusion,
            "attestation": {"bundle": att, "result": result}, "broken_attestations": broken}
