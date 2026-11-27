"""Postmortem vectors (deterministic salts): both verifiers must agree exactly."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from gen_vectors_v2 import counter_rand

from flagtrail.ledger import Ledger, ProofError, Signer
from flagtrail.ledger.disclose import ANY, NOTHING, commit
from flagtrail.postmortem import postmortem, verify_postmortem

SNAPSHOT, FLAG, AUDIT, ALERT = "flagsmith.snapshot", "flagsmith.flag", "flagsmith.audit", "flagtrail.alert"
EXPLAINED = "flagtrail.explained"
ORIGIN = "vectors.flagtrail.dev/pm"


def _at(minute: int, second: int) -> str:
    return f"2026-11-26T02:{minute:02d}:{second:02d}.000000Z"


def _flags(checkout: bool = False, search: bool = False, value: Any = None,
           placed: tuple[str, ...] = ("alice@example.com",)) -> dict[str, Any]:
    return {"checkout": {"enabled": checkout, "value": value, "type": "STANDARD",
                         "identity_overrides": {who: {"enabled": True} for who in placed}},
            "search": {"enabled": search, "value": None, "type": "STANDARD"}}


def _snap(env_id: int, flags: dict[str, Any], previous: int | None, explained: list[int],
          rules: list[Any] | None = None) -> dict[str, Any]:
    name = "Production" if env_id == 2 else "Development"
    state = {"environment": {"id": env_id, "name": name}, "flags": flags,
             "segments": {"beta": {"rules": rules or []}}, "eval": {"env_key": f"key-{env_id}"},
             "settings": {"use_identity_overrides_in_local_eval": True}}
    return {"_kind": SNAPSHOT, "environment": name, "environment_id": env_id, "project": "Shop",
            "state_hash": f"h{env_id}{len(json.dumps(flags))}", "state": state,
            "changes": [{"op": "x"}], "fields": {f: sorted(v) for f, v in flags.items()},
            "explained_by": explained, "previous": previous}


def _hook(env_id: int | None, feature: str, actor: str, after: Any, project: str | None = "Shop",
          event: str = "FLAG_UPDATED", identity: str | None = None) -> dict[str, Any]:
    before = {"enabled": False, "value": None}
    if identity is not None:
        after, before = {**after, "identity": identity}, {**before, "identity": identity}
    return {"_kind": FLAG, "event": event, "feature": feature, "environment_id": env_id,
            "environment": None, "project": project, "actor": actor, "before": before,
            "after": after, "source": "webhook", "body_sha256": f"sha-{feature}-{actor}",
            "freshness": "fresh"}


def _audit(env_id: int | None, actor: str, log: str) -> dict[str, Any]:
    return {"_kind": AUDIT, "audit_id": len(log), "log": log, "actor": actor,
            "environment_id": env_id, "project": "Shop", "source": "webhook"}


def _alert(code: str, about: int | None, context: dict[str, Any],
           severity: str = "critical") -> dict[str, Any]:
    return {"_kind": ALERT, "code": code, "severity": severity, "title": f"{code} title",
            "detail": f"{code} detail", "about": about, "context": context}


def _change(path: str, before: Any, after: Any) -> dict[str, Any]:
    return {"op": "changed", "path": path, "before": before, "after": after}


def _ledger(tmp: Path, name: str, signer: Signer, steps: list[tuple[str, dict[str, Any]]]) -> Ledger:
    ledger = Ledger.open(tmp / f"{name}.db", origin=ORIGIN, signer=signer)
    ledger.rand = counter_rand()
    for at, data in steps:
        data = dict(data)
        ledger.append(data.pop("_kind"), data, at=at)
    ledger.checkpoint()
    return ledger


def _incident() -> list[tuple[str, dict[str, Any]]]:
    s = [_snap(2, _flags(), None, []), _snap(1, _flags(), None, []),
         {"_kind": "flagtrail.heartbeat", "size": 2},
         _hook(2, "checkout", "alice@example.com", {"enabled": True, "value": None}),
         _audit(2, "alice@example.com", "Flag state updated for feature: checkout"),
         _snap(2, _flags(True), 0, [3]),
         _snap(2, _flags(True, True), 5, []),
         _alert("SILENT_CHANGE", 6, {"snapshot": 6, "changes": [
             _change("flags.search.enabled", False, True)]}),
         _snap(1, _flags(search=True), 1, []),
         _alert("SILENT_CHANGE", 8, {"snapshot": 8, "changes": [
             _change("flags.search.enabled", False, True)]}),
         _hook(1, "search", "bob@example.com", {"enabled": True, "value": None}),
         _audit(None, "carol@example.com", "New segment created: beta"),
         _hook(None, "checkout", "dave@example.com", [{"enabled": True, "value": None}], None,
               "NEW_VERSION_PUBLISHED"),
         _hook(2, "checkout", "erin@example.com", {"enabled": True, "value": None},
               identity="bob@example.com"),
         _snap(2, _flags(True, True, placed=("alice@example.com", "bob@example.com")), 6, [13, 11],
               rules=[{"type": "ALL", "conditions": []}]),
         _hook(2, "checkout", "mallory@example.com", {"enabled": True, "value": "v2"}),
         _snap(2, _flags(True, True, "v2", ("alice@example.com", "bob@example.com")), 14, [15],
               rules=[{"type": "ALL", "conditions": []}]),
         _alert("UNCORROBORATED_CHANGE", 16, {"snapshot": 16, "changes": [
             _change("flags.checkout.value", None, "v2")]}),
         _alert("HIDDEN_WRITE", None, {"from": _at(0, 17), "to": _at(0, 18), "groups": [
             {"table": "features_featurestate", "environment_id": 2}]}),
         _alert("HIDDEN_WRITE", None, {"groups": [{"table": "features_featurestate",
                                                   "environment_id": 1}]}),
         _alert("TRAIL_TAMPERED", None, {}),
         {"_kind": "flagtrail.heartbeat", "size": 21}]
    out = [(_at(0, i), d) for i, d in enumerate(s)]
    out[0] = ("2026-11-26T01:59:00.000000Z", s[0])
    out[1] = ("2026-11-26T01:59:01.000000Z", s[1])
    last = (_snap(2, _flags(True, True, "v2", ("alice@example.com", "bob@example.com")), 16, [],
                  rules=[{"type": "ALL", "conditions": []}]))
    return [*out, (_at(10, 0), last), (_at(11, 0), {"_kind": "flagtrail.heartbeat", "size": 23})]


def _liar() -> list[tuple[str, dict[str, Any]]]:
    """A recorder that claims too much: a report about another environment, an alert
    about an entry before the proof, and a snapshot dated before its predecessor."""
    return [(_at(0, 0), _snap(2, _flags(), None, [])),
            (_at(0, 1), _hook(1, "search", "bob@example.com", {"enabled": True, "value": None})),
            (_at(0, 3), _snap(2, _flags(True), 0, [1])),
            (_at(0, 2), _snap(2, _flags(True, True), 2, [])),
            (_at(0, 4), _alert("STALE_WEBHOOK", 0, {}, "warning"))]


def _late() -> list[tuple[str, dict[str, Any]]]:
    """The webhook arrives after the snapshot: a later signed entry links them."""
    return [(_at(0, 0), _snap(2, _flags(), None, [])),
            (_at(0, 1), _snap(2, _flags(True), 0, [])),
            (_at(0, 2), _hook(2, "checkout", "alice@example.com", {"enabled": True, "value": None})),
            (_at(0, 3), {"_kind": EXPLAINED, "environment_id": 2, "snapshot": 1, "explained_by": [2]}),
            (_at(0, 4), {"_kind": EXPLAINED, "environment_id": 1, "snapshot": 9, "explained_by": [7]})]


def _case(name: str, bundle: dict[str, Any], key: Any) -> dict[str, Any]:
    bundle = json.loads(json.dumps(bundle))
    try:
        return {"name": name, "bundle": bundle, "result": verify_postmortem(bundle, key)}
    except ProofError:
        return {"name": name, "bundle": bundle, "error": True}


def _rewrite(ledger: Ledger, bundle: dict[str, Any], seq: int, reveal: Any) -> dict[str, Any]:
    b = copy.deepcopy(bundle)
    item = next(i for i in b["entries"] if i["index"] == seq)
    item["disclosures"] = []
    commit(ledger.get(seq).salted, reveal, item["disclosures"])
    return b


def _edit(bundle: dict[str, Any], fn: Any) -> dict[str, Any]:
    b = copy.deepcopy(bundle)
    fn(b)
    return b


SNAP_BUT_SEARCH = [("environment",), ("environment_id",), ("project",), ("fields",),
                   ("explained_by",), ("previous",), ("state", "segments"), ("state", "settings"),
                   ("state", "flags", "checkout")]


def postmortem_vectors(signer: Signer, tmp: Path) -> dict[str, Any]:
    key = signer.verifier()
    inc = _ledger(tmp, "incident", signer, _incident())
    liar = _ledger(tmp, "liar", signer, _liar())
    late = _ledger(tmp, "late", signer, _late())
    late_ok = postmortem(late, "Production", _at(0, 0))
    start, end = _at(0, 0), _at(0, 30)
    ok = postmortem(inc, "Production", start, end)
    cases = [_case("incident", ok, key),
             _case("open_ended", postmortem(inc, "2", start), key),
             _case("short_window", postmortem(inc, "Shop/Production", start, _at(0, 5)), key),
             _case("development", postmortem(inc, "Development", start, end), key),
             _case("liar", postmortem(liar, "Production", _at(0, 0)), key),
             _case("liar_later", postmortem(liar, "Production", _at(0, 3)), key),
             _case("explained_late", late_ok, key),
             _case("explained_late_withheld", _rewrite(late, late_ok, 3, [("environment_id",)]), key),
             _case("explained_late_no_env", _rewrite(late, late_ok, 3, []), key)]
    snap6 = [("environment",), ("environment_id",), ("project",), ("fields",), ("explained_by",),
             ("state", "segments"), ("state", "settings"), ("state", "flags", "checkout"),
             ("state", "flags", "search")]
    cases += [
        _case("hide_alert", _rewrite(inc, ok, 7, [("code",)]), key),
        _case("hide_alert_context", _rewrite(inc, ok, 7, [("code",), ("about",), ("severity",)]), key),
        _case("hide_alert_change_paths", _rewrite(inc, ok, 7, [
            ("code",), ("severity",), ("title",), ("detail",), ("about",), ("context", NOTHING),
            ("context", "snapshot"), ("context", "changes", NOTHING),
            ("context", "changes", ANY, "op")]), key),
        _case("hide_hidden_write_groups", _rewrite(inc, ok, 18, [("code",), ("about",)]), key),
        _case("hide_actor", _rewrite(inc, ok, 3, [("environment_id",), ("project",)]), key),
        _case("hide_report_scope", _rewrite(inc, ok, 3, [("actor",), ("feature",)]), key),
        _case("hide_flag", _rewrite(inc, ok, 6, SNAP_BUT_SEARCH), key),
        _case("hide_previous", _rewrite(inc, ok, 6, snap6), key),
        _case("hide_other_env", _rewrite(inc, ok, 8, []), key),
        _case("cut_short", _edit(ok, lambda b: b.update(entries=b["entries"][:12])), key),
        _case("starts_late", _edit(ok, lambda b: b["window"].update({"from": _at(0, 0).replace(
            "02:00", "01:58")})), key),
        _case("open_but_cut", _edit(ok, lambda b: b["window"].update(to=None)), key),
        _case("drop_entry", _edit(ok, lambda b: b["entries"].pop(3)), key),
        _case("wrong_env", _edit(ok, lambda b: b.update(environment_id=1)), key),
        _case("env_as_text", _edit(ok, lambda b: b.update(environment_id="2")), key),
        _case("bad_date", _edit(ok, lambda b: b["window"].update(to="2026-02-30T00:00:00.000000Z")), key),
        _case("far_future", _edit(ok, lambda b: b["window"].update(to="9999-12-31T23:59:59.000000Z")), key),
        _case("no_window", _edit(ok, lambda b: b.pop("window")), key),
        _case("empty", _edit(ok, lambda b: b.update(entries=[])), key),
        _case("bad_format", _edit(ok, lambda b: b.update(format="flagtrail-attestation-v1")), key),
    ]
    for ledger in (inc, liar, late):
        ledger.close()
    honest = cases[0]["result"]
    assert honest["complete"], honest["problems"]
    assert {c["verdict"] for c in honest["changes"]} == {"reported", "silent", "uncorroborated"}
    by = {c["name"]: c for c in cases}
    assert [c["verdict"] for c in by["explained_late"]["result"]["changes"]] == ["reported"]
    assert not by["explained_late_withheld"]["result"]["complete"]
    paths = by["hide_alert_change_paths"]["result"]  # a silent change must not look explained
    assert "alert 7 withholds which changes it is about" in paths["problems"]
    assert "silent" not in {c["verdict"] for c in paths["changes"]} and not paths["complete"]
    return {"verifier": key.encode(), "origin": ORIGIN, "cases": cases}
