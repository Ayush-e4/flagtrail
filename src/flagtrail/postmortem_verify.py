"""Checking a postmortem (see postmortem.py): pure, offline, and fail closed.

Every statement in the result is derived here, from signed entries, and not
taken from whoever made the bundle: what the environment served before and
after each change, who Flagsmith says made it, what nobody reported, and every
alert that concerns the environment. Mirrors js/src/postmortem.ts;
tests/vectors/postmortem.json holds both to the same answers.

The rules for what must be disclosed (``report_scope``, ``alert_concerns``)
are shared with the generator, so an honest bundle always passes and a bundle
that withholds anything concerning the environment is reported incomplete.
"""

from __future__ import annotations

from typing import Any

from . import explain_proof
from .attest_verify import SNAPSHOT, TIME, _q, _same, _window
from .ledger import ProofError, verify_inclusion_bundle
from .ledger.canonical import MAX_SAFE_INT
from .ledger.proofs import INCLUSION_FORMAT
from .postmortem_report import build
from .postmortem_rules import (
    ALERT,
    COUNTED,
    EXPLAINED,
    FORMAT,
    MAX_ENTRIES,
    REPORTS,
    SETTLE,
    SNAPSHOT_HIDDEN,
    STATE_HIDDEN,
    alert_concerns,
    report_scope,
    settle,
)


def verify_postmortem(bundle: Any, *verifiers: Any, expect: dict[str, Any] | None = None,
                      timeline: list[tuple[int, str, str]] | None = None) -> dict[str, Any]:
    """The proven postmortem, or ProofError (and only ProofError).

    ``expect`` may hold ``environment``, ``from`` and ``to`` (the question asked).
    ``timeline`` receives (seq, time, kind) of every proven entry (compliance reports)."""
    try:
        result = _verify(bundle, verifiers, timeline)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError,
            OverflowError) as exc:  # a window ending near year 9999 overflows the settle time
        raise ProofError(f"malformed postmortem: {exc}") from exc
    if expect:
        _bind(result, expect)
    return result


def _bind(r: dict[str, Any], expect: dict[str, Any]) -> None:
    from .queries import parse_time

    env = r["environment"]
    names = {str(env["id"]), str(env["name"]), f"{env['project']}/{env['name']}"}
    if expect.get("environment") is not None and str(expect["environment"]).strip() not in names:
        raise ProofError(f"this postmortem is about {env['project']}/{env['name']}, not "
                         f"{expect['environment']}")
    for key in ("from", "to"):
        if key in expect:
            want = parse_time(expect[key]) if expect[key] else None
            if want != r["window"][key]:
                raise ProofError(f"this postmortem covers {key} {r['window'][key]}, not {want}")


def _open(b: dict[str, Any], verifiers: tuple[Any, ...]) -> list[dict[str, Any]]:
    items = b["entries"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ENTRIES:
        raise ProofError(f"a postmortem holds 1 to {MAX_ENTRIES} entries")
    out = []
    for n, item in enumerate(items):
        if not isinstance(item, dict) or not _same(item.get("index"), items[0].get("index") + n):
            raise ProofError("entries must be consecutive, with nothing left out")
        e = verify_inclusion_bundle({
            "format": INCLUSION_FORMAT, "origin": b["origin"], "index": item["index"],
            "tree_size": b["tree_size"], "entry": item["entry"], "proof": item["proof"],
            "checkpoint": b["checkpoint"], "disclosures": item.get("disclosures", [])}, *verifiers)
        if e["v"] != 2:
            raise ProofError("postmortems cover format v2 entries only")
        out.append(e)
    return out


def _verify(b: Any, verifiers: tuple[Any, ...],
            timeline: list[tuple[int, str, str]] | None = None) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail postmortem")
    env_id = b["environment_id"]
    if type(env_id) not in (int, str) or (type(env_id) is int and abs(env_id) > MAX_SAFE_INT):
        raise ProofError("malformed postmortem header")
    window = _window(b)
    entries = _open(b, verifiers)
    if timeline is not None:
        timeline.extend((e["seq"], e["at"], e["kind"]) for e in entries)
    head = entries[0]
    d0 = head["data"]
    if head["kind"] != SNAPSHOT or not isinstance(d0, dict) or not _same(d0.get("environment_id"), env_id):
        raise ProofError("a postmortem must start at a snapshot of its environment")
    if not ("environment" in d0 and "project" in d0):
        raise ProofError("the first snapshot does not disclose its environment's name and project")
    project = d0["project"]
    problems: list[str] = []
    first, last = head["seq"], entries[-1]["seq"]
    mine: set[int] = set()
    for e in entries:
        d = e["data"] if isinstance(e["data"], dict) else {}
        if e["kind"] == SNAPSHOT:
            if "environment_id" not in d:
                problems.append(f"snapshot {e['seq']} does not disclose its environment")
            elif _same(d["environment_id"], env_id):
                mine.add(e["seq"])
        elif e["kind"] in (*REPORTS, EXPLAINED):
            if "environment_id" not in d:
                problems.append(f"entry {e['seq']} does not disclose which environment it is about")
            elif (report_scope(d, env_id, project) is not None) if e["kind"] != EXPLAINED \
                    else _same(d["environment_id"], env_id):
                mine.add(e["seq"])
    for n, e in enumerate(entries):
        if n and e["at"] < entries[n - 1]["at"]:
            problems.append(f"entry {e['seq']} is dated before the entry preceding it")
        _check(e, env_id, mine, first, last, problems)
    log_end = last == b["tree_size"] - 1
    need = settle(window["to"]) if window["to"] is not None else None
    if head["at"] > window["from"]:
        problems.append("the proof starts after the window does")
    if need is None and not log_end:
        problems.append("the proof stops before the end of the signed log")
    if need is not None and entries[-1]["at"] <= need and not log_end:
        problems.append(f"the proof stops before the window ends and {SETTLE} seconds pass "
                        "(alerts about the window arrive in that time)")
    out = build(entries, env_id, project, window, need, mine,
                lambda d: alert_concerns(d, env_id, mine, first, last), problems)
    explain_proof.apply(b, verifiers, entries, out, env_id, problems)  # said after the fact
    return {"format": FORMAT, "origin": b["origin"], "signed_size": b["tree_size"],
            "environment": {"id": env_id, "name": d0["environment"], "project": project},
            "window": window, "covers": {"from": head["at"], "to": entries[-1]["at"],
                                         "log_end": log_end},
            **out, "complete": not problems, "problems": problems,
            "entries_checked": len(entries)}


def _check(e: dict[str, Any], env_id: Any, mine: set[int], first: int, last: int,
           problems: list[str]) -> None:
    """What may be withheld from an entry that concerns the environment."""
    seq, kind, d, red = e["seq"], e["kind"], e["data"], e["redacted"]
    d = d if isinstance(d, dict) else {}
    if kind == SNAPSHOT and seq in mine:
        _check_snapshot(seq, d, red, problems)
    elif kind == EXPLAINED and seq in mine:
        if red:
            problems.append(f"entry {seq} withholds which reports explain a snapshot")
    elif kind in REPORTS and seq in mine:
        for r in red:  # an identity-level change: only who the customer is stays hidden
            if not (len(r["path"]) == 1 and r["path"][0] in ("before", "after") and r["hidden"] == 1):
                problems.append(f"report {seq} withholds {_where(r['path'])}")
    elif kind == ALERT:
        if "code" not in d or "about" not in d:
            problems.append(f"alert {seq} does not disclose its code and what it is about")
        elif alert_concerns(d, env_id, mine, first, last):
            ctx = d.get("context")
            listed = ctx.get("changes") if isinstance(ctx, dict) else None
            if listed is not None and not (isinstance(listed, list) and all(
                    isinstance(c, dict) and "path" in c and "op" in c for c in listed)):
                problems.append(f"alert {seq} withholds which changes it is about")
            for r in red:  # each change's values (recomputed from snapshots) may stay hidden
                p = r["path"]
                if not (len(p) == 3 and p[:2] == ["context", "changes"]):
                    problems.append(f"alert {seq} concerns this environment but withholds "
                                    f"{_where(p)}")


def _check_snapshot(seq: int, d: dict[str, Any], red: list[dict[str, Any]],
                    problems: list[str]) -> None:
    for key in ("environment", "project", "fields", "explained_by", "previous"):
        if key not in d:
            problems.append(f"snapshot {seq} withholds {_q(key)}")
    raw = d.get("state")
    state: dict[str, Any] = raw if isinstance(raw, dict) else {}
    flags = state.get("flags")
    fields = d.get("fields")
    if not isinstance(flags, dict) or not isinstance(fields, dict) \
            or not all(isinstance(state.get(k), dict) for k in ("segments", "settings")):
        problems.append(f"snapshot {seq} withholds its flags, segments or settings")
        return
    if set(flags) != set(fields):
        problems.append(f"snapshot {seq} shows flags its field list doesn't name, or hides some")
    for f, names in fields.items():
        shown = flags.get(f)
        if not isinstance(names, list) or not isinstance(shown, dict) or set(shown) != set(names):
            problems.append(f"snapshot {seq} withholds part of flag {_q(f)}")
    for r in red:
        p, hidden = r["path"], r["hidden"]
        ok = (p == [] and hidden == SNAPSHOT_HIDDEN) or (p == ["state"] and hidden == STATE_HIDDEN) \
            or (len(p) == 4 and p[:2] == ["state", "flags"] and p[3] == COUNTED)
        if not ok:
            problems.append(f"snapshot {seq} withholds {_where(p)}")


def _where(path: list[Any]) -> str:
    return ".".join(str(p) for p in path) or "part of the entry"


__all__ = ["ALERT", "COUNTED", "EXPLAINED", "FORMAT", "MAX_ENTRIES", "REPORTS", "SETTLE", "TIME",
           "alert_concerns", "report_scope", "settle", "verify_postmortem"]
