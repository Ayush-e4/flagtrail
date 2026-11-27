"""The postmortem itself, derived from proven entries (see postmortem_verify.py).

Everything here is recomputed from what the snapshots disclose: the changes in
what was served, which Flagsmith reports the recorder linked to each one, the
alerts about it, and a verdict per change:

* ``uncorroborated``: a webhook claimed it, but Flagsmith's audit log never did;
* ``silent``: nobody reported it;
* ``reported``: a Flagsmith report the recorder signed explains it;
* ``unexplained``: no report and no alert (yet): too close to the end of the log,
  or explained by a webhook that arrived after the snapshot.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .ledger import canonicalize

SNAPSHOT = "flagsmith.snapshot"
REPORTS = ("flagsmith.flag", "flagsmith.audit")
ALERT = "flagtrail.alert"
EXPLAINED = "flagtrail.explained"
COUNTED = "identity_overrides"
VERDICTS = (("UNCORROBORATED_CHANGE", "uncorroborated"), ("SILENT_CHANGE", "silent"))


def _js(keys: Any) -> list[str]:
    return sorted(keys, key=lambda k: k.encode("utf-16-be"))  # the order JS sorts in


def _eq(a: Any, b: Any) -> bool:
    return canonicalize(a) == canonicalize(b)  # as the TypeScript verifier compares


def served(e: dict[str, Any]) -> dict[str, Any]:
    """What a snapshot shows was served; identity overrides become a count."""
    state = e["data"]["state"]
    hidden = {r["path"][2]: r["hidden"] for r in e["redacted"]
              if len(r["path"]) == 4 and r["path"][:2] == ["state", "flags"] and r["path"][3] == COUNTED}
    flags = {}
    for f, v in state["flags"].items():
        flag = dict(v) if isinstance(v, dict) else {}
        if COUNTED in flag:
            shown = flag[COUNTED]
            flag[COUNTED] = (len(shown) if isinstance(shown, dict) else 0) + hidden.get(f, 0)
        flags[f] = flag
    out = {"flags": flags, "segments": state["segments"], "settings": state["settings"]}
    if "experiments" in state:
        out["experiments"] = state["experiments"]
    return out


def walk(a: Any, b: Any, path: list[str], out: list[dict[str, Any]]) -> None:
    if isinstance(a, dict) and isinstance(b, dict):
        for key in _js(set(a) | set(b)):
            sub = [*path, key]
            if key not in a:
                out.append({"op": "added", "path": sub, "before": None, "after": b[key]})
            elif key not in b:
                out.append({"op": "removed", "path": sub, "before": a[key], "after": None})
            else:
                walk(a[key], b[key], sub, out)
    elif not _eq(a, b):
        out.append({"op": "changed", "path": path, "before": a, "after": b})


def _overlaps(path: list[str], other: Any) -> bool:
    if not isinstance(other, str):
        return False
    p = ".".join(path)
    return other == p or other.startswith(p + ".") or p.startswith(other + ".")


def _report(e: dict[str, Any], scope: str) -> dict[str, Any]:
    d = e["data"]
    pick = ("event", "actor", "feature", "log", "after", "freshness")
    hidden = any(r["path"] in (["before"], ["after"]) for r in e["redacted"])
    return {"seq": e["seq"], "at": e["at"], "kind": e["kind"], "scope": scope,
            **{k: d.get(k) for k in pick}, "identity_level": hidden}


def _alert(e: dict[str, Any]) -> dict[str, Any]:
    d = e["data"]
    return {"seq": e["seq"], "at": e["at"], **{k: d.get(k) for k in
                                                 ("code", "severity", "title", "detail", "about")}}


def build(entries: list[dict[str, Any]], env_id: Any, project: Any, window: dict[str, Any],
          until: str | None, mine: set[int], concerns: Callable[[Any], bool],
          problems: list[str]) -> dict[str, Any]:
    from .postmortem_rules import report_scope

    start, end = window["from"], window["to"]

    def within(at: str) -> bool:
        return start <= at and (end is None or at <= end)

    by_seq = {e["seq"]: e for e in entries}
    reports = {e["seq"]: _report(e, report_scope(e["data"], env_id, project) or "")
               for e in entries if e["kind"] in REPORTS and e["seq"] in mine}
    alerts = [e for e in entries if e["kind"] == ALERT and concerns(e["data"])]
    afterwards: dict[int, list[Any]] = {}  # snapshot -> reports linked after it was written
    for e in entries:
        d = e["data"]
        if e["kind"] == EXPLAINED and e["seq"] in mine and type(d.get("snapshot")) is int \
                and isinstance(d.get("explained_by"), list):
            afterwards.setdefault(d["snapshot"], []).extend(d["explained_by"])
    changes: list[dict[str, Any]] = []
    linked: set[int] = set()
    prev: dict[str, Any] | None = None
    for e in entries:
        if e["kind"] != SNAPSHOT or e["seq"] not in mine or "state" not in e["data"]:
            continue
        d = e["data"]
        try:
            now = served(e)
        except (KeyError, TypeError, AttributeError):
            continue  # withheld; already a problem
        if prev is not None and not (type(d.get("previous")) is int and d["previous"] == prev["seq"]):
            problems.append(f"snapshot {e['seq']} names snapshot {d.get('previous')} as the one "
                            f"before it, but the trail's is {prev['seq']}")
        if prev is not None and within(e["at"]):
            changes.extend(_judge(e, prev["state"], now, reports, alerts, afterwards, linked,
                                  entries[0]["seq"], problems))
        prev = {"seq": e["seq"], "state": now}
    shown = [r for s, r in reports.items() if within(r["at"]) or s in linked]

    def late(a: dict[str, Any]) -> bool:  # raised in the settle period about the window
        return within(a["at"]) or (until is not None and a["at"] <= until
                                   and _about_window(a, by_seq, within))

    told = [_alert(a) for a in alerts if late(a)]
    elsewhere = [a for a in entries if a["kind"] == ALERT and not concerns(a["data"])
                 and within(a["at"])]
    actors = _js({r["actor"] for r in shown if isinstance(r["actor"], str)})
    flags = _js({c["path"][1] for c in changes if len(c["path"]) > 1 and c["path"][0] == "flags"})
    count = {v: sum(c["verdict"] == v for c in changes)
             for v in ("reported", "silent", "uncorroborated", "unexplained")}
    return {
        "changes": changes, "reports": shown, "alerts": told,
        "alerts_elsewhere": len(elsewhere),
        "summary": {"changes": len(changes), **count, "flags": flags, "actors": actors,
                    "alerts": len(told),
                    "critical": sum(a["severity"] == "critical" for a in told)},
        "baseline": {"seq": entries[0]["seq"], "at": entries[0]["at"]},
    }


def _about_window(a: dict[str, Any], by_seq: dict[int, Any], within: Callable[[str], bool]) -> bool:
    about = by_seq.get(a["data"].get("about")) if type(a["data"].get("about")) is int else None
    return about is not None and within(about["at"])


def _judge(e: dict[str, Any], before: dict[str, Any], after: dict[str, Any],
           reports: dict[int, dict[str, Any]], alerts: list[dict[str, Any]],
           late: dict[int, list[Any]], linked: set[int], first: int,
           problems: list[str]) -> list[dict[str, Any]]:
    seq = e["seq"]
    raw = e["data"].get("explained_by")
    refs = [s for s in [*(raw if isinstance(raw, list) else []), *late.get(seq, [])]
            if type(s) is int]
    for s in refs:
        if first <= s and s not in reports:
            problems.append(f"snapshot {seq} says report {s} explains it, but entry {s} is no "
                            "report about this environment")
    known = [reports[s] for s in refs if s in reports]  # earlier ones are before the proof
    linked.update(r["seq"] for r in known)
    about = [a for a in alerts if type(a["data"].get("about")) is int and a["data"]["about"] == seq]
    out: list[dict[str, Any]] = []
    diff: list[dict[str, Any]] = []
    walk(before, after, [], diff)
    for c in diff:
        verdict = "reported" if refs else "unexplained"
        for code, name in reversed(VERDICTS):  # the stronger finding wins
            for a in about:
                ctx = a["data"].get("context")
                listed = ctx.get("changes") if isinstance(ctx, dict) else None
                if a["data"].get("code") == code and isinstance(listed, list) and any(
                        _overlaps(c["path"], x.get("path")) for x in listed if isinstance(x, dict)):
                    verdict = name
        flag = c["path"][1] if len(c["path"]) > 1 and c["path"][0] == "flags" else None
        mine = [r["seq"] for r in known if flag is not None and r["feature"] == flag]
        out.append({"seq": seq, "at": e["at"], **c, "flag": flag, "verdict": verdict,
                    "reported_by": mine or [r["seq"] for r in known],
                    "alerts": [a["seq"] for a in about]})
    return out
