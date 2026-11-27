"""Checking a change-management report (see compliance.py): pure, offline, fail closed.

Each part is a postmortem, checked as one (postmortem_verify.py). The report
needs, beyond that, that the parts are for one environment of one log and join
up: the first window starts when the period does, each starts where the one
before ended, the last ends when the period does, and the entries they prove
leave no gap in the log. From the parts alone it derives every change, report
and alert in the period (each counted once), the stretches where the trail
recorded nothing (monitoring gaps), and the controls (compliance_controls.py).
"""

from __future__ import annotations

from itertools import pairwise
from typing import Any

from .blast_verify import micros
from .compliance_controls import assess
from .ledger import ProofError, canonicalize
from .postmortem_verify import TIME, verify_postmortem

FORMAT = "flagtrail-compliance-v1"
MAX_PARTS = 400
MAX_GAP_US = 30 * 60 * 1_000_000  # the recorder writes a heartbeat every 10 minutes
MAX_PROBLEMS = 100


def verify_compliance(bundle: Any, *verifiers: Any, expect: dict[str, Any] | None = None,
                      max_gap_us: int = MAX_GAP_US) -> dict[str, Any]:
    """The checked report, or ProofError (and only ProofError).

    ``expect`` may hold ``environment``, ``from`` and ``to``."""
    try:
        result = _verify(bundle, verifiers, max_gap_us)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError,
            OverflowError) as exc:
        raise ProofError(f"malformed compliance report: {exc}") from exc
    if expect:
        _bind(result, expect)
    return result


def _bind(r: dict[str, Any], expect: dict[str, Any]) -> None:
    from .queries import parse_time

    env = r["environment"]
    names = {str(env["id"]), str(env["name"]), f"{env['project']}/{env['name']}"}
    if expect.get("environment") is not None and str(expect["environment"]).strip() not in names:
        raise ProofError(f"this report is about {env['project']}/{env['name']}, not "
                         f"{expect['environment']}")
    for key in ("from", "to"):
        if key in expect:
            want = parse_time(expect[key]) if expect[key] else None
            if want != r["period"][key]:
                raise ProofError(f"this report covers {key} {r['period'][key]}, not {want}")


def _period(b: dict[str, Any]) -> dict[str, Any]:
    p = b.get("period")
    if not isinstance(p, dict) or set(p) != {"from", "to"} or not isinstance(p["from"], str) \
            or not TIME.fullmatch(p["from"]) or not (p["to"] is None or (
                isinstance(p["to"], str) and TIME.fullmatch(p["to"]) and p["to"] > p["from"])):
        raise ProofError("a compliance report states its period: from, and to (or null)")
    return p


def _verify(b: Any, verifiers: tuple[Any, ...], max_gap_us: int) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail compliance report")
    period, parts = _period(b), b.get("parts")
    if not isinstance(parts, list) or not 1 <= len(parts) <= MAX_PARTS:
        raise ProofError(f"a compliance report holds 1 to {MAX_PARTS} parts")
    timeline: dict[int, tuple[str, str]] = {}
    results: list[dict[str, Any]] = []
    problems: list[str] = []
    for n, part in enumerate(parts):
        seen: list[tuple[int, str, str]] = []
        r = verify_postmortem(part, *verifiers, timeline=seen)
        if results and (r["origin"] != results[0]["origin"]
                        or canonicalize(r["environment"]["id"])
                        != canonicalize(results[0]["environment"]["id"])):
            raise ProofError(f"part {n + 1} is about another log or environment")
        want = period["from"] if n == 0 else results[-1]["window"]["to"]
        if r["window"]["from"] != want:
            raise ProofError(f"part {n + 1} starts at {r['window']['from']}, not {want}: "
                             "the parts must join up")
        if results and min(s for s, _, _ in seen) > max(timeline) + 1:
            raise ProofError(f"part {n + 1} leaves entries out of the log before it")
        timeline.update({s: (at, kind) for s, at, kind in seen})
        problems += [f"part {n + 1}: {p}" for p in r["problems"]]
        results.append(r)
    if results[-1]["window"]["to"] != period["to"]:
        raise ProofError("the last part ends before the period does")
    merged = _merge(results)
    unique = list(dict.fromkeys(problems))
    out = {
        "format": FORMAT, "origin": results[0]["origin"],
        "signed_size": max(r["signed_size"] for r in results),
        "environment": results[-1]["environment"], "period": period, "parts": len(results),
        **merged, "gaps": _gaps(timeline, period, results[-1]["covers"], max_gap_us),
        "max_gap_us": max_gap_us, "entries_checked": len(timeline),
        "complete": not unique,
        "problems": unique[:MAX_PROBLEMS] + ([f"and {len(unique) - MAX_PROBLEMS} more"]
                                             if len(unique) > MAX_PROBLEMS else []),
    }
    return {**out, **assess(out)}


def _merge(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Every change, report and alert once (a window's ends are in both parts)."""
    changes: dict[bytes, dict[str, Any]] = {}
    reports: dict[int, dict[str, Any]] = {}
    alerts: dict[int, dict[str, Any]] = {}
    elsewhere = 0
    for r in results:
        for c in r["changes"]:
            changes.setdefault(canonicalize([c["seq"], c["path"]]), c)
        reports.update({x["seq"]: x for x in r["reports"]})
        alerts.update({x["seq"]: x for x in r["alerts"]})
        elsewhere += r["alerts_elsewhere"]
    return {"changes": sorted(changes.values(), key=lambda c: (c["seq"], canonicalize(c["path"]))),
            "reports": [reports[s] for s in sorted(reports)],
            "alerts": [alerts[s] for s in sorted(alerts)], "alerts_elsewhere": elsewhere}


def _gaps(timeline: dict[int, tuple[str, str]], period: dict[str, Any], covers: dict[str, Any],
          max_gap_us: int) -> list[dict[str, Any]]:
    """Stretches of the period longer than ``max_gap_us`` in which the log has no entry:
    the recorder (which writes a heartbeat every 10 minutes) wasn't running."""
    end = period["to"] if period["to"] is not None else covers["to"]
    times = sorted({at for at, _ in timeline.values() if period["from"] <= at <= end})
    points = [period["from"], *times, end]
    out = []
    for a, b in pairwise(points):
        us = micros(b) - micros(a)
        if us > max_gap_us:
            out.append({"from": a, "to": b, "us": us})
    return out
