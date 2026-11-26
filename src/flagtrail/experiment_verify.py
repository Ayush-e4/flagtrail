"""Checking an experiment proof (see experiment.py): pure, offline, and fail closed.

A proof answers, from signed entries alone, whether one Flagsmith experiment was
run the way it was planned:

1. **Pre-registered:** the trail saw the plan (hypothesis, metrics, and the
   direction each should move) before the experiment started.
2. **Plan frozen:** the plan didn't change once it started.
3. **Serving frozen:** what users were served didn't change while it ran: the
   flag, its split and overrides, and the rollout segment that picks who's in.
4. **No hand-placing:** no identity overrides were added or removed meanwhile.
   Only their number is shown, never who.

It is built on an attestation of the experiment's flag, so every entry in the
period is proven and nothing can be left out.
"""

from __future__ import annotations

import json
from typing import Any

from .attest_verify import SNAPSHOT, open_attestation
from .flagsmith.snapshot import describe, diff
from .ledger import ProofError, canonicalize

FORMAT = "flagtrail-experiment-v1"
COUNTED = ("identity_overrides",)
PLAN = ("flag", "hypothesis", "metrics")
ENDED = "completed"


def verify_experiment(bundle: Any, *verifiers: Any,
                      expect: dict[str, Any] | None = None) -> dict[str, Any]:
    """The experiment's verdict, or ProofError (and only ProofError).

    ``expect`` may hold ``experiment`` (id or name) and ``environment``."""
    try:
        result = _verify(bundle, verifiers)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ProofError(f"malformed experiment proof: {exc}") from exc
    if expect:
        _bind(result, expect)
    return result


def _bind(r: dict[str, Any], expect: dict[str, Any]) -> None:
    x, env = r["experiment"], r["environment"]
    want = expect.get("experiment")
    if want is not None and str(want).strip() not in (x["id"], x["name"]):
        raise ProofError(f"this proof is about experiment {x['id']} ({json.dumps(x['name'])}), "
                         f"not {want}")
    names = {str(env["id"]), str(env["name"]), f"{env['project']}/{env['name']}"}
    if expect.get("environment") is not None and str(expect["environment"]).strip() not in names:
        raise ProofError(f"this proof is about {env['project']}/{env['name']}, not "
                         f"{expect['environment']}")


def _changes(before: Any, after: Any) -> str:
    out = []
    for c in diff({"x": before}, {"x": after}):
        path = str(c["path"])
        out.append(describe({**c, "path": path[2:] if path.startswith("x.") else "everything"}))
    return "; ".join(out)


def _verify(b: Any, verifiers: tuple[Any, ...]) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail experiment proof")
    xid = b["experiment_id"]
    if not isinstance(xid, str) or not (xid.isascii() and xid.isdigit()):
        raise ProofError("malformed experiment id")
    att, entries = open_attestation(b["attestation"], verifiers, COUNTED)
    flag, env_id = att["flag"], att["environment"]["id"]
    problems, deviations, events = list(att["problems"]), [], []
    points = {p["seq"]: p for p in att["timeline"]}
    seg = f"experiment-{xid}-rollout"
    first: dict[str, Any] | None = None
    plan = served = status = started = ended = name = at_start = None
    point: dict[str, Any] | None = None
    for e in entries:
        point = points.get(e["seq"], point)  # the timeline keeps only changes
        d = e["data"]
        if e["kind"] != SNAPSHOT or not isinstance(d, dict) or d.get("environment_id") != env_id \
                or type(d.get("environment_id")) is not type(env_id):
            continue
        seq, at = e["seq"], e["at"]
        x, rollout = _opened(e, xid, seg, problems)
        if x is None:
            if first is not None and ended is None:
                deviations.append(f"snapshot {seq}: the experiment is missing (deleted, or "
                                  "whoever made this proof withheld it)")
            continue
        name = x.get("name")
        if first is None:
            first = {"seq": seq, "at": at, "status": x.get("status")}
            events.append({"seq": seq, "at": at, "what": f"registered ({x.get('status')})",
                           "deviation": False})
        now = {k: x.get(k) for k in PLAN}
        if plan is not None and now != plan:  # once started, the plan is the record: even
            what = f"plan changed: {_changes(plan, now)}"  # after the end, it can't be edited
            if started is not None:
                deviations.append(f"snapshot {seq}: {what}, after the experiment started")
            events.append({"seq": seq, "at": at, "what": what, "deviation": started is not None})
        plan = now
        if x.get("status") != status:
            if status is not None:  # the first status is part of the registration
                events.append({"seq": seq, "at": at, "what": f"status: {x.get('status')}",
                               "deviation": False})
            status = x.get("status")
            if status == "running" and started is None:
                started = at
            if status == ENDED and ended is None:
                ended = at
        live = {"flag": point["state"] if point and point.get("disclosed") else None,
                "rollout": rollout, "hand_placed": (point or {}).get("counts", {}).get(COUNTED[0], 0)}
        if at_start is None and started is not None:
            at_start = live  # the start sets the baseline: Flagsmith enables the rollout then
        elif started is not None and ended in (None, at) and live != served:
            what = f"served changed while {status}: {_changes(served, live)}"
            deviations.append(f"snapshot {seq}: {what}")
            events.append({"seq": seq, "at": at, "what": what, "deviation": True})
        served = live
    if first is None:
        raise ProofError(f"no snapshot in this proof shows experiment {xid}")
    if plan is not None and plan.get("flag") is not None and plan["flag"] != flag:  # hidden:
        # a problem already
        raise ProofError(f"experiment {xid} tests {json.dumps(plan.get('flag'))}, but this "
                         f"proof attests {json.dumps(flag)}")
    if ended is None and att["window"]["to"] is not None:
        problems.append("the proof stops before the experiment ended")
    pre = first["status"] == "created"
    return {
        "format": FORMAT, "origin": att["origin"], "signed_size": att["signed_size"],
        "experiment": {"id": xid, "name": name, "flag": flag},
        "environment": att["environment"], "window": att["window"],
        "registered": first, "pre_registered": pre, "started": started, "ended": ended,
        "plan": plan, "served_at_start": at_start, "served": served, "events": events,
        "deviations": deviations,
        "complete": not problems, "problems": problems,
        "clean": not problems and pre and started is not None and not deviations,
        "entries_checked": att["entries_checked"], "alerts_in_period": att["alerts_in_period"],
        "covers": att["covers"],
    }


def _opened(e: dict[str, Any], xid: str, seg: str,
            problems: list[str]) -> tuple[dict[str, Any] | None, Any]:
    """The experiment and its rollout segment as this snapshot discloses them."""
    state = e["data"].get("state")
    state = state if isinstance(state, dict) else {}
    xs, segs = state.get("experiments"), state.get("segments")
    x = xs.get(xid) if isinstance(xs, dict) else None
    rollout = segs.get(seg) if isinstance(segs, dict) else None
    for r in e["redacted"]:
        p = r["path"]
        if p[:3] == ["state", "experiments", xid] or p[:3] == ["state", "segments", seg]:
            problems.append(f"snapshot {e['seq']} withholds part of {'.'.join(p[1:3])}")
    return (x if isinstance(x, dict) else None), canonicalize(rollout).decode() if rollout else None

