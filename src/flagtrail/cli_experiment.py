"""CLI for experiment proofs: make one, and print a verdict."""

from __future__ import annotations

import argparse
import json
from typing import Any

from .cli_support import _config, _dump, _ledger
from .experiment import experiment_proof
from .sanitize import oneline


def experiment(args: argparse.Namespace) -> int:
    _dump(experiment_proof(_ledger(_config(args)), args.environment, args.experiment), args.output)
    return 0


def _q(v: Any, limit: int = 200) -> str:
    return oneline(json.dumps(v, ensure_ascii=False), limit)


def _when(at: str | None) -> str:
    return at[:19].replace("T", " ") if at else "-"


def _percent(rules: Any) -> str | None:
    """The rollout segment's PERCENTAGE_SPLIT: how many identities are enrolled."""
    if isinstance(rules, dict):
        if rules.get("operator") == "PERCENTAGE_SPLIT":
            return str(rules.get("value"))
        rules = list(rules.values())
    for r in rules if isinstance(rules, list) else []:
        found = _percent(r)
        if found:
            return found
    return None


def split(r: dict[str, Any]) -> str | None:
    """What enrolled users were served when it started, e.g. "blue" 50% / "green" 50%."""
    s = r.get("served_at_start") or {}
    flag = s.get("flag") or {}
    ov = (flag.get("segment_overrides") or {}).get(f"experiment-{r['experiment']['id']}-rollout")
    if not isinstance(ov, dict):
        return None
    variants = [(v.get("value"), float(v.get("weight") or 0))
                for v in ov.get("variants") or [] if isinstance(v, dict)]
    parts = [f"{_q(ov.get('value'))} {100 - sum(w for _, w in variants):g}%",
             *(f"{_q(value)} {w:g}%" for value, w in variants)]
    pct = _percent(json.loads(s["rollout"])) if s.get("rollout") else None
    return " / ".join(parts) + (f", for {oneline(pct, 20)}% of identities" if pct else "")


def print_experiment(r: dict[str, Any]) -> int:
    x, env, plan = r["experiment"], r["environment"], r["plan"] or {}
    print(f"✓ signed record of experiment {x['id']} {_q(x['name'])} in {_q(env.get('project'))} / "
          f"{_q(env.get('name'))} (id {env['id']}), testing flag {_q(x['flag'])}")
    print(f"  registered {_when(r['registered']['at'])} ({oneline(r['registered']['status'], 40)})"
          f" · started {_when(r['started'])} · ended {_when(r['ended'])}"
          f" · {r['entries_checked']} consecutive entries checked")
    print(f"  hypothesis: {_q(plan.get('hypothesis'), 300)}")
    for m in (plan.get("metrics") or {}).values():
        if isinstance(m, dict):
            print(f"  metric: {_q(m.get('name'))} ({oneline(m.get('aggregation'), 40)}), expected "
                  f"to {oneline(m.get('expected_direction'), 40).replace('_', ' ')}")
    if split(r):
        print(f"  split at the start: {split(r)}")
    for e in r["events"]:
        mark = "✗" if e.get("deviation") else " "
        print(f"  {mark} #{e['seq']} {_when(e['at'])}  {oneline(e['what'], 300)}")
    placed = (r["served"] or {}).get("hand_placed", 0)
    print(f"  users placed by hand (identity overrides on the flag): {placed}")
    if r["alerts_in_period"]:
        print(f"  ! {r['alerts_in_period']} alert(s) were raised in this period (contents withheld)")
    for p in r["problems"]:
        print(f"✗ {oneline(p, 300)}")
    if r["clean"]:
        how = "until it completed" if r["ended"] else "so far (still running)"
        print(f"✓ CLEAN: pre-registered, and neither the plan nor what users were served "
              f"changed {how}")
        return 0
    reasons = [*(["not pre-registered: flagtrail first saw it already "
                  f"{r['registered']['status']}"] if not r["pre_registered"] else []),
               *(["it never started"] if not r["started"] else []),
               *r["deviations"], *(["the proof is incomplete"] if r["problems"] else [])]
    print("✗ NOT CLEAN")
    for why in reasons:
        print(f"    - {oneline(why, 300)}")
    return 1
