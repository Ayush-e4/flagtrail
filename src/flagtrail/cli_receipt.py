"""CLI for receipts: make one for an identity, and print a verdict."""

from __future__ import annotations

import argparse
import json
from typing import Any

from .cli_support import _config, _dump, _ledger
from .keyfile import load_signer
from .receipt import receipt as make_receipt
from .sanitize import oneline

REASONS = {"IDENTITY_OVERRIDE": "set for this identity by hand", "DEFAULT": "the flag's default"}


def _trait(text: str) -> tuple[str, Any]:
    """k=v: v is read as JSON when it parses (5, true, null, "007"), else as text."""
    name, sep, raw = text.partition("=")
    if not sep or not name:
        raise argparse.ArgumentTypeError(f"a trait is name=value, not {text!r}")
    try:
        value = json.loads(raw)
    except ValueError:
        value = raw
    if isinstance(value, (dict, list)):
        value = raw
    return name, value


def receipt(args: argparse.Namespace) -> int:
    start = args.at or args.start
    if not start:
        raise SystemExit("flagtrail receipt: give --at TIME, or --from TIME [--to TIME]")
    end = args.at if args.at else args.end
    cfg = _config(args)
    ledger = _ledger(cfg)
    ledger.signer = load_signer(cfg.signing_key, cfg.key_file)  # it keys the identity index
    bundle = make_receipt(ledger, args.environment, args.flag, args.identity,
                          start, end, traits=dict(args.trait or []), key=args.identity_key)
    _dump(bundle, args.output)
    return 0


def _q(v: Any, limit: int = 200) -> str:
    return oneline(json.dumps(v, ensure_ascii=False), limit)


def reason(served: dict[str, Any]) -> str:
    r = str(served.get("reason") or "")
    if r.startswith("TARGETING_MATCH; segment="):
        why = f"in segment {r.split('=', 1)[1]}"
    elif r.startswith("SPLIT"):
        why = "by percentage split" + (f" ({r.split(';', 1)[1].strip()})" if ";" in r else "")
    else:
        why = REASONS.get(r, r or "unknown")
    return oneline(why, 200)


def served_text(s: dict[str, Any] | None) -> str:
    if s is None:
        return "(can't be evaluated from this snapshot)"
    state = "on" if s.get("enabled") else "off"
    return f"{state}, value {_q(s.get('value'))}: {reason(s)}"


def print_receipt(r: dict[str, Any]) -> int:
    env, who = r["environment"], r["identity"]
    print(f"✓ signed receipt for identity {_q(who['identifier'])}, flag {_q(r['flag'])} in "
          f"{_q(env.get('project'))} / {_q(env.get('name'))} (id {env['id']})")
    w = r["window"]
    print(f"  from {w['from']} until {w['to'] or 'the end of the signed log'}, "
          f"{r['entries_checked']} consecutive entries checked")
    traits = who.get("traits") or {}
    stated = ", ".join(f"{oneline(k, 60)}={_q(v, 80)}" for k, v in traits.items()) or "none"
    print(f"  traits (stated by whoever made the receipt): {stated}")
    for p in r["served"]:
        print(f"  #{p['seq']} {p['at'][:19].replace('T', ' ')}  {served_text(p['served'])}")
    if r["traits_unstated"]:
        print("  ! read by the flag's segments, but not stated, so evaluated as not set: "
              + ", ".join(oneline(t, 60) for t in r["traits_unstated"]))
    if r["alerts_in_period"]:
        print(f"  ! {r['alerts_in_period']} alert(s) were raised in this period (contents withheld)")
    for problem in r["problems"]:
        print(f"✗ {oneline(problem, 300)}")
    if r["complete"]:
        print("✓ complete: every snapshot in the period was evaluated, and no override for "
              "this identity was left out")
        return 0
    print("✗ incomplete: see above")
    return 1
