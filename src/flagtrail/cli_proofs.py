"""CLI commands that make and check proofs: prove, attest, check."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from . import attest as att
from . import blast as bl
from . import compliance as co
from . import experiment as ex
from . import postmortem as pm
from . import receipt as rc
from .cli_blast import print_blast
from .cli_compliance import print_compliance
from .cli_experiment import print_experiment
from .cli_postmortem import print_postmortem
from .cli_receipt import print_receipt
from .cli_support import _config, _dump, _ledger, _origin, _trust
from .config import Config
from .ledger import (
    ProofError,
    canonicalize,
    disclose,
    inclusion_bundle,
    verify_consistency_bundle,
    verify_inclusion_bundle,
)
from .sanitize import oneline, term


def prove(args: argparse.Namespace) -> int:
    reveal = [disclose.parse_path(p) for p in args.reveal] if args.reveal else None
    _dump(inclusion_bundle(_ledger(_config(args)), args.seq, reveal), args.output)
    return 0


def attest(args: argparse.Namespace) -> int:
    bundle = att.attestation(_ledger(_config(args)), args.environment, args.flag, args.start,
                             args.end, segments=args.segments, identities=args.identities)
    _dump(bundle, args.output)
    return 0


def check(args: argparse.Namespace) -> int:
    bundle = json.loads(Path(args.file).read_text(encoding="utf-8"))
    keys = _trust(Config.from_env(), args.key)
    origin = _origin(Config.from_env(), args)
    try:
        fmt = bundle.get("format") if isinstance(bundle, dict) else None
        wrapped = fmt in (ex.FORMAT, rc.FORMAT, bl.FORMAT)
        top = bundle.get("attestation") if wrapped else bundle
        if fmt == co.FORMAT and isinstance(bundle.get("parts"), list) and bundle["parts"]:
            top = bundle["parts"][0]  # every part is checked against the same log
        if not isinstance(top, dict) or top.get("origin") != origin:
            raise ProofError(f"the proof is for log {top.get('origin')!r}, expected {origin!r}"
                             if isinstance(top, dict) else "not a proof bundle")
        if fmt == rc.FORMAT:
            asked = {"identity": args.identity, "flag": args.flag, "environment": args.env}
            return print_receipt(rc.verify_receipt(
                bundle, *keys, expect={k: v for k, v in asked.items() if v is not None}))
        if fmt == bl.FORMAT:
            asked = {"flag": args.flag, "environment": args.env, "from": args.start, "to": args.end}
            return print_blast(bl.verify_blast(
                bundle, *keys, expect={k: v for k, v in asked.items() if v is not None}))
        if fmt == co.FORMAT:
            asked = {"environment": args.env, "from": args.start, "to": args.end}
            return print_compliance(co.verify_compliance(
                bundle, *keys, expect={k: v for k, v in asked.items() if v is not None}))
        if fmt == pm.FORMAT:
            asked = {"environment": args.env, "from": args.start, "to": args.end}
            return print_postmortem(pm.verify_postmortem(
                bundle, *keys, expect={k: v for k, v in asked.items() if v is not None}))
        if fmt == ex.FORMAT:
            asked = {"experiment": args.experiment, "environment": args.env}
            return print_experiment(ex.verify_experiment(
                bundle, *keys, expect={k: v for k, v in asked.items() if v is not None}))
        if bundle.get("format") == "flagtrail-consistency-v1":
            old, new = verify_consistency_bundle(bundle, *keys)
            print(f"✓ the log at size {new} is an untouched extension of the log at size {old}")
        elif bundle.get("format") == att.FORMAT:
            asked = {"flag": args.flag, "environment": args.env, "from": args.start, "to": args.end}
            expect = {k: v for k, v in asked.items() if v is not None}
            return _print_attestation(att.verify_attestation(bundle, *keys, expect=expect))
        else:
            entry = verify_inclusion_bundle(bundle, *keys)
            what = oneline(f"{entry['seq']} ({entry['kind']}, {entry['at']})", 200)
            print(f"✓ entry {what} is in the signed log")
            print(term(json.dumps(entry["data"], indent=2, ensure_ascii=False), 200_000))
            for r in entry.get("redacted", []):
                where = ".".join(str(p) for p in r["path"]) or "(top level)"
                print(f"  withheld: {r['hidden']} field(s) of {oneline(where, 200)}")
    except ProofError as exc:
        print(f"✗ proof rejected: {oneline(exc)}")
        return 1
    return 0


def _print_attestation(r: dict[str, Any]) -> int:
    env = r["environment"]
    name = oneline(f"{env.get('project')} / {env.get('name')} (id {env['id']})", 200)
    w = r["window"]
    until = w["to"] or "the end of the signed log"
    print(f"✓ signed history of {oneline(r['flag'], 120)!s} in {name}")
    print(f"  from {w['from']} until {until}, {r['entries_checked']} consecutive entries checked")
    for p in r["timeline"]:
        if not p["disclosed"]:
            print(f"  #{p['seq']} {p['at'][:19]}  (not disclosed)")
            continue
        extra = f"  [withheld: {', '.join(p['withheld'])}]" if p["withheld"] else ""
        print(f"  #{p['seq']} {p['at'][:19]}  {oneline(canonicalize(p['state']).decode(), 300)}{extra}")
    if r["alerts_in_period"]:
        print(f"  ! {r['alerts_in_period']} alert(s) were raised in this period (contents "
              "withheld; ask the operator)")
    for problem in r["problems"]:
        print(f"✗ {oneline(problem, 300)}")
    if r["complete"]:
        print("✓ complete: no change to this flag in that period was left out")
        return 0
    return 1
