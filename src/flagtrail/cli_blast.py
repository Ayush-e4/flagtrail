"""CLI for blast radius: who got what for one flag over a window, and for how long."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from typing import Any

from .blast import blast as make_blast
from .blast import verify_blast
from .cli_postmortem import duration
from .cli_support import _config, _dump, _ledger, _trust
from .config import Config
from .flagsmith import population
from .keyfile import load_signer
from .postmortem import earliest
from .queries import parse_time, resolve_environment
from .sanitize import oneline

__all__ = ["blast", "duration", "people", "print_blast"]


def people(cfg: Config, ledger: Any, environment: str, path: str | None
           ) -> tuple[list[dict[str, Any]], str]:
    """The population: a file, or every identity Flagsmith holds for the environment."""
    if path:
        return population.from_file(path), f"file:{oneline(path, 200)}"
    if not cfg.flagsmith_url or not cfg.flagsmith_token:
        raise ValueError("give --population FILE, or set FLAGTRAIL_FLAGSMITH_URL and "
                         "FLAGTRAIL_FLAGSMITH_TOKEN to read Flagsmith's identities")
    from .flagsmith.client import FlagsmithClient

    client = FlagsmithClient(cfg.flagsmith_url, cfg.flagsmith_token)
    env_id = resolve_environment(ledger, environment)
    env = next((e for e in client.environments() if str(e.id) == env_id), None)
    if env is None:
        raise ValueError(f"Flagsmith has no environment {environment!r}")
    return population.from_flagsmith(client, env.api_key), "flagsmith identities (current traits)"


def blast(args: argparse.Namespace) -> int:
    cfg = _config(args)
    ledger = _ledger(cfg)
    ledger.signer = load_signer(cfg.signing_key, cfg.key_file)  # it keys the identity index
    start, end = args.at or args.start, args.at or args.end
    if args.last:
        start = parse_time((datetime.now(timezone.utc) - args.last).isoformat())
        first = earliest(ledger, args.environment)
        start = max(start, first) if first else start
    if not start:
        raise SystemExit("flagtrail blast: give --from TIME [--to TIME], --at TIME or --last 30m")
    pop, source = people(cfg, ledger, args.environment, args.population)
    bundle = make_blast(ledger, args.environment, args.flag, start, end, pop, source)
    if args.output:
        _dump(bundle, args.output)
    result = verify_blast(json.loads(json.dumps(bundle)), *_trust(cfg, args.key))
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["complete"] else 1
    return print_blast(result)


def span(us: int) -> str:
    """Microseconds as a person reads them: 850ms, 14m 3s, 2h 5m."""
    s = us // 1_000_000
    if s < 1:
        return f"{us // 1000}ms"
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60}s"
    return f"{s // 3600}h {s % 3600 // 60}m"


def served(o: dict[str, Any]) -> str:
    state = "on" if o["enabled"] else "off"
    value = oneline(json.dumps(o["value"], ensure_ascii=False), 80)
    return state if o["value"] is None else f"{state}, value {value}"


def print_blast(r: dict[str, Any]) -> int:
    env, pop, w = r["environment"], r["population"], r["window"]
    print(f"✓ blast radius of {oneline(json.dumps(r['flag']), 120)} in "
          f"{oneline(env.get('project'), 100)} / {oneline(env.get('name'), 100)} (id {env['id']})")
    print(f"  {pop['identities']} identities, stated by {oneline(pop['source'], 200)}")
    print(f"  from {w['from']} until {w['to'] or 'the end of the signed log'}, "
          f"{r['entries_checked']} consecutive entries checked")
    for o in r["outcomes"]:
        print(f"  {served(o)}: {o['identities']} identities, for up to {span(o['longest_us'])} "
              f"each ({span(o['identity_us'])} in all), from {o['first_at'][:19].replace('T', ' ')}")
    print(f"  {r['changed']} identities were served something different during the window")
    if len(r["periods"]) > 1:
        print("  periods:")
        for p in r["periods"]:
            parts = " · ".join(f"{served(s)}: {s['identities']}" for s in p["served"])
            print(f"    {p['from'][11:19]} for {span(p['us'])}: {parts}"
                  + (f" · unevaluated: {p['unevaluated']}" if p["unevaluated"] else ""))
    if r["traits_unstated"]:
        print("  ! read by the flag's segments but not stated for every identity, so evaluated "
              "as not set: " + ", ".join(oneline(t, 60) for t in r["traits_unstated"]))
    if r["alerts_in_period"]:
        print(f"  ! {r['alerts_in_period']} alert(s) were raised in this period (contents withheld)")
    for problem in r["problems"]:
        print(f"✗ {oneline(problem, 300)}")
    if r["complete"]:
        print("✓ complete: every identity was evaluated at every snapshot, and no override "
              "was left out")
        return 0
    print("✗ incomplete: see above")
    return 1
