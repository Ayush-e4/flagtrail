"""CLI for postmortems: make one, check it here, and print it as Markdown."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .cli_support import _config, _dump, _ledger, _trust
from .ledger import canonicalize
from .postmortem import earliest, verify_postmortem
from .postmortem import postmortem as make_postmortem
from .queries import parse_time
from .sanitize import oneline

UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
VERDICT = {"reported": "reported", "silent": "**SILENT: nobody reported it**",
           "uncorroborated": "**UNCORROBORATED: Flagsmith's audit log never recorded it**",
           "unexplained": "no report linked (yet)"}


def duration(text: str) -> timedelta:
    m = re.fullmatch(r"(\d{1,6})([smhd])", text.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"a duration is like 30m, 2h or 1d, not {text!r}")
    return timedelta(seconds=int(m.group(1)) * UNITS[m.group(2)])


def postmortem(args: argparse.Namespace) -> int:
    if bool(args.last) == bool(args.start):
        raise SystemExit("flagtrail postmortem: give --from TIME [--to TIME], or --last 2h")
    cfg = _config(args)
    ledger = _ledger(cfg)
    start = args.start
    if args.last:  # "the last 2 hours", or as much of them as the trail has seen
        start = parse_time((datetime.now(timezone.utc) - args.last).isoformat())
        first = earliest(ledger, args.environment)
        start = max(start, first) if first else start
    bundle = make_postmortem(ledger, args.environment, start, args.end)
    if args.output:
        _dump(bundle, args.output)
    keys = _trust(cfg, args.key)  # checked here, as anyone receiving the file would
    result = verify_postmortem(json.loads(json.dumps(bundle)), *keys)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["complete"] else 1
    return print_postmortem(result)


def _md(v: Any, limit: int = 120) -> str:
    """A value as inline code, safe in a terminal and in Markdown."""
    text = v if isinstance(v, str) else canonicalize(v).decode()
    return "`" + oneline(text, limit).replace("`", "'") + "`"


def _when(at: str | None) -> str:
    return f"{at[:19].replace('T', ' ')} UTC" if at else "now"


def _change(c: dict[str, Any]) -> str:
    where = ".".join(c["path"])
    if c["op"] == "added":
        what = f"{_md(where)} added: {_md(c['after'])}"
    elif c["op"] == "removed":
        what = f"{_md(where)} removed (was {_md(c['before'])})"
    else:
        what = f"{_md(where)}: {_md(c['before'])} → {_md(c['after'])}"
    by = ", ".join(f"#{s}" for s in c["reported_by"])
    tail = f" (report {by})" if by and c["verdict"] == "reported" else ""
    return f"- {_when(c['at'])}, snapshot #{c['seq']}: {what}: {VERDICT[c['verdict']]}{tail}"


def lines(r: dict[str, Any]) -> list[str]:
    env, s, w = r["environment"], r["summary"], r["window"]
    name = f"{env.get('project')} / {env.get('name')}"
    out = [f"# Postmortem: {oneline(name, 200)}", "",
           f"{_when(w['from'])} to {_when(w['to'])}. Every line below was checked against "
           f"the signed log ({r['entries_checked']} consecutive entries, log "
           f"{oneline(r['origin'], 120)}, size {r['signed_size']}).", "", "## Summary", ""]
    bad = s["silent"] + s["uncorroborated"]
    out.append(f"- {s['changes']} change(s) to what was served"
               + (f", **{bad} that Flagsmith never properly reported**" if bad else ""))
    if s["flags"]:
        out.append("- flags touched: " + ", ".join(_md(f, 80) for f in s["flags"]))
    out.append("- made by: " + (", ".join(_md(a, 80) for a in s["actors"]) or "nobody reported"))
    out.append(f"- {s['alerts']} alert(s), {s['critical']} critical"
               + (f"; {r['alerts_elsewhere']} more about other environments"
                  if r["alerts_elsewhere"] else ""))
    out += ["", "## What changed", ""]
    out += [_change(c) for c in r["changes"]] or ["- nothing: what was served stayed the same"]
    out += ["", "## What Flagsmith reported", ""]
    for p in r["reports"]:
        what = p.get("event") or p.get("log") or p["kind"]
        who = " for one customer (who: withheld)" if p["identity_level"] else ""
        out.append(f"- {_when(p['at'])}, #{p['seq']}: {_md(p.get('actor') or 'unknown', 80)} "
                   f"{_md(what, 160)}" + (f" on {_md(p['feature'], 80)}" if p.get("feature") else "")
                   + who + ("" if p.get("freshness") in (None, "fresh") else
                            f" ({oneline(p['freshness'], 20)}: may be a replay)"))
    if not r["reports"]:
        out.append("- nothing")
    out += ["", "## Alerts", ""]
    out += [f"- {_when(a['at'])}, #{a['seq']}: **{oneline(a.get('code'), 60)}** "
            f"({oneline(a.get('severity'), 20)}): {oneline(a.get('title'), 200)}"
            for a in r["alerts"]] or ["- none"]
    out += ["", "## Verdict", ""]
    out += [f"- ✗ {oneline(p, 300)}" for p in r["problems"]]
    out.append("- ✓ complete: nothing about this environment in that window was left out"
               if r["complete"] else "- ✗ incomplete: see above")
    return out


def print_postmortem(r: dict[str, Any]) -> int:
    print("\n".join(lines(r)))
    return 0 if r["complete"] else 1
