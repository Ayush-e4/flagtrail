"""CLI for change-management reports: Markdown for the auditor, CSV of every change,
and the proof file they can check without trusting the host."""

from __future__ import annotations

import argparse
import csv
import json
from typing import Any

from .cli_postmortem import _md, _when
from .cli_support import _config, _dump, _ledger, _trust
from .compliance import compliance as make_compliance
from .compliance import verify_compliance
from .sanitize import oneline

__all__ = ["compliance", "lines", "print_compliance", "write_csv"]

RESULT = {"passed": "✓ passed", "exceptions": "✗ {n} exception(s)", "not_assessed": "– not assessed"}
WHO = {"person": "", "api_key": " (API key)", "unknown": " (nobody named)"}
HOW = {"reported": "reported", "silent": "**silent**", "uncorroborated": "**uncorroborated**",
       "unexplained": "**unexplained**"}


def compliance(args: argparse.Namespace) -> int:
    cfg = _config(args)
    trusted = _trust(cfg, args.key)
    ledger = _ledger(cfg)
    ledger.verifiers = trusted
    bundle = make_compliance(ledger, args.environment, args.start, args.end)
    if args.output:
        _dump(bundle, args.output)
    result = verify_compliance(json.loads(json.dumps(bundle)), *trusted)
    if args.csv:
        write_csv(result, args.csv)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["complete"] else 1
    return print_compliance(result, args.output)


def _what(c: dict[str, Any]) -> str:
    where = ".".join(c["path"])
    if c["op"] == "added":
        return f"{where} added: {json.dumps(c['after'], ensure_ascii=False)}"
    if c["op"] == "removed":
        return f"{where} removed"
    return (f"{where}: {json.dumps(c['before'], ensure_ascii=False)} → "
            f"{json.dumps(c['after'], ensure_ascii=False)}")


def write_csv(r: dict[str, Any], path: str) -> None:
    """The population of changes, one row each, as auditors sample from."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["time_utc", "snapshot", "flag", "change", "verdict", "made_by",
                    "attribution", "reports", "alerts"])
        for c in r["changes"]:
            w.writerow([c["at"], c["seq"], c["flag"] or "", oneline(_what(c), 2000), c["verdict"],
                        "; ".join(c["actors"]), c["attribution"] or "",
                        " ".join(str(s) for s in c["reported_by"]),
                        " ".join(str(s) for s in c["alerts"])])


def lines(r: dict[str, Any], proof: str | None = None) -> list[str]:
    env, s, p = r["environment"], r["summary"], r["period"]
    name = oneline(f"{env.get('project')} / {env.get('name')}", 200)
    out = [f"# Change-management report: {name}", "",
           f"{_when(p['from'])} to {_when(p['to'])}. Every line below was checked against the "
           f"signed log ({r['entries_checked']} entries in {r['parts']} part(s), log "
           f"{oneline(r['origin'], 120)}, size {r['signed_size']}).", "", "## Controls", "",
           "| Control | Evidence for | Result |", "|---|---|---|"]
    for c in r["controls"]:
        out.append(f"| {c['title']} | {' · '.join(c['clauses'])} | "
                   f"{RESULT[c['status']].format(n=c['exceptions'])} |")
    by = s["by_attribution"]
    out += ["", "## Summary", "",
            f"- {s['changes']} change(s) to what users were served: {by['person']} by named "
            f"people, {by['api_key']} with an API key, {by['unknown']} by nobody named, "
            f"{s['changes'] - sum(by.values())} never properly reported",
            "- made by: " + (", ".join(_md(a, 80) for a in s["people"]) or "nobody named"),
            f"- {len(r['reports'])} report(s) from Flagsmith, {len(r['alerts'])} alert(s)",
            f"- {s['exceptions']} exception(s); {s['controls_passed']} of "
            f"{s['controls_assessed']} controls passed", "", "## Exceptions", ""]
    out += [f"- {_when(x['at'])}" + (f", #{x['seq']}" if x["seq"] is not None else "")
            + f": **{x['kind']}**" + (f" {_md('.'.join(x['path']), 100)}" if x["path"] else "")
            + f": {_md(x['detail'], 300)}" + _explained(x) for x in r["exceptions"]] or ["- none"]
    out += ["", "## Every change", "", "| When (UTC) | Change | Made by | How |", "|---|---|---|---|"]
    out += [f"| {_when(c['at'])} | {_md(_what(c), 160)} | "
            f"{', '.join(_md(a, 60) for a in c['actors']) or '–'}{WHO.get(c['attribution'] or '', '')} "
            f"| {HOW[c['verdict']]} |" for c in r["changes"]] or ["| – | no change | | |"]
    out += ["", "## Verdict", ""]
    out += (["- ✓ complete: every entry of the log in the period was checked; nothing about "
             "this environment was left out"] if r["complete"] else
            [f"- ✗ incomplete: {_md(x, 300)}" for x in r["problems"]])
    if proof:
        out.append(f"- check it yourself, without trusting this host: `flagtrail check {proof}` "
                   "or the npm `flagtrail-verify`")
    return out


def print_compliance(r: dict[str, Any], proof: str | None = None) -> int:
    for line in lines(r, proof):
        print(line)
    return 0 if r["complete"] else 1


def _explained(x: dict[str, Any]) -> str:
    """"; explained afterwards by alice@shop.com (verified)": the exception stays one."""
    who = [_md(e["by"], 80) + (" (verified)" if e["by_verified"] else " (stated)")
           for e in x.get("explained_by", [])]
    return f"; explained afterwards by {', '.join(who)}" if who else ""
