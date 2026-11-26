"""Human-friendly terminal output."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from .flagsmith.snapshot import describe
from .ledger import Report

_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def red(t: str) -> str:
    return _c("31;1", t)


def green(t: str) -> str:
    return _c("32;1", t)


def yellow(t: str) -> str:
    return _c("33", t)


def dim(t: str) -> str:
    return _c("2", t)


def headline(e: dict[str, Any]) -> str:
    raw = e.get("data")
    d: dict[str, Any] = raw if isinstance(raw, dict) else {}
    kind = e.get("kind", "")
    if kind == "flagsmith.flag":
        if d.get("event") == "NEW_VERSION_PUBLISHED":
            return f"{d.get('actor')} published a new version of {d.get('feature')}"
        b, a = d.get("before") or {}, d.get("after") or {}
        change = f"{b.get('enabled')} → {a.get('enabled')}" if a else "deleted"
        return f"{d.get('actor')} changed {d.get('feature')} in {d.get('environment')}: {change}"
    if kind == "flagsmith.audit":
        return f"{d.get('actor')}: {d.get('log')}"
    if kind == "flagsmith.snapshot":
        changes = d.get("changes") or []
        lines = ", ".join(describe(c) for c in changes[:3])
        more = f" (+{len(changes) - 3} more)" if len(changes) > 3 else ""
        return f"{d.get('environment')} snapshot: {lines}{more}"
    if kind == "flagtrail.alert":
        return f"ALERT {d.get('title')}"
    return json.dumps(d, ensure_ascii=False)[:100]


def print_entry(e: dict[str, Any], *, brief: bool) -> None:
    flag = red("ALERT") if e.get("kind") == "flagtrail.alert" else dim(e.get("kind", ""))
    print(f"{dim('#' + str(e.get('seq')).ljust(5))} {dim(str(e.get('at'))[:19])}  {flag}  {headline(e)}")
    if not brief:
        print(json.dumps(e.get("data"), indent=2, ensure_ascii=False))
        print(dim(f"leaf hash {e.get('leaf_hash')}"))


def print_report(r: Report) -> None:
    print(f"trail   {r.origin}")
    print(f"entries {r.size}  sealed {r.sealed_size}  checkpoints checked {r.checkpoints_checked}")
    print(f"sources {', '.join(r.sources)}")
    for f in r.findings:
        tag = {"critical": red("✗ " + f.code), "warning": yellow("! " + f.code)}.get(
            f.severity, dim("· " + f.code))
        where = f" [entry {f.seq}]" if f.seq is not None else (
            f" [entries {f.first}..{f.last}]" if f.first is not None else "")
        print(f"  {tag}{where}: {f.message}" + (dim(f"  ({f.source})") if f.source else ""))
    print(green("✓ VERIFIED: history is intact") if r.ok else red("✗ TAMPERING DETECTED"))
