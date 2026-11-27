"""Change-management reports: every change to an environment over an audit period.

    flagtrail compliance Production --from 2026-07-01 --to 2026-10-01

An auditor checking change management (SOC 2 CC8.1, ISO/IEC 27001:2022 A.8.32)
asks for the complete population of changes in the period, who made each one,
and every change that went around the process. A postmortem (postmortem.py)
already proves that for a window from consecutive signed entries; a period of
months is too long for one, so the report is consecutive postmortems ("parts"),
each window starting where the last ended. compliance_verify.py checks the
parts join up and derives the report, and the controls, from them alone.

The recorder snapshots an unchanged environment once a day, so a part reaches
back at most a day before its window. Parts with too many entries are halved.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from . import postmortem as pm
from .blast_verify import micros
from .compliance_verify import FORMAT, MAX_PARTS, verify_compliance
from .ledger import Ledger, ProofError
from .queries import parse_time

__all__ = ["FORMAT", "compliance", "verify_compliance"]

TOO_BIG = "more than"  # postmortem.py's refusal of a window with too many entries


def _time(us: int) -> str:
    t = datetime.fromtimestamp(us // 1_000_000, tz=timezone.utc).replace(microsecond=us % 1_000_000)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compliance(ledger: Ledger, environment: str, start: str, end: str | None = None
               ) -> dict[str, Any]:
    """The report's proof: consecutive postmortems from ``start`` to ``end`` (None: the end
    of the signed log)."""
    start = parse_time(start)
    end = parse_time(end) if end else None
    tail = ledger.get(ledger.size - 1) if ledger.size else None
    if tail is None:
        raise ValueError("the trail is empty")
    stop = end or tail.at
    if stop <= start:
        raise ValueError("the period ends before it starts")
    parts: list[dict[str, Any]] = []
    tries = [0]

    def make(lo: str, hi: str, last: bool) -> None:
        tries[0] += 1
        if len(parts) >= MAX_PARTS or tries[0] > 8 * MAX_PARTS:
            raise ValueError(f"the period needs more than {MAX_PARTS} parts (or a day of the "
                             "log is too busy for one); ask for a shorter period")
        try:
            parts.append(pm.postmortem(ledger, environment, lo, None if last and end is None else hi))
        except ProofError as exc:
            a, b = micros(lo), micros(hi)
            if TOO_BIG not in str(exc) or b - a < 2:
                raise
            mid = _time((a + b) // 2)
            make(lo, mid, False)
            make(mid, hi, last)

    make(start, stop, True)
    return {"format": FORMAT, "environment": environment, "period": {"from": start, "to": end},
            "parts": parts}
