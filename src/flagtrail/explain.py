"""Matching what Flagsmith reported against what snapshots observed.

A report (a webhook) explains an observed change only if it names that part of
the state (its scope) and, where the report says what the new value is, the
observed change ends at that value. A "True → False" webhook can never explain
a flag that went from false to true.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .flagsmith.scope import covered

_ANY = object()


@dataclass
class Report:
    seq: int
    at: float      # monotonic
    wall: float    # unix time
    scope: str
    expect: dict[str, Any] = field(default_factory=dict)  # change path -> new value


@dataclass
class Suspect:
    """Changes awaiting a verdict: an explanation (silent) or corroboration (claimed)."""
    seq: int
    env_id: int
    deadline: float
    changes: list[dict[str, Any]] = field(default_factory=list)
    since: float = 0.0  # wall time of the earliest explaining webhook


def expectation(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    """What a flag webhook says the environment-level state now is."""
    after = data.get("after")
    if kind != "flagsmith.flag" or data.get("event") != "FLAG_UPDATED" or not isinstance(after, dict):
        return {}
    if after.get("segment") or after.get("identity") or not data.get("feature"):
        return {}
    return {f"flags.{data['feature']}.enabled": after.get("enabled")}


def explains(report: Report, change: dict[str, Any]) -> bool:
    if not covered([change], [report.scope]):
        return False
    want = report.expect.get(str(change.get("path")), _ANY)
    return want is _ANY or change.get("after") == want


def explained_by(reports: list[Report], change: dict[str, Any]) -> list[Report]:
    return [r for r in reports if explains(r, change)]
