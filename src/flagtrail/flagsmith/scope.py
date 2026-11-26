"""Which part of an environment's served state a reported event accounts for.

A webhook or audit record only ever explains the changes it names. An event
whose scope can't be worked out explains *nothing*: a vague event must never
become a wildcard that hides an unrelated change.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

SEGMENTS = "@segments"
SETTINGS = "@settings"

# Feature names as they appear in Flagsmith audit messages, e.g.
# "... for feature 'x' and identity 'y'", "New version published for feature: x",
# "New Flag / Remote Config created: x".
_FEATURE_RES = [re.compile(p) for p in (
    r"feature '([^']+)'", r"for feature: (\S+)", r"Remote Config (?:created|updated|deleted): (\S+)")]


def scope(data: dict[str, Any]) -> str | None:
    """A feature name, ``@segments``, ``@settings``, or None (explains nothing)."""
    if data.get("feature"):
        return str(data["feature"])
    for rx in _FEATURE_RES:
        m = rx.search(str(data.get("log") or ""))
        if m:
            return m.group(1)
    kind = data.get("object_type")
    if kind == "SEGMENT":
        return SEGMENTS
    if kind == "ENVIRONMENT":
        return SETTINGS
    return None


def _explained(path: str, scopes: set[str]) -> bool:
    parts = path.split(".")
    if SEGMENTS in scopes and (parts[0] == "segments" or "segment_overrides" in parts):
        return True
    if SETTINGS in scopes and parts[0] in ("settings", "environment"):
        return True
    return len(parts) >= 2 and parts[0] == "flags" and parts[1] in scopes


def covered(changes: Iterable[dict[str, Any]], scopes: Iterable[str | None]) -> bool:
    """True if every change is explained by one of ``scopes``. None scopes are ignored."""
    named = {s for s in scopes if s}
    return all(_explained(str(c.get("path", "")), named) for c in changes)


def unexplained(changes: list[dict[str, Any]], scopes: Iterable[str | None]) -> list[dict[str, Any]]:
    named = [s for s in scopes if s]
    return [c for c in changes if not covered([c], named)]
