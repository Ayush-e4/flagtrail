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
EXPERIMENT = "@experiment:"  # + id: that experiment and its rollout segment, nothing else
METRIC = "@metric:"  # + id: that metric's definition, wherever an experiment uses it

# Feature names as they appear in Flagsmith audit messages, e.g.
# "... for feature 'x' and identity 'y'", "New version published for feature: x",
# "New Flag / Remote Config created: x".
_FEATURE_RES = [re.compile(p) for p in (
    r"feature '([^']+)'", r"for feature: (\S+)", r"Remote Config (?:created|updated|deleted): (\S+)")]


def scope(data: dict[str, Any]) -> str | None:
    """A feature name, ``@segments``, ``@settings``, ``@experiment:<id>``, or None
    (explains nothing)."""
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
    oid = data.get("object_id")
    if kind == "EXPERIMENT" and isinstance(oid, int):
        return f"{EXPERIMENT}{oid}"
    if kind == "METRIC" and isinstance(oid, int):
        return f"{METRIC}{oid}"
    return None


def project_wide(s: str) -> bool:
    """Segments belong to the project, so they change in every environment's state."""
    return s.startswith(EXPERIMENT)


def logical(path: str) -> str:
    """Where an evaluation key lives in the state it belongs to: ``eval.flags.F.key`` is
    part of flag F, ``eval.segments.S.overrides.F`` of F's override for segment S."""
    parts = path.split(".")
    if parts[0] != "eval" or len(parts) < 2:
        return path
    if parts[1] == "flags":
        return ".".join(["flags", *parts[2:]])
    if parts[1] == "segments" and len(parts) >= 5 and parts[3] == "overrides":
        return ".".join(["flags", parts[4], "segment_overrides", parts[2], *parts[5:]])
    if parts[1] == "segments":
        return ".".join(["segments", *parts[2:]])
    return ".".join(["settings", *parts[1:]])


def _explained(path: str, scopes: set[str]) -> bool:
    parts = logical(path).split(".")
    if SEGMENTS in scopes and (parts[0] == "segments" or "segment_overrides" in parts):
        return True
    if SETTINGS in scopes and parts[0] in ("settings", "environment"):
        return True
    if len(parts) >= 2 and parts[0] == "segments" and parts[1].startswith("experiment-") \
            and parts[1].endswith("-rollout") and f"{EXPERIMENT}{parts[1][11:-8]}" in scopes:
        return True  # Flagsmith names an experiment's rollout segment experiment-<id>-rollout
    if len(parts) >= 2 and parts[0] == "experiments":
        if f"{EXPERIMENT}{parts[1]}" in scopes:
            return True
        return len(parts) >= 4 and parts[2] == "metrics" and f"{METRIC}{parts[3]}" in scopes
    return len(parts) >= 2 and parts[0] == "flags" and parts[1] in scopes


def covered(changes: Iterable[dict[str, Any]], scopes: Iterable[str | None]) -> bool:
    """True if every change is explained by one of ``scopes``. None scopes are ignored."""
    named = {s for s in scopes if s}
    return all(_explained(str(c.get("path", "")), named) for c in changes)


def unexplained(changes: list[dict[str, Any]], scopes: Iterable[str | None]) -> list[dict[str, Any]]:
    named = [s for s in scopes if s]
    return [c for c in changes if not covered([c], named)]
