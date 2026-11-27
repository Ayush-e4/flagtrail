"""Who a blast radius is about: identities and their traits, from Flagsmith or a file.

The trail never holds traits, so a population is always *stated*: by Flagsmith's
identities API (the identities it knows now, with their current traits) or by a
file the operator supplies (one JSON object per line: identifier, traits, key).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_IDENTITIES = 2000


def _one(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not isinstance(raw.get("identifier"), str) \
            or not raw["identifier"]:
        raise ValueError("each identity needs an identifier")
    traits = raw.get("traits") or {}
    if not isinstance(traits, dict):
        raise ValueError(f"traits of {raw['identifier']!r} must be an object")
    out = {"identifier": raw["identifier"], "traits": traits}
    if raw.get("key") is not None:
        out["key"] = str(raw["key"])
    return out


def _bounded(people: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out = []
    for p in people:
        if p["identifier"] in seen:
            raise ValueError(f"identity {p['identifier']!r} is listed twice")
        seen.add(p["identifier"])
        out.append(p)
    if not out:
        raise ValueError("the population is empty")
    if len(out) > MAX_IDENTITIES:
        raise ValueError(f"more than {MAX_IDENTITIES} identities; split the population")
    return out


def from_file(path: str) -> list[dict[str, Any]]:
    """JSON Lines, or one JSON array: [{"identifier": ..., "traits": {...}, "key": ...}]."""
    text = Path(path).read_text(encoding="utf-8")
    if text.lstrip().startswith("["):
        rows = json.loads(text)
    else:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not isinstance(rows, list):
        raise ValueError("a population file is JSON Lines or a JSON array")
    return _bounded([_one(r) for r in rows])


def from_flagsmith(client: Any, api_key: str) -> list[dict[str, Any]]:
    """Every identity Flagsmith holds for the environment, with its current traits."""
    try:
        found = client.identities(api_key, MAX_IDENTITIES)
    except Exception as exc:  # FlagsmithError, or more identities than one blast radius takes
        raise ValueError(f"couldn't read Flagsmith's identities: {exc}; state a population "
                         "with --population") from exc
    return _bounded([_one({"identifier": i.get("identifier"), "traits": i.get("traits"),
                           "key": i.get("id")}) for i in found])
