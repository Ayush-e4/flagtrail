"""Flagsmith experiments, recorded in the same snapshot as the flags they test.

An experiment's plan (its hypothesis and the metrics it is judged on, each with the
direction it is expected to move) and its lifecycle (started, paused, completed) live
in Flagsmith's database, not in the environment document SDKs read. flagtrail adds
them to every snapshot, so a plan edited after the results came in shows as a
change, and one edited directly in the database as a silent change.
"""

from __future__ import annotations

from typing import Any

from .client import FlagsmithClient, FlagsmithError

KEY = "experiments"


def fetch(client: FlagsmithClient, api_key: str) -> dict[str, Any] | None:
    """The environment's experiments, or None where experimentation is off."""
    try:
        experiments = client.experiments(api_key)
        metrics = client.metrics(api_key)
    except FlagsmithError as exc:
        if exc.status in (403, 404):  # EXPERIMENTATION_ENABLED is off, or not this version
            return None
        raise
    return normalize(experiments, metrics)


def _text(v: Any) -> str | None:
    return v if isinstance(v, str) else None


def normalize(experiments: list[dict[str, Any]], metrics: list[dict[str, Any]]) -> dict[str, Any]:
    definitions = {m["id"]: m for m in metrics if isinstance(m, dict) and isinstance(m.get("id"), int)}
    out: dict[str, Any] = {}
    for e in experiments:
        if not isinstance(e, dict) or not isinstance(e.get("id"), int) or isinstance(e["id"], bool):
            continue
        feature = e.get("feature")
        judged: dict[str, Any] = {}
        for m in e.get("metrics") or []:
            mid = m.get("metric") if isinstance(m, dict) else None
            if not isinstance(mid, int):
                continue
            d = definitions.get(mid, {})
            judged[str(mid)] = {
                "name": _text(m.get("metric_name")), "aggregation": _text(m.get("aggregation")),
                "direction": _text(m.get("direction")),
                "expected_direction": _text(m.get("expected_direction")),
                "definition": d.get("definition"), "description": _text(d.get("description")),
            }
        out[str(e["id"])] = {
            "name": _text(e.get("name")),
            "flag": _text(feature.get("name")) if isinstance(feature, dict) else None,
            "hypothesis": _text(e.get("hypothesis")), "status": _text(e.get("status")),
            "created_at": _text(e.get("created_at")), "started_at": _text(e.get("started_at")),
            "ended_at": _text(e.get("ended_at")), "metrics": judged,
        }
    return out


def merge(state: dict[str, Any], found: dict[str, Any] | None) -> dict[str, Any]:
    return state if found is None else {**state, KEY: found}
