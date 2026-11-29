"""Flagsmith, used the ordinary way: the official SDK, remote evaluation, one
identity per signed-in customer. Nothing here knows flagtrail exists."""

from __future__ import annotations

import json
import logging
import os
from functools import cache
from pathlib import Path
from typing import Any

from flagsmith import Flagsmith
from flagsmith.analytics import EventProcessorConfig
from flagsmith.models import DefaultFlag

log = logging.getLogger("showcase.flags")
CONFIG = Path(os.environ.get("SHOWCASE_CONFIG", "/config/config.json"))


@cache
def config() -> dict[str, Any]:
    return dict(json.loads(CONFIG.read_text(encoding="utf-8")))


def _fallback(name: str) -> DefaultFlag:
    """If Flagsmith can't be reached, the safe choice: everything off."""
    log.warning("Flagsmith unreachable; %s falls back to off", name)
    return DefaultFlag(enabled=False, value=None)


@cache
def client(app: str) -> Flagsmith:
    api = config()["flagsmith_api"]
    events: dict[str, Any] = {}
    if app == "pinewick":  # Experimentation: exposures and purchases go to the self-hosted API
        events = {"enable_events": True, "event_processor_config": EventProcessorConfig(
            events_api_url=api.removesuffix("v1/"), flush_interval_seconds=5)}
    return Flagsmith(environment_key=config()[app]["environment_key"], api_url=api,
                     request_timeout_seconds=3, default_flag_handler=_fallback, **events)


def for_customer(app: str, identifier: str, traits: dict[str, Any]) -> Any:
    return client(app).get_identity_flags(identifier, traits=traits)


def experiment(app: str, feature: str, identifier: str, traits: dict[str, Any]) -> Any:
    """Evaluate the experiment's flag where the customer sees it: records the exposure."""
    return client(app).get_experiment_flag(feature, identifier, traits=traits)


def track(app: str, event: str, identifier: str, value: float) -> None:
    client(app).track_event(event, identifier=identifier, value=value)


def number(value: Any, default: int) -> int:
    try:
        return int(float(str(value).replace(",", "")))
    except (TypeError, ValueError):
        return default
