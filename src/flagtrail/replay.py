"""Replay protection for Flagsmith webhooks.

Flagsmith signs the body but puts no nonce or timestamp in the signature
header, so a captured webhook stays validly signed forever. Replaying an old
"flag enabled" event could make a later silent change look reported. Two
checks close that:

* **duplicates**: a body already received is acknowledged but not recorded;
* **freshness**: an event whose own timestamp is too old, or in the future,
  is recorded for the record but explains nothing.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any

FRESH, STALE, FUTURE, UNDATED = "fresh", "stale", "future", "undated"


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def event_time(kind: str, data: dict[str, Any]) -> float | None:
    """When Flagsmith says the event happened, as a Unix time, if it says."""
    raw = data.get("created") if kind == "flagsmith.audit" else data.get("changed")
    if not isinstance(raw, str):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class ReplayGuard:
    def __init__(self, max_age: float = 300.0, max_skew: float = 60.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.max_age = max_age
        self.max_skew = max_skew
        self.clock = clock
        self._seen: dict[str, float] = {}  # digest -> when we received it

    def remember(self, digest: str, received: float | None = None) -> None:
        self._seen[digest] = self.clock() if received is None else received

    def is_duplicate(self, digest: str) -> bool:
        self._prune()
        return digest in self._seen

    def freshness(self, when: float | None) -> str:
        if when is None:
            return UNDATED
        now = self.clock()
        if when > now + self.max_skew:
            return FUTURE
        if when < now - self.max_age:
            return STALE
        return FRESH

    def _prune(self) -> None:
        # A duplicate older than this is rejected as stale anyway, so memory stays bounded.
        horizon = self.clock() - 2 * (self.max_age + self.max_skew)
        if len(self._seen) > 1000:
            self._seen = {d: t for d, t in self._seen.items() if t >= horizon}
