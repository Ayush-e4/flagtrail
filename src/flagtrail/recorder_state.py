"""What the recorder remembers about each environment between polls."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

__all__ = ["BASELINE_EVERY", "EnvState"]


@dataclass
class EnvState:
    hash: str
    state: dict[str, Any]
    seq: int
    disclosable: bool = True  # False: written before attestations; record one fresh baseline
    wall: float = 0.0  # when it was written (Unix time)

BASELINE_EVERY = 86400.0  # re-snapshot an unchanged environment daily: proofs start ≤ a day early
