"""One log entry, and the canonical body its leaf hash is computed over."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import disclose
from .canonical import canonicalize
from .merkle import leaf_hash
from .store import Row


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_body(seq: int, at: str, kind: str, data: Any, v: int = 1) -> bytes:
    """The hashed body. For v2, ``data`` is already the commitment (``disclose.commit``)."""
    return canonicalize({"v": v, "seq": seq, "at": at, "kind": kind, "data": data})


@dataclass(frozen=True)
class Entry:
    seq: int
    at: str
    kind: str
    data: Any
    body: bytes
    leaf_hash: bytes
    salted: Any = None  # v2: the data with its salts, from which disclosures are made

    @classmethod
    def from_body(cls, body: bytes, salted: bytes | None = None) -> Entry:
        """Raises ValueError, and only ValueError, if the row can't be read (the audit
        says why): a damaged row must never take down whatever is reading it."""
        try:
            obj = json.loads(body)
            if obj.get("v") != 2:
                return cls(obj["seq"], obj["at"], obj["kind"], obj["data"], body, leaf_hash(body))
            if not salted:
                raise ValueError("its readable data was deleted")
            tree = json.loads(salted)
            data = disclose.plain(tree)
            return cls(obj["seq"], obj["at"], obj["kind"], data, body, leaf_hash(body), tree)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as exc:
            raise ValueError(f"unreadable entry: {type(exc).__name__}: {exc}"[:300]) from None

    @classmethod
    def from_row(cls, row: Row) -> Entry:
        return cls.from_body(row.body, row.disclosures)

    def to_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "at": self.at, "kind": self.kind, "data": self.data,
                "leaf_hash": self.leaf_hash.hex()}
