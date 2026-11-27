"""One notification, whatever channel carries it: what happened, where, who, and the
signed entry that proves it.

Everything in a message except its fixed wording comes from Flagsmith users (flag
names, actors, audit text) and is untrusted: each channel escapes it for its own
format (channels.py, email.py).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

LEVELS = {"info": 0, "warning": 1, "critical": 2}
ICONS = {"critical": "🚨", "warning": "⚠️", "info": "✅"}
MAX_CHANGES = 8


def level(name: str | None, default: str = "warning") -> str:
    name = (name or default).strip().lower()
    if name not in LEVELS:
        raise ValueError(f"unknown severity {name!r}: use info, warning or critical")
    return name


def _value(v: Any) -> str:
    text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return text if len(text) <= 80 else text[:79] + "…"


def change_line(c: dict[str, Any]) -> str:
    """'flags.banner_text.enabled: true → false', from a snapshot change."""
    path = c.get("path")
    where = ".".join(str(p) for p in path) if isinstance(path, list) else str(path or "")
    op = c.get("op")
    if op == "added":
        return f"{where} added: {_value(c.get('after'))}"
    if op == "removed":
        return f"{where} removed (was {_value(c.get('before'))})"
    if op == "baseline":
        return "first snapshot"
    return f"{where}: {_value(c.get('before'))} → {_value(c.get('after'))}"


@dataclass
class Message:
    kind: str  # "alert" | "change" | "explanation"
    severity: str  # info | warning | critical
    title: str
    detail: str = ""
    code: str | None = None
    environment: str | None = None
    actor: str | None = None
    seq: int | None = None
    changes: list[str] = field(default_factory=list)
    more: int = 0  # changes not listed
    link: str | None = None

    @property
    def icon(self) -> str:
        kinds = {"change": "📝", "explanation": "💬"}
        return kinds.get(self.kind) or ICONS.get(self.severity, "ℹ️")

    @property
    def proof(self) -> str | None:
        """How anyone checks it: the entry is in the signed log once the next checkpoint
        is written, seconds after the message."""
        return f"flagtrail prove {self.seq}" if self.seq is not None else None

    def payload(self) -> dict[str, Any]:
        """The generic webhook's JSON (also what the old alert webhook sent, plus more)."""
        return {"source": "flagtrail", "kind": self.kind, "code": self.code,
                "severity": self.severity, "title": self.title, "detail": self.detail,
                "environment": self.environment, "actor": self.actor, "seq": self.seq,
                "changes": self.changes, "more_changes": self.more, "link": self.link}


def changes_of(raw: Any) -> tuple[list[str], int]:
    items = [c for c in raw if isinstance(c, dict)] if isinstance(raw, list) else []
    return [change_line(c) for c in items[:MAX_CHANGES]], max(0, len(items) - MAX_CHANGES)


def link(dashboard: str | None, seq: int | None) -> str | None:
    if not dashboard:
        return None
    base = dashboard.rstrip("/")
    return f"{base}/#entry-{seq}" if seq is not None else base
