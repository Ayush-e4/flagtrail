"""Alerts, and the notifications they (and reported changes) send.

Every alert is also written into the trail itself (kind ``flagtrail.alert``),
so the alert history is as tamper-evident as everything else. Delivery to
people (Slack, Telegram, email, webhooks) is in notify/.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .notify import Message, Notifier, changes_of, link
from .sanitize import oneline

log = logging.getLogger("flagtrail.alerts")


@dataclass
class Alert:
    code: str
    severity: str  # critical | warning | info
    title: str
    detail: str = ""
    seq: int | None = None
    context: dict[str, Any] = field(default_factory=dict)
    environment: str | None = None


class Alerter:
    def __init__(self, notifier: Notifier | None = None, dashboard_url: str | None = None) -> None:
        self.notifier = notifier or Notifier()
        self.dashboard_url = dashboard_url

    def message(self, alert: Alert) -> Message:
        changes, more = changes_of(alert.context.get("changes"))
        return Message("alert", alert.severity, alert.title, alert.detail, code=alert.code,
                       environment=alert.environment, seq=alert.seq, changes=changes, more=more,
                       link=link(self.dashboard_url, alert.seq))

    def send(self, alert: Alert) -> None:
        log.warning("[%s] %s: %s", alert.severity.upper(), oneline(alert.title, 300),
                    oneline(alert.detail, 2000))
        self.notifier.send(self.message(alert))

    def change(self, environment: str, actors: list[str], changes: list[dict[str, Any]],
               seq: int) -> None:
        """A change Flagsmith reported: the feed of everyday changes (severity info)."""
        if not changes:
            return
        lines, more = changes_of(changes)
        who = ", ".join(actors) or "unknown"
        self.notifier.send(Message(
            "change", "info", f"{who} changed {environment}", code=None,
            environment=environment, actor=who, seq=seq, changes=lines, more=more,
            link=link(self.dashboard_url, seq)))

    def explained(self, environment: str, by: str, verified: bool, text: str,
                  changes: list[dict[str, Any]], seq: int, about: int) -> None:
        """Someone explained a change nobody reported (severity info)."""
        lines, more = changes_of(changes)
        who = by if verified else f"{by} (unverified)"
        about_it = "\n".join(f"  - {x}" for x in lines) + (f"\n  …and {more} more" if more else "")
        self.notifier.send(Message(  # the words go in detail, which every channel shows
            "explanation", "info", f"{who} explained a change to {environment}",
            f"“{text}”\n\nThe change (snapshot #{about}):\n{about_it}", code="EXPLAINED",
            environment=environment, actor=who, seq=seq, link=link(self.dashboard_url, about)))


def change_feed(rec: Any, env_id: int, reports: list[Any], changes: list[dict[str, Any]],
                seq: int) -> None:
    """Tell people about changes Flagsmith reported, naming who from the signed reports.
    (A report its audit log later contradicts raises UNCORROBORATED_CHANGE after this.)"""
    env = rec.environments.get(env_id)
    where = f"{env.project_name} / {env.name}" if env else f"environment {env_id}"
    actors: list[str] = []
    for r in reports:
        e = rec.ledger.get(r.seq)
        a = e.data.get("actor") if e is not None and isinstance(e.data, dict) else None
        if isinstance(a, str) and a not in ("", "unknown") and a not in actors:
            actors.append(a)
    rec.alerter.change(where, actors, changes, seq)
