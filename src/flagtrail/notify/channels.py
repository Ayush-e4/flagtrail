"""Chat, paging and webhook channels: Slack, Telegram, PagerDuty and a generic webhook.

Each renders a Message in its own format, escaping the untrusted parts, and
delivers it. A channel's secret is part of its URL (a Slack webhook's path, a
Telegram bot token), so errors name the channel, never the URL.
"""

from __future__ import annotations

import html
import urllib.error
from dataclasses import dataclass, field
from typing import Any

from ..http import post_json
from ..sanitize import clip, oneline, slack, term
from .message import LEVELS, Message


class DeliveryError(Exception):
    """Delivery failed; the text is safe to log (no URL, no secret)."""


def _post(name: str, url: str, payload: Any, timeout: float) -> None:
    try:
        post_json(url, payload, timeout)
    except urllib.error.HTTPError as exc:
        raise DeliveryError(f"{name}: HTTP {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise DeliveryError(f"{name}: {type(exc).__name__}") from None


@dataclass
class Channel:
    name: str
    min_severity: str

    def wants(self, msg: Message) -> bool:
        return LEVELS[msg.severity] >= LEVELS[self.min_severity]

    def deliver(self, msg: Message, timeout: float) -> None:
        raise NotImplementedError


@dataclass
class Slack(Channel):
    url: str = ""

    def render(self, msg: Message) -> dict[str, Any]:
        plain = clip(term(msg.title, 300), 140).replace("<", "‹").replace(">", "›")
        title = f"{msg.icon} {plain}"  # header text is plain: no <!channel>, no <url|text>
        facts = [("Environment", msg.environment), ("Made by", msg.actor),
                 ("Alert", msg.code), ("Severity", msg.severity)]
        blocks: list[dict[str, Any]] = [
            {"type": "header", "text": {"type": "plain_text", "text": title}},
            {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{slack(v, 200)}"}
                                           for k, v in facts if v]}]
        if msg.changes:
            lines = "\n".join(f"• `{slack(c, 300)}`" for c in msg.changes)
            if msg.more:
                lines += f"\n…and {msg.more} more"
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": lines}})
        elif msg.detail:
            blocks.append({"type": "section",
                           "text": {"type": "mrkdwn", "text": slack(msg.detail, 2500)}})
        foot = "Recorded in flagtrail's signed log"
        if msg.seq is not None:
            foot += f" as entry #{msg.seq} · check it: `{msg.proof}`"
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": foot}]})
        if msg.link:
            blocks.append({"type": "actions", "elements": [{
                "type": "button", "text": {"type": "plain_text", "text": "Open in flagtrail"},
                "url": msg.link}]})
        return {"text": f"{msg.icon} {slack(msg.title, 300)}", "blocks": blocks}

    def deliver(self, msg: Message, timeout: float) -> None:
        _post("slack", self.url, self.render(msg), timeout)


@dataclass
class Telegram(Channel):
    token: str = ""
    chat_id: str = ""
    api: str = "https://api.telegram.org"

    def render(self, msg: Message) -> str:
        def e(v: Any, limit: int = 300) -> str:
            return html.escape(term(v, limit), quote=False)

        out = [f"{msg.icon} <b>{e(msg.title)}</b>"]
        out += [f"<b>{k}:</b> {e(v, 200)}" for k, v in (
            ("Environment", msg.environment), ("Made by", msg.actor), ("Alert", msg.code)) if v]
        if msg.changes:
            out += [f"• <code>{e(c)}</code>" for c in msg.changes]
            if msg.more:
                out.append(f"…and {msg.more} more")
        elif msg.detail:
            out.append(e(msg.detail, 1500))
        if msg.seq is not None:
            out.append(f"<i>Signed log entry #{msg.seq}</i> · <code>{e(msg.proof)}</code>")
        if msg.link:
            out.append(f'<a href="{html.escape(msg.link)}">Open in flagtrail</a>')
        while len("\n".join(out)) > 4000 and len(out) > 2:  # never cut inside a tag
            out.pop(len(out) // 2)
        return "\n".join(out)

    def deliver(self, msg: Message, timeout: float) -> None:
        _post("telegram", f"{self.api.rstrip('/')}/bot{self.token}/sendMessage",
              {"chat_id": self.chat_id, "text": self.render(msg), "parse_mode": "HTML",
               "disable_web_page_preview": True}, timeout)


PD_SEVERITY = {"critical": "critical", "warning": "warning", "info": "info"}


@dataclass
class PagerDuty(Channel):
    """Events API v2: a trigger per alert, deduplicated by its entry, so a retry (or a
    restart that resends) never pages twice."""
    routing_key: str = field(default="", repr=False)
    api: str = "https://events.pagerduty.com/v2/enqueue"

    def render(self, msg: Message) -> dict[str, Any]:
        details: dict[str, Any] = {k: v for k, v in (
            ("environment", msg.environment), ("made_by", msg.actor), ("changes", msg.changes),
            ("more_changes", msg.more or None), ("signed_log_entry", msg.seq),
            ("check_it", msg.proof), ("detail", term(msg.detail, 2000) or None)) if v}
        which = msg.seq if msg.seq is not None else oneline(msg.title, 200)
        event: dict[str, Any] = {
            "routing_key": self.routing_key, "event_action": "trigger",
            "dedup_key": f"flagtrail-{msg.code or msg.kind}-{which}",
            "payload": {"summary": oneline(msg.title, 1000), "source": "flagtrail",
                        "severity": PD_SEVERITY[msg.severity], "component": msg.environment,
                        "class": msg.code or msg.kind, "custom_details": details},
        }
        if msg.link:
            event["links"] = [{"href": msg.link, "text": "Open in flagtrail"}]
        return event

    def deliver(self, msg: Message, timeout: float) -> None:
        _post("pagerduty", self.api, self.render(msg), timeout)


@dataclass
class Webhook(Channel):
    url: str = ""

    def deliver(self, msg: Message, timeout: float) -> None:
        _post("webhook", self.url, msg.payload(), timeout)
