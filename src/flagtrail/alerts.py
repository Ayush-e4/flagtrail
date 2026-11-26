"""Alert delivery: Slack, generic JSON webhooks, and the log.

Every alert is also written into the trail itself (kind ``flagtrail.alert``),
so the alert history is as tamper-evident as everything else.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import asdict, dataclass, field
from typing import Any

from .http import post_json, redact
from .sanitize import oneline, slack

log = logging.getLogger("flagtrail.alerts")


@dataclass
class Alert:
    code: str
    severity: str  # critical | warning | info
    title: str
    detail: str = ""
    seq: int | None = None
    context: dict[str, Any] = field(default_factory=dict)


class Alerter:
    def __init__(self, slack_url: str | None = None, webhook_url: str | None = None,
                 dashboard_url: str | None = None, timeout: float = 5.0) -> None:
        self.slack_url = slack_url
        self.webhook_url = webhook_url
        self.dashboard_url = dashboard_url
        self.timeout = timeout

    def send(self, alert: Alert) -> None:
        log.warning("[%s] %s: %s", alert.severity.upper(), oneline(alert.title, 300),
                    oneline(alert.detail, 2000))
        # Deliver off-thread: a slow chat API must never stall capture.
        threading.Thread(target=self._deliver, args=(alert,), daemon=True).start()

    def _deliver(self, alert: Alert) -> None:
        if self.slack_url:
            self._post(self.slack_url, self._slack(alert))
        if self.webhook_url:
            self._post(self.webhook_url, {"source": "flagtrail", **asdict(alert)})

    def _slack(self, alert: Alert) -> dict[str, Any]:
        icons = {"critical": ":rotating_light:", "warning": ":warning:"}
        icon = icons.get(alert.severity, ":information_source:")
        text = f"{icon} *{slack(alert.title, 300)}*"
        if alert.detail:
            text += f"\n{slack(alert.detail, 2500)}"
        if self.dashboard_url:
            link = self.dashboard_url.rstrip("/")
            if alert.seq is not None:
                link += f"/#entry-{alert.seq}"
            text += f"\n<{link}|Open in flagtrail>"
        return {"text": text, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]}

    def _post(self, url: str, payload: dict[str, Any]) -> None:
        try:
            post_json(url, payload, self.timeout)
        except Exception as exc:  # delivery is best effort; the trail has the record
            log.error("alert delivery to %s failed: %s", redact(url), oneline(exc, 300))
