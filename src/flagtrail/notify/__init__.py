"""Notifications: Slack, Telegram, email, PagerDuty and a generic webhook, each with its own
minimum severity.

One worker thread delivers messages in the order they were raised (a change, then
the alert about it), retrying each a few times. Delivery is best effort: the
trail already holds the record, so a channel that is down loses nothing but the
nudge. A slow channel never stalls recording.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Sequence
from typing import Any

from ..sanitize import oneline
from .channels import Channel, DeliveryError, PagerDuty, Slack, Telegram, Webhook
from .email import Email
from .message import Message, changes_of, level, link

__all__ = ["Channel", "Email", "Message", "Notifier", "PagerDuty", "Slack", "Telegram", "Webhook",
           "changes_of", "channels_from", "level", "link"]

log = logging.getLogger("flagtrail.notify")
MAX_QUEUE = 1000


class Notifier:
    def __init__(self, channels: Sequence[Channel] = (), timeout: float = 5.0,
                 backoff: Sequence[float] = (1.0, 4.0)) -> None:
        self.channels = list(channels)
        self.timeout = timeout
        self.backoff = list(backoff)  # waits between attempts: len + 1 attempts in all
        self._queue: queue.Queue[Message] = queue.Queue(MAX_QUEUE)
        self._worker: threading.Thread | None = None
        self._lock = threading.Lock()

    def send(self, msg: Message) -> None:
        if not any(c.wants(msg) for c in self.channels):
            return
        with self._lock:
            if self._worker is None:
                self._worker = threading.Thread(target=self._run, name="flagtrail-notify",
                                                daemon=True)
                self._worker.start()
        try:
            self._queue.put_nowait(msg)
        except queue.Full:
            log.error("notification queue full; dropped: %s", oneline(msg.title, 200))

    def _run(self) -> None:
        while True:
            msg = self._queue.get()
            for ch in self.channels:
                if ch.wants(msg):
                    self._try(ch, msg)
            self._queue.task_done()

    def _try(self, ch: Channel, msg: Message) -> str | None:
        """None if delivered, else the last error (safe to log)."""
        error = None
        for wait in [*self.backoff, None]:
            try:
                ch.deliver(msg, self.timeout)
                return None
            except DeliveryError as exc:
                error = str(exc)
            except Exception as exc:  # a bug in a channel must not kill the worker
                error = f"{ch.name}: {type(exc).__name__}"
            if wait is not None:
                time.sleep(wait)
        log.error("notification not delivered (%s): %s", error, oneline(msg.title, 200))
        return error

    def drain(self, timeout: float = 10.0) -> None:
        """Wait until everything queued has been tried (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.01)

    def check(self, msg: Message) -> dict[str, str | None]:
        """Send to every channel now, whatever its level: channel -> error or None."""
        return {ch.name: self._try(ch, msg) for ch in self.channels}


def channels_from(cfg: Any) -> list[Channel]:
    """The channels a Config sets up (see config.py: FLAGTRAIL_SLACK_WEBHOOK, ...)."""
    out: list[Channel] = []
    if cfg.slack_webhook:
        out.append(Slack("slack", level(cfg.slack_min), url=cfg.slack_webhook))
    if cfg.telegram_bot_token and cfg.telegram_chat_id:
        out.append(Telegram("telegram", level(cfg.telegram_min), token=cfg.telegram_bot_token,
                            chat_id=cfg.telegram_chat_id, api=cfg.telegram_api))
    if cfg.smtp_host and cfg.email_to:
        if cfg.smtp_tls not in ("starttls", "ssl", "none"):
            raise ValueError("FLAGTRAIL_SMTP_TLS must be starttls, ssl or none")
        out.append(Email("email", level(cfg.email_min, "critical"), host=cfg.smtp_host,
                         port=cfg.smtp_port, sender=cfg.smtp_from or f"flagtrail@{cfg.smtp_host}",
                         to=cfg.email_to, user=cfg.smtp_user, password=cfg.smtp_password,
                         tls=cfg.smtp_tls))
    if cfg.pagerduty_routing_key:  # pages a person: critical only unless told otherwise
        out.append(PagerDuty("pagerduty", level(cfg.pagerduty_min, "critical"),
                             routing_key=cfg.pagerduty_routing_key, api=cfg.pagerduty_api))
    if cfg.alert_webhook:
        out.append(Webhook("webhook", level(cfg.webhook_min, "info"), url=cfg.alert_webhook))
    return out
