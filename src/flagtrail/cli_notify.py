"""CLI for notifications: send a test message to every configured channel."""

from __future__ import annotations

import argparse

from .cli_support import _config
from .notify import Message, Notifier, channels_from, link

SETUP = ("no notification channel is configured. Set any of: FLAGTRAIL_SLACK_WEBHOOK; "
         "FLAGTRAIL_TELEGRAM_BOT_TOKEN and FLAGTRAIL_TELEGRAM_CHAT_ID; FLAGTRAIL_SMTP_HOST and "
         "FLAGTRAIL_EMAIL_TO; FLAGTRAIL_PAGERDUTY_ROUTING_KEY; FLAGTRAIL_ALERT_WEBHOOK")


def sample(dashboard: str | None) -> Message:
    return Message("alert", "critical", "Test: silent change in Demo Shop / Production",
                   "flagtrail can reach this channel. A real alert looks like this.",
                   code="TEST", environment="Demo Shop / Production",
                   changes=["flags.checkout_v2.enabled: true → false"], link=link(dashboard, None))


def notify(args: argparse.Namespace) -> int:
    cfg = _config(args)
    channels = [c for c in channels_from(cfg) if args.channel in (None, c.name)]
    if not channels:
        raise ValueError(SETUP if args.channel is None else f"channel {args.channel} isn't configured")
    failed = 0
    for name, error in Notifier(channels, backoff=()).check(sample(cfg.public_url)).items():
        level = next(c.min_severity for c in channels if c.name == name)
        print(f"✓ {name}: delivered (gets {level} and above)" if error is None else f"✗ {error}")
        failed += error is not None
    return 1 if failed else 0
