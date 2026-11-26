"""Make untrusted text safe to show: terminals, log lines and Slack.

Flag names, audit messages and webhook fields are attacker-controlled. Shown
raw, they can rewrite a terminal (ANSI escapes, C1 controls), reorder what a
reader sees (bidi overrides, "Trojan Source"), forge log lines (newlines), or
ping a whole Slack workspace and disguise links (``<!channel>``, ``<url|text>``).
"""

from __future__ import annotations

import re

# C0/C1 control characters except tab and newline, plus bidi and invisible marks.
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _escape(m: re.Match[str]) -> str:
    c = ord(m.group())
    return f"\\x{c:02x}" if c < 0x100 else f"\\u{c:04x}"


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def term(text: object, limit: int = 10_000) -> str:
    """Safe to print to a terminal: unsafe characters become visible escapes."""
    return clip(_UNSAFE.sub(_escape, str(text)), limit)


def oneline(text: object, limit: int = 1_000) -> str:
    """Safe for one log line: no way to start a fake line."""
    return clip(term(text, limit * 2).replace("\r", "\\r").replace("\n", "\\n"), limit)


def slack(text: object, limit: int = 2_900) -> str:
    """Safe inside Slack mrkdwn: no mentions, no disguised links."""
    s = term(text, limit * 2).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return clip(s, limit)
