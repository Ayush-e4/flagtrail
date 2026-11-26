"""Tiny stdlib HTTP helpers that only ever speak http(s).

urllib happily opens ``file://`` and other schemes, so every outbound URL
(Flagsmith, Slack, webhook anchors) goes through ``check_url`` first. A typo or a
malicious config value can't turn flagtrail into a local file reader.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Any

ALLOWED_SCHEMES = ("http", "https")


def check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES or not parts.netloc:
        raise ValueError(f"only http(s) URLs are allowed, got {parts.scheme or 'no'} scheme")
    return url


def request(url: str, *, method: str = "GET", body: bytes | None = None,
            headers: dict[str, str] | None = None, timeout: float = 10.0) -> bytes:
    req = urllib.request.Request(check_url(url), data=body, method=method,  # noqa: S310
                                 headers={"User-Agent": "flagtrail", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        data: bytes = resp.read()
    return data


def post_json(url: str, payload: Any, timeout: float = 5.0) -> bytes:
    return request(url, method="POST", body=json.dumps(payload).encode(),
                   headers={"Content-Type": "application/json"}, timeout=timeout)
