"""Tiny stdlib HTTP helpers that only ever speak http(s), and never follow redirects.

* urllib happily opens ``file://`` and other schemes, so every outbound URL
  (Flagsmith, Slack, webhook anchors) goes through ``check_url`` first.
* urllib follows redirects and keeps sending the ``Authorization`` header. A
  hostile or compromised server could bounce the Flagsmith token, or a
  webhook anchor post, to a host of its choosing. Redirects are refused.
* Responses are size-capped, so a hostile server can't exhaust memory.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Any

ALLOWED_SCHEMES = ("http", "https")
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_DEFAULT_PORTS = {"http": 80, "https": 443}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any,
                         newurl: str) -> None:
        return None  # urllib then raises HTTPError with the 3xx status


_OPENER = urllib.request.build_opener(_NoRedirect)


def check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES or not parts.netloc:
        raise ValueError(f"only http(s) URLs are allowed, got {parts.scheme or 'no'} scheme")
    return url


def origin(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(url)
    return (parts.scheme, (parts.hostname or "").lower(),
            parts.port or _DEFAULT_PORTS.get(parts.scheme, 0))


def same_origin(a: str, b: str) -> bool:
    """Exact scheme, host and port: ``flagsmith.com.evil.com`` is not ``flagsmith.com``."""
    return origin(a) == origin(b)


def redact(url: str) -> str:
    """scheme://host/path only: drop credentials and query strings (tokens) for display."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}{parts.path}"


def request(url: str, *, method: str = "GET", body: bytes | None = None,
            headers: dict[str, str] | None = None, timeout: float = 10.0,
            max_bytes: int | None = None) -> bytes:
    max_bytes = MAX_RESPONSE_BYTES if max_bytes is None else max_bytes
    req = urllib.request.Request(check_url(url), data=body, method=method,  # noqa: S310
                                 headers={"User-Agent": "flagtrail", **(headers or {})})
    with _OPENER.open(req, timeout=timeout) as resp:
        data: bytes = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"response from {redact(url)} is larger than {max_bytes} bytes")
    return data


def post_json(url: str, payload: Any, timeout: float = 5.0) -> bytes:
    return request(url, method="POST", body=json.dumps(payload).encode(),
                   headers={"Content-Type": "application/json"}, timeout=timeout,
                   max_bytes=1024 * 1024)
