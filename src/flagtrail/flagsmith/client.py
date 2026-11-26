"""Minimal Flagsmith Admin API client (stdlib only).

flagtrail only needs read access plus, optionally, permission to register its
own webhooks. Works with self-hosted Flagsmith and Flagsmith Cloud.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
from dataclasses import dataclass
from typing import Any

from .. import http


class FlagsmithError(RuntimeError):
    pass


@dataclass(frozen=True)
class Environment:
    id: int
    name: str
    api_key: str
    project_id: int
    project_name: str


class FlagsmithClient:
    def __init__(self, base_url: str, token: str, timeout: float = 10.0) -> None:
        self.base_url = http.check_url(base_url).rstrip("/")
        if not self.base_url.endswith("/api/v1"):
            self.base_url += "/api/v1"
        self._token = token
        self.timeout = timeout

    def __repr__(self) -> str:  # never leak the token in logs
        return f"FlagsmithClient({self.base_url!r})"

    def _request(self, method: str, path: str, body: Any = None) -> Any:
        url = path if path.startswith("http") else f"{self.base_url}/{path.lstrip('/')}"
        data = json.dumps(body).encode() if body is not None else None
        if not url.startswith(self.base_url.split("/api/v1")[0]):
            raise FlagsmithError("refusing to follow a link to another host")
        auth = self._token if self._token.startswith("Api-Key ") else f"Token {self._token}"
        headers = {"Authorization": auth, "Accept": "application/json",
                   "Content-Type": "application/json"}
        try:
            raw = http.request(url, method=method, body=data, headers=headers, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:300].decode(errors="replace")
            raise FlagsmithError(f"{method} {path}: HTTP {exc.code} {detail}") from exc
        except urllib.error.URLError as exc:
            raise FlagsmithError(f"{method} {path}: {exc.reason}") from exc
        return json.loads(raw) if raw else None

    def _paged(self, path: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page: Any = self._request("GET", path)
        while True:
            if isinstance(page, list):
                return out + page
            out.extend(page.get("results", []))
            if not page.get("next"):
                return out
            page = self._request("GET", page["next"])

    # -- reads ---------------------------------------------------------------

    def organisations(self) -> list[dict[str, Any]]:
        return self._paged("organisations/")

    def projects(self) -> list[dict[str, Any]]:
        return self._paged("projects/")

    def environments(self) -> list[Environment]:
        envs = []
        for project in self.projects():
            pid = project["id"]
            for e in self._paged(f"environments/?project={pid}"):
                envs.append(Environment(e["id"], e["name"], e["api_key"], pid, project["name"]))
        return envs

    def environment_document(self, api_key: str) -> dict[str, Any]:
        """The exact document SDKs evaluate flags against: what users are served."""
        doc = self._request("GET", f"environments/{urllib.parse.quote(api_key)}/document/")
        if not isinstance(doc, dict):
            raise FlagsmithError("unexpected environment document")
        return doc

    # -- webhook registration ------------------------------------------------

    def ensure_org_webhook(self, org_id: int, url: str, secret: str) -> str:
        hooks = self._paged(f"organisations/{org_id}/webhooks/")
        for h in hooks:
            if h["url"] == url:
                if h.get("secret") != secret or not h.get("enabled"):
                    self._request("PATCH", f"organisations/{org_id}/webhooks/{h['id']}/",
                                  {"secret": secret, "enabled": True})
                return "updated"
        self._request("POST", f"organisations/{org_id}/webhooks/",
                      {"url": url, "secret": secret, "enabled": True})
        return "created"

    def ensure_env_webhook(self, api_key: str, url: str, secret: str) -> str:
        base = f"environments/{urllib.parse.quote(api_key)}/webhooks/"
        for h in self._paged(base):
            if h["url"] == url:
                if h.get("secret") != secret or not h.get("enabled"):
                    self._request("PATCH", f"{base}{h['id']}/", {"secret": secret, "enabled": True})
                return "updated"
        self._request("POST", base, {"url": url, "secret": secret, "enabled": True})
        return "created"
