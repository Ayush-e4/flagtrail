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
from ..sanitize import oneline

MAX_PAGES = 1000  # a hostile server must not keep us paging forever


class FlagsmithError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status  # the HTTP status, when Flagsmith answered with an error


@dataclass(frozen=True)
class Environment:
    id: int
    name: str
    api_key: str
    project_id: int
    project_name: str


TRAIT_COLUMNS = {"int": "integer_value", "unicode": "string_value", "bool": "boolean_value",
                 "float": "float_value"}


def _trait(t: dict[str, Any]) -> Any:
    """The Admin API stores a trait in a typed column (the SDK API says trait_value)."""
    if "trait_value" in t:
        return t["trait_value"]
    return t.get(TRAIT_COLUMNS.get(str(t.get("value_type")), "string_value"))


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
        url = path if path.startswith(("http://", "https://")) else \
            f"{self.base_url}/{path.lstrip('/')}"
        data = json.dumps(body).encode() if body is not None else None
        if not http.same_origin(url, self.base_url):  # the token must never leave Flagsmith
            raise FlagsmithError(f"refusing to send the token to {http.redact(url)}")
        auth = self._token if self._token.startswith("Api-Key ") else f"Token {self._token}"
        headers = {"Authorization": auth, "Accept": "application/json",
                   "Content-Type": "application/json"}
        try:
            raw = http.request(url, method=method, body=data, headers=headers, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise FlagsmithError(f"{method} {http.redact(url)}: refusing a redirect") from exc
            detail = oneline(exc.read(300).decode(errors="replace"), 300)
            raise FlagsmithError(f"{method} {http.redact(url)}: HTTP {exc.code} {detail}",
                                 exc.code) from exc
        except (urllib.error.URLError, ValueError, OSError) as exc:
            raise FlagsmithError(f"{method} {http.redact(url)}: {exc}") from exc
        try:
            return json.loads(raw) if raw else None
        except (ValueError, RecursionError) as exc:
            raise FlagsmithError(f"{method} {http.redact(url)}: response is not JSON") from exc

    def _paged(self, path: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page: Any = self._request("GET", path)
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            if isinstance(page, list):
                return out + [x for x in page if isinstance(x, dict)]
            if not isinstance(page, dict):
                raise FlagsmithError(f"GET {path}: unexpected response")
            out.extend(x for x in page.get("results") or [] if isinstance(x, dict))
            nxt = page.get("next")
            if not nxt:
                return out
            if not isinstance(nxt, str) or nxt in seen:
                raise FlagsmithError(f"GET {path}: pagination loops")
            seen.add(nxt)
            page = self._request("GET", nxt)
        raise FlagsmithError(f"GET {path}: more than {MAX_PAGES} pages")

    # -- reads ---------------------------------------------------------------

    def organisations(self) -> list[dict[str, Any]]:
        return self._paged("organisations/")

    def projects(self) -> list[dict[str, Any]]:
        return self._paged("projects/")

    def environments(self) -> list[Environment]:
        envs = []
        for project in self.projects():
            pid, pname = project.get("id"), project.get("name")
            if not isinstance(pid, int) or not isinstance(pname, str):
                raise FlagsmithError("unexpected project in Flagsmith's response")
            for e in self._paged(f"environments/?project={pid}"):
                eid, name, key = e.get("id"), e.get("name"), e.get("api_key")
                if not (isinstance(eid, int) and isinstance(name, str) and isinstance(key, str)):
                    raise FlagsmithError("unexpected environment in Flagsmith's response")
                envs.append(Environment(eid, name, key, pid, pname))
        return envs

    def environment_document(self, api_key: str) -> dict[str, Any]:
        """The exact document SDKs evaluate flags against: what users are served."""
        doc = self._request("GET", f"environments/{urllib.parse.quote(api_key)}/document/")
        if not isinstance(doc, dict):
            raise FlagsmithError("unexpected environment document")
        return doc

    def experiments(self, api_key: str) -> list[dict[str, Any]]:
        return self._paged(f"environments/{urllib.parse.quote(api_key)}/experiments/")

    def metrics(self, api_key: str) -> list[dict[str, Any]]:
        return self._paged(f"environments/{urllib.parse.quote(api_key)}/experiment-metrics/")

    def identities(self, api_key: str, limit: int) -> list[dict[str, Any]]:
        """Identities Flagsmith holds for an environment, with current traits: [{id,
        identifier, traits}]. More than ``limit`` raises, rather than silently truncating."""
        base = f"environments/{urllib.parse.quote(api_key)}/identities/"
        out: list[dict[str, Any]] = []
        for ident in self._paged(f"{base}?page_size=100"):
            if len(out) >= limit:
                raise FlagsmithError(f"Flagsmith holds more than {limit} identities here")
            traits = {t["trait_key"]: _trait(t)
                      for t in self._paged(f"{base}{int(ident['id'])}/traits/")
                      if isinstance(t.get("trait_key"), str)}
            out.append({"id": ident.get("id"), "identifier": ident.get("identifier"),
                        "traits": traits})
        return out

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
