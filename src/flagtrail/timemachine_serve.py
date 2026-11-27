"""Serve a proven past environment on Flagsmith's own SDK endpoints (read-only).

Point any Flagsmith SDK's ``api_url`` at it and the app gets the flags users got
at that moment: remote evaluation (``flags/``, ``identities/``) is worked out by
Flagsmith's engine from the rebuilt document, exactly as an SDK evaluating
locally (``environment-document/``) works it out. Every answer carries headers
naming the signed snapshot it came from. Nothing is written anywhere.
"""

from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from flag_engine.engine import get_evaluation_result

log = logging.getLogger("flagtrail.timemachine")
MAX_BODY = 1 << 20


def _features(states: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for fs in states:
        f: dict[str, Any] = {"key": str(fs.get("django_id") or fs["featurestate_uuid"]),
                             "name": fs["feature"]["name"], "enabled": fs["enabled"],
                             "value": fs["feature_state_value"],
                             "metadata": {"id": fs["feature"]["id"]}}
        if fs.get("multivariate_feature_state_values"):
            f["variants"] = [{"value": mv["multivariate_feature_option"]["value"],
                              "weight": mv["percentage_allocation"], "priority": mv["id"]}
                             for mv in fs["multivariate_feature_state_values"]]
        if fs.get("feature_segment"):
            f["priority"] = fs["feature_segment"]["priority"]
        out.append(f)
    return out


def _rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"type": r["type"], "rules": _rules(r.get("rules") or []),
             "conditions": [{"property": c.get("property_") or "", "operator": c["operator"],
                             "value": c["value"]} for c in r.get("conditions") or []]}
            for r in rules]


def context(doc: dict[str, Any], identifier: str | None = None,
            traits: dict[str, Any] | None = None) -> dict[str, Any]:
    """The engine's context for the document, as Flagsmith's SDKs build it."""
    ctx: dict[str, Any] = {
        "environment": {"key": doc["api_key"], "name": doc["name"]},
        "features": {f["name"]: f for f in _features(doc["feature_states"])},
        "segments": {str(s["id"]): {"key": str(s["id"]), "name": s["name"],
                                    "rules": _rules(s["rules"]),
                                    "overrides": _features(s.get("feature_states") or []),
                                    "metadata": {"id": s["id"], "source": "api"}}
                     for s in doc["project"]["segments"]},
    }
    if identifier is None:
        return ctx
    ctx["identity"] = {"identifier": identifier, "traits": traits or {}}
    mine = next((o["identity_features"] for o in doc.get("identity_overrides") or []
                 if o["identifier"] == identifier), None)
    if mine:
        ctx["segments"]["identity_overrides"] = {
            "key": "identity_overrides", "name": "identity_overrides",
            "rules": [{"type": "ALL", "conditions": [{"property": "$.identity.identifier",
                                                       "operator": "IN", "value": [identifier]}]}],
            "overrides": [{"key": "", "name": fs["feature"]["name"], "enabled": fs["enabled"],
                           "value": fs["feature_state_value"], "priority": float("-inf"),
                           "metadata": {"id": fs["feature"]["id"]}} for fs in mine],
            "metadata": {"source": "identity_overrides"}}
    return ctx


def flags(doc: dict[str, Any], identifier: str | None = None,
          traits: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """What Flagsmith's flags API returns: every flag, evaluated."""
    result = get_evaluation_result(context(doc, identifier, traits))["flags"]  # type: ignore[arg-type]
    hide = doc.get("hide_disabled_flags") or doc["project"].get("hide_disabled_flags")
    out = []
    for fs in doc["feature_states"]:
        r = result[fs["feature"]["name"]]
        if hide and not r["enabled"]:
            continue
        out.append({"id": fs["feature"]["id"], "feature": fs["feature"], "enabled": r["enabled"],
                    "feature_state_value": r["value"], "environment": doc["id"],
                    "identity": None, "feature_segment": None})
    return out


def _traits(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, list):
        return {}
    return {t["trait_key"]: t.get("trait_value") for t in raw
            if isinstance(t, dict) and isinstance(t.get("trait_key"), str)}


def handler(past: dict[str, Any]) -> type[BaseHTTPRequestHandler]:
    doc = past["document"]
    stamp = {"X-Flagtrail-Snapshot": str(past["snapshot"]),
             "X-Flagtrail-Snapshot-At": past["snapshot_at"],
             "X-Flagtrail-State-Hash": past["state_hash"],
             "X-Flagtrail-Checkpoint": str(past["checkpoint"])}
    info = {k: v for k, v in past.items() if k != "document"}

    class Replay(BaseHTTPRequestHandler):
        server_version = "flagtrail-timemachine"

        def log_message(self, fmt: str, *args: Any) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, body: Any) -> None:
            data = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in stamp.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _route(self) -> tuple[str, dict[str, list[str]]] | None:
            url = urlsplit(self.path)
            path = url.path.rstrip("/").removeprefix("/api/v1")
            if path != "/replay" and not self.headers.get("X-Environment-Key"):
                self._send(401, {"detail": "send an X-Environment-Key header, as SDKs do"})
                return None
            return path, parse_qs(url.query)

        def do_GET(self) -> None:
            routed = self._route()
            if routed is None:
                return
            path, q = routed
            if path == "/replay":
                self._send(200, info)
            elif path == "/environment-document":
                self._send(200, doc)
            elif path == "/flags":
                self._send(200, flags(doc))
            elif path == "/identities" and q.get("identifier"):
                who = q["identifier"][0]
                self._send(200, {"identifier": who, "flags": flags(doc, who), "traits": []})
            else:
                self._send(404, {"detail": "not something an SDK asks for"})

        def do_POST(self) -> None:
            routed = self._route()
            if routed is None:
                return
            size = int(self.headers.get("Content-Length") or 0)
            if routed[0] != "/identities" or not 0 < size <= MAX_BODY:
                self._send(404 if routed[0] != "/identities" else 400, {"detail": "bad request"})
                return
            try:
                body = json.loads(self.rfile.read(size))
                who, traits = body["identifier"], _traits(body.get("traits"))
                if not isinstance(who, str) or not who:
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                self._send(400, {"detail": "send {identifier, traits}"})
                return
            self._send(200, {"identifier": who, "flags": flags(doc, who, traits),
                             "traits": [{"trait_key": k, "trait_value": v} for k, v in traits.items()]})

    return Replay


def serve(past: dict[str, Any], host: str, port: int) -> ThreadingHTTPServer:
    """Start serving in a background thread; the caller stops it with ``shutdown()``."""
    server = ThreadingHTTPServer((host, port), handler(past))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
