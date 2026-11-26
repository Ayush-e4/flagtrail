"""Verify and normalize Flagsmith webhooks.

Flagsmith sends two kinds:
* organisation webhooks: ``AUDIT_LOG_CREATED`` for every audit record;
* environment webhooks: ``FLAG_UPDATED`` / ``FLAG_DELETED`` with the full
  previous and new feature state.

Both are signed with HMAC-SHA256 over the raw body, in
``X-Flagsmith-Signature``. Unsigned or badly signed requests are rejected, so
nobody can inject fake history into the trail.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

SIGNATURE_HEADER = "X-Flagsmith-Signature"


class WebhookError(ValueError):
    """Bad or missing signature: the request is not from Flagsmith (HTTP 401)."""


class MalformedWebhook(WebhookError):
    """Signed, but not shaped like a Flagsmith event (HTTP 400)."""


def _int(v: Any) -> int | None:
    if v is None:
        return None
    if type(v) is not int:
        raise MalformedWebhook(f"expected an integer id, got {type(v).__name__}")
    return v


def _text(v: Any, limit: int = 1000) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str):
        raise MalformedWebhook(f"expected text, got {type(v).__name__}")
    return v if len(v) <= limit else v[:limit] + "…"


def _obj(v: Any) -> dict[str, Any]:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise MalformedWebhook(f"expected an object, got {type(v).__name__}")
    return v


def verify_signature(body: bytes, signature: str | None, secret: str) -> None:
    if not secret:
        raise WebhookError("webhook secret is not configured")
    if not signature:
        raise WebhookError("missing signature")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.strip().lower()):
        raise WebhookError("bad signature")


def _state(s: dict[str, Any] | None) -> dict[str, Any] | None:
    if not s:
        return None
    out: dict[str, Any] = {
        "enabled": s.get("enabled"),
        "value": None if s.get("feature_state_value") == "" else s.get("feature_state_value"),
    }
    seg = s.get("feature_segment")
    if seg:
        out["segment"] = (seg.get("segment") or {}).get("name") if isinstance(seg, dict) else seg
    if s.get("identity_identifier"):
        out["identity"] = s["identity_identifier"]
    mv = s.get("multivariate_feature_state_values") or []
    if mv:
        out["variants"] = [{"value": _obj(m.get("multivariate_feature_option")).get("value"),
                            "weight": m.get("percentage_allocation")}
                           for m in mv if isinstance(m, dict)]
    return out


def _who(author: dict[str, Any] | None, master_key: Any) -> str:
    if author:
        return author.get("email") or f"user #{author.get('id')}"
    if master_key:
        return f"API key {master_key}"
    return "unknown"


def _no_constants(name: str) -> Any:
    raise MalformedWebhook(f"{name} is not valid JSON")


def normalize(body: bytes) -> tuple[str, dict[str, Any]]:
    """Return (entry kind, entry data) for a verified webhook body."""
    try:
        return _normalize(body)
    except MalformedWebhook:
        raise
    except (AttributeError, TypeError, ValueError, KeyError, RecursionError) as exc:
        raise MalformedWebhook(f"unexpected shape: {type(exc).__name__}") from exc


def _normalize(body: bytes) -> tuple[str, dict[str, Any]]:
    try:
        payload = json.loads(body, parse_constant=_no_constants)
        event, data = payload["event_type"], payload["data"]
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise MalformedWebhook("not a Flagsmith webhook") from exc
    if not isinstance(event, str) or not isinstance(data, dict):
        raise MalformedWebhook("not a Flagsmith webhook")
    event = _text(event, 64) or ""

    if event == "AUDIT_LOG_CREATED":
        env, project, author = _obj(data.get("environment")), _obj(data.get("project")), \
            _obj(data.get("author"))
        return "flagsmith.audit", {
            "audit_id": _int(data.get("id")),
            "created": _text(data.get("created_date"), 64),
            "log": _text(data.get("log"), 10_000),
            "actor": _text(_who(author, data.get("master_api_key")), 500),
            "environment": _text(env.get("name"), 500),
            "environment_id": _int(env.get("id")),
            "project": _text(project.get("name"), 500),
            "project_id": _int(project.get("id")),
            "author_id": _int(author.get("id")),
            "object_type": _text(data.get("related_object_type"), 64),
            "object_id": _int(data.get("related_object_id")),
            "system_event": bool(data.get("is_system_event")),
        }

    if event in ("FLAG_UPDATED", "FLAG_DELETED"):
        new, prev = _obj(data.get("new_state")), _obj(data.get("previous_state"))
        ref = new or prev
        feature, env = _obj(ref.get("feature")), _obj(ref.get("environment"))
        return "flagsmith.flag", {
            "event": event,
            "feature": _text(feature.get("name")),
            "feature_id": _int(feature.get("id")),
            "environment": _text(env.get("name"), 500),
            "environment_id": _int(env.get("id")),
            "project": _text(_obj(feature.get("project")).get("name"), 500),
            "actor": _text(data.get("changed_by"), 500) or "unknown",
            "changed": _text(data.get("timestamp"), 64),
            "before": _state(prev) if prev else None,
            "after": _state(new) if event == "FLAG_UPDATED" else None,
        }

    if event == "NEW_VERSION_PUBLISHED":  # v2 feature versioning
        feature, publisher = _obj(data.get("feature")), _obj(data.get("published_by"))
        return "flagsmith.flag", {
            "event": event,
            "feature": _text(feature.get("name")),
            "feature_id": _int(feature.get("id")),
            "environment": None,
            "environment_id": None,
            "project": None,
            "actor": _text(publisher.get("email"), 500) or "unknown",
            "version": _text(data.get("uuid"), 64),
            "after": [{"enabled": s.get("enabled"), "value": s.get("value") or None}
                      for s in data.get("feature_states") or [] if isinstance(s, dict)],
        }

    return "flagsmith.event", {"event": event, "payload": data}
