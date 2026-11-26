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
    pass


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
        out["variants"] = [{"value": (m.get("multivariate_feature_option") or {}).get("value"),
                            "weight": m.get("percentage_allocation")} for m in mv]
    return out


def _who(author: dict[str, Any] | None, master_key: Any) -> str:
    if author:
        return author.get("email") or f"user #{author.get('id')}"
    if master_key:
        return f"API key {master_key}"
    return "unknown"


def normalize(body: bytes) -> tuple[str, dict[str, Any]]:
    """Return (entry kind, entry data) for a verified webhook body."""
    try:
        payload = json.loads(body)
        event, data = payload["event_type"], payload["data"]
    except (ValueError, KeyError, TypeError) as exc:
        raise WebhookError("not a Flagsmith webhook") from exc

    if event == "AUDIT_LOG_CREATED":
        env = data.get("environment") or {}
        project = data.get("project") or {}
        if not isinstance(env, dict) or not isinstance(project, dict):
            raise WebhookError("malformed audit event")
        return "flagsmith.audit", {
            "audit_id": data.get("id"),
            "created": data.get("created_date"),
            "log": data.get("log"),
            "actor": _who(data.get("author"), data.get("master_api_key")),
            "environment": env.get("name"),
            "environment_id": env.get("id"),
            "project": project.get("name"),
            "project_id": project.get("id"),
            "author_id": (data.get("author") or {}).get("id"),
            "object_type": data.get("related_object_type"),
            "object_id": data.get("related_object_id"),
            "system_event": bool(data.get("is_system_event")),
        }

    if event in ("FLAG_UPDATED", "FLAG_DELETED"):
        new = data.get("new_state") or {}
        prev = data.get("previous_state") or {}
        ref = new or prev
        feature = ref.get("feature") or {}
        env = ref.get("environment") or {}
        return "flagsmith.flag", {
            "event": event,
            "feature": feature.get("name"),
            "feature_id": feature.get("id"),
            "environment": env.get("name"),
            "environment_id": env.get("id"),
            "project": (feature.get("project") or {}).get("name"),
            "actor": data.get("changed_by") or "unknown",
            "changed": data.get("timestamp"),
            "before": _state(prev) if prev else None,
            "after": _state(new) if event == "FLAG_UPDATED" else None,
        }

    if event == "NEW_VERSION_PUBLISHED":  # v2 feature versioning
        feature = data.get("feature") or {}
        publisher = data.get("published_by") or {}
        return "flagsmith.flag", {
            "event": event,
            "feature": feature.get("name"),
            "feature_id": feature.get("id"),
            "environment": None,
            "environment_id": None,
            "project": None,
            "actor": publisher.get("email") or "unknown",
            "version": data.get("uuid"),
            "after": [{"enabled": s.get("enabled"), "value": s.get("value") or None}
                      for s in data.get("feature_states") or []],
        }

    return "flagsmith.event", {"event": event, "payload": data}
