"""The recorder: turns Flagsmith activity into sealed ledger entries.

Three independent sources feed it, so a change has to evade all of them:

1. signed webhooks (what Flagsmith *says* happened, with before/after state);
2. snapshots of each environment document (what users are *actually served*);
3. reconciliation of Flagsmith's audit table (what Flagsmith *still admits*).

A snapshot change that no webhook explains is a **silent change**: a direct
database edit, a disabled webhook, or a code path that skips the audit log.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .alerts import Alert, Alerter
from .flagsmith import snapshot as snap
from .flagsmith import webhooks
from .flagsmith.client import Environment, FlagsmithClient
from .ledger import Entry, Ledger

log = logging.getLogger("flagtrail.recorder")

SNAPSHOT = "flagsmith.snapshot"
ALERT = "flagtrail.alert"


@dataclass
class EnvState:
    hash: str
    state: dict[str, Any]
    seq: int


@dataclass
class Suspect:
    seq: int
    env_id: int
    project: str | None
    deadline: float
    changes: list[dict[str, Any]] = field(default_factory=list)


class Recorder:
    def __init__(self, ledger: Ledger, client: FlagsmithClient | None, *,
                 webhook_secret: str = "", alerter: Alerter | None = None,
                 grace_seconds: float = 20.0, explain_window: float = 30.0) -> None:
        self.ledger = ledger
        self.client = client
        self.webhook_secret = webhook_secret
        self.alerter = alerter or Alerter()
        self.grace = grace_seconds            # how long a late webhook may still explain a change
        self.explain_window = explain_window  # how long a webhook stays valid as an explanation
        self.lock = threading.RLock()
        self.states: dict[int, EnvState] = {}
        self.environments: dict[int, Environment] = {}
        # env id -> [(webhook seq, monotonic time, feature or None)] not yet matched
        self.explained: dict[int, list[tuple[int, float, str | None]]] = {}
        self.suspects: list[Suspect] = []
        self.audit_ids: dict[int, dict[str, Any]] = {}
        self.wake = threading.Event()
        self._load()

    def _load(self) -> None:
        """Rebuild in-memory state from the trail itself after a restart."""
        for e in self.ledger.entries():
            if e.kind == SNAPSHOT:
                self.states[e.data["environment_id"]] = EnvState(e.data["state_hash"], e.data["state"], e.seq)
            elif e.kind == "flagsmith.audit" and e.data.get("audit_id") is not None:
                self.audit_ids[e.data["audit_id"]] = e.data

    # -- webhooks ------------------------------------------------------------

    def ingest_webhook(self, body: bytes, signature: str | None) -> Entry:
        webhooks.verify_signature(body, signature, self.webhook_secret)
        kind, data = webhooks.normalize(body)
        with self.lock:
            entry = self.ledger.append(kind, {**data, "source": "webhook"})
            if kind == "flagsmith.audit" and data.get("audit_id") is not None:
                self.audit_ids[data["audit_id"]] = data
            self._explain(data.get("environment_id"), data.get("project"), entry.seq,
                          _scope(data))
        self.wake.set()  # snapshot now, to capture what is actually served
        return entry

    def _explain(self, env_id: int | None, project: str | None, seq: int,
                 feature: str | None) -> None:
        """Record that Flagsmith reported a change. ``feature=None`` covers any change.

        An event naming neither environment nor project (v2 ``NEW_VERSION_PUBLISHED``)
        explains nothing: it must not let a change in another environment hide behind it.
        """
        if env_id is None and project is None:
            return
        targets = [env_id] if env_id is not None else [
            e.id for e in self.environments.values() if project is None or e.project_name == project]
        now = time.monotonic()
        for t in targets:
            late = [s for s in self.suspects if s.env_id == t and _covered(s.changes, {feature})]
            if late:  # the webhook arrived after the snapshot: not silent after all
                self.suspects = [s for s in self.suspects if s not in late]
            else:
                self.explained.setdefault(t, []).append((seq, now, feature))

    # -- snapshots -----------------------------------------------------------

    def refresh_environments(self) -> list[Environment]:
        assert self.client is not None
        envs = self.client.environments()
        with self.lock:
            self.environments = {e.id: e for e in envs}
        return envs

    def snapshot_all(self) -> list[Entry]:
        if self.client is None:
            return []
        out = []
        for env in self.refresh_environments():
            try:
                entry = self.snapshot(env)
            except Exception as exc:
                log.error("snapshot of %s/%s failed: %s", env.project_name, env.name, exc)
                continue
            if entry:
                out.append(entry)
        return out

    def snapshot(self, env: Environment) -> Entry | None:
        assert self.client is not None
        state = snap.normalize(self.client.environment_document(env.api_key))
        h = snap.state_hash(state)
        with self.lock:
            last = self.states.get(env.id)
            if last and last.hash == h:
                return None
            changes = snap.diff(last.state if last else None, state)
            fresh = [x for x in self.explained.pop(env.id, [])
                     if x[1] >= time.monotonic() - self.explain_window]
            explained_by = [x[0] for x in fresh]
            silent = [c for c in changes if not _covered([c], {x[2] for x in fresh})]
            entry = self.ledger.append(SNAPSHOT, {
                "environment": env.name, "environment_id": env.id, "project": env.project_name,
                "state_hash": h, "state": state, "changes": changes, "explained_by": explained_by,
                "previous": last.seq if last else None,
            })
            self.states[env.id] = EnvState(h, state, entry.seq)
            if last and silent:
                self.suspects.append(Suspect(entry.seq, env.id, env.project_name,
                                             time.monotonic() + self.grace, silent))
        return entry

    def flush_suspects(self, now: float | None = None) -> list[Entry]:
        """Raise a silent-change alert for snapshots no webhook explained in time."""
        now = time.monotonic() if now is None else now
        with self.lock:
            due = [s for s in self.suspects if s.deadline <= now]
            self.suspects = [s for s in self.suspects if s.deadline > now]
            out = []
            for s in due:
                env = self.environments.get(s.env_id)
                where = f"{env.project_name} / {env.name}" if env else f"environment {s.env_id}"
                lines = [snap.describe(c) for c in s.changes[:5]]
                out.append(self.raise_alert(Alert(
                    "SILENT_CHANGE", "critical", f"Silent change in {where}",
                    "Flags changed but Flagsmith reported nothing: " + "; ".join(lines),
                    seq=s.seq, context={"snapshot": s.seq, "changes": s.changes[:20]})))
            return out

    def raise_alert(self, alert: Alert) -> Entry:
        entry = self.ledger.append(ALERT, {"code": alert.code, "severity": alert.severity,
                                           "title": alert.title, "detail": alert.detail,
                                           "about": alert.seq, "context": alert.context})
        if alert.seq is None:
            alert.seq = entry.seq
        self.alerter.send(alert)
        return entry


SEGMENTS = "@segments"
# Feature names as they appear in Flagsmith audit messages, e.g.
# "... for feature 'x' and identity 'y'", "New version published for feature: x",
# "New Flag / Remote Config created: x".
_FEATURE_RES = [re.compile(p) for p in (
    r"feature '([^']+)'", r"for feature: (\S+)", r"Remote Config (?:created|updated|deleted): (\S+)")]


def _scope(data: dict[str, Any]) -> str | None:
    """Which part of the served state a reported event accounts for."""
    if data.get("feature"):
        return str(data["feature"])
    if data.get("object_type") == "SEGMENT":
        return SEGMENTS
    for rx in _FEATURE_RES:
        m = rx.search(str(data.get("log") or ""))
        if m:
            return m.group(1)
    return None


def _covered(changes: list[dict[str, Any]], features: set[str | None]) -> bool:
    """True if every change is explained by a reported change to one of ``features``."""
    if None in features:
        return True
    for c in changes:
        parts = c["path"].split(".")
        if SEGMENTS in features and (parts[0] == "segments" or "segment_overrides" in parts):
            continue
        if len(parts) < 2 or parts[0] != "flags" or parts[1] not in features:
            return False
    return True
