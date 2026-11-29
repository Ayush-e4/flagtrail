"""The recorder: turns Flagsmith activity into sealed ledger entries.

Three independent sources feed it, so a change has to evade all of them:

1. signed webhooks (what Flagsmith *says* happened, with before/after state);
2. snapshots of each environment document (what users are *actually served*);
3. Flagsmith's audit table (what Flagsmith *still admits*), read-only.

A snapshot change that no webhook explains is a **silent change**. A change a
webhook explains but the audit table never shows is **uncorroborated**: the
webhook may have been forged with the secret Flagsmith keeps in its database.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from .alerts import Alert, Alerter, change_feed
from .explain import Report, Suspect, expectation, explained_by
from .flagsmith import experiments, identities, webhooks
from .flagsmith import snapshot as snap
from .flagsmith.client import Environment, FlagsmithClient
from .flagsmith.scope import project_wide, scope
from .ledger import Entry, Ledger
from .recorder_late import attribute, remember
from .recorder_state import BASELINE_EVERY, EnvState
from .replay import FRESH, UNDATED, ReplayGuard, body_digest, event_time
from .sanitize import oneline

log = logging.getLogger("flagtrail.recorder")

SNAPSHOT = "flagsmith.snapshot"
ALERT = "flagtrail.alert"
EXPLAINED = "flagtrail.explained"  # reports that arrived after the snapshot they explain


class Recorder:
    def __init__(self, ledger: Ledger, client: FlagsmithClient | None, *,
                 webhook_secret: str = "", alerter: Alerter | None = None,
                 grace_seconds: float = 20.0, explain_window: float = 30.0,
                 replay: ReplayGuard | None = None, corroborator: Any = None) -> None:
        self.ledger = ledger
        self.client = client
        self.webhook_secret = webhook_secret
        self.alerter = alerter or Alerter()
        self.grace = grace_seconds            # how long a late webhook may still explain a change
        self.explain_window = explain_window  # how long a webhook stays valid as an explanation
        self.replay = replay or ReplayGuard()
        self.corroborator = corroborator
        self.lock = threading.RLock()
        self.states: dict[int, EnvState] = {}
        self.environments: dict[int, Environment] = {}
        self.explained: dict[int, list[Report]] = {}  # env id -> reports not yet matched
        self.suspects: list[Suspect] = []
        self.claims: list[Suspect] = []
        self.audit_ids: dict[int, dict[str, Any]] = {}
        # audit id -> "API key NAME", from Flagsmith's audit table (see key_actor in reconcile)
        self.key_actor: Callable[[int], str | None] | None = None
        self._key_actor_failed = False
        self.wake = threading.Event()
        self.index_key = identities.secret(ledger.signer) if ledger.signer else None
        self._load()

    def _load(self) -> None:
        from .restore import restore
        restore(self)

    # -- webhooks ------------------------------------------------------------

    def ingest_webhook(self, body: bytes, signature: str | None) -> Entry | None:
        """Record a signed webhook. Returns None for a duplicate (already recorded)."""
        webhooks.verify_signature(body, signature, self.webhook_secret)
        kind, data = webhooks.normalize(body)
        if kind == "flagsmith.audit" and data.get("actor") == "unknown" \
                and data.get("audit_id") is not None and not data.get("system_event"):
            data = {**data, "actor": self._key_name(data["audit_id"]) or "unknown"}
        digest = body_digest(body)
        with self.lock:
            if self.replay.is_duplicate(digest):
                log.warning("ignored a duplicate webhook %s", digest[:12])
                return None
            fresh = self.replay.freshness(event_time(kind, data))
            entry = self.ledger.append(kind, {**data, "source": "webhook", "body_sha256": digest,
                                              "freshness": fresh})
            self.replay.remember(digest)
            if kind == "flagsmith.audit" and data.get("audit_id") is not None:
                self.audit_ids[data["audit_id"]] = data
            if fresh == FRESH:
                self._explain(data.get("environment_id"), data.get("project"), entry.seq,
                              scope(data), expectation(kind, data))
            elif fresh != UNDATED:
                when = "past" if fresh == "stale" else "future"
                self.raise_alert(Alert(
                    "STALE_WEBHOOK", "warning", f"Webhook dated too far in the {when}",
                    "A validly signed webhook arrived with a timestamp outside the allowed window. "
                    "It was recorded but explains nothing: it may be a replay.", seq=entry.seq))
        self.wake.set()  # snapshot now, to capture what is actually served
        return entry

    def _key_name(self, audit_id: int) -> str | None:
        """The API key behind an audit record whose webhook names nobody; None if unknown."""
        if self.key_actor is None:
            return None
        try:
            name = self.key_actor(audit_id)
        except Exception as exc:  # a missing grant or a slow database must not lose the webhook
            if not self._key_actor_failed:
                self._key_actor_failed = True
                log.warning("can't name API keys from Flagsmith's audit table (%s); "
                            "GRANT SELECT (id, name) ON api_keys_masterapikey to enable it",
                            type(exc).__name__)
            return None
        # the same cleaning as the webhook's own fields
        return webhooks._text(name, 500) if isinstance(name, str) and name else None

    def _explain(self, env_id: int | None, project: str | None, seq: int,
                 feature: str | None, expect: dict[str, Any]) -> None:
        """Queue a report for the next snapshot of the environments it names.

        Events without a scope, or naming neither environment nor project
        (v2 ``NEW_VERSION_PUBLISHED``), explain nothing.
        """
        if feature is None or (env_id is None and project is None):
            return
        targets = [env_id] if env_id is not None and not project_wide(feature) else [
            e.id for e in self.environments.values() if e.project_name == project]
        report = Report(seq, time.monotonic(), time.time(), feature, expect)
        for t in targets:
            self.explained.setdefault(t, []).append(report)

    def _late(self, env_id: int, reports: list[Report]) -> None:
        """Reports the latest snapshot didn't need may explain an earlier, still
        unexplained change: the webhook arrived after the snapshot saw it.

        Newest change first, and each report explains at most one change, so one
        genuine webhook can't vouch for an older silent change as well.
        """
        left = list(reports)
        for s in sorted((s for s in self.suspects if s.env_id == env_id), key=lambda s: -s.seq):
            matches = [explained_by(left, c) for c in s.changes]
            if left and all(matches):
                used = {id(r) for m in matches for r in m}
                left = [r for r in left if id(r) not in used]
                self.suspects.remove(s)
                by = sorted({r.seq for m in matches for r in m})  # signed, so postmortems see it
                self.ledger.append(EXPLAINED, {"environment_id": env_id, "snapshot": s.seq,
                                               "explained_by": by})
                self._claim(s.seq, env_id, s.changes, min(r.wall for m in matches for r in m))
                change_feed(self, env_id, [r for m in matches for r in m], s.changes, s.seq)
        attribute(self, env_id, left)  # what's left may name who else made a reported change

    def _claim(self, seq: int, env_id: int, changes: list[dict[str, Any]], since: float) -> None:
        if self.corroborator is not None and changes:
            self.claims.append(Suspect(seq, env_id, time.monotonic() + self.grace, changes, since))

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
                log.error("snapshot of %s/%s failed: %s", oneline(env.project_name, 200),
                          oneline(env.name, 200), oneline(exc, 500))
                continue
            if entry:
                out.append(entry)
        return out

    def snapshot(self, env: Environment) -> Entry | None:
        assert self.client is not None
        found = experiments.fetch(self.client, env.api_key)  # first: then "running" means the
        state = experiments.merge(  # document below was read after the experiment started
            snap.normalize(self.client.environment_document(env.api_key)), found)
        if self.index_key:  # who has an override, in a form only receipts can open
            state = identities.index(state, self.index_key, env.id)
        h = snap.state_hash(state)
        with self.lock:
            last = self.states.get(env.id)
            fresh = [r for r in self.explained.pop(env.id, [])
                     if r.at >= time.monotonic() - self.explain_window]
            if last and last.hash == h and last.disclosable \
                    and time.time() - last.wall < BASELINE_EVERY:
                self._late(env.id, fresh)
                return None
            changes = snap.diff(last.state if last else None, state)
            matched = {id(c): explained_by(fresh, c) for c in changes}
            silent = [c for c in changes if not matched[id(c)]]
            used = [r for r in fresh if any(r in m for m in matched.values())]
            entry = self.ledger.append(SNAPSHOT, {
                "environment": env.name, "environment_id": env.id, "project": env.project_name,
                "state_hash": h, "state": state, "changes": changes,
                "fields": {f: sorted(v) for f, v in state["flags"].items()},  # for attestations
                "explained_by": [r.seq for r in used], "previous": last.seq if last else None,
            })
            self.states[env.id] = EnvState(h, state, entry.seq, wall=time.time())
            if last and silent:
                self.suspects.append(Suspect(entry.seq, env.id, time.monotonic() + self.grace, silent))
            if last and used:
                told = [c for c in changes if c not in silent]
                remember(self, env.id, entry.seq, told)
                self._claim(entry.seq, env.id, told, min(r.wall for r in used))
                change_feed(self, env.id, used, told, entry.seq)
            self._late(env.id, [r for r in fresh if r not in used])
        return entry

    def flush_suspects(self, now: float | None = None) -> list[Entry]:
        """Alert on changes nobody explained, and on explanations nobody corroborated."""
        now = time.monotonic() if now is None else now
        with self.lock:
            due = [s for s in self.suspects if s.deadline <= now]
            self.suspects = [s for s in self.suspects if s.deadline > now]
            out = [self.alert_changes("SILENT_CHANGE", "Silent change", s,
                               "Flags changed but Flagsmith reported nothing") for s in due]
            claims = [c for c in self.claims if c.deadline <= now]
            self.claims = [c for c in self.claims if c.deadline > now]
        if claims:
            from .reconciler import judge_claims

            out.extend(judge_claims(self, claims, now))
        return out

    def alert_changes(self, code: str, title: str, s: Suspect, why: str) -> Entry:
        env = self.environments.get(s.env_id)
        where = f"{env.project_name} / {env.name}" if env else f"environment {s.env_id}"
        lines = [snap.describe(c) for c in s.changes[:5]]
        return self.raise_alert(Alert(code, "critical", f"{title} in {where}",
                                      f"{why}: " + "; ".join(lines), seq=s.seq,
                                      context={"snapshot": s.seq, "changes": s.changes[:20]},
                                      environment=where))

    def raise_alert(self, alert: Alert) -> Entry:
        entry = self.ledger.append(ALERT, {"code": alert.code, "severity": alert.severity,
                                           "title": alert.title, "detail": alert.detail,
                                           "about": alert.seq, "context": alert.context})
        if alert.seq is None:
            alert.seq = entry.seq
        self.alerter.send(alert)
        return entry
