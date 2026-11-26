"""Background loop: snapshot, reconcile, seal and self-verify on a schedule."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .alerts import Alert
from .flagsmith.reconcile import PostgresAuditSource
from .ledger import Anchor, Finding, Report, Verifier, audit
from .reconciler import Reconciler
from .recorder import Recorder
from .row_watch import RowWatch

log = logging.getLogger("flagtrail.watcher")


@dataclass
class Schedule:
    poll: float = 5.0         # snapshot every environment
    seal: float = 2.0         # sign a checkpoint if there is anything new
    verify: float = 10.0      # full self-audit against every anchor
    reconcile: float = 15.0   # compare against Flagsmith's audit table
    heartbeat: float = 600.0  # prove the recorder was alive
    rows: float = 2.0         # strict mode: row-version fingerprints


class Watcher:
    def __init__(self, recorder: Recorder, verifiers: Sequence[Verifier],
                 anchors: Sequence[Anchor], schedule: Schedule | None = None,
                 audit_source: PostgresAuditSource | None = None) -> None:
        self.recorder = recorder
        self.ledger = recorder.ledger
        self.verifiers = list(verifiers)
        self.anchors = list(anchors)
        self.schedule = schedule or Schedule()
        self.audit_source = audit_source
        self.report: Report | None = None
        self.reconciler: Reconciler | None = None
        self.row_watch: RowWatch | None = None
        self.last_error: str | None = None
        self.sealing_blocked = False
        self.failing_anchors: set[str] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last: dict[str, float] = {}

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="flagtrail-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.recorder.wake.set()
        if self._thread:
            self._thread.join(timeout=10)

    def _due(self, name: str, every: float, now: float) -> bool:
        if now - self._last.get(name, 0.0) >= every:
            self._last[name] = now
            return True
        return False

    def _run(self) -> None:
        self.tick(force=True)
        while not self._stop.is_set():
            woke = self.recorder.wake.wait(timeout=1.0)
            self.recorder.wake.clear()
            if self._stop.is_set():
                break
            self.tick(force_snapshot=woke)

    def tick(self, *, force: bool = False, force_snapshot: bool = False) -> None:
        now = time.monotonic()
        s = self.schedule
        steps: list[tuple[str, float, Any]] = [
            ("poll", s.poll, self.recorder.snapshot_all),
            ("suspects", 1.0, self.recorder.flush_suspects),
            ("reconcile", s.reconcile, self.reconcile),
            ("rows", s.rows, self.watch_rows),
            ("heartbeat", s.heartbeat, self.heartbeat),
            ("verify", s.verify, self.verify),  # verify first: never seal unverified state
            ("seal", s.seal, self.seal),
        ]
        for name, every, fn in steps:
            due = self._due(name, every, now)  # always updates the schedule, even when forced
            if force or due or (name == "poll" and force_snapshot):
                try:
                    fn()
                except Exception as exc:  # keep the loop alive, surface the error
                    self.last_error = f"{name}: {type(exc).__name__}: {exc}"
                    log.exception("watcher step %s failed", name)
        if force_snapshot:  # seal right after an event, so proofs are available fast
            self.seal()


    def heartbeat(self) -> None:
        self.ledger.append("flagtrail.heartbeat", {"size": self.ledger.size})

    def startup(self) -> None:
        """Verify before doing anything, and account for entries a crash left unsigned."""
        report = self.verify()
        if report.ok and report.sealed_size < self.ledger.size:
            first, last = report.sealed_size, self.ledger.size - 1
            self.recorder.raise_alert(Alert(
                "UNSEALED_AT_STARTUP", "warning",
                f"entries {first}..{last} were recorded but never signed before the last shutdown",
                "They were not protected while flagtrail was down and are being signed now; "
                "treat them with care.", context={"first": first, "last": last}))
        self.seal()

    def _block(self, reason: str) -> None:
        if not self.sealing_blocked:
            self.sealing_blocked = True
            self.recorder.alerter.send(Alert("SEALING_BLOCKED", "critical",
                                             "flagtrail stopped signing new history", reason))

    def seal(self) -> str | None:
        """Sign new entries, failing closed: any doubt means no signature and an alert."""
        if self.report is None or not self.report.ok:
            self._block("the last verification failed; refusing to sign until it passes")
            return None
        try:
            note = self.ledger.checkpoint()
        except Exception as exc:
            self._block(f"{type(exc).__name__}: {exc}")
            return None
        if self.sealing_blocked:
            self.sealing_blocked = False
            log.warning("sealing resumed")
        self._anchor_alerts()
        return note

    def _anchor_alerts(self) -> None:
        """Alert once when an anchor starts failing; log when it recovers."""
        errors = dict(self.ledger.anchor_errors)
        for name in sorted(set(errors) - self.failing_anchors):
            self.recorder.raise_alert(Alert(
                "ANCHOR_PUBLISH_FAILED", "warning", f"Checkpoints are not reaching {name}",
                f"{errors[name]}. Until it recovers, that copy of the history is falling behind."))
        for name in sorted(self.failing_anchors - set(errors)):
            log.warning("anchor %s recovered", name)
        self.failing_anchors = set(errors)

    def verify(self) -> Report:
        try:
            report = audit(self.ledger.store, self.verifiers, self.anchors, origin=self.ledger.origin)
        except Exception as exc:  # audit() fails closed itself; this is belt and braces
            report = Report(self.ledger.origin, self.ledger.size, "", findings=[Finding(
                "AUDIT_FAILED", "critical", f"{type(exc).__name__}: {exc}")])
        was_ok = self.report.ok if self.report else True
        self.report = report
        if was_ok and not report.ok:
            worst = next(f for f in report.findings if f.severity == "critical")
            self.recorder.alerter.send(Alert(
                "TRAIL_TAMPERED", "critical", "flagtrail detected tampering with its own records",
                worst.message, seq=worst.seq if worst.seq is not None else worst.first))
        return report

    def watch_rows(self) -> None:
        if self.row_watch is not None:
            self.row_watch.poll()
            self.row_watch.judge()

    def reconcile(self) -> None:
        if self.audit_source is None:
            return
        if self.reconciler is None or self.reconciler.source is not self.audit_source:
            self.reconciler = Reconciler(self.audit_source, self.recorder)
        self.reconciler.run()
