"""Rebuild the recorder's memory from the trail itself after a restart."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from .ledger import Entry
from .sanitize import oneline

if TYPE_CHECKING:
    from .recorder import Recorder

log = logging.getLogger("flagtrail.recorder")
SNAPSHOT = "flagsmith.snapshot"


def restore(rec: Recorder) -> None:
    """A damaged row is skipped (the audit reports it and blocks signing), so it can't
    stop startup."""
    for row in rec.ledger.store.rows():
        try:
            _remember(rec, Entry.from_row(row))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            log.error("skipping unreadable entry %s: %s", row.seq, oneline(exc, 300))


def _remember(rec: Recorder, e: Entry) -> None:
    from .recorder_state import EnvState

    d = e.data
    if e.kind == SNAPSHOT:
        # Snapshots from before attestations get one fresh baseline (see Recorder.snapshot).
        ready = rec.ledger.format_version == 1 or (e.salted is not None and "fields" in d)
        wall = datetime.strptime(e.at, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        rec.states[d["environment_id"]] = EnvState(d["state_hash"], d["state"], e.seq, ready,
                                                   wall.timestamp())
    elif e.kind == "flagsmith.audit" and d.get("audit_id") is not None:
        rec.audit_ids[d["audit_id"]] = d
    if isinstance(d, dict) and d.get("body_sha256"):
        at = datetime.strptime(e.at, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        rec.replay.remember(d["body_sha256"], at.timestamp())
