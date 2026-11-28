"""Late reports about a change that was already reported: who else reported it.

Flagsmith reports one change more than once: an audit record and a flag webhook.
For an API key, only the webhook names the key (its audit record says "unknown").
When the snapshot falls between the two, the first report explains the change and
the second arrives with nothing left to explain, so the change would be attributed
to nobody. Such a report is linked to that snapshot anyway, in a signed
``flagtrail.explained`` entry, so attribution sees every report of the change.

It only adds names to a change that was already reported. It can't make a silent
change look reported: the recorder matches late reports to silent changes first
(``Recorder._late``), and only what is left over comes here.
"""

from __future__ import annotations

import time
from typing import Any

from .explain import Report, explains

EXPLAINED = "flagtrail.explained"
SLOT = "_reported_recently"  # env id -> (snapshot seq, its reported changes, monotonic time)


def remember(rec: Any, env_id: int, seq: int, told: list[dict[str, Any]]) -> None:
    """The latest snapshot of an environment whose changes a report explained."""
    if not hasattr(rec, SLOT):
        setattr(rec, SLOT, {})
    getattr(rec, SLOT)[env_id] = (seq, told, time.monotonic())


def attribute(rec: Any, env_id: int, reports: list[Report]) -> None:
    """Link reports nothing else needed to the latest reported snapshot they explain."""
    seq, told, at = getattr(rec, SLOT, {}).get(env_id, (None, [], 0.0))
    if seq is None or not reports or time.monotonic() - at > rec.explain_window:
        return
    by = sorted({r.seq for r in reports if r.at >= at - rec.explain_window
                 and any(explains(r, c) for c in told)})
    if by:
        rec.ledger.append(EXPLAINED, {"environment_id": env_id, "snapshot": seq, "explained_by": by})
