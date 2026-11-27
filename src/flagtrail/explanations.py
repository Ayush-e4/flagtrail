"""Explanations: a person's signed account of a change nobody reported.

A silent change is often innocent (a database fix during an outage), but until
now the trail could only say "silent" forever. An explanation is a new entry,
``flagtrail.explanation``, about one snapshot (and optionally some of its
changes). It never changes the verdict: the change stays silent, and gains
"explained after the fact by X". Postmortems and compliance reports prove the
explanation along with the change.

Who explains is either a Flagsmith user, verified by asking Flagsmith who owns
the session token the dashboard holds (``by_verified``: true), or a name the
caller of flagtrail's API gives (``by_verified``: false). The token is used for
that one question, sent only to the Flagsmith flagtrail already watches, and
never stored or logged.
"""

from __future__ import annotations

import re
from typing import Any

from .flagsmith.client import FlagsmithClient, FlagsmithError
from .ledger import Entry, Ledger
from .sanitize import term

KIND = "flagtrail.explanation"
SNAPSHOT = "flagsmith.snapshot"
ALERT = "flagtrail.alert"
MAX_TEXT = 2000
MAX_BY = 320
MAX_PATHS = 50


def _overlaps(path: str, other: str) -> bool:
    return other == path or other.startswith(path + ".") or path.startswith(other + ".")


def target(ledger: Ledger, seq: int) -> Entry:
    """The snapshot that saw the change: ``seq`` names it, or an alert about it."""
    e = ledger.get(seq) if 0 <= seq < ledger.size else None
    if e is not None and e.kind == ALERT and type(e.data.get("about")) is int:
        e = ledger.get(e.data["about"])
    if e is None or e.kind != SNAPSHOT or not e.data.get("changes"):
        raise ValueError(f"entry {seq} is not a change flagtrail saw (a snapshot with changes, "
                         "or an alert about one)")
    return e


def _clean(text: Any, limit: int, what: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"{what} is required")
    if len(text) > limit:
        raise ValueError(f"{what} is longer than {limit} characters")
    return text.strip()


def verified_user(client: FlagsmithClient | None, token: str) -> str:
    """The email of the Flagsmith user whose session token this is."""
    if client is None:
        raise ValueError("flagtrail has no Flagsmith connection to check who you are")
    if not re.fullmatch(r"[A-Za-z0-9]{20,128}", token or ""):  # a session token, not an API key
        raise ValueError("malformed Flagsmith session token")
    try:
        me = FlagsmithClient(client.base_url, token, timeout=client.timeout)._request(
            "GET", "auth/users/me/")
    except FlagsmithError as exc:
        status = f" (HTTP {exc.status})" if exc.status else ""
        raise PermissionError(f"Flagsmith did not accept that session{status}") from None
    email = me.get("email") if isinstance(me, dict) else None
    if not isinstance(email, str) or not email:
        raise PermissionError("Flagsmith did not say who that session belongs to")
    return email


def record(rec: Any, about: int, text: str, by: str, verified: bool,
           paths: list[str] | None = None) -> Entry:
    """Write the explanation (under the recorder's lock) and tell people about it."""
    text = _clean(text, MAX_TEXT, "the explanation")
    by = _clean(by, MAX_BY, "who explains it")
    snap = target(rec.ledger, about)
    seen = [c["path"] for c in snap.data["changes"] if isinstance(c, dict)
            and isinstance(c.get("path"), str)]
    if paths is not None:
        if len(paths) > MAX_PATHS or not all(isinstance(p, str) and p for p in paths):
            raise ValueError(f"paths: at most {MAX_PATHS} change paths")
        stray = [p for p in paths if not any(_overlaps(p, s) for s in seen)]
        if stray:
            raise ValueError(f"snapshot {snap.seq} has no change at {term(stray[0], 200)}")
    d = snap.data
    data = {"about": snap.seq, "environment_id": d.get("environment_id"),
            "environment": d.get("environment"), "project": d.get("project"),
            "paths": paths, "by": by, "by_verified": bool(verified), "text": text}
    with rec.lock:
        entry: Entry = rec.ledger.append(KIND, data)
    lines = [c for c in d["changes"] if isinstance(c, dict) and (paths is None or any(
        _overlaps(str(c.get("path")), p) for p in paths))]
    where = f"{d.get('project')} / {d.get('environment')}"
    rec.alerter.explained(where, by, bool(verified), text, lines, entry.seq, snap.seq)
    return entry
