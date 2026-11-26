"""The attack gallery: run real attacks against a throwaway copy of the trail.

Each attack edits a *copy* of the database with raw SQL, exactly as an
insider with database access would, then audits the copy. The live trail is
never touched, so the gallery is safe to click during a demo or a sales call.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .ledger import Anchor, Ledger, Report, Signer, SQLiteStore, Verifier, audit
from .ledger.log import make_body
from .ledger.merkle import leaf_hash
from .ledger.note import Checkpoint

Attack = Callable[[SQLiteStore, str], str]


def _target(db: SQLiteStore) -> int:
    """Pick a sealed, interesting entry in the middle of the log."""
    rows = list(db.rows())
    picks = [r.seq for r in rows if r.kind in ("flagsmith.flag", "flagsmith.snapshot")]
    picks = picks or [r.seq for r in rows]
    return picks[len(picks) // 2] if picks else 0


def edit_row(db: SQLiteStore, origin: str) -> str:
    seq = _target(db)
    row = db.get(seq)
    assert row is not None
    db.execute("UPDATE entries SET body = ? WHERE seq = ?",
               (row.body.replace(b'"enabled":true', b'"enabled":false', 1)
                if b'"enabled":true' in row.body else row.body + b" ", seq))
    return f"Edited entry {seq} in place with SQL UPDATE"


def delete_row(db: SQLiteStore, origin: str) -> str:
    seq = _target(db)
    db.execute("DELETE FROM entries WHERE seq = ?", (seq,))
    return f"Deleted entry {seq} with SQL DELETE"


def reorder_rows(db: SQLiteStore, origin: str) -> str:
    seq = _target(db)
    a, b = db.get(seq), db.get(seq + 1) or db.get(seq - 1)
    assert a is not None and b is not None
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = ?", (b.body, b.leaf_hash, a.seq))
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = ?", (a.body, a.leaf_hash, b.seq))
    return f"Swapped entries {a.seq} and {b.seq}"


def backdate_row(db: SQLiteStore, origin: str) -> str:
    seq = _target(db)
    row = db.get(seq)
    assert row is not None
    body = json.loads(row.body)
    body["at"] = "2020-01-01T00:00:00.000000Z"
    new = make_body(seq, body["at"], body["kind"], body["data"])
    db.execute("UPDATE entries SET body = ?, leaf_hash = ?, at = ? WHERE seq = ?",
               (new, leaf_hash(new), body["at"], seq))
    return f"Backdated entry {seq} to 2020 and recomputed its hash"


def rewrite_history(db: SQLiteStore, origin: str) -> str:
    """The attack a plain hash chain misses: change an entry, recompute every
    stored hash, and delete the database's checkpoints."""
    seq = _target(db)
    row = db.get(seq)
    assert row is not None
    body = json.loads(row.body)
    body["data"] = {**(body["data"] if isinstance(body["data"], dict) else {}), "actor": "nobody"}
    new = make_body(seq, body["at"], body["kind"], body["data"])
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = ?", (new, leaf_hash(new), seq))
    db.execute("DELETE FROM checkpoints")
    return f"Rewrote entry {seq}, recomputed every hash and deleted all checkpoints"


def forge_checkpoint(db: SQLiteStore, origin: str) -> str:
    size = db.count()
    note = Checkpoint(origin, size, b"\x00" * 32).sign(Signer.generate("flagtrail"))
    db.add_checkpoint(size + 1, note, "2020-01-01T00:00:00Z")
    return "Inserted a checkpoint signed with an attacker's look-alike key"


def truncate_tail(db: SQLiteStore, origin: str) -> str:
    size = db.count()
    cut = max(1, size // 4)
    db.execute("DELETE FROM entries WHERE seq >= ?", (size - cut,))
    db.execute("DELETE FROM checkpoints WHERE size > ?", (size - cut,))
    return f"Restored an 'old backup': dropped the newest {cut} entries and their checkpoints"


def swap_origin(db: SQLiteStore, origin: str) -> str:
    db.execute("UPDATE meta SET value = ? WHERE key = 'origin'", (origin + "-restarted",))
    return "Renamed the log, so its old signed checkpoints no longer seem to apply"


ATTACKS: dict[str, tuple[str, Attack]] = {
    "edit": ("Edit a record", edit_row),
    "delete": ("Delete a record", delete_row),
    "reorder": ("Reorder records", reorder_rows),
    "backdate": ("Backdate a record", backdate_row),
    "rewrite": ("Rewrite history and recompute every hash", rewrite_history),
    "forge": ("Forge a checkpoint", forge_checkpoint),
    "rollback": ("Restore an old backup", truncate_tail),
    "origin": ("Rename the log to dodge its checkpoints", swap_origin),
}


def run_attack(ledger: Ledger, name: str, verifiers: list[Verifier],
               anchors: list[Anchor]) -> dict[str, Any]:
    if name not in ATTACKS:
        raise KeyError(name)
    title, attack = ATTACKS[name]
    with tempfile.TemporaryDirectory(prefix="flagtrail-attack-") as tmp:
        copy_path = Path(tmp) / "copy.db"
        ledger.store.backup_to(copy_path)
        db = SQLiteStore(copy_path)
        try:
            what = attack(db, ledger.origin)
            report: Report = audit(db, verifiers, anchors, origin=ledger.origin)
        finally:
            db.close()
    return {"attack": name, "title": title, "action": what, "detected": not report.ok,
            "report": report.to_dict()}
