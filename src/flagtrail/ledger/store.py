"""SQLite storage for the ledger.

The store is deliberately dumb: it keeps rows and nothing it holds is
trusted. Whoever can write to the database can change any row, so every
guarantee comes from recomputing hashes and checking signed checkpoints
(see ``audit.py``), never from the store itself.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    seq       INTEGER PRIMARY KEY,
    at        TEXT NOT NULL,
    kind      TEXT NOT NULL,
    body      BLOB NOT NULL,
    leaf_hash BLOB NOT NULL,
    disclosures BLOB
);
CREATE INDEX IF NOT EXISTS entries_kind ON entries(kind);
CREATE INDEX IF NOT EXISTS entries_at ON entries(at);
CREATE TABLE IF NOT EXISTS checkpoints (
    size       INTEGER PRIMARY KEY,
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _blob(value: object) -> bytes:
    """Read a BLOB column however an attacker may have rewritten it: never raise.

    Garbage still comes back as bytes, so the auditor sees a hash mismatch
    instead of crashing.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if value is None:
        return b""
    return str(value).encode("utf-8", "surrogatepass")


@dataclass(frozen=True)
class Row:
    seq: int
    at: str
    kind: str
    body: bytes
    leaf_hash: bytes
    disclosures: bytes | None = None  # v2 entries: the salted data (see disclose.py)


def _row(r: Any) -> Row:
    return Row(r[0], r[1], r[2], _blob(r[3]), _blob(r[4]), None if r[5] is None else _blob(r[5]))


class SQLiteStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        if self.path != ":memory:" and not os.path.exists(self.path):
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(SCHEMA)
        columns = {r[1] for r in self._db.execute("PRAGMA table_info(entries)")}
        if "disclosures" not in columns:  # a trail created before format v2
            self._db.execute("ALTER TABLE entries ADD COLUMN disclosures BLOB")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # -- meta ----------------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    # -- entries -------------------------------------------------------------

    def append(self, row: Row) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO entries(seq, at, kind, body, leaf_hash, disclosures) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (row.seq, row.at, row.kind, row.body, row.leaf_hash, row.disclosures),
            )

    def count(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM entries").fetchone()[0])

    def next_seq(self) -> int:
        with self._lock:
            value = self._db.execute("SELECT MAX(seq) FROM entries").fetchone()[0]
        return 0 if value is None else value + 1

    def get(self, seq: int) -> Row | None:
        with self._lock:
            r = self._db.execute(
                "SELECT seq, at, kind, body, leaf_hash, disclosures FROM entries WHERE seq = ?", (seq,)
            ).fetchone()
        return _row(r) if r else None

    def rows(self, start: int = 0, end: int | None = None, *, kind: str | None = None,
             newest_first: bool = False, limit: int | None = None) -> Iterator[Row]:
        sql = "SELECT seq, at, kind, body, leaf_hash, disclosures FROM entries WHERE seq >= ?"
        args: list[object] = [start]
        if end is not None:
            sql += " AND seq < ?"
            args.append(end)
        if kind is not None:
            sql += " AND kind = ?"
            args.append(kind)
        sql += " ORDER BY seq " + ("DESC" if newest_first else "ASC")
        if limit is not None:
            sql += " LIMIT ?"
            args.append(limit)
        with self._lock:
            fetched = self._db.execute(sql, args).fetchall()
        for r in fetched:
            yield _row(r)

    # -- checkpoints ---------------------------------------------------------

    def add_checkpoint(self, size: int, note: str, created_at: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO checkpoints(size, note, created_at) VALUES (?, ?, ?)",
                (size, note, created_at),
            )

    def checkpoints(self) -> list[tuple[int, str]]:
        with self._lock:
            return [(r[0], r[1]) for r in self._db.execute(
                "SELECT size, note FROM checkpoints ORDER BY size"
            )]

    def latest_checkpoint(self) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT note FROM checkpoints ORDER BY size DESC LIMIT 1"
            ).fetchone()
        return row[0] if row else None

    def backup_to(self, path: str | Path) -> None:
        """Consistent online copy of the database (SQLite backup API)."""
        dst = sqlite3.connect(str(path))
        try:
            with self._lock:
                self._db.backup(dst)
        finally:
            dst.close()

    def execute(self, sql: str, args: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Raw access, used by tests and the tamper demo to play the attacker."""
        with self._lock:
            return self._db.execute(sql, args).fetchall()
