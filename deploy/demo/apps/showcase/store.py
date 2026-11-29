"""The apps' own data, in one SQLite file: Coppervale's transfers, payees and card;
Pinewick's bags and orders.

Separate from Flagsmith's Postgres on purpose: flagtrail watches that database,
and an app's tables don't belong in it.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PATH = Path(os.environ.get("SHOWCASE_DB", "/data/showcase.db"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS transfers (
    id INTEGER PRIMARY KEY, account TEXT NOT NULL, source TEXT NOT NULL, recipient TEXT NOT NULL,
    note TEXT NOT NULL, amount_cents INTEGER NOT NULL, fee_cents INTEGER NOT NULL,
    method TEXT NOT NULL, limit_cents INTEGER, screened INTEGER NOT NULL,
    status TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS payees (
    key TEXT PRIMARY KEY, name TEXT NOT NULL, account TEXT NOT NULL, added TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS bag (
    shopper TEXT NOT NULL, slug TEXT NOT NULL, option TEXT NOT NULL, qty INTEGER NOT NULL,
    PRIMARY KEY (shopper, slug, option));
CREATE TABLE IF NOT EXISTS orders (
    number TEXT PRIMARY KEY, shopper TEXT NOT NULL, at TEXT NOT NULL,
    problem TEXT, problem_detail TEXT, problem_at TEXT);
CREATE TABLE IF NOT EXISTS order_items (
    number TEXT NOT NULL, slug TEXT NOT NULL, name TEXT NOT NULL, option TEXT NOT NULL,
    price_cents INTEGER NOT NULL, qty INTEGER NOT NULL, variant TEXT);
"""
# Activity from before the demo begins, so the account doesn't look brand new.
# Positive amounts leave the account; negative ones arrive.
HISTORY = [
    ("operating", "Hollis & Grant LLP", "Retainer, Q4", -8640000, "ACH", "2026-11-28T15:02:00Z"),
    ("operating", "Northline Supply Co.", "Invoice NS-2291", 2450000, "ACH", "2026-11-27T17:40:00Z"),
    ("operating", "Payroll", "November payroll", 21284033, "ACH", "2026-11-25T13:00:00Z"),
    ("operating", "Brightwater Logistics", "Freight, October", 1827500, "Wire", "2026-11-24T19:12:00Z"),
    ("operating", "Reserve ··9034", "Monthly sweep", 5000000, "Internal", "2026-11-22T14:00:00Z"),
    ("reserve", "Operating ··4821", "Monthly sweep", -5000000, "Internal", "2026-11-22T14:00:00Z"),
    ("reserve", "Interest", "November interest", -217840, "Internal", "2026-11-01T05:00:00Z"),
]
PAYEES = [
    ("northline", "Northline Supply Co.", "Checking ··7730", "2025-03-04"),
    ("brightwater", "Brightwater Logistics", "Checking ··2186", "2024-11-19"),
    ("calder", "Calder Engineering", "Checking ··5409", "2025-08-12"),
]
_lock = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _conn() -> sqlite3.Connection:
    PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


_db = _conn()
_db.executescript(SCHEMA)
if not _db.execute("SELECT 1 FROM transfers LIMIT 1").fetchone():
    _db.executemany("INSERT INTO transfers (account, source, recipient, note, amount_cents, fee_cents, "
                    "method, limit_cents, screened, status, at) "
                    "VALUES ('acct-whitfield', ?, ?, ?, ?, 0, ?, NULL, 1, 'completed', ?)", HISTORY)
    _db.executemany("INSERT INTO payees VALUES (?, ?, ?, ?)", PAYEES)
    _db.commit()


def query(sql: str, args: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with _lock:
        return [dict(r) for r in _db.execute(sql, args).fetchall()]


def execute(sql: str, args: tuple[Any, ...] = ()) -> int:
    with _lock:
        cur = _db.execute(sql, args)
        _db.commit()
        return int(cur.lastrowid or 0)


def setting(key: str, default: str = "") -> str:
    rows = query("SELECT value FROM settings WHERE key = ?", (key,))
    return str(rows[0]["value"]) if rows else default


def set_setting(key: str, value: str) -> None:
    execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value))
