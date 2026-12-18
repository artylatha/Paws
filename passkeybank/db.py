"""Tiny SQLite data layer for PasskeyBank (disposable lab fixture)."""
from __future__ import annotations

import sqlite3
import threading
from typing import Any

SCHEMA = """
CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    email         TEXT UNIQUE NOT NULL,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'customer',
    user_handle   TEXT UNIQUE NOT NULL,
    locked        INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL
);
CREATE TABLE credentials (
    id            TEXT PRIMARY KEY,           -- base64url credential ID
    user_id       INTEGER NOT NULL,
    public_key    BLOB NOT NULL,              -- COSE_Key bytes
    alg           INTEGER NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    name          TEXT NOT NULL,
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    last_used_at  REAL
);
CREATE TABLE sessions (
    sid           TEXT PRIMARY KEY,
    user_id       INTEGER,                    -- NULL = anonymous pre-login session
    credential_id TEXT,                       -- credential used to sign in
    created_at    REAL NOT NULL,
    last_seen     REAL NOT NULL,
    auth_time     REAL,
    revoked       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE challenges (
    challenge     TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,              -- signup | add | auth | reauth | recovery
    sid           TEXT NOT NULL,
    user_id       INTEGER,
    payload       TEXT,                       -- JSON (pending signup data etc.)
    created_at    REAL NOT NULL,
    used          INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    number        TEXT NOT NULL,
    label         TEXT NOT NULL,
    balance_cents INTEGER NOT NULL
);
CREATE TABLE transactions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id    INTEGER NOT NULL,
    amount_cents  INTEGER NOT NULL,
    description   TEXT NOT NULL,
    created_at    REAL NOT NULL
);
CREATE TABLE recovery_tokens (
    token         TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL,
    created_at    REAL NOT NULL,
    used          INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE mailbox (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient     TEXT NOT NULL,
    subject       TEXT NOT NULL,
    body          TEXT NOT NULL,
    token         TEXT,
    created_at    REAL NOT NULL
);
CREATE TABLE audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    at            REAL NOT NULL,
    event         TEXT NOT NULL,
    detail        TEXT
);
"""


class Database:
    """A single shared connection guarded by a lock (fine for a lab app)."""

    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.reset()

    def reset(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            tables = [r[0] for r in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            for t in tables:
                cur.execute(f"DROP TABLE IF EXISTS {t}")
            cur.executescript(SCHEMA)
            self._conn.commit()

    def query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, args))

    def one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    def execute(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, args)
            self._conn.commit()
            return cur.lastrowid

    def execute_rowcount(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, args)
            self._conn.commit()
            return cur.rowcount


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None
