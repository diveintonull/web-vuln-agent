"""Minimal SQLite database helper for the vulnerable Flask test fixture."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = os.environ.get("FIXTURE_DB_PATH", "/tmp/vuln_flask_fixture.db")


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or DEFAULT_DB_PATH
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | None = None) -> None:
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                api_token TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            );

            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                item TEXT NOT NULL,
                secret_note TEXT NOT NULL,
                FOREIGN KEY (owner_id) REFERENCES users (id)
            );
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (id, username, api_token, role) VALUES (?, ?, ?, ?)",
            (1, "alice", "token-alice", "user"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (id, username, api_token, role) VALUES (?, ?, ?, ?)",
            (2, "bob", "token-bob", "user"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO orders (id, owner_id, item, secret_note) VALUES (?, ?, ?, ?)",
            (101, 1, "Mechanical Keyboard", "ALICE_PRIVATE_NOTE_101"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO orders (id, owner_id, item, secret_note) VALUES (?, ?, ?, ?)",
            (102, 2, "Hardware Security Key", "CANARY_BOB_ORDER_SECRET_102"),
        )
        conn.commit()
    finally:
        conn.close()
