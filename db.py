#!/usr/bin/env python3
"""Tiny SQLite store for audit history (optional — the tool works without it).

Only counts, scores and usernames are stored. Passwords are NEVER stored.
"""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "passwords.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audits (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               kind TEXT, summary_json TEXT, created_at TEXT)"""
    )
    conn.commit()
    return conn


def save_audit(kind, summary, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO audits (kind, summary_json, created_at)"
        " VALUES (?, ?, ?)",
        (kind, json.dumps(summary), summary.get("created_at", "")),
    )
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def list_audits(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, kind, summary_json, created_at FROM audits"
        " ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [{"id": r[0], "kind": r[1], "summary": json.loads(r[2]),
             "created_at": r[3]} for r in rows]
