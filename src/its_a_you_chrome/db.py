"""SQLite storage for captured fingerprints."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at   TEXT NOT NULL,
    client_ip    TEXT,
    user_agent   TEXT,
    http_version TEXT,
    method       TEXT,
    path         TEXT,
    ja3_hash     TEXT,
    ja3n_hash    TEXT,
    ja4          TEXT,
    akamai_hash  TEXT,
    data         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS results_created ON results (created_at);
"""

SUMMARY_COLUMNS = ("id", "created_at", "client_ip", "user_agent",
                   "http_version", "method", "path", "ja3_hash", "ja3n_hash",
                   "ja4", "akamai_hash")


class Store:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def add(self, record: dict[str, Any]) -> int:
        """Insert ``record``; sets and returns its new ``id``."""
        http = record.get("http", {})
        cur = self.conn.execute(
            "INSERT INTO results (created_at, client_ip, user_agent, "
            "http_version, method, path, ja3_hash, ja3n_hash, ja4, "
            "akamai_hash, data) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (record["time"], record.get("client_ip"), record.get("user_agent"),
             http.get("version"), http.get("method"), http.get("path"),
             record.get("ja3_hash"), record.get("ja3n_hash"),
             record.get("ja4"), record.get("akamai_hash"), "{}"),
        )
        record["id"] = cur.lastrowid
        self.conn.execute("UPDATE results SET data = ? WHERE id = ?",
                          (json.dumps(record), record["id"]))
        self.conn.commit()
        return record["id"]

    def get(self, result_id: int) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT data FROM results WHERE id = ?",
                                (result_id,)).fetchone()
        return json.loads(row["data"]) if row else None

    def list(self, limit: int = 200, offset: int = 0) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            f"SELECT {', '.join(SUMMARY_COLUMNS)} FROM results "
            "ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM results").fetchone()[0]

    def clear(self) -> int:
        """Delete every result and restart ids at 1; returns how many went."""
        n = self.count()
        self.conn.execute("DELETE FROM results")
        self.conn.execute("DELETE FROM sqlite_sequence WHERE name = 'results'")
        self.conn.commit()
        return n

    def close(self) -> None:
        self.conn.close()
