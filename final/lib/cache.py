# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Persistent, namespaced TTL cache for JSON-compatible provider results."""

import json
import math
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any


class TTLCache:
    """Use a caller-selected SQLite path and store sanitized response data."""

    def __init__(self, path: str | Path, ttl_seconds: float = 3600) -> None:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("Cache TTL must be positive and finite")
        self.path = Path(path)
        self.ttl_seconds = ttl_seconds
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    source TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
                    expires_at REAL NOT NULL, PRIMARY KEY (source, key)
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS entries_expiry ON entries(expires_at)")

    def get(self, source: str, key: str) -> Any:
        """Return cached JSON or None on a cache miss or expiry."""
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT value FROM entries WHERE source = ? AND key = ? AND expires_at > ?",
                (source, key, time.time()),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def set(self, source: str, key: str, value: Any) -> None:
        """Write or replace an entry and remove expired entries."""
        if value is None:
            raise ValueError("Top-level None is reserved for cache misses")
        payload = json.dumps(value, allow_nan=False)
        with closing(sqlite3.connect(self.path)) as db, db:
            now = time.time()
            db.execute("DELETE FROM entries WHERE expires_at <= ?", (now,))
            db.execute(
                "INSERT OR REPLACE INTO entries VALUES (?, ?, ?, ?)",
                (source, key, payload, now + self.ttl_seconds),
            )
