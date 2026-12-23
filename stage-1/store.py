"""Durable SQLite event log for the Exposure Stage 1 service.

Every state change is appended as one JSON event and committed with
``synchronous=FULL`` before the HTTP response is written.  On startup the log is
replayed in order to rebuild the in-memory state.
"""
from __future__ import annotations

import json
import os
import sqlite3


class Store:
    def __init__(self, data_dir: str | None = None):
        if data_dir is None:
            data_dir = os.environ.get("DATA_DIR", "/data")
        self.path = self._open_path(data_dir)
        self.conn = sqlite3.connect(self.path, check_same_thread=False,
                                    isolation_level=None, timeout=30.0)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL)")

    @staticmethod
    def _open_path(data_dir: str) -> str:
        candidates = [data_dir, os.path.join(os.getcwd(), "data")]
        last_error: Exception | None = None
        for folder in candidates:
            try:
                os.makedirs(folder, exist_ok=True)
                probe = os.path.join(folder, ".exposure_write_test")
                with open(probe, "w", encoding="utf-8") as handle:
                    handle.write("ok")
                os.remove(probe)
                return os.path.join(folder, "exposure.db")
            except Exception as error:  # pragma: no cover - fallback path
                last_error = error
        raise RuntimeError(f"no writable data directory: {last_error}")

    def append(self, event: dict) -> None:
        data = json.dumps(event, separators=(",", ":"), sort_keys=True,
                          ensure_ascii=True)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("INSERT INTO events (data) VALUES (?)", (data,))
            self.conn.execute("COMMIT")
        except Exception:
            try:
                self.conn.execute("ROLLBACK")
            except Exception:
                pass
            raise

    def load(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT data FROM events ORDER BY seq").fetchall()
        return [json.loads(row[0]) for row in rows]
