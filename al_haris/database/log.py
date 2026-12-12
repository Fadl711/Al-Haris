from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class OperationLog:
    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS operations (id INTEGER PRIMARY KEY, at TEXT NOT NULL, operation TEXT NOT NULL, status TEXT NOT NULL, input_name TEXT, output_name TEXT, detail TEXT)")

    def add(self, operation: str, status: str, input_name: str | None = None, output_name: str | None = None, detail: str | None = None):
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO operations(at, operation, status, input_name, output_name, detail) VALUES(?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(), operation, status, input_name, output_name, detail))

    def recent(self, limit: int = 50) -> list[tuple]:
        with sqlite3.connect(self.path) as db:
            return db.execute("SELECT at, operation, status, input_name, output_name, detail FROM operations ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def clear(self):
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM operations")
