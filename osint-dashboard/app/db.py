"""SQLite persistence (standard library only).

Schema
------
scans     one row per scan run (target, status, timings, JSON summary of metrics)
findings  every discovered item, typed: subdomain | certificate | host | port | vuln | email | whois
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT NOT NULL,
    target_type TEXT NOT NULL,
    status      TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    summary     TEXT NOT NULL DEFAULT '{}',
    error       TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target, started_at);
CREATE TABLE IF NOT EXISTS findings (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source  TEXT NOT NULL,
    type    TEXT NOT NULL,
    value   TEXT NOT NULL,
    data    TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, type);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    source: str
    type: str
    value: str
    data: dict[str, Any] = field(default_factory=dict)


class Database:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ scans
    def create_scan(self, target: str, target_type: str, *, started_at: str | None = None,
                    status: str = "queued") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO scans(target, target_type, status, started_at) VALUES (?,?,?,?)",
                (target, target_type, status, started_at or utcnow()),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def update_scan(self, scan_id: int, *, status: str | None = None, summary: dict | None = None,
                    error: str | None = None, finished: bool = False, finished_at: str | None = None) -> None:
        sets, args = [], []
        if status is not None:
            sets.append("status = ?"); args.append(status)
        if summary is not None:
            sets.append("summary = ?"); args.append(json.dumps(summary))
        if error is not None:
            sets.append("error = ?"); args.append(error)
        if finished or finished_at:
            sets.append("finished_at = ?"); args.append(finished_at or utcnow())
        if not sets:
            return
        with self._lock:
            self._conn.execute(f"UPDATE scans SET {', '.join(sets)} WHERE id = ?", (*args, scan_id))
            self._conn.commit()

    @staticmethod
    def _scan_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["summary"] = json.loads(d.get("summary") or "{}")
        return d

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._scan_row(row) if row else None

    def list_scans(self, *, target: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM scans", []
        if target:
            q += " WHERE target = ?"; args.append(target)
        q += " ORDER BY started_at DESC, id DESC LIMIT ?"
        args.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(q, args).fetchall()
        return [self._scan_row(r) for r in rows]

    def delete_scan(self, scan_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def previous_completed_scan(self, target: str, before_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE target = ? AND status = 'completed' AND id < ? ORDER BY id DESC LIMIT 1",
                (target, before_id),
            ).fetchone()
        return self._scan_row(row) if row else None

    def trend(self, target: str, limit: int = 60) -> list[dict[str, Any]]:
        """Completed scans of ``target`` oldest→newest with their metric summaries."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM (SELECT * FROM scans WHERE target = ? AND status = 'completed' "
                "ORDER BY started_at DESC, id DESC LIMIT ?) ORDER BY started_at ASC, id ASC",
                (target, limit),
            ).fetchall()
        return [self._scan_row(r) for r in rows]

    def list_targets(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT target, target_type, COUNT(*) AS scans, MAX(started_at) AS last_scan, "
                "MAX(id) AS last_scan_id FROM scans GROUP BY target, target_type ORDER BY last_scan DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._lock:
            c = self._conn
            return {
                "targets": c.execute("SELECT COUNT(DISTINCT target) FROM scans").fetchone()[0],
                "scans": c.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
                "findings": c.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
            }

    # --------------------------------------------------------------- findings
    def add_findings(self, scan_id: int, findings: Iterable[Finding]) -> int:
        rows = [(scan_id, f.source, f.type, f.value, json.dumps(f.data, default=str)) for f in findings]
        with self._lock:
            self._conn.executemany(
                "INSERT INTO findings(scan_id, source, type, value, data) VALUES (?,?,?,?,?)", rows
            )
            self._conn.commit()
        return len(rows)

    def get_findings(self, scan_id: int, type_: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT source, type, value, data FROM findings WHERE scan_id = ?", [scan_id]
        if type_:
            q += " AND type = ?"; args.append(type_)
        q += " ORDER BY type, value"
        with self._lock:
            rows = self._conn.execute(q, args).fetchall()
        return [{"source": r["source"], "type": r["type"], "value": r["value"], "data": json.loads(r["data"])}
                for r in rows]
