"""Tamper-evident audit log and human-approval queue, stored in SQLite.

Every event stores the SHA-256 hash of the previous event, like a small blockchain without the
blockchain. Editing or deleting any past row breaks the chain, and ``verify_chain`` shows exactly
where. The gateway process and the dashboard share the same database file, which is how a human
can approve a call that an agent is waiting on.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import anyio

GENESIS = "0" * 64
_HASHED = ("ts", "agent", "server", "tool", "args", "action", "rule", "risk", "reason",
           "approval_id", "approver", "status", "result_preview", "duration_ms", "prev_hash")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, agent TEXT, server TEXT, tool TEXT, args TEXT,
    action TEXT, rule TEXT, risk TEXT, reason TEXT,
    approval_id INTEGER, approver TEXT, status TEXT, result_preview TEXT, duration_ms REAL,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, agent TEXT, server TEXT, tool TEXT, args TEXT, reason TEXT,
    status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT, decided_at TEXT, note TEXT
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _hash(row: dict) -> str:
    payload = json.dumps({k: row.get(k) for k in _HASHED}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class ChainCheck:
    ok: bool
    events: int
    first_bad_id: Optional[int] = None
    detail: str = ""


class AuditLog:
    def __init__(self, path: str | Path = "guardgate_audit.db"):
        self.path = str(path)  # a file path: the gateway and the dashboard share it
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as con:
            con.executescript(_SCHEMA)
            con.execute("PRAGMA journal_mode=WAL")

    @contextmanager
    def _conn(self):
        con = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        con.row_factory = sqlite3.Row
        try:
            yield con
        finally:
            con.close()

    # ------------------------------------------------------------------ events
    def log_event(self, *, agent: str, server: str, tool: str, args: Any, action: str, rule: str,
                  risk: str, reason: str, status: str, result_preview: str = "",
                  duration_ms: float = 0.0, approval_id: Optional[int] = None,
                  approver: Optional[str] = None) -> int:
        row = dict(ts=now_iso(), agent=agent, server=server, tool=tool,
                   args=json.dumps(args, ensure_ascii=False, default=str), action=action, rule=rule,
                   risk=risk, reason=reason, approval_id=approval_id, approver=approver, status=status,
                   result_preview=result_preview, duration_ms=round(float(duration_ms), 2))
        with self._conn() as con:
            con.execute("BEGIN IMMEDIATE")  # serialise writers so the chain never forks
            last = con.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            row["prev_hash"] = last["hash"] if last else GENESIS
            row["hash"] = _hash(row)
            cols = ", ".join(row)
            cur = con.execute(f"INSERT INTO events ({cols}) VALUES ({', '.join('?' * len(row))})",
                              list(row.values()))
            con.execute("COMMIT")
            return int(cur.lastrowid)

    def events(self, limit: Optional[int] = None) -> list[dict]:
        sql = "SELECT * FROM events ORDER BY id DESC" + (f" LIMIT {int(limit)}" if limit else "")
        with self._conn() as con:
            return [dict(r) for r in con.execute(sql)]

    def verify_chain(self) -> ChainCheck:
        prev, count = GENESIS, 0
        with self._conn() as con:
            for r in con.execute("SELECT * FROM events ORDER BY id"):
                row = dict(r)
                count += 1
                if row["prev_hash"] != prev:
                    return ChainCheck(False, count, row["id"], "A previous event was deleted or reordered.")
                if _hash(row) != row["hash"]:
                    return ChainCheck(False, count, row["id"], "This event was edited after it was written.")
                prev = row["hash"]
        return ChainCheck(True, count, None, "All events are intact.")

    # --------------------------------------------------------------- approvals
    def request_approval(self, *, agent: str, server: str, tool: str, args: Any, reason: str) -> int:
        with self._conn() as con:
            cur = con.execute(
                "INSERT INTO approvals (ts, agent, server, tool, args, reason) VALUES (?, ?, ?, ?, ?, ?)",
                (now_iso(), agent, server, tool, json.dumps(args, ensure_ascii=False, default=str), reason))
            return int(cur.lastrowid)

    def decide(self, approval_id: int, approve: bool, by: str, note: str = "") -> bool:
        """Record a human decision. Returns False if the request was no longer pending."""
        if not by.strip():
            raise ValueError("An approver name is required for the audit trail.")
        with self._conn() as con:
            cur = con.execute(
                "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, note = ? "
                "WHERE id = ? AND status = 'pending'",
                ("approved" if approve else "denied", by.strip(), now_iso(), note, approval_id))
            return cur.rowcount == 1

    def approval(self, approval_id: int) -> Optional[dict]:
        with self._conn() as con:
            r = con.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            return dict(r) if r else None

    def approvals(self, status: Optional[str] = None) -> list[dict]:
        sql, params = "SELECT * FROM approvals", ()
        if status:
            sql, params = sql + " WHERE status = ?", (status,)
        with self._conn() as con:
            return [dict(r) for r in con.execute(sql + " ORDER BY id DESC", params)]

    def expire(self, approval_id: int) -> bool:
        with self._conn() as con:
            cur = con.execute("UPDATE approvals SET status = 'expired', decided_at = ? "
                              "WHERE id = ? AND status = 'pending'", (now_iso(), approval_id))
            return cur.rowcount == 1

    async def wait_for_decision(self, approval_id: int, timeout: float, poll: float = 0.5) -> dict:
        """Wait until a human approves or denies, or the timeout passes (then it expires)."""
        deadline = time.monotonic() + timeout
        while True:
            row = self.approval(approval_id)
            if row and row["status"] != "pending":
                return row
            if time.monotonic() >= deadline:
                self.expire(approval_id)
                return self.approval(approval_id)
            await anyio.sleep(poll)
