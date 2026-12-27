"""WS5 Durable SQLite persistence for findings, containment rules, and execution evidence."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any


class OpsStateStore:
    """SQLite-backed store persisting WS3 findings, active containment, and execution evidence."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ops_findings (
                    finding_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ops_containment (
                    action_id TEXT PRIMARY KEY,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    tool_name TEXT,
                    authorized_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ops_execution_evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    forwarded_to_upstream INTEGER NOT NULL,
                    outcome TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _digest(payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def save_finding(self, finding: dict[str, Any]) -> None:
        payload_json = json.dumps(finding, sort_keys=True, ensure_ascii=True)
        rec_sha = self._digest(finding)
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO ops_findings (
                    finding_id, category, severity, principal_id, session_id,
                    payload_json, record_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(finding["finding_id"]),
                    str(finding["category"]),
                    str(finding["severity"]),
                    str(finding["principal_id"]),
                    str(finding["session_id"]),
                    payload_json,
                    rec_sha,
                    str(finding.get("created_at", datetime.now(timezone.utc).isoformat())),
                ),
            )
            self._conn.commit()

    def list_findings(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json, record_sha256 FROM ops_findings ORDER BY rowid DESC LIMIT ?",
                (max(1, min(500, int(limit))),),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in reversed(rows):
            data = json.loads(r["payload_json"])
            if not hmac.compare_digest(self._digest(data), str(r["record_sha256"])):
                raise ValueError("Tampered persisted finding record detected")
            out.append(data)
        return out

    def save_containment(self, action: dict[str, Any]) -> None:
        rec_sha = self._digest(action)
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO ops_containment (
                    action_id, action_type, target, tool_name,
                    authorized_by, reason, expires_at, created_at, record_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(action["action_id"]),
                    str(action["action_type"]),
                    str(action["target"]),
                    action.get("tool_name"),
                    str(action["authorized_by"]),
                    str(action["reason"]),
                    str(action["expires_at"]),
                    str(action.get("created_at", datetime.now(timezone.utc).isoformat())),
                    rec_sha,
                ),
            )
            self._conn.commit()

    def load_containment_history(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ops_containment ORDER BY rowid ASC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            data: dict[str, Any] = {
                "action_id": str(r["action_id"]),
                "action_type": str(r["action_type"]),
                "target": str(r["target"]),
                "tool_name": str(r["tool_name"]) if r["tool_name"] is not None else None,
                "authorized_by": str(r["authorized_by"]),
                "reason": str(r["reason"]),
                "expires_at": str(r["expires_at"]),
                "created_at": str(r["created_at"]),
            }
            if not hmac.compare_digest(self._digest(data), str(r["record_sha256"])):
                raise ValueError(f"Tampered persisted containment record: {data['action_id']}")
            out.append(data)
        return out

    def save_execution_evidence(self, record: dict[str, Any]) -> None:
        payload_json = json.dumps(record, sort_keys=True, ensure_ascii=True)
        rec_sha = self._digest(record)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ops_execution_evidence (
                    call_id, server_id, tool_name, verdict,
                    forwarded_to_upstream, outcome, payload_json, record_sha256, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(record["call_id"]),
                    str(record["server_id"]),
                    str(record["tool_name"]),
                    str(record["verdict"]),
                    1 if record.get("forwarded_to_upstream") else 0,
                    str(record["outcome"]),
                    payload_json,
                    rec_sha,
                    str(record.get("timestamp", datetime.now(timezone.utc).isoformat())),
                ),
            )
            self._conn.commit()

    def list_execution_evidence(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json, record_sha256 FROM ops_execution_evidence ORDER BY id DESC LIMIT ?",
                (max(1, min(500, int(limit))),),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in reversed(rows):
            data = json.loads(r["payload_json"])
            if not hmac.compare_digest(self._digest(data), str(r["record_sha256"])):
                raise ValueError("Tampered persisted execution evidence record detected")
            out.append(data)
        return out

    def list_unresolved_executions(self) -> list[dict[str, Any]]:
        """Return every persisted pending_execution lacking a matching terminal outcome."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT call_id, outcome, payload_json, record_sha256 FROM ops_execution_evidence ORDER BY id ASC"
            ).fetchall()
        pending: dict[str, dict[str, Any]] = {}
        terminal: set[str] = set()
        for r in rows:
            data = json.loads(r["payload_json"])
            if not hmac.compare_digest(self._digest(data), str(r["record_sha256"])):
                raise ValueError("Tampered persisted execution evidence record detected")
            if str(r["call_id"]) != str(data.get("call_id")) or str(r["outcome"]) != str(data.get("outcome")):
                raise ValueError("Indexed column tamper mismatch in execution evidence")
            cid = str(data.get("call_id"))
            outcome = str(data.get("outcome"))
            if outcome == "pending_execution":
                pending[cid] = data
            elif outcome in ("executed", "upstream_error", "blocked"):
                terminal.add(cid)
        return [rec for cid, rec in pending.items() if cid not in terminal]
