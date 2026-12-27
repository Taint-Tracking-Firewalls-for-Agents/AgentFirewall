"""Deterministic, exact-action, single-use human approval store with TOCTOU protection."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any


def canonical_args_sha256(args: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of exact tool call arguments."""
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalError(PermissionError):
    """Raised whenever an ASK approval token is invalid, expired, mismatched, or replayed."""

    def __init__(self, message: str, *, code: str = "E_APPROVAL_INVALID") -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class ApprovalToken:
    """Exact-action authorization token bound to principal, session, task, tool, args digest, and policy digest."""

    nonce: str
    principal_id: str
    server_id: str
    tool_name: str
    args_sha256: str
    policy_version: str
    policy_sha256: str
    expires_at: str
    status: str
    session_id: str | None = None
    task_id: str | None = None
    approver_id: str | None = None
    consumed_at: str | None = None


class BoundApprovalStore:
    """SQLite-backed atomic single-use store for bound ASK human approvals."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        default_ttl_seconds: int = 300,
    ) -> None:
        self.db_path = str(db_path)
        self.default_ttl_seconds = max(5, int(default_ttl_seconds))
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_tokens (
                    nonce TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    session_id TEXT,
                    task_id TEXT,
                    approver_id TEXT,
                    consumed_at TEXT
                )
                """
            )
            cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(approval_tokens)").fetchall()
            }
            if "session_id" not in cols:
                self._conn.execute("ALTER TABLE approval_tokens ADD COLUMN session_id TEXT")
            if "task_id" not in cols:
                self._conn.execute("ALTER TABLE approval_tokens ADD COLUMN task_id TEXT")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_token(row: sqlite3.Row) -> ApprovalToken:
        return ApprovalToken(
            nonce=str(row["nonce"]),
            principal_id=str(row["principal_id"]),
            server_id=str(row["server_id"]),
            tool_name=str(row["tool_name"]),
            args_sha256=str(row["args_sha256"]),
            policy_version=str(row["policy_version"]),
            policy_sha256=str(row["policy_sha256"]),
            expires_at=str(row["expires_at"]),
            status=str(row["status"]),
            session_id=row["session_id"],
            task_id=row["task_id"],
            approver_id=row["approver_id"],
            consumed_at=row["consumed_at"],
        )

    def issue(
        self,
        *,
        principal_id: str,
        server_id: str,
        tool_name: str,
        args: dict[str, Any],
        policy_version: str,
        policy_sha256: str,
        session_id: str | None = None,
        task_id: str | None = None,
        ttl_seconds: int | None = None,
    ) -> ApprovalToken:
        """Create a PENDING exact-action approval request."""
        ttl = self.default_ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        if ttl < 1 or ttl > 86400:
            raise ValueError("Approval ttl_seconds must be between 1 and 86400")
        expires = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
        nonce = secrets.token_urlsafe(24)
        digest = canonical_args_sha256(args)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approval_tokens (
                    nonce, principal_id, server_id, tool_name, args_sha256,
                    policy_version, policy_sha256, expires_at, status,
                    session_id, task_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (
                    nonce,
                    principal_id,
                    server_id,
                    tool_name,
                    digest,
                    policy_version,
                    policy_sha256,
                    expires,
                    session_id,
                    task_id,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM approval_tokens WHERE nonce = ?", (nonce,)).fetchone()
        assert row is not None
        return self._row_to_token(row)

    def approve(self, nonce: str, *, approver_id: str) -> ApprovalToken:
        """Transition a non-expired PENDING approval token to APPROVED."""
        if not approver_id or not approver_id.strip():
            raise ApprovalError("Approver identity required", code="E_APPROVAL_INVALID")
        now = datetime.now(timezone.utc)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM approval_tokens WHERE nonce = ?", (nonce,)).fetchone()
                if row is None:
                    self._conn.rollback()
                    raise ApprovalError("Approval token not found", code="E_APPROVAL_NOT_FOUND")
                if row["status"] != "PENDING":
                    self._conn.rollback()
                    raise ApprovalError(
                        f"Cannot approve token in status {row['status']}",
                        code="E_APPROVAL_REPLAY",
                    )
                if datetime.fromisoformat(row["expires_at"]) <= now:
                    self._conn.execute("UPDATE approval_tokens SET status = 'EXPIRED' WHERE nonce = ?", (nonce,))
                    self._conn.commit()
                    raise ApprovalError("Approval token expired", code="E_APPROVAL_EXPIRED")

                self._conn.execute(
                    "UPDATE approval_tokens SET status = 'APPROVED', approver_id = ? WHERE nonce = ? AND status = 'PENDING'",
                    (approver_id.strip(), nonce),
                )
                self._conn.commit()
                updated = self._conn.execute("SELECT * FROM approval_tokens WHERE nonce = ?", (nonce,)).fetchone()
            except ApprovalError:
                raise
            except Exception:
                self._conn.rollback()
                raise
        assert updated is not None
        return self._row_to_token(updated)

    def revoke(self, nonce: str) -> None:
        """Revoke an approval token so it can never be consumed."""
        with self._lock:
            self._conn.execute(
                "UPDATE approval_tokens SET status = 'REVOKED' WHERE nonce = ? AND status IN ('PENDING', 'APPROVED')",
                (nonce,),
            )
            self._conn.commit()

    def list_tokens(self, *, limit: int = 100) -> list[ApprovalToken]:
        """Return recent approval records for admin review."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM approval_tokens ORDER BY rowid DESC LIMIT ?",
                (max(1, min(500, int(limit))),),
            ).fetchall()
        return [self._row_to_token(r) for r in rows]

    def verify_and_consume(
        self,
        *,
        nonce: str,
        principal_id: str,
        server_id: str,
        tool_name: str,
        args: dict[str, Any],
        policy_version: str,
        policy_sha256: str,
        session_id: str | None = None,
        task_id: str | None = None,
    ) -> ApprovalToken:
        """Atomically verify all exact-action bindings and consume single-use approval."""
        if not nonce:
            raise ApprovalError("Approval nonce missing", code="E_APPROVAL_REQUIRED")

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        actual_args_sha = canonical_args_sha256(args)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM approval_tokens WHERE nonce = ?", (nonce,)).fetchone()
                if row is None:
                    self._conn.rollback()
                    raise ApprovalError("Approval token not found", code="E_APPROVAL_NOT_FOUND")

                status = str(row["status"])
                if status == "CONSUMED":
                    self._conn.rollback()
                    raise ApprovalError("Approval token already consumed (replay blocked)", code="E_APPROVAL_REPLAY")
                if status == "REVOKED":
                    self._conn.rollback()
                    raise ApprovalError("Approval token revoked", code="E_APPROVAL_REVOKED")
                if status != "APPROVED":
                    self._conn.rollback()
                    raise ApprovalError(f"Approval token not approved (status={status})", code="E_APPROVAL_REQUIRED")

                if datetime.fromisoformat(row["expires_at"]) <= now:
                    self._conn.execute("UPDATE approval_tokens SET status = 'EXPIRED' WHERE nonce = ?", (nonce,))
                    self._conn.commit()
                    raise ApprovalError("Approval token expired", code="E_APPROVAL_EXPIRED")

                if row["principal_id"] != principal_id:
                    self._conn.rollback()
                    raise ApprovalError("Approval principal mismatch", code="E_APPROVAL_MISMATCH")
                if row["session_id"] is not None and row["session_id"] != session_id:
                    self._conn.rollback()
                    raise ApprovalError("Approval session_id mismatch (cross-session reuse blocked)", code="E_APPROVAL_MISMATCH")
                if row["task_id"] is not None and row["task_id"] != task_id:
                    self._conn.rollback()
                    raise ApprovalError("Approval task_id mismatch (cross-task reuse blocked)", code="E_APPROVAL_MISMATCH")
                if row["server_id"] != server_id or row["tool_name"] != tool_name:
                    self._conn.rollback()
                    raise ApprovalError("Approval tool/server binding mismatch", code="E_APPROVAL_MISMATCH")
                if row["args_sha256"] != actual_args_sha:
                    self._conn.rollback()
                    raise ApprovalError(
                        "Approval argument TOCTOU mismatch: executed arguments differ from approved action",
                        code="E_APPROVAL_MISMATCH",
                    )
                if row["policy_version"] != policy_version or row["policy_sha256"] != policy_sha256:
                    self._conn.rollback()
                    raise ApprovalError(
                        "Approval invalidated: policy version or SHA-256 changed since approval",
                        code="E_APPROVAL_STALE_POLICY",
                    )

                cur = self._conn.execute(
                    """
                    UPDATE approval_tokens
                    SET status = 'CONSUMED', consumed_at = ?
                    WHERE nonce = ? AND status = 'APPROVED'
                    """,
                    (now_iso, nonce),
                )
                if cur.rowcount != 1:
                    self._conn.rollback()
                    raise ApprovalError("Concurrent replay rejected", code="E_APPROVAL_REPLAY")
                self._conn.commit()
                consumed = self._conn.execute("SELECT * FROM approval_tokens WHERE nonce = ?", (nonce,)).fetchone()
            except ApprovalError:
                raise
            except Exception:
                self._conn.rollback()
                raise
        assert consumed is not None
        return self._row_to_token(consumed)
