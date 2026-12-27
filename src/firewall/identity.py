"""WS12/Prerequisite Agent Identity and Persistent Capability Attenuation Store."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import threading

from firewall.provenance_graph import TaskCapability


@dataclass(frozen=True)
class BoundCapabilityRecord:
    """Task capability strictly bound to its owning authenticated principal."""

    owner_principal_id: str
    capability: TaskCapability
    parent_principal_id: str | None = None
    parent_task_id: str | None = None
    revoked: bool = False
    revocation_reason: str | None = None


class AgentCapabilityStore:
    """Manages least-privilege task capabilities with strict monotonic delegation & optional SQLite persistence."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._caps: dict[str, BoundCapabilityRecord] = {}
        self._conn: sqlite3.Connection | None = None
        self.durable = db_path is not None

        if db_path is not None:
            p = str(db_path)
            if p != ":memory:":
                Path(p).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(p, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS agent_capabilities (
                        task_id TEXT PRIMARY KEY,
                        owner_principal_id TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        record_sha256 TEXT NOT NULL
                    )
                    """
                )
                self._conn.commit()
                self._load_persisted()

    @staticmethod
    def _record_payload(rec: BoundCapabilityRecord) -> dict[str, object]:
        return {
            "task_id": rec.capability.task_id,
            "owner_principal_id": rec.owner_principal_id,
            "allowed_tools": sorted(rec.capability.allowed_tools),
            "allowed_scopes": sorted(rec.capability.allowed_scopes),
            "max_risk_tier": rec.capability.max_risk_tier,
            "expires_at": rec.capability.expires_at,
            "parent_principal_id": rec.parent_principal_id,
            "parent_task_id": rec.parent_task_id,
            "revoked": rec.revoked,
            "revocation_reason": rec.revocation_reason,
        }

    @staticmethod
    def _digest(payload: dict[str, object]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _persist(self, rec: BoundCapabilityRecord) -> None:
        if self._conn is None:
            return
        payload = self._record_payload(rec)
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        sha = self._digest(payload)
        self._conn.execute(
            """
            INSERT INTO agent_capabilities (task_id, owner_principal_id, payload_json, record_sha256)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                owner_principal_id=excluded.owner_principal_id,
                payload_json=excluded.payload_json,
                record_sha256=excluded.record_sha256
            """,
            (rec.capability.task_id, rec.owner_principal_id, payload_json, sha),
        )
        self._conn.commit()

    def _load_persisted(self) -> None:
        if self._conn is None:
            return
        rows = self._conn.execute("SELECT * FROM agent_capabilities").fetchall()
        for row in rows:
            tid = str(row["task_id"])
            owner = str(row["owner_principal_id"])
            payload = json.loads(str(row["payload_json"]))
            if not hmac.compare_digest(self._digest(payload), str(row["record_sha256"])):
                raise ValueError(f"Persisted capability integrity check failed for {tid}")
            if payload.get("task_id") != tid or payload.get("owner_principal_id") != owner:
                raise ValueError(f"Persisted capability key mismatch for {tid}")
            cap = TaskCapability(
                task_id=tid,
                allowed_tools=frozenset(payload.get("allowed_tools") or ()),
                allowed_scopes=frozenset(payload.get("allowed_scopes") or ()),
                max_risk_tier=str(payload["max_risk_tier"]),
                expires_at=str(payload["expires_at"]),
            )
            self._caps[tid] = BoundCapabilityRecord(
                owner_principal_id=owner,
                capability=cap,
                parent_principal_id=payload.get("parent_principal_id"),
                parent_task_id=payload.get("parent_task_id"),
                revoked=bool(payload.get("revoked", False)),
                revocation_reason=payload.get("revocation_reason"),
            )

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def grant_root(
        self,
        *,
        owner_principal_id: str,
        task_id: str,
        allowed_tools: set[str] | frozenset[str] | list[str],
        allowed_scopes: set[str] | frozenset[str] | list[str],
        max_risk_tier: str,
        ttl_seconds: int = 900,
        actor_role: str,
    ) -> BoundCapabilityRecord:
        """Issue a root task capability (admin-only)."""
        if actor_role != "admin":
            raise PermissionError("Root capability grant requires admin role")
        if not owner_principal_id.strip() or not task_id.strip():
            raise ValueError("owner_principal_id and task_id are required")
        expires = (datetime.now(timezone.utc) + timedelta(seconds=max(1, int(ttl_seconds)))).isoformat()
        cap = TaskCapability(
            task_id=task_id.strip(),
            allowed_tools=frozenset(allowed_tools),
            allowed_scopes=frozenset(allowed_scopes),
            max_risk_tier=max_risk_tier,
            expires_at=expires,
        )
        rec = BoundCapabilityRecord(
            owner_principal_id=owner_principal_id.strip(),
            capability=cap,
        )
        with self._lock:
            existing = self._caps.get(cap.task_id)
            if existing is not None and existing.revoked:
                raise PermissionError(f"Cannot overwrite revoked capability: {cap.task_id}")
            self._persist(rec)
            self._caps[cap.task_id] = rec
        return rec

    def delegate(
        self,
        *,
        caller_principal_id: str,
        caller_role: str,
        parent_task_id: str,
        child_principal_id: str,
        child_task_id: str,
        allowed_tools: set[str] | frozenset[str] | list[str] | None = None,
        allowed_scopes: set[str] | frozenset[str] | list[str] | None = None,
        max_risk_tier: str | None = None,
        ttl_seconds: int | None = None,
    ) -> BoundCapabilityRecord:
        """Delegate a strictly attenuated child capability from an owned parent task."""
        if not child_principal_id.strip() or not child_task_id.strip():
            raise ValueError("child_principal_id and child_task_id are required")
        child_tid = child_task_id.strip()
        with self._lock:
            if child_tid in self._caps:
                raise PermissionError(f"Capability task_id already exists: {child_tid}")
            parent_rec = self._caps.get(parent_task_id)
            if parent_rec is None:
                raise LookupError(f"Parent task capability not found: {parent_task_id}")
            if parent_rec.revoked:
                raise PermissionError(f"Cannot delegate from revoked capability: {parent_task_id}")
            if parent_rec.owner_principal_id != caller_principal_id and caller_role != "admin":
                raise PermissionError("Cross-agent delegation denied: caller does not own parent capability")

            new_exp: str | None = None
            if ttl_seconds is not None:
                new_exp = (datetime.now(timezone.utc) + timedelta(seconds=max(1, int(ttl_seconds)))).isoformat()

            child_cap = parent_rec.capability.attenuate(
                child_task_id=child_tid,
                allowed_tools=set(allowed_tools) if allowed_tools is not None else None,
                allowed_scopes=set(allowed_scopes) if allowed_scopes is not None else None,
                max_risk_tier=max_risk_tier,
                expires_at=new_exp,
            )
            child_rec = BoundCapabilityRecord(
                owner_principal_id=child_principal_id.strip(),
                capability=child_cap,
                parent_principal_id=parent_rec.owner_principal_id,
                parent_task_id=parent_task_id,
            )
            self._persist(child_rec)
            self._caps[child_cap.task_id] = child_rec
            return child_rec

    def revoke(
        self,
        task_id: str,
        *,
        actor_role: str,
        reason: str = "revoked by admin",
    ) -> bool:
        """Persistently revoke a task capability (admin-only)."""
        if actor_role != "admin":
            raise PermissionError("Capability revocation requires admin role")
        with self._lock:
            rec = self._caps.get(task_id)
            if rec is None:
                return False
            updated = BoundCapabilityRecord(
                owner_principal_id=rec.owner_principal_id,
                capability=rec.capability,
                parent_principal_id=rec.parent_principal_id,
                parent_task_id=rec.parent_task_id,
                revoked=True,
                revocation_reason=reason,
            )
            self._persist(updated)
            self._caps[task_id] = updated
            return True

    def get(self, task_id: str, *, caller_principal_id: str, caller_role: str) -> BoundCapabilityRecord:
        with self._lock:
            rec = self._caps.get(task_id)
            if rec is None:
                raise LookupError(f"Task capability not found: {task_id}")
            if rec.owner_principal_id != caller_principal_id and caller_role != "admin":
                raise PermissionError("Cross-agent capability read denied")
            return rec

    def authorize(
        self,
        *,
        principal_id: str,
        task_id: str,
        tool_name: str,
        scope: str | None = None,
        risk_tier: str | None = None,
    ) -> tuple[bool, str]:
        """Verify ownership, revocation, and least-privilege scope; fails closed on any mismatch."""
        with self._lock:
            rec = self._caps.get(task_id)
            if rec is None:
                return False, f"capability_missing:{task_id}"
            if rec.revoked:
                return False, f"capability_revoked:{task_id}"
            # Cascade ancestor revocation check with cycle guard.
            seen: set[str] = {task_id}
            anc_id = rec.parent_task_id
            while anc_id:
                if anc_id in seen:
                    return False, f"capability_cycle:{anc_id}"
                seen.add(anc_id)
                anc_rec = self._caps.get(anc_id)
                if anc_rec is None or anc_rec.revoked:
                    return False, f"capability_parent_revoked:{anc_id}"
                anc_id = anc_rec.parent_task_id
            if rec.owner_principal_id != principal_id:
                return False, "capability_owner_mismatch"
            return rec.capability.permits(tool_name, scope=scope, risk_tier=risk_tier)
