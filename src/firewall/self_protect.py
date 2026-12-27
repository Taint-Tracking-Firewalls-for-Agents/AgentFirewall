"""P14: Fail-secure lockdown, policy/file tamper detection, CRL, and backup recovery."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import threading
from typing import Any


def verify_policy_file_integrity(policy_path: str | Path, expected_sha256: str) -> tuple[bool, str]:
    """Verify on-disk policy YAML matches its expected SHA-256 fingerprint."""
    p = Path(policy_path)
    if not p.is_file():
        return False, "policy_file_missing"
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    if hmac.compare_digest(actual.lower(), expected_sha256.strip().lower()):
        return True, actual
    return False, f"policy_tampered: expected={expected_sha256[:12]} actual={actual[:12]}"


class TamperDetector:
    """Watches critical config/policy files against recorded SHA-256 baselines."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._baselines: dict[str, str] = {}

    def record_baseline(self, path: str | Path, *, allow_replace: bool = False) -> str:
        p = Path(path).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Cannot baseline missing file: {p}")
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        key = str(p)
        with self._lock:
            if key in self._baselines and not allow_replace:
                raise PermissionError(f"Refusing unauthorized baseline replacement for {p}")
            self._baselines[key] = digest
        return digest

    def check_all(self) -> list[dict[str, str]]:
        findings: list[dict[str, str]] = []
        with self._lock:
            items = list(self._baselines.items())
        for path_str, expected in items:
            p = Path(path_str)
            if not p.is_file():
                findings.append({"path": path_str, "issue": "file_missing"})
                continue
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            if not hmac.compare_digest(actual, expected):
                findings.append({
                    "path": path_str,
                    "issue": "sha256_mismatch",
                    "expected": expected[:16],
                    "actual": actual[:16],
                })
        return findings


class BackupRecoveryManager:
    """Creates integrity-manifested snapshots and restores without clobbering audit logs."""

    @staticmethod
    def create_snapshot(home_dir: str | Path, dest_dir: str | Path) -> dict[str, Any]:
        home = Path(home_dir).resolve()
        dest = Path(dest_dir).resolve()
        dest.mkdir(parents=True, exist_ok=True)
        hashes: dict[str, str] = {}
        for rel in ("policy.yaml", "install.json", "data/registry_engine.db", "data/audit_engine.db"):
            src = home / rel
            if src.is_file():
                dst = dest / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if rel.endswith(".db"):
                    # Use SQLite online backup API to capture WAL-committed frames consistently.
                    try:
                        src_conn = sqlite3.connect(f"file:{src.as_posix()}?mode=ro", uri=True)
                        dst_conn = sqlite3.connect(str(dst))
                        try:
                            src_conn.backup(dst_conn)
                        finally:
                            dst_conn.close()
                            src_conn.close()
                    except sqlite3.DatabaseError:
                        shutil.copy2(src, dst)
                else:
                    shutil.copy2(src, dst)
                hashes[rel] = hashlib.sha256(dst.read_bytes()).hexdigest()
        manifest = {
            "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "files": hashes,
        }
        (dest / "snapshot_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return manifest

    @staticmethod
    def verify_snapshot(snapshot_dir: str | Path) -> tuple[bool, list[str]]:
        snap = Path(snapshot_dir).resolve()
        mf = snap / "snapshot_manifest.json"
        if not mf.is_file():
            return False, ["missing_snapshot_manifest"]
        data = json.loads(mf.read_text(encoding="utf-8"))
        issues: list[str] = []
        for rel, expected in (data.get("files") or {}).items():
            if not isinstance(rel, str) or Path(rel).is_absolute():
                issues.append(f"invalid_path:{rel}")
                continue
            f = (snap / rel).resolve(strict=False)
            try:
                f.relative_to(snap)
            except ValueError:
                issues.append(f"path_traversal:{rel}")
                continue
            if (snap / rel).is_symlink() or not f.is_file():
                issues.append(f"missing:{rel}")
                continue
            actual = hashlib.sha256(f.read_bytes()).hexdigest()
            if not hmac.compare_digest(actual, expected):
                issues.append(f"tampered:{rel}")
        return not issues, issues


class CredentialRevocationList:
    """Thread-safe SHA-256-indexed revocation list with optional SQLite persistence."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._revoked: dict[str, dict[str, str]] = {}
        self._conn: sqlite3.Connection | None = None
        if db_path is not None:
            db_str = str(db_path)
            if db_str != ":memory:":
                Path(db_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(db_str, check_same_thread=False)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_credentials (
                    fingerprint TEXT PRIMARY KEY,
                    revoked_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    revoked_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
            for fp, rby, reason, rat in self._conn.execute(
                "SELECT fingerprint, revoked_by, reason, revoked_at FROM revoked_credentials"
            ):
                self._revoked[fp] = {"revoked_by": rby, "reason": reason, "revoked_at": rat}

    @staticmethod
    def _fingerprint(credential: str) -> str:
        return hashlib.sha256(credential.encode("utf-8")).hexdigest()

    def revoke(self, credential: str, *, revoked_by: str, reason: str) -> str:
        fp = self._fingerprint(credential)
        entry = {
            "revoked_by": revoked_by,
            "reason": reason[:200],
            "revoked_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        }
        with self._lock:
            self._revoked[fp] = entry
            if self._conn is not None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO revoked_credentials (fingerprint, revoked_by, reason, revoked_at) VALUES (?, ?, ?, ?)",
                    (fp, entry["revoked_by"], entry["reason"], entry["revoked_at"]),
                )
                self._conn.commit()
        return fp

    def is_revoked(self, credential: str) -> bool:
        fp = self._fingerprint(credential)
        with self._lock:
            return fp in self._revoked

    def count(self) -> int:
        with self._lock:
            return len(self._revoked)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


class LockdownController:
    """Fail-secure global lockdown switch with incident ID binding and server-verified recovery."""

    def __init__(self, state_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._state_path = Path(state_path) if state_path is not None else None
        self._engaged = False
        self._phase = "NORMAL"  # "NORMAL" | "SUSPECTED" | "CONFIRMED" | "LOCKDOWN" | "RECOVERED"
        self._incident_id: str | None = None
        self._reason: str | None = None
        self._engaged_by: str | None = None
        self._history: list[dict[str, Any]] = []
        if self._state_path is not None and self._state_path.is_file():
            try:
                data = json.loads(self._state_path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("Lockdown state JSON must be an object")
                if isinstance(data.get("history"), list):
                    self._history = list(data["history"])[-50:]
                if data.get("engaged") or data.get("phase") == "LOCKDOWN":
                    self._engaged = True
                    self._phase = str(data.get("phase") or "LOCKDOWN")
                    self._incident_id = str(data.get("incident_id") or f"inc-{secrets.token_hex(6)}")
                    self._engaged_by = str(data.get("engaged_by") or "persisted")
                    self._reason = str(data.get("reason") or "persisted_lockdown")
                elif data.get("phase") in ("NORMAL", "SUSPECTED", "CONFIRMED", "RECOVERED"):
                    self._phase = str(data["phase"])
            except Exception:
                # Corrupted lockdown state fails closed (engaged).
                self._engaged = True
                self._phase = "LOCKDOWN"
                self._incident_id = f"inc-corrupt-{secrets.token_hex(4)}"
                self._engaged_by = "system"
                self._reason = "corrupted_lockdown_state"

    def _record_transition_locked(
        self,
        phase: str,
        actor: str,
        reason: str,
        *,
        incident_id: str | None = None,
        checks: dict[str, bool] | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "phase": phase,
            "actor": actor,
            "reason": reason[:200],
            "at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        }
        if incident_id:
            entry["incident_id"] = incident_id
        if checks is not None:
            entry["checks"] = dict(checks)
        self._history.append(entry)
        if len(self._history) > 50:
            self._history = self._history[-50:]

    def _persist_locked(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(
                {
                    "engaged": self._engaged,
                    "phase": self._phase,
                    "incident_id": self._incident_id,
                    "engaged_by": self._engaged_by,
                    "reason": self._reason,
                    "history": self._history,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        tmp.replace(self._state_path)

    def engage(self, *, actor_role: str, actor_id: str, reason: str, phase: str = "LOCKDOWN") -> str:
        if actor_role != "admin":
            raise PermissionError("admin role required to engage lockdown")
        norm_phase = phase.upper() if phase.upper() in ("SUSPECTED", "CONFIRMED", "LOCKDOWN") else "LOCKDOWN"
        clean_reason = reason.strip()[:200] or "manual_lockdown"
        with self._lock:
            if not self._incident_id:
                self._incident_id = f"inc-{secrets.token_hex(6)}"
            self._engaged = True
            self._phase = norm_phase
            self._engaged_by = actor_id
            self._reason = clean_reason
            self._record_transition_locked(norm_phase, actor_id, clean_reason, incident_id=self._incident_id)
            self._persist_locked()
            return self._incident_id

    def release(
        self,
        *,
        actor_role: str,
        actor_id: str = "admin",
        reason: str = "verified_recovery",
        expected_incident_id: str | None = None,
        server_checks: dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        if actor_role != "admin":
            raise PermissionError("admin role required to release lockdown")
        clean_reason = reason.strip()[:200] or "verified_recovery"
        with self._lock:
            if expected_incident_id is not None:
                if not self._engaged or not self._incident_id or not hmac.compare_digest(self._incident_id, expected_incident_id):
                    raise ValueError("stale_or_mismatched_incident_id")
            if server_checks is not None:
                if not server_checks:
                    raise ValueError("recovery_integrity_failed:no_checks_performed")
                failed = [k for k, ok in server_checks.items() if not ok]
                if failed:
                    raise ValueError(f"recovery_integrity_failed:{','.join(sorted(failed))}")
            recovered_id = self._incident_id
            self._engaged = False
            self._phase = "RECOVERED"
            self._incident_id = None
            self._engaged_by = None
            self._reason = None
            self._record_transition_locked(
                "RECOVERED",
                actor_id,
                clean_reason,
                incident_id=recovered_id,
                checks=server_checks,
            )
            self._persist_locked()
            return {"recovered_incident_id": recovered_id, "checks": dict(server_checks or {})}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "engaged": self._engaged,
                "phase": self._phase,
                "incident_id": self._incident_id,
                "engaged_by": self._engaged_by,
                "reason": self._reason,
                "history": list(self._history),
            }

    def blocks_tier(self, risk_tier: str) -> bool:
        with self._lock:
            return self._engaged and risk_tier != "read_only"
