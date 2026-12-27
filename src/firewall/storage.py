"""Durable local SQLite persistence for sanitized audit logs and versioned policies."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from firewall.audit import _canonical_json, _GENESIS_HASH
from agent.config import is_placeholder_secret
from firewall.policy import Policy


def sign_policy_revision(
    policy: Policy,
    *,
    updated_by: str,
    signing_key: bytes | str,
) -> str:
    """Compute an HMAC-SHA256 authorization signature for a policy revision."""
    key = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
    payload = f"{policy.policy_version}|{policy.policy_sha256}|{updated_by}".encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify_policy_signature(
    policy: Policy,
    *,
    updated_by: str,
    signature: str,
    signing_key: bytes | str,
) -> bool:
    """Verify HMAC-SHA256 authorization signature on a policy revision."""
    if not signature or not signing_key:
        return False
    expected = sign_policy_revision(policy, updated_by=updated_by, signing_key=signing_key)
    return hmac.compare_digest(expected, signature.strip())


@dataclass(frozen=True)
class PolicyRevision:
    """Immutable stored record of an approved policy version."""

    revision_id: int
    policy_version: str
    policy_sha256: str
    updated_by: str
    approved: bool
    signature: str | None
    created_at: str
    is_rollback: bool = False


class SQLiteAuditStore:
    """SQLite-backed durable store for redacted hash-chained audit events and policy revisions."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    server_id TEXT,
                    rule_id TEXT NOT NULL,
                    policy_version TEXT,
                    policy_sha256 TEXT,
                    integrity TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    line_hash TEXT NOT NULL,
                    hmac TEXT,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_revisions (
                    revision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    policy_version TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    signature TEXT,
                    is_rollback INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events_legacy (
                    migration_id TEXT NOT NULL,
                    legacy_segment INTEGER NOT NULL,
                    legacy_rowid INTEGER NOT NULL,
                    seq INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    server_id TEXT,
                    rule_id TEXT NOT NULL,
                    policy_version TEXT,
                    policy_sha256 TEXT,
                    integrity TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    line_hash TEXT NOT NULL,
                    hmac TEXT,
                    payload_json TEXT NOT NULL,
                    archive_verified INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_migrations (
                    migration_id TEXT PRIMARY KEY,
                    migrated_at TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    source_row_count INTEGER NOT NULL,
                    segment_count INTEGER NOT NULL,
                    segments_json TEXT NOT NULL,
                    archive_sha256 TEXT NOT NULL,
                    archive_hmac TEXT,
                    hmac_verified_segments INTEGER NOT NULL,
                    new_chain_genesis_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    operator TEXT NOT NULL
                )
                """
            )
            # Non-destructive schema upgrade for existing DBs created before archive_hmac existed.
            mig_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(audit_migrations)").fetchall()
            }
            if "archive_hmac" not in mig_cols:
                self._conn.execute("ALTER TABLE audit_migrations ADD COLUMN archive_hmac TEXT")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _normalize_hmac_key(hmac_key: bytes | str | None) -> tuple[bytes | None, str | None]:
        if hmac_key is None:
            return None, None
        if isinstance(hmac_key, str):
            if is_placeholder_secret(hmac_key) or not hmac_key.strip():
                return None, "Invalid or placeholder HMAC key"
            return hmac_key.strip().encode("utf-8"), None
        key_bytes = bytes(hmac_key)
        if not key_bytes:
            return None, "Empty HMAC key"
        return key_bytes, None

    def _verify_rows_locked(self, key_bytes: bytes | None) -> tuple[bool, str, int, str]:
        """Verify all audit_events rows in rowid order while caller holds self._lock.

        Returns (ok, message, last_seq, last_line_hash).
        """
        rows = self._conn.execute(
            "SELECT seq, verdict, tool, server_id, rule_id, policy_version, policy_sha256, "
            "integrity, timestamp, prev_hash, line_hash, hmac, payload_json "
            "FROM audit_events ORDER BY rowid ASC"
        ).fetchall()

        if not rows:
            return True, "Empty audit store", 0, _GENESIS_HASH

        expected_prev = _GENESIS_HASH
        expected_seq = 0
        for row in rows:
            expected_seq += 1
            raw_json = row["payload_json"]
            try:
                entry = json.loads(raw_json)
            except (TypeError, json.JSONDecodeError):
                return False, f"Malformed payload JSON at row {expected_seq}", 0, _GENESIS_HASH
            if not isinstance(entry, dict):
                return False, f"Non-object payload JSON at row {expected_seq}", 0, _GENESIS_HASH
            if entry.get("seq") != expected_seq or row["seq"] != expected_seq:
                return False, f"Sequence gap/mismatch at row {expected_seq}", 0, _GENESIS_HASH
            if (
                row["verdict"] != entry.get("verdict")
                or row["tool"] != entry.get("tool")
                or row["rule_id"] != entry.get("rule_id")
                or row["server_id"] != entry.get("server_id")
                or row["policy_version"] != entry.get("policy_version")
                or row["policy_sha256"] != entry.get("policy_sha256")
                or row["integrity"] != entry.get("integrity")
                or row["timestamp"] != entry.get("timestamp")
                or row["hmac"] != entry.get("hmac")
            ):
                return False, f"Indexed column tamper mismatch at seq {expected_seq}", 0, _GENESIS_HASH
            if row["prev_hash"] != expected_prev:
                return False, f"Hash chain break at seq {expected_seq}", 0, _GENESIS_HASH
            computed_line_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
            if row["line_hash"] != computed_line_hash:
                return False, f"Row digest mismatch at seq {expected_seq}", 0, _GENESIS_HASH

            row_integrity = str(row["integrity"] or "")
            if key_bytes is None and row_integrity == "hmac-sha256":
                return False, f"HMAC key required to verify hmac-sha256 record at seq {expected_seq}", 0, _GENESIS_HASH
            if key_bytes is not None:
                tag = entry.get("hmac")
                if not isinstance(tag, str) or not tag:
                    return False, f"Missing HMAC tag at seq {expected_seq}", 0, _GENESIS_HASH
                body = {k: v for k, v in entry.items() if k != "hmac"}
                expected_tag = hmac.new(
                    key_bytes,
                    _canonical_json(body).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(tag, expected_tag):
                    return False, f"HMAC signature failure at seq {expected_seq}", 0, _GENESIS_HASH

            expected_prev = computed_line_hash

        return True, f"Verified {len(rows)} SQLite audit records", expected_seq, expected_prev

    def chain_tip(self, hmac_key: bytes | str | None = None) -> tuple[int, str]:
        """Validate persisted chain state and return (last_seq, last_line_hash).

        Returns (0, _GENESIS_HASH) for an empty store. Raises ValueError if any persisted
        record fails sequence, digest, column-consistency, hash-link, or HMAC checks.
        """
        key_bytes, key_err = self._normalize_hmac_key(hmac_key)
        if key_err is not None:
            raise ValueError(f"Audit store integrity failure: {key_err}")
        with self._lock:
            ok, msg, last_seq, last_hash = self._verify_rows_locked(key_bytes)
        if not ok:
            raise ValueError(f"Audit store integrity failure: {msg}")
        return last_seq, last_hash

    def append_entry(self, entry: dict[str, Any], *, line_hash: str) -> None:
        """Persist an already-redacted AuditLog decision entry atomically.

        Uses BEGIN IMMEDIATE to serialize concurrent writers across connections/instances
        and rejects any append whose (seq, prev_hash) does not extend the current chain tip.
        """
        payload_json = json.dumps(entry, ensure_ascii=True)
        entry_seq = int(entry["seq"])
        entry_prev = str(entry["prev_hash"])
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                tip = self._conn.execute(
                    "SELECT seq, line_hash FROM audit_events ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                if tip is None:
                    expected_seq = 1
                    expected_prev = _GENESIS_HASH
                else:
                    expected_seq = int(tip["seq"]) + 1
                    expected_prev = str(tip["line_hash"])
                if entry_seq != expected_seq or entry_prev != expected_prev:
                    raise ValueError(
                        f"Audit chain conflict: expected seq={expected_seq} prev_hash={expected_prev}, "
                        f"got seq={entry_seq}"
                    )
                self._conn.execute(
                    """
                    INSERT INTO audit_events (
                        seq, timestamp, verdict, tool, server_id, rule_id,
                        policy_version, policy_sha256, integrity, prev_hash,
                        line_hash, hmac, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_seq,
                        str(entry["timestamp"]),
                        str(entry["verdict"]),
                        str(entry["tool"]),
                        entry.get("server_id"),
                        str(entry["rule_id"]),
                        entry.get("policy_version"),
                        entry.get("policy_sha256"),
                        str(entry.get("integrity", "unconfigured_hash_only")),
                        entry_prev,
                        line_hash,
                        entry.get("hmac"),
                        payload_json,
                    ),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def list_events(self, *, limit: int = 200) -> list[dict[str, Any]]:
        """Return persisted sanitized audit records ordered chronologically."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM audit_events ORDER BY rowid ASC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def verify_integrity(self, hmac_key: bytes | str | None = None) -> tuple[bool, str]:
        """Verify sequential order, SHA-256 chain links, and optional HMAC signatures in SQLite."""
        key_bytes, key_err = self._normalize_hmac_key(hmac_key)
        if key_err is not None:
            return False, key_err

        with self._lock:
            ok, msg, last_seq, _last_hash = self._verify_rows_locked(key_bytes)

        if not ok:
            return False, msg
        if last_seq == 0:
            return False, "No persisted audit records"
        return True, msg

    @staticmethod
    def _compute_archive_sha256(archived_rows: list[dict[str, Any]]) -> str:
        raw = json.dumps(archived_rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _compute_archive_hmac(
        key_bytes: bytes,
        *,
        migration_id: str,
        migrated_at: str,
        reason: str,
        source_row_count: int,
        segment_count: int,
        segments_json: str,
        archive_sha256: str,
        hmac_verified_segments: int,
        new_chain_genesis_hash: str,
        status: str,
        operator: str,
    ) -> str:
        """Compute canonical HMAC-SHA256 authenticating migration provenance and archive digest."""
        payload = {
            "migration_id": migration_id,
            "migrated_at": migrated_at,
            "reason": reason,
            "source_row_count": int(source_row_count),
            "segment_count": int(segment_count),
            "segments_json": segments_json,
            "archive_sha256": archive_sha256,
            "hmac_verified_segments": int(hmac_verified_segments),
            "new_chain_genesis_hash": new_chain_genesis_hash,
            "status": status,
            "operator": operator,
        }
        return hmac.new(key_bytes, _canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()

    def _analyze_legacy_rows_locked(self, key_bytes: bytes | None) -> dict[str, Any]:
        """Classify current audit_events rows without modifying database state."""
        rows = self._conn.execute(
            "SELECT rowid AS legacy_rowid, seq, timestamp, verdict, tool, server_id, rule_id, "
            "policy_version, policy_sha256, integrity, prev_hash, line_hash, hmac, payload_json "
            "FROM audit_events ORDER BY rowid ASC"
        ).fetchall()

        if not rows:
            return {
                "is_legacy_multi_chain": False,
                "already_valid": True,
                "tampered": False,
                "verification_incomplete": False,
                "hmac_required": False,
                "reason": "Audit store is empty",
                "source_row_count": 0,
                "segment_count": 0,
                "segments": [],
                "rows_with_segment": [],
            }

        ok_all, msg_all, _last_seq, _last_hash = self._verify_rows_locked(key_bytes)
        if ok_all:
            return {
                "is_legacy_multi_chain": False,
                "already_valid": True,
                "tampered": False,
                "verification_incomplete": False,
                "hmac_required": False,
                "reason": msg_all,
                "source_row_count": len(rows),
                "segment_count": 1,
                "segments": [],
                "rows_with_segment": [],
            }

        # Split strictly on genuine independent chain beginnings (seq == 1 and genesis prev_hash).
        segments: list[list[sqlite3.Row]] = []
        current: list[sqlite3.Row] = []
        any_hmac_declared = False
        for row in rows:
            try:
                entry = json.loads(row["payload_json"])
            except (TypeError, json.JSONDecodeError):
                return {
                    "is_legacy_multi_chain": False,
                    "already_valid": False,
                    "tampered": True,
                    "verification_incomplete": False,
                    "hmac_required": False,
                    "reason": f"Malformed payload JSON at rowid {row['legacy_rowid']}",
                    "source_row_count": len(rows),
                    "segment_count": 0,
                    "segments": [],
                    "rows_with_segment": [],
                }
            if not isinstance(entry, dict):
                return {
                    "is_legacy_multi_chain": False,
                    "already_valid": False,
                    "tampered": True,
                    "verification_incomplete": False,
                    "hmac_required": False,
                    "reason": f"Non-object payload JSON at rowid {row['legacy_rowid']}",
                    "source_row_count": len(rows),
                    "segment_count": 0,
                    "segments": [],
                    "rows_with_segment": [],
                }
            if str(row["integrity"]) == "hmac-sha256" or str(entry.get("integrity")) == "hmac-sha256":
                any_hmac_declared = True
            is_genesis = (
                row["seq"] == 1
                and entry.get("seq") == 1
                and row["prev_hash"] == _GENESIS_HASH
                and entry.get("prev_hash") == _GENESIS_HASH
            )
            if is_genesis:
                if current:
                    segments.append(current)
                current = [row]
            else:
                if not current:
                    return {
                        "is_legacy_multi_chain": False,
                        "already_valid": False,
                        "tampered": True,
                        "verification_incomplete": False,
                        "hmac_required": any_hmac_declared,
                        "reason": f"First rowid {row['legacy_rowid']} is not a valid genesis entry",
                        "source_row_count": len(rows),
                        "segment_count": 0,
                        "segments": [],
                        "rows_with_segment": [],
                    }
                current.append(row)
        if current:
            segments.append(current)

        if len(segments) < 2:
            return {
                "is_legacy_multi_chain": False,
                "already_valid": False,
                "tampered": True,
                "verification_incomplete": False,
                "hmac_required": any_hmac_declared,
                "reason": msg_all,
                "source_row_count": len(rows),
                "segment_count": len(segments),
                "segments": [],
                "rows_with_segment": [],
            }

        # F1: Refuse to verify/migrate HMAC-tagged legacy rows without a valid HMAC key.
        if any_hmac_declared and key_bytes is None:
            return {
                "is_legacy_multi_chain": False,
                "already_valid": False,
                "tampered": False,
                "verification_incomplete": True,
                "hmac_required": True,
                "reason": "HMAC key required to verify legacy records with integrity='hmac-sha256'",
                "source_row_count": len(rows),
                "segment_count": len(segments),
                "segments": [],
                "rows_with_segment": [],
            }

        segment_summaries: list[dict[str, Any]] = []
        rows_with_segment: list[tuple[int, sqlite3.Row]] = []
        hmac_verified_segments = 0

        for seg_idx, seg_rows in enumerate(segments, start=1):
            expected_prev = _GENESIS_HASH
            expected_seq = 0
            seg_has_hmac = any(str(r["integrity"]) == "hmac-sha256" for r in seg_rows)
            seg_hmac_ok = seg_has_hmac and key_bytes is not None
            for row in seg_rows:
                expected_seq += 1
                raw_json = row["payload_json"]
                entry = json.loads(raw_json)
                if entry.get("seq") != expected_seq or row["seq"] != expected_seq:
                    return {
                        "is_legacy_multi_chain": False,
                        "already_valid": False,
                        "tampered": True,
                        "verification_incomplete": False,
                        "hmac_required": any_hmac_declared,
                        "reason": f"Sequence gap/mismatch inside legacy segment {seg_idx} at seq {expected_seq}",
                        "source_row_count": len(rows),
                        "segment_count": len(segments),
                        "segments": [],
                        "rows_with_segment": [],
                    }
                if (
                    row["verdict"] != entry.get("verdict")
                    or row["tool"] != entry.get("tool")
                    or row["rule_id"] != entry.get("rule_id")
                    or row["server_id"] != entry.get("server_id")
                    or row["policy_version"] != entry.get("policy_version")
                    or row["policy_sha256"] != entry.get("policy_sha256")
                    or row["hmac"] != entry.get("hmac")
                    or row["integrity"] != entry.get("integrity")
                ):
                    return {
                        "is_legacy_multi_chain": False,
                        "already_valid": False,
                        "tampered": True,
                        "verification_incomplete": False,
                        "hmac_required": any_hmac_declared,
                        "reason": f"Indexed column tamper mismatch inside legacy segment {seg_idx} at seq {expected_seq}",
                        "source_row_count": len(rows),
                        "segment_count": len(segments),
                        "segments": [],
                        "rows_with_segment": [],
                    }
                if row["prev_hash"] != expected_prev:
                    return {
                        "is_legacy_multi_chain": False,
                        "already_valid": False,
                        "tampered": True,
                        "verification_incomplete": False,
                        "hmac_required": any_hmac_declared,
                        "reason": f"Hash chain break inside legacy segment {seg_idx} at seq {expected_seq}",
                        "source_row_count": len(rows),
                        "segment_count": len(segments),
                        "segments": [],
                        "rows_with_segment": [],
                    }
                computed_line_hash = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
                if row["line_hash"] != computed_line_hash:
                    return {
                        "is_legacy_multi_chain": False,
                        "already_valid": False,
                        "tampered": True,
                        "verification_incomplete": False,
                        "hmac_required": any_hmac_declared,
                        "reason": f"Row digest mismatch inside legacy segment {seg_idx} at seq {expected_seq}",
                        "source_row_count": len(rows),
                        "segment_count": len(segments),
                        "segments": [],
                        "rows_with_segment": [],
                    }
                if key_bytes is not None and str(row["integrity"]) == "hmac-sha256":
                    tag = entry.get("hmac")
                    if not isinstance(tag, str) or not tag:
                        return {
                            "is_legacy_multi_chain": False,
                            "already_valid": False,
                            "tampered": True,
                            "verification_incomplete": False,
                            "hmac_required": True,
                            "reason": f"Missing HMAC tag inside legacy segment {seg_idx} at seq {expected_seq}",
                            "source_row_count": len(rows),
                            "segment_count": len(segments),
                            "segments": [],
                            "rows_with_segment": [],
                        }
                    body = {k: v for k, v in entry.items() if k != "hmac"}
                    expected_tag = hmac.new(
                        key_bytes,
                        _canonical_json(body).encode("utf-8"),
                        hashlib.sha256,
                    ).hexdigest()
                    if not hmac.compare_digest(tag, expected_tag):
                        return {
                            "is_legacy_multi_chain": False,
                            "already_valid": False,
                            "tampered": True,
                            "verification_incomplete": False,
                            "hmac_required": True,
                            "reason": f"HMAC signature failure inside legacy segment {seg_idx} at seq {expected_seq}",
                            "source_row_count": len(rows),
                            "segment_count": len(segments),
                            "segments": [],
                            "rows_with_segment": [],
                        }
                expected_prev = computed_line_hash
                rows_with_segment.append((seg_idx, row))

            if seg_hmac_ok:
                hmac_verified_segments += 1
            segment_summaries.append({
                "segment": seg_idx,
                "row_count": len(seg_rows),
                "seq_start": 1,
                "seq_end": expected_seq,
                "first_prev_hash": str(seg_rows[0]["prev_hash"]),
                "last_line_hash": expected_prev,
                "segment_chain_valid": True,
                "hmac_verified": seg_hmac_ok,
            })

        return {
            "is_legacy_multi_chain": True,
            "already_valid": False,
            "tampered": False,
            "verification_incomplete": False,
            "hmac_required": any_hmac_declared,
            "reason": f"Detected {len(segments)} valid independent legacy chains ({len(rows)} rows)",
            "source_row_count": len(rows),
            "segment_count": len(segments),
            "hmac_verified_segments": hmac_verified_segments,
            "segments": segment_summaries,
            "rows_with_segment": rows_with_segment,
        }

    def detect_legacy_multi_chain(self, hmac_key: bytes | str | None = None) -> dict[str, Any]:
        """Read-only check for legacy databases with multiple independent genesis chains."""
        key_bytes, key_err = self._normalize_hmac_key(hmac_key)
        if key_err is not None:
            return {
                "is_legacy_multi_chain": False,
                "already_valid": False,
                "tampered": True,
                "verification_incomplete": True,
                "hmac_required": True,
                "reason": key_err,
                "source_row_count": 0,
                "segment_count": 0,
                "segments": [],
            }
        with self._lock:
            analysis = self._analyze_legacy_rows_locked(key_bytes)
        analysis.pop("rows_with_segment", None)
        return analysis

    def _verify_legacy_archive_locked(self, key_bytes: bytes | None = None) -> tuple[bool, str]:
        migrations = self._conn.execute(
            "SELECT migration_id, migrated_at, reason, source_row_count, segment_count, "
            "segments_json, archive_sha256, archive_hmac, hmac_verified_segments, "
            "new_chain_genesis_hash, status, operator "
            "FROM audit_migrations ORDER BY migrated_at ASC, migration_id ASC"
        ).fetchall()

        total_legacy_rows = int(
            self._conn.execute("SELECT COUNT(*) FROM audit_events_legacy").fetchone()[0]
        )

        if not migrations:
            if total_legacy_rows > 0:
                return False, f"Orphan legacy archive rows found without migration record ({total_legacy_rows} rows)"
            return True, "No legacy migrations recorded"

        known_ids: set[str] = set()
        expected_total = 0
        for mig in migrations:
            mig_id = str(mig["migration_id"])
            if mig_id in known_ids:
                return False, f"Duplicate migration_id detected: {mig_id}"
            known_ids.add(mig_id)
            expected_total += int(mig["source_row_count"])

        # F2: Reject any orphan/unexpected row with an unknown migration_id.
        distinct_legacy_ids = {
            str(r[0])
            for r in self._conn.execute("SELECT DISTINCT migration_id FROM audit_events_legacy").fetchall()
        }
        unknown_ids = sorted(distinct_legacy_ids - known_ids)
        if unknown_ids:
            return False, f"Orphan legacy archive rows with unknown migration_id: {', '.join(unknown_ids)}"

        if total_legacy_rows != expected_total:
            return False, f"Legacy archive total row count mismatch: expected {expected_total}, found {total_legacy_rows}"

        authenticated_count = 0
        unauthenticated_count = 0
        for mig in migrations:
            mig_id = str(mig["migration_id"])
            archived = self._conn.execute(
                "SELECT migration_id, legacy_segment, legacy_rowid, seq, timestamp, verdict, tool, "
                "server_id, rule_id, policy_version, policy_sha256, integrity, prev_hash, "
                "line_hash, hmac, payload_json, archive_verified "
                "FROM audit_events_legacy WHERE migration_id = ? ORDER BY legacy_rowid ASC",
                (mig_id,),
            ).fetchall()
            if len(archived) != int(mig["source_row_count"]):
                return False, f"Legacy archive row count mismatch for migration {mig_id}"
            if any(int(r["archive_verified"]) != 0 for r in archived):
                return False, f"Unexpected archive_verified=1 flag in legacy archive for migration {mig_id}"

            canonical_rows = [dict(r) for r in archived]
            digest = self._compute_archive_sha256(canonical_rows)
            if not hmac.compare_digest(digest, str(mig["archive_sha256"])):
                return False, f"Legacy archive digest mismatch for migration {mig_id}"

            stored_hmac = mig["archive_hmac"]
            if isinstance(stored_hmac, str) and stored_hmac:
                if key_bytes is None:
                    return False, f"HMAC key required to verify authenticated legacy migration {mig_id}"
                expected_hmac = self._compute_archive_hmac(
                    key_bytes,
                    migration_id=mig_id,
                    migrated_at=str(mig["migrated_at"]),
                    reason=str(mig["reason"]),
                    source_row_count=int(mig["source_row_count"]),
                    segment_count=int(mig["segment_count"]),
                    segments_json=str(mig["segments_json"]),
                    archive_sha256=str(mig["archive_sha256"]),
                    hmac_verified_segments=int(mig["hmac_verified_segments"]),
                    new_chain_genesis_hash=str(mig["new_chain_genesis_hash"]),
                    status=str(mig["status"]),
                    operator=str(mig["operator"]),
                )
                if not hmac.compare_digest(stored_hmac, expected_hmac):
                    return False, f"Legacy archive HMAC verification failed for migration {mig_id}"
                authenticated_count += 1
            else:
                if key_bytes is not None:
                    return False, f"Unauthenticated legacy migration {mig_id} is missing archive_hmac"
                unauthenticated_count += 1

        if unauthenticated_count > 0:
            return (
                True,
                f"Unkeyed digest check passed for {unauthenticated_count} unauthenticated legacy migration(s) "
                "(no archive_hmac; not HMAC-authenticated)",
            )
        return True, f"Verified {authenticated_count} HMAC-authenticated legacy archive migration(s)"

    def verify_legacy_archive(self, hmac_key: bytes | str | None = None) -> tuple[bool, str]:
        """Verify archived legacy rows match migration counts, archive digest, and optional HMAC.

        Rejects orphan/unknown migration rows and archive_verified=1 tampering.
        When a migration carries archive_hmac, fails closed if hmac_key is missing or invalid.
        When hmac_key is provided, rejects unauthenticated migrations missing archive_hmac.
        """
        key_bytes, key_err = self._normalize_hmac_key(hmac_key)
        if key_err is not None:
            return False, key_err
        with self._lock:
            return self._verify_legacy_archive_locked(key_bytes)

    def migrate_legacy_multi_chain(
        self,
        *,
        hmac_key: bytes | str | None = None,
        operator: str = "system",
        reason: str = "legacy_multi_chain_restart_defect",
    ) -> dict[str, Any]:
        """Atomically archive valid multi-chain legacy rows and reset audit_events for a fresh chain.

        Requires a valid HMAC key whenever any historical row declares integrity='hmac-sha256'.
        Never modifies historical payloads, timestamps, hashes, or HMACs.
        Never marks archived legacy evidence as a valid single continuous chain (archive_verified=0).
        Idempotent when already migrated and archive integrity still matches.
        Fails closed (ROLLBACK + ValueError) on tamper, missing/invalid HMAC, or corruption.
        """
        key_bytes, key_err = self._normalize_hmac_key(hmac_key)
        if key_err is not None:
            raise ValueError(f"Legacy migration refused: {key_err}")

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                # Verify any existing legacy archive before making decisions.
                arch_ok, arch_msg = self._verify_legacy_archive_locked(key_bytes)
                if not arch_ok:
                    raise ValueError(f"Legacy migration refused: {arch_msg}")

                existing_mig = self._conn.execute(
                    "SELECT migration_id, source_row_count, segment_count, archive_sha256, archive_hmac "
                    "FROM audit_migrations ORDER BY migrated_at DESC LIMIT 1"
                ).fetchone()

                analysis = self._analyze_legacy_rows_locked(key_bytes)
                if existing_mig is not None and analysis["already_valid"]:
                    self._conn.commit()
                    return {
                        "migrated": False,
                        "status": "already_migrated",
                        "migration_id": str(existing_mig["migration_id"]),
                        "legacy_row_count": int(existing_mig["source_row_count"]),
                        "segment_count": int(existing_mig["segment_count"]),
                        "archive_sha256": str(existing_mig["archive_sha256"]),
                        "archive_authenticated": bool(existing_mig["archive_hmac"]),
                    }

                if not analysis["is_legacy_multi_chain"]:
                    raise ValueError(f"Legacy migration refused: {analysis['reason']}")

                migrated_at = datetime.now(timezone.utc).isoformat()
                mig_seed = f"{migrated_at}|{analysis['source_row_count']}|{analysis['segment_count']}"
                migration_id = "legacy-mig-" + hashlib.sha256(mig_seed.encode("utf-8")).hexdigest()[:16]

                canonical_rows: list[dict[str, Any]] = []
                for seg_idx, row in analysis["rows_with_segment"]:
                    rec = {
                        "migration_id": migration_id,
                        "legacy_segment": seg_idx,
                        "legacy_rowid": int(row["legacy_rowid"]),
                        "seq": int(row["seq"]),
                        "timestamp": str(row["timestamp"]),
                        "verdict": str(row["verdict"]),
                        "tool": str(row["tool"]),
                        "server_id": row["server_id"],
                        "rule_id": str(row["rule_id"]),
                        "policy_version": row["policy_version"],
                        "policy_sha256": row["policy_sha256"],
                        "integrity": str(row["integrity"]),
                        "prev_hash": str(row["prev_hash"]),
                        "line_hash": str(row["line_hash"]),
                        "hmac": row["hmac"],
                        "payload_json": str(row["payload_json"]),
                        "archive_verified": 0,
                    }
                    canonical_rows.append(rec)
                    self._conn.execute(
                        """
                        INSERT INTO audit_events_legacy (
                            migration_id, legacy_segment, legacy_rowid, seq, timestamp,
                            verdict, tool, server_id, rule_id, policy_version, policy_sha256,
                            integrity, prev_hash, line_hash, hmac, payload_json, archive_verified
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["migration_id"],
                            rec["legacy_segment"],
                            rec["legacy_rowid"],
                            rec["seq"],
                            rec["timestamp"],
                            rec["verdict"],
                            rec["tool"],
                            rec["server_id"],
                            rec["rule_id"],
                            rec["policy_version"],
                            rec["policy_sha256"],
                            rec["integrity"],
                            rec["prev_hash"],
                            rec["line_hash"],
                            rec["hmac"],
                            rec["payload_json"],
                            rec["archive_verified"],
                        ),
                    )

                segments_json = json.dumps(analysis["segments"], sort_keys=True, ensure_ascii=True)
                archive_sha256 = self._compute_archive_sha256(canonical_rows)
                archive_hmac: str | None = None
                if key_bytes is not None:
                    archive_hmac = self._compute_archive_hmac(
                        key_bytes,
                        migration_id=migration_id,
                        migrated_at=migrated_at,
                        reason=str(reason),
                        source_row_count=len(canonical_rows),
                        segment_count=int(analysis["segment_count"]),
                        segments_json=segments_json,
                        archive_sha256=archive_sha256,
                        hmac_verified_segments=int(analysis["hmac_verified_segments"]),
                        new_chain_genesis_hash=_GENESIS_HASH,
                        status="COMPLETED",
                        operator=str(operator),
                    )

                self._conn.execute(
                    """
                    INSERT INTO audit_migrations (
                        migration_id, migrated_at, reason, source_row_count,
                        segment_count, segments_json, archive_sha256, archive_hmac,
                        hmac_verified_segments, new_chain_genesis_hash, status, operator
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        migration_id,
                        migrated_at,
                        str(reason),
                        len(canonical_rows),
                        int(analysis["segment_count"]),
                        segments_json,
                        archive_sha256,
                        archive_hmac,
                        int(analysis["hmac_verified_segments"]),
                        _GENESIS_HASH,
                        "COMPLETED",
                        str(operator),
                    ),
                )

                cur = self._conn.execute("DELETE FROM audit_events")
                if cur.rowcount != len(canonical_rows):
                    raise RuntimeError(
                        f"Migration aborted: expected to move {len(canonical_rows)} rows, deleted {cur.rowcount}"
                    )

                self._conn.commit()
                return {
                    "migrated": True,
                    "status": "COMPLETED",
                    "migration_id": migration_id,
                    "migrated_at": migrated_at,
                    "legacy_row_count": len(canonical_rows),
                    "segment_count": int(analysis["segment_count"]),
                    "hmac_verified_segments": int(analysis["hmac_verified_segments"]),
                    "archive_sha256": archive_sha256,
                    "archive_authenticated": archive_hmac is not None,
                    "new_chain_genesis_hash": _GENESIS_HASH,
                    "archive_verified": False,
                }
            except Exception:
                self._conn.rollback()
                raise

    def list_legacy_events(self, *, limit: int = 200) -> list[dict[str, Any]]:
        """Return archived legacy audit records without treating them as verified continuous chain."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT migration_id, legacy_segment, legacy_rowid, archive_verified, payload_json "
                "FROM audit_events_legacy ORDER BY legacy_rowid ASC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [
            {
                "migration_id": str(r["migration_id"]),
                "legacy_segment": int(r["legacy_segment"]),
                "legacy_rowid": int(r["legacy_rowid"]),
                "archive_verified": bool(r["archive_verified"]),
                "event": json.loads(r["payload_json"]),
            }
            for r in rows
        ]

    def list_migrations(self) -> list[dict[str, Any]]:
        """Return recorded audit migration provenance entries."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT migration_id, migrated_at, reason, source_row_count, segment_count, "
                "segments_json, archive_sha256, archive_hmac, hmac_verified_segments, "
                "new_chain_genesis_hash, status, operator "
                "FROM audit_migrations ORDER BY migrated_at ASC"
            ).fetchall()
        return [
            {
                "migration_id": str(r["migration_id"]),
                "migrated_at": str(r["migrated_at"]),
                "reason": str(r["reason"]),
                "source_row_count": int(r["source_row_count"]),
                "segment_count": int(r["segment_count"]),
                "segments": json.loads(r["segments_json"]),
                "archive_sha256": str(r["archive_sha256"]),
                "archive_authenticated": bool(r["archive_hmac"]),
                "hmac_verified_segments": int(r["hmac_verified_segments"]),
                "new_chain_genesis_hash": str(r["new_chain_genesis_hash"]),
                "status": str(r["status"]),
                "operator": str(r["operator"]),
            }
            for r in rows
        ]


class PolicyVersionStore:
    """Tracks approved, hash-verified policy revisions and supports safe rollback."""

    def __init__(
        self,
        store: SQLiteAuditStore,
        *,
        signing_key: bytes | str | None = None,
        require_signature: bool = False,
    ) -> None:
        self.store = store
        self.signing_key = signing_key
        self.require_signature = require_signature

    def record_revision(
        self,
        policy: Policy,
        *,
        updated_by: str,
        approved: bool = True,
        signature: str | None = None,
        is_rollback: bool = False,
    ) -> PolicyRevision:
        """Persist an authorized policy revision; rejects unapproved or invalidly signed changes."""
        if not approved:
            raise PermissionError("Policy revision rejected: explicit authorization required")
        if self.require_signature:
            if not self.signing_key or not signature:
                raise PermissionError("Policy revision rejected: missing cryptographic signature")
            if not verify_policy_signature(
                policy,
                updated_by=updated_by,
                signature=signature,
                signing_key=self.signing_key,
            ):
                raise PermissionError("Policy revision rejected: invalid signature")

        config_json = json.dumps(policy._config, sort_keys=True, ensure_ascii=True)
        now = datetime.now(timezone.utc).isoformat()
        with self.store._lock:
            cur = self.store._conn.execute(
                """
                INSERT INTO policy_revisions (
                    policy_version, policy_sha256, config_json,
                    updated_by, approved, signature, is_rollback, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    policy.policy_version,
                    policy.policy_sha256,
                    config_json,
                    updated_by,
                    1,
                    signature,
                    1 if is_rollback else 0,
                    now,
                ),
            )
            self.store._conn.commit()
            rev_id = int(cur.lastrowid)

        return PolicyRevision(
            revision_id=rev_id,
            policy_version=policy.policy_version,
            policy_sha256=policy.policy_sha256,
            updated_by=updated_by,
            approved=True,
            signature=signature,
            created_at=now,
            is_rollback=is_rollback,
        )

    def list_revisions(self) -> list[PolicyRevision]:
        """List stored policy revisions chronologically."""
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT * FROM policy_revisions ORDER BY revision_id ASC"
            ).fetchall()
        return [
            PolicyRevision(
                revision_id=int(r["revision_id"]),
                policy_version=str(r["policy_version"]),
                policy_sha256=str(r["policy_sha256"]),
                updated_by=str(r["updated_by"]),
                approved=bool(r["approved"]),
                signature=r["signature"],
                created_at=str(r["created_at"]),
                is_rollback=bool(r["is_rollback"]),
            )
            for r in rows
        ]

    def current_policy(self) -> Policy:
        """Return the active (latest) verified Policy revision."""
        with self.store._lock:
            row = self.store._conn.execute(
                "SELECT * FROM policy_revisions ORDER BY revision_id DESC LIMIT 1"
            ).fetchone()
        if row is None:
            raise LookupError("No policy revisions recorded")
        restored = Policy(json.loads(row["config_json"]))
        if restored.policy_sha256 != row["policy_sha256"]:
            raise ValueError("Stored policy integrity mismatch (SHA-256 tamper detected)")
        if self.require_signature:
            if not row["approved"]:
                raise ValueError("Stored active policy is not approved")
            if not self.signing_key or not verify_policy_signature(
                restored,
                updated_by=str(row["updated_by"]),
                signature=str(row["signature"] or ""),
                signing_key=self.signing_key,
            ):
                raise ValueError("Stored active policy signature verification failed")
        return restored

    def rollback_to(
        self,
        *,
        policy_version: str | None = None,
        policy_sha256: str | None = None,
        updated_by: str,
        approved: bool = True,
        signature: str | None = None,
    ) -> Policy:
        """Verify integrity of a prior policy version and activate it via audited rollback."""
        if not policy_version and not policy_sha256:
            raise ValueError("Specify policy_version or policy_sha256 for rollback")

        with self.store._lock:
            if policy_sha256:
                row = self.store._conn.execute(
                    "SELECT * FROM policy_revisions WHERE policy_sha256 = ? ORDER BY revision_id DESC LIMIT 1",
                    (policy_sha256,),
                ).fetchone()
            else:
                row = self.store._conn.execute(
                    "SELECT * FROM policy_revisions WHERE policy_version = ? ORDER BY revision_id DESC LIMIT 1",
                    (policy_version,),
                ).fetchone()

        if row is None:
            raise LookupError("Target rollback policy revision not found")

        restored = Policy(json.loads(row["config_json"]))
        if restored.policy_sha256 != row["policy_sha256"]:
            raise ValueError("Rollback aborted: stored policy SHA-256 integrity mismatch")
        if self.require_signature:
            if not row["approved"]:
                raise ValueError("Rollback aborted: target policy revision is not approved")
            if not self.signing_key or not verify_policy_signature(
                restored,
                updated_by=str(row["updated_by"]),
                signature=str(row["signature"] or ""),
                signing_key=self.signing_key,
            ):
                raise ValueError("Rollback aborted: target policy revision signature verification failed")

        sig = signature
        if self.require_signature and sig is None and self.signing_key:
            raise PermissionError("Rollback requires explicit signature when require_signature=True")

        self.record_revision(
            restored,
            updated_by=updated_by,
            approved=approved,
            signature=sig,
            is_rollback=True,
        )
        return restored
