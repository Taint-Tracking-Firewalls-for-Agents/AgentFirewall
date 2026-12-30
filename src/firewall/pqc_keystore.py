"""Encrypted PKCS#8 PQC Key Lifecycle Manager for AgentFirewall.

Security invariants:
- Private keys are ALWAYS stored as password-encrypted PKCS#8 PEM (`BestAvailableEncryption`).
  Plaintext private keys are never persisted to disk, metadata, logs, or audit events.
- Rejects symlinks and Windows junctions on keystore directories and record files.
- Enforces irreversible revocation/compromise semantics: `compromised` is terminal
  (`compromised` cannot downgrade to `revoked`; backups and migrations can NEVER resurrect
  a locally `revoked` or `compromised` key back to `active` or `rotated`).
- Honest threat-model note: `metadata.json` and `trust_anchors.json` rely on OS directory ACLs
  against local filesystem tampering unless paired with an external pinned trust anchor or
  optional `metadata_hmac_key` / `AGENTFIREWALL_KEYSTORE_HMAC_KEY` (`metadata.json.hmac`).
- Lifecycle audit events are emitted safely outside the keystore lock with zero secret material.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import threading
from typing import Any, Callable

from firewall.pqc import (
    SCHEME_SIG_V2,
    XWING_SCHEME,
    HybridKEMKeyPair,
    HybridSigningKeyPair,
    HybridSigningPublicKey,
    XWingKeyPair,
)
from proxy.onboarding import _apply_restrictive_permissions, _atomic_write_text

LifecycleEventCallback = Callable[[dict[str, Any]], None]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _assert_not_reparse(path: Path) -> None:
    if path.is_symlink():
        raise PermissionError(f"Symlink rejected in PQC keystore path: {path}")
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc) and is_junc():
        raise PermissionError(f"Junction rejected in PQC keystore path: {path}")


def _assert_bundle_encrypted_pems(bundle: dict[str, Any]) -> None:
    for k, v in bundle.items():
        if k.endswith("_pkcs8_pem"):
            if not isinstance(v, str) or "-----BEGIN ENCRYPTED PRIVATE KEY-----" not in v:
                raise ValueError(f"Refusing unencrypted or invalid private key field: {k}")


class PQCKeyStore:
    """File-backed encrypted PKCS#8 keystore for X-Wing KEM and Hybrid Ed25519+ML-DSA-65 signing keys."""

    def __init__(
        self,
        store_dir: str | Path,
        *,
        on_event: LifecycleEventCallback | None = None,
        metadata_hmac_key: str | bytes | None = None,
    ) -> None:
        self.store_dir = Path(store_dir)
        if self.store_dir.exists():
            _assert_not_reparse(self.store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        _apply_restrictive_permissions(self.store_dir, is_dir=True)
        self._meta_path = self.store_dir / "metadata.json"
        self._meta_hmac_path = self.store_dir / "metadata.json.hmac"
        raw_hmac = (
            metadata_hmac_key
            if metadata_hmac_key is not None
            else os.environ.get("AGENTFIREWALL_KEYSTORE_HMAC_KEY")
        )
        if raw_hmac:
            key_bytes = raw_hmac.encode("utf-8") if isinstance(raw_hmac, str) else bytes(raw_hmac)
            if len(key_bytes) < 16:
                raise ValueError("metadata_hmac_key must be at least 16 bytes")
            self._meta_hmac_key: bytes | None = key_bytes
        else:
            self._meta_hmac_key = None
        self._anchors_path = self.store_dir / "trust_anchors.json"
        self._anchors_hmac_path = self.store_dir / "trust_anchors.json.hmac"
        self._keys_dir = self.store_dir / "keys"
        if self._keys_dir.exists():
            _assert_not_reparse(self._keys_dir)
        self._keys_dir.mkdir(exist_ok=True)
        _apply_restrictive_permissions(self._keys_dir, is_dir=True)
        self._lock = threading.RLock()
        self._on_event = on_event

    def _emit_events(self, events: list[dict[str, Any]]) -> None:
        if self._on_event is None:
            return
        for ev in events:
            try:
                self._on_event(ev)
            except Exception:
                pass

    @staticmethod
    def _make_event(action: str, *, kid: str = "", kind: str = "", detail: str = "") -> dict[str, Any]:
        return {
            "timestamp": _utc_now().isoformat(),
            "action": action,
            "kid": kid,
            "kind": kind,
            "detail": detail,
        }

    def _load_meta(self) -> dict[str, Any]:
        if not self._meta_path.exists():
            return {"version": 1, "keys": {}}
        _assert_not_reparse(self._meta_path)
        raw_text = self._meta_path.read_text(encoding="utf-8")
        if self._meta_hmac_key is not None:
            _assert_not_reparse(self._meta_hmac_path)
            if not self._meta_hmac_path.is_file():
                raise ValueError("PQC keystore metadata HMAC file missing (failing closed)")
            expected = hmac.new(self._meta_hmac_key, raw_text.encode("utf-8"), hashlib.sha256).hexdigest()
            actual = self._meta_hmac_path.read_text(encoding="utf-8").strip().lower()
            if not hmac.compare_digest(actual, expected):
                raise ValueError("PQC keystore metadata HMAC verification failed (possible tampering)")
        data = json.loads(raw_text)
        if not isinstance(data, dict) or not isinstance(data.get("keys"), dict):
            raise ValueError("Corrupted PQC keystore metadata")
        return data

    def _save_meta(self, meta: dict[str, Any]) -> None:
        _assert_not_reparse(self._meta_path)
        rendered = json.dumps(meta, indent=2, sort_keys=True) + "\n"
        _atomic_write_text(self._meta_path, rendered, mode=0o600)
        if self._meta_hmac_key is not None:
            _assert_not_reparse(self._meta_hmac_path)
            tag = hmac.new(self._meta_hmac_key, rendered.encode("utf-8"), hashlib.sha256).hexdigest()
            _atomic_write_text(self._meta_hmac_path, tag + "\n", mode=0o600)

    def _load_anchors(self) -> dict[str, Any]:
        if not self._anchors_path.exists():
            return {}
        _assert_not_reparse(self._anchors_path)
        raw_text = self._anchors_path.read_text(encoding="utf-8")
        if self._meta_hmac_key is not None:
            _assert_not_reparse(self._anchors_hmac_path)
            if not self._anchors_hmac_path.is_file():
                raise ValueError("PQC keystore trust anchors HMAC file missing (failing closed)")
            expected = hmac.new(self._meta_hmac_key, raw_text.encode("utf-8"), hashlib.sha256).hexdigest()
            actual = self._anchors_hmac_path.read_text(encoding="utf-8").strip().lower()
            if not hmac.compare_digest(actual, expected):
                raise ValueError("PQC keystore trust anchors HMAC verification failed (possible tampering)")
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("Corrupted trust anchors file")
        return data

    def _save_anchors(self, anchors: dict[str, Any]) -> None:
        _assert_not_reparse(self._anchors_path)
        rendered = json.dumps(anchors, indent=2, sort_keys=True) + "\n"
        _atomic_write_text(self._anchors_path, rendered, mode=0o600)
        if self._meta_hmac_key is not None:
            _assert_not_reparse(self._anchors_hmac_path)
            tag = hmac.new(self._meta_hmac_key, rendered.encode("utf-8"), hashlib.sha256).hexdigest()
            _atomic_write_text(self._anchors_hmac_path, tag + "\n", mode=0o600)

    def _key_file(self, kid: str) -> Path:
        if not kid or not all(c in "0123456789abcdef" for c in kid):
            raise ValueError(f"Invalid key id: {kid!r}")
        p = self._keys_dir / f"{kid}.pkcs8.json"
        _assert_not_reparse(p)
        return p

    def _check_expiry(self, rec: dict[str, Any]) -> bool:
        exp = rec.get("expires_at")
        if not exp:
            return False
        dt = datetime.fromisoformat(str(exp))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt <= _utc_now()

    def generate_key(
        self,
        *,
        kind: str,
        passphrase: str | bytes,
        ttl_days: int = 365,
        replace_active: bool = False,
    ) -> dict[str, Any]:
        """Generate a new encrypted PKCS#8 X-Wing KEM or Hybrid Signing keypair."""
        if kind not in ("signing", "kem"):
            raise ValueError("kind must be 'signing' or 'kem'")
        ttl_days = max(1, min(3650, int(ttl_days)))
        events: list[dict[str, Any]] = []
        with self._lock:
            meta = self._load_meta()
            now = _utc_now()
            expires = now + timedelta(days=ttl_days)
            if kind == "signing":
                kp: Any = HybridSigningKeyPair.generate()
                bundle = kp.export_encrypted_pkcs8(passphrase)
                kid = bundle["kid"]
                scheme = SCHEME_SIG_V2
            else:
                kp = XWingKeyPair.generate()
                bundle = kp.export_encrypted_pkcs8(passphrase)
                kid = bundle["kid"]
                scheme = XWING_SCHEME

            _assert_bundle_encrypted_pems(bundle)

            if replace_active:
                for old_kid, old_rec in meta["keys"].items():
                    if old_rec.get("kind") == kind and old_rec.get("status") == "active":
                        old_rec["status"] = "rotated"
                        old_rec["replaced_by"] = kid
                        events.append(self._make_event("key_rotated", kid=old_kid, kind=kind, detail=f"replaced_by={kid}"))

            kf = self._key_file(kid)
            _atomic_write_text(kf, json.dumps(bundle, indent=2, sort_keys=True) + "\n", mode=0o600)
            rec = {
                "kid": kid,
                "kind": kind,
                "scheme": scheme,
                "version": 2,
                "created_at": now.isoformat(),
                "expires_at": expires.isoformat(),
                "status": "active",
                "file_sha256": hashlib.sha256(kf.read_bytes()).hexdigest(),
                "replaced_by": None,
                "revocation_reason": None,
            }
            meta["keys"][kid] = rec
            self._save_meta(meta)
            events.append(self._make_event("key_generated", kid=kid, kind=kind, detail=f"scheme={scheme}"))
            out = dict(rec)
        self._emit_events(events)
        return out

    def load_key(
        self,
        kid: str,
        passphrase: str | bytes,
        *,
        allow_rotated: bool = False,
    ) -> HybridSigningKeyPair | XWingKeyPair:
        """Load and decrypt a key only if active (or rotated when `allow_rotated=True`) and integrity-verified."""
        expired_event: list[dict[str, Any]] = []
        with self._lock:
            meta = self._load_meta()
            rec = meta["keys"].get(kid)
            if not rec:
                raise KeyError(f"Unknown key id: {kid}")
            status = rec.get("status")
            if status in ("revoked", "compromised"):
                raise PermissionError(f"Key {kid} is {status} and cannot be used")
            if status == "rotated" and not allow_rotated:
                raise PermissionError(f"Key {kid} has been rotated and cannot be used without allow_rotated=True")
            if self._check_expiry(rec):
                rec["status"] = "expired"
                self._save_meta(meta)
                expired_event.append(self._make_event("key_expired", kid=kid, kind=rec["kind"]))
            else:
                kf = self._key_file(kid)
                if not kf.is_file():
                    raise FileNotFoundError(f"Key file missing for {kid}")
                raw_bytes = kf.read_bytes()
                if not hmac.compare_digest(hashlib.sha256(raw_bytes).hexdigest(), str(rec.get("file_sha256") or "")):
                    raise ValueError(f"Key storage integrity failure for {kid}")
                bundle = json.loads(raw_bytes.decode("utf-8"))
                if not isinstance(bundle, dict):
                    raise ValueError(f"Invalid key bundle for {kid}")
                _assert_bundle_encrypted_pems(bundle)
                if bundle.get("kid") != kid:
                    raise ValueError(f"Key id mismatch inside bundle for {kid}")
                if bundle.get("scheme") != rec.get("scheme"):
                    raise ValueError(f"Scheme mismatch inside bundle for {kid}")
                if rec.get("kind") == "signing":
                    return HybridSigningKeyPair.from_encrypted_pkcs8(bundle, passphrase)
                if rec.get("kind") == "kem":
                    return XWingKeyPair.from_encrypted_pkcs8(bundle, passphrase)
                raise ValueError(f"Unsupported key kind: {rec.get('kind')!r}")
        self._emit_events(expired_event)
        raise PermissionError(f"Key {kid} has expired")

    def get_active_key(self, kind: str, passphrase: str | bytes) -> tuple[str, HybridSigningKeyPair | XWingKeyPair]:
        with self._lock:
            meta = self._load_meta()
            candidates = [
                rec for rec in meta["keys"].values()
                if rec.get("kind") == kind and rec.get("status") == "active"
            ]
            if not candidates:
                raise KeyError(f"No active {kind} key in keystore")
            candidates.sort(key=lambda r: (r.get("created_at", ""), r.get("kid", "")), reverse=True)
            kid = candidates[0]["kid"]
            return kid, self.load_key(kid, passphrase)

    def rotate_key(self, *, kind: str, passphrase: str | bytes, ttl_days: int = 365) -> dict[str, Any]:
        return self.generate_key(kind=kind, passphrase=passphrase, ttl_days=ttl_days, replace_active=True)

    def revoke_key(self, kid: str, *, reason: str = "operator_revoked", compromised: bool = False) -> dict[str, Any]:
        with self._lock:
            meta = self._load_meta()
            rec = meta["keys"].get(kid)
            if not rec:
                raise KeyError(f"Unknown key id: {kid}")
            current = rec.get("status")
            # `compromised` is terminal and cannot downgrade to `revoked`.
            if current == "compromised" and not compromised:
                raise PermissionError(f"Key {kid} is compromised; status cannot downgrade to revoked")
            new_status = "compromised" if (compromised or current == "compromised") else "revoked"
            rec["status"] = new_status
            if not rec.get("revocation_reason") or (compromised and current != "compromised"):
                rec["revocation_reason"] = str(reason)[:200]
            self._save_meta(meta)
            ev = self._make_event(
                "key_compromised" if new_status == "compromised" else "key_revoked",
                kid=kid,
                kind=rec["kind"],
                detail=str(rec["revocation_reason"]),
            )
            out = dict(rec)
        self._emit_events([ev])
        return out

    def list_keys(self) -> list[dict[str, Any]]:
        with self._lock:
            meta = self._load_meta()
            return [dict(r) for r in meta["keys"].values()]

    def pin_trust_anchor(self, alias: str, public_key: HybridSigningPublicKey, *, replace: bool = False) -> None:
        clean_alias = (alias or "").strip()
        if not clean_alias:
            raise ValueError("Trust anchor alias must be non-empty")
        with self._lock:
            anchors: dict[str, Any] = self._load_anchors() if self._anchors_path.exists() else {}
            if clean_alias in anchors and not replace:
                raise FileExistsError(f"Trust anchor '{clean_alias}' already pinned; pass replace=True to overwrite")
            anchors[clean_alias] = public_key.to_spki_bundle()
            self._save_anchors(anchors)
            ev = self._make_event("trust_anchor_pinned", kid=public_key.key_id(), kind="signing", detail=f"alias={clean_alias}")
        self._emit_events([ev])

    def get_trust_anchor(self, alias: str) -> HybridSigningPublicKey:
        clean_alias = (alias or "").strip()
        if not self._anchors_path.exists():
            raise KeyError("No trust anchors provisioned")
        anchors = self._load_anchors()
        if clean_alias not in anchors:
            raise KeyError(f"Unknown trust anchor: {clean_alias}")
        return HybridSigningPublicKey.from_spki_bundle(anchors[clean_alias])

    def export_backup(self, dest_path: str | Path) -> dict[str, Any]:
        """Export integrity-checked encrypted keystore snapshot (never contains plaintext private keys)."""
        dest = Path(dest_path)
        _assert_not_reparse(dest)
        with self._lock:
            meta = self._load_meta()
            encrypted_files: dict[str, dict[str, Any]] = {}
            for kid, rec in meta["keys"].items():
                kf = self._key_file(kid)
                if not kf.is_file():
                    continue
                raw_bytes = kf.read_bytes()
                if not hmac.compare_digest(hashlib.sha256(raw_bytes).hexdigest(), str(rec.get("file_sha256") or "")):
                    raise ValueError(f"Refusing backup: key file integrity failure for {kid}")
                bundle = json.loads(raw_bytes.decode("utf-8"))
                _assert_bundle_encrypted_pems(bundle)
                encrypted_files[kid] = bundle
            anchors: dict[str, Any] = self._load_anchors() if self._anchors_path.exists() else {}
            snapshot = {
                "format": "agentfirewall-pqc-backup-v1",
                "exported_at": _utc_now().isoformat(),
                "metadata": meta,
                "encrypted_keys": encrypted_files,
                "trust_anchors": anchors,
            }
            payload_text = json.dumps(snapshot, indent=2, sort_keys=True) + "\n"
            _atomic_write_text(dest, payload_text, mode=0o600)
            digest = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
            ev = self._make_event("backup_exported", detail=f"sha256={digest[:16]}")
            result = {"ok": True, "backup_path": str(dest), "sha256": digest, "keys": len(encrypted_files)}
        self._emit_events([ev])
        return result

    def restore_backup(
        self,
        backup_path: str | Path,
        *,
        expected_sha256: str | None = None,
        allow_unverified: bool = False,
    ) -> dict[str, Any]:
        """Restore backup safely: requires verified SHA-256 and never resurrects revoked/compromised keys."""
        src = Path(backup_path)
        _assert_not_reparse(src)
        raw = src.read_text(encoding="utf-8")
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if expected_sha256 is not None:
            if not hmac.compare_digest(digest, expected_sha256.strip().lower()):
                raise ValueError("Backup SHA-256 mismatch; refusing restore")
        elif not allow_unverified:
            raise ValueError("expected_sha256 is required for restore_backup (or pass allow_unverified=True explicitly)")

        snap = json.loads(raw)
        if not isinstance(snap, dict) or snap.get("format") != "agentfirewall-pqc-backup-v1":
            raise ValueError("Unsupported backup format")
        snap_meta = snap.get("metadata")
        enc_keys = snap.get("encrypted_keys")
        if not isinstance(snap_meta, dict) or not isinstance(snap_meta.get("keys"), dict) or not isinstance(enc_keys, dict):
            raise ValueError("Malformed backup payload")

        # Validate ALL key bundles, hashes, and trust anchors BEFORE writing any file.
        validated_writes: list[tuple[str, bytes]] = []
        for kid, bundle in enc_keys.items():
            rec = snap_meta["keys"].get(kid)
            if not isinstance(rec, dict) or not isinstance(bundle, dict):
                raise ValueError(f"Malformed backup record for {kid}")
            self._key_file(kid)  # validates kid format & non-symlink
            _assert_bundle_encrypted_pems(bundle)
            rendered = (json.dumps(bundle, indent=2, sort_keys=True) + "\n").encode("utf-8")
            actual_hash = hashlib.sha256(rendered).hexdigest()
            expected_file_hash = str(rec.get("file_sha256") or "")
            if not expected_file_hash or not hmac.compare_digest(actual_hash, expected_file_hash):
                raise ValueError(f"Backup key file hash mismatch for {kid}")
            validated_writes.append((kid, rendered))

        anchors = snap.get("trust_anchors") or {}
        if not isinstance(anchors, dict):
            raise ValueError("Malformed trust anchors in backup")
        for alias, spki_bundle in anchors.items():
            HybridSigningPublicKey.from_spki_bundle(spki_bundle)
            if not str(alias).strip():
                raise ValueError("Empty trust anchor alias in backup")

        with self._lock:
            local_meta = self._load_meta()
            merged_keys = dict(snap_meta["keys"])
            # Preserve irreversible local revocation/compromise states (never resurrect!).
            for kid, local_rec in local_meta["keys"].items():
                if local_rec.get("status") in ("revoked", "compromised"):
                    merged_keys[kid] = dict(local_rec)

            for kid, rendered in validated_writes:
                kf = self._key_file(kid)
                _atomic_write_text(kf, rendered.decode("utf-8"), mode=0o600)

            self._save_meta({"version": snap_meta.get("version", 1), "keys": merged_keys})
            if anchors:
                self._save_anchors(anchors)
            ev = self._make_event("backup_restored", detail=f"keys={len(validated_writes)}")
            result = {"ok": True, "restored_keys": len(validated_writes), "sha256": digest}
        self._emit_events([ev])
        return result

    def migrate_legacy_kem_keypair(
        self,
        legacy_kp: HybridKEMKeyPair,
        *,
        passphrase: str | bytes,
        ttl_days: int = 365,
    ) -> dict[str, Any]:
        """Migrate an in-memory v1 HybridKEMKeyPair into encrypted PKCS#8 X-Wing format (never resurrects revoked keys)."""
        ttl_days = max(1, min(3650, int(ttl_days)))
        xw = legacy_kp.to_xwing_keypair()
        bundle = xw.export_encrypted_pkcs8(passphrase)
        _assert_bundle_encrypted_pems(bundle)
        kid = bundle["kid"]
        with self._lock:
            meta = self._load_meta()
            existing = meta["keys"].get(kid)
            if existing and existing.get("status") in ("revoked", "compromised"):
                raise PermissionError(f"Refusing migration: key {kid} is already {existing['status']}")
            now = _utc_now()
            kf = self._key_file(kid)
            _atomic_write_text(kf, json.dumps(bundle, indent=2, sort_keys=True) + "\n", mode=0o600)
            rec = {
                "kid": kid,
                "kind": "kem",
                "scheme": XWING_SCHEME,
                "version": 2,
                "migrated_from": "x25519+ml-kem-768-v1",
                "created_at": now.isoformat(),
                "expires_at": (now + timedelta(days=ttl_days)).isoformat(),
                "status": "active",
                "file_sha256": hashlib.sha256(kf.read_bytes()).hexdigest(),
                "replaced_by": None,
                "revocation_reason": None,
            }
            meta["keys"][kid] = rec
            self._save_meta(meta)
            ev = self._make_event("key_migrated", kid=kid, kind="kem", detail="from=v1_to_xwing")
            out = dict(rec)
        self._emit_events([ev])
        return out
