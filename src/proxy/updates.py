"""P5: Public-key signed release manifest verification, safe update, and rollback."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Callable
import urllib.parse

import requests

from proxy.onboarding import (
    _apply_restrictive_permissions,
    _atomic_write_text,
    DB_FILENAMES,
    default_home_dir,
    get_package_version,
)


from proxy.ssrf import SSRFBlockedError, safe_http_get, validate_url_syntax

_MAX_MANIFEST_BYTES = 262_144  # 256 KiB


class UpdateSecurityError(RuntimeError):
    """Raised when an update manifest or package fails cryptographic/safety verification."""


class SignatureBackendUnavailableError(UpdateSecurityError):
    """Raised when Ed25519 verification backend (`cryptography`) is not installed."""


@dataclass(frozen=True)
class ReleaseManifest:
    version: str
    channel: str
    min_python: str
    supported_platforms: tuple[str, ...]
    sha256: str
    package_url: str
    release_notes: str
    key_id: str
    published_at: str
    signature_b64: str
    schema_version: int = 1
    expires_at: str | None = None


@dataclass(frozen=True)
class UpdateVerificationResult:
    verified: bool
    compatible: bool
    update_available: bool
    current_version: str
    available_version: str | None
    key_id: str | None
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "compatible": self.compatible,
            "update_available": self.update_available,
            "current_version": self.current_version,
            "available_version": self.available_version,
            "key_id": self.key_id,
            "reasons": list(self.reasons),
        }


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _parse_semver(v: str) -> tuple[int, int, int] | None:
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.-]+)?$", v.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_newer_version(candidate: str, current: str) -> bool:
    c = _parse_semver(candidate)
    cur = _parse_semver(current)
    if c is None or cur is None:
        return False
    return c > cur


def parse_release_manifest(data: dict[str, Any]) -> ReleaseManifest:
    """Strictly parse and validate required release manifest metadata."""
    required = (
        "version",
        "channel",
        "min_python",
        "supported_platforms",
        "sha256",
        "package_url",
        "release_notes",
        "key_id",
        "published_at",
        "signature_b64",
    )
    missing = [k for k in required if k not in data or data[k] in (None, "")]
    if missing:
        raise UpdateSecurityError(f"Missing required manifest fields: {', '.join(missing)}")

    platforms = data["supported_platforms"]
    if not isinstance(platforms, list) or not all(isinstance(p, str) and p.strip() for p in platforms):
        raise UpdateSecurityError("supported_platforms must be a non-empty list of strings")

    sha = str(data["sha256"]).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise UpdateSecurityError("sha256 must be a valid 64-char hex digest")

    version_str = str(data["version"]).strip()
    if _parse_semver(version_str) is None:
        raise UpdateSecurityError("version must be a valid semantic version (e.g., 1.0.0)")

    url = str(data["package_url"]).strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise UpdateSecurityError("package_url must use https://")
    try:
        validate_url_syntax(url, allowed_schemes=frozenset({"https"}))
    except SSRFBlockedError as exc:
        raise UpdateSecurityError(f"package_url rejected: {exc}") from exc

    published_raw = str(data["published_at"]).strip()
    try:
        datetime.fromisoformat(published_raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise UpdateSecurityError("published_at must be a valid ISO-8601 timestamp") from exc

    expires_raw = data.get("expires_at")
    expires_str: str | None = None
    if expires_raw not in (None, ""):
        expires_str = str(expires_raw).strip()
        try:
            datetime.fromisoformat(expires_str.replace("Z", "+00:00"))
        except ValueError as exc:
            raise UpdateSecurityError("expires_at must be a valid ISO-8601 timestamp") from exc

    return ReleaseManifest(
        version=str(data["version"]).strip(),
        channel=str(data["channel"]).strip(),
        min_python=str(data["min_python"]).strip(),
        supported_platforms=tuple(p.strip().lower() for p in platforms),
        sha256=sha,
        package_url=url,
        release_notes=str(data["release_notes"]),
        key_id=str(data["key_id"]).strip(),
        published_at=published_raw,
        signature_b64=str(data["signature_b64"]).strip(),
        schema_version=int(data.get("schema_version", 1)),
        expires_at=expires_str,
    )


def canonical_manifest_bytes(manifest: ReleaseManifest) -> bytes:
    """Canonical sorted-key JSON payload covered by the public-key signature."""
    payload: dict[str, Any] = {
        "schema_version": manifest.schema_version,
        "version": manifest.version,
        "channel": manifest.channel,
        "min_python": manifest.min_python,
        "supported_platforms": list(manifest.supported_platforms),
        "sha256": manifest.sha256,
        "package_url": manifest.package_url,
        "release_notes": manifest.release_notes,
        "key_id": manifest.key_id,
        "published_at": manifest.published_at,
    }
    if manifest.expires_at is not None:
        payload["expires_at"] = manifest.expires_at
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def verify_ed25519_signature(public_key_pem: bytes, payload: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 signature using `cryptography` (fails closed if unavailable)."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise SignatureBackendUnavailableError(
            "Ed25519 verification requires optional dependency: pip install 'agentfirewall[signing]'"
        ) from exc

    try:
        pub = load_pem_public_key(public_key_pem)
        if not isinstance(pub, Ed25519PublicKey):
            return False
        sig = base64.b64decode(signature_b64, validate=True)
        pub.verify(sig, payload)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _python_compatible(min_python: str) -> bool:
    m = re.match(r"^(\d+)\.(\d+)", min_python.strip())
    if not m:
        return False
    return (sys.version_info.major, sys.version_info.minor) >= (int(m.group(1)), int(m.group(2)))


def _platform_compatible(supported: tuple[str, ...]) -> bool:
    plat = sys.platform.lower()
    if plat.startswith("win"):
        norm = "windows"
    elif plat.startswith("linux"):
        norm = "linux"
    elif plat == "darwin":
        norm = "macos"
    else:
        norm = plat
    return norm in supported or "any" in supported


def verify_release_manifest(
    raw_manifest: dict[str, Any],
    *,
    trusted_keys: dict[str, bytes],
    revoked_key_ids: set[str] | frozenset[str] = frozenset(),
    current_version: str | None = None,
    signature_verifier: Callable[[bytes, bytes, str], bool] = verify_ed25519_signature,
) -> UpdateVerificationResult:
    """Validate manifest schema, trusted key, Ed25519 signature, compatibility, and version."""
    cur = current_version or get_package_version()
    reasons: list[str] = []
    try:
        manifest = parse_release_manifest(raw_manifest)
    except UpdateSecurityError as exc:
        return UpdateVerificationResult(
            verified=False,
            compatible=False,
            update_available=False,
            current_version=cur,
            available_version=None,
            key_id=None,
            reasons=(str(exc),),
        )

    if manifest.key_id in revoked_key_ids:
        return UpdateVerificationResult(
            verified=False,
            compatible=False,
            update_available=False,
            current_version=cur,
            available_version=manifest.version,
            key_id=manifest.key_id,
            reasons=(f"revoked_key_id: {manifest.key_id}",),
        )

    pub_pem = trusted_keys.get(manifest.key_id)
    if not pub_pem:
        return UpdateVerificationResult(
            verified=False,
            compatible=False,
            update_available=False,
            current_version=cur,
            available_version=manifest.version,
            key_id=manifest.key_id,
            reasons=(f"untrusted_key_id: {manifest.key_id}",),
        )

    payload = canonical_manifest_bytes(manifest)
    try:
        sig_ok = signature_verifier(pub_pem, payload, manifest.signature_b64)
    except SignatureBackendUnavailableError as exc:
        return UpdateVerificationResult(
            verified=False,
            compatible=False,
            update_available=False,
            current_version=cur,
            available_version=manifest.version,
            key_id=manifest.key_id,
            reasons=(str(exc),),
        )

    if not sig_ok:
        return UpdateVerificationResult(
            verified=False,
            compatible=False,
            update_available=False,
            current_version=cur,
            available_version=manifest.version,
            key_id=manifest.key_id,
            reasons=("invalid_signature",),
        )

    if manifest.expires_at is not None:
        exp_dt = datetime.fromisoformat(manifest.expires_at.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if exp_dt <= datetime.now(timezone.utc):
            return UpdateVerificationResult(
                verified=False,
                compatible=False,
                update_available=False,
                current_version=cur,
                available_version=manifest.version,
                key_id=manifest.key_id,
                reasons=("manifest_expired",),
            )

    py_ok = _python_compatible(manifest.min_python)
    plat_ok = _platform_compatible(manifest.supported_platforms)
    if not py_ok:
        reasons.append(f"incompatible_python: requires >= {manifest.min_python}")
    if not plat_ok:
        reasons.append(f"incompatible_platform: {sys.platform} not in {list(manifest.supported_platforms)}")

    compatible = py_ok and plat_ok
    cand_sv = _parse_semver(manifest.version)
    cur_sv = _parse_semver(cur)
    newer = is_newer_version(manifest.version, cur)
    if compatible and not newer:
        if cand_sv is not None and cur_sv is not None and cand_sv < cur_sv:
            reasons.append("downgrade_rejected")
        else:
            reasons.append("up_to_date")

    return UpdateVerificationResult(
        verified=True,
        compatible=compatible,
        update_available=bool(compatible and newer),
        current_version=cur,
        available_version=manifest.version,
        key_id=manifest.key_id,
        reasons=tuple(reasons),
    )


def verify_package_integrity(package_path: str | Path, expected_sha256: str) -> bool:
    """Verify package SHA-256 digest in constant time before installation."""
    path = Path(package_path)
    if not path.is_file():
        return False
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return hmac.compare_digest(digest.hexdigest().lower(), expected_sha256.strip().lower())


def fetch_update_manifest(manifest_url: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """Fetch release manifest over HTTPS with SSRF validation, peer pinning check, and bounded size."""
    import time as _time

    cleaned = manifest_url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise UpdateSecurityError("Update manifest URL must use https://")
    try:
        validate_url_syntax(cleaned, allowed_schemes=frozenset({"https"}))
        resp = safe_http_get(
            cleaned,
            allowed_ports=frozenset({443}),
            max_redirects=0,
            timeout=timeout,
        )
    except SSRFBlockedError as exc:
        raise UpdateSecurityError(f"Update manifest destination blocked: {exc}") from exc
    deadline = _time.monotonic() + max(0.5, float(timeout))
    with resp:
        if resp.status_code != 200:
            raise UpdateSecurityError(f"Update manifest fetch failed: HTTP {resp.status_code}")
        buf = bytearray()
        for chunk in resp.iter_content(chunk_size=16384):
            if _time.monotonic() > deadline:
                raise UpdateSecurityError("Update manifest fetch exceeded total deadline")
            buf.extend(chunk)
            if len(buf) > _MAX_MANIFEST_BYTES:
                raise UpdateSecurityError("Update manifest exceeds maximum allowed size (256 KiB)")
    try:
        data = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateSecurityError(f"Update manifest is not valid UTF-8 JSON: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise UpdateSecurityError("Update manifest must be a JSON object")
    return data


def _update_state_path(home: Path) -> Path:
    return home / "update_state.json"


def backup_before_update(
    *,
    home_dir: Path | None = None,
    target_version: str,
    active_sessions: int = 0,
    allow_interrupt_sessions: bool = False,
) -> dict[str, Any]:
    """Create a complete pre-update backup and mark update transaction state."""
    if active_sessions > 0 and not allow_interrupt_sessions:
        raise UpdateSecurityError(
            f"Refusing update while {active_sessions} protected session(s) are active."
        )
    import sqlite3 as _sqlite3

    if _parse_semver(str(target_version).strip()) is None:
        raise UpdateSecurityError(f"Invalid target_version (must be valid semver): {target_version!r}")
    home = (home_dir or default_home_dir()).resolve()
    data_dir = home / "data"
    backups_root = (home / "backups").resolve()
    safe_ver = str(target_version).strip()
    snap = (backups_root / f"update-to-{safe_ver}-{_utc_stamp()}").resolve(strict=False)
    try:
        snap.relative_to(backups_root)
    except ValueError as exc:
        raise UpdateSecurityError(f"Backup path escapes backups directory: {target_version!r}") from exc
    snap.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(snap, is_dir=True)

    backed_up: list[str] = []
    for name in ("config.env", "policy.yaml", "install.json"):
        src = home / name
        if src.is_file():
            dst = snap / name
            shutil.copy2(src, dst)
            _apply_restrictive_permissions(dst, is_dir=False)
            backed_up.append(name)

    db_snap = snap / "data"
    db_snap.mkdir(exist_ok=True)
    for db_name in DB_FILENAMES:
        src = data_dir / db_name
        if src.is_file():
            dst = db_snap / db_name
            try:
                src_conn = _sqlite3.connect(f"file:{src.as_posix()}?mode=ro", uri=True)
                dst_conn = _sqlite3.connect(str(dst))
                try:
                    src_conn.backup(dst_conn)
                finally:
                    dst_conn.close()
                    src_conn.close()
            except _sqlite3.DatabaseError:
                shutil.copy2(src, dst)
            _apply_restrictive_permissions(dst, is_dir=False)
            backed_up.append(f"data/{db_name}")

    state = {
        "status": "in_progress",
        "from_version": get_package_version(),
        "target_version": target_version,
        "backup_dir": str(snap),
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    _atomic_write_text(_update_state_path(home), json.dumps(state, indent=2) + "\n", mode=0o600)
    return {"backup_dir": str(snap), "backed_up": backed_up, "state": state}


def detect_interrupted_update(*, home_dir: Path | None = None) -> dict[str, Any] | None:
    """Return update transaction metadata if a previous update did not complete cleanly."""
    home = (home_dir or default_home_dir()).resolve()
    p = _update_state_path(home)
    if not p.is_file():
        return None
    try:
        state = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(state, dict) and state.get("status") == "in_progress":
            return state
    except Exception:
        return {"status": "corrupted_state", "path": str(p)}
    return None


def rollback_update(
    *,
    home_dir: Path | None = None,
    backup_dir: Path | None = None,
    preserve_audit_db: bool = True,
) -> dict[str, Any]:
    """Restore previous installation metadata/DBs while preserving user secrets, policy, and audit."""
    home = (home_dir or default_home_dir()).resolve()
    state_path = _update_state_path(home)

    target_snap = backup_dir.resolve() if backup_dir else None
    if target_snap is None and state_path.is_file():
        try:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            if st.get("backup_dir"):
                target_snap = Path(st["backup_dir"]).resolve()
        except Exception:
            target_snap = None

    if target_snap is None or not target_snap.is_dir():
        return {"ok": False, "error": "No valid update backup directory found."}

    restored: list[str] = []
    preserved: list[str] = []

    # Never overwrite user secrets or custom policy during rollback.
    for keep_name in ("config.env", "policy.yaml"):
        if (home / keep_name).is_file():
            preserved.append(keep_name)

    meta_bak = target_snap / "install.json"
    if meta_bak.is_file():
        _atomic_write_text(home / "install.json", meta_bak.read_text(encoding="utf-8"), mode=0o600)
        restored.append("install.json")

    db_bak_dir = target_snap / "data"
    data_dir = home / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    if db_bak_dir.is_dir():
        for db_name in DB_FILENAMES:
            if preserve_audit_db and db_name == "audit_engine.db" and (data_dir / db_name).is_file():
                preserved.append("data/audit_engine.db")
                continue
            src = db_bak_dir / db_name
            if src.is_file():
                dst = data_dir / db_name
                # Remove stale SQLite sidecars before replacing DB so mismatched WAL frames never replay.
                for suffix in ("-wal", "-shm", "-journal"):
                    sidecar = Path(f"{dst}{suffix}")
                    if sidecar.exists() and not sidecar.is_symlink():
                        sidecar.unlink(missing_ok=True)
                shutil.copy2(src, dst)
                _apply_restrictive_permissions(dst, is_dir=False)
                restored.append(f"data/{db_name}")

    new_state = {
        "status": "rolled_back",
        "backup_dir": str(target_snap),
        "rolled_back_at": datetime.now(timezone.utc).isoformat(),
    }
    _atomic_write_text(state_path, json.dumps(new_state, indent=2) + "\n", mode=0o600)
    return {"ok": True, "restored": restored, "preserved": preserved, "backup_dir": str(target_snap)}
