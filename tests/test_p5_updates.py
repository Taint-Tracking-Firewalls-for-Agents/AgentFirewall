"""Focused tests for P5 signed release verification, safe update backups, and rollback."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

import pytest

from proxy.updates import (
    UpdateSecurityError,
    backup_before_update,
    canonical_manifest_bytes,
    detect_interrupted_update,
    parse_release_manifest,
    rollback_update,
    verify_package_integrity,
    verify_release_manifest,
)


def _sample_manifest(**overrides):
    data = {
        "schema_version": 1,
        "version": "0.2.0",
        "channel": "beta",
        "min_python": "3.11",
        "supported_platforms": ["windows", "linux", "macos"],
        "sha256": "a" * 64,
        "package_url": "https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/download/v0.2.0/agentfirewall-0.2.0-py3-none-any.whl",
        "release_notes": "Beta release",
        "key_id": "release-key-2026",
        "published_at": "2026-12-23T00:00:00Z",
        "signature_b64": "VALID_SIG",
    }
    data.update(overrides)
    return data


def _fake_verifier_ok(pub_pem: bytes, payload: bytes, sig_b64: str) -> bool:
    return pub_pem == b"TRUSTED-PUB" and sig_b64 == "VALID_SIG" and len(payload) > 0


def test_verify_manifest_valid_invalid_untrusted_and_missing():
    trusted = {"release-key-2026": b"TRUSTED-PUB"}

    ok = verify_release_manifest(
        _sample_manifest(),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert ok.verified is True
    assert ok.compatible is True
    assert ok.update_available is True

    bad_sig = verify_release_manifest(
        _sample_manifest(signature_b64="TAMPERED"),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert bad_sig.verified is False
    assert "invalid_signature" in bad_sig.reasons

    untrusted = verify_release_manifest(
        _sample_manifest(key_id="evil-key"),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert untrusted.verified is False
    assert any("untrusted_key_id" in r for r in untrusted.reasons)

    missing = verify_release_manifest(
        {"version": "0.2.0"},
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert missing.verified is False
    assert any("Missing required" in r for r in missing.reasons)


def test_verify_manifest_rejects_http_and_incompatible_versions():
    trusted = {"release-key-2026": b"TRUSTED-PUB"}

    http_res = verify_release_manifest(
        _sample_manifest(package_url="http://example.invalid/pkg.whl"),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert http_res.verified is False
    assert any("https://" in r for r in http_res.reasons)

    incompat = verify_release_manifest(
        _sample_manifest(min_python="99.0", supported_platforms=["quantumos"]),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert incompat.verified is True
    assert incompat.compatible is False
    assert incompat.update_available is False

    # Canonical bytes change when any signed field changes
    m1 = parse_release_manifest(_sample_manifest(version="0.2.0"))
    m2 = parse_release_manifest(_sample_manifest(version="0.2.1"))
    assert canonical_manifest_bytes(m1) != canonical_manifest_bytes(m2)


def test_verify_package_integrity_detects_modification(tmp_path: Path):
    pkg = tmp_path / "agentfirewall-0.2.0.whl"
    pkg.write_bytes(b"clean-wheel-bytes")
    expected = hashlib.sha256(b"clean-wheel-bytes").hexdigest()
    assert verify_package_integrity(pkg, expected) is True

    pkg.write_bytes(b"tampered-wheel-bytes")
    assert verify_package_integrity(pkg, expected) is False


def test_backup_refuses_active_sessions_and_rollback_preserves_user_data(tmp_path: Path):
    home = tmp_path / ".agentfirewall"
    (home / "data").mkdir(parents=True)
    (home / "config.env").write_text("AGENTFIREWALL_TOKEN=user-secret-keep\n", encoding="utf-8")
    (home / "policy.yaml").write_text("default: block\n", encoding="utf-8")
    (home / "install.json").write_text(json.dumps({"version": "0.1.0"}), encoding="utf-8")
    (home / "data" / "audit_engine.db").write_bytes(b"audit-v1")
    (home / "data" / "registry_engine.db").write_bytes(b"reg-v1")

    with pytest.raises(UpdateSecurityError):
        backup_before_update(home_dir=home, target_version="0.2.0", active_sessions=2)

    bak = backup_before_update(home_dir=home, target_version="0.2.0", active_sessions=0)
    assert detect_interrupted_update(home_dir=home) is not None

    # Simulate partial upgrade mutation
    (home / "install.json").write_text(json.dumps({"version": "0.2.0-broken"}), encoding="utf-8")
    (home / "data" / "audit_engine.db").write_bytes(b"audit-v2-newer")
    (home / "data" / "registry_engine.db").write_bytes(b"reg-v2-corrupt")

    rb = rollback_update(home_dir=home, backup_dir=Path(bak["backup_dir"]))
    assert rb["ok"] is True
    assert detect_interrupted_update(home_dir=home) is None
    assert json.loads((home / "install.json").read_text(encoding="utf-8"))["version"] == "0.1.0"
    # Secrets, custom policy, and newer audit DB preserved
    assert "user-secret-keep" in (home / "config.env").read_text(encoding="utf-8")
    assert "default: block" in (home / "policy.yaml").read_text(encoding="utf-8")
    assert (home / "data" / "audit_engine.db").read_bytes() == b"audit-v2-newer"
    # Registry rolled back cleanly
    assert (home / "data" / "registry_engine.db").read_bytes() == b"reg-v1"


def test_manifest_expiry_and_ssrf_and_cli_fail_closed(tmp_path: Path, capsys):
    from proxy.cli import main as cli_main
    from proxy.updates import fetch_update_manifest

    trusted = {"release-key-2026": b"TRUSTED-PUB"}

    expired = verify_release_manifest(
        _sample_manifest(expires_at="2020-01-01T00:00:00Z"),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert expired.verified is False
    assert "manifest_expired" in expired.reasons

    bad_ts = verify_release_manifest(
        _sample_manifest(published_at="not-a-timestamp"),
        trusted_keys=trusted,
        current_version="0.1.0",
        signature_verifier=_fake_verifier_ok,
    )
    assert bad_ts.verified is False
    assert any("published_at" in r for r in bad_ts.reasons)

    # SSRF loopback destination must be rejected
    with pytest.raises(UpdateSecurityError):
        fetch_update_manifest("https://127.0.0.1/manifest.json")

    # CLI fail-closed on malformed JSON manifest
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{broken", encoding="utf-8")
    pub_file = tmp_path / "pub.pem"
    pub_file.write_bytes(b"pub")
    rc = cli_main([
        "update-verify",
        "--manifest", str(bad_file),
        "--pubkey", str(pub_file),
        "--key-id", "k1",
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] is False


def test_real_ed25519_cryptography_backend_end_to_end():
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    # Ephemeral in-memory test keypair (NOT a production signing key)
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    other_priv = Ed25519PrivateKey.generate()
    other_pub_pem = other_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    unsigned = _sample_manifest(signature_b64="PLACEHOLDER")
    payload = canonical_manifest_bytes(parse_release_manifest(unsigned))
    sig_b64 = base64.b64encode(priv.sign(payload)).decode("ascii")
    signed_manifest = _sample_manifest(signature_b64=sig_b64)

    # Valid signature passes real Ed25519 verification
    ok = verify_release_manifest(
        signed_manifest,
        trusted_keys={"release-key-2026": pub_pem},
        current_version="0.1.0",
    )
    assert ok.verified is True
    assert ok.compatible is True
    assert ok.update_available is True

    # Modified manifest field fails signature verification
    tampered = dict(signed_manifest)
    tampered["version"] = "0.9.9"
    bad_mod = verify_release_manifest(
        tampered,
        trusted_keys={"release-key-2026": pub_pem},
        current_version="0.1.0",
    )
    assert bad_mod.verified is False
    assert "invalid_signature" in bad_mod.reasons

    # Corrupted signature fails
    bad_sig = dict(signed_manifest)
    bad_sig["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    assert verify_release_manifest(
        bad_sig,
        trusted_keys={"release-key-2026": pub_pem},
        current_version="0.1.0",
    ).verified is False

    # Wrong trusted public key fails
    assert verify_release_manifest(
        signed_manifest,
        trusted_keys={"release-key-2026": other_pub_pem},
        current_version="0.1.0",
    ).verified is False

    # Unknown key_id fails
    assert verify_release_manifest(
        signed_manifest,
        trusted_keys={"different-key-id": pub_pem},
        current_version="0.1.0",
    ).verified is False


