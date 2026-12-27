"""Campaign hardening tests: host isolation fail-closed, proxy env, revoked keys, downgrade, SSRF."""
from __future__ import annotations

import base64
import json
import os
import sys

import pytest

from proxy.egress import EgressGuard
from proxy.isolation import ExecutionLimits, run_isolated_subprocess
from proxy.updates import (
    UpdateSecurityError,
    canonical_manifest_bytes,
    fetch_update_manifest,
    parse_release_manifest,
    verify_release_manifest,
)


def _sign_manifest(priv_key, manifest_dict: dict) -> dict:
    temp = dict(manifest_dict)
    temp["signature_b64"] = "placeholder"
    parsed = parse_release_manifest(temp)
    sig = priv_key.sign(canonical_manifest_bytes(parsed))
    out = dict(manifest_dict)
    out["signature_b64"] = base64.b64encode(sig).decode("ascii")
    return out


def test_isolation_fail_closed_and_proxy_env_stripping(tmp_path):
    if not sys.platform.startswith("linux"):
        with pytest.raises(PermissionError, match="Mandatory"):
            run_isolated_subprocess([sys.executable, "-c", "print(1)"], require_os_isolation=True)

    res = run_isolated_subprocess(
        [
            sys.executable,
            "-c",
            "import json,os; print(json.dumps({'proxy':os.environ.get('HTTPS_PROXY'),'secret':os.environ.get('OPENAI_API_KEY')}))",
        ],
        limits=ExecutionLimits(allowed_cwd=str(tmp_path), max_wall_seconds=5.0),
        cwd=str(tmp_path),
        base_env={"OPENAI_API_KEY": "sk-secret-must-strip", "PATH": os.environ.get("PATH", "")},
        proxy_url="http://127.0.0.1:8888",
    )
    assert res.returncode == 0
    payload = json.loads(res.stdout.strip())
    assert payload["proxy"] == "http://127.0.0.1:8888"
    assert payload["secret"] is None
    assert res.enforcement_level == "PROXY_CONFIGURED"
    assert "direct_socket_bypass_requires_os_network_namespace" in res.unavailable_host_controls

    with pytest.raises(PermissionError, match="Filesystem confinement"):
        run_isolated_subprocess(
            [sys.executable, "-c", "print(1)"],
            limits=ExecutionLimits(allowed_cwd=str(tmp_path)),
            cwd=str(tmp_path.parent),
        )


def test_update_manifest_revoked_key_and_downgrade_rejected():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    base_manifest = {
        "schema_version": 1,
        "version": "0.0.9",
        "channel": "stable",
        "min_python": "3.11",
        "supported_platforms": ["windows", "linux", "macos"],
        "sha256": "a" * 64,
        "package_url": "https://example.com/agentfirewall-0.0.9.whl",
        "release_notes": "test",
        "key_id": "key-revoked-1",
        "published_at": "2026-12-01T00:00:00Z",
    }
    signed = _sign_manifest(priv, base_manifest)

    # Revoked key must fail closed even when signature is cryptographically valid.
    rev = verify_release_manifest(
        signed,
        trusted_keys={"key-revoked-1": pub_pem},
        revoked_key_ids={"key-revoked-1"},
        current_version="0.1.0",
    )
    assert rev.verified is False
    assert any("revoked_key_id" in r for r in rev.reasons)

    # Downgrade candidate (0.0.9 < 0.1.0) must be explicitly flagged downgrade_rejected.
    down = verify_release_manifest(
        signed,
        trusted_keys={"key-revoked-1": pub_pem},
        current_version="0.1.0",
    )
    assert down.verified is True
    assert down.update_available is False
    assert "downgrade_rejected" in down.reasons


def test_ssrf_ipv6_and_manifest_https_only():
    eg = EgressGuard(allowed_hosts=frozenset({"api.example.com"}))
    for bad in (
        "http://[::1]/admin",
        "http://[::ffff:127.0.0.1]/admin",
        "http://127.0.0.1:8000/v1/health",
    ):
        dec = eg.check_request(bad, principal_id="adv")
        assert dec.allowed is False
        assert dec.rule_id == "egress_ssrf_blocked"

    with pytest.raises(UpdateSecurityError, match="https://"):
        fetch_update_manifest("http://example.com/manifest.json")
