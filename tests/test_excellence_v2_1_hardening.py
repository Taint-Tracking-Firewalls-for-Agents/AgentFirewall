"""Regression tests for v2.0.1 Product Excellence hardening & trust fixes.

Covers:
- Pure-ASGI `_SecurityGuardsMiddleware` (`413` Content-Length & chunked body cap, `429` general
  & `/v1/operators/login` sliding-window rate limits, `/health` exemption, `nosniff` header).
- `FastEmbedNeuralBackend._verify_cached_onnx_sha256()` fail-closed pinning.
- `PQCKeyStore` optional `metadata_hmac_key` tamper & missing-file fail-closed verification.
- Supply-chain / install-doc guards (no bare `pip install agentfirewall`, `v2.0.0` labels,
  fresh CycloneDX 1.5 SBOMs).
"""
from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import re
import socket
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.intel_vectors import FastEmbedNeuralBackend
from firewall.policy import Policy
from firewall.pqc_keystore import PQCKeyStore
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app


REPO_ROOT = Path(__file__).resolve().parents[1]


def _start_engine(
    *,
    max_request_body_bytes: int = 2048,
    max_requests_per_minute: int = 6,
    max_login_requests_per_minute: int = 3,
):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "exc-runtime-token-1234567890abcdef"
    adm_tok = "exc-admin-token-fedcba0987654321"
    app = create_security_app(
        policy=Policy.from_yaml(REPO_ROOT / "policies" / "default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="exc-hmac-key-0123456789abcdef0123"),
        max_request_body_bytes=max_request_body_bytes,
        max_requests_per_minute=max_requests_per_minute,
        max_login_requests_per_minute=max_login_requests_per_minute,
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    deadline = time.time() + 5.0
    while not uv.started:
        if time.time() > deadline:
            raise RuntimeError("engine startup timeout")
        time.sleep(0.02)
    return uv, thr, port, rt_tok


def test_middleware_payload_limit_content_length_and_chunked():
    uv, thr, port, rt_tok = _start_engine(
        max_request_body_bytes=1024,
        max_requests_per_minute=50,
        max_login_requests_per_minute=10,
    )
    base = f"http://127.0.0.1:{port}"
    hdr = {"Authorization": f"Bearer {rt_tok}", "Content-Type": "application/json"}
    try:
        # 1. Explicit Content-Length exceeding cap -> 413 E_PAYLOAD_TOO_LARGE
        big = json.dumps({"padding": "x" * 2048}).encode("utf-8")
        r1 = requests.post(f"{base}/v1/sessions", headers=hdr, data=big, timeout=2)
        assert r1.status_code == 413
        assert r1.json()["code"] == "E_PAYLOAD_TOO_LARGE"
        assert r1.headers.get("x-content-type-options") == "nosniff"

        # 2. Chunked body lacking Content-Length exceeding cap -> 413 E_PAYLOAD_TOO_LARGE
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.putrequest("POST", "/v1/sessions")
            conn.putheader("Authorization", f"Bearer {rt_tok}")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.endheaders()
            chunk = b"a" * 700
            for _ in range(3):
                conn.send(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            conn.send(b"0\r\n\r\n")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 413
            assert body["code"] == "E_PAYLOAD_TOO_LARGE"
            assert resp.getheader("x-content-type-options") == "nosniff"
        finally:
            conn.close()
    finally:
        uv.should_exit = True
        thr.join(timeout=3)


def test_middleware_rate_limits_and_health_exempt():
    uv, thr, port, rt_tok = _start_engine(
        max_request_body_bytes=4096,
        max_requests_per_minute=5,  # 1 unauth /health probe + 4 /v1/tools calls; 5th /v1/tools hits 429
        max_login_requests_per_minute=2,
    )
    base = f"http://127.0.0.1:{port}"
    hdr = {"Authorization": f"Bearer {rt_tok}"}
    try:
        # Unauthenticated /health stays fail-closed (401); authenticated /health is exempt from rate limit
        assert requests.get(f"{base}/health", timeout=2).status_code == 401
        for _ in range(8):
            assert requests.get(f"{base}/health", headers=hdr, timeout=2).status_code == 200

        # /v1/operators/login (and trailing slash variant) share stricter brute-force cap (2/min here)
        login_statuses = [
            requests.post(
                f"{base}/v1/operators/login" + ("/" if i == 1 else ""),
                json={"operator_id": "op1", "password": "wrong"},
                timeout=2,
                allow_redirects=False,
            )
            for i in range(3)
        ]
        assert login_statuses[2].status_code == 429
        assert login_statuses[2].json()["code"] == "E_LOGIN_RATE_LIMIT"

        # General authenticated route hits E_RATE_LIMIT on 5th call (4/min)
        gen_statuses = [requests.get(f"{base}/v1/tools", headers=hdr, timeout=2) for _ in range(5)]
        assert all(r.status_code == 200 for r in gen_statuses[:4])
        assert gen_statuses[4].status_code == 429
        assert gen_statuses[4].json()["code"] == "E_RATE_LIMIT"
    finally:
        uv.should_exit = True
        thr.join(timeout=3)


def test_fastembed_onnx_sha256_pinning_fail_closed(tmp_path: Path):
    model_dir = tmp_path / "models--qdrant--bge-small-en-v1.5-onnx-q"
    model_dir.mkdir(parents=True)
    onnx_file = model_dir / "model_optimized.onnx"
    payload = b"synthetic-onnx-weights-for-pinning-test"
    onnx_file.write_bytes(payload)
    good_sha = hashlib.sha256(payload).hexdigest()

    # Matching digest succeeds and records verified_model_sha256
    ok_backend = FastEmbedNeuralBackend(cache_dir=tmp_path, expected_model_sha256=good_sha)
    ok_backend._verify_cached_onnx_sha256()
    assert ok_backend.verified_model_sha256 == good_sha

    # Mismatched digest fails closed
    bad_backend = FastEmbedNeuralBackend(cache_dir=tmp_path, expected_model_sha256="0" * 64)
    with pytest.raises(RuntimeError, match="model_sha256_mismatch"):
        bad_backend._verify_cached_onnx_sha256()

    # Invalid digest format fails closed
    fmt_backend = FastEmbedNeuralBackend(cache_dir=tmp_path, expected_model_sha256="not-a-hex-digest")
    with pytest.raises(RuntimeError, match="model_sha256_invalid_format"):
        fmt_backend._verify_cached_onnx_sha256()

    # Missing cached weights fails closed before downloading unverified files
    empty_dir = tmp_path / "empty_cache"
    empty_dir.mkdir()
    missing_backend = FastEmbedNeuralBackend(cache_dir=empty_dir, expected_model_sha256=good_sha)
    with pytest.raises(RuntimeError, match="model_sha256_unverified"):
        missing_backend._verify_cached_onnx_sha256()


def test_pqc_keystore_metadata_hmac_integrity(tmp_path: Path):
    # Short key rejected
    with pytest.raises(ValueError, match="at least 16 bytes"):
        PQCKeyStore(tmp_path / "short", metadata_hmac_key="too-short")

    # Backwards-compatible when unset
    compat_store = PQCKeyStore(tmp_path / "compat")
    compat_store.generate_key(kind="signing", passphrase="test-pass-compat-123456")
    assert not (tmp_path / "compat" / "metadata.json.hmac").exists()
    assert len(compat_store.list_keys()) == 1

    # HMAC-protected store writes metadata.json.hmac and detects tampering / deletion
    key = "keystore-hmac-secret-0123456789abcdef"
    ks_dir = tmp_path / "protected"
    store = PQCKeyStore(ks_dir, metadata_hmac_key=key)
    rec = store.generate_key(kind="signing", passphrase="test-pass-hmac-123456")
    hmac_path = ks_dir / "metadata.json.hmac"
    meta_path = ks_dir / "metadata.json"
    assert hmac_path.is_file()
    assert any(k["kid"] == rec["kid"] for k in store.list_keys())

    # 1-byte tamper in metadata.json fails closed
    original = meta_path.read_text(encoding="utf-8")
    tampered = original.replace('"active"', '"active" ') if '"active"' in original else original + " "
    meta_path.write_text(tampered, encoding="utf-8")
    with pytest.raises(ValueError, match="HMAC verification failed"):
        store.list_keys()

    # Restore metadata, delete .hmac -> fails closed
    meta_path.write_text(original, encoding="utf-8")
    hmac_path.unlink()
    with pytest.raises(ValueError, match="HMAC file missing"):
        store.list_keys()

    # Trust anchors are also HMAC-protected when metadata_hmac_key is configured
    store_t = PQCKeyStore(tmp_path / "anchors_prot", metadata_hmac_key=key)
    kp = store_t.generate_key(kind="signing", passphrase="test-pass-anchor-123456")
    loaded = store_t.load_key(kp["kid"], "test-pass-anchor-123456")
    store_t.pin_trust_anchor("release-test", loaded.public_key())
    ta_path = tmp_path / "anchors_prot" / "trust_anchors.json"
    ta_hmac = tmp_path / "anchors_prot" / "trust_anchors.json.hmac"
    assert ta_hmac.is_file()
    ta_orig = ta_path.read_text(encoding="utf-8")
    ta_path.write_text(ta_orig + " ", encoding="utf-8")
    with pytest.raises(ValueError, match="trust anchors HMAC verification failed"):
        store_t.get_trust_anchor("release-test")


def test_docs_install_safety_and_sbom_freshness():
    # No bare `pip install agentfirewall` in README.md or website/src/*.tsx
    pat = re.compile(r"\bpip\s+install\s+agentfirewall(?:\s|$|\"|'|\`|&&|;)")
    offenders = []
    for target in [REPO_ROOT / "README.md", *(REPO_ROOT / "website" / "src").rglob("*.tsx")]:
        if target.is_file() and pat.search(target.read_text(encoding="utf-8")):
            offenders.append(str(target.relative_to(REPO_ROOT)))
    assert offenders == [], f"Found unpublished bare pip install command in: {offenders}"

    # Security page references v2.0.0 honestly as unsigned
    sec_text = (REPO_ROOT / "website" / "src" / "app" / "security" / "page.tsx").read_text(encoding="utf-8")
    assert "v2.0.0" in sec_text
    assert "unsigned" in sec_text.lower()

    # All 3 CycloneDX 1.5 SBOMs stamped 2.0.0
    for sbom_name in (
        "SBOM_python_cyclonedx.json",
        "SBOM_dashboard_cyclonedx.json",
        "SBOM_website_cyclonedx.json",
    ):
        data = json.loads((REPO_ROOT / "docs" / "release" / sbom_name).read_text(encoding="utf-8"))
        assert data["bomFormat"] == "CycloneDX"
        assert data["specVersion"] == "1.5"
        assert data["metadata"]["component"]["version"] == "2.0.0", sbom_name
        assert len(data["components"]) > 0, sbom_name
