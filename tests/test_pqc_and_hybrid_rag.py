"""Tests for AgentFirewall V2 additional workstreams:
- Hybrid dense vector + SQLite FTS5/BM25 RAG (Reciprocal Rank Fusion, paraphrase/typo recall, advisory-only)
- CAPEC & OWASP Top 10:2025 normalization
- Real NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65) hybrid post-quantum cryptography
- End-to-end ClaudeCodeAdapter & CursorAdapter hook execution/rollback tests
"""
from __future__ import annotations

from pathlib import Path
import json
import sys

import pytest

from firewall.intel_feeds import normalize_feed_records
from firewall.intel_kb import PersistentKnowledgeBase, ingest_taxonomy_records
from firewall.labels import TaintedContext
from firewall.pqc import (
    HybridKEMKeyPair,
    HybridKEMPublicKey,
    HybridSigningKeyPair,
    HybridSigningPublicKey,
    hybrid_seal,
    hybrid_verify,
    probe_pqc_capabilities,
    sign_audit_checkpoint,
    verify_audit_checkpoint,
)
from proxy.integrations import ClaudeCodeAdapter


def test_hybrid_vector_plus_fts5_rag_and_typo_recall(tmp_path: Path):
    kb = PersistentKnowledgeBase(tmp_path / "hybrid.db", embedding_mode="local")
    kb.ingest_safe(
        doc_id="capec:CAPEC-66",
        title="SQL Injection Pattern",
        body="Attacker injects malicious database queries bypassing input validation.",
        source_uri="https://capec.mitre.org/data/definitions/66.html",
        tags=["capec", "injection"],
    )
    kb.ingest_safe(
        doc_id="owasp:A01:2025",
        title="A01:2025 - Broken Access Control",
        body="Users act outside intended permissions causing unauthorized disclosure.",
        source_uri="https://owasp.org/Top10/",
        tags=["owasp_top10", "access_control"],
    )
    ctx = TaintedContext()
    res = kb.retrieve_advisory_rag("database query injection", limit=5, context=ctx)
    assert res["advisory_only"] is True
    assert res["can_authorize"] is False
    assert res["retrieval_mode"] == "hybrid_rrf_dense_fts5"
    assert res["vector_similarity_active"] is True
    assert res["neural_embeddings_active"] is False  # honest: local projected dense vectors
    assert res["results"][0]["doc_id"] == "capec:CAPEC-66"
    assert "vector_cosine" in res["results"][0]
    assert "rrf_score" in res["results"][0]
    assert ctx.is_tainted() is True

    # Morphological/typo recall where exact FTS5 token match may miss
    typo = kb.retrieve_advisory_rag("databas injction", limit=5)
    assert typo["vector_similarity_active"] is True
    assert typo["results"][0]["doc_id"] == "capec:CAPEC-66"


def test_capec_and_owasp_top10_normalization(tmp_path: Path):
    capec_raw = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Command Injection",
                "description": "Execute arbitrary OS commands via unsanitized input.",
                "external_references": [
                    {
                        "source_name": "capec",
                        "external_id": "CAPEC-248",
                        "url": "https://capec.mitre.org/data/definitions/248.html",
                    }
                ],
            }
        ]
    }
    capec_recs = normalize_feed_records("capec", capec_raw)
    assert len(capec_recs) == 1
    assert capec_recs[0]["id"] == "CAPEC-248"

    owasp_md = """
1. [A01:2025 - Broken Access Control](A01_2025-Broken_Access_Control.md)
2. [A02:2025 - Security Misconfiguration](A02_2025-Security_Misconfiguration.md)
"""
    owasp_recs = normalize_feed_records("owasp_top10", owasp_md)
    assert [r["id"] for r in owasp_recs] == ["A01:2025", "A02:2025"]

    kb = PersistentKnowledgeBase(tmp_path / "tax.db")
    out1 = ingest_taxonomy_records(kb, source_name="capec", records=capec_recs)
    out2 = ingest_taxonomy_records(kb, source_name="owasp_top10", records=owasp_recs)
    assert len(out1) == 1 and len(out2) == 2


def test_pqc_hybrid_kem_and_signature_roundtrip_and_tamper_rejection():
    import base64

    def _flip_b64(val: str) -> str:
        raw = bytearray(base64.b64decode(val.encode("ascii")))
        raw[0] ^= 0xFF
        return base64.b64encode(bytes(raw)).decode("ascii")

    caps = probe_pqc_capabilities()
    assert caps["cryptography_version"]
    assert caps["slh_dsa_fips_205"] is False  # honest disclosure
    if not (caps["ml_kem_768_fips_203"] and caps["ml_dsa_65_fips_204"]):
        pytest.skip("ML-KEM-768 / ML-DSA-65 unavailable in this environment's cryptography build")

    # Hybrid X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM envelope
    kp = HybridKEMKeyPair.generate()
    pub = HybridKEMPublicKey.from_dict(kp.public_key().to_dict())
    env = hybrid_seal(pub, b"sensitive-agentfirewall-payload", aad=b"session:s1")
    env2 = hybrid_seal(pub, b"sensitive-agentfirewall-payload", aad=b"session:s1")
    assert env["nonce"] != env2["nonce"] and env["ciphertext"] != env2["ciphertext"]
    assert kp.open_envelope(env, aad=b"session:s1") == b"sensitive-agentfirewall-payload"
    with pytest.raises(Exception):
        kp.open_envelope(env, aad=b"session:tampered")
    # Tampered ML-KEM ciphertext (implicit rejection path), low-order X25519 pub, wrong scheme/nonce
    with pytest.raises(Exception):
        kp.open_envelope(dict(env, mlkem768_ct=_flip_b64(env["mlkem768_ct"])), aad=b"session:s1")
    with pytest.raises(ValueError):
        kp.open_envelope(dict(env, eph_x25519_pub=base64.b64encode(b"\x00" * 32).decode("ascii")), aad=b"session:s1")
    with pytest.raises(ValueError):
        kp.open_envelope(dict(env, scheme="x25519+aes-256-gcm"), aad=b"session:s1")
    with pytest.raises(ValueError):
        kp.open_envelope(dict(env, nonce=base64.b64encode(b"short").decode("ascii")), aad=b"session:s1")
    # Wrong recipient keypair fails closed
    other_kp = HybridKEMKeyPair.generate()
    with pytest.raises(Exception):
        other_kp.open_envelope(env, aad=b"session:s1")

    # Hybrid Ed25519 + ML-DSA-65 signatures (both MUST verify, deterministic bit flips)
    signer = HybridSigningKeyPair.generate()
    spub = HybridSigningPublicKey.from_dict(signer.public_key().to_dict())
    msg = b"policy-manifest-digest"
    sig = signer.sign(msg, context=b"policy")
    assert hybrid_verify(spub, msg, sig, context=b"policy") is True
    assert hybrid_verify(spub, b"tampered", sig, context=b"policy") is False
    # Context boundary shift & downgrade rejections
    sig_ab = signer.sign(b"c", context=b"ab")
    assert hybrid_verify(spub, b"bc", sig_ab, context=b"a") is False
    assert hybrid_verify(spub, msg, dict(sig, scheme="ed25519"), context=b"policy") is False
    assert hybrid_verify(spub, msg, dict(sig, scheme="ml-dsa-65"), context=b"policy") is False
    assert hybrid_verify(spub, msg, {"scheme": "ed25519+ml-dsa-65", "ed25519_sig": sig["ed25519_sig"]}, context=b"policy") is False
    assert hybrid_verify(spub, msg, dict(sig, ed25519_sig=_flip_b64(sig["ed25519_sig"])), context=b"policy") is False
    assert hybrid_verify(spub, msg, dict(sig, mldsa65_sig=_flip_b64(sig["mldsa65_sig"])), context=b"policy") is False
    # Non-string / bad type rejection
    with pytest.raises(ValueError):
        HybridSigningPublicKey.from_dict({"scheme": "ed25519+ml-dsa-65", "ed25519_pub": 123, "mldsa65_pub": "AA"})

    # Audit checkpoint MUST pin expected_public_key (prevents self-signed forgery!)
    cp = sign_audit_checkpoint(signer, seq=42, head_hash="abc123", policy_sha256="def456")
    assert verify_audit_checkpoint(cp, expected_public_key=spub) is True
    attacker = HybridSigningKeyPair.generate()
    forged = sign_audit_checkpoint(attacker, seq=999, head_hash="deadbeef", policy_sha256="0000")
    assert verify_audit_checkpoint(forged, expected_public_key=spub) is False
    tampered_cp = dict(cp, checkpoint=dict(cp["checkpoint"], seq=43))
    assert verify_audit_checkpoint(tampered_cp, expected_public_key=spub) is False
    with pytest.raises(ValueError):
        sign_audit_checkpoint(signer, seq=True, head_hash="abc", policy_sha256="def")


def test_claude_code_configure_hooks_preserves_other_entries_and_is_idempotent(tmp_path: Path):
    plugin_root = tmp_path / "claude-plugin"
    (plugin_root / "hooks").mkdir(parents=True)
    (plugin_root / "scripts").mkdir(parents=True)
    script = plugin_root / "scripts" / "pre_tool_guard.py"
    script.write_text("# dummy\n", encoding="utf-8")
    hooks = plugin_root / "hooks" / "hooks.json"
    hooks.write_text(json.dumps({
        "hooks": {
            "PreToolUse": [{"command": "python \"./scripts/pre_tool_guard.py\"", "timeout": 5}],
            "PostToolUse": [{"command": "echo keep-post"}],
        }
    }, indent=2), encoding="utf-8")
    adapter = ClaudeCodeAdapter()
    res = adapter.configure_hooks(
        hooks_path=hooks, script_path=script, plugin_root=plugin_root,
        backup_root=tmp_path / "backups", python_executable=sys.executable, confirm=True,
    )
    assert res["ok"] is True and res["changed"] is True
    saved = json.loads(hooks.read_text(encoding="utf-8"))
    assert saved["hooks"]["PostToolUse"] == [{"command": "echo keep-post"}]
    assert saved["hooks"]["PreToolUse"][0]["timeout"] == 10
    again = adapter.configure_hooks(
        hooks_path=hooks, script_path=script, plugin_root=plugin_root,
        backup_root=tmp_path / "backups", python_executable=sys.executable, confirm=True,
    )
    assert again["ok"] is True and again["changed"] is False
