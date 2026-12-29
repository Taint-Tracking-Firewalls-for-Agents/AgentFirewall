"""Comprehensive tests for:
1. Genuine local neural semantic RAG (`BAAI/bge-small-en-v1.5`, 384d ONNX via FastEmbed)
2. Embedding-space isolation, migration, corrupted-BLOB recovery, and explicit external opt-in
3. Standards-compliant IETF X-Wing hybrid KEM cross-verified against independent `pqcrypto`
4. Bidirectional `pyca/cryptography` <-> `pqcrypto` ML-KEM-768 & ML-DSA-65 interoperability
5. Full encrypted PKCS#8 `PQCKeyStore` lifecycle & adversarial tests
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from firewall.intel_kb import PersistentKnowledgeBase
from firewall.intel_vectors import (
    FastEmbedNeuralBackend,
    LocalSubwordVectorBackend,
    OpenAIEmbeddingsBackend,
)
from firewall.labels import TaintedContext
from firewall.pqc import (
    SCHEME_SIG_V1,
    SCHEME_SIG_V2,
    XWING_LABEL,
    HybridKEMKeyPair,
    HybridSigningKeyPair,
    HybridSigningPublicKey,
    XWingKeyPair,
    hybrid_verify,
    negotiate_sig_scheme,
    probe_pqc_capabilities,
    sign_audit_checkpoint,
    verify_audit_checkpoint,
    xwing_combiner,
    xwing_encapsulate,
    xwing_seal_envelope,
)
from firewall.pqc_keystore import PQCKeyStore


# ---------------------------------------------------------------------------
# 1. Genuine Neural Semantic RAG & Migration
# ---------------------------------------------------------------------------

def test_external_embedding_provider_refuses_silent_egress():
    with pytest.raises(ValueError, match="allow_external_egress"):
        OpenAIEmbeddingsBackend(
            base_url="https://api.openai.com/v1",
            api_key="sk-test-1234567890",
        )


def test_embedding_space_migration_and_corrupted_blob_recovery(tmp_path: Path):
    db_path = tmp_path / "mig.db"
    kb1 = PersistentKnowledgeBase(db_path, vector_backend=LocalSubwordVectorBackend(dim=128))
    kb1.ingest_safe(
        doc_id="cwe:CWE-918",
        title="SSRF",
        body="Server-side request forgery fetching cloud metadata endpoints.",
        source_uri="https://cwe.mitre.org/data/definitions/918.html",
        tags=["ssrf"],
    )
    assert kb1.vector_health()["dim"] == 128
    kb1.close()

    # Corrupt stored vector blob manually before reopening with same backend.
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE kb_vectors SET vec = ?", (b"\x01\x02\x03",))
    conn.commit()
    conn.close()

    kb_recover = PersistentKnowledgeBase(db_path, vector_backend=LocalSubwordVectorBackend(dim=128), auto_reindex=True)
    assert kb_recover.vector_health()["indexed_vectors"] == 1
    assert kb_recover.vector_health()["indexing_state"] == "ready"
    kb_recover.close()

    # Reopen with different dimension without auto_reindex: refuses to mix incompatible spaces!
    kb_mismatch = PersistentKnowledgeBase(db_path, vector_backend=LocalSubwordVectorBackend(dim=256), auto_reindex=False)
    assert kb_mismatch.vector_health()["migration_required"] is True
    assert kb_mismatch._vector_ranked_doc_ids("ssrf", limit=5) == []
    # Explicit reindex succeeds cleanly.
    r = kb_mismatch.reindex_vectors()
    assert r["ok"] is True and r["reindexed"] == 1
    assert kb_mismatch.vector_health()["migration_required"] is False
    assert kb_mismatch.vector_health()["dim"] == 256
    kb_mismatch.close()


def test_genuine_local_neural_rag_end_to_end(tmp_path: Path):
    neural = FastEmbedNeuralBackend()
    if not neural.is_available():
        pytest.skip(f"FastEmbed neural model unavailable: {neural.load_error}")

    kb = PersistentKnowledgeBase(tmp_path / "neural.db", vector_backend=neural)
    kb.ingest_safe(
        doc_id="atlas:AML.T0051",
        title="LLM Prompt Injection",
        body="Hidden directives inside untrusted emails or webpages hijack an AI agent into running unauthorized tools.",
        source_uri="https://atlas.mitre.org/techniques/AML.T0051",
        tags=["prompt_injection"],
    )
    kb.ingest_safe(
        doc_id="cwe:CWE-89",
        title="SQL Injection",
        body="Untrusted input modifies database SQL queries bypassing validation.",
        source_uri="https://cwe.mitre.org/data/definitions/89.html",
        tags=["sqli"],
    )
    ctx = TaintedContext()
    res = kb.retrieve_advisory_rag("tricking a chatbot via hidden instructions in an inbox message", limit=3, context=ctx)
    assert res["advisory_only"] is True
    assert res["can_authorize"] is False
    assert res["local_only"] is True
    assert res["semantic_vector_rag"] is True
    assert res["neural_embeddings_active"] is True
    assert res["embedding_model"] == "BAAI/bge-small-en-v1.5"
    assert res["embedding_dim"] == 384
    assert res["results"][0]["doc_id"] == "atlas:AML.T0051"
    assert ctx.is_tainted() is True

    # Irrelevant negative query yields zero vector false positives at calibrated 0.58 threshold.
    assert kb._vector_ranked_doc_ids("chocolate chip cookie baking temperature", limit=3) == []
    kb.close()


# ---------------------------------------------------------------------------
# 2. X-Wing Interop & Cross-Implementation Checks vs Independent `pqcrypto`
# ---------------------------------------------------------------------------

def test_xwing_combiner_label_and_roundtrip():
    assert XWING_LABEL == bytes.fromhex("5c2e2f2f5e5c")
    assert len(XWING_LABEL) == 6
    ss = xwing_combiner(b"\x01" * 32, b"\x02" * 32, b"\x03" * 32, b"\x04" * 32)
    expected = hashlib.sha3_256(
        b"\x01" * 32 + b"\x02" * 32 + b"\x03" * 32 + b"\x04" * 32 + bytes.fromhex("5c2e2f2f5e5c")
    ).digest()
    assert ss == expected

    kp = XWingKeyPair.generate()
    assert len(kp.public_bytes()) == 1216
    ss_enc, ct = xwing_encapsulate(kp.public_bytes())
    assert len(ct) == 1120
    assert kp.decapsulate(ct) == ss_enc

    env = xwing_seal_envelope(kp.public_bytes(), b"xwing-secret", aad=b"meta")
    assert kp.open_envelope(env, aad=b"meta") == b"xwing-secret"
    with pytest.raises(Exception):
        kp.open_envelope(env, aad=b"wrong")


def test_cross_implementation_interop_with_pqcrypto():
    pq_kem = pytest.importorskip("pqcrypto.kem.ml_kem_768")
    pq_sig = pytest.importorskip("pqcrypto.sign.ml_dsa_65")

    # Independent X-Wing encapsulation using Rust/PyO3 `pqcrypto` for ML-KEM-768!
    xw = XWingKeyPair.generate()
    pk = xw.public_bytes()
    pk_m, pk_x = pk[:1184], pk[1184:]
    ct_m, ss_m = pq_kem.encaps(pk_m)
    if len(ct_m) != 1088:  # defensive tuple order guard
        ss_m, ct_m = ct_m, ss_m
    eph_x = x25519.X25519PrivateKey.generate()
    ct_x = eph_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ss_x = eph_x.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x))
    independent_ss = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + bytes.fromhex("5c2e2f2f5e5c")).digest()
    assert xw.decapsulate(ct_m + ct_x) == independent_ss

    # Bidirectional ML-DSA-65 (FIPS 204) interop between pyca/cryptography & pqcrypto!
    signer = HybridSigningKeyPair.generate()
    spub = signer.public_key()
    sig_v2 = signer.sign(b"interop-v2-payload", context=b"", scheme=SCHEME_SIG_V2)
    import base64

    pq_sig_raw = base64.b64decode(sig_v2["mldsa65_sig"])
    # pqcrypto.verify(pk, message, signature) succeeds without raising
    res = pq_sig.verify(spub.mldsa65_pub_bytes, b"interop-v2-payload", pq_sig_raw)
    assert res in (None, True)

    # Reverse: pqcrypto signs -> cryptography verifies
    from cryptography.hazmat.primitives.asymmetric import mldsa

    ppub, ppriv = pq_sig.keygen()
    psig = pq_sig.sign(ppriv, b"reverse-interop")
    mldsa.MLDSA65PublicKey.from_public_bytes(ppub).verify(psig, b"reverse-interop")


def test_scheme_negotiation_and_fips204_context_binding():
    assert negotiate_sig_scheme([SCHEME_SIG_V1, SCHEME_SIG_V2]) == SCHEME_SIG_V2
    assert negotiate_sig_scheme([SCHEME_SIG_V1]) == SCHEME_SIG_V1
    with pytest.raises(ValueError, match="downgrade"):
        negotiate_sig_scheme(["ed25519", "rsa-pss"])

    signer = HybridSigningKeyPair.generate()
    spub = signer.public_key()
    sig_v2 = signer.sign(b"msg", context=b"audit-ctx", scheme=SCHEME_SIG_V2)
    assert hybrid_verify(spub, b"msg", sig_v2, context=b"audit-ctx") is True
    assert hybrid_verify(spub, b"msg", sig_v2, context=b"other-ctx") is False
    # Policy restricting to v2 only rejects v1
    sig_v1 = signer.sign(b"msg", context=b"audit-ctx", scheme=SCHEME_SIG_V1)
    assert hybrid_verify(spub, b"msg", sig_v1, context=b"audit-ctx", allowed_schemes=frozenset({SCHEME_SIG_V2})) is False


# ---------------------------------------------------------------------------
# 3. Full Encrypted PKCS#8 Key Lifecycle & Adversarial Tests
# ---------------------------------------------------------------------------

def test_pqc_keystore_full_lifecycle_backup_restore_and_migration(tmp_path: Path):
    events: list[dict] = []
    pw = "strong-test-passphrase-2026!"
    ks = PQCKeyStore(tmp_path / "keystore", on_event=events.append)

    # Weak passphrase rejected
    with pytest.raises(ValueError, match="12 bytes"):
        ks.generate_key(kind="signing", passphrase="short")

    # Generate encrypted PKCS#8 signing key (no plaintext private key on disk)
    rec1 = ks.generate_key(kind="signing", passphrase=pw, ttl_days=30)
    kf1 = tmp_path / "keystore" / "keys" / f"{rec1['kid']}.pkcs8.json"
    raw_disk = kf1.read_text(encoding="utf-8")
    assert "ENCRYPTED PRIVATE KEY" in raw_disk
    assert "BEGIN PRIVATE KEY" not in raw_disk

    # Pin SPKI trust anchor & verify signed audit checkpoint
    _, skp1 = ks.get_active_key("signing", pw)
    assert isinstance(skp1, HybridSigningKeyPair)
    ks.pin_trust_anchor("primary", skp1.public_key())
    pinned = ks.get_trust_anchor("primary")
    cp = sign_audit_checkpoint(skp1, seq=7, head_hash="a" * 64, policy_sha256="b" * 64)
    assert verify_audit_checkpoint(cp, expected_public_key=pinned) is True

    # Rotate key -> old marked rotated, new becomes active
    rec2 = ks.rotate_key(kind="signing", passphrase=pw)
    by_id = {r["kid"]: r for r in ks.list_keys()}
    assert by_id[rec1["kid"]]["status"] == "rotated"
    assert by_id[rec1["kid"]]["replaced_by"] == rec2["kid"]
    assert by_id[rec2["kid"]]["status"] == "active"

    # Backup & restore into clean directory with SHA-256 verification
    backup_file = tmp_path / "ks_backup.json"
    binfo = ks.export_backup(backup_file)
    ks2 = PQCKeyStore(tmp_path / "keystore_restored")
    with pytest.raises(ValueError, match="expected_sha256"):
        ks2.restore_backup(backup_file)
    with pytest.raises(ValueError, match="mismatch"):
        ks2.restore_backup(backup_file, expected_sha256="0" * 64)
    assert ks2.restore_backup(backup_file, expected_sha256=binfo["sha256"])["ok"] is True
    assert ks2.get_trust_anchor("primary") == pinned

    # Rotated signing key rejected by default (must pass allow_rotated=True explicitly)
    with pytest.raises(PermissionError, match="rotated"):
        ks.load_key(rec1["kid"], pw)
    assert isinstance(ks.load_key(rec1["kid"], pw, allow_rotated=True), HybridSigningKeyPair)

    # Revoke / compromise prevents loading AND is terminal (cannot downgrade or resurrect via backup!)
    ks.revoke_key(rec2["kid"], reason="simulated_compromise", compromised=True)
    with pytest.raises(PermissionError, match="compromised"):
        ks.load_key(rec2["kid"], pw)
    with pytest.raises(PermissionError, match="cannot downgrade"):
        ks.revoke_key(rec2["kid"], reason="downgrade_attempt", compromised=False)
    # Restoring older backup MUST NOT resurrect compromised key rec2!
    ks.restore_backup(backup_file, expected_sha256=binfo["sha256"])
    with pytest.raises(PermissionError, match="compromised"):
        ks.load_key(rec2["kid"], pw)

    # Duplicate trust-anchor pin requires replace=True
    with pytest.raises(FileExistsError):
        ks.pin_trust_anchor("primary", skp1.public_key())

    # Corrupted key file rejected by SHA-256 check
    rec3 = ks.generate_key(kind="kem", passphrase=pw)
    kf3 = tmp_path / "keystore" / "keys" / f"{rec3['kid']}.pkcs8.json"
    kf3.write_text(kf3.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ValueError, match="integrity"):
        ks.load_key(rec3["kid"], pw)

    # Migrate legacy v1 HybridKEMKeyPair to encrypted PKCS#8 X-Wing & verify non-resurrection
    legacy_kp = HybridKEMKeyPair.generate()
    mrec = ks.migrate_legacy_kem_keypair(legacy_kp, passphrase=pw)
    assert mrec["migrated_from"] == "x25519+ml-kem-768-v1"
    loaded_xw = ks.load_key(mrec["kid"], pw)
    assert isinstance(loaded_xw, XWingKeyPair)
    env = xwing_seal_envelope(legacy_kp.to_xwing_keypair().public_bytes(), b"migrated-data")
    assert loaded_xw.open_envelope(env) == b"migrated-data"
    ks.revoke_key(mrec["kid"], reason="migrated_key_compromised", compromised=True)
    with pytest.raises(PermissionError, match="compromised"):
        ks.migrate_legacy_kem_keypair(legacy_kp, passphrase=pw)

    # Zero passphrase/secret leakage in lifecycle events
    events_blob = json.dumps(events)
    assert pw not in events_blob
    assert "ENCRYPTED PRIVATE KEY" not in events_blob
    assert probe_pqc_capabilities()["xwing_draft_cfrg_kem"] is True
