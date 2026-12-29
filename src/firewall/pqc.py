"""Standards-compatible Post-Quantum & Hybrid Cryptography (NIST FIPS 203, FIPS 204, IETF X-Wing).

Uses ONLY standard, audited primitives from `pyca/cryptography` (never custom crypto):
- **IETF CFRG X-Wing Hybrid KEM** (`draft-connolly-cfrg-xwing-kem`):
    - Public key (1216 B): `pk_M (1184 B) || pk_X (32 B)`
    - Ciphertext (1120 B): `ct_M (1088 B) || ct_X (32 B)`
    - Combiner: `SHA3-256(ss_M || ss_X || ct_X || pk_X || b"\\x5c\\x2e\\x2f\\x2f\\x5e\\x5c")`
    - Enveloped data uses `HKDF-SHA256` -> `AES-256-GCM` with fresh 96-bit CSPRNG nonce.
- **Standardized PKCS#8 (encrypted) & SPKI (PEM/DER)** key encoding for ML-KEM-768 & ML-DSA-65.
- **Hybrid Digital Signatures** (`ed25519+ml-dsa-65-fips204-ctx-v2` default + `ed25519+ml-dsa-65` v1 read):
    - v2 passes FIPS 204's native `context` parameter (<=255 B) directly to ML-DSA-65 sign/verify
      AND binds the domain-separated length-prefixed transcript to Ed25519.
    - BOTH classical and post-quantum signatures MUST verify (strictly fail-closed; zero downgrade).
- **Honest scope notes:**
    - `SLH-DSA` (FIPS 205) is NOT shipped in `cryptography 51.0.1` and is reported `False`.
    - Static KEM recipients resist Harvest-Now-Decrypt-Later (HNDL) against passive observers;
      they do not provide forward secrecy if a long-term static private key is later compromised.
    - Python immutable `bytes` cannot be guaranteed zeroized in memory after use.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
import struct
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem
except ImportError:  # pragma: no cover
    _mlkem = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except ImportError:  # pragma: no cover
    _mldsa = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.asymmetric import slhdsa as _slhdsa  # type: ignore[attr-defined]
except ImportError:
    _slhdsa = None

# Exact 6-byte IETF CFRG X-Wing label: \.//^\ (0x5c2e2f2f5e5c)
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
XWING_SCHEME = "xwing-mlkem768-x25519-sha3-256"
XWING_ENVELOPE_SCHEME = "xwing-mlkem768-x25519+aes-256-gcm"

_HYBRID_KEM_DOMAIN = b"AgentFirewall-Hybrid-KEM-X25519-MLKEM768-v1"
_HYBRID_SIG_DOMAIN_V1 = b"AgentFirewall-Hybrid-Sig-Ed25519-MLDSA65-v1"
_HYBRID_SIG_DOMAIN_V2 = b"AgentFirewall-Hybrid-Sig-Ed25519-MLDSA65-FIPS204-v2"

SCHEME_SIG_V1 = "ed25519+ml-dsa-65"
SCHEME_SIG_V2 = "ed25519+ml-dsa-65-fips204-ctx-v2"
ALLOWED_SIG_SCHEMES = frozenset({SCHEME_SIG_V1, SCHEME_SIG_V2})

_X25519_KEY_LEN = 32
_MLKEM768_PUB_LEN = 1184
_MLKEM768_CT_LEN = 1088
_XWING_PUB_LEN = _MLKEM768_PUB_LEN + _X25519_KEY_LEN  # 1216 B
_XWING_CT_LEN = _MLKEM768_CT_LEN + _X25519_KEY_LEN    # 1120 B
_AESGCM_NONCE_LEN = 12
_AESGCM_TAG_MIN_LEN = 16
_ED25519_PUB_LEN = 32
_ED25519_SIG_LEN = 64
_MLDSA65_PUB_LEN = 1952
_MLDSA65_SIG_LEN = 3309


def probe_pqc_capabilities() -> dict[str, Any]:
    """Honestly report runtime availability of NIST post-quantum algorithms & standards."""
    import cryptography

    has_mlkem = (
        _mlkem is not None
        and hasattr(_mlkem, "MLKEM768PrivateKey")
        and hasattr(_mlkem, "MLKEM768PublicKey")
    )
    has_mldsa = (
        _mldsa is not None
        and hasattr(_mldsa, "MLDSA65PrivateKey")
        and hasattr(_mldsa, "MLDSA65PublicKey")
    )
    has_slhdsa = _slhdsa is not None
    return {
        "cryptography_version": cryptography.__version__,
        "x25519": True,
        "ed25519": True,
        "ml_kem_768_fips_203": has_mlkem,
        "ml_dsa_65_fips_204": has_mldsa,
        "slh_dsa_fips_205": has_slhdsa,
        "xwing_draft_cfrg_kem": has_mlkem and hasattr(hashlib, "sha3_256"),
        "pkcs8_spki_serialization": has_mlkem and has_mldsa,
        "hybrid_kem_available": has_mlkem,
        "hybrid_sig_available": has_mldsa,
        "supported_sig_schemes": sorted(ALLOWED_SIG_SCHEMES),
        "default_sig_scheme": SCHEME_SIG_V2,
        "note": (
            "X-Wing hybrid KEM (SHA3-256 combiner), FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65 "
            "(with native context param), and encrypted PKCS#8/SPKI active via pyca/cryptography. "
            "SLH-DSA (FIPS 205) is unavailable in this cryptography build."
            if has_mlkem and has_mldsa and not has_slhdsa
            else "Inspect individual flags for active primitive support."
        ),
    }


def _require_mlkem() -> Any:
    if _mlkem is None or not hasattr(_mlkem, "MLKEM768PrivateKey"):
        raise RuntimeError("ML-KEM-768 (FIPS 203) is unavailable in installed cryptography version")
    return _mlkem


def _require_mldsa() -> Any:
    if _mldsa is None or not hasattr(_mldsa, "MLDSA65PrivateKey"):
        raise RuntimeError("ML-DSA-65 (FIPS 204) is unavailable in installed cryptography version")
    return _mldsa


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(val: Any, *, expected_len: int | None = None, min_len: int | None = None) -> bytes:
    if not isinstance(val, str):
        raise ValueError("Expected canonical base64 string")
    decoded = base64.b64decode(val.encode("ascii"), validate=True)
    if _b64e(decoded) != val:
        raise ValueError("Non-canonical base64 encoding rejected")
    if expected_len is not None and len(decoded) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(decoded)}")
    if min_len is not None and len(decoded) < min_len:
        raise ValueError(f"Expected at least {min_len} bytes, got {len(decoded)}")
    return decoded


# ---------------------------------------------------------------------------
# Standardized PKCS#8 (encrypted) & SPKI (PEM) Serialization Helpers
# ---------------------------------------------------------------------------

def export_private_pkcs8_pem(private_key: Any, passphrase: str | bytes) -> bytes:
    """Serialize any supported private key to password-encrypted PKCS#8 PEM."""
    pw = passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)
    if len(pw) < 12:
        raise ValueError("Passphrase must be at least 12 bytes for PKCS#8 encryption")
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(pw),
    )


def load_private_pkcs8_pem(pem_bytes: bytes, passphrase: str | bytes) -> Any:
    if not isinstance(pem_bytes, (bytes, bytearray)) or b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in pem_bytes:
        raise ValueError("Only password-encrypted PKCS#8 PEM private keys are accepted")
    pw = passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)
    if not pw:
        raise ValueError("Passphrase must not be empty")
    return serialization.load_pem_private_key(bytes(pem_bytes), password=pw)


def export_public_spki_pem(public_key: Any) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_spki_pem(pem_bytes: bytes) -> Any:
    return serialization.load_pem_public_key(pem_bytes)


# ---------------------------------------------------------------------------
# IETF CFRG X-Wing Hybrid KEM (draft-connolly-cfrg-xwing-kem)
# ---------------------------------------------------------------------------

def xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    """Exact IETF X-Wing SHA3-256 combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)."""
    if len(ss_m) != 32 or len(ss_x) != 32 or len(ct_x) != 32 or len(pk_x) != 32:
        raise ValueError("X-Wing combiner inputs must each be 32 bytes")
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encapsulate(recipient_pk: bytes) -> tuple[bytes, bytes]:
    """X-Wing Encap(pk) -> (shared_secret_32B, ciphertext_1120B).

    Wire layout:
      pk = pk_M (1184 B) || pk_X (32 B) = 1216 B
      ct = ct_M (1088 B) || ct_X (32 B) = 1120 B
    """
    if not isinstance(recipient_pk, (bytes, bytearray)) or len(recipient_pk) != _XWING_PUB_LEN:
        raise ValueError(f"X-Wing public key must be {_XWING_PUB_LEN} bytes")
    mlkem = _require_mlkem()
    pk_m_bytes = bytes(recipient_pk[:_MLKEM768_PUB_LEN])
    pk_x_bytes = bytes(recipient_pk[_MLKEM768_PUB_LEN:])
    pk_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk_m_bytes)
    pk_x = x25519.X25519PublicKey.from_public_bytes(pk_x_bytes)

    ss_m, ct_m = pk_m.encapsulate()
    ek_x = x25519.X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ss_x = ek_x.exchange(pk_x)
    ss = xwing_combiner(ss_m, ss_x, ct_x, pk_x_bytes)
    return ss, ct_m + ct_x


class XWingKeyPair:
    """IETF CFRG X-Wing (ML-KEM-768 + X25519 + SHA3-256) hybrid KEM keypair."""

    def __init__(self, mlkem_priv: Any, x25519_priv: x25519.X25519PrivateKey) -> None:
        mlkem = _require_mlkem()
        if not isinstance(mlkem_priv, mlkem.MLKEM768PrivateKey) or not isinstance(x25519_priv, x25519.X25519PrivateKey):
            raise TypeError("Expected MLKEM768PrivateKey and X25519PrivateKey")
        self._mlkem_priv = mlkem_priv
        self._x_priv = x25519_priv
        self._pk_m = mlkem_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self._pk_x = x25519_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @classmethod
    def generate(cls) -> "XWingKeyPair":
        mlkem = _require_mlkem()
        return cls(
            mlkem.MLKEM768PrivateKey.generate(),
            x25519.X25519PrivateKey.generate(),
        )

    def public_bytes(self) -> bytes:
        return self._pk_m + self._pk_x  # 1216 bytes (standard X-Wing pk)

    def key_id(self) -> str:
        return hashlib.sha256(XWING_LABEL + self.public_bytes()).hexdigest()[:16]

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) != _XWING_CT_LEN:
            raise ValueError(f"X-Wing ciphertext must be {_XWING_CT_LEN} bytes")
        ct_m = bytes(ciphertext[:_MLKEM768_CT_LEN])
        ct_x = bytes(ciphertext[_MLKEM768_CT_LEN:])
        ss_m = self._mlkem_priv.decapsulate(ct_m)
        ss_x = self._x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x))
        return xwing_combiner(ss_m, ss_x, ct_x, self._pk_x)

    def seal_envelope(self, plaintext: bytes, *, aad: bytes = b"") -> dict[str, str]:
        return xwing_seal_envelope(self.public_bytes(), plaintext, aad=aad)

    def open_envelope(self, envelope: Any, *, aad: bytes = b"") -> bytes:
        if not isinstance(envelope, dict) or envelope.get("scheme") != XWING_ENVELOPE_SCHEME:
            raise ValueError("Unsupported X-Wing envelope scheme")
        ct = _b64d(envelope["xwing_ct"], expected_len=_XWING_CT_LEN)
        nonce = _b64d(envelope["nonce"], expected_len=_AESGCM_NONCE_LEN)
        enc = _b64d(envelope["ciphertext"], min_len=_AESGCM_TAG_MIN_LEN)
        ss = self.decapsulate(ct)
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=hashlib.sha256(XWING_LABEL + ct).digest(),
            info=b"AgentFirewall-XWing-AES256GCM-v1",
        ).derive(ss)
        return AESGCM(key).decrypt(nonce, enc, aad or None)

    def export_encrypted_pkcs8(self, passphrase: str | bytes) -> dict[str, str]:
        return {
            "scheme": XWING_SCHEME,
            "kid": self.key_id(),
            "mlkem768_pkcs8_pem": export_private_pkcs8_pem(self._mlkem_priv, passphrase).decode("ascii"),
            "x25519_pkcs8_pem": export_private_pkcs8_pem(self._x_priv, passphrase).decode("ascii"),
            "mlkem768_spki_pem": export_public_spki_pem(self._mlkem_priv.public_key()).decode("ascii"),
            "x25519_spki_pem": export_public_spki_pem(self._x_priv.public_key()).decode("ascii"),
        }

    @classmethod
    def from_encrypted_pkcs8(cls, bundle: dict[str, Any], passphrase: str | bytes) -> "XWingKeyPair":
        if not isinstance(bundle, dict) or bundle.get("scheme") != XWING_SCHEME:
            raise ValueError("Invalid X-Wing PKCS#8 bundle")
        pq_priv = load_private_pkcs8_pem(str(bundle["mlkem768_pkcs8_pem"]).encode("ascii"), passphrase)
        x_priv = load_private_pkcs8_pem(str(bundle["x25519_pkcs8_pem"]).encode("ascii"), passphrase)
        kp = cls(pq_priv, x_priv)
        if bundle.get("kid") and bundle["kid"] != kp.key_id():
            raise ValueError("X-Wing bundle kid does not match decrypted private keys")
        if "mlkem768_spki_pem" in bundle:
            spki_m = load_public_spki_pem(str(bundle["mlkem768_spki_pem"]).encode("ascii")).public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if spki_m != kp._pk_m:
                raise ValueError("X-Wing ML-KEM-768 SPKI mismatch")
        if "x25519_spki_pem" in bundle:
            spki_x = load_public_spki_pem(str(bundle["x25519_spki_pem"]).encode("ascii")).public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if spki_x != kp._pk_x:
                raise ValueError("X-Wing X25519 SPKI mismatch")
        return kp


def xwing_seal_envelope(recipient_pk: bytes, plaintext: bytes, *, aad: bytes = b"") -> dict[str, str]:
    ss, ct = xwing_encapsulate(recipient_pk)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hashlib.sha256(XWING_LABEL + ct).digest(),
        info=b"AgentFirewall-XWing-AES256GCM-v1",
    ).derive(ss)
    nonce = os.urandom(_AESGCM_NONCE_LEN)
    enc = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return {
        "scheme": XWING_ENVELOPE_SCHEME,
        "kid": hashlib.sha256(XWING_LABEL + bytes(recipient_pk)).hexdigest()[:16],
        "xwing_ct": _b64e(ct),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(enc),
    }


# ---------------------------------------------------------------------------
# Legacy AgentFirewall-v1 Hybrid KEM (kept for migration / backwards read)
# ---------------------------------------------------------------------------

def _derive_hybrid_key(
    *,
    x25519_shared: bytes,
    mlkem_shared: bytes,
    transcript: bytes,
    length: int = 32,
) -> bytes:
    ikm = x25519_shared + mlkem_shared
    salt = hashlib.sha256(_HYBRID_KEM_DOMAIN + transcript).digest()
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=_HYBRID_KEM_DOMAIN,
    ).derive(ikm)


@dataclass(frozen=True)
class HybridKEMPublicKey:
    x25519_pub_bytes: bytes
    mlkem768_pub_bytes: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.x25519_pub_bytes, bytes) or len(self.x25519_pub_bytes) != _X25519_KEY_LEN:
            raise ValueError(f"x25519_pub_bytes must be {_X25519_KEY_LEN} bytes")
        if not isinstance(self.mlkem768_pub_bytes, bytes) or len(self.mlkem768_pub_bytes) != _MLKEM768_PUB_LEN:
            raise ValueError(f"mlkem768_pub_bytes must be {_MLKEM768_PUB_LEN} bytes")

    def key_id(self) -> str:
        return hashlib.sha256(
            _HYBRID_KEM_DOMAIN + self.x25519_pub_bytes + self.mlkem768_pub_bytes
        ).hexdigest()[:16]

    def to_xwing_public_bytes(self) -> bytes:
        return self.mlkem768_pub_bytes + self.x25519_pub_bytes

    def to_dict(self) -> dict[str, str]:
        return {
            "scheme": "x25519+ml-kem-768",
            "kid": self.key_id(),
            "x25519_pub": _b64e(self.x25519_pub_bytes),
            "mlkem768_pub": _b64e(self.mlkem768_pub_bytes),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "HybridKEMPublicKey":
        if not isinstance(data, dict) or data.get("scheme") != "x25519+ml-kem-768":
            raise ValueError("Unsupported hybrid KEM scheme")
        return cls(
            x25519_pub_bytes=_b64d(data["x25519_pub"], expected_len=_X25519_KEY_LEN),
            mlkem768_pub_bytes=_b64d(data["mlkem768_pub"], expected_len=_MLKEM768_PUB_LEN),
        )


class HybridKEMKeyPair:
    """Hybrid X25519 + ML-KEM-768 (FIPS 203) keypair (v1 envelope + X-Wing migration helper)."""

    def __init__(self, x_priv: x25519.X25519PrivateKey, pq_priv: Any) -> None:
        mlkem = _require_mlkem()
        if not isinstance(x_priv, x25519.X25519PrivateKey) or not isinstance(pq_priv, mlkem.MLKEM768PrivateKey):
            raise TypeError("Expected X25519PrivateKey and MLKEM768PrivateKey")
        self._x_priv = x_priv
        self._pq_priv = pq_priv
        self._pub_cache = HybridKEMPublicKey(
            x25519_pub_bytes=x_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            mlkem768_pub_bytes=pq_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
        )

    @classmethod
    def generate(cls) -> "HybridKEMKeyPair":
        mlkem = _require_mlkem()
        return cls(x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate())

    def to_xwing_keypair(self) -> XWingKeyPair:
        return XWingKeyPair(self._pq_priv, self._x_priv)

    def public_key(self) -> HybridKEMPublicKey:
        return self._pub_cache

    def open_envelope(self, envelope: Any, *, aad: bytes = b"") -> bytes:
        if not isinstance(envelope, dict) or envelope.get("scheme") != "x25519+ml-kem-768+aes-256-gcm":
            raise ValueError("Unsupported hybrid envelope scheme")
        eph_x_bytes = _b64d(envelope["eph_x25519_pub"], expected_len=_X25519_KEY_LEN)
        mlkem_ct = _b64d(envelope["mlkem768_ct"], expected_len=_MLKEM768_CT_LEN)
        nonce = _b64d(envelope["nonce"], expected_len=_AESGCM_NONCE_LEN)
        ciphertext = _b64d(envelope["ciphertext"], min_len=_AESGCM_TAG_MIN_LEN)

        x_shared = self._x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(eph_x_bytes))
        pq_shared = self._pq_priv.decapsulate(mlkem_ct)
        rec_pub = self._pub_cache
        transcript = rec_pub.x25519_pub_bytes + rec_pub.mlkem768_pub_bytes + eph_x_bytes + mlkem_ct
        sym_key = _derive_hybrid_key(
            x25519_shared=x_shared,
            mlkem_shared=pq_shared,
            transcript=transcript,
        )
        return AESGCM(sym_key).decrypt(nonce, ciphertext, aad or None)


def hybrid_seal(recipient: HybridKEMPublicKey, plaintext: bytes, *, aad: bytes = b"") -> dict[str, str]:
    """Encrypt plaintext to a recipient using v1 X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM."""
    mlkem = _require_mlkem()
    rec_x_pub = x25519.X25519PublicKey.from_public_bytes(recipient.x25519_pub_bytes)
    rec_pq_pub = mlkem.MLKEM768PublicKey.from_public_bytes(recipient.mlkem768_pub_bytes)

    eph_x_priv = x25519.X25519PrivateKey.generate()
    eph_x_pub_bytes = eph_x_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    x_shared = eph_x_priv.exchange(rec_x_pub)
    pq_shared, mlkem_ct = rec_pq_pub.encapsulate()

    transcript = recipient.x25519_pub_bytes + recipient.mlkem768_pub_bytes + eph_x_pub_bytes + mlkem_ct
    sym_key = _derive_hybrid_key(
        x25519_shared=x_shared,
        mlkem_shared=pq_shared,
        transcript=transcript,
    )
    nonce = os.urandom(_AESGCM_NONCE_LEN)
    ciphertext = AESGCM(sym_key).encrypt(nonce, plaintext, aad or None)
    return {
        "scheme": "x25519+ml-kem-768+aes-256-gcm",
        "kid": recipient.key_id(),
        "eph_x25519_pub": _b64e(eph_x_pub_bytes),
        "mlkem768_ct": _b64e(mlkem_ct),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }


# ---------------------------------------------------------------------------
# Hybrid Ed25519 + ML-DSA-65 (FIPS 204 native context + v1 compatibility)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HybridSigningPublicKey:
    ed25519_pub_bytes: bytes
    mldsa65_pub_bytes: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.ed25519_pub_bytes, bytes) or len(self.ed25519_pub_bytes) != _ED25519_PUB_LEN:
            raise ValueError(f"ed25519_pub_bytes must be {_ED25519_PUB_LEN} bytes")
        if not isinstance(self.mldsa65_pub_bytes, bytes) or len(self.mldsa65_pub_bytes) != _MLDSA65_PUB_LEN:
            raise ValueError(f"mldsa65_pub_bytes must be {_MLDSA65_PUB_LEN} bytes")

    def key_id(self) -> str:
        return hashlib.sha256(
            _HYBRID_SIG_DOMAIN_V1 + self.ed25519_pub_bytes + self.mldsa65_pub_bytes
        ).hexdigest()[:16]

    def to_spki_bundle(self) -> dict[str, str]:
        mldsa = _require_mldsa()
        ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519_pub_bytes)
        pq_pub = mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65_pub_bytes)
        return {
            "scheme": SCHEME_SIG_V2,
            "kid": self.key_id(),
            "ed25519_spki_pem": export_public_spki_pem(ed_pub).decode("ascii"),
            "mldsa65_spki_pem": export_public_spki_pem(pq_pub).decode("ascii"),
        }

    def to_dict(self, *, scheme: str = SCHEME_SIG_V2) -> dict[str, str]:
        return {
            "scheme": scheme if scheme in ALLOWED_SIG_SCHEMES else SCHEME_SIG_V2,
            "kid": self.key_id(),
            "ed25519_pub": _b64e(self.ed25519_pub_bytes),
            "mldsa65_pub": _b64e(self.mldsa65_pub_bytes),
        }

    @classmethod
    def from_spki_bundle(cls, data: Any) -> "HybridSigningPublicKey":
        if not isinstance(data, dict) or data.get("scheme") not in ALLOWED_SIG_SCHEMES:
            raise ValueError("Unsupported hybrid SPKI bundle scheme")
        ed_pub = load_public_spki_pem(str(data["ed25519_spki_pem"]).encode("ascii"))
        pq_pub = load_public_spki_pem(str(data["mldsa65_spki_pem"]).encode("ascii"))
        mldsa = _require_mldsa()
        if not isinstance(ed_pub, ed25519.Ed25519PublicKey) or not isinstance(pq_pub, mldsa.MLDSA65PublicKey):
            raise TypeError("SPKI bundle must contain Ed25519 and ML-DSA-65 public keys")
        return cls(
            ed25519_pub_bytes=ed_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
            mldsa65_pub_bytes=pq_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
        )

    @classmethod
    def from_dict(cls, data: Any) -> "HybridSigningPublicKey":
        if not isinstance(data, dict) or data.get("scheme") not in ALLOWED_SIG_SCHEMES:
            raise ValueError("Unsupported hybrid signature scheme")
        return cls(
            ed25519_pub_bytes=_b64d(data["ed25519_pub"], expected_len=_ED25519_PUB_LEN),
            mldsa65_pub_bytes=_b64d(data["mldsa65_pub"], expected_len=_MLDSA65_PUB_LEN),
        )


def _sig_transcript(message: bytes, context: bytes = b"", *, domain: bytes = _HYBRID_SIG_DOMAIN_V1) -> bytes:
    return (
        domain
        + struct.pack(">I", len(context))
        + context
        + struct.pack(">I", len(message))
        + message
    )


class HybridSigningKeyPair:
    """Hybrid Ed25519 + ML-DSA-65 (FIPS 204) signer; BOTH signatures must verify."""

    def __init__(self, ed_priv: ed25519.Ed25519PrivateKey, pq_priv: Any) -> None:
        mldsa = _require_mldsa()
        if not isinstance(ed_priv, ed25519.Ed25519PrivateKey) or not isinstance(pq_priv, mldsa.MLDSA65PrivateKey):
            raise TypeError("Expected Ed25519PrivateKey and MLDSA65PrivateKey")
        self._ed_priv = ed_priv
        self._pq_priv = pq_priv
        self._pub_cache = HybridSigningPublicKey(
            ed25519_pub_bytes=ed_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            mldsa65_pub_bytes=pq_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
        )

    @classmethod
    def generate(cls) -> "HybridSigningKeyPair":
        mldsa = _require_mldsa()
        return cls(ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    def public_key(self) -> HybridSigningPublicKey:
        return self._pub_cache

    def export_encrypted_pkcs8(self, passphrase: str | bytes) -> dict[str, str]:
        return {
            "scheme": SCHEME_SIG_V2,
            "kid": self._pub_cache.key_id(),
            "ed25519_pkcs8_pem": export_private_pkcs8_pem(self._ed_priv, passphrase).decode("ascii"),
            "mldsa65_pkcs8_pem": export_private_pkcs8_pem(self._pq_priv, passphrase).decode("ascii"),
            "ed25519_spki_pem": export_public_spki_pem(self._ed_priv.public_key()).decode("ascii"),
            "mldsa65_spki_pem": export_public_spki_pem(self._pq_priv.public_key()).decode("ascii"),
        }

    @classmethod
    def from_encrypted_pkcs8(cls, bundle: dict[str, Any], passphrase: str | bytes) -> "HybridSigningKeyPair":
        if not isinstance(bundle, dict) or bundle.get("scheme") not in ALLOWED_SIG_SCHEMES:
            raise ValueError("Invalid hybrid signing PKCS#8 bundle")
        ed_priv = load_private_pkcs8_pem(str(bundle["ed25519_pkcs8_pem"]).encode("ascii"), passphrase)
        pq_priv = load_private_pkcs8_pem(str(bundle["mldsa65_pkcs8_pem"]).encode("ascii"), passphrase)
        kp = cls(ed_priv, pq_priv)
        if bundle.get("kid") and bundle["kid"] != kp.public_key().key_id():
            raise ValueError("Hybrid signing bundle kid does not match decrypted private keys")
        if "ed25519_spki_pem" in bundle:
            spki_ed = load_public_spki_pem(str(bundle["ed25519_spki_pem"]).encode("ascii")).public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if spki_ed != kp.public_key().ed25519_pub_bytes:
                raise ValueError("Hybrid signing Ed25519 SPKI mismatch")
        if "mldsa65_spki_pem" in bundle:
            spki_pq = load_public_spki_pem(str(bundle["mldsa65_spki_pem"]).encode("ascii")).public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if spki_pq != kp.public_key().mldsa65_pub_bytes:
                raise ValueError("Hybrid signing ML-DSA-65 SPKI mismatch")
        return kp

    def sign(self, message: bytes, *, context: bytes = b"", scheme: str = SCHEME_SIG_V2) -> dict[str, str]:
        if scheme not in ALLOWED_SIG_SCHEMES:
            raise ValueError(f"Unsupported signing scheme: {scheme!r}")
        if scheme == SCHEME_SIG_V2:
            if len(context) > 255:
                raise ValueError("FIPS 204 ML-DSA context must be <= 255 bytes")
            transcript = _sig_transcript(message, context, domain=_HYBRID_SIG_DOMAIN_V2)
            ed_sig = self._ed_priv.sign(transcript)
            pq_sig = self._pq_priv.sign(message, context) if context else self._pq_priv.sign(message)
        else:
            transcript = _sig_transcript(message, context, domain=_HYBRID_SIG_DOMAIN_V1)
            ed_sig = self._ed_priv.sign(transcript)
            pq_sig = self._pq_priv.sign(transcript)
        return {
            "scheme": scheme,
            "kid": self._pub_cache.key_id(),
            "ed25519_sig": _b64e(ed_sig),
            "mldsa65_sig": _b64e(pq_sig),
        }


def negotiate_sig_scheme(
    peer_supported: list[str] | tuple[str, ...],
    *,
    allowed_schemes: frozenset[str] = ALLOWED_SIG_SCHEMES,
) -> str:
    """Safely negotiate strongest mutually supported hybrid signature scheme (never downgrades to classical-only)."""
    offered = {str(s) for s in peer_supported if isinstance(s, str)} & allowed_schemes
    if SCHEME_SIG_V2 in offered:
        return SCHEME_SIG_V2
    if SCHEME_SIG_V1 in offered:
        return SCHEME_SIG_V1
    raise ValueError("No mutually supported hybrid PQC signature scheme (classical-only downgrade refused)")


def hybrid_verify(
    public_key: HybridSigningPublicKey,
    message: bytes,
    signature: Any,
    *,
    context: bytes = b"",
    allowed_schemes: frozenset[str] = ALLOWED_SIG_SCHEMES,
) -> bool:
    """Verify hybrid Ed25519 + ML-DSA-65 signature. Fails closed if EITHER fails."""
    if not isinstance(signature, dict):
        return False
    scheme = signature.get("scheme")
    if scheme not in ALLOWED_SIG_SCHEMES or scheme not in allowed_schemes:
        return False
    try:
        mldsa = _require_mldsa()
        ed_sig = _b64d(signature["ed25519_sig"], expected_len=_ED25519_SIG_LEN)
        pq_sig = _b64d(signature["mldsa65_sig"], expected_len=_MLDSA65_SIG_LEN)
        ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(public_key.ed25519_pub_bytes)
        pq_pub = mldsa.MLDSA65PublicKey.from_public_bytes(public_key.mldsa65_pub_bytes)
        if scheme == SCHEME_SIG_V2:
            if len(context) > 255:
                return False
            transcript = _sig_transcript(message, context, domain=_HYBRID_SIG_DOMAIN_V2)
            ed_pub.verify(ed_sig, transcript)
            if context:
                pq_pub.verify(pq_sig, message, context)
            else:
                pq_pub.verify(pq_sig, message)
        else:
            transcript = _sig_transcript(message, context, domain=_HYBRID_SIG_DOMAIN_V1)
            ed_pub.verify(ed_sig, transcript)
            pq_pub.verify(pq_sig, transcript)
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError, RuntimeError, struct.error):
        return False


def sign_audit_checkpoint(
    signer: HybridSigningKeyPair,
    *,
    seq: int,
    head_hash: str,
    policy_sha256: str,
    scheme: str = SCHEME_SIG_V2,
) -> dict[str, Any]:
    """Create a hybrid classical+PQC signed checkpoint over an HMAC audit chain head."""
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ValueError("seq must be a non-negative integer")
    if not isinstance(head_hash, str) or not head_hash.strip():
        raise ValueError("head_hash must be a non-empty string")
    if not isinstance(policy_sha256, str) or not policy_sha256.strip():
        raise ValueError("policy_sha256 must be a non-empty string")
    payload = {
        "seq": seq,
        "head_hash": head_hash,
        "policy_sha256": policy_sha256,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "checkpoint": payload,
        "signature": signer.sign(canonical, context=b"audit-checkpoint", scheme=scheme),
        "public_key": signer.public_key().to_dict(scheme=scheme),
    }


def verify_audit_checkpoint(
    bundle: Any,
    *,
    expected_public_key: HybridSigningPublicKey,
    allowed_schemes: frozenset[str] = ALLOWED_SIG_SCHEMES,
) -> bool:
    """Verify a hybrid-signed audit checkpoint against a caller-pinned trust anchor."""
    try:
        if not isinstance(bundle, dict):
            return False
        payload = bundle["checkpoint"]
        if (
            not isinstance(payload, dict)
            or set(payload.keys()) != {"seq", "head_hash", "policy_sha256"}
            or isinstance(payload["seq"], bool)
            or not isinstance(payload["seq"], int)
            or payload["seq"] < 0
            or not isinstance(payload["head_hash"], str)
            or not payload["head_hash"].strip()
            or not isinstance(payload["policy_sha256"], str)
            or not payload["policy_sha256"].strip()
        ):
            return False
        if "public_key" in bundle:
            bundled_pub = HybridSigningPublicKey.from_dict(bundle["public_key"])
            if bundled_pub != expected_public_key:
                return False
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hybrid_verify(
            expected_public_key,
            canonical,
            bundle["signature"],
            context=b"audit-checkpoint",
            allowed_schemes=allowed_schemes,
        )
    except (KeyError, ValueError, TypeError, struct.error):
        return False
