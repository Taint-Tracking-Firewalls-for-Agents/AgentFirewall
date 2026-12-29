# AgentFirewall — Cryptographic Inventory & Post-Quantum Readiness

> **Honesty Statement:** AgentFirewall implements standards-compatible **classical + post-quantum hybrid cryptography** built exclusively on audited primitives in `pyca/cryptography` (`51.0.1` verified on Windows & Ubuntu 24.04/WSL2) — **zero custom cryptography**. `SLH-DSA` (FIPS 205) is **NOT** available in `cryptography 51.0.1` and is honestly reported `slh_dsa_fips_205: false`.

## 1. Implemented Cryptographic Primitives & Standards

| Component / File | Algorithm / Primitive | Standard / Draft | Purpose | Status |
|---|---|---|---|---|
| `src/firewall/pqc.py` | **X-Wing Hybrid KEM** (`ML-KEM-768 + X25519 + SHA3-256`) | **IETF CFRG draft** `draft-connolly-cfrg-xwing-kem` *(draft, not yet finalized RFC)* | Hybrid KEM envelopes (`HKDF-SHA256` → `AES-256-GCM`, 1216 B `pk`, 1120 B `ct`, label `0x5c2e2f2f5e5c`) | **Implemented & interop-verified** vs. Rust/PyO3 `pqcrypto 1.0.0` |
| `src/firewall/pqc.py` | **Ed25519 + ML-DSA-65 Hybrid Signatures v2** (`ed25519+ml-dsa-65-fips204-ctx-v2`) | **NIST FIPS 204** (native `context` param ≤255 B) + RFC 8032 | Fail-closed dual signatures & audit checkpoints (BOTH classical and PQ signatures must verify; caller-pinned `expected_public_key`) | **Implemented & bidirectional interop-verified** vs. `pqcrypto 1.0.0` |
| `src/firewall/pqc.py` | **Encrypted PKCS#8 PEM & SPKI PEM** | RFC 5958 / RFC 5280 (`BestAvailableEncryption`, ≥12 B passphrase) | Standardized key serialization with `kid` & SPKI cross-checks | **Implemented & verified** |
| `src/firewall/pqc_keystore.py` | **Encrypted PQC Keystore** | Atomic `0o600` writes, symlink/junction checks, `sort_keys=True` JSON | Generate, load, rotate, revoke (terminal `compromised`), trust-anchor pinning, SHA-256 backup/restore (non-resurrecting), legacy KEM migration | **Implemented & independently audited** (Rounds 1 & 2) |
| `src/firewall/pqc.py` | **SLH-DSA** | **NIST FIPS 205** | Stateless hash-based backup signature | **Unavailable** in `cryptography 51.0.1` (`slh_dsa_fips_205: false`) |
| `src/firewall/audit.py` | **HMAC-SHA256** + **SHA-256** chain | FIPS 198-1 / FIPS 180-4 | Tamper-evident SQLite audit log & secret-redaction digests | **Implemented & verified** |
| `src/firewall/approvals.py` | **SHA-256** + `secrets.token_urlsafe(24)` | 192-bit CSPRNG | Canonical `args_sha256` / `policy_sha256` binding & single-use nonces | **Implemented & verified** |
| `src/proxy/http_mcp.py`, `src/firewall/intel_feeds.py` | **HTTPS / TLS 1.2–1.3** | System OpenSSL | Outbound feeds & remote MCP with DNS IP pinning preserving SNI/Host | **Implemented & verified** |

## 2. Explicit Limitations & Downgrade Resistance
- **Draft specification disclosure:** X-Wing is labeled as `draft-connolly-cfrg-xwing-kem`, **not** a finalized RFC.
- **No silent downgrade:** `negotiate_sig_scheme()` rejects disallowed/unknown algorithms; `hybrid_verify()` requires BOTH Ed25519 and ML-DSA-65; legacy v1 (`ed25519+ml-dsa-65`) read compatibility is explicit and controlled via `allowed_schemes`.
- **Static recipient keys:** Protect against passive Harvest-Now-Decrypt-Later (HNDL) observers, not against future compromise of long-term static private keys (rotate regularly via `PQCKeyStore.rotate_key()`).
- **Python memory model:** Immutable Python `bytes` cannot be guaranteed zeroized after use.
- **Keystore metadata:** OS-ACL bound unless an external trust anchor is pinned via `pin_trust_anchor()`.
- **No weak crypto:** Zero MD5, SHA-1, RC4, or non-CSPRNG `random` in security-critical paths.
