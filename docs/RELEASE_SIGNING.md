# Release Signing & Key Management (P5)

AgentFirewall uses **asymmetric Ed25519 public-key signatures** for release manifest verification — never a shared HMAC secret embedded in clients.

> **Important distinction — Manifest Verification ≠ Executable Code Signing:**
> - **Ed25519 release manifest verification (`update-verify`) + `SHA256SUMS.txt`** prove a downloaded wheel/sdist/EXE matches the exact bytes hashed by the project's key/release page.
> - **Windows Authenticode code signing** embeds a CA-issued publisher certificate inside `agentfirewall.exe` for Windows SmartScreen/OS trust. Current `v2.0.0` `agentfirewall.exe` builds are **unsigned** (`NotSigned`). See [docs/v2/SIGNPATH_READINESS_PLAN.md](v2/SIGNPATH_READINESS_PLAN.md) for the free OSS signing path.

## Owner Setup (One-Time, Offline)
1. Install the optional signing dependency outside the repo:
   ```bash
   pip install "cryptography>=51.0.1"
   ```
2. Generate an offline Ed25519 keypair (never commit the private key):
   - Store the **private key** in an encrypted offline vault or protected CI secret (e.g., GitHub Environment secret with manual approval).
   - Commit only the **public key PEM** and its `key_id` for client verification.
3. Build the wheel (`uv build` or `python -m build`) and compute its SHA-256 digest.
4. Sign `canonical_manifest_bytes(manifest)` using the private Ed25519 key and publish the JSON manifest alongside the release over **HTTPS**.

## Client Verification
```bash
agentfirewall update-verify \
  --manifest release-manifest.json \
  --pubkey release-key-2026.pub.pem \
  --key-id release-key-2026 \
  --package agentfirewall-2.0.0-py3-none-any.whl
```

If verification fails (invalid signature, untrusted `key_id`, missing metadata, modified wheel SHA-256, non-HTTPS URL, or missing `cryptography`), installation **fails closed**.

## Rollback
```bash
agentfirewall update-rollback --home ~/.agentfirewall
```
Restores `install.json` and non-audit SQLite databases while **preserving** `config.env` secrets, custom `policy.yaml`, and newer `audit_engine.db` records.
