# AgentFirewall v1.0.0 — Deployment & Live Verification Runbook

## Coverage Tiers (Honest Boundary)

- **Authoritative (fail-closed):** MCP tool calls routed through `agentfirewall proxy-stdio` / `MCPReverseProxy` and `/v1/guard/evaluate`.
- **Best-effort:** Native host hooks (e.g., Antigravity `PreToolUse`). Subject to host enablement, OS launch success, and `10s` host timeout (`pre_tool_guard.py` clamps internal timeouts to `[0.2s, 6.0s]`, defaults `3s` / `2s`).
- **Not supported in v1.0.0:** Direct unproxied OS applications, arbitrary subprocesses outside hooks/proxy, kernel-level capture, and macOS.

## Included Release Evidence

- Python CycloneDX 1.5 SBOM: `docs/release/SBOM_python_cyclonedx.json` (`29` runtime packages, `0` CVEs via `pip-audit`)
- Dashboard CycloneDX 1.5 SBOM: `docs/release/SBOM_dashboard_cyclonedx.json` (`160` packages, `0` vulnerabilities via `npm audit`)
- Third-party notices: `THIRD_PARTY_NOTICES.md`
- License: `LICENSE` (`MIT`, SPDX `License-Expression: MIT` in wheel metadata)
- Windows & Linux/WSL2 installer guide: `docs/WINDOWS_AND_LINUX_INSTALL.md`

## Controlled Live Antigravity Verification Procedure (Owner-Gated)

Run only when you explicitly approve modifying the live plugin and restarting the engine:

1. **Preview script sync (dry-run):**
   ```powershell
   .\.venv\Scripts\python.exe -m proxy.cli integrations --repair-scripts --home "$env:USERPROFILE\.agentfirewall"
   ```
2. **Apply script sync with verified backup:**
   ```powershell
   .\.venv\Scripts\python.exe -m proxy.cli integrations --repair-scripts --home "$env:USERPROFILE\.agentfirewall" --yes
   ```
3. **Preview and pin verified interpreter in `hooks.json`:**
   ```powershell
   .\.venv\Scripts\python.exe -m proxy.cli integrations --configure-hooks --home "$env:USERPROFILE\.agentfirewall"
   .\.venv\Scripts\python.exe -m proxy.cli integrations --configure-hooks --home "$env:USERPROFILE\.agentfirewall" --yes
   ```
4. **Controlled engine restart to v1.0.0 code:**
   - Stop the existing engine process cleanly.
   - Start with explicit paths (or after backed-up migration of repo-root legacy DBs into `%USERPROFILE%\.agentfirewall\data\`).
   - Verify unauthenticated `GET http://127.0.0.1:8080/health` returns `401`, and authenticated `/health` returns `200 ok` with `audit_integrity: "hmac-sha256"`.
5. **Enable plugin in Antigravity UI** and run read-only smoke test:
   - Approved workspace `read_file` → `ALLOW`.
   - Sensitive file (`config.env` / `.env`) → `BLOCK` before execution.
   - Outside-workspace system path → `BLOCK` before execution.
   - Confirm audit entries persisted and HMAC chain verifies.

> **Note (unsigned Windows binary):** No Authenticode signing certificate is configured in this release environment; `agentfirewall.exe` is distributed unsigned with SHA-256 checksums (`SHA256SUMS.txt`). Users should verify the SHA-256 hash before running the binary.

## Rollback Procedure

1. Disable the AgentFirewall plugin in Antigravity UI.
2. Restore the timestamped `pre_tool_guard.py` / `launch_mcp_proxy.py` and `hooks.json` backups from `%USERPROFILE%\.agentfirewall\backups\antigravity-scripts-*\` and `antigravity-hooks-*\`.
3. If needed, restore `plugin.json` from `%USERPROFILE%\.gemini\config\afw-plugin-backups\`.
4. Existing user data, `policy.yaml`, and audit databases are never deleted during normal rollback or uninstall.
