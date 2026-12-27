# AgentFirewall — Agent-Managed Installation & Integration Guide

## Quick Start (Manual or Agent-Managed)
> **Honest boundary:** Installing or initializing AgentFirewall does **not** by itself protect an AI agent. Protection requires a running Security Engine (`agentfirewall engine`) and verified routing through `agentfirewall proxy-stdio` (or guarded SDK adapters).

### 1. Install
- **From repo (Windows / Linux / WSL2):**
  ```bash
  pip install -e .
  # optional extras: pip install -e ".[dashboard,signing]"
  ```
- **Windows fallback (if `agentfirewall` is not on `PATH`):** invoke `.venv\Scripts\python.exe -m proxy.cli` with `PYTHONPATH=src`.

### 2. Natural-Language Agent-Managed Workflow
When a user asks *"Install AgentFirewall and protect my AI agent"*, execute these steps in order:
1. **Detect environment:** OS (`windows_native` / `linux_native` / `linux_wsl2`), Python `3.11+`, CLI availability, and existing configs (`agentfirewall status`).
2. **Preview changes (read-only):** `agentfirewall discover` and `agentfirewall wrap --dry-run`.
3. **Request explicit user approval** before initializing secrets, installing plugins, or modifying any client configuration.
4. **Initialize & configure safely:**
   - `agentfirewall init` (creates `~/.agentfirewall/` with distinct CSPRNG secrets; never overwrites existing secrets without confirmation).
   - `agentfirewall wrap --yes` (creates a timestamped backup before wrapping stdio MCP servers; skips already-wrapped `proxy-stdio` and `launch_mcp_proxy.py` entries).
5. **Verify real enforcement:** Run `agentfirewall self-test --policy policies/default.yaml` (includes `device_privacy_guard_ok`), `agentfirewall doctor`, and confirm a live `ALLOW`, `ASK`, and `BLOCK` check against the running engine.
6. **Report honest coverage:** State which MCP servers are wrapped, note Device Privacy Guard defaults (`ASK`: screenshot/recording/streaming/camera/mic/accessibility; `BLOCK`: clipboard/keystroke/input monitoring/unknown), and disclose uncovered direct host/shell/HTTP paths.

### 3. Lifecycle Commands
| Command | Purpose |
| --- | --- |
| `agentfirewall status` | Engine health, environment, Device Privacy defaults, coverage, warnings |
| `agentfirewall doctor` | Config validation, audit chain integrity, offline self-tests, remediation |
| `agentfirewall repair` / `repair --yes` | Dry-run plan / backup & repair missing dirs, DBs, default policy, permissions (never overwrites secrets or user policy) |
| `agentfirewall upgrade` | Timestamped backup, non-destructive DB migration, validation, self-test |
| `agentfirewall wrap --rollback --backup <file>` | Restore original MCP client configuration byte-for-byte |
| `agentfirewall uninstall --confirm` | Removes runtime config while preserving `data/`, `backups/`, and `policy.yaml` unless `--purge-data` is passed |

### 4. Platform Integrations (Local Packages — Not Marketplace-Published)
| Platform | Package Path | Current Qualification | Notes |
| --- | --- | --- | --- |
| **Antigravity Pro** | `integrations/antigravity/` | Synced locally (**`"disabled": true`**), live hook→engine `7/7` passed; interactive UI turns **not yet tested** | Uses portable `scripts/launch_mcp_proxy.py`, `--url`, `AGENTFIREWALL_TOKEN`, authenticated `GET /health`. Hooks can fail open on host crash/timeout; `proxy-stdio` is authoritative. |
| **Cursor Free** | `integrations/cursor/` | Automated manifest/hook tests passed; Cursor desktop **not installed** on host | Uses `version: 1`, `failClosed: true`, `--url`, `AGENTFIREWALL_TOKEN`. |
| **Claude Code** | `integrations/claude-code/` | `claude plugin validate` passed (0 warnings, 512px PNG icon); interactive turns **deferred** (unauthenticated) | Uses `--url`, `AGENTFIREWALL_TOKEN`. |
| **Direct MCP** | `integrations/*/mcp-wrapper.example.json` | Verified via real `mcp 2.4.1`, `test_e2e_mcp_mvp.py`, `test_p2_mcp_tools_list.py` | Always route through `agentfirewall proxy-stdio`. |

### 5. Troubleshooting & Known Limitations
- **Engine health check returns `401`:** `GET /health` requires `Authorization: Bearer <AGENTFIREWALL_TOKEN>`.
- **macOS:** Explicitly deferred (not validated).
- **Direct host bypass:** Unrestricted processes calling OS capture APIs or unwrapped SDKs directly bypass AgentFirewall.
