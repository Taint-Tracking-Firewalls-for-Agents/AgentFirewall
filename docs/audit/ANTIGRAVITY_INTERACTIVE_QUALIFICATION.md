# AgentFirewall — Antigravity Interactive Qualification Report

**Date:** 2026-12-25  
**Target Plugin:** `C:\Users\mohan\.gemini\config\plugins\agentfirewall\`  
**Result:** **ISOLATED HOOK→ENGINE PASS · INTERACTIVE DESKTOP UI TEST STOPPED SAFELY (NOT PERFORMED)**

---

## 1. Why the Global Plugin Was Not Enabled (Safety Stop)
Before enabling the plugin, host environment checks returned:
- `ENV_AGENTFIREWALL_TOKEN_SET=False`
- `ENV_AGENTFIREWALL_ENGINE_URL_SET=False`
- `ENV_AGENTFIREWALL_PYTHON_SET=False`
- `AFW_CLI_ON_PATH=False`

In addition, Antigravity requires plugin enablement through the UI (`customization://agentfirewall`) rather than editing `config.json` or calling restricted mutation RPCs. Enabling the plugin without `AGENTFIREWALL_TOKEN` present in the running Antigravity host process would cause `PreInvocation` and `PreToolUse` to return `{"decision": "deny"}` on every tool call (locking out normal work). Per the safety rule *"If isolation cannot be guaranteed, stop and report the issue"*, the global plugin was **left strictly at `"disabled": true`**.

---

## 2. Original Configuration Backup & Integrity Evidence
- **Backup path:** `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-interactive-20261225T212446Z`
- **Original `plugin.json` state:** `ORIGINAL_DISABLED=True`, `ORIGINAL_HAS_BOM=False`
- **Backup SHA-256 verification:** `BACKUP_SHA256_CHECKED=11 MISMATCHES=0`
- **Restoration:** No global plugin file was modified; original configuration remains byte-for-byte identical and `"disabled": true`.
- **Safe to remove later (optional):** `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-interactive-20261225T212446Z` if you no longer want the timestamped backup.

---

## 3. Isolated Live-Engine + Installed Global Hook Test Evidence
Executed the **actual installed global plugin script** (`%USERPROFILE%\.gemini\config\plugins\agentfirewall\scripts\pre_tool_guard.py`) against a real isolated `proxy.cli engine` process (`127.0.0.1:18093`, fresh CSPRNG tokens never printed, temporary SQLite DBs deleted on exit):

| Scenario | Observed Result |
| --- | --- |
| `PreInvocation` (`GET /health`, valid Bearer token) | **`allow`** |
| `PreInvocation` (`GET /health`, invalid token → HTTP `401`) | **`deny`** |
| `PreInvocation` (`GET /health`, missing token) | **`deny`** |
| `PreToolUse` — registered `search_notes` (**`ALLOW`**) | **`allow`** |
| `PreToolUse` — Device Privacy `take_screenshot` (**`ASK`**) | **`deny`** *(explicit approval required via engine)* |
| `PreToolUse` — Device Privacy `read_clipboard` (**`BLOCK`**) | **`deny`** |
| `PreToolUse` — clean `write_file` (untainted session) | **`allow`** |
| Engine audit feed (`GET /v1/audit`, admin token) | **`200 OK` · `COUNT=4` · `AUDIT_INTEGRITY=hmac-sha256`** |
| Clipboard secret leak check (`DO_NOT_LOG_SECRET`) | **`CLIPBOARD_SECRET_LEAKED=False`** |
| Runtime token leak check | **`RUNTIME_TOKEN_LEAKED=False`** |
| Engine stopped → `PreInvocation` | **`deny`** *(fail-closed)* |
| Engine stopped → `PreToolUse` | **`deny`** *(fail-closed)* |
| Cleanup (engine terminated, temp dir removed) | **`CLEANUP=OK`** |

---

## 4. Untested Scenarios & Limitations
- **Interactive Antigravity desktop UI model turns:** **NOT PERFORMED** (stopped safely because the running Antigravity host process does not have `AGENTFIREWALL_TOKEN`, `AGENTFIREWALL_ENGINE_URL`, or `agentfirewall` on its `PATH`, and plugin toggling is UI-only).
- **Interactive approval grant issuance/rejection inside UI:** Not run in the desktop UI (previously verified in `test_device_privacy_guard.py`, `test_e2e_mcp_mvp.py`, and `test_p2_mcp_tools_list.py`).
- **Host-level hook caveat:** Antigravity hooks fail open on host crash or timeout; wrapped `agentfirewall proxy-stdio` MCP routing remains the authoritative boundary.

## 5. How to Run the Interactive UI Test Safely When Ready
1. Install `agentfirewall` on `PATH` (or set `AGENTFIREWALL_PYTHON` to `.venv\Scripts\python.exe`).
2. Start an isolated local engine with temporary DBs and export `AGENTFIREWALL_ENGINE_URL=http://127.0.0.1:18093` and `AGENTFIREWALL_TOKEN=<session-token>` **in the shell that launches Antigravity** (avoid persisting test tokens globally).
3. Toggle [AgentFirewall](customization://agentfirewall) on, run one harmless `ALLOW`, one `ASK` (`take_screenshot`), and one `BLOCK` (`read_clipboard`) prompt, inspect `GET /v1/audit`, then toggle it right back **off** and stop the test engine.

## 6. Restrictions Confirmation
- Global plugin remains **`"disabled": true`** (confirmed intact).
- Unrelated plugins and user settings untouched.
- No Git staging, commits, pushes, tags, publishing, deployment, signing-key generation, or data deletion performed.
