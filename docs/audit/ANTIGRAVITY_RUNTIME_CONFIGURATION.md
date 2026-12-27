# AgentFirewall — Antigravity Runtime Configuration Report

**Date:** 2026-12-25  
**Target Plugin:** `C:\Users\mohan\.gemini\config\plugins\agentfirewall\`  
**Global Plugin State:** **`"disabled": true`** (`HAS_BOM=False`)

---

## 1. Synchronization & Backup Evidence
- **Backup created:** `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-sync-20261225T215700Z`
- **Synced files (SHA-256 verified):**
  - `scripts\launch_mcp_proxy.py` — `MATCH=True`
  - `scripts\pre_tool_guard.py` — `MATCH=True`
- **Preserved unchanged:** `plugin.json` (`"disabled": true`, UTF-8 without BOM), `hooks.json`, `mcp_config.json`, `rules/`, `skills/`, `assets/`, `README.md`, and all previous backups.

## 2. Installed Global Launcher Verification
Tested the **actual installed global script** (`%USERPROFILE%\.gemini\config\plugins\agentfirewall\scripts\launch_mcp_proxy.py`) from `$env:TEMP` with `AGENTFIREWALL_REPO_ROOT` and `AGENTFIREWALL_PYTHON` set:
- `INSTALLED_LAUNCHER_EXE=C:\Users\mohan\.gemini\antigravity\scratch\Taint-Tracking-Firewalls-for-Agents\.venv\Scripts\python.exe`
- `INSTALLED_LAUNCHER_HAS_PYTHONPATH=True`
- `INSTALLED_LAUNCHER_USES_URL=True`

## 3. Live Local Engine Qualification (`http://127.0.0.1:8080`)
Tested the **actual installed global launcher & hook** against the owner's live running engine (`~/.agentfirewall/config.env` present, zero secret values printed):
- `BACKUP_MCP_CONFIG`: `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-mcp-qual-20261225T220140Z\mcp_config.json`
- `GET /health`: valid token → **`200 ok`** (`audit_integrity: hmac-sha256`, `registered_tools: 0`); bad token → **`401`**; missing token → **`401`**
- Installed launcher from `$env:TEMP`: `LAUNCHER_EXE_OK=True`, `HAS_PYTHONPATH=True`, `USES_URL=True`
- Installed `pre_tool_guard.py` against live engine:
  - `PreInvocation` valid token → **`allow`** | bad token → **`deny`** | missing token → **`deny`**
  - `PreToolUse` `take_screenshot` → **`deny`** | `read_clipboard` → **`deny`**
  - Unreachable engine (`127.0.0.1:19999`) → **`deny`** (fail-closed)
- **Live security bug caught & fixed:** When `read_clipboard` was evaluated as an **unregistered** tool (`REG_TOOLS=0`), `PolicyEvaluator.evaluate_mcp()` recorded the unredacted `call` before `DevicePrivacyGuard` ran (`CLIP_LEAKED=True`). Fixed in [evaluator.py](../../src/firewall/evaluator.py) to apply `sanitize_device_audit_args()` on the unregistered-tool audit path too, with regression test `test_unregistered_device_tool_redacts_clipboard_in_audit` (**PASS**). `TOKEN_LEAKED=False`.
- **Owner note:** Restart the running local engine once so it picks up the `evaluator.py` audit-redaction fix, and register any tools you want allowed on `http://127.0.0.1:8080`.

## 5. Secure Runtime Credential Auto-Loader (Zero Secret Duplication)
Updated both `scripts/pre_tool_guard.py` and `scripts/launch_mcp_proxy.py` to securely read `AGENTFIREWALL_TOKEN` (and `AGENTFIREWALL_HOST`/`AGENTFIREWALL_PORT`) directly from `%USERPROFILE%\.agentfirewall\config.env` at runtime when not set in `os.environ` — **without** duplicating secrets into `mcp_config.json`, `hooks.json`, or global Windows environment variables. Explicit `os.environ` values still take precedence.

- **Backup:** `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-autoload-20261225T220400Z`
- **SHA-256 sync:** `scripts\launch_mcp_proxy.py` (`MATCH=True`), `scripts\pre_tool_guard.py` (`MATCH=True`)
- **Zero-env-var live verification against `http://127.0.0.1:8080` (`PLUGIN_DISABLED=True`):**
  - `ZERO_ENV_PREINV=allow`
  - `ZERO_ENV_SCREENSHOT=deny`
  - `ZERO_ENV_CLIPBOARD=deny`
  - `BAD_TOKEN_PREINV=deny`
  - `MISSING_CFG_PREINV=deny`
  - `ENGINE_DOWN_PREINV=deny`

## 6. MCP Startup & Live `PreToolUse` Payload Fixes (Verified Live)
Three concrete root causes were identified and fixed:
1. **Global plugin repo discovery (`integrations/antigravity/scripts/launch_mcp_proxy.py`):** When Antigravity ran the installed global copy under `%USERPROFILE%\.gemini\config\plugins\agentfirewall\`, `here.parents[3]` was `%USERPROFILE%\.gemini` instead of the repository root, causing `AgentFirewall launcher fail-closed: AgentFirewall CLI not found`. Updated `launch_mcp_proxy.py` to load non-secret `AGENTFIREWALL_REPO_ROOT` / `AGENTFIREWALL_PYTHON` (plus `AGENTFIREWALL_ENGINE_URL` / `AGENTFIREWALL_HOST` / `AGENTFIREWALL_PORT` and token) from `~/.agentfirewall/config.env` before calling `resolve_proxy_command_with_env()`. Added the two non-secret pointers to `%USERPROFILE%\.agentfirewall\config.env` (backup: `pre-camel-and-cfg-20261225T221047Z\config.env.bak`). No developer path is hardcoded in the repository.
2. **Windows `npx` resolution (`src/proxy/mcp_proxy.py`):** Once `proxy.cli` launched, `SubprocessStdioMCPTransport` raised `FileNotFoundError: [WinError 2]` spawning `npx` with `shell=False` on Windows because `npx` is a `.CMD` shim. Resolved `command[0]` via `shutil.which(..., path=iso_env.get("PATH"))` while preserving `shell=False` and `build_isolated_subprocess_env()`.
3. **Antigravity camelCase `PreToolUse` payload (`integrations/antigravity/scripts/pre_tool_guard.py`):** Live Antigravity sends `{"conversationId": ..., "toolCall": {"id": ..., "name": ..., "args": {...}}}`. Updated `_evaluate_tool()` to parse `toolCall.name`, `toolCall.args`, `toolCall.id`, and `conversationId` first (retaining fallbacks and strict fail-closed denial if `tool_name` is missing).

### Verification Evidence
- **Regression tests:** `pytest tests/test_native_plugins.py -v` → **`11 passed in 17.53s`** (includes new tests `test_antigravity_hook_parses_camelcase_toolcall_payload` and `test_antigravity_launcher_loads_repo_root_and_python_from_config_env`).
- **Global plugin sync backup:** `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-camel-and-cfg-20261225T221047Z`
  - `launch_mcp_proxy.py` — `MATCH=True` (`SHA256=ACB7C277468A78A7F546ACE4D2E034B51A2E9872502F8EE11B136393CFDCE75B`)
  - `pre_tool_guard.py` — `MATCH=True` (`SHA256=E982B5E0011B6644C88F13CEA8CBBD11382F2C8A8AF4C229E524CCF97F767F61`)
  - `plugin.json` preserved: `PLUGIN_DISABLED=True`, `HAS_BOM=False`.
- **Live installed MCP server probe** (exact `mcp_config.json` command/args, `cwd=%USERPROFILE%\.gemini\config\plugins\agentfirewall`, zero `AGENTFIREWALL_*` env vars, live engine `http://127.0.0.1:8080`):
  - `MCP_INIT_OK=True`
  - `MCP_SERVER_INFO={"name": "secure-filesystem-server", "version": "2.5.0"}`
  - `MCP_TOOLS_COUNT=0` (expected fail-closed default-deny with no tools registered for `antigravity-fs` yet).
- **Live installed `PreToolUse` camelCase hook probe:**
  - `HOOK_RC=0`
  - `HOOK_OUT={"decision": "deny", "reason": "AgentFirewall engine rejected evaluation (HTTP 404); failing closed."}` (parsed `toolCall.name` cleanly; no longer reports `missing tool_name`).

## 7. Blocker Closure & End-to-End Enforcement Verification (2026-12-25)

### Root Causes Fixed
1. **Hook HTTP 404 (`integrations/antigravity/scripts/pre_tool_guard.py`):**
   - Route trace: `POST /v1/guard/evaluate` (`evaluate_single` in `src/proxy/server.py`) requires `Authorization: Bearer <AGENTFIREWALL_TOKEN>` and returns HTTP 404 whenever `req.session_id` is not an engine-created session (`sessions.get_authorized()`).
   - `pre_tool_guard.py` previously mapped Antigravity's host UI `conversationId` directly into `req_body["session_id"]`, causing HTTP 404.
   - **Fix:** Stop sending host `conversationId` as `session_id` (only attach `session_id` when explicitly supplied via `event["session_id"]` or `AGENTFIREWALL_SESSION_ID`). When stateless (no server session), send a conservative `segments=[{"text": "antigravity_hook_stateless", "label": "untrusted", "source": "antigravity_hook"}]` so unknown provenance never silently bypasses `tainted: block`/`ask` policy rules.
   - No permissive fallback route was added; explicit unknown `session_id` still returns HTTP 404.
2. **MCP `tools/list` stale snapshot & fail-safe taint (`src/proxy/mcp_proxy.py`):**
   - `MCPReverseProxy.handle_message("tools/list")` previously filtered only against the startup snapshot of `registered_tools`, missing tools registered after `proxy-stdio` started.
   - **Fix:** Added `_refresh_registered_tools_from_engine()` on `tools/list` to refresh `self.registered_tools` from `GET /v1/tools?server_id=<server_id>` (failing closed with `-32001` when unavailable). Preserves default-deny and never auto-registers/auto-grants discovered tools. Intentionally leaves `_registered_output_labels` defaulting to `"untrusted"` so external MCP outputs always taint the session conservatively (preventing a real regression caught by `test_proxy_stdio_tools_list_filters_by_server_and_preserves_enforcement`).
3. **MCP `notifications/initialized` error frame (`src/proxy/cli.py`):**
   - In `proxy-stdio`, `notifications/initialized` (no JSON-RPC `id`) previously triggered `-32601 Method denied by MCP proxy: notifications/initialized`, desynchronizing strict MCP clients waiting on `tools/list` (`id: 2`).
   - **Fix:** Skip emitting a response frame for JSON-RPC 2.0 notifications (`msg.get("id") is None` and `method.startswith("notifications/")`).

### Verification Results
- **Full Python Suite (`AGENTFIREWALL_RUN_LIVE_INTEL=1 .\.venv\Scripts\python.exe -m pytest -rs`, outside sandbox):**
  - **`264 passed in 84.69s (0:01:24)` — `0 failed`, `0 skipped`**
- **All 7 Previously Skipped Tests Identified & Executed (Zero Skips Remaining):**
  - All 7 were gated solely by `pytest.mark.skipif(os.environ.get("AGENTFIREWALL_RUN_LIVE_INTEL") != "1")` in `tests/test_live_intel_validation.py` (opt-in live HTTPS fetch tests):
    1. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[nvd]` — **PASSED**
    2. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[osv]` — **PASSED**
    3. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[cisa_kev]` — **PASSED**
    4. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[cwe]` — **PASSED**
    5. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[mitre_attack]` — **PASSED**
    6. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[mitre_atlas]` — **PASSED**
    7. `tests/test_live_intel_validation.py::test_live_intel_source_bounded_fetch[owasp_genai]` — **PASSED**
  - No other `skipif` or `pytest.skip` markers exist in `tests/*.py`.
- **Sandbox ACL Failures Fixed Hermetically (4/4 Resolved):**
  - Isolated `AGENTFIREWALL_HOME` via `--home <tmp_path>` in `tests/test_final_integration_pass.py` (1 call) and `tests/test_p2_mcp_tools_list.py` (3 calls) so tests never read `~/.agentfirewall/config.env`. Production file permissions and real credentials remain untouched.
- **Dashboard Checks (`dashboard/`):**
  - TypeScript (`npx tsc --noEmit`): **exit `0`**
  - Vitest (`npx vitest run`): **`17 passed (17)`**
  - Production build (`npm run build`, Next.js `16.5.3` Turbopack): **`15/15` static pages generated**
- **Global Plugin Sync (backup `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-no-conv-sid-20261225T222116Z`):**
  - `launch_mcp_proxy.py`: `MATCH=True` (`SHA256=ACB7C277468A78A7F546ACE4D2E034B51A2E9872502F8EE11B136393CFDCE75B`)
  - `pre_tool_guard.py`: `MATCH=True` (`SHA256=DEF1860C8335A0FF28661D4CCDA0B90984D2F849B955265A7C497F0A0E0EF08E`)
  - `plugin.json`: `PLUGIN_DISABLED=True`, `HAS_BOM=False`.
- **Live Verification Against Installed Global Config (`cwd=%USERPROFILE%\.gemini\config\plugins\agentfirewall`):**
  - Against `http://127.0.0.1:8080` (engine currently stopped): `MCP_INIT_OK=False`, `MCP_TOOLS_COUNT=0`, all hook calls (`read_file`, `take_screenshot`, `read_clipboard`, engine-down) returned `decision: "deny"` (fail-closed).
  - Against isolated ephemeral Security Engine (with ONLY `read_file` registered for `antigravity-fs`):
    - `EPHEMERAL_MCP_INIT_OK=True` (`{"name": "secure-filesystem-server", "version": "2.5.0"}`)
    - `EPHEMERAL_MCP_LIST_ID=2`
    - `EPHEMERAL_MCP_TOOLS=["read_file"]` (17 unregistered upstream tools hidden and denied)
    - `HOOK_ALLOW_READ_FILE`: `allow` (`read_file is permitted for tainted context`)
    - `HOOK_ASK_SCREENSHOT`: `deny` (unregistered default-deny; `ASK` with approval guidance verified when registered in integration test)
    - `HOOK_BLOCK_CLIPBOARD`: `deny` (`CLIP_SECRET_LEAKED=False`)
    - `HOOK_BLOCK_SEND_EMAIL`: `deny`
    - `HOOK_DOWN_FAIL_CLOSED`: `deny` (`unreachable`)
    - `AUDIT_HMAC_OK=True`, `TOKEN_LEAKED=False`.

## 8. Remaining Owner Action & Limitations
1. Start (or restart) your local Security Engine at `http://127.0.0.1:8080` so it picks up the latest `src/proxy/cli.py`, `src/proxy/mcp_proxy.py`, and `src/firewall/evaluator.py` changes.
2. Register the specific MCP tools you want exposed for `antigravity-fs` via `POST /v1/tools/register` (admin token); unregistered tools remain default-denied and hidden from `tools/list`.
3. Only after the engine is running and tools are registered, toggle [AgentFirewall](customization://agentfirewall) on for interactive Antigravity UI testing (then toggle it back off afterward).
4. Note: Antigravity plugin hooks themselves can fail open on OS-level timeouts or crashes; wrapped MCP execution through `agentfirewall proxy-stdio` remains the authoritative fail-closed boundary.

## 9. `call_mcp_tool` Meta-Tool Unwrapping (Repository Fix — Global Plugin Not Modified)
Live Antigravity routes lazy MCP tool calls through the host meta-tool `call_mcp_tool` with `args.ServerName`, `args.ToolName`, and `args.Arguments`. Previously, `pre_tool_guard.py` evaluated these as `antigravity:call_mcp_tool`, causing default-deny blocking before requests reached `agentfirewall-protected-fs`.

- **Behavior in `integrations/antigravity/scripts/pre_tool_guard.py`:**
  - When `tool_name == "call_mcp_tool"`, `_unwrap_call_mcp_tool()` validates `ServerName` and `ToolName` against `^[A-Za-z0-9._-]{1,128}$` and requires `Arguments` to be a JSON object (or `None`). Missing, malformed, or unsafe values fail closed (`deny`).
  - Strips spoofable proxy-only keys (`_proxy_credential`, `_task_id`) from `Arguments` while preserving `_approval_nonce` for single-use approval retries.
  - Explicitly maps only AgentFirewall's own plugin server IDs (`agentfirewall_agentfirewall-protected-fs` and `agentfirewall-protected-fs` → `antigravity-fs`). All other `ServerName` values are evaluated verbatim so third-party servers cannot spoof `antigravity-fs`.
  - Never auto-registers tools or grants permissions; unregistered target tools remain `BLOCK` (default-deny).
  - Non-`call_mcp_tool` Antigravity tool handling is unchanged.
- **Limitations:**
  - Only the repository copy was updated; the installed global plugin under `%USERPROFILE%\.gemini\config\plugins\agentfirewall\` was intentionally left unmodified and must be synced separately when approved.
  - Only the two listed AgentFirewall plugin server IDs map to `antigravity-fs`; additional custom MCP server aliases require explicit configuration.

## 10. Restrictions Confirmed
- Global plugin remains **`"disabled": true`**.
- Zero credentials generated, exposed, or committed.
- Zero Git commits, pushes, tags, deployments, or publishing performed.
