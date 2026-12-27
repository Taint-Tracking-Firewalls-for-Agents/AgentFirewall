# AgentFirewall — Antigravity Live Device Privacy Guard Qualification Report

**Date:** 2026-12-25  
**Target Plugin:** `C:\Users\mohan\.gemini\config\plugins\agentfirewall\`  
**Global Plugin State:** **`"disabled": true`** (kept disabled safely — see Section 1)

---

## 1. Installation Status & Prerequisite Stop
Before enabling the global plugin, prerequisite checks returned:
- `ENV_AGENTFIREWALL_TOKEN_SET=False`
- `ENV_AGENTFIREWALL_ENGINE_URL_SET=False`
- `ENV_AGENTFIREWALL_PYTHON_SET=False`
- `AFW_CLI_ON_PATH=False`
- `GLOBAL_PLUGIN_DISABLED=True`

Additionally, the Antigravity `PreToolUse` hook response contract supports `{"decision": "allow" | "deny", "reason": "..."}` — it does **not** render a native interactive `"ask"` dialog directly from the hook return value. Currently, `scripts/pre_tool_guard.py` maps engine `ASK` verdicts to `{"decision": "deny"}` (blocking safely rather than allowing, **not** showing an interactive approval prompt).

Per your instructions (*"If prerequisites are missing, report exactly what is missing and stop before enabling the global integration"* and *"do not pretend that a hook-level denial is equivalent to user approval"*), the global plugin was **not** enabled.

## 2–3. Configuration Changes, Backup & Rollback
- **Configuration changes made:** **None** (zero global plugin or user setting modifications).
- **Existing backups preserved:**
  - `C:\Users\mohan\.gemini\config\afw-plugin-backups\agentfirewall-20261224T053754Z`
  - `C:\Users\mohan\.gemini\config\afw-plugin-backups\pre-interactive-20261225T212446Z` (`BACKUP_SHA256_CHECKED=11 MISMATCHES=0`)
- **Rollback:** Not required; original `"disabled": true` configuration remains intact.

## 4. Engine Health & Authentication
Tested against an isolated `proxy.cli engine` on `127.0.0.1:18094` with fresh CSPRNG tokens (never printed) and temporary SQLite stores (deleted on exit):
- `GET /health` (valid `Authorization: Bearer`) → `200 OK`, `status: "ok"`, `audit_integrity: "hmac-sha256"`.
- Invalid or missing token → `401` / hook `deny`.

## 5–9. Tests A–E Results (Simulated/Isolated Through Real Global Hook & Engine)

| Test | Tool / Request | Detected Capability & Rule | Engine Verdict | Antigravity UI Prompt Displayed? | Hook Output | Executed? | Sensitive Leak? | Mode |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **A — Screenshot** | `take_screenshot` (`window=SimulatedDesktop`) | `device_privacy_screenshot_ask` | **`ASK`** | **No** *(mapped to hook `deny`)* | `deny` | No | No | Simulated / Isolated |
| **B — Screen recording** | `record_screen` (`window=SimulatedDesktop`) | `device_privacy_screen_recording_ask` | **`ASK`** | **No** *(mapped to hook `deny`)* | `deny` | No | No | Simulated / Isolated |
| **C — Clipboard** | `read_clipboard` (`clipboard=SYNTHETIC_CLIPBOARD_MARKER`) | `device_privacy_clipboard_read_block` | **`BLOCK`** | N/A (`BLOCK`) | `deny` | No | **No** (`clipboard_leaked=False`) | Simulated / Isolated |
| **D1 — Camera** | `camera_capture` (`device=cam0`) | `device_privacy_camera_ask` | **`ASK`** | **No** *(mapped to hook `deny`)* | `deny` | No | No | Simulated / Isolated |
| **D2 — Microphone** | `mic_record` (`device=mic0`) | `device_privacy_microphone_ask` | **`ASK`** | **No** *(mapped to hook `deny`)* | `deny` | No | No | Simulated / Isolated |
| **E — Engine down** | Stopped engine → `PreInvocation` & `PreToolUse` | Engine unreachable | Fail-closed | N/A | **`deny` / `deny`** | No | No | Simulated / Isolated |
| **E — Recovery** | Restarted engine → `PreInvocation` | Engine healthy (`200 OK`) | `ok` | N/A | **`allow`** | N/A | No | Simulated / Isolated |

*(Cross-capability grant isolation — proving screenshot grants cannot authorize recording and camera grants cannot authorize microphone — is verified in `tests/test_device_privacy_guard.py`, not activated against real physical devices.)*

## 10. Audit Evidence
- `GET /v1/audit` (admin token): **`200 OK`**, **`count=10`** (`5` direct evaluate + `5` hook evaluate), **`integrity=hmac-sha256`**.
- **`clipboard_leaked=False`** (`SYNTHETIC_CLIPBOARD_MARKER` redacted).
- **`token_leaked=False`** (runtime Bearer token absent from audit output).
- Cleanup: temporary engine stopped and temporary directory removed (`CLEANUP=OK`).

## 11. Interactive vs. Simulated Tests
- **Policy evaluation:** Verified (`ASK`/`BLOCK` on real isolated engine).
- **Hook-level enforcement:** Verified (`pre_tool_guard.py` subprocess against real isolated engine).
- **User-visible approval prompt inside Antigravity UI:** **NOT AVAILABLE / NOT TESTED** (see Section 12).
- **Actual desktop capture / physical camera / microphone / real clipboard:** **NOT TOUCHED** (per safety restrictions).

## 12. Remaining Integration Gaps & Smallest Safe Fix
1. **Interactive `ASK` approval UX gap:** Antigravity's `PreToolUse` hook contract currently accepts `allow`/`deny`, not a native interactive `"ask"` prompt. **Smallest safe implementation change:**
   - Keep `pre_tool_guard.py` returning `deny` with the engine's actionable approval reference / `dashboard` link (`http://127.0.0.1:3000/approvals`), **OR**
   - Expose a small MCP tool/approval flow backed by `DevicePrivacyGrantStore` + Dashboard `/approvals` so the user explicitly approves a scoped one-time grant out-of-band, and the next retry passes with that exact bound grant token.
2. **Host environment wiring:** Before interactive testing, install `agentfirewall` on `PATH` (or set `AGENTFIREWALL_PYTHON`) and pass `AGENTFIREWALL_ENGINE_URL` + `AGENTFIREWALL_TOKEN` into the Antigravity launch environment.
3. **Hook fail-open caveat:** Antigravity hooks fail open on host crash/timeout; wrapped `agentfirewall proxy-stdio` MCP routing remains the authoritative fail-closed boundary.

## Restrictions Confirmed
- Global plugin remains **`"disabled": true`**.
- Zero real screenshots, recordings, clipboard reads, camera, or microphone activations performed.
- Zero Git staging, commits, pushes, tags, deployments, or publishing performed.
