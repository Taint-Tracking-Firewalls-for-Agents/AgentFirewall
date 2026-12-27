# AgentFirewall — Antigravity Out-of-Band Approval Bridge Implementation

**Date:** 2026-12-25  
**Result:** **IMPLEMENTED & VERIFIED** (`258 passed, 0 failed, 0 skipped` on both Windows and Linux WSL2; Dashboard `tsc` exit `0`, Vitest `17/17`)

---

## 1. Architecture (Zero Duplicate Approval Systems)
Reused the existing **`BoundApprovalStore`** (SQLite `BEGIN IMMEDIATE` atomic single-use transactions), **`/v1/approvals`** routes, operator session auth (`_require_operator_session`), and Command Center **`/approvals`** UI:

1. **`src/proxy/server.py` (`evaluate_single`):**
   - When `dec.verdict == Verdict.ASK` (and emergency lockdown is not engaged):
     - If no `_approval_nonce` is supplied: automatically issues a short-lived (`ttl_seconds=300`), non-replayable, pending approval token bound to `principal_id`, `server_id`, `tool_name`, `bind_args` (excluding `_approval_nonce`), `policy_version`, `policy_sha256`, `session_id`, and `task_id`. Returns `approval_nonce`, `approval_expires_at`, and `approval_url` (`AGENTFIREWALL_APPROVAL_URL`, defaulting to `http://127.0.0.1:3000/approvals`).
     - If `_approval_nonce` IS supplied on retry: atomically verifies & consumes via `approvals.verify_and_consume(...)`. Promotes to `ALLOW` (`approval_nonce_allowed`) only on exact match of an approved, unexpired, unrevoked, unconsumed nonce; otherwise fails closed to `BLOCK`.
     - If approval issuance fails: fails closed to `BLOCK` (`approval_bridge_fail_closed`).
   - `BLOCK` defaults (`clipboard_read`, `keystroke_capture`, `input_monitoring`, `unknown_sensitive`) **never** create pending approval requests and cannot be overridden.
2. **`integrations/antigravity/scripts/pre_tool_guard.py`:**
   - Continues returning `{"decision": "deny"}` on `ASK` (honestly noting `"no native hook dialog"`).
   - Includes the pending `approval_nonce`, expiration, and Command Center `/approvals` URL so the user can approve or revoke out-of-band before the agent retries.
3. **`dashboard/src/app/approvals/page.tsx`:**
   - Clarified that approving a pending `ASK` request authorizes a **single one-time retry** of that exact request — never broad or permanent permissions.

---

## 2. Exact Test Results
| Check | Result |
| --- | --- |
| **Focused E2E Approval Bridge test** (`tests/test_antigravity_approval_bridge.py`) | **`1 passed in 1.38s`** |
| **Dashboard `npx tsc --noEmit` & `npx vitest run`** | **Exit `0`**, **`2 files, 17 passed (17)`** in `344ms` |
| **Full Windows suite** (`AGENTFIREWALL_RUN_LIVE_INTEL=1 .\.venv\Scripts\python.exe -m pytest -q`) | **`258 passed, 0 failed, 0 skipped`** in `68.84s (0:01:08)` |
| **WSL2 backup & sync** (`Ubuntu-24.04`) | Backup: `/home/mohanmallempudi/afw-backups/sync-20261225T215031Z` · **`SHA256_CHECKED=50 SHA256_FAILURES=0`** |
| **Full Linux WSL2 suite** (`AGENTFIREWALL_RUN_LIVE_INTEL=1 .../python -m pytest -q`) | **`258 passed, 0 failed, 0 skipped`** in `30.29s` |

Verified scenarios in `test_antigravity_approval_bridge.py`:
- Pending request creation on `ASK` (`take_screenshot`) with unique `approval_nonce` and `approval_url`.
- Hook returns `deny` stating `"no native hook dialog"` and linking `/approvals`.
- Missing operator token on `/v1/approvals/{nonce}/approve` rejected (`401`).
- Authenticated operator approve → single one-time retry returns `ALLOW`.
- Replay of same nonce rejected (`BLOCK`).
- `record_screen` creates a separate pending nonce from `take_screenshot`.
- `read_clipboard` returns `BLOCK` and creates **zero** pending approval requests.
- Revoked approval rejected on retry (`BLOCK`).
- Audit feed contains zero clipboard secrets and zero runtime tokens.

---

## 3. Files Changed / Created
- [server.py](file:///C:/Users/mohan/.gemini/antigravity/scratch/Taint-Tracking-Firewalls-for-Agents/src/proxy/server.py)
- [pre_tool_guard.py](file:///C:/Users/mohan/.gemini/antigravity/scratch/Taint-Tracking-Firewalls-for-Agents/integrations/antigravity/scripts/pre_tool_guard.py)
- [page.tsx](file:///C:/Users/mohan/.gemini/antigravity/scratch/Taint-Tracking-Firewalls-for-Agents/dashboard/src/app/approvals/page.tsx)
- [test_antigravity_approval_bridge.py](file:///C:/Users/mohan/.gemini/antigravity/scratch/Taint-Tracking-Firewalls-for-Agents/tests/test_antigravity_approval_bridge.py)
- [ANTIGRAVITY_APPROVAL_BRIDGE_IMPLEMENTATION.md](file:///C:/Users/mohan/.gemini/antigravity/scratch/Taint-Tracking-Firewalls-for-Agents/docs/audit/ANTIGRAVITY_APPROVAL_BRIDGE_IMPLEMENTATION.md)

---

## 4. Remaining Limitations & Safe Enablement Procedure
- **Global Antigravity plugin remains `"disabled": true`** and was **not** overwritten during implementation. Sync updated `integrations/antigravity/scripts/pre_tool_guard.py` before running interactive desktop UI testing.
- **No native Antigravity hook dialog:** The hook still denies the first call and directs the user to approve out-of-band at `http://127.0.0.1:3000/approvals`; the agent must explicitly retry with `_approval_nonce`.
- **Safe interactive test steps:** Start isolated engine + Command Center (`dashboard/`), export `AGENTFIREWALL_ENGINE_URL` & `AGENTFIREWALL_TOKEN` in the shell launching Antigravity, toggle [AgentFirewall](customization://agentfirewall) on, test `ALLOW`/`ASK`/approve/retry/`BLOCK`, then toggle it back **off**.

## Restrictions Confirmed
- Zero Git staging, commits, pushes, tags, deployments, or publishing.
- Zero real screen, camera, microphone, or clipboard data captured.
- Global Antigravity plugin remains **`"disabled": true`**.
