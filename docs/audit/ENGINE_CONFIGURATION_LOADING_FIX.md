# AgentFirewall — Engine Configuration Loading Fix

**Date:** 2026-12-25  
**Component:** `src/proxy/cli.py` (`engine` subcommand)

---

## 1. Root Cause
In `src/proxy/cli.py`, `proxy-stdio` and `get_status()` loaded initialized credentials from `<home>/config.env` via `parse_env_file(...)`, **but the `engine` subcommand did not**. It read only `os.environ.get("AGENTFIREWALL_TOKEN", "")` and `os.environ.get("AGENTFIREWALL_ADMIN_TOKEN", "")`, and did not pass `AUDIT_HMAC_KEY` into `AuditLog(store=store)`. When PowerShell env vars were unset, `engine` failed startup with:

```text
Startup configuration rejected: auth_token must be a non-empty secret of at least 8 characters
```

## 2. Exact Fix Implemented
Updated [cli.py](../../src/proxy/cli.py):
- Added `--home` argument to `agentfirewall engine` (defaults to `default_home_dir()`, i.e. `~/.agentfirewall/`).
- Loaded `<home>/config.env` securely via existing `parse_env_file()` when present.
- Mapped credentials with explicit environment-variable precedence (`os.environ` overrides `config.env`):
  - `AGENTFIREWALL_TOKEN` → `auth_token`
  - `AGENTFIREWALL_ADMIN_TOKEN` → `admin_token`
  - `AUDIT_HMAC_KEY` → `AuditLog(store=store, hmac_key=hmac_key)`
- **No secrets printed, logged, generated, or rotated.**
- Missing or weak tokens still fail closed identically (`rc != 0`).

## 3. Regression Test & Exact Results
Added `test_engine_loads_config_env_and_fails_closed_without_secrets()` in [test_p2_phase2_lifecycle.py](../../tests/test_p2_phase2_lifecycle.py):
- Verifies `engine` starts with empty env vars by loading `<home>/config.env`.
- Verifies `AGENTFIREWALL_TOKEN`, `AGENTFIREWALL_ADMIN_TOKEN`, and `AUDIT_HMAC_KEY` never appear in stdout/stderr.
- Verifies an empty home (no `config.env`, no env vars) still fails closed with non-zero exit and `auth_token` error.

**Command:**
```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_p2_phase2_lifecycle.py tests/test_p2_onboarding.py -v
```
**Result:** **`11 passed in 6.42s`** (`0` failed, `0` skipped).

## 4. Files Changed
- [cli.py](../../src/proxy/cli.py)
- [test_p2_phase2_lifecycle.py](../../tests/test_p2_phase2_lifecycle.py)
- [ENGINE_CONFIGURATION_LOADING_FIX.md](ENGINE_CONFIGURATION_LOADING_FIX.md)

## 5. Restrictions Confirmed
- Global Antigravity plugin remains disabled.
- Existing user configuration preserved; no secrets printed or rotated.
- No Git commits, pushes, tags, deployments, or publishing performed.
