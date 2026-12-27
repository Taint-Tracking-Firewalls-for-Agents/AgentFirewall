# AgentFirewall — Antigravity MCP Startup Fix (`No module named 'proxy'`)

**Date:** 2026-12-25  
**Component:** `integrations/antigravity/scripts/launch_mcp_proxy.py`

---

## 1. Root Cause
When Antigravity started `agentfirewall-protected-fs`, it invoked global `python ./scripts/launch_mcp_proxy.py`. Inside the launcher, `importlib.util.find_spec("proxy.cli")` raised **`ModuleNotFoundError: No module named 'proxy'`** because:
1. Python's `find_spec("proxy.cli")` raises `ModuleNotFoundError` instead of returning `None` when parent package `"proxy"` is absent from `sys.path`.
2. Global `python` does not have `agentfirewall` installed, and the launcher did not yet resolve a repo-relative `.venv`/`src/` or `AGENTFIREWALL_REPO_ROOT`.

## 2. Exact Fix Implemented
Updated [launch_mcp_proxy.py](../../integrations/antigravity/scripts/launch_mcp_proxy.py) (zero hardcoded developer paths, cwd-independent, never falls back to running the unwrapped upstream MCP server):
1. `agentfirewall` executable on `PATH` (when installed).
2. `AGENTFIREWALL_PYTHON` env var running `-m proxy.cli` (with optional `AGENTFIREWALL_REPO_ROOT` `src/` on `PYTHONPATH`).
3. Repo-relative `<repo>/.venv` (`Scripts/python.exe` or `bin/python`) + `PYTHONPATH=<repo>/src` (when launched from inside the repository or via `AGENTFIREWALL_REPO_ROOT`; handles spaces in paths cleanly).
4. Current interpreter (`sys.executable`) via `_safe_has_proxy_cli()` which catches `ModuleNotFoundError` safely.
5. Otherwise prints an actionable fail-closed error to `stderr` and exits `1`.

## 3. Exact Files Changed
- [launch_mcp_proxy.py](../../integrations/antigravity/scripts/launch_mcp_proxy.py)
- [test_native_plugins.py](../../tests/test_native_plugins.py) (added `ModuleNotFoundError` fail-closed + `AGENTFIREWALL_REPO_ROOT` spaces-in-path assertions)
- [ANTIGRAVITY_MCP_STARTUP_FIX.md](ANTIGRAVITY_MCP_STARTUP_FIX.md)

## 4. Verification Results
| Check | Result |
| --- | --- |
| **Global `python` launched from `$env:TEMP`** | **`SELECTED_EXE=<repo>\.venv\Scripts\python.exe`**, **`HAS_PYTHONPATH=True`**, **`USES_URL_FLAG=True`** |
| **MCP `tools/list`, engine-down fail-closed & interactive nonce** (`tests/test_p2_mcp_tools_list.py`) | **`3/3 passed`** |
| **Launcher & native plugin tests** (`tests/test_native_plugins.py`) | **`9/9 passed`** (after fixing test monkeypatch ordering in step 3b) |
| **In-app Antigravity `PreToolUse` observation** | Earlier live run confirmed Antigravity **actually fired** `pre_tool_guard.py` and failed closed (`tool call denied by pre-tool hook: AgentFirewall fail-closed: AGENTFIREWALL_TOKEN is not configured.`) |

## 5. Remaining Note for Global Installed Copy
When running from the **global** plugin copy (`%USERPROFILE%\.gemini\config\plugins\agentfirewall\`), there is no repository `src/` 3 directories above it. To launch cleanly from the global copy, either:
- Sync the updated `launch_mcp_proxy.py` into the global plugin folder and set `AGENTFIREWALL_REPO_ROOT` (or `AGENTFIREWALL_PYTHON`), **or**
- Install `agentfirewall` into the Python on `PATH` (`pip install -e .`).

## Restrictions Confirmed
- Global plugin was **not** automatically re-enabled.
- No Git commits, pushes, tags, releases, deployments, or publishing performed.
