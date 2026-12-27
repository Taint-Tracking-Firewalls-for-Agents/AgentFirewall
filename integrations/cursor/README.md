# AgentFirewall Plugin for Cursor

Native Cursor plugin bundle providing:
- `.cursor-plugin/plugin.json` — Official Cursor plugin manifest.
- `hooks/hooks.json` + `scripts/pre_tool_guard.py` — `preToolUse`, `beforeShellExecution`, and `beforeMCPExecution` hooks (`version: 1`, `failClosed: true`) delegating decisions to the AgentFirewall Security Engine (`POST /v1/guard/evaluate`).
- `rules/agentfirewall-security.mdc` — Always-on AgentFirewall policy guidance rule.
- `skills/agentfirewall-protect/SKILL.md` — Guided natural-language installation and verification workflow.
- `mcp.json` — Example wrapped stdio MCP server routed through `agentfirewall proxy-stdio`.

> `mcp-wrapper.example.json` is preserved unchanged for standalone MCP config wrapping.

## Official Documentation
- Plugins & Marketplace: https://cursor.com/marketplace
- Hooks: https://cursor.com/docs/hooks

## Prerequisites
- Python 3.11+ and `agentfirewall` installed (`pip install -e .`).
- Running AgentFirewall Security Engine (`agentfirewall engine`).
- Environment variables set outside source control:
  - `AGENTFIREWALL_ENGINE_URL` (defaults to `http://127.0.0.1:8080`)
  - `AGENTFIREWALL_TOKEN` (required; hook fails closed if missing)

## Install Locally
Copy or symlink this folder to `~/.cursor/plugins/local/agentfirewall`, then run **Developer: Reload Window** in Cursor.

## Remove
Remove `~/.cursor/plugins/local/agentfirewall` and reload the window. If you also ran `agentfirewall wrap`, restore your original MCP config cleanly:
```bash
agentfirewall wrap --rollback --backup <backup-file>
```

## Security & Permission Disclosures
- **Sole authority:** All `ALLOW` / `ASK` / `BLOCK` decisions, approvals, provenance tracking, and audit logging happen inside the AgentFirewall Security Engine.
- **Explicit `failClosed: true`:** Cursor hooks default to fail-open; this plugin explicitly sets `"failClosed": true` on `preToolUse`, `beforeShellExecution`, and `beforeMCPExecution` so crashes or timeouts block execution.
- **Honest boundary:** Hooks and MCP wrapping govern operations routed through them. Unwrapped external processes or direct network calls remain outside this boundary.
