# AgentFirewall Plugin for Claude Code

Native Claude Code plugin bundle providing:
- `.claude-plugin/plugin.json` — Official plugin manifest.
- `hooks/hooks.json` + `scripts/pre_tool_use.py` — `PreToolUse` adapter forwarding tool calls to the authoritative AgentFirewall Security Engine (`POST /v1/guard/evaluate`).
- `.mcp.json` — Example wrapped stdio MCP server routed through `agentfirewall proxy-stdio`.
- `skills/agentfirewall-protect/SKILL.md` — Guided natural-language installation and verification workflow.

> `mcp-wrapper.example.json` is preserved unchanged for standalone MCP config wrapping.

## Official Documentation
- Plugins: https://code.claude.com/docs/en/plugins
- Hooks: https://code.claude.com/docs/en/hooks
- MCP: https://code.claude.com/docs/en/mcp

## Prerequisites
- Python 3.11+ and `agentfirewall` installed (`pip install -e .`).
- Running AgentFirewall Security Engine (`agentfirewall engine`).
- Environment variables set in your shell (never commit secrets):
  - `AGENTFIREWALL_ENGINE_URL` (defaults to `http://127.0.0.1:8080`)
  - `AGENTFIREWALL_TOKEN` (required; hook fails closed if missing)

## Validate & Install Locally
```bash
claude plugin validate ./integrations/claude-code
```
Load locally in Claude Code using `--plugin-dir ./integrations/claude-code` or copy/symlink into your Claude Code plugin directory after reviewing `.mcp.json` and `hooks/hooks.json`.

## Remove
Unload `--plugin-dir` or uninstall the plugin via `/plugin`. If you also ran `agentfirewall wrap`, restore your original MCP config cleanly:
```bash
agentfirewall wrap --rollback --backup <backup-file>
```

## Security & Permission Disclosures
- **Sole authority:** All `ALLOW` / `ASK` / `BLOCK` decisions, approvals, provenance tracking, and audit logging happen inside the AgentFirewall Security Engine.
- **Fail-closed hook:** `scripts/pre_tool_use.py` returns `permissionDecision: "deny"` when `AGENTFIREWALL_RUNTIME_TOKEN` is missing, the engine is unreachable, or the response is invalid.
- **Honest boundary:** Hooks and MCP wrapping govern operations routed through them. Unwrapped external processes, direct network calls, or other plugins without AgentFirewall routing remain outside this boundary.
