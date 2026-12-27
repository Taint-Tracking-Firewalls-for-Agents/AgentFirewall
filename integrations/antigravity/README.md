# AgentFirewall Plugin for Google Antigravity

Native Antigravity plugin bundle providing:
- `plugin.json` — Official plugin manifest (only documented top-level fields; kebab-case `name: "agentfirewall"`).
- `assets/logo.svg` — Square 128×128 high-contrast logo.
- `rules/AGENTS.md` — Always-on plain-markdown security policy (no frontmatter).
- `skills/agentfirewall-protect/SKILL.md` — Guided natural-language installation and verification workflow.
- `hooks.json` + `scripts/pre_tool_guard.py` — `PreInvocation` and `PreToolUse` adapters delegating decisions to the AgentFirewall Security Engine (`POST /v1/guard/evaluate` and authenticated `GET /health`).
- `mcp_config.json` + `scripts/launch_mcp_proxy.py` — Portable fail-closed launcher invoking `agentfirewall proxy-stdio` (`--url`, `--token-env AGENTFIREWALL_TOKEN`, prefixed server name `agentfirewall-protected-fs`). Resolves `agentfirewall` from `PATH`, `AGENTFIREWALL_PYTHON`, or the current Python interpreter when `proxy.cli` is importable — never falls back to running the unwrapped upstream MCP server.

> `mcp-wrapper.example.json` is preserved unchanged for standalone MCP config wrapping.

## Official Documentation
- Antigravity Plugins & Hooks: https://antigravity.google/docs

## Prerequisites
- Python 3.11+ and `agentfirewall` installed (`pip install -e .`).
- Running AgentFirewall Security Engine (`agentfirewall engine`).
- Environment variables set outside source control:
  - `AGENTFIREWALL_ENGINE_URL` (defaults to `http://127.0.0.1:8080`)
  - `AGENTFIREWALL_TOKEN` (required for authenticated `GET /health`, `POST /v1/guard/evaluate`, and `proxy-stdio`)
  - `AGENTFIREWALL_PYTHON` (optional: path to a venv Python with AgentFirewall installed if `agentfirewall` is not on `PATH`)

## Validate & Install Locally
When the `agy` CLI is available:
```bash
agy plugin validate --strict ./integrations/antigravity
```
To install locally for testing, copy or symlink this folder to `~/.gemini/config/plugins/agentfirewall/` (or `%USERPROFILE%\.gemini\config\plugins\agentfirewall\` on Windows), configure environment variables, and enable the plugin in **Customizations / Plugins**.

## Remove
Disable or uninstall the plugin from the **Customizations / Plugins** page (never hand-edit `config.json`). If you also ran `agentfirewall wrap`, restore your original MCP config cleanly:
```bash
agentfirewall wrap --rollback --backup <backup-file>
```

## Security & Permission Disclosures
- **Sole authority:** All `ALLOW` / `ASK` / `BLOCK` decisions, approvals, provenance tracking, and audit logging happen inside the AgentFirewall Security Engine.
- **Important fail-open caveat on Antigravity hooks:** According to official Antigravity hook semantics, hooks fail open if the host cannot launch the script, hits a timeout, receives invalid JSON, or sees a non-zero exit code. `scripts/pre_tool_guard.py` uses pure stdlib imports, clamps internal HTTP timeouts (`3s` pre-tool-use, `2s` pre-invocation, max `6s`) well inside the `10s` host timeout, and always catches exceptions to exit `0` with valid JSON `{"decision": "deny", ...}`. Still, **wrapped MCP routing via `agentfirewall proxy-stdio` remains the authoritative fail-closed enforcement boundary**.
- **Interpreter resolution:** `resolve_hook_command()` prefers an explicit `AGENTFIREWALL_PYTHON` path before falling back to `PATH`-resolved `python3`/`python`, failing closed when no interpreter exists.
- **Honest boundary:** Operations not routed through AgentFirewall remain outside this protection boundary. We do not claim universal interception.
