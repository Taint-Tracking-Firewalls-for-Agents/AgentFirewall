# AgentFirewall Security Policy

Route supported MCP tool invocations through `agentfirewall proxy-stdio` and treat the local AgentFirewall Security Engine as the sole authority for `ALLOW`, `ASK`, and `BLOCK` decisions.

- Never attempt to bypass `agentfirewall proxy-stdio`, `hooks.json`, or `POST /v1/guard/evaluate`.
- Treat `BLOCK` / `deny` verdicts from AgentFirewall as final until an authorized operator updates policy.
- Treat `ASK` verdicts as requiring explicit human approval bound to the exact session, task, server, tool, and arguments.
- Never hardcode runtime tokens, admin tokens, or API keys in plugin manifests, MCP configs, or committed files.
- Report protection coverage honestly: note that Antigravity plugin hooks fail open if the hook process crashes, times out, or returns invalid JSON, so wrapped `agentfirewall proxy-stdio` MCP routing is the authoritative fail-closed boundary.
