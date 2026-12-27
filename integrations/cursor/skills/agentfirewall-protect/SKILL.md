---
name: agentfirewall-protect
description: Install, verify, and operate AgentFirewall with Cursor using explicit user approval before modifying client configs.
---

# AgentFirewall Protection for Cursor

When asked to protect Cursor or install AgentFirewall:

1. **Detect environment:** Check OS, Python version, whether `agentfirewall` is installed, and whether the local Security Engine is running (`agentfirewall status`).
2. **Preview changes:** Run `agentfirewall discover` and `agentfirewall wrap --dry-run` (read-only). Show the user every proposed change.
3. **Request approval:** Ask the user for explicit approval before initializing secrets or modifying any MCP client configuration.
4. **Apply safely:** Run `agentfirewall init` (never overwrites existing secrets without confirmation) and `agentfirewall wrap --yes` (creates a timestamped backup first).
5. **Verify protection:** Run `agentfirewall self-test --policy policies/default.yaml`, `agentfirewall doctor`, and confirm a protected MCP call evaluates through the engine.
6. **Report coverage honestly:** State which MCP servers are wrapped, verify `failClosed: true` is present in `hooks.json`, and disclose that unwrapped processes or direct HTTP/SDK calls outside AgentFirewall remain unprotected.
