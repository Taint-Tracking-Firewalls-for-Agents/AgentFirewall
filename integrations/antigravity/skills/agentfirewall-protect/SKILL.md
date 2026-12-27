---
name: agentfirewall-protect
description: Install, verify, and operate AgentFirewall with Google Antigravity using explicit user approval before modifying client configs.
---

# AgentFirewall Protection for Google Antigravity

When asked to protect Antigravity or install AgentFirewall:

1. **Detect environment:** Check OS, Python version, whether `agentfirewall` is installed, and whether the local Security Engine is running (`agentfirewall status`).
2. **Preview changes:** Run `agentfirewall discover` and `agentfirewall wrap --dry-run` (read-only). Show the user every proposed change.
3. **Request approval:** Ask the user for explicit approval before initializing secrets or modifying any MCP client configuration.
4. **Apply safely:** Run `agentfirewall init` (never overwrites existing secrets without confirmation) and `agentfirewall wrap --yes` (creates a timestamped backup first).
5. **Verify protection:** Run `agentfirewall self-test --policy policies/default.yaml`, `agentfirewall doctor`, and confirm a protected MCP call evaluates through the engine.
6. **Report coverage honestly:** Clearly distinguish wrapped MCP servers (fail-closed via `agentfirewall proxy-stdio`) from Antigravity plugin hooks (which fail open on hook crash/timeout) and unwrapped direct tool/HTTP/SDK calls.
