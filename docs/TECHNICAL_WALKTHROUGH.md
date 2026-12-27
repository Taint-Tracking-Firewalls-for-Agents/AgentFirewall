# Technical Walkthrough — Tracing a Tool Call Through AgentFirewall

This walkthrough helps project owners and contributors trace exactly what happens at runtime.

## 1. An Agent Invokes a Tool
- **Protected MCP path:** The client invokes a tool on a wrapped MCP server routed through `agentfirewall proxy-stdio` (or `integrations/antigravity/scripts/launch_mcp_proxy.py`).
- **Supplemental hook path:** Native plugin hooks (`PreToolUse` / `beforeShellExecution` / `beforeMCPExecution`) forward metadata to `POST /v1/guard/evaluate` using `Authorization: Bearer <AGENTFIREWALL_TOKEN>`.
  - *Important:* Antigravity hooks fail open on host crash/timeout; wrapped `proxy-stdio` MCP routing is the authoritative fail-closed boundary.

## 2. Authentication, Identity & Lockdown Gate
Inside `src/proxy/server.py`:
1. The Bearer token is authenticated (`401` if missing, invalid, or revoked in `CredentialRevocationList`).
2. `LockdownController` checks if emergency lockdown is engaged; non-read-only operations and pending approvals are halted.
3. `MCPToolRegistry` validates server ID, tool registration, input schema, and scope (default-deny for unregistered tools).
4. `AgentCapabilityStore` enforces least-privilege tool and risk-tier bounds.

## 3. Deterministic Evaluation & Device Privacy Guard
`PolicyEvaluator.evaluate_mcp()` runs:
1. Evaluates the tool call against `policies/default.yaml` and the server-side `TaintedContext` (sticky taint).
2. Calls `DevicePrivacyGuard.evaluate()` with explicit authenticated `principal_id`, `session_id`, and `task_id` (no silent `"default"` fallback).
3. Combines both via `stricter_decision()` — a device grant can **never** weaken a policy `BLOCK` or `ASK`, and routine approvals cannot override `BLOCK`-default capabilities (`clipboard_read`, `keystroke_capture`, `input_monitoring`, `unknown_sensitive`).

## 4. Enforcement of `ALLOW`, `ASK`, and `BLOCK`
- **`ALLOW`:** Request is forwarded to the upstream MCP server; output is inspected by `tool_guard.inspect_tool_output()` (role-delimiter, bidi, zero-width de-obfuscation, secret scrubbing) and tainted appropriately for subsequent steps.
- **`ASK`:** Execution pauses until an authenticated operator issues a bound, time-limited, single-use approval matching principal, session, task, server/tool (or device capability/resource), and exact arguments. Replays, expired grants, revoked grants, and mismatches are rejected.
- **`BLOCK`:** Request is denied immediately and **never** reaches the upstream server.

## 5. Audit Recording & Engine-Unavailable Behavior
- Every decision is appended to the tamper-evident audit chain (`audit_engine.db`, SHA-256 / HMAC-SHA256) with secrets and sensitive device keys redacted.
- If the audit store fails to write, `PolicyEvaluator` raises so `server.py` returns HTTP **`503 E_FIREWALL_UNAVAILABLE`** (fail-closed).
- If the Security Engine stops or becomes unreachable, `proxy-stdio` refuses tool execution rather than forwarding directly to the upstream server.

## 6. Emergency Lockdown & Recovery
- `POST /v1/lockdown` with `action: "engage"` (admin token) transitions `NORMAL → SUSPECTED → CONFIRMED → LOCKDOWN`, persists `lockdown_state.json`, and creates an `incident_id`.
- `action: "recover"` ignores any caller-supplied `integrity_verified` Boolean and runs server-side checks (`audit_chain_intact`, `policy_loaded`, `registry_available`, `lockdown_state_not_corrupt`). Replaying a previously recovered `incident_id` is rejected (`409`). Revoked credentials remain revoked.

## 7. Enforced vs. Advisory vs. Outside the Boundary
- **Authoritatively enforced:** Registered MCP tools routed through `proxy-stdio`, guarded SDK adapters, and `PolicyEvaluator`.
- **Advisory only:** WS4 threat intelligence, behavioral anomaly detection, `assess_mcp_server_risk()`, and Security Analyst Copilot.
- **Outside current boundary:** Unrestricted host binaries calling native OS capture APIs directly, unwrapped MCP servers, direct shell/HTTP calls bypassing proxies/adapters, and third-party desktop client UIs not yet interactively tested.
