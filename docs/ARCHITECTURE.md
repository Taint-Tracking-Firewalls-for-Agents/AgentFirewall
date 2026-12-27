# AgentFirewall Architecture & Design Decisions

**Project Owners:** Mohan Mallempudi, Vignesh Koustubha Dhar Appana  
**Release Target:** `v1.0.0` (`pyproject.toml`: `1.0.0`)

## Core Architecture

```text
AI Agent / Client (Antigravity, Cursor, Claude Code, SDK, MCP Client)
        │
        ▼
  MCP Reverse Proxy (`proxy-stdio`) / Guarded SDK Adapter
  [Supplemental platform hooks may also pre-check via POST /v1/guard/evaluate]
        │  Bearer AGENTFIREWALL_TOKEN (fail-closed on missing/invalid/down)
        ▼
  Security Engine (`src/proxy/server.py`, Starlette + Uvicorn, 127.0.0.1)
        ├── Authenticated Principal, Session & Task Binding
        ├── Emergency Lockdown (`LockdownController`) & CRL (`CredentialRevocationList`)
        ├── MCP Tool Registry (`MCPToolRegistry`, default-deny)
        ├── Capability Authorization (`AgentCapabilityStore`)
        ├── Policy Evaluator (`src/firewall/evaluator.py`)
        │     ├── Deterministic Policy (`policies/default.yaml` → ALLOW / ASK / BLOCK)
        │     ├── Provenance & Taint Graph (`provenance_graph.py`)
        │     └── Device Privacy Guard (`device_privacy.py`)
        ├── Execution Budgets & Output Inspection (`tool_guard.py`)
        └── Tamper-Evident Audit Chain (`audit.py` + `storage.py`, SHA-256 / HMAC-SHA256)

  Advisory Only (NEVER authorizes or overrides BLOCK):
        ├── WS4 Threat-Intel KB & RAG (`intel*.py`)
        ├── Behavioral Baselines & Anomaly Detection (`detection.py`)
        └── Security Analyst Copilot (`copilot.py`)

  Informational UI (NEVER an enforcement authority):
        └── Next.js Command Center & CSRF-protected BFF (`dashboard/`)
```

## Key Design Decisions & Why They Matter

1. **Deterministic `ALLOW` / `ASK` / `BLOCK` policy:** Security decisions must be reproducible, testable, and verifiable. `benchmarks/verify_policy.py --k 2` exhaustively checks `2,048` action sequences (`4,096` steps) with `0` specification violations.
2. **Advisory-only intelligence:** Threat intelligence, behavioral baselines, ML/LLM planners, and the copilot cannot grant permissions, issue approvals, or override `BLOCK` (`advisory_only=True`, `can_authorize=False`). This keeps prompt injection in external feeds or logs from hijacking authorization.
3. **Authoritative server-side provenance:** Clients submit content and session IDs, but cannot assign or upgrade trust labels. `PolicyEvaluator` evaluates sticky taint lineage tracked server-side so untrusted inputs cannot silently authorize high-risk external actions.
4. **Single shared evaluation boundary:** `guard.py`, `sdk.py`, and `server.py` (stateful `evaluate_single`, stateless `evaluate_single`, and `evaluate_batch`) all route through `PolicyEvaluator`, preventing alternate-path bypasses.
5. **Informational dashboard:** `dashboard/` communicates with the engine through a CSRF-protected BFF (`X-AFW-CSRF: "1"`) using operator sessions and never exposes server admin tokens to viewers or acts as an independent authorization engine.
6. **Capability-scoped Device Privacy Guard:** Classifies declared capabilities, tool aliases, and disguised command/script arguments (with zero-width de-obfuscation). Defaults: `ASK` for screenshot/recording/streaming/camera/mic/accessibility; `BLOCK` for clipboard reads, keystroke capture, input monitoring, and unknown sensitive capabilities. Grants are ephemeral (invalidated on restart), single/bounded-use under `RLock`, capability/resource/purpose/identity-bound, and never self-approved.
7. **Tamper-evident, privacy-minimized audit:** Entries form a SHA-256 chain (with optional HMAC-SHA256) and scrub secrets and sensitive device keys (`clipboard`, `keystrokes`, `password`, `image`, `audio`, `video`, `buffer`, `content`, `text`) before storage. Audit write errors propagate so the engine fails closed with HTTP `503`.
8. **Honest isolation reporting:** `src/proxy/isolation.py` reports explicit control states (`REQUESTED` / `APPLIED` / `VERIFIED` / `UNAVAILABLE` / `FAILED`) rather than assuming sandbox features are active.
9. **Server-verified emergency lockdown:** `LockdownController` persists incident state across restarts, suspends approvals while engaged, and independently verifies audit, policy, registry, and state integrity on recovery (ignoring caller-supplied `integrity_verified: true`). Revoked credentials in `CredentialRevocationList` remain revoked.

## Open Questions for Owner Input
- Legal entity, contact address, and governing law placeholders in `docs/legal/`.
- Whether `device_privacy.py` grants should remain ephemeral (restart-invalidating) or add optional persistent storage in a post-v1.0.0 release.
