# AgentFirewall — P15 General Availability (GA) Readiness Assessment

> **Current Recommendation:** **Ready for Controlled Beta** (Windows + Docker WSL2 Linux). Not yet promoted to GA until bare-metal Linux/macOS validation, offline Ed25519 production key provisioning, and Vercel deployment of `website/` are completed by repository owners.

## Verified Phase Status (P10–P15)
- **P10 — Threat Correlation & Bounded Incident Response (`COMPLETE`):** `IncidentManager` deduplicates alerts per `(principal, session)`, scores confidence, detects exfiltration/privilege-escalation/budget/egress indicators, tracks lifecycle (`OPEN → INVESTIGATING → CONTAINED → RESOLVED`), and exposes audited `GET /v1/incidents` + `POST /v1/incidents/{id}/status`.
- **P11 — Security Analyst Copilot (`COMPLETE`):** Read-only `SecurityAnalystCopilot` neutralizes prompt-injection directives, separates observed facts from inference with immutable evidence citations, and enforces `can_authorize=False`, `can_modify_policy=False`, `can_execute_containment=False`.
- **P12 — Agent Ecosystem & Integrations (`COMPLETE WITH LIMITATIONS`):** Stdio MCP (`proxy-stdio` + `StdioMCPExecutorRegistry`), Python SDK (`sdk.py`), framework adapters (`adapters.py`), and SSRF-safe `StreamableHTTPMCPTransport` (HTTPS-only by default, 1 MiB response cap). *Production remote HTTP/SSE MCP discovery & OAuth remain future work.*
- **P13 — Advanced Provenance & Data Governance (`COMPLETE`):** `ScopedArtifactLineage` isolates taint per artifact/task, `classify_sensitive_data` / `redact_for_storage` avoid retaining raw secrets, and controlled declassification blocks non-admin and `RESTRICTED` secret declassification with an audit trail.
- **P14 — Self-Protection & Enterprise Resilience (`COMPLETE`):** Inline `LockdownController` + `ExecutionBudgetGuard` in both `evaluate_single` and `evaluate_batch`; `CredentialRevocationList` integrated into `_authenticate`; `--expected-policy-sha256` startup gate; `TamperDetector`; and integrity-manifested `BackupRecoveryManager`.
- **P15 — GA Readiness (`COMPLETE WITH LIMITATIONS`):** All automated Python, policy verifier, dashboard typecheck/Vitest/build, real browser QA, and Docker WSL2 container checks pass.

## Remaining GA Gates (Owner / Platform Required)
1. Bare-metal native Linux and macOS clean-install + runtime verification.
2. Offline Ed25519 production release keypair provisioning (never commit private key).
3. Git release-candidate commit, tag, and owner-approved Vercel deployment of `website/`.
4. Dashboard mobile (`375px`) table-to-card layout polish.
