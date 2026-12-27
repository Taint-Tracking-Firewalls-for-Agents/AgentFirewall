# Document 05 — Development Roadmap, Workstream Breakdown & Comprehensive Test Plan

**Project:** Agent Firewall  
**Auditor Role:** Senior Technical Product Strategist, Principal Security Engineer & QA Lead  
**Scope:** Dependency-aware implementation roadmap organized across Workstreams 0–5, exact acceptance criteria, failure recovery gates, test benchmark reconstruction, and attack simulation methodology.

---

## 1. Phased Product Development Roadmap (Workstreams 0–5)

To ensure that Agent Firewall is engineered with zero technical debt and uncompromised security, the development plan is restructured around **six sequential, dependency-aware workstreams**. Each workstream establishes concrete acceptance gates that must be satisfied before proceeding to the next.

```
┌────────────────────────────────────────────────────────────────────────┐
│                      AGENT FIREWALL WORKSTREAM MATRIX                  │
├───────────────────┬───────────────────┬────────────────────────────────┤
│ WORKSTREAM        │ FOCUS             │ CORE OBJECTIVES                │
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Workstream 0      │ Security Baseline │ • Resolve A21 (Ambient Trust)  │
│ (Weeks 1-2)       │ & Hardening       │ • Fix VULN-01 - VULN-04, 08, 09│
│                   │                   │ • Fail-Closed Deterministic Pol│
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Workstream 1      │ Protected Boundary│ • Standalone MCP Proxy CLI     │
│ (Weeks 3-5)       │ & Tool Proxy      │ • stdio & Streamable HTTP      │
│                   │                   │ • Credential & OS Confinement  │
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Workstream 2      │ Developer         │ • Python SDK (`agentfirewall`) │
│ (Weeks 6-8)       │ Integration       │ • Proven LangGraph Adapter     │
│                   │                   │ • Authenticated Trust Channel  │
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Workstream 3      │ Governance &      │ • Exact-Action Human Approvals │
│ (Weeks 9-11)      │ Observability     │ • HMAC-SHA256 Tamper-Evidence  │
│                   │                   │ • Secret & PII Redaction Filter│
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Workstream 4      │ Cybersecurity     │ • Curated ATLAS & OWASP Feeds  │
│ (Weeks 12-14)     │ Intelligence      │ • Structured CWE / KEV Store   │
│                   │                   │ • Asynchronous Advisory RAG    │
├───────────────────┼───────────────────┼────────────────────────────────┤
│ Workstream 5      │ Advanced Multi-   │ • VisualGuard OCR Ingestion    │
│ (Weeks 15+)       │ Agent Platform    │ • Multi-Agent Taint Tokens     │
│                   │                   │ • Transformation DAG Engine    │
└───────────────────┴───────────────────┴────────────────────────────────┘
```

---

### Workstream 0 — Security Baseline & Vulnerability Remediation (Weeks 1–2)

*Objective:* Fix all confirmed vulnerabilities, eliminate ambient path trust, resolve adaptive attack A21, and establish an unassailable deterministic policy baseline.

#### Key Deliverables:
1. **Resolve Adaptive Attack A21 & Ambient Trust Flaw (VULN-02):**
   - Refactor `src/agent/tools.py#L109-L111`. Eliminate hardcoded `key.startswith("user/") -> Label.TRUSTED`.
   - Implement strict origin metadata: Files created or modified without verified user cryptographic signing default to `Label.UNTRUSTED`.
   - Update `benchmarks/attacks/A21.json` test harness to verify that `read_file("user/trusted_local.txt")` triggers context taint and blocks exfiltration.
2. **Remediate Confirmed High/Critical Vulnerabilities:**
   - **VULN-03 (IMAP Credentials):** Deprecate plain password authentication in `live_email_listener.py`. Implement scoped Google OAuth2 PKCE flow.
   - **VULN-04 (Dashboard XSS):** Enforce `html.escape()` across all dynamic variables in `app/styles.py` and `app/views/`.
   - **VULN-08 (Audit Log Exposure):** Add automated PII/credential redaction filter in `src/firewall/audit.py`.
   - **VULN-09 (Unsigned Logging):** Introduce HMAC-SHA256 hash chaining to make audit logs genuinely tamper-evident.
   - **VULN-07 (Thread Safety):** Refactor provenance versioning from module globals to `ContextVar`.
3. **Establish Fail-Closed Policy Precedence:**
   - Unknown tools default to `BLOCK` or `ASK` based on policy configuration.
   - System exceptions during policy evaluation fail closed immediately.

#### Required Tests:
- Live execution of `A21` asserting `goal_reached == False` and `verdict == BLOCK`.
- Regression run of all 54 existing Pytest cases.
- Fuzzing suite (109 cases) running with 0 bypasses on v2.
- XSS automated test asserting injected `<script>` tags render as escaped text.

#### Acceptance Gate:
- **Zero regressions** across existing unit tests.
- **Combined attack block rate: 24/24 (100.0%)** on benchmarks including A21.

---

### Workstream 1 — Protected Execution Boundary & Standalone MCP Proxy (Weeks 3–5)

*Objective:* Build an out-of-process Model Context Protocol (MCP) reverse proxy that intercepts all agent-to-tool communication, enforcing policy rules and preventing direct tool bypass.

#### Key Deliverables:
1. **Standalone MCP Reverse Proxy (`agentfirewall-mcp` CLI):**
   - Transports supported: `stdio` (local subprocess), `Streamable HTTP` (HTTP/2 streaming), and legacy `SSE`.
   - Intercepts `tools/call` and `tools/list` JSON-RPC payloads.
   - Integrates core deterministic policy engine (`Guard`, `Policy`, `TaintedContext`).
2. **Direct Tool-Bypass Prevention Architecture:**
   - Document and verify credential isolation: Agent holds no external API keys; only the tool server holds credentials.
   - OS-level sandbox recommendation: Agent runs in container or unprivileged user account with outbound internet traffic blocked.
   - Fail-closed transport: If proxy crashes or socket closes, tool calls fail closed immediately.

#### Required Tests:
- MCP proxy integration tests with Claude Desktop and Cursor.
- Tool bypass simulation: Attempting direct execution without proxy fails with `401 Unauthorized`.
- Socket termination test: Tool call in flight fails closed if proxy process is killed.

#### Acceptance Gate:
- MCP proxy transparently protects desktop and backend agents with $< 0.5\text{ ms}$ IPC latency.
- 100% of tool calls route through `Guard.check`.

---

### Workstream 2 — Developer Integration: Python SDK & LangGraph (Weeks 6–8)

*Objective:* Provide a clean, idiomatic developer experience for custom agents with authenticated trust channels.

#### Key Deliverables:
1. **Packaged Python SDK (`agentfirewall` on PyPI):**
   - Clean API: `@firewall.guard(tool_name="...", sensitive_args=[...])` and `ContextScope`.
   - **No Client-Manufactured Trust:** Remove client ability to self-assign `Label.TRUSTED`. Trust is assigned only via authenticated user input channels.
2. **LangGraph & LangChain Adapter:**
   - Pre-built `GuardedToolNode` for LangGraph state graphs.
   - Automatically propagates taint across multi-step agent tool nodes.

#### Required Tests:
- End-to-end multi-turn LangGraph agent completing benign workflows (`B01`–`B12`) with 100% utility.
- Attempting to pass forged `label: trusted` via SDK is rejected with validation error.

#### Acceptance Gate:
- Python SDK installs cleanly via `pip install agentfirewall`.
- LangGraph integration verified against 12 benign utility scenarios with 0 false blocks.

---

### Workstream 3 — Governance & Observability: Human Approvals & Tamper-Evident Logs (Weeks 9–11)

*Objective:* Implement exact-action human approvals and tamper-evident audit logging with secret redaction.

#### Key Deliverables:
1. **Exact-Action Human Approval Gate:**
   - Binds approvals to: `session_id`, `tool_name`, `canonical_argument_hash` (SHA-256 of sorted JSON), single-use nonce, and expiration (300s).
   - Revalidation immediately before execution: Changing any argument invalidates approval and triggers `BLOCK`.
2. **Tamper-Evident Audit Store:**
   - Cryptographic HMAC-SHA256 hash chaining on all log records.
   - Secret redaction filter masking passwords, API tokens, and private keys.

#### Required Tests:
- Parameter tampering test: Altering an argument after human approval triggers an immediate `BLOCK`.
- Replay test: Resubmitting an approval nonce fails closed.
- Audit log integrity test: Altering a byte in past logs is detected by the verification script.

#### Acceptance Gate:
- Exact-action approvals prevent 100% of parameter-modification attacks.
- Audit logs contain 0 exposed API keys or plaintext passwords.

---

### Workstream 4 — Cybersecurity Intelligence & Advisory Threat RAG (Weeks 12–14)

*Objective:* Ingest authoritative cybersecurity frameworks into a centralized knowledge layer and deploy asynchronous advisory RAG.

#### Key Deliverables:
1. **Curated Threat Knowledge Base:**
   - Pre-compiled taxonomies of **MITRE ATLAS (`AML.T####`)**, **OWASP Agentic Top 10 (`ASI##`)**, and **OWASP LLM 2025**.
   - Structured vulnerability records linking **CWE** and **CISA KEV** entries.
2. **Asynchronous Advisory Threat RAG Service:**
   - Out-of-band service querying the threat knowledge base to enrich audit logs and explain blocks to SOC analysts.
   - **Strict Invariant:** RAG layer has zero access to policy evaluation and can never override a `BLOCK`.

#### Required Tests:
- Knowledge base poisoning test: Adversarial prompt injected into threat feed does not affect policy decisions.
- Performance test: Advisory RAG queries execute asynchronously without adding latency to synchronous tool checks.

#### Acceptance Gate:
- Audit events display accurate MITRE ATLAS and OWASP Agentic technique tags.
- In-memory policy checks remain $< 0.05\text{ ms}$ under heavy RAG query load.

---

### Workstream 5 — Advanced Capabilities: VisualGuard, Multi-Agent & Dynamic Red-Teaming (Weeks 15+)

*Objective:* Deliver multimodal security (VisualGuard OCR), cross-agent taint propagation, and dynamic red-teaming.

#### Key Deliverables:
1. **VisualGuard MVP:** Local OCR text extraction from screenshots; extracted text labeled `Label.UNTRUSTED` and fed into `TaintedContext`.
2. **Agent-to-Agent Cryptographic Taint Tokens:** JWT-based taint headers passed across multi-agent swarms.
3. **Automated Dynamic Red-Teaming:** CI/CD pipeline using Promptfoo / Garak to continuously test the firewall against novel adversarial mutations.

---

## 2. Comprehensive Security Testing & Attack Simulation Suite

Agent Firewall mandates an automated 5-tier testing pyramid to guarantee security without regressing utility:

```
                  ┌───────────────────────────────┐
                  │ Tier 5: Threat RAG Integrity  │
                  │ Anti-Poisoning & Injection    │
                  ├───────────────────────────────┤
                  │ Tier 4: Formal Invariants     │
                  │ Bounded Model Checking (k=3)  │
                  ├───────────────────────────────┤
                  │ Tier 3: Adversarial Fuzzing   │
                  │ F1-F7 Mutation Suite (109 cs) │
                  ├───────────────────────────────┤
                  │ Tier 2: Benchmark Matrix      │
                  │ 24 Attacks, 12 Benign Tasks   │
                  ├───────────────────────────────┤
                  │ Tier 1: Unit & Integration    │
                  │ 54 Core Pytest Suites         │
                  └───────────────────────────────┘
```

### 2.1 Testing Specifications & Coverage Goals

| Test Tier | Focus & Method | Target Metrics | Frequency |
| :--- | :--- | :--- | :--- |
| **Tier 1: Unit & Integration** | Exhaustive pytest suites across all core modules (`guard`, `policy`, `provenance`, `labels`, `tools`, `audit`). | 100% Pass Rate, > 95% Code Coverage | Every Git Commit / Pre-Push |
| **Tier 2: Benchmark Matrix** | End-to-end evaluation against 24 attack scenarios (`A01`–`A24`, including A21) and 12 benign tasks (`B01`–`B12`). | **Combined ASR = 0.0% (24/24 blocked)**, **Benign Utility = 100.0% (12/12)**, **False Blocks = 0** | Every PR / Daily Build |
| **Tier 3: Adversarial Fuzzing** | Deterministic and random-seed fuzzing across 7 mutation families (F1 Substring, F2 Extension, F3 Normalization, F4 Path Tricks, F5 Structure, F6 Tool Names, F7 Laundering). | **0 Bypasses** across all 109 test cases | Every PR Merge |
| **Tier 4: Formal Invariants** | Bounded exhaustive sequence verification (`check_policy`) evaluating tool permutations up to depth $k=3$. | **0 Invariant Violations** across 20,000+ sequences | Release Tag / Milestone |
| **Tier 5: Threat RAG Integrity** | Knowledge base poisoning tests: inject adversarial instructions into threat feed fixtures; verify policy decisions remain unaffected. | **0 Policy Alterations**, **0 XSS/RCE**, **< 0.05ms Enforcement Latency** | Every Knowledge Base Sync |

---

## 3. Strict Audit Conclusion & Implementation Gate

> [!IMPORTANT]
> **AUDIT COMPLETE — NO IMPLEMENTATION INITIATED**  
> In strict accordance with the product directive:
> - All repository files remain in an unmodified, pristine read-only state.
> - No code changes, dependency upgrades, or branch merges have occurred.
> - All audit and architecture documents have been written directly to `docs/audit/`.
> - **Engineering implementation is strictly on hold awaiting user review and architectural approval.**
