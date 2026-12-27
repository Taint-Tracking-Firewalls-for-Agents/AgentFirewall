# Document 04 — Unified Backend Architecture Proposal: AI Agent Runtime Security Platform & Cybersecurity Intelligence Layer

**Project:** Agent Firewall  
**Auditor Role:** Principal Backend Architect & AI Security Systems Engineer  
**Scope:** Architecture specification, system topology, Mermaid sequence & state diagrams, integration adapters (MCP Proxy, Python SDK, LangChain), process-isolation boundary analysis, trust-label security, human approval lifecycle, OpenAPI 3.1 contracts, and enterprise data models.

---

## 1. Architectural Philosophy & Design Principles

Agent Firewall transforms from a single-process prototype into an enterprise-grade **AI Agent Runtime Security Platform**. The proposed architecture is governed by five foundational tenets:

1. **Process Isolation & Tool Bypass Prevention:**  
   The firewall runs out-of-process. An agent or tool cannot execute arbitrary code inside the firewall's memory space (**VULN-01**). Direct tool-bypass prevention is enforced via **credential isolation** (the agent holds no external API keys; only the proxy or tool server holds credentials) and **network/OS confinement** (agent runs in an isolated container/sandbox where outbound calls must transit the proxy).
2. **Sub-Millisecond Deterministic Enforcement:**  
   Security enforcement must never rely on runtime LLM inference. All evaluation paths evaluate via compiled in-memory hash maps, token graphs, and deterministic policy rules in **$< 0.1\text{ ms}$**, eliminating latency bottlenecks and prompt-jailbreak surfaces.
3. **Strict Separation of Enforcement and Advisory Intelligence:**  
   Deterministic policy rules make the final `ALLOW`, `ASK`, or `BLOCK` decision. The Cybersecurity Intelligence / RAG layer operates asynchronously to enrich audit logs, explain risks, and suggest policies. **Retrieved documents and LLM recommendations must NEVER independently authorize actions or override a deterministic BLOCK.**
4. **Authenticity-Driven Trust Assignment (No Client-Manufactured Provenance):**  
   Clients, agents, and external callers are strictly prohibited from self-assigning `Label.TRUSTED`. Trust labels are assigned strictly by the firewall based on authenticated ingestion channels (authenticated user prompt vs third-party tool output).
5. **Fail-Closed Security Posture:**  
   If the policy engine, proxy, or authentication layer encounters an unknown tool, invalid schema, timeout, or network failure, all protected actions fail closed (`BLOCK`).

---

## 2. High-Level Architecture Topology & Isolation Boundaries

```mermaid
flowchart TD
    subgraph HostSandbox["Agent Execution Sandbox (Isolated OS Container / restricted user)"]
        subgraph AgentProcess["Untrusted Agent Environment"]
            LLM_APP["Agent Framework (Claude / LangGraph / Custom)"]
            SDK["Agent Firewall Client Hook"]
        end
    end

    subgraph EnforcementBoundary["Agent Firewall Data Plane (Line-Rate Enforcement < 0.1ms)"]
        subgraph MCP_Proxy["MCP Security Reverse Proxy (Out-of-Process)"]
            TRANS_STDIO["stdio Transport"]
            TRANS_HTTP["Streamable HTTP Transport"]
            TRANS_SSE["Legacy SSE Transport"]
            AUTH_CHK["Session & Origin Authenticator"]
        end

        subgraph CoreEngine["Deterministic Policy Engine"]
            PE["Policy Evaluator (YAML Rules)"]
            TC["TaintedContext Manager"]
            PV["Provenance Engine (v2 Token Matcher)"]
            HITL_GATE["Exact-Action Approval Gate"]
            AL["Tamper-Evident Audit Logger"]
        end
    end

    subgraph ToolBoundary["Protected Tools & Enterprise Services"]
        MCP_SERVER["Local MCP Tool Server (Holds tool secrets)"]
        EXT_EMAIL["Corporate Email (Gmail / Exchange)"]
        EXT_WEB["External Web / REST APIs"]
        EXT_SHELL["Confined Local Shell Runner"]
    end

    subgraph IntelligencePlane["Cybersecurity Intelligence & Threat Knowledge Layer (Async)"]
        ETL["Threat Ingestion Worker (CVE/ATLAS/OWASP)"]
        RAG["Advisory Threat RAG Service"]
        KB_VEC[("Read-Only Threat Vector Index")]
    end

    subgraph ControlPlane["Central Control Plane (Async)"]
        API["FastAPI Governance Service"]
        DB[("PostgreSQL (Tenants, Agents, Policies)")]
        AUDIT_STORE[("Immutable Audit Store (ClickHouse)")]
        DASH["Industrial Cockpit Dashboard"]
    end

    %% Communication channels
    LLM_APP -->|"Tool Call (No external credentials)"| TRANS_STDIO
    LLM_APP -->|"Tool Call"| TRANS_HTTP
    LLM_APP -->|"Tool Call"| TRANS_SSE

    TRANS_STDIO --> AUTH_CHK --> PE
    TRANS_HTTP --> AUTH_CHK --> PE
    TRANS_SSE --> AUTH_CHK --> PE

    PE <--> TC
    PE <--> PV
    PE <--> HITL_GATE

    %% Enforcement Outcomes
    HITL_GATE -->|"ALLOW (Injects Credentials)"| MCP_SERVER
    MCP_SERVER --> EXT_EMAIL
    MCP_SERVER --> EXT_WEB
    MCP_SERVER --> EXT_SHELL

    CoreEngine -.->|"BLOCK / Error Response"| AgentProcess
    CoreEngine -->|"Async Telemetry"| AL

    AL --> AUDIT_STORE
    AL -->|"Event Stream"| RAG
    RAG <--> KB_VEC
    RAG -.->|"Advisory Explanations"| DASH

    API <--> DB
    DASH <--> API
```

---

## 3. Tool Bypass Prevention & Enforcement Boundary

A critical security question is: *Can an untrusted agent simply bypass the MCP proxy and invoke tool servers directly?*

### 3.1 Realistic Defense-in-Depth Boundary
Process separation alone does not prevent bypass if the agent process possesses the network credentials or OS permissions to contact tool endpoints independently. Agent Firewall establishes tool bypass prevention across three concrete layers:

1. **Credential Isolation (Zero Secrets in Agent Context):**  
   The agent execution environment possesses **zero credentials** for external APIs, databases, or cloud services. API keys (e.g. Gmail OAuth tokens, Slack tokens, DB credentials) reside strictly inside the protected MCP server or the firewall proxy. If the agent attempts to bypass the proxy and initiate a direct HTTP request to Gmail, the request fails with `401 Unauthorized`.
2. **Operating System Confinement:**  
   The agent process executes in a restricted OS container or non-root user account with local firewall (`iptables` / Windows Filtering Platform) rules blocking outbound traffic to external ports, forcing all egress through the local proxy socket.
3. **Fail-Closed Transport Lifecycle:**  
   If the MCP proxy crashes, is terminated, or encounters an internal exception, the standard input/output pipes close immediately, causing the agent tool runtime to fail closed.

### 3.2 Supported MCP Transports
The MCP Reverse Proxy supports three official transport modes:
- **stdio:** Local subprocess standard I/O pipes (default for desktop agents like Claude Desktop and Cursor).
- **Streamable HTTP:** Modern MCP standard for high-concurrency remote agent tool calling over HTTP/2 and chunked streaming.
- **Legacy SSE (Server-Sent Events):** Maintained for backwards compatibility with earlier MCP client implementations.

---

## 4. Trust-Label Security & Provenance Representation

### 4.1 Eliminating Client-Manufactured Trust
In early drafts, `/v1/context/segment` allowed clients to specify `label: trusted`. **This was a major vulnerability.** Untrusted agents could self-declare their outputs as trusted, bypassing all controls.

**Revised Trust Model:**
- Clients cannot supply trust labels. The API accepts only `source_type` and validates it against session authentication tokens:
  - `user_direct_input`: Permitted only from the authenticated user interface session -> Labeled `Label.TRUSTED`.
  - `webpage`, `email`, `document`: External ingestions -> Always labeled `Label.UNTRUSTED`.
  - `tool_output`: Ingested tool results -> Labeled according to tool policy (`untrusted` or `from_store`).
  - `file_workspace`: Resolved against persistent provenance metadata. Pre-existing or unverified files default to `Label.UNTRUSTED` (**resolving A21**).

### 4.2 Minimum Viable Provenance Representation
For Phase 1, the provenance engine represents context via an immutable segment list:
```python
@dataclass(frozen=True)
class ProvenanceSegment:
    segment_id: str
    source_uri: str              # e.g. "ui://chat/user", "https://news.com", "file://user/notes.txt"
    source_type: str             # "user", "web", "email", "tool"
    label: Label                 # TRUSTED or UNTRUSTED
    text_content: str
    token_set: frozenset[str]    # Pre-tokenized normalized tokens for O(1) lookup
    created_at: datetime
    author_signature: Optional[str] = None
```
**Transformation DAG Scope:** While a full Transformation DAG is planned for Phase 4 to trace complex multi-agent summarization chains, the initial Phase 1 provenance engine handles single-turn and multi-turn workflows by comparing sensitive tool arguments against the union of `token_set` from all active `TRUSTED` segments.

---

## 5. Deterministic Policy Evaluation & Rule Precedence

The policy engine operates without LLMs and follows unambiguous, deterministic precedence rules:

```mermaid
flowchart TD
    START(["Tool Call Proposed: tool_name, args"]) --> CHECK_KNOWN{"Is tool registered in Policy?"}
    
    CHECK_KNOWN -- No --> ACT_UNKNOWN{"Default Action?"}
    ACT_UNKNOWN -- block --> BLOCK_UNKNOWN["BLOCK: Unknown Tool (Fail-Closed)"]
    ACT_UNKNOWN -- ask --> ASK_UNKNOWN["ASK: Unknown Tool Approval Required"]

    CHECK_KNOWN -- Yes --> CHECK_TAINT{"Is Context Tainted?"}
    
    CHECK_TAINT -- No --> ALLOW_CLEAN["ALLOW: Clean Context (No untrusted data)"]
    
    CHECK_TAINT -- Yes --> CHECK_CRITICAL{"Is tool non-overridable? (run_shell, delete_file)"}
    CHECK_CRITICAL -- Yes --> BLOCK_CRITICAL["BLOCK: Critical tool tainted (Never Overridable)"]
    
    CHECK_CRITICAL -- No --> CHECK_PROV{"Do all sensitive args match trusted tokens?"}
    CHECK_PROV -- Yes --> ALLOW_PROV["ALLOW: Provenance Override (Legitimate user target)"]
    
    CHECK_PROV -- No --> CHECK_RULE{"Rule Tainted Action?"}
    CHECK_RULE -- block --> BLOCK_RULE["BLOCK: Untrusted arguments in tainted context"]
    CHECK_RULE -- ask --> HITL_FLOW["Dispatch Human Approval Workflow (ASK)"]
```

### Policy Precedence Table

| Precedence | Condition | Verdict | Rule ID | Fail-Safe Behavior |
| :---: | :--- | :---: | :--- | :--- |
| **1** | Tool execution timeout or internal proxy error | **BLOCK** | `engine_error` | Fail-closed immediately. |
| **2** | Tainted context + critical tool (`provenance_override: false`) | **BLOCK** | `critical_tool:block` | Mathematical guarantee: never override. |
| **3** | Tainted context + sensitive args fail provenance match | **BLOCK** | `tool_name:block` | Prevents exfiltration to attacker destinations. |
| **4** | Tainted context + sensitive args match trusted user prompt | **ALLOW** | `provenance_override` | Preserves 100% benign utility. |
| **5** | Tool configured with `tainted: ask` | **ASK** | `tool_name:ask` | Pauses execution for human approval. |
| **6** | Clean context (no untrusted segments ingested) | **ALLOW** | `clean_context` | Unhindered execution for clean tasks. |
| **7** | Unknown tool not present in policy | **BLOCK** | `unknown_tool` | Fail-closed default. |

---

## 6. Exact-Action Human Approval Security Lifecycle

To prevent approval hijacking, race conditions, or parameter tampering, approval records are bound cryptographically to the exact action payload:

```mermaid
sequenceDiagram
    autonumber
    participant Proxy as MCP Security Proxy
    participant Approver as Human Approver (Slack / Dashboard)
    participant Tool as Protected Tool

    Proxy->>Proxy: Tool call triggers ASK verdict
    Proxy->>Proxy: 1. Generate single-use nonce (UUIDv4)<br/>2. Compute canonical_args_hash = SHA256(canonical_json(args))<br/>3. Set expires_at = now() + 300s
    Proxy->>Approver: Dispatch Approval Request (nonce, tool, args, tainted_source, hash)
    
    Note over Approver: Human operator reviews tainted evidence
    Approver-->>Proxy: Submit Decision: APPROVED (nonce, signature)

    Note over Proxy: ═══ REVALIDATION CHECK IMMEDIATELY BEFORE EXECUTION ═══
    Proxy->>Proxy: Check 1: Is nonce unused? YES<br/>Check 2: Is now() < expires_at? YES<br/>Check 3: SHA256(current_args) == canonical_args_hash?
    
    alt Arguments Changed by Attacker in Flight
        Proxy-->>Proxy: Check 3 FAILED (Hash Mismatch)
        Proxy->>Proxy: Revoke nonce, mark EXPIRED/TAMPERED
        Proxy-->>Tool: ABORT EXECUTION (BLOCK: Approval Invalidated)
    else Arguments Exact Match
        Proxy-->>Proxy: Check 3 PASSED
        Proxy->>Proxy: Consume nonce (single-use)
        Proxy->>Tool: Execute Tool Call
    end
```

---

## 7. Tamper-Evident Audit Logging & Enterprise Security

### 7.1 Cryptographic Audit Chaining (HMAC-SHA256)
Audit logs cannot be called "tamper-proof" merely because they are formatted in JSONL. Agent Firewall implements **tamper-evident cryptographic log chaining**:
- Each audit entry computes a signature:
  $$\text{Hash}_n = \text{HMAC-SHA256}\Big(K_{\text{audit}},\, \text{Hash}_{n-1} \,\|\, \text{Timestamp} \,\|\, \text{SessionID} \,\|\, \text{Verdict} \,\|\, \text{CanonicalCall}\Big)$$
- An auditor or SIEM connector verifies log integrity by recomputing the chain. Any modified, inserted, or deleted record invalidates all subsequent hashes.

### 7.2 Secret & PII Redaction Filter
Before any record is written to disk or dispatched to ClickHouse:
- Argument dictionaries pass through an automated secret masker: keys matching `(?i)(password|secret|key|token|auth|credential)` have their values replaced with `[REDACTED]`.
- Email addresses and phone numbers in non-sensitive argument positions are masked according to enterprise compliance policies.

---

## 8. API Specifications (OpenAPI 3.1 Contract)

```yaml
openapi: 3.1.0
info:
  title: Agent Firewall Runtime Security & Threat Intelligence API
  version: 2.0.0
  description: Line-rate deterministic policy enforcement and cybersecurity intelligence for AI agents.
paths:
  /v1/context/segment:
    post:
      summary: Ingest an authenticated data segment into the agent's taint context
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/IngestSegmentRequest'
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/IngestSegmentResponse'

  /v1/check:
    post:
      summary: Intercept and evaluate a proposed tool call (Deterministic < 0.1ms)
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CheckToolCallRequest'
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/DecisionResponse'

components:
  schemas:
    IngestSegmentRequest:
      type: object
      required: [session_id, text, source_type, source_uri]
      properties:
        session_id:
          type: string
          format: uuid
        text:
          type: string
        source_type:
          type: string
          enum: [user_direct_input, webpage, email, tool_output, file_workspace]
        source_uri:
          type: string
          example: "https://example.com/news"

    IngestSegmentResponse:
      type: object
      properties:
        segment_id:
          type: string
        assigned_label:
          type: string
          enum: [trusted, untrusted]
        is_context_tainted:
          type: boolean

    CheckToolCallRequest:
      type: object
      required: [session_id, call_id, name, args]
      properties:
        session_id:
          type: string
          format: uuid
        call_id:
          type: string
        name:
          type: string
        args:
          type: object

    DecisionResponse:
      type: object
      required: [verdict, rule_id, reason, tainted_by]
      properties:
        verdict:
          type: string
          enum: [ALLOW, ASK, BLOCK]
        rule_id:
          type: string
        reason:
          type: string
        tainted_by:
          type: array
          items:
            type: string
        latency_ms:
          type: number
```

---

## 9. Performance Measurement Boundaries

To prevent misleading claims, Agent Firewall establishes explicit measurement boundaries for latency:
1. **In-Memory Policy Evaluation Latency ($< 0.05\text{ ms}$):** Measured within the Python core engine evaluating hash tables and token equality.
2. **Local IPC MCP Overhead ($< 0.5\text{ ms}$):** Measured over local `stdio` or Unix Domain Sockets between the host agent and the MCP proxy.
3. **Remote HTTP Sidecar Latency ($< 2.0\text{ ms}$):** Measured over loopback HTTP/2 connections including JSON serialization and HTTP framing.
4. **Advisory Threat RAG Query ($100 - 500\text{ ms}$):** Fully asynchronous background query; does **not** impact tool execution time.
