# Document 03 — Competitive Landscape, Product Feature Evaluation & Cybersecurity Threat Framework Integration

**Project:** Agent Firewall  
**Auditor Role:** Senior AI Security Strategist, Market Researcher & Technical Product Architect  
**Scope:** Competitive analysis of 12 enterprise AI security platforms, authoritative cybersecurity framework evaluation (CVE, NVD, CWE, ATT&CK, ATLAS, CAPEC, OWASP, CISA KEV, CVSS v4.0, NIST), threat intelligence RAG architecture, and feature investment verdicts (**Build Now**, **Build Later**, **Drop**).

---

## 1. Competitive Landscape Analysis (2026 Enterprise Reality)

The market for AI security has dramatically shifted between 2024 and 2026. Initially dominated by simple "prompt filter gateways" that scanned user chat messages with secondary LLMs, the enterprise market has matured into **AI Agent Runtime Security**. As models gained tool-calling capabilities and autonomous multi-step execution loops, legacy prompt filters proved too slow, expensive, and blind to indirect prompt injection.

Below is an evidence-based technical review of **12 primary competitors**, clearly distinguishing publicly documented capabilities, unverified claims, demonstrated limitations, and publicly available pricing.

---

### 1.1 Competitor Profiles (12 Enterprise Platforms)

#### 1. Lakera Guard (Acquired by Check Point)
* **Overview:** Enterprise runtime security API and prompt injection detector, creator of the Gandalf benchmark. Acquired by Check Point in late 2024.
* **Publicly Documented Capabilities:** Real-time sub-50ms API endpoint scanning text inputs and outputs for direct prompt injection, jailbreaks, PII leakage, and toxic content. Over 100 languages supported.
* **Unverified Capabilities:** Deep multi-turn agent state tracking; tool-argument provenance.
* **Demonstrated Limitations:** **Stateless payload scanning.** Lakera evaluates individual string payloads in isolation. It cannot track whether an argument inside a tool call was influenced by an untrusted email read 5 steps earlier or by the user's initial prompt. It lacks a deterministic policy engine and cannot perform argument-level provenance overrides.
* **Pricing (Publicly Known):** Enterprise tier starting ~$30,000/year; developer tier available.
* **Verification Source & Date:** [appsecsanta.com](https://appsecsanta.com), [lakera.ai](https://lakera.ai) (Verified Nov 2026).

#### 2. Zenity
* **Overview:** Dedicated enterprise AI agent governance and runtime security platform.
* **Publicly Documented Capabilities:** Live discovery of enterprise AI agents ("Shadow AI" and Copilot Studio), AI Security Posture Management (AISPM), inline runtime boundaries intercepting unauthorized tool actions, long-horizon multi-step governance, and tamper-evident audit logging for SIEMs (Microsoft Sentinel).
* **Unverified Capabilities:** Fine-grained token/character-level taint propagation across intermediate file storage.
* **Demonstrated Limitations:** Focuses heavily on identity- and resource-based RBAC rather than character/token-level taint tracking. Does not perform fine-grained argument provenance overrides.
* **Pricing (Publicly Known):** Custom enterprise pricing (typically high 5-to-6 figures annual contract value).
* **Verification Source & Date:** [zenity.io](https://zenity.io), [helpnetsecurity.com](https://helpnetsecurity.com) (Verified Nov 2026).

#### 3. NVIDIA NeMo Guardrails
* **Overview:** Open-source conversational and execution guardrail framework developed by NVIDIA.
* **Publicly Documented Capabilities:** Uses Colang modeling language to enforce conversational flows and execution rails. Features experimental IORails for validating tool calls and results against JSON schemas. Native integration with NVIDIA NIM microservices.
* **Unverified Capabilities:** Zero-latency enforcement without secondary model inference.
* **Demonstrated Limitations:** **Significant latency overhead.** Frequently invokes secondary LLM calls (self-check input, self-check output, branch routing), adding 200ms–1,200ms per step. Relies on heuristic LLM checks rather than deterministic formal verification. Does not track taint across files or storage.
* **Pricing:** Open source (Apache 2.0); enterprise support via NVIDIA AI Enterprise ($4,500/GPU/yr).
* **Verification Source & Date:** [github.com/NVIDIA/NeMo-Guardrails](https://github.com/NVIDIA/NeMo-Guardrails), [docs.nvidia.com](https://docs.nvidia.com) (Verified Nov 2026).

#### 4. Meta LlamaFirewall (Purple Llama)
* **Overview:** Open-source security framework designed for developers building agentic and coding workflows with Llama models.
* **Publicly Documented Capabilities:** Three core modular scanners: **PromptGuard 2** (direct and indirect injection detection), **AlignmentCheck** (chain-of-thought auditor inspecting internal reasoning steps before action execution), and **CodeShield** (static analysis for generated code).
* **Unverified Capabilities:** Deterministic policy enforcement, argument provenance, or runtime tool interception.
* **Demonstrated Limitations:** Evaluates reasoning tokens and static text/code; has no declarative policy engine, no argument-level provenance verification, and no taint tracking across tool calls or file systems.
* **Pricing:** Open source (Permissive Llama Community License).
* **Verification Source & Date:** [github.com/meta-llama/PurpleLlama](https://github.com/meta-llama/PurpleLlama) (Verified Nov 2026).

#### 5. Palo Alto Networks (Prisma AIRS / Protect AI)
* **Overview:** Comprehensive AI security platform integrating Palo Alto's network perimeter defense with Protect AI's MLSecOps capabilities.
* **Publicly Documented Capabilities:** Model vulnerability scanning (scanning weights and pickle files), API runtime intercept proxies, automated AI red-teaming, and governance for Model Context Protocol (MCP) servers.
* **Unverified Capabilities:** In-process microsecond argument-level taint tracking.
* **Demonstrated Limitations:** Heavy gateway architecture designed for large corporate networks. Relies on network proxy pattern and heuristic inspection rather than fine-grained dynamic data provenance.
* **Pricing:** Enterprise contract bundled with Prisma Cloud / Strata subscriptions.
* **Verification Source & Date:** [paloaltonetworks.com](https://paloaltonetworks.com), [pan.dev](https://pan.dev) (Verified Nov 2026).

#### 6. SentinelOne (Prompt Security)
* **Overview:** Endpoint and browser-based AI security platform acquired by SentinelOne.
* **Publicly Documented Capabilities:** Browser extensions and endpoint network filters monitoring employee interactions with generative AI tools (ChatGPT, Claude, Copilots), PII/secret data loss prevention, and discovery of unauthorized "Shadow AI".
* **Unverified Capabilities:** Backend agent tool-call policy enforcement in autonomous multi-step loops.
* **Demonstrated Limitations:** Optimized for human-to-LLM endpoint interactions and desktop browsing rather than securing backend autonomous agent execution pipelines.
* **Pricing:** Enterprise per-seat licensing via SentinelOne Singularity platform.
* **Verification Source & Date:** [prompt.security](https://prompt.security), [sentinelone.com](https://sentinelone.com) (Verified Nov 2026).

#### 7. Cisco AI Defense (formerly Robust Intelligence)
* **Overview:** AI risk auditing, validation, and runtime defense platform acquired by Cisco in late 2024 for ~$400M.
* **Publicly Documented Capabilities:** Automated adversarial stress-testing of models pre-deployment and inline API protection against adversarial attacks, prompt injections, and model drift.
* **Unverified Capabilities:** Character-level taint tracking in autonomous multi-agent tool execution.
* **Demonstrated Limitations:** Built around model-level risk scoring and pre-deployment testing rather than fine-grained execution-tier access control for autonomous agents.
* **Pricing:** High-tier enterprise contracts.
* **Verification Source & Date:** [cisco.com](https://cisco.com), [robustintelligence.com](https://robustintelligence.com) (Verified Nov 2026).

#### 8. Lasso Security
* **Overview:** Developer-focused LLM cybersecurity startup providing an inline runtime firewall and SDK.
* **Publicly Documented Capabilities:** Python and TypeScript SDKs intercepting LLM prompts and responses to detect prompt injection, jailbreaks, toxic speech, and API credential leakage.
* **Unverified Capabilities:** Bounded formal verification; taint propagation across persistent storage.
* **Demonstrated Limitations:** Focuses on prompt filtering and API token scanning; does not track data taint across tools or evaluate argument provenance.
* **Pricing:** Tiered SaaS pricing based on monthly API request volume.
* **Verification Source & Date:** [lasso.security](https://lasso.security) (Verified Nov 2026).

#### 9. Promptfoo
* **Overview:** Industry-standard open-source CLI and library for LLM evaluation, prompt testing, and automated red-teaming.
* **Publicly Documented Capabilities:** Automated generation of adversarial test matrices (jailbreaks, injections, SSRF, PII extraction), grading of model responses, and CI/CD security regression testing.
* **Demonstrated Limitations:** Promptfoo is a **testing and evaluation harness**, not an inline runtime firewall. (Note: Agent Firewall can utilize Promptfoo as an offline red-team test driver).
* **Pricing:** Open source (MIT License); Enterprise tier available for team collaboration.
* **Verification Source & Date:** [promptfoo.dev](https://promptfoo.dev) (Verified Nov 2026).

#### 10. CalypsoAI
* **Overview:** Enterprise AI security and observability gateway for large-scale enterprise model routing and governance.
* **Publicly Documented Capabilities:** Centralized policy management, model-agnostic routing, telemetry analytics, and rule-based prompt scanning.
* **Demonstrated Limitations:** Operates at the network gateway layer; lacks deep inspection of agent internal tool arguments and multi-step execution graphs.
* **Pricing:** Enterprise annual subscription.
* **Verification Source & Date:** [calypsoai.com](https://calypsoai.com) (Verified Nov 2026).

#### 11. Arthur AI (Arthur Shield)
* **Overview:** Model monitoring and hallucination/injection detection firewall.
* **Publicly Documented Capabilities:** Real-time hallucination scoring, toxic language detection, and prompt injection filtering for chat applications.
* **Demonstrated Limitations:** Primarily tailored for text-in/text-out conversational monitoring rather than autonomous tool-calling execution loops.
* **Pricing:** Tiered SaaS based on API calls.
* **Verification Source & Date:** [arthur.ai](https://arthur.ai) (Verified Nov 2026).

#### 12. Amazon Bedrock Guardrails (with Automated Reasoning Checks)
* **Overview:** Fully managed cloud guardrails service from AWS for generative AI models and agents.
* **Publicly Documented Capabilities:** Content filtering, denied topics, word filters, sensitive data redaction, and **Automated Reasoning checks** using formal mathematical logic to verify model outputs against policy documents without hallucination. Integrates into AWS agent tool-calling lifecycles via hooks.
* **Unverified Capabilities:** Self-hosted on-premises deployment outside AWS; sub-millisecond in-process evaluation.
* **Demonstrated Limitations:** Tightly bound to the AWS ecosystem. Does not provide portable open-source sidecars for local agents. Does not perform fine-grained token-level argument provenance tracking.
* **Pricing:** Pay-as-you-go based on units processed ($0.75 per 1,000 text units).
* **Verification Source & Date:** [aws.amazon.com/bedrock/guardrails](https://aws.amazon.com/bedrock/guardrails) (Verified Nov 2026).

---

### 1.2 Competitive Positioning Matrix

| Platform | Taint Tracking across Tools | Argument Provenance (Stage 2) | Deterministic Policy Engine | Latency Overhead | Formal Policy Verification | Deployment Model |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Agent Firewall (Current Repo)** | **In-Memory (`TaintedContext`)** | **Yes (`arg_is_trusted_v2`)** | **Yes (YAML Table Lookup)** | **< 0.05 ms** | **Yes (Bounded $k=2$)** | **Local Python Prototype** |
| **Agent Firewall (Planned Platform)**| **Out-of-Process + Multi-Agent** | **Yes (Token Match + DAG)** | **Yes (Declarative Tiers)** | **< 0.1 ms (Local IPC)** | **Yes (Expanded Bounded)** | **MCP Proxy / Sidecar / SaaS** |
| **Lakera Guard** | No (Stateless scan) | No | Heuristic classifiers | ~30 - 50 ms | No | Cloud API |
| **Zenity** | Coarse-grained (Agent identity) | No | Rule-based RBAC | ~20 - 50 ms | No | Enterprise SaaS |
| **NVIDIA NeMo Guardrails** | No | Partial (JSON schema validation) | Colang + Secondary LLM | ~200 - 800 ms | No | Open Source / Microservice |
| **Meta LlamaFirewall** | No | No | No (Model-based scanners) | ~50 - 200 ms | No | Open Source |
| **Palo Alto Prisma AIRS** | No | No | Gateway policies | ~50 - 150 ms | No | Enterprise Cloud |
| **SentinelOne Prompt Security** | No | No | Endpoint DLP rules | ~10 - 30 ms | No | Endpoint Agent |
| **Amazon Bedrock Guardrails** | No | No | Rules + Automated Reasoning | ~50 - 150 ms | Yes (Formal Logic Output) | AWS Managed Service |

---

### 1.3 Differentiating Existing Capabilities from Planned Capabilities

To maintain intellectual and technical honesty, we must explicitly separate what is already working in the repository today from what is planned on the roadmap:

#### Already Operational in the Codebase Today:
- Microsecond in-memory deterministic policy evaluation (`Policy.evaluate` running in $< 0.05\text{ ms}$).
- Character- and token-level argument provenance matching (`arg_is_trusted_v2` with NFKC normalization and zero-width rejection).
- Dynamic in-memory taint accumulation across tool outputs (`TaintedContext`).
- Bounded formal verification script (`verify.py`) verifying invariant adherence across 2,048 sequences of depth $k=2$.
- Deterministic 109-case adversarial mutation fuzzer (`fuzz.py`).

#### Planned / Not Yet Implemented (Do NOT claim as current advantages):
- Out-of-process MCP Reverse Proxy (`agentfirewall-mcp`).
- Multi-agent cryptographic taint propagation across agent swarms.
- Transformation DAG engine tracking taint through LLM paraphrasing.
- Automated dynamic threat feed synchronization (CVE, NVD, CISA KEV).
- Tamper-evident cryptographic hash chaining on audit logs.
- VisualGuard OCR ingestion pipeline.

---

## 2. Authoritative Cybersecurity Knowledge Bases & Threat Frameworks Evaluation

To evolve Agent Firewall into a mature enterprise platform, it must not invent proprietary terminology when authoritative cybersecurity frameworks already define weaknesses, attack patterns, and vulnerabilities.

Below is an exhaustive technical evaluation of the 13 authoritative sources:

| Source | Scope & Publisher | Licensing & Format | Update Mechanism | Primary Role in Agent Firewall |
| :--- | :--- | :--- | :--- | :--- |
| **1. CVE (Common Vulnerabilities and Exposures)** | Standardized dictionary of known software vulnerabilities (MITRE/CISA). | Public Domain (CC0); JSON 5.1 schema via CVE List API. | Continuous real-time updates via GitHub & REST API. | **Advisory & Supply Chain:** Scan tools, MCP servers, and Python dependencies for vulnerable components (`ASI04`). |
| **2. NVD (National Vulnerability Database)** | Vulnerability database with CVSS scoring, CWE tagging, and CPE matching (NIST). | Public Domain (US Gov); REST API v2.0 (JSON). | Hourly/daily automated synchronization. | **Vulnerability Enrichment:** Enriches CVE alerts with official CVSS scores and weakness taxonomy. |
| **3. CWE (Common Weakness Enumeration)** | Formal taxonomy of software security flaws and system weaknesses (MITRE). | Open terms; XML and JSON downloads (CWE v4.16+). | Periodic releases (quarterly). | **Classification Taxonomy:** Categorize Agent Firewall detections into standard weakness classes (`CWE-78`, `CWE-1427`). |
| **4. MITRE ATT&CK** | Knowledge base of adversary tactics and techniques for enterprise networks (MITRE). | Creative Commons BY 4.0; STIX 2.1 JSON via GitHub. | Bi-annual major releases (v15/v16). | **Post-Exploitation Correlation:** Maps tool actions (shell, exfiltration) to enterprise adversary techniques (`T1059`, `T1567`). |
| **5. MITRE ATLAS** | Threat landscape for AI/ML systems mapping adversarial tactics and techniques (MITRE). | Creative Commons BY 4.0; STIX 2.1 JSON repository. | Continuous community updates; AI-specific techniques. | **Core Threat Taxonomy:** Directly labels prompt injection (`AML.T0051`), jailbreaks (`AML.T0054`), and evasion in telemetry. |
| **6. CAPEC (Common Attack Pattern Enum.)** | Dictionary of common attack patterns used by adversaries (MITRE). | Creative Commons BY 4.0; XML/JSON. | Periodic releases. | **Attack Simulation & Fuzzing:** Guides red-team mutation generators (e.g., `CAPEC-670` Prompt Injection). |
| **7. OWASP Web Top 10** | Standard awareness document for web application security (OWASP). | Creative Commons BY-SA 4.0; Markdown/JSON. | Periodic 3-4 year cadence (2021 current). | **Developer Security Baseline:** Hardens Streamlit dashboard and API gateway against `A03` Injection and `A01` Broken Access. |
| **8. OWASP LLM Top 10 (2025 Release)** | Top 10 critical security risks for GenAI applications (OWASP GenAI Project). | Creative Commons BY-SA 4.0; Markdown/JSON. | Late 2024 / 2025 Release. | **Advisory & Compliance:** Benchmarking coverage against `LLM01` (Prompt Injection), `LLM06` (Excessive Agency), etc. |
| **9. OWASP Agentic Top 10** | Emerging security standard for autonomous AI agents (OWASP Agentic Security). | Creative Commons BY-SA 4.0; GitHub repo. | Living community standard (2025/2026). | **Primary Architecture Alignment:** Direct alignment with `ASI01` (Goal Hijack), `ASI02` (Tool Misuse), `ASI06` (Memory Poisoning). |
| **10. OWASP API Security Top 10** | Top vulnerabilities in modern APIs (OWASP). | Creative Commons BY-SA 4.0; Markdown/JSON. | 2023 edition current. | **Tool Argument Validation:** Enforcing Object-Level and Property-Level Authorization on tool parameters. |
| **11. CISA KEV (Known Exploited Vulnerabilities)**| Catalog of vulnerabilities actively exploited in the wild (CISA). | Public Domain (US Gov); Daily JSON/CSV feed. | Daily automated updates. | **High-Priority Alerting:** Flag high-risk CVEs present in agent environments that require immediate policy blocking. |
| **12. FIRST CVSS (v3.1 / v4.0)** | Standardized vulnerability severity scoring system (FIRST). | Open specification; formula calculators. | v4.0 officially adopted. | **Severity Scoring:** Calculates normalized risk scores for audit events and telemetry dashboards. |
| **13. NIST AI RMF (AI 100-1) & SP 800-218** | Federal AI Risk Management Framework & Secure Software Development (NIST). | Public Domain (US Gov); PDF/XML guidance. | Living NIST publications. | **Enterprise Governance:** Maps policy controls to the "Govern, Map, Measure, Manage" AI risk lifecycle. |

---

### 2.2 Correcting Faulty Security Assumptions Regarding Threat Intelligence

Earlier planning documents made several overly optimistic assumptions about threat intelligence feeds. We explicitly correct them here:

1. **Not all authoritative feeds are cryptographically signed:** While CISA and MITRE provide reliable HTTPS downloads, most CVE and NVD feeds do not provide PGP/GPG signatures for individual records. TLS/HTTPS guarantees transport integrity, but not publisher identity if an upstream CDN or API gateway is compromised.
2. **Regex-based prompt-injection sanitization is NOT an impenetrable boundary:** Attempting to sanitize retrieved threat text via regexes (e.g. searching for `"Ignore previous instructions"`) is fundamentally vulnerable to evasion, homoglyphs, and base64 encodings. **Regexes must be treated only as defense-in-depth.**
3. **Retrieved threat records remain UNTRUSTED DATA:** Even a record downloaded from MITRE or NIST must be treated as untrusted data. An advisory describing a real-world prompt injection attack will literally contain prompt-injection payload strings! If fed directly to an LLM, the model can still be hijacked.
4. **CISA KEV presence must NOT trigger automatic policy blocks:** If an agent tool happens to reference or interact with an application that has an active CVE in CISA KEV, automatically blocking the agent tool causes catastrophic false positives. CISA KEV presence must inform risk scoring and advisory alerts, leaving blocking decisions to explicit declarative policy rules.
5. **Cross-Framework Mappings: Official vs Proposed:**  
   - *Official Mappings:* MITRE explicitly maintains official bidirectional mappings between **CWE and CAPEC**, and NVD provides official mappings between **CVE and CWE**.
   - *Agent Firewall Created / Proposed Mappings:* Mappings between **MITRE ATLAS (AML.T####) ◄──► OWASP Agentic (ASI##) ◄──► CWE** are currently analytical associations created by the Agent Firewall research team. They must be validated through peer review rather than presented as official industry mappings.

---

## 3. Operational Routing: Enforcement vs Advisory vs Testing

```
┌────────────────────────────────────────────────────────────────────────┐
│                   CYBERSECURITY KNOWLEDGE ROUTING                     │
├────────────────────────────────────────────────────────────────────────┤
│ 1. RUNTIME ENFORCEMENT ENGINE (Deterministic, In-Memory, < 0.05 ms)    │
│    • MITRE ATLAS (AML.T0051 Indirect Prompt Injection, AML.T0054)      │
│    • OWASP Agentic Top 10 (ASI01 Goal Hijacking, ASI02 Tool Misuse)     │
│    • CWE Core Exploit Signatures (CWE-78 Command, CWE-1427 Taint)     │
│    Role: Real-time interception, rule evaluation, and BLOCK verdicts.  │
├────────────────────────────────────────────────────────────────────────┤
│ 2. ADVISORY INTELLIGENCE & RAG LAYER (Asynchronous, Semantic, Cloud)  │
│    • CVE & NVD (Known vulnerable packages, tool dependencies)          │
│    • CISA KEV (Actively exploited vulnerabilities)                     │
│    • FIRST CVSS v4.0 (Risk scoring calculation)                        │
│    • NIST AI RMF (Compliance mapping and risk reporting)               │
│    Role: Enriches audit logs, explains blocks to human operators,      │
│          suggests declarative policy rules, and alerts on CVEs.        │
├────────────────────────────────────────────────────────────────────────┤
│ 3. SECURITY TESTING & RED-TEAM HARNESS (Offline / CI/CD)               │
│    • CAPEC (Adversarial attack pattern generation)                     │
│    • MITRE ATLAS Case Studies (Real-world adversarial replays)         │
│    • OWASP Benchmark Test Suites                                       │
│    Role: Powers the automated red-team fuzzer (F1-F7) and regressions. │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Evaluation of Proposed Product Pillars & Features

Below is the updated evaluation of all proposed features across the 7 product pillars from Part 2. Every feature is assigned an explicit verdict:
- **Build Now:** Critical for the initial production launch; directly establishes core differentiation and security integrity.
- **Build Later:** High-value for enterprise expansion; schedule for Phase 2 or Phase 3.
- **Drop:** Net-negative, cost-prohibitive, theoretically flawed, or redundant with existing commodities.

---

### Pillar 1: Instruction Intelligence

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **Context-Level Taint Tracking** | Currently implemented via `TaintedContext`. Tracks data labels (`TRUSTED`, `UNTRUSTED`) per segment. | **Build Now** | The core foundational pillar of the entire product. Directly addresses OWASP `ASI01` and `LLM01:2025`. |
| **Argument-Level Provenance** | Currently implemented via `arg_is_trusted_v2`. Verifies tool arguments against trusted segments using token-level matching. | **Build Now** | Essential differentiator. Solves the False Positive problem (100% utility in benchmark B05–B12). |
| **Storage & Multi-Turn Laundering (`TaintStore`)** | Tracks file paths and persistent state across `write_file` and `read_file`. | **Build Now** | Required to prevent second-order laundering (`CWE-1427`, `AML.T0051.001`). Must be hardened against arbitrary directories. |
| **Multi-Agent / Agent-to-Agent Provenance** | Pass taint context and cryptographic tokens when one agent delegates a subtask to another agent. | **Build Later** | Addresses OWASP `ASI07` (Insecure Inter-Agent Communication). Vital for multi-agent workflows (LangGraph, CrewAI). |
| **Taint Propagation via Transformation DAG** | Track taint through intermediate summarization, translations, and JSON extractions via a Directed Acyclic Graph. | **Build Later** | Solves the LLM summarization loss problem, but requires structured token span mapping. |
| **LLM-Based Intent Classification** | Using an LLM to guess whether an instruction was intended by the user. | **DROP** | **Violates Core Principle.** Introducing an LLM into the decision path destroys determinism, adds 500ms latency, and re-exposes the system to adversarial jailbreaking. |

---

### Pillar 2: Action Security

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **Tool Guard & Interception Proxy** | Inline interception of all tool calls before execution. | **Build Now** | Core enforcement boundary preventing OWASP `ASI02` (Tool Misuse). Must be moved out-of-process. |
| **Deterministic Declarative Policy Engine** | YAML-based rules mapping tools to tiers (`read_only`, `local_write`, `external`, `network_read`) and actions (`allow`, `ask`, `block`). | **Build Now** | Provides zero-latency, mathematically auditable security policies adhering to Least Privilege (`CWE-284`). |
| **Formal Policy Verification (`verify.py`)** | Bounded model checking ensuring policy invariants are mathematically impossible to violate. | **Build Now** | High enterprise appeal: provable security guarantees for compliance. |
| **Human-in-the-Loop (HITL) Approvals** | Interactive approval mechanism for `ASK` verdicts via Dashboard, Slack, or webhook. | **Build Now** | Recommended by NIST AI RMF and OWASP `ASI03` for sensitive actions. |
| **Dynamic Least-Privilege Permissions (ABAC/RBAC)** | Scoping agent permissions based on user identity, organizational role, and resource attributes. | **Build Later** | Critical for enterprise multi-tenancy, but unnecessary for single-tenant SDK. |
| **Automated Model Permission Granting** | Allowing an LLM to dynamically grant itself permissions based on task complexity. | **DROP** | **Catastrophic Security Flaw (`LLM06:2025 Excessive Agency`).** The LLM must NEVER expand its own permission envelope. |

---

### Pillar 3: VisualGuard — Multimodal Security

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **OCR Text Extraction -> Taint Ingestion** | Run local, lightweight OCR (e.g. Tesseract, Apple Vision, or PaddleOCR) on screenshots/images ingested by the agent. Label extracted text as `Label.UNTRUSTED` and feed into `TaintedContext`. | **Build Now (Phased)** | **Highly Feasible & Pragmatic.** Achieves immediate protection against visual prompt injections (`AML.T0051`) without expensive VLM inference on every frame. |
| **Visual Provenance Tracking** | Trace proposed tool arguments back to OCR-extracted text tokens. | **Build Later** | Follows directly from OCR extraction; requires spatial bounding-box association. |
| **Continuous VLM Video/Frame Inspection** | Running a heavyweight multimodal model (e.g. GPT-4o or Nemotron-VL) on every 60fps video frame. | **DROP** | **Prohibitively Expensive & High Latency.** Adds \$0.05/sec in inference cost and seconds of latency. Unviable for real-time desktop agents. |

---

### Pillar 4: Security Intelligence — RAG & Threat Knowledge

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **Curated AI Threat Intelligence Knowledge Base** | Ingestion of structured MITRE ATLAS (`AML.T####`) and OWASP Agentic (`ASI##`) taxonomies into local knowledge store. | **Build Now** | Essential for standardizing audit log explanations and alert correlation in enterprise SIEMs. |
| **Enforcement Taint Labeling for RAG** | Retrieved RAG chunks from unvetted documents or web indexes are automatically ingested with `Label.UNTRUSTED`. | **Build Now** | Directly prevents RAG poisoning (`LLM08:2025`, `ASI06`). Trivial to implement within current architecture. |
| **Advisory Threat Explanations & Policy Suggestions**| Asynchronous RAG querying threat records to enrich audit logs, explain risks, and suggest declarative policy rules. | **Build Later (Phase 2)**| High value for SOC analysts, but must run asynchronously outside the critical execution path. |
| **Automated CVE / CISA KEV Vulnerability Ingestion**| Automated synchronization with NVD API v2.0 and CISA KEV to alert on vulnerable agent dependencies. | **Build Later (Phase 3)**| Valuable for agent supply chain defense (`ASI04`), but non-critical for line-rate runtime blocking. |
| **LLM-Overriding Policy via RAG** | Allowing retrieved security documents to override a hardcoded `BLOCK` policy decision. | **DROP** | **Violates Deterministic Invariant.** Threat intelligence must only inform human analysts, never weaken an active security block. |

---

### Pillar 5: Governance and Centralized Monitoring

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **Centralized Security Dashboard** | Industrial Cockpit (Streamlit / React) showing live checks, blocked attacks, and scenario traces. | **Build Now** | Already implemented in prototype (`app/`); essential for visual demonstrations and operator oversight. |
| **Tamper-Proof Audit Logging** | JSONL structured logs with cryptographic hashing per event, recording tool, args, rule, and tainted sources. | **Build Now** | Essential for incident response, NIST AI RMF, and SOC2 compliance. |
| **Agent Identity & Registry** | Registering agent IDs, versions, authorized tool sets, and owner metadata. | **Build Later** | Addresses OWASP `ASI03` (Identity Abuse); needed for enterprise scale. |
| **Multi-Tenant Org & Role Management** | RBAC, tenant isolation, SSO/SAML integration for enterprise teams. | **Build Later** | Enterprise tier requirement (Phase 3). |

---

### Pillar 6: Security Testing & Attack Simulation

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **Adversarial Mutation Fuzzer (F1–F7)** | Existing red-team suite in `src/redteam/fuzz.py` generating 109 deterministic test cases across 7 families. | **Build Now** | Already built and verified! Essential regression testing suite. |
| **Automated Benchmark Matrix (ASR & Utility)** | 24 attacks, 12 benign fixtures measuring ASR, utility, and overhead. | **Build Now** | Core empirical proof point mapped to MITRE ATLAS techniques. |
| **Automated Test Generation from CAPEC & ATLAS** | Dynamically compiling new attack test cases from MITRE ATLAS and CAPEC attack patterns. | **Build Later** | Keeps red-team test suites aligned with newly discovered industry exploits. |

---

### Pillar 7: Developer Integrations

| Feature | Assessment & Technical Feasibility | Verdict | Justification |
| :--- | :--- | :---: | :--- |
| **Python SDK (`agentfirewall` PyPI package)** | Clean, idiomatic Python decorator and client library (`@guard`, `client.check()`). | **Build Now** | Primary developer adoption vector. Enables immediate integration into custom Python agents. |
| **Model Context Protocol (MCP) Proxy** | An inline JSON-RPC proxy sitting between MCP-compliant clients (Claude Desktop, Cursor) and MCP tool servers. | **Build Now** | **Highest Strategic Value.** MCP is the universal open standard for agent tools. Allows Agent Firewall to protect *any* MCP agent without code modification! |
| **LangChain / LangGraph Middleware Adapter** | Native callback handler and tool wrapper for LangChain and LangGraph ecosystems. | **Build Now** | Taps into the largest open-source agent developer community. |
| **High-Performance FastAPI Sidecar Daemon** | Out-of-process REST/gRPC service for cross-language agents (TypeScript, Go, Java). | **Build Later** | Required for non-Python enterprise environments. |

---

## 5. Summary of Strategic Verdicts

```
┌────────────────────────────────────────────────────────────────────────┐
│                          STRATEGIC VERDICTS                            │
├────────────────────────────────┬───────────────────┬───────────────────┤
│           BUILD NOW            │    BUILD LATER    │       DROP        │
│          (Phase 1 MVP)         │ (Enterprise / V2) │  (Anti-Patterns)  │
├────────────────────────────────┼───────────────────┼───────────────────┤
│ • Out-of-Process MCP Proxy     │ • Advisory Threat │ • LLM Intent      │
│ • Deterministic Policy Engine  │   RAG Intelligence│   Classifiers     │
│ • Hardened Provenance (v2)     │ • Agent-to-Agent  │ • Model Self-     │
│ • Python SDK (@guard)          │   Provenance      │   Permissions     │
│ • LangChain/LangGraph Adapter  │ • Multi-Tenant    │ • Continuous VLM  │
│ • VisualGuard via OCR          │   RBAC & SSO      │   Frame Scanning  │
│ • RAG Taint Ingestion          │ • Automated CVE & │ • LLM Policy      │
│ • Curated ATLAS/OWASP Taxonomies│   CISA KEV Sync   │   Overrides via   │
│ • F1-F7 Red-Team Regression    │ • CAPEC Test Gen  │   RAG             │
│ • Tamper-Proof Audit JSONL     │ • FastAPI Sidecar │                   │
└────────────────────────────────┴───────────────────┴───────────────────┘
```
