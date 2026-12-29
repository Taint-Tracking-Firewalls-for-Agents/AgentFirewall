# Privacy Policy (DRAFT — Requires Legal Review)

**Effective Date:** `[OWNER INPUT REQUIRED]` (set upon public release)  
**Operator / Legal Entity:** `[OWNER INPUT REQUIRED]` (confirm individual maintainers vs. registered entity)  
**Privacy & General Inquiries:** [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com)  
**Security Vulnerability Reports:** [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com)  
**Mailing Address:** `[OWNER INPUT REQUIRED]` (if required by applicable law)

> **Draft Notice:** This document is a draft prepared for legal review prior to public release. It does not certify compliance with GDPR, CCPA, HIPAA, SOC 2, COPPA, or any other regulatory framework.

## 1. Local-First Processing
AgentFirewall is a local-first AI-agent security tool. The project maintainers do **not** operate a hosted cloud account or central telemetry service for local installations.

## 2. Information Processed Locally
Depending on which features you enable, your local AgentFirewall instance processes:
- Tool invocation metadata (server ID, tool name, rule ID, deterministic verdict, automation mode, enforcement layer, and sanitized arguments).
- Provenance labels and session/task identifiers.
- Operator/agent identifiers, workspace grants (`workspace_grants.db`), automation boundary config, and SHA-256-hashed credential/approval records.
- Ten local SQLite stores under `~/.agentfirewall/data/` (audit, sessions, ops, provenance, registry, capabilities, tasks, threat intelligence, credential revocation list, and workspace grants) plus emergency lockdown state (`lockdown_state.json`).

**Device Privacy Guard:** By default, clipboard reads, keystroke capture, input monitoring, browser data extraction, and unknown sensitive capabilities are `BLOCK`ed; screenshots, screen recording, desktop streaming, camera, microphone, and accessibility automation require `ASK`. Sensitive media/credential keys (`clipboard`, `keystrokes`, `password`, `image`, `audio`, `video`, `buffer`, `content`, `text`, `_device_approval_token`, `_approval_nonce`, `operator_token`, and `dpgt_*` token strings) are redacted from audit logs.

See [DATA_PRIVACY_INVENTORY.md](../DATA_PRIVACY_INVENTORY.md) for the complete factual inventory.

## 3. External Services (Opt-In / User-Configured Only)
- **Threat-Intelligence Feeds (WS4):** Disabled at startup by default. When explicitly enabled or refreshed, AgentFirewall fetches public advisories over HTTPS with SSRF peer-IP validation:
  - **NVD** (NIST CVE API)
  - **OSV** (POST query sending package ecosystem, name, and version only)
  - **CISA KEV** (Known Exploited Vulnerabilities catalog)
  - **CWE** (Common Weakness Enumeration)
  - **CAPEC** (Common Attack Pattern Enumeration and Classification)
  - **MITRE ATT&CK** and **MITRE ATLAS**
  - **OWASP GenAI** and **OWASP Top 10:2025**
- **Local Neural Embedding Model (Opt-In `rag` extra):** When `fastembed` is installed and neural mode runs for the first time, the quantized `BAAI/bge-small-en-v1.5` ONNX model is downloaded once from Hugging Face Hub into the local cache. All subsequent embeddings and queries run **100% locally** with zero prompt upload. External `/embeddings` APIs are disabled unless explicitly opted in with `allow_external_egress=True`.
- **Consumer AI MV3 Browser Extension (`integrations/browser_extension/`):** Scans prompts, pastes, URLs, encodings, and browser-accessible text attachments **100% locally** in your browser. Stores only toggles, privacy preferences, counters, DOM compatibility health, and sanitized metadata events (zero raw prompts, secrets, files, or browsing history). Optional loopback sync (`http://127.0.0.1:<port>` or `http://localhost:<port>`) sends sanitized metadata only when explicitly enabled, keeping the bearer token in `chrome.storage.session` (`TRUSTED_CONTEXTS`).
- **LLM Providers:** If you configure an API key and invoke an LLM agent or optional planner, prompts/data sent to that provider leave your machine and are governed by that provider's own privacy policy.
- **Email / External MCP Servers:** Only contacted if you explicitly configure and enable them.

## 4. Retention & Deletion
All local runtime data lives under `~/.agentfirewall/` (or your custom `--home` directory). You can inspect and delete local data at any time:
- `agentfirewall uninstall --confirm` — removes runtime config while preserving audit logs, policies, and backups.
- `agentfirewall uninstall --confirm --purge-data` — permanently deletes local data, policies, audit logs, and backups under `~/.agentfirewall/`.

Backups stored outside `~/.agentfirewall/` must be removed separately.

## 5. Security Practices & Limitations
AgentFirewall uses distinct CSPRNG tokens, SHA-256/HMAC-SHA256 audit chains, restrictive local file permissions where supported, and fail-closed authorization for routed operations. No software eliminates all risk, and unwrapped host processes outside AgentFirewall's proxy boundary remain outside enforcement.

## 6. Children's Privacy
AgentFirewall is a general-purpose developer security tool not directed toward children under 13.

## 7. Contact
- **Privacy & General Inquiries:** [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com)
- **Security Vulnerability Reports:** [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com)

*(Note: No personal email addresses of maintainers are published in this document. Emails sent to the addresses above are handled only to respond to your inquiry or security report.)*
