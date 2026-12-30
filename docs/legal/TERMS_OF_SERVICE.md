# Terms of Service (DRAFT — Requires Legal Review)

**Effective Date:** `[OWNER INPUT REQUIRED]` (set upon public release)  
**Operator / Legal Entity:** `[OWNER INPUT REQUIRED]` (confirm individual maintainers vs. registered entity)  
**Governing Law / Jurisdiction:** `[OWNER INPUT REQUIRED]` (review with legal counsel)  
**General Support:** [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com)  
**Security Reports:** [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com)

> **Draft Notice:** This document is a draft requiring review by qualified legal counsel before public release. No warranty, SLA, or certified compliance is granted.

## 1. Software Scope
AgentFirewall (`v2.0.0`) is open-source security software licensed under the **MIT License** (`Copyright (c) 2026 Mohan Mallempudi and Vignesh Koustubha Dhar Appana`; see [LICENSE](../../LICENSE)) that provides deterministic `ALLOW` / `ASK` / `BLOCK` policy evaluation, provenance tracking, personal automation boundaries, Device Privacy Guard defaults, OS-level subprocess isolation primitives, Consumer AI MV3 browser protection, and MCP reverse-proxy enforcement for supported Windows 10/11 (x64) and Ubuntu 24.04 / WSL2 workflows.

## 2. User Responsibilities
You are responsible for:
- Securing your local environment, runtime/admin tokens, and API keys.
- Reviewing configuration changes before approving `agentfirewall wrap --yes` or enabling plugins.
- Configuring OS-level isolation for workloads with unrestricted host access.
- Complying with applicable laws and third-party provider terms when using external LLM or threat-intelligence services.

## 3. Security Limitations & Honest Boundaries
- Installing AgentFirewall does **not** by itself protect an AI agent. Operations must be routed through AgentFirewall's proxy or guarded adapters.
- Direct host binaries, unwrapped MCP servers, and native OS capture APIs outside the proxy boundary are not intercepted by AgentFirewall.
- Third-party platform hooks (for example, Antigravity hooks) may fail open on host crashes or timeouts; wrapped MCP proxy routing remains the authoritative boundary.

## 4. Third-Party Integrations & Dependencies
AgentFirewall integrates with user-chosen tools, MCP servers, LLM providers, and optional public threat-intelligence feeds. Those third-party services are governed by their own terms and privacy policies.

## 5. Acceptable Use
You must not use AgentFirewall to bypass security controls of systems you do not own or lack authorization to test, or to distribute malicious code.

## 6. Updates & Availability
No fixed update cadence, uptime guarantee, or remediation SLA is promised. Software updates should be verified via `agentfirewall update-verify` before installation.

## 7. Disclaimer of Warranties & Limitation of Liability
Consistent with the MIT License (`LICENSE`), AgentFirewall is provided **"AS IS"**, without warranty of any kind, express or implied, including merchantability, fitness for a particular purpose, or non-infringement. `[OWNER INPUT REQUIRED]` (counsel to confirm alignment with jurisdiction-specific liability terms before public commercial distribution.)
