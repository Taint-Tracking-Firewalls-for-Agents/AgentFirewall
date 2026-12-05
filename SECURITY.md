# Security Policy

## Research Prototype Notice

**AgentFirewall** is an experimental, early-stage cybersecurity research prototype intended for threat modeling, deterministic provenance evaluation, benchmarking, and interactive demonstration. It runs tool calls inside a simulated local sandbox and is **not** a production-hardened or independently audited security product. No warranty, security guarantee, or fixed remediation SLA is provided.

## Scope

We welcome responsible security reports covering:

- **Firewall Policy & Provenance Bypasses:** Unintended gaps in `ALLOW` / `ASK` / `BLOCK` enforcement, taint propagation, or argument provenance validation.
- **Tool Interception & Sandbox Boundaries:** Paths or execution flows that bypass the guard hook or escape the simulated local `Sandbox`.
- **Dashboard & Credential Handling:** HTML/script injection, accidental secret exposure, unsafe error reporting, or weak defaults in the Streamlit application or CLI runners.
- **Material Dependency Vulnerabilities:** Known vulnerabilities in third-party packages listed in `requirements.txt` that affect the prototype runtime.

## Reporting a Vulnerability

- **Preferred Channel:** Report suspected vulnerabilities privately via **GitHub Private Vulnerability Reporting** under the **Security** tab of `Taint-Tracking-Firewalls-for-Agents/AgentFirewall` (when enabled on the repository).
- **Do Not Open Public Issues for Active Exploits or Secrets:** Please do **not** post unpublished exploit details, working bypass payloads targeting live deployments, API keys, passwords, or private inbox data in public GitHub issues, pull requests, or discussions.
- **What to Include:**
  - Component or file affected and the firewall mode (`off`, `stage1`, `stage2`).
  - Minimal reproduction steps or test case showing the observed vs. expected behavior.
  - Impact assessment (within the simulated prototype scope vs. public demo host).

## Disclosure & Governance

Both project maintainers (**Mohan Mallempudi** and **Vignesh Koustubha Dhar Appana**) hold equal joint ownership and review authority over security fixes and disclosures. Please allow reasonable time for coordinated triage before any public disclosure.
