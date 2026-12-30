# Security Policy

## Project Status Notice

**AgentFirewall `v2.0.0`** is a local-first, provenance-aware AI-agent security firewall providing deterministic `ALLOW` / `ASK` / `BLOCK` policy enforcement, MCP reverse-proxy routing, Device Privacy Guard defaults, emergency lockdown, Consumer AI MV3 browser protection, and tamper-evident HMAC-chained audit logging. It has undergone internal adversarial reviews; no independent external third-party penetration test, fixed remediation SLA, or warranty is implied.

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.0.0` | Supported (latest release) |
| `1.0.0` | Previous stable release (security fixes land on `main` / `2.x`) |
| Earlier pre-release / prototype tags | Unsupported |

## Scope of the Security Boundary

We welcome responsible reports covering:

- **Policy, Taint & Provenance Bypasses:** Gaps in `ALLOW` / `ASK` / `BLOCK` enforcement, taint propagation, or argument provenance validation.
- **Device Privacy Guard Bypasses:** Circumvention of default decisions (`ASK`: screenshot, screen recording, desktop streaming, camera, microphone, accessibility/UI automation; `BLOCK`: clipboard reads, keystroke capture, input monitoring, browser data extraction, unknown sensitive capabilities).
- **Consumer AI Browser Extension (`integrations/browser_extension/`):** MV3 permission overreach, content-script privilege escalation, closed Shadow DOM or interception bypasses, loopback origin spoofing, or secret/raw-prompt leakage.
- **PQC & Keystore (`src/firewall/pqc.py`, `pqc_keystore.py`):** Hybrid KEM/signature downgrade, nonce/context misuse, backup resurrection of compromised keys, or metadata tampering.
- **MCP Proxy, Isolation & Recovery:** Paths that bypass `proxy-stdio`, container/sandbox escapes, approval replay/TOCTOU, CRL bypass, or lockdown recovery flaws.
- **Dashboard & Credential Handling:** Auth/CSRF/XSS issues, secret leakage in logs/errors/diagnostics, or weak defaults.
- **Dependency Vulnerabilities:** Known vulnerabilities affecting packages declared in `pyproject.toml` (authoritative Python dependency manifest) or `dashboard/package.json`.

## Known Limitations

- Direct unwrapped host processes, shell commands, or native OS capture APIs (`BitBlt`, `GetClipboardData`, `SetWindowsHookEx`, `/dev/video0`, `CoreGraphics`) executing outside AgentFirewall require OS-level isolation and are **not** guaranteed to be intercepted by Python pattern matching alone.
- Antigravity plugin hooks can fail open on host crash or timeout; wrapped `agentfirewall proxy-stdio` MCP routing is the authoritative boundary.
- macOS is not supported in v2.0.0; Windows 10/11 (x64) and Linux (Ubuntu 24.04 / WSL2) are the supported v2.0.0 platforms.

## Reporting a Vulnerability

- **Dedicated Security Email:** [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com)
- **RFC 9116 `security.txt`:** [`https://agentfirewall-website.vercel.app/.well-known/security.txt`](https://agentfirewall-website.vercel.app/.well-known/security.txt)
- **Preferred GitHub Channel:** Report suspected vulnerabilities privately via **GitHub Private Vulnerability Reporting** under the **Security** tab of `Taint-Tracking-Firewalls-for-Agents/AgentFirewall` (when enabled on the repository).
- **General Support Only (Not for Vulnerabilities):** [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com) — use this address only for general installation, usage, or non-security questions.
- **Do Not Open Public Issues for Active Exploits or Secrets:** Never post unpublished exploit payloads, API keys, tokens, or private user data in public issues or pull requests.
- **Include:** Affected component/file, mode/stage, minimal reproduction steps, observed vs. expected behavior, and impact assessment.

## Safe Harbor & Good-Faith Research

We will not pursue legal action against researchers who follow this policy in good faith:

- Avoid accessing, modifying, or deleting data belonging to other users or third-party AI providers.
- Test against local instances or your own accounts only — do not run automated scanning or denial-of-service against external services.
- Keep potential vulnerabilities confidential until a fix is released or coordinated disclosure is agreed.

## Disclosure & Coordination

Project maintainers (**Mohan Mallempudi** and **Vignesh Koustubha Dhar Appana**) coordinate security triage, fixes, and disclosure timing together. Target initial acknowledgment is best-effort within **72 hours** (no legally binding SLA is implied for this volunteer-maintained open-source project). Security fixes and credits (when opted in) are communicated via release notes and `CHANGELOG.md` after verification.

## Supply-Chain & Reproducible Dependency Verification

- Authoritative Python dependency manifest: `pyproject.toml`, locked reproducibly with `uv.lock` (`uv lock --check`).
- CycloneDX 1.5 SBOMs: `docs/release/SBOM_{python,dashboard,website}_cyclonedx.json` (verified in CI via `python scripts/generate_sboms.py --check`).
- Release checksums and signing status: `docs/RELEASE_SIGNING.md` and `SHA256SUMS.txt` on each GitHub Release.
