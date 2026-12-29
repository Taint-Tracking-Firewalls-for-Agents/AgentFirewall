# Changelog

All notable changes to AgentFirewall are documented here.

## [2.0.0] — 2026-12-29 (Latest Release)

### Added
- **Universal Consumer AI Browser Guard (MV3, Chrome & Edge):**
  - Local-first extension (`integrations/browser_extension/`) protecting free and paid consumer accounts on ChatGPT (`chatgpt.com`, `chat.openai.com`), Claude (`claude.ai`), Google Gemini (`gemini.google.com`), and consumer Microsoft Copilot (`copilot.microsoft.com`, `copilot.com`) with zero API keys required.
  - Closed Shadow DOM banners, `ALLOW` / `ASK` / `BLOCK`, 15-second single-use prompt-bound approvals, attachment checks (sensitive filename blocks, `<=256 KiB` text scan, 25-file batch cap warning), Copilot manual `Ctrl+A` delete fallback, optional loopback metadata sync, and `19/19` passing automated tests.
  - Live-verified signed in on Chrome `159.0.8154.113` (all 4 providers, offline disconnect/recovery cycle, F5/SW/browser restart persistence) plus unpacked load in Microsoft Edge.
- **Redesigned Command Center Dashboard (`dashboard/`) & Public Website (`website/`):**
  - Unified dark/light theme (WCAG AA contrast), native dark-mode vector motion intro, motion graphics, `External Issue (s2) -> fetch_issue -> run_shell [BLOCK]` preview, and closing quote.
  - Accessibility improvements: skip link, `aria-current`, `aria-pressed`, modal `Tab` focus trap, Event Inspector focus restore, and form label associations.
  - Live public website deployed to `https://agentfirewall-website.vercel.app/`.
- **Threat Intelligence, Hybrid Neural RAG & Standards PQC:**
  - Offline-first 9-feed SSRF-safe threat-intel suite (`nvd`, `osv`, `cisa_kev`, `cwe`, `capec`, `mitre_attack`, `mitre_atlas`, `owasp_genai`, `owasp_top10`) and hybrid SQLite FTS5 + local ONNX `BAAI/bge-small-en-v1.5` (384d) RRF retrieval (`can_authorize: False`, strictly advisory).
  - Native `cryptography>=48.0` IETF X-Wing (`ML-KEM-768 + X25519 + SHA3-256`), FIPS 204 `ML-DSA-65` + Ed25519 hybrid signatures, and encrypted PKCS#8/SPKI keystore (`SLH-DSA` unavailable in `cryptography 51.0.1`).
- **Repository Hygiene & Verification:**
  - Added `.github/dependabot.yml`, `CODE_OF_CONDUCT.md`, `CITATION.cff`, feature request template, `CI / browser-extension` job, and updated `THIRD_PARTY_NOTICES.md` (`tokenizers==0.23.3` = Apache-2.0).
  - Resolved CodeQL alerts #12–#16 with exact origin set equality tests in `tests/test_consumer_ai_protection.py`.
  - Verified **472/472 unique Python tests** (Windows & Ubuntu 24.04/WSL2), **24/24 Vitest**, **19/19 MV3**, and fresh unsigned `v2.0.0` release artifacts with matching `SHA256SUMS.txt`.

## [1.0.0] — 2026-12-26 (Stable Release)

### Added
- **Stable v1.0.0 Core Security Engine & Deterministic Enforcement:**
  - Single-snapshot authorization across `evaluate_single()` and `evaluate_batch()` eliminating TOCTOU windows across lockdown, rate/task limits, external-call budgets, capabilities, policy evaluation, taint, and provenance.
  - Shared `_should_taint_allow()` parity rule across single and batch paths (taints registered untrusted outputs and `workspace_read_allow` / `workspace_search_allow` / `workspace_test_command_allow`; keeps non-I/O `host_control_plane_allow` UI updates and registered `trusted` outputs clean).
  - Immutable `Segment` (`frozen=True`) and `tuple`-backed `TaintedContext.snapshot()` / `restore()` for full atomic rollback of sticky taint state on mid-batch or persistence failures.
  - Structured HTTP `503` (`E_FIREWALL_UNAVAILABLE`) fail-closed handling for grant-store, audit-log, provenance-graph, and session-persistence failures.
  - Narrow, schema-validated Antigravity host control-plane allowlist (`src/firewall/host_control.py`: exact `antigravity:update_focus` / `update_steps`, raw length caps, Unicode control/bidi/line-separator rejection, `call_mcp_tool` anti-impersonation check).
  - Hardened HMAC-verified `WorkspaceGrantStore` (`src/firewall/workspace_scope.py`) with full `/src/firewall/`, `/src/proxy/`, `/policies/`, `/integrations/antigravity/scripts/`, `plugin.json`, `hooks.json`, and `mcp_config.json` self-protection across root and subdirectory `workspace_root`s plus multi-key path validation.
  - Audit redaction for free-text `focus` / `title` keys alongside existing secret and device-privacy scrubbing.
- **Packaging, Onboarding & Lifecycle (`v1.0.0`):**
  - Windows-independent runtime paths (`resolve_engine_runtime_paths()`), fail-closed legacy CWD DB conflict detection, bundled `proxy/policies/default.yaml`, CLI `--version`, supervised `start`/`stop`/`restart`/`health`, `repair`, `upgrade`, and data-preserving `uninstall --confirm`.
  - Standalone Windows executable (PyInstaller, unsigned with `SHA256SUMS.txt`), Python wheel, source distribution, CycloneDX 1.5 SBOMs, `LICENSE` (MIT), and `THIRD_PARTY_NOTICES.md`.
  - Hardened Antigravity `integrations --repair-scripts` and `integrations --configure-hooks` workflows with SHA-256 verified backups and symlink defenses.
- **Command Center Dashboard & Documentation:**
  - Next.js Command Center (`v1.0.0`) with approval workflow, safe UI preferences, read-only Protected Security Core panel, 3-tier coverage boundaries, and honest Preview Fixtures toggle.
  - `docs/DATA_PRIVACY_INVENTORY.md`, `docs/WINDOWS_AND_LINUX_INSTALL.md`, `docs/legal/` drafts (`[OWNER INPUT REQUIRED]`), `CONTRIBUTING.md`, `SECURITY.md`, and `.github/` templates.
