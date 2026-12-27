# Changelog

All notable changes to AgentFirewall are documented here.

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
