# Engineering Ownership & Repository Review — AgentFirewall v1.0.0 Preparation

**Date:** 2026-12-25  
**Repository:** `C:\Users\mohan\.gemini\antigravity\scratch\Taint-Tracking-Firewalls-for-Agents`  
**Branch:** `beta/agentfirewall-first-release`  
**Project Owners:** **Mohan Mallempudi** and **Vignesh Koustubha Dhar Appana**  
**Package Version:** `0.1.0b1` (unchanged)

> **Transparency note:** No commit history, dates, or individual manual contributions are fabricated. All existing work and untracked files were preserved untouched.

---

## 1. Actual Repository Structure
- **Core Python package (`src/`):** `firewall/` (policy, evaluator, provenance graph, device privacy, approvals, identity, registry, tool guard, detection, self-protect, WS4 intel, copilot, tasks), `proxy/` (server, cli, onboarding, mcp_proxy, egress, ssrf, isolation, updates, telemetry, vault), `agent/`, `redteam/`.
- **Command Center (`dashboard/`):** Next.js `16.5.3` (React `19.3.1`, TypeScript, Tailwind CSS v4, Vitest `5.1.2`).
- **Platform integrations (`integrations/`):** `antigravity/`, `cursor/`, `claude-code/` (preserving existing `mcp-wrapper.example.json` templates).
- **Tests (`tests/`):** Full Windows + Linux WSL2 suites (`257 passed, 0 failed, 0 skipped`).
- **Docs (`docs/`):** Installation, operations, compatibility, readiness, signing, release checklist, architecture, walkthrough, data inventory, `docs/legal/` (drafts), and `docs/audit/` (milestone reports).
- **Verification & deployment:** `benchmarks/`, `policies/`, `deploy/`, `.github/` (CI workflow, PR & issue templates), `examples/`, `app/` (legacy Streamlit UI).
- **Local/demo media artifacts (should NOT be committed to public release):** `agentguard_*.mp4`, `*.mp3`, `voice_samples/`, `andrew_sections*/`, `devpost_screenshots/`, `chrome_shot_profile*`, `render_*.py`, `generate_*.py`, `take_*.py`, `test_tts.ps1`, `"witch main"`. *(Preserved on disk; not moved or deleted.)*

---

## 2. Changes Made in This Pass
- **Created [docs/ARCHITECTURE.md](../ARCHITECTURE.md):** Concise architecture diagram and rationale for all 9 key design decisions.
- **Created [docs/TECHNICAL_WALKTHROUGH.md](../TECHNICAL_WALKTHROUGH.md):** End-to-end tool-call trace covering `ALLOW`/`ASK`/`BLOCK`, approvals, Device Privacy Guard, audit failure HTTP `503`, engine-unavailable behavior, lockdown/recovery, and enforcement boundaries.
- **Updated [README.md](../../README.md):** Linked `docs/ARCHITECTURE.md` and `docs/TECHNICAL_WALKTHROUGH.md` alongside existing security, privacy, legal, and release docs.
- **Created this report:** `docs/audit/ENGINEERING_OWNERSHIP_AND_REPOSITORY_REVIEW.md`.
- **Source code & dependencies:** **Unchanged** (no behavior changes, no dependency upgrades, no version bump).

---

## 3–5. Documentation, Code Quality & GitHub Readiness Findings
- **Public documentation:** Complete chain from `README.md` → `ARCHITECTURE.md` → `TECHNICAL_WALKTHROUGH.md` → `AGENT_INSTALL_GUIDE.md` → `SECURITY.md` → `DATA_PRIVACY_INVENTORY.md` → `docs/legal/` (single canonical drafts) → `CONTRIBUTING.md` → `CHANGELOG.md` → `V1_RELEASE_CHECKLIST.md`.
- **Owner attribution:** Accurately credits **Mohan Mallempudi** and **Vignesh Koustubha Dhar Appana** (`pyproject.toml`, `SECURITY.md`, `docs/ARCHITECTURE.md`).
- **GitHub hygiene:** `.github/workflows/ci.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, and `.github/ISSUE_TEMPLATE/bug_report.md` are in place.
- **Cleanup recommendation before public commit (owner decision):** Exclude local video/audio/voice/screenshot scripts and `"witch main"` from staging (keep locally or move to an archive folder outside the repo).

---

## 6. Git History Assessment
Latest commits on `beta/agentfirewall-first-release` (prior to current uncommitted work):
- `6bf565b` `fix(security): sanitize audit events and add CI`
- `13b9016` `fix(security): hash model identifier and sanitize telemetry in LLMAgent`
- `8abae86`–`76fa921` — WS0 hardening, MIT license switch, Streamlit Cloud fixes
- `23a3530`–`c233e6a` — README architecture diagram and initial `SECURITY.md`

---

## 7. Proposed Logical Commit Plan (Not Executed)

| # | Proposed Commit Message | Actual Files / Directories | Purpose & Dependencies |
| --- | --- | --- | --- |
| 1 | `build(packaging): add pyproject.toml, update .gitignore and CI` | `pyproject.toml`, `.gitignore`, `.github/workflows/ci.yml`, `deploy/` | Authoritative package metadata, CI matrix, Docker build |
| 2 | `feat(firewall): add shared evaluator, MCP registry, provenance, and audit storage` | `src/firewall/` (core engine modules, excl. `device_privacy.py`), `src/agent/llm_agent.py` | Authoritative server-side policy/taint engine; foundation for proxy & tests |
| 3 | `feat(proxy): add Security Engine server, MCP reverse proxy, isolation, and updates` | `src/proxy/` (excl. Phase 2 `repair` additions if split), `app/` | Enforcement runtime, sandbox isolation, Ed25519 update verifier |
| 4 | `feat(privacy): implement Device Privacy Guard and identity-bound evaluator checks` | `src/firewall/device_privacy.py`, `src/firewall/evaluator.py`, `tests/test_device_privacy_guard.py` | Phase 1 & 1.1 capability-aware `ASK`/`BLOCK` defaults; depends on #2 |
| 5 | `feat(onboarding): add CLI lifecycle, WSL2 detection, and approval-gated repair` | `src/proxy/onboarding.py`, `src/proxy/cli.py`, `tests/test_p2_*.py` | Phase 2 agent-managed install & lifecycle; depends on #3–#4 |
| 6 | `feat(integrations): add native Antigravity, Cursor, and Claude Code plugins` | `integrations/`, `tests/test_native_plugins.py` | Platform plugin manifests, fail-closed hooks, portable launcher; depends on #5 |
| 7 | `feat(dashboard): add Next.js 16 Command Center with CSRF-protected BFF and a11y fixes` | `dashboard/` (`next@16.5.3`, `vitest@5.1.2`, `0` npm vulns) | Informational operator UI; depends on #3 |
| 8 | `test: add security, adversarial, WS4 threat-intel, and lockdown suites` | Remaining `tests/test_*.py` | Regression & adversarial coverage across #2–#6 |
| 9 | `docs: add architecture, walkthrough, privacy inventory, legal drafts, and templates` | `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/`, `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` | Public-ready docs, drafts, and audit evidence; depends on #1–#8 |

---

## 8–10. Remaining Owner Decisions, Validation & Blockers
- **Validation in this pass:** Documentation-only change (source code and dependencies untouched); link verification script executed below. Prior full baselines remain **Windows `257/257`**, **Linux WSL2 `257/257`**, **Policy verifier `2,048/4,096/0`**, **Dashboard `npm audit: 0 vulnerabilities` / `tsc` clean / Vitest `17/17` / `next build` `15/15`**.
- **Owner decisions before release:**
  1. Legal counsel review of `docs/legal/` and completing `[OWNER INPUT REQUIRED]` placeholders.
  2. Decide which local media/demo files to keep outside public commits.
  3. Approve executing the proposed commit plan and pushing `beta/agentfirewall-first-release` for remote GitHub Actions CI (+ macOS validation).
  4. Generate offline production Ed25519 signing keys.
  5. Optional interactive Antigravity UI test (global plugin remains **`"disabled": true`**).
  6. Approve `0.1.0b1 → 1.0.0` version bump and any PyPI / Vercel / marketplace publishing.
- **Restrictions confirmed:** No Git staging, commits, pushes, tags, merges, deployments, publishing, signing-key generation, version bumps, or file deletions performed.
