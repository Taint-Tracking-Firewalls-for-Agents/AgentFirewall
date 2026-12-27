# AgentFirewall v1.0.0 — Dependency Security Audit Report

**Date:** 2026-12-25  
**Repository:** `C:\Users\mohan\.gemini\antigravity\scratch\Taint-Tracking-Firewalls-for-Agents`  
**Package Version:** `0.1.0b1` (unchanged)  
**Dependency Changes Made:** **None** (all findings either have no upstream fix yet or require SemVer-major upgrades outside a low-risk patch window).

---

## 1. Python Environment (`uvx pip-audit`)
- **Command:** `uvx pip-audit --path .venv\Lib\site-packages --format json --output "$env:TEMP\afw_pip_audit.json"`
- **Exit code:** `1` (`Found 1 known vulnerability in 1 package`)
- **Packages scanned:** `72` (`0` vulnerabilities in core runtime deps declared in `pyproject.toml`)

| Package | Version | Scope | Advisory | Fix Available | Details & Release Implication |
| --- | --- | --- | --- | --- | --- |
| `pillow` | `13.0.0` | **Optional / legacy dashboard & dev icon generation** *(not in core `pyproject.toml` deps)* | `CVE-2026-137940` (`GHSA-rr9w-vmjp-9cg9`) | **None (`[]`)** | `ImageMath` integer overflow (`INT32_MIN / -1`) causing a hardware divide exception on crafted mode-`I` images. AgentFirewall's core Security Engine and MCP proxy do not invoke `ImageMath` on untrusted images. **Low release risk for core engine; track upstream patch.** |

- **Core Python runtime dependencies:** **0 known vulnerabilities** across `PyYAML`, `requests`, `pydantic`, `jsonschema`, `starlette`, `uvicorn`, `python-dotenv`, `openai`, and optional `cryptography`.
- **Note on non-runtime license:** `edge-tts==7.3.1` (`LGPLv3`) is present in `.venv` for demo voiceover scripts only (not declared in `pyproject.toml`).

---

## 2. Dashboard (`npm audit` in `dashboard/`)
- **Command:** `cd dashboard && npm audit --json`
- **Exit code:** `1`
- **Counts:** `0 info`, `0 low`, `2 moderate`, `1 high`, `2 critical` (`5 total`)

| Package | Range | Direct? | Scope | Severity | Fix Available | Advisories |
| --- | --- | --- | --- | --- | --- | --- |
| `postcss` | `<=8.5.22` | No | **Production / build transitive** (via `next`) | **high** | `next@16.5.3` (**SemVer-major**) | XSS via unescaped `</style>` in CSS stringify; arbitrary `.map`/file read via attacker-controlled `sourceMappingURL` |
| `next` | `9.3.4-canary.0 - 16.3.0-preview.10` | Yes | **Production direct** | **moderate** | `next@16.5.3` (**SemVer-major**) | Transitive `postcss` advisory above |
| `tinypool` | `<=2.1.1` | No | **Dev-only** (via `vitest`) | **critical** | `vitest@5.1.2` (**SemVer-major**) | Prototype pollution gadget in worker/`run()` options → RCE |
| `@vitest/mocker` | `<=4.1.11` | No | **Dev-only** (via `vitest`) | **moderate** | `vitest@5.1.2` (**SemVer-major**) | Path traversal / arbitrary file read & unauthenticated mock registration |
| `vitest` | `0.0.95 - 4.1.10` | Yes | **Dev-only direct** | **critical** | `vitest@5.1.2` (**SemVer-major**) | Transitive `tinypool` & `@vitest/mocker` advisories above |

### Release Implications & Recommended Follow-Up
- **No broad SemVer-major upgrades performed** in this audit pass to avoid breaking the validated `Next.js 15.5.31` / `Vitest 3.2.7` setup without full regression testing.
- **Dev-only (`vitest`/`tinypool`/`@vitest/mocker`):** Not bundled into the production Next.js app, though developers running untrusted tests locally should schedule an isolated upgrade to `vitest@5.1.2` in a dedicated PR.
- **Production/build (`next`/`postcss`):** Plan a dedicated PR upgrading `next` to `>=16.5.3` (with full `tsc`, Vitest, `next build`, and browser QA) prior to public/hosted deployment.
- **Core Python engine:** Clean (`0` CVEs in core runtime deps). Only optional/transitive `pillow==13.0.0` has an unpatched `ImageMath` CVE.

---

## 3. Restrictions Compliance
- **No** permanent dependency changes made to `.venv`, `pyproject.toml`, or `dashboard/package.json` (`uvx pip-audit` ran in an ephemeral isolated environment).
- **No** Git staging, commits, pushes, tags, publishing, signing-key generation, version bumps, or file deletions performed.
