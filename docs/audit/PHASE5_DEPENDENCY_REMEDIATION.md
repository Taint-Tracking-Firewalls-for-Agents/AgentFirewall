# AgentFirewall v1.0.0 — Phase 5 Dependency Vulnerability Remediation Report

**Date:** 2026-12-25  
**Repository:** `C:\Users\mohan\.gemini\antigravity\scratch\Taint-Tracking-Firewalls-for-Agents`  
**Package Version:** `0.1.0b1` (unchanged)

---

## 1. Dashboard Remediation (`npm audit`: `5 → 0 vulnerabilities`)

Performed targeted upgrades (did **not** use `npm audit fix --force`):
- `npm install next@16.5.3`
- `npm install -D vitest@5.1.2`

| Package | Before | After | Reason Selected |
| --- | --- | --- | --- |
| `next` | `15.5.31` | **`16.5.3`** | Resolves transitive `postcss` XSS & `sourceMappingURL` arbitrary file read advisories (compatible with React `19.3.1`) |
| `vitest` | `3.2.7` | **`5.1.2`** | Removes vulnerable `tinypool` and upgrades `@vitest/mocker` |
| `@vitest/mocker` | `3.2.7` | **`5.1.2`** | Fixes path traversal / unauthenticated mock registration |
| `tinypool` | `1.1.1` | **REMOVED** | Eliminates critical prototype pollution → RCE gadget |
| `postcss` | `8.5.35` | `8.5.35` | Resolved cleanly under `next@16.5.3` dependency tree (`npm audit` reports `0` vulnerabilities) |

### Compatibility & Build Notes
- Next.js `16.5.3` (Turbopack) auto-updated `dashboard/tsconfig.json` (`jsx: "react-jsx"` and added `.next/dev/types/**/*.ts` to `include`).
- Vitest `5.1.2` emitted a non-blocking warning about ESM syntax in `vitest.config.ts` loaded as CJS.
- Next.js `16.5.3` printed its standard anonymous telemetry notice (users can opt out with `NEXT_TELEMETRY_DISABLED=1` or `npx next telemetry disable`).
- `npm install` printed a non-blocking `allowScripts` notice for `esbuild@0.28.2` (`postinstall`).

---

## 2. Python Pillow Finding (`pillow==13.0.0`, `CVE-2026-137940`)
- **Reverse dependencies (`pip show pillow`):** `matplotlib`, `streamlit` (optional legacy `.[dashboard]` extra only).
- **Core runtime usage:** **Zero** imports of `PIL`, `pillow`, or `ImageMath` anywhere under `src/`.
- **Production dependency status:** Core runtime dependencies declared in `pyproject.toml` are **CLEAN (`0` CVEs)**.
- **Remaining exposure & mitigation:** `pillow==13.0.0` remains in the local development `.venv` solely because optional `streamlit`/`matplotlib` require it; **no upstream fix version is published yet** (`fix_versions: []`). Do **not** claim `CVE-2026-137940` is fixed while `pillow==13.0.0` remains installed. Core Security Engine and MCP proxy do not invoke `ImageMath`.

---

## 3. Post-Remediation Audit & Full Regression Results

| Check | Command | Exit | Result |
| --- | --- | --- | --- |
| **Dashboard `npm audit`** | `cd dashboard && npm audit` | `0` | **`found 0 vulnerabilities`** |
| **Dashboard TypeScript** | `npx tsc --noEmit` | `0` | **Clean** |
| **Dashboard Vitest** | `npx vitest run` | `0` | **`2 files, 17 passed (17)`** in `510ms` (`bff.security.test.ts` 10, `lockdown.bff.test.ts` 7) |
| **Dashboard Production Build** | `npm run build` | `0` | **`Next.js 16.5.3 (Turbopack)` · `15/15` static pages** in `508ms` + all 11 API routes |
| **Python `pip-audit`** | `uvx pip-audit --path .venv\Lib\site-packages` | `1` | `1` advisory: optional/legacy `pillow==13.0.0` (`CVE-2026-137940`, no fix yet); **`0` core CVEs** |
| **Python `pip check`** | `.\.venv\Scripts\python.exe -m pip check` | `0` | **`No broken requirements found.`** |
| **Policy Verifier** | `.\.venv\Scripts\python.exe benchmarks/verify_policy.py --k 2` | `0` | **`2,048 sequences (4,096 steps), 0 violations`** |
| **Full Windows Suite** | `AGENTFIREWALL_RUN_LIVE_INTEL=1 .\.venv\Scripts\python.exe -m pytest -q` | `0` | **`257 passed, 0 failed, 0 skipped`** in `82.62s (0:01:22)` |
| **WSL2 Backup & Sync** | `sync_wsl2.sh` (`Ubuntu-24.04`) | `0` | Backup: `/home/mohanmallempudi/afw-backups/sync-20261225T213430Z` · **`SHA256_CHECKED=49 SHA256_FAILURES=0`** |
| **Full Linux WSL2 Suite** | `AGENTFIREWALL_RUN_LIVE_INTEL=1 .../python -m pytest -q` | `0` | **`257 passed, 0 failed, 0 skipped`** in `39.62s` |

---

## 4. Production Cleanliness & Next Release Gate Recommendation
- **Dashboard (`dashboard/`):** **CLEAN (`0` vulnerabilities in `npm audit`)**.
- **Core Python runtime (`pyproject.toml`):** **CLEAN (`0` vulnerabilities in `pip-audit`)**.
- **Optional/legacy Python `.[dashboard]` extra:** **1 unpatched upstream advisory** (`pillow==13.0.0`, `CVE-2026-137940`, no fix available; not imported in `src/`).
- **Recommendation:** Proceed to the **owner-gated release steps** (legal counsel review of `docs/legal/`, pushing `beta/agentfirewall-first-release` to run remote GitHub Actions CI + macOS runner, offline production Ed25519 signing keys, optional interactive Antigravity UI test, and explicit approval for `0.1.0b1 → 1.0.0` version bump and publication).

## 5. Restrictions Compliance
- **No** Git staging, commits, pushes, merges, tags, publishing, signing-key generation, version bumps, or destructive cleanup performed.
- Global Antigravity plugin remains **`"disabled": true`**. All existing work preserved.
