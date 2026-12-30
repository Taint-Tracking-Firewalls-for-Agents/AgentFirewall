# AgentFirewall — Final Owner Acceptance & Release-Readiness Gate

> **Gate Date:** 2026-12-29  
> **Evaluated State:** Local working tree (unstaged edits on top of `chore/dependabot-v2-batch` `08472a3`, prepared for a future **`v2.0.1`** patch PR against `origin/main` `dc247c5`).  
> **Immutable Releases Preserved:** **`v1.0.0`** (`d3d811c1`) and **`v2.0.0`** (`5a7fbf5c`, `Latest` GitHub Release) and `scratch/v2.0.0_ga_pkg/` — **untouched and hash-verified**.  
> **Authorization Boundary:** Zero files staged, committed, pushed, merged, tagged, published, deployed, signed, or submitted to external services. Cursor and Claude Code remain **deferred**.  
> **Honesty Rule:** Human Chrome/Narrator tests are **NOT** claimed passed here. Platform-bound skips, the Vitest config warning, and newly identified edge-case weaknesses are reported verbatim without inflating scores.

---

## Executive Release-Gate Decision

### **VERDICT: `CONDITIONAL GO` (for a `v2.0.1` Patch PR — `NO-GO` for Claiming "10/10" or Full Zero-Skip Single-OS Acceptance)**

- **Technical & Automated Union:** **STRONG PASS** — **`477 / 477` unique Python tests pass** across Windows + Ubuntu 24.04/WSL2 (including all **`9 / 9` live threat-intel feeds**), **`21 / 21`** MV3 extension tests, **`24 / 24`** dashboard Vitest tests (`19/19` routes), **`6 / 6`** website routes, **`SBOM CHECK OK (version=2.0.0, files=3)`**, and **`0`** bounded policy violations (`k=2`, 4,096 steps).
- **Why `CONDITIONAL GO` (not unconditional `GO`):**
  1. **Owner manual acceptance pending:** Unpacked Chrome interactive checklist (Phase 2) and post-rebuild Windows Narrator listening check (Phase 3) have **not** been completed by the owner yet.
  2. **Release trust / distribution gaps remain:** `agentfirewall.exe` is still **unsigned** (`NotSigned`); SignPath Foundation, Chrome Web Store, hash-pinned `uv.lock`, and SLSA provenance attestation are not yet active.
  3. **Absolute single-OS zero-skip standard:** Neither single OS has `0` skips (`3` on Windows, `5` on WSL2) because of mutually exclusive OS kernel tests (`Landlock`/`seccomp` vs. Windows Job Objects) and `2` unprivileged Windows symlink tests — though **every single test passes on its designated OS (`477/477` union, `0` failed, `0` uncovered)**.
  4. **Minor edge-case weaknesses found in Phase 1 diff audit** (none are critical `v2.0.1` blockers; document or fix before `v2.1.0`).
  5. **Independent external security review** (penetration test) has not been performed.
  6. **Local branch check:** Local repo sits on merged `chore/dependabot-v2-batch` (`08472a3`); the eventual `v2.0.1` PR should apply **only** the verified release diffs onto a fresh branch from `origin/main` (`dc247c5`) without unrelated untracked videos/voiceovers/scripts.

**Current Honest Score (unchanged — no inflation):** **`8.2 / 10`** (exact mean `8.18 / 10`; 10-persona mean `8.11 / 10`, median `8.40 / 10`).

---

## PHASE 1 — Verified Local Implementation & Security Diff Audit

All 15 modified tracked files (`git diff`) and new files (`scripts/generate_sboms.py`, `tests/test_excellence_v2_1_hardening.py`, `docs/v2/SIGNPATH_READINESS_PLAN.md`) were inspected directly line-by-line.

### 1.1 Verification Matrix (10 Required Checks)

| # | Check | Status | Direct Evidence & Observed Behavior |
| :-: | :--- | :---: | :--- |
| 1 | Review every change in latest cycle | **PASS** | Inspected full `git diff` across `.github/workflows/ci.yml`, `src/proxy/server.py`, `src/firewall/{intel_vectors,pqc_keystore}.py`, `integrations/browser_extension/{scanner.js,content.js,popup.html,README.md,scanner.test.mjs}`, `website/src/app/{page,docs,security,demo}/page.tsx`, and `docs/*`. |
| 2 | Inspect diffs for security regressions | **PASS** *(minor edge cases below)* | Zero auth weakening, zero `innerHTML`/`eval()`, zero raw secret logging, zero weakening of deterministic `ALLOW`/`ASK`/`BLOCK`. |
| 3 | DOCX extraction limits, malformed archives, traversal, decompression caps | **PASS** *(with 4 minor edge cases)* | `extractDocxText()`: `10 MiB` compressed cap, `128` entries cap, `256 KiB` total decompressed cap, `word/(document\|header*\|footer*\|footnotes\|endnotes\|comments).xml` only, rejects `..` and leading `/`, anchors `^word\/...$` (rejects `\`), streaming `DecompressionStream("deflate-raw")` cancel at budget. Tested STORE (0) + DEFLATE (8) + `400 KB` zip-bomb + `129` entries + corrupt buffer. |
| 4 | Request-size limits (`Content-Length` + streamed/chunked bodies) | **PASS** | `_SecurityGuardsMiddleware`: checks **every** `content-length` header eagerly (`400` invalid, `413 E_PAYLOAD_TOO_LARGE` > `2_097_152 B`), then wraps `receive()` on `POST`/`PUT`/`PATCH` counting actual streamed bytes (`413` + `X-Content-Type-Options: nosniff`). Both paths tested live over `uvicorn` + `http.client` chunked encoding. |
| 5 | Rate-limit behavior & exemptions | **PASS** | Sliding 60s window (`600/min` general `E_RATE_LIMIT`, `30/min` `/v1/operators/login` `E_LOGIN_RATE_LIMIT`), bounded map eviction (`>1024` stale keys), raw `scope["client"][0]` (immune to `X-Forwarded-For` spoofing). `/health` exempt from rate limiting while remaining **auth-gated (`401` unauth, `200` auth)**. |
| 6 | ONNX integrity failure is fail-closed | **PASS** | `_verify_cached_onnx_sha256()` compares SHA-256 via `hmac.compare_digest` before `TextEmbedding(**kwargs)` loads weights; raises `model_sha256_mismatch` on bad hash and `model_sha256_unverified` when cache is empty (never silently downloads unverified weights when pinned). |
| 7 | Keystore HMAC validation & legacy compatibility | **PASS** | `metadata_hmac_key` / `AGENTFIREWALL_KEYSTORE_HMAC_KEY` (`>=16 B` enforced) writes atomic `0o600` `metadata.json.hmac` and fails closed on 1-byte tamper or missing `.hmac` via `hmac.compare_digest`. Unset env/arg remains 100% legacy-compatible. |
| 8 | Extension behavior when engine unavailable | **PASS** (code-verified) | `scanText()`, `inspectAttachment()`, `extractDocxText()`, and `chrome.storage.local` run 100% locally. `recordLocalEvent()` wraps `chrome.runtime.sendMessage` in `try/catch` + `void chrome.runtime.lastError`. Engine offline never disables local scanning. *(Manual live check pending in Phase 2.)* |
| 9 | Deterministic policy (`ALLOW` / `ASK` / `BLOCK`) | **PASS** | Zero changes to `policies/default.yaml`, `evaluator.py`, `guard.py`, or `provenance.py`. `verify_policy.py --k 2` passed `2,048` sequences (`4,096` steps), `0` violations. |
| 10 | Newly introduced weaknesses identified | **6 minor items logged** | See Section 1.2 — zero critical regressions; honest backlog for `v2.1.0`. |

### 1.2 Newly Identified Minor Weaknesses / Edge Cases (Audit Findings)

| ID | File | Severity | Finding | Recommended Fix (`v2.1.0`) |
| :--- | :--- | :---: | :--- | :--- |
| **NEW-01** | `scanner.js` (`decodeXmlEntities`) | **Low–Med** | `<[^>]+>` replaces XML tags with a space `" "`, so a secret split across adjacent Word XML runs (e.g., `<w:t>sk-</w:t><w:t>proj-...</w:t>`) becomes `"sk- proj-..."` and can evade regex matching. | Strip inline run tags (`</w:t><w:t...>`, `<w:rPr>...</w:rPr>`) without inserting spaces; insert spaces/newlines only at `</w:p>`, `<w:br/>`, `<w:tab/>`. |
| **NEW-02** | `scanner.js` (`extractDocxText`) | **Low** | Corrupt DEFLATE stream throws → silently swallowed by `content.js` `.catch(() => {})` (no `ASK` warning). ZIP64/multi-disk archives return `supported: false` without warning. | Emit an `ASK` warning banner when a `.docx` is corrupt/ZIP64/unreadable instead of failing silently. |
| **NEW-03** | `server.py` (`_SecurityGuardsMiddleware`) | **Low–Med** | Unauthenticated chunked `POST`/`PUT`/`PATCH` bodies buffer up to `2 MiB` each in memory *before* route auth runs (linear RAM scaling under concurrent floods). Also `/health` is exempt from rate limits unauthenticated (`401` still returned). | On public/multi-user deployments, enforce body caps & rate limits at reverse proxy (nginx/mTLS) and consider authenticating before buffering large bodies; normalize trailing slash on `/v1/operators/login`. |
| **NEW-04** | `intel_vectors.py` (`_verify_cached_onnx_sha256`) | **Low** | Pinning is opt-in (default first-run HF download stays unpinned unless `AGENTFIREWALL_EMBED_MODEL_SHA256` is set). `slug in str(candidate).lower()` matches any largest `*.onnx` substring (fails closed on mismatch, though path check could be tighter). Duplicate check at lines 266–267 is unreachable dead code. | Validate `expected_model_sha256` is 64 hex chars, remove unreachable second check, and publish pinned model digests in docs for opt-in pinning. |
| **NEW-05** | `pqc_keystore.py` | **Low** | `trust_anchors.json` is not HMAC-protected (only `metadata.json` is); power loss between writing `metadata.json` and `metadata.json.hmac` fails closed requiring recovery; removing `AGENTFIREWALL_KEYSTORE_HMAC_KEY` silently skips HMAC check (by legacy-compat design). | Document strict env-var assertion in production config; optionally extend HMAC protection to `trust_anchors.json` in `v2.1`. |
| **NEW-06** | `content.js` (`attachWindow`) | **Informational** | `1500ms` rolling merge keeps a recently blocked `.env` banner visible briefly if the user removes `.env` and attaches a different file within `1.5s` (fails safe, minor UX lag). | Keep or shorten window to `750ms` after live multi-file Chrome testing. |

---

## PHASE 2 — Owner Browser Acceptance Checklist (Unpacked Chrome — **PENDING**)

> **Status: NOT YET EXECUTED by owner on the latest `v2.0.1`-prep edits.** Reload `integrations/browser_extension` (`chrome://extensions` → Reload icon) first. **Use synthetic dummy strings ONLY — never real keys, cards, SSNs, or confidential documents.**
>
> Safe synthetic strings:
> - Secret (`BLOCK`): build by typing `sk-proj-` followed by `abcdefghijklmnopqrstuvwxyz123456`
> - Card (`BLOCK`): `4111 1111 1111 1111` (Luhn test number)
> - Token (`ASK`): `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`

| # | Test Case | ChatGPT | Claude | Gemini | Copilot (`copilot.com`) | What to Verify |
| :-: | :--- | :---: | :---: | :---: | :---: | :--- |
| 1 | Normal benign prompt (`ALLOW`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Sends normally via Enter & Send button; no banner. |
| 2 | Synthetic secret via **Enter** (`BLOCK`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Red banner at **top-right** (`top:16px;right:16px`), **does not cover Send button**; blocked before send. |
| 3 | Synthetic secret via **Send button** (`BLOCK`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Blocked before send; `Redact & review` works on ChatGPT/Claude/Gemini (Copilot safely highlights + prompts `Ctrl+A` → `Backspace`). |
| 4 | Synthetic JWT (`ASK`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Amber banner shows **`Allow next send (15s)`**; clicking arms 15s single-use bypass, pressing Enter/Send once allows, second send blocks again. |
| 5 | Single `.env` and `.key` files (`BLOCK`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Blocked immediately by filename with red banner. |
| 6 | Multi-file `.env` + `.key` together (`BLOCK`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | **Both** findings merged inside the single top-right banner (rolling `1500ms` window). |
| 7 | Synthetic-secret `.docx` (`BLOCK`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Create dummy Word doc with synthetic `sk-proj-...` text; attach → local red `BLOCK` banner (no raw prompt sent). |
| 8 | Unsupported binary (`.pdf` / `.png`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Uploads without false crash/error; verify honest disclosure (not content-parsed). |
| 9 | Engine disconnected (stop engine / toggle Sync) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Popup shows offline guard; local `BLOCK`/`ASK` still fires with zero degradation. |
| 10 | Extension reload (`OFF → ON`) & Chrome restart | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Toggles, privacy prefs, counters, and sanitized `Events` persist; zero raw secrets in `Events`. |

---

## PHASE 3 — Windows Narrator Accessibility Checklist (**PENDING**)

> **Status: NOT YET RE-RUN by owner after the latest UI/banner updates.** Toggle Narrator with `Win + Ctrl + Enter`. Do **not** claim human accessibility acceptance until completed.

- [ ] **Keyboard-only navigation:** Navigate dashboard (`/` → `/activity` → `/approvals` → `/privacy`) using `Tab` / `Shift+Tab` / `Enter` / `Esc` only; verify skip link works and no focus traps outside modals.
- [ ] **Popup controls:** Open AgentFirewall Guard extension popup with keyboard; tab through `Providers` / `Events` / `Privacy` / `Guide`, toggles, and links.
- [ ] **Focus visibility:** Confirm crisp visible focus ring on every interactive control in **both** light and dark modes.
- [ ] **Screen-reader labels:** Confirm Narrator reads meaningful names for icon buttons, toggles, `aria-current` nav items, `aria-pressed` theme buttons, and `<label htmlFor>` inputs (not `"unlabeled button"`).
- [ ] **Toast announcements:** Trigger a synthetic `BLOCK`/`ASK` toast on Chrome (`role="alert"`, `aria-live="assertive"`); confirm Narrator announces the verdict and action without stealing focus unexpectedly.
- [ ] **Dialog & approval interactions:** Open Event Inspector / approval dialog; verify Tab wraps inside, `Esc` closes, and focus restores to the triggering control.
- [ ] **Color contrast:** Spot-check badges, muted captions, red `BLOCK` & amber `ASK` banners, and dark/light cards for comfortable legibility.

---

## PHASE 4 — Release Trust, Signing, Reproducibility & PyPI Verification

### 4.1 SignPath Foundation OSS Requirements (Verified vs. Current Docs)
Based on current SignPath Foundation documentation (`signpath.io` / `signpath.org`):
- **Eligibility:** Public repo (**Yes**), OSI-approved MIT license (**Yes**), no malware/exploitation functionality (**Yes**), genuine community utility/review (**Note:** SignPath evaluates real community adoption/traction during review).
- **CI Constraints (OSS):** **All build jobs leading to signing MUST execute on GitHub-hosted runners** (`windows-latest`), upload the unsigned EXE via `actions/upload-artifact`, and submit via `signpath/github-action-submit-signing-request@v3` using native GitHub origin metadata.
- **Required GitHub Secrets:** `SIGNPATH_API_TOKEN`, `SIGNPATH_ORGANIZATION_ID` (never committed; scoped to release tags `v*` with manual maintainer approval in SignPath dashboard).
- **Not yet done:** Dedicated GitHub Actions `build-windows-exe` job uploading unsigned artifact + SignPath application (requires owner authorization).

### 4.2 Reproducible Builds & Provenance Options
- **Current state:** `v2.0.0` builds are **repeatable** from `git archive 88e48e9`, **not** bit-reproducible (PyInstaller timestamps, unpinned transitive deps).
- **Recommended `v2.1.0` upgrade path:**
  1. **Lock dependencies:** Generate hash-pinned `uv.lock` or `pip-compile --generate-hashes` lockfile.
  2. **Deterministic PyInstaller config:** Static `.spec` file, `upx=False`, pinned Python `3.12` + `pyinstaller` version, and `SOURCE_DATE_EPOCH` set in CI.
  3. **SLSA Build Provenance:** Add `actions/attest-build-provenance` (with `id-token: write`, `attestations: write`) on GitHub-hosted release jobs so users can verify provenance via `gh attestation verify agentfirewall.exe --owner Taint-Tracking-Firewalls-for-Agents`.
  4. **Verification distinction:** `SHA256SUMS.txt` / Ed25519 manifests prove byte integrity; SLSA proves CI origin; **Authenticode (SignPath)** satisfies Windows OS/SmartScreen publisher trust.

### 4.3 Immutable `v2.0.0` Checksum Verification (`scratch/v2.0.0_ga_pkg/`)

| Artifact | Size (Bytes) | Verified SHA-256 | Matches `SHA256SUMS.txt` | Signature |
| :--- | ---: | :--- | :---: | :---: |
| `agentfirewall.exe` | `17,525,409` | `81c7a80c8f2d374a8b92a6591abbdcf06045eeb29e7872360205de8d2037a2c5` | **EXACT MATCH** | `NotSigned` |
| `agentfirewall-2.0.0-py3-none-any.whl` | `320,227` | `d6fedfcfa5dfd37bcb55da9b5b96bdd432686c3c540a2d82d5dd32c2593d3ff7` | **EXACT MATCH** | Unsigned (integrity hashed) |
| `agentfirewall-2.0.0.tar.gz` | `507,707` | `a37ee5139346f49a6a61b2e736ccd4008f0246e8cdbd289a6385cb4a5a7b7786` | **EXACT MATCH** | Unsigned (integrity hashed) |
| `SHA256SUMS.txt` | `280` | `eff4680071ac5e757e4ad5cb2d71e63808591169fc4c81de5f15f7ecb8a6a872` | **EXACT MATCH** | Hash manifest |

### 4.4 PyPI Reference Verification (`website/` & `README.md`)
- **`website/src/app/{page,docs,security}/page.tsx`:** **CLEAN** — zero bare `pip install agentfirewall` install instructions; explicitly links GitHub Releases `v2.0.0` wheel URL and warns users not to run bare `pip install agentfirewall`.
- **`README.md`:** **CLEAN** — `line 165` refers to the local downloaded `agentfirewall-2.0.0-py3-none-any.whl` file under GitHub Releases; `line 190` & `227` use `pip install -e .`.
- **Archived reference (intentional):** `docs/audit/05_roadmap_and_test_plan.md:120` remains untouched as historical audit text.

---

## PHASE 5 — External Penetration-Testing Scope

> **Completed Internal Testing:** Unit/integration suites (`477/477` union), `verify_policy.py --k 2`, `109`-case provenance fuzzer (`seed 9999: 0` bypasses), CodeQL, Semgrep (CI), internal AI `security-auditor` subagent reviews (PQC Rounds 1–2, MV3 extension, OS isolation).  
> **Still Required (Independent Third Party):** None of the areas below have undergone an independent external human penetration test, dynamic black-box fuzzing campaign, or formal SOC 2 / ISO audit.

| # | Scope Area | Key Targets & Files | Specific External Test Objectives |
| :-: | :--- | :--- | :--- |
| 1 | **Prompt injection** | `provenance.py`, `evaluator.py`, `detection.py`, `scanner.js` | Multi-turn taint laundering, indirect injection via tool outputs, multilingual/encoding bypasses, Word run-splitting (`NEW-01`). |
| 2 | **MCP authorization bypass** | `mcp_proxy.py`, `http_mcp.py`, `registry.py`, `tool_guard.py` | Schema-pinning rug pulls, tool-name aliasing/shadowing, direct JSON-RPC error/wire bypass, fail-open timeouts. |
| 3 | **SSRF** | `ssrf.py`, `http_mcp.py`, `intel_feeds.py` | DNS rebinding TOCTOU, IPv6 NAT64/mapped/zone-ID tricks, HTTP redirects, proxy env vars, SSE stream pinning gaps. |
| 4 | **Path traversal** | `workspace_scope.py`, `integrations.py`, `lifecycle.py`, `pqc_keystore.py` | Symlinks/junctions/hardlinks, Windows 8.3 short names, NTFS alternate data streams, `..` normalization races. |
| 5 | **ZIP/DOCX bombs** | `scanner.js` (`extractDocxText`) | Spoofed CD/local headers, overlapping zip entries, ZIP64 polyglots, billion-laughs-style nested XML, corrupt DEFLATE streams (`NEW-02`). |
| 6 | **Session isolation** | `server.py` (`ServerSessionStore`), `provenance_graph.py` | Cross-principal session access, stale session reuse after restart, parent/child session taint inheritance bypass. |
| 7 | **Replay & nonce attacks** | `approvals.py` | Nonce guessing/race (double-consume under concurrency), arg-canonicalization collision (`args_sha256`), policy swap (`policy_sha256`), clock-skew expiry. |
| 8 | **Audit tampering** | `audit.py`, `storage.py`, `pqc_keystore.py` | Truncation/tail-deletion, HMAC key rotation gaps, deep JSON stack/memory exhaustion, `metadata.json` + `.hmac` desync (`NEW-05`). |
| 9 | **Secret leakage** | `audit.py`, `consumer_ai.py`, `server.py`, `dashboard/` BFF, MV3 extension | Error-response reflection (`400`/`500`), URL query logs, `Events` tab leakage, `storage.local` vs `storage.session` exposure. |
| 10 | **Rate-limit bypass** | `server.py` (`_SecurityGuardsMiddleware`) | Trailing-slash `/v1/operators/login/` redirect, spoofed `client` / concurrent chunked `2 MiB` RAM exhaustion (`NEW-03`), unauth `/health` flood. |
| 11 | **Extension message spoofing** | `service_worker.js`, `content.js`, `manifest.json` | Malicious page `postMessage`, peer extension spoofing, closed Shadow DOM UI redressing, origin/tab mismatch. |
| 12 | **Fail-open conditions** | `mcp_proxy.py`, `server.py`, `intel_vectors.py`, host hooks | Crash/OOM/timeout behavior on Antigravity hooks, missing `.hmac`/bad ONNX hash, corrupted SQLite startup. |
| 13 | **Dependency & build compromise** | `pyproject.toml`, `scripts/generate_sboms.py`, `ci.yml`, `v2.0.0_ga_pkg/` | Unpinned Python transitive dependencies, unsigned EXE distribution, GitHub Actions token scope, PyPI namespace hijacking (`agentfirewall`). |

---

## PHASE 6 — Exact Test Execution Results (Zero-Skip Audit)

> **Absolute Test Quality Honesty:** Reported strictly from tool runs executed in this gate session (**2026-12-29**). No test was modified, weakened, silenced, or converted into a skip.

| Suite | Environment / Command | Collected | Executed | Passed | Failed | Skipped | XFailed | Deselected | Warnings |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Windows Python (non-live)** | `win32` · Python `3.14.10` · sandboxed (`AGENTFIREWALL_RUN_LIVE_INTEL=1` hit blocked sandbox DNS on the 9 live-intel tests, confirming SSRF DNS fail-closed) | `477` | `474` | `465` | `9`* *(sandbox DNS only)* | **`3`** | `0` | `0` | `0` |
| **Windows Live Threat Intel** | `win32` · Python `3.14.10` · unsandboxed (`tests/test_live_intel_validation.py -v`, `6.52s`) | `9` | `9` | **`9`** | **`0`** | **`0`** | `0` | `0` | `0` |
| **Windows Combined Effective** | Non-live sandboxed + live unsandboxed | **`477`** | **`474`** | **`474`** | **`0`** | **`3`** | **`0`** | **`0`** | **`0`** |
| **Ubuntu 24.04 / WSL2 Python** | Linux WSL2 · Python `3.12` · unsandboxed single run incl. live intel (`262.55s`) | **`477`** | **`472`** | **`472`** | **`0`** | **`5`** | **`0`** | **`0`** | **`0`** |
| **Cross-Platform Python Union** | Windows + Ubuntu 24.04 / WSL2 combined | **`477`** | **`477`** | **`477`** | **`0`** | **`0` uncovered** | **`0`** | **`0`** | **`0`** |
| **MV3 Browser Extension** | Node `node --check` (5 files) + `node --test scanner.test.mjs` (`194.79 ms`) | **`21`** | **`21`** | **`21`** | **`0`** | **`0`** | `0` | `0` | `0` |
| **Dashboard (`dashboard/`)** | `npm run typecheck && npm test && npm run build` (`692 ms` Vitest) | **`24`** (+`19` routes) | **`24`** | **`24`** | **`0`** | **`0`** | `0` | `0` | **`1` warning** *(see below)* |
| **Website (`website/`)** | `npm run typecheck && npm run build` (`546 ms` compile) | `6` routes | `6` | **`6`** | **`0`** | **`0`** | `0` | `0` | `0` |
| **SBOM Freshness** | `scripts/generate_sboms.py --check` | `3` SBOMs | `3` | **`3`** | **`0`** | `0` | `0` | `0` | `0` |
| **Bounded Policy Verifier** | `benchmarks/verify_policy.py --k 2` (`2,048` seq / `4,096` steps) | `3` invariants | `3` | **`3`** | **`0`** | `0` | `0` | `0` | `0` |

### Exact Blocker Breakdown for Every Remaining Single-OS Skip & Warning
1. **Windows Skips (`3` total — all pass natively on Ubuntu 24.04/WSL2):**
   - `tests/test_os_device_privacy_isolation.py:304` — *Linux/WSL2-only Landlock & seccomp-BPF kernel test* (OS kernel boundary; **PASS** on WSL2).
   - `tests/test_lifecycle_adversarial.py:116` — *Windows symlink privilege unavailable in this session* (`SeCreateSymbolicLinkPrivilege` / Windows Developer Mode not enabled; **real-OS symlink test PASS on WSL2**, simulated test PASS on Windows).
   - `tests/test_repair_scripts_security.py:129` — *Unprivileged symlink creation unavailable on this OS/session* (**real-OS symlink test PASS on WSL2**, simulated test PASS on Windows).
2. **Ubuntu 24.04 / WSL2 Skips (`5` total — all pass natively on Windows):**
   - `tests/test_os_device_privacy_isolation.py:{112,138,176,190,281}` — *Windows-only Job Object UI restriction, subprocess isolation, fail-closed, and MCP transport tests* (OS kernel boundary; **all 5 PASS on Windows**).
3. **Observed Non-Blocking Warning (`1` total):**
   - `dashboard/vitest.config.ts:1:1`: `(!) Your Vite config uses features that are unsupported by configLoader: 'native' ... ESM syntax in a file loaded as CommonJS`. Does not affect runtime or build; clean fix is renaming to `vitest.config.mts` or setting `"type": "module"` in `v2.1.0`.
4. **Full Acceptance Statement:** Under the strict rule *"Windows: 0 failures, 0 skips; Ubuntu: 0 failures, 0 skips"*, **single-OS zero-skip status is NOT claimed** because of the mutually exclusive kernel tests (`1` Linux, `5` Windows) and `2` unprivileged Windows symlink tests. Across the **combined platform union (`Windows + Ubuntu 24.04/WSL2`)**, **`477 / 477` unique tests executed and passed with `0` failures and `0` uncovered tests**.

---

## Remaining External Blockers & Clear Next Actions

| Blocker | Owner Action Required | Release Impact |
| :--- | :--- | :--- |
| Manual Chrome 4-provider checklist (Phase 2) | ~5 min interactive check with synthetic data | Required before closing `v2.0.1` owner acceptance |
| Manual Windows Narrator re-listen (Phase 3) | ~5 min `Win+Ctrl+Enter` walkthrough | Required before claiming human a11y acceptance |
| Unsigned `agentfirewall.exe` | Add CI Windows build job + apply to SignPath Foundation | Blocks SmartScreen trust for everyday Windows users |
| Chrome Web Store / Edge Add-ons | Owner developer account & submission | Blocks one-click extension install & signed auto-updates |
| External pen-test & legal counsel review | Budget/grant/counsel engagement | Required for enterprise procurement / commercial claims |
| Branching & external Vercel red X | Create clean `v2.0.1` branch from `origin/main` (`dc247c5`), confirm owner of `avkdclaude-5759s-projects` | Keeps PR diff clean of unrelated untracked media/scripts |
