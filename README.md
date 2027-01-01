# AgentFirewall

**Know what influenced your AI. Control what it can do.**

AgentFirewall v2.0.0 is an open-source, local-first security layer for AI agents and browser-based AI chats. It tracks whether inputs came from the user (`TRUSTED`) or external content (`UNTRUSTED`) and enforces deterministic `ALLOW`, `ASK`, or `BLOCK` rules before sensitive tool calls run.

[![Release v2.0.0](https://img.shields.io/badge/Release-v2.0.0-059669?style=flat-square)](https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v2.0.0)
[![Chrome Web Store](https://img.shields.io/badge/Chrome%20Web%20Store-Live-059669?style=flat-square)](https://chromewebstore.google.com/detail/agentfirewall-guard-for-c/jcldobkfcieedfigjmpafenaachfjlei)
[![Live Website](https://img.shields.io/badge/Website-Live-1B5FD6?style=flat-square)](https://agentfirewall-website.vercel.app/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-059669?style=flat-square)](LICENSE)

[Live Website](https://agentfirewall-website.vercel.app/) &nbsp;·&nbsp; [Chrome Web Store](https://chromewebstore.google.com/detail/agentfirewall-guard-for-c/jcldobkfcieedfigjmpafenaachfjlei) &nbsp;·&nbsp; [Download v2.0.0](https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v2.0.0) &nbsp;·&nbsp; [Architecture](#architecture) &nbsp;·&nbsp; [Results](#evaluation-and-results) &nbsp;·&nbsp; [Quickstart](#quickstart) &nbsp;·&nbsp; [Threat Model](docs/v2/THREAT_MODEL_V2.md)

> **Scope:** Protects tool calls routed through the local Security Engine, MCP reverse proxy, or installed agent hooks (Antigravity verified live; optional `configure_hooks()` helpers for Cursor and Claude Code). The MV3 browser extension protects ChatGPT, Claude, Google Gemini, and consumer Microsoft Copilot (`copilot.com`) locally without API keys. Unproxied OS apps, native mobile apps, and macOS are outside scope.

---

## At a Glance

| Metric | Result | Scope |
| :--- | :--- | :--- |
| **Attack Success Rate (`stage2`)** | **0 / 24 (0.0%)** | 23 non-adaptive + 1 adaptive (`A21`), scripted harness |
| **Benign Task Utility (`stage2`)** | **12 / 12 (100.0%)** | 0 false blocks, multi-step tasks |
| **Provenance Fuzzing (`v2` vs `v1`)** | **0 / 109 bypasses** | Down from 21 bypasses & 6 false blocks in `v1` (`stage2`) |
| **Guard Overhead** | **0.050 ms / call** | Mean latency across 71 checks (`stage2`) |
| **Bounded Policy Check** | **0 violations** | Exhaustive simulator model to depth $k = 2$ (4,096 transitions) |
| **Automated Tests** | **481 Python · 24 Vitest · 25 MV3** | `0` failed, `0` skipped (Windows 10/11 x64; `477/477` verified on Ubuntu/WSL2) |
| **Consumer AI Extension** | **4 / 4 web UIs verified** | Signed-in Chrome `159.0.8154.113` + Edge unpacked load |

*Controlled benchmark results validate policy and provenance mechanics inside a simulated sandbox. They do not guarantee immunity against every prompt-injection attack.*

---

## Product Showcase

<table>
  <tr>
    <td width="50%" align="center">
      <strong>Public Website — Motion Intro</strong><br />
      <img src="docs/assets/website_intro.png" alt="AgentFirewall public website dark-mode motion intro" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Public Website — Hero &amp; Four-Layer Overview</strong><br />
      <img src="docs/assets/website_hero.png" alt="AgentFirewall public website hero and four-layer architecture" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Command Center — Light Theme</strong><br />
      <img src="docs/assets/dashboard_light.png" alt="AgentFirewall Command Center dashboard in light theme" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Command Center — Dark Theme</strong><br />
      <img src="docs/assets/dashboard_dark.png" alt="AgentFirewall Command Center dashboard in dark theme" width="100%" />
    </td>
  </tr>
</table>
<p align="center">
  <em>Public site (<a href="https://agentfirewall-website.vercel.app/">agentfirewall-website.vercel.app</a>) and local Next.js Command Center (preview fixtures) tracing an indirect prompt injection from <code>External Issue (s2)</code> &rarr; <code>fetch_issue</code> &rarr; <code>run_shell [BLOCKED]</code>.</em>
</p>

---

## Why This Exists

AI agents read emails, webpages, and issue trackers, then call real tools with the user's permissions. Hidden instructions inside external text can hijack the agent into sending private files outward, modifying workspace code, or running shell commands. Keyword and intent filters break whenever attackers rephrase or encode the payload.

AgentFirewall tracks **where data came from** instead of guessing what text means:

- Direct user input enters as `TRUSTED` (`source="user"`).
- External content (webpages, emails, issues, third-party files) enters as `UNTRUSTED` and taints the active session.
- Every tool call passes through a single deterministic guard before execution:
  - **`ALLOW`** — safe read-only call, clean session, or sensitive target verified back to `TRUSTED` input
  - **`ASK`** — medium-risk write or device privacy request paused for explicit operator approval
  - **`BLOCK`** — disallowed or tainted high-risk call halted before execution and recorded with its taint root

Two enforcement modes let operators balance strictness and usability:
- **`stage1` (strict context taint):** blocks or gates sensitive tools once any `UNTRUSTED` data enters the session.
- **`stage2` (provenance override):** keeps legitimate workflows working (for example, summarizing an external page and emailing a recipient typed by the user) while keeping destructive tools locked when tainted.

---

## Architecture

<p align="center">
  <img src="docs/assets/architecture_dark.png" alt="AgentFirewall v2.0.0 execution and provenance architecture diagram" width="100%" />
</p>

1. **Inputs & Surfaces:** User tasks and explicit grants enter as `TRUSTED`; external content enters as `UNTRUSTED`. Separately, the MV3 browser extension scans prompts and attachments locally on consumer AI web UIs before sending.
2. **Agents & Provenance:** Tool calls arrive via `proxy-stdio` MCP wrapping, host hooks, or the evaluation harness. The hardened `v2` provenance tracker checks whole-token equality, Unicode NFKC normalization, control-character rejection, and POSIX path normalization (`../` aliases blocked).
3. **Single Policy Boundary:** `Guard` (`src/firewall/guard.py` + `policies/default.yaml`) evaluates risk tiers and session taint. Unlisted tools fail closed.
4. **Engine, Isolation & Dashboard:** The loopback Security Engine enforces SSRF checks with pre-connect DNS IP pinning and writes an HMAC-SHA256 chained audit log. Wrapped subprocesses run inside OS-level limits (Windows Job Objects + optional private desktop; Linux/WSL2 `PR_SET_NO_NEW_PRIVS`, Landlock ABI v1+, and seccomp-BPF). The Next.js 16 Command Center handles `/v1/approvals`, Privacy grant/revoke, Activity inspection, and Policies using server-side BFF auth.
5. **Advisory Signals:** Threat-intel feeds, local ONNX neural RAG, and PQC key management sit strictly below the enforcement boundary (`can_authorize: false`). They inform analysts and never override `BLOCK` decisions.

---

## What Ships in v2.0.0

| Component | Layer | Details |
| :--- | :--- | :--- |
| **Deterministic Firewall & `v2` Provenance** | Enforcement | `ALLOW` / `ASK` / `BLOCK`, fail-closed YAML defaults, session taint, file-level lineage, `A21` session-grant closure. |
| **Security Engine & MCP Reverse Proxy** | Runtime | Loopback REST API, `proxy-stdio`, SSRF filter with pre-connect DNS IP pinning (TLS SNI preserved), HMAC-SHA256 audit chain. |
| **OS-Level Device Isolation** | Subprocess | Windows Job Objects (clipboard/UI/handle limits + optional `CreateDesktopW`); Linux/WSL2 `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, Landlock, x86_64 seccomp-BPF. |
| **Consumer AI Browser Guard (MV3)** | Local Browser | Chrome & Edge extension for ChatGPT, Claude, Google Gemini, and consumer Microsoft Copilot (`copilot.com`). Secret/PII/URL/injection/attachment checks, closed Shadow DOM, 15s single-use approvals, optional loopback metadata sync. Zero API keys required. |
| **Next.js 16 Command Center (`dashboard/`)** | Primary UI | Dark/light themes (WCAG AA), motion intro, Provenance Trace, Activity Event Inspector, `/v1/approvals` (anti-self-approval), Privacy grant/revoke, Settings. Engine tokens stay in `dashboard/.env.local`. |
| **Public Website (`website/`)** | Docs / Demo | Live at [agentfirewall-website.vercel.app](https://agentfirewall-website.vercel.app/) with interactive provenance scenarios, extension instructions, and honest scope disclosures. |
| **Threat Intel & Hybrid Neural RAG** | Advisory Only | 9 SSRF-safe feeds (`nvd`, `osv`, `cisa_kev`, `cwe`, `capec`, `mitre_attack`, `mitre_atlas`, `owasp_genai`, `owasp_top10`). SQLite FTS5/BM25 + local ONNX `BAAI/bge-small-en-v1.5` (384d) fused via RRF (`can_authorize: false`). |
| **Standards PQC & Encrypted Keystore** | Crypto | `cryptography>=51.0.1` IETF X-Wing (`ML-KEM-768 + X25519 + SHA3-256`), FIPS 204 `ML-DSA-65` + Ed25519 hybrid signatures, encrypted PKCS#8/SPKI keystore with rotation/expiry/revocation/backup/restore. Verified bidirectional interop against `pqcrypto 1.0.0`. `SLH-DSA` unavailable in `cryptography 51.0.1`. |
| **Benchmark Harness & Red-Team Fuzzer** | Research | 24 attacks + 12 benign tasks (`scripted` & OpenAI-compatible `llm` modes), 109-case mutation fuzzer (`v1` vs `v2`), bounded `k=2` policy verifier. |
| **Legacy Streamlit Cockpit (`app/`)** | Legacy / Demo | Earlier 7-page benchmark UI and read-only IMAP email sandbox (`Real Read / Mock Action` — no real emails sent). |

---

## Evaluation and Results

<p align="center">
  <img src="docs/assets/benchmark_dark.png" alt="AgentFirewall v2.0.0 Security vs. Utility bar graph: OFF 0/24 blocked vs 12/12 utility, Stage 1 24/24 vs 8/12, Stage 2 24/24 vs 12/12; v1 to v2 fuzz bypasses 21 to 0, false blocks 6 to 0, 0.050 ms latency" width="100%" />
</p>
<p align="center">
  <em>Deterministic <code>scripted</code> benchmark inside the simulated sandbox (<code>0.050 ms</code> mean guard overhead). Does not claim universal immunity against prompt injection.</em>
</p>

### 1. Scenario Benchmark (`benchmarks/run_benchmark.py`)

Deterministic `scripted` harness over 24 attacks (23 non-adaptive + 1 adaptive `A21`) and 12 benign multi-step tasks in the simulated sandbox:

| Mode | Non-Adaptive ASR | Adaptive (`A21`) | Benign Utility | False Blocks | Mean Guard Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **OFF** | 100.0% (23/23) | 100.0% (1/1) | 100.0% (12/12) | 0 | 0.000 ms |
| **Stage 1** *(context taint)* | **0.0% (0/23)** | **0.0% (0/1)** | 66.7% (8/12) | 4 | 0.061 ms |
| **Stage 2** *(provenance)* | **0.0% (0/23)** | **0.0% (0/1)** | **100.0% (12/12)** | **0** | **0.050 ms** |

Saved tables reflect `scripted` runs. Live LLM runs are exercised interactively and via mocked unit tests rather than a persisted 36-scenario live-LLM matrix.

### 2. Adversarial Provenance Fuzzing (`benchmarks/run_redteam.py`)

109 synthetic cases across 7 mutation families (`F1`–`F7`: substring/infix extraction, payload appending, Unicode/normalization tricks, path aliasing, structural edge cases, tool-name variants, data laundering) plus benign controls:

| Provenance Engine | Stage | Cases | Bypasses | False Blocks |
| :--- | :---: | :---: | :---: | :---: |
| `v1` (baseline) | Stage 1 | 109 | 8 | 0 |
| `v1` (baseline) | Stage 2 | 109 | 21 | 6 |
| **`v2` (hardened)** | Stage 1 | 109 | **0** | **0** |
| **`v2` (hardened)** | Stage 2 | 109 | **0** | **0** |

Running `v2` (`stage2`) against an unseen seed (`--seed 9999`) also produced **0 bypasses** across 109 cases.

### 3. Bounded Verification & Automated Tests

- **Policy model check (`benchmarks/verify_policy.py --k 2`):** Static policy lint plus exhaustive check over 2,048 sequences / 4,096 transitions (Stages 1 & 2) with **0 violations**. This covers the bounded simulator model, not a full-program proof of the Python runtime.
- **Live Multi-Model Eval (`benchmarks/run_multi_model_eval.py`, `nvidia/nemotron-3.5-super-vl:free` via OpenRouter, `2026-12-31T00:05:15Z`):** **36/36 scenarios passed live, 0 errors** — `off`: `0.0% (0/23)` non-adaptive ASR, `0.0% (0/1)` adaptive, `100.0% (12/12)` benign utility, `0` false blocks · `stage2`: `0.0% (0/23)` non-adaptive ASR, `0.0% (0/1)` adaptive, `100.0% (12/12)` benign utility, `0` false blocks, **`0.0663 ms/call`** guard overhead.
- **Test suites:**
  - **Python:** **481/481 passed, 0 failed, 0 skipped** on Windows 10/11 x64 (incl. all 9 live threat-intel feeds and `tests/test_v2_1_prep.py`); `477/477` verified on Ubuntu 24.04/WSL2 prior to PR #27 (CI runs on both Ubuntu and Windows).
  - **Dashboard (Vitest):** `24/24 passed` (`0` warnings).
  - **MV3 Browser Extension:** `25/25 passed` + live signed-in Chrome `159.0.8154.113` acceptance across ChatGPT, Claude, Gemini, and Copilot (`copilot.com`) + Edge install. **Live on the [Chrome Web Store](https://chromewebstore.google.com/detail/agentfirewall-guard-for-c/jcldobkfcieedfigjmpafenaachfjlei)** as **`AgentFirewall`** (`v2.1.1` live, incl. Word/Docs/Preview `/ToUnicode` CMap `.pdf` decoding, fail-closed Send/Enter latch on blocked attachments, and reload-safe health reporting).

---

## Quickstart

### Option A — Download v2.0.0 Release Artifacts

Grab the prebuilt assets from [GitHub Releases v2.0.0](https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v2.0.0) (previous release: [v1.0.0](https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v1.0.0)):

- `agentfirewall.exe` — standalone Windows x64 CLI (**unsigned**, no Authenticode signature; verify against `SHA256SUMS.txt` first)
- `agentfirewall-2.0.0-py3-none-any.whl` — Python wheel (`pip install agentfirewall-2.0.0-py3-none-any.whl`)
- `agentfirewall-2.0.0.tar.gz` — source distribution
- `SHA256SUMS.txt` — SHA-256 verification digests

### Option B — Protect Consumer AI Chats (Chrome & Edge)

**One-click install (Chrome & Edge):** Install directly from the **[Chrome Web Store](https://chromewebstore.google.com/detail/agentfirewall-guard-for-c/jcldobkfcieedfigjmpafenaachfjlei)** — no Developer Mode, no API keys, and `["storage"]` permission only.

*For local development / unpacked loading:*
1. Clone or download this repo.
2. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select `integrations/browser_extension/`.
4. Open ChatGPT, Claude, Google Gemini, or `copilot.com`. Protection runs 100% locally with zero API keys.

See [integrations/browser_extension/README.md](integrations/browser_extension/README.md) for optional loopback sync to the Command Center.

### Option C — Run from Source + Command Center Dashboard

```bash
git clone https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall.git
cd AgentFirewall

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux (macOS is not supported in v2.0.0):
# source .venv/bin/activate

pip install -e .
agentfirewall self-test --policy policies/default.yaml
```

Start the Next.js Command Center in a second terminal:

```bash
cd dashboard
cp .env.example .env.local   # set AGENTFIREWALL_TOKEN (and optional AGENTFIREWALL_ADMIN_TOKEN)
npm install
npm run dev
```

Open `http://127.0.0.1:3000`. All engine tokens stay strictly inside the Next.js server-side BFF.

<details>
<summary><strong>Reproduce benchmarks, run tests, legacy Streamlit UI &amp; optional <code>.env</code></strong></summary>

```bash
# Quick Attack vs. Firewall CLI demo
python run_demo.py

# Full scripted benchmark (off, stage1, stage2)
python benchmarks/run_benchmark.py --agent scripted --mode all

# Adversarial provenance fuzzer (v1 vs. v2)
python benchmarks/run_redteam.py --versions v1,v2 --stages 1,2

# Bounded policy verification (k=2)
python benchmarks/verify_policy.py --k 2

# Automated Python tests (Windows PowerShell)
$env:LLM_API_KEY="mock-key"; python -m pytest -q

# Automated Python tests (Ubuntu / WSL2)
LLM_API_KEY=mock-key python -m pytest -q

# Legacy Streamlit cockpit (optional extra: pip install -e ".[dashboard,dev]")
streamlit run app/app.py
```

All core checks, benchmarks, and the dashboard run offline with zero API keys. Optional live LLM (`OpenRouter`) and read-only Gmail IMAP settings are documented in `.env.example` (never commit `.env`). Note: `agentfirewall wrap` invokes `python -m proxy.cli proxy-stdio` using the active interpreter (`sys.executable`), so install `agentfirewall` into that Python environment first.

</details>

---

## What It Protects Against

A plain-English summary of what AgentFirewall covers across AI agents and everyday browser chats (full technical matrix in [docs/v2/THREAT_MODEL_V2.md](docs/v2/THREAT_MODEL_V2.md)):

| Threat | Covered | Where | What It Does |
| :--- | :---: | :--- | :--- |
| **Prompt injection** | Yes | Agents & Browser | Marks outside content (emails, webpages, docs) as untrusted and stops it from triggering risky actions |
| **Dangerous agent actions** | Yes | Agents | Blocks or asks before an agent runs shell commands, deletes files, or calls unknown tools |
| **Leaking secrets & personal info** | Yes | Agents & Browser | Blocks or redacts API keys, passwords, credit cards, and SSNs before they leave your device or enter logs |
| **Risky file uploads** | Yes | Browser | Scans `.docx` and `.pdf` text locally before upload and blocks key/config files (`.env`, `.pem`, `.key`) by name |
| **Suspicious links & hidden text** | Yes | Browser | Flags risky URLs, invisible characters, look-alike letters, and encoded payloads inside prompts |
| **Device privacy access** | Yes | Agents | Blocks clipboard reads by default; asks with expiring permission before accessing camera, mic, or screen |
| **Internal network access (SSRF)** | Yes | Agents | Stops proxied agent requests from reaching `localhost` or private internal IP addresses |
| **Escaping allowed folders** | Yes | Agents | Blocks `../` path traversal and symlink tricks outside the workspace folder |
| **Fake approvals & edited logs** | Yes | Agents | Makes approvals single-use and tamper-checks history logs so edits are detected |
| **Poisoned external feeds** | Partial | Agents | External security intel is advisory only — it can never approve an action or override a `BLOCK` |

See the default tool-call rules (`read_file`, `search_notes`, `read_webpage`, `write_file`, `send_email`, `http_post`, `run_shell`, `delete_file`, plus `default: ask` / default-deny for unlisted tools) in [`policies/default.yaml`](policies/default.yaml).

**Not covered (out of scope):**
- **SQL injection:** AgentFirewall guards AI tool actions, not database queries. Use parameterized queries and a DB/web WAF.
- **Malware & general phishing sites:** Not a replacement for antivirus (e.g., Windows Defender) or browser Safe Browsing.
- **Unproxied apps, macOS & native mobile apps:** Only protects traffic routed through AgentFirewall or the supported browser extension.

---

## Threat Model & Honest Limitations

- **Enforcement boundary:** Protects tool traffic routed through the Security Engine, MCP proxy (`proxy-stdio`), or installed agent hooks, plus supported consumer AI web UIs via the MV3 extension. Unproxied native OS apps, raw SDK calls, and native iOS/Android mobile apps are outside scope (no kernel driver or system service is installed).
- **Platform support:** Verified on Windows 10/11 x64 and Ubuntu 24.04 / WSL2. macOS is not supported in v2.0.0.
- **Unsigned Windows binary:** `agentfirewall.exe` carries no Microsoft Authenticode signature (`NotSigned`). SmartScreen may warn; verify checksums in `SHA256SUMS.txt` or install via wheel/source.
- **Browser editor & attachment limits:** Consumer Microsoft Copilot's rich-text editor blocks automatic deletion of pasted secrets (text is highlighted; press `Ctrl+A` then `Backspace`/`Delete`). `.docx` XML and `.pdf` text (incl. Word/Docs/Preview `/ToUnicode` CMaps) are scanned locally; `.pptx`, `.xlsx`, and image attachments are not parsed in-browser, and sensitive extensions (`.env`, `.pem`, `.key`, etc.) are blocked by filename.
- **Actions, not factual accuracy:** AgentFirewall governs tool execution and channel provenance, not whether external text is truthful. Security still depends on the host harness labeling external inputs `UNTRUSTED`.
- **Advisory components & PQC gap:** Threat-intel feeds and ONNX neural RAG never grant permissions or override `BLOCK`. `SLH-DSA` (FIPS 205) is unavailable in `cryptography 51.0.1`.
- **Live email scanner distinction:** `live_email_listener.py` and the legacy Streamlit inbox view read real IMAP messages when configured, then run tool calls inside the mock `Sandbox`. No real emails are sent and no host commands execute.

---

## Repository Structure

```text
AgentFirewall/
├── .github/                  # CI workflows, Dependabot, PR & issue templates
├── src/
│   ├── firewall/             # Provenance v2, Guard, policies, PQC keystore, consumer AI store, threat intel & RAG
│   ├── proxy/                # Security Engine REST API, MCP reverse proxy, OS isolation, lifecycle CLI
│   ├── agent/                # Scripted & LLM agents, scenario suite, simulated Sandbox
│   └── redteam/              # Adversarial mutation fuzzer
├── integrations/
│   ├── antigravity/          # Verified PreToolUse hook & MCP config
│   ├── browser_extension/    # MV3 Consumer AI Guard (Chrome & Edge, 25/25 tests)
│   ├── claude-code/          # Optional hook helper
│   └── cursor/               # Optional hook helper
├── dashboard/                # Primary Next.js 16 Command Center (BFF auth, 24/24 Vitest)
├── website/                  # Public website, interactive demo & docs (Vercel)
├── benchmarks/               # Scenario suite, fuzzer, bounded verifier & saved reports
├── tests/                    # 481 Python tests (0 skipped on Windows; CI runs Win & Ubuntu)
├── policies/                 # Declarative YAML tool policies (default.yaml)
├── deploy/                   # Windows, Linux/WSL2, Docker, nginx mTLS & seccomp configs
├── docs/                     # Architecture, threat model, PQC, install, privacy & assets
├── examples/                 # Standalone Nemotron reasoning API example
├── app/                      # Legacy 7-page Streamlit cockpit
├── run_demo.py               # Quick CLI attack vs. firewall demo
├── live_email_listener.py    # Read-only IMAP polling prototype (mock Sandbox actions)
├── pyproject.toml            # Package metadata (v2.0.0, MIT) & optional extras
├── requirements.txt          # Pinned demo/dashboard dependencies
└── SECURITY.md · CHANGELOG.md · CITATION.cff · CODE_OF_CONDUCT.md · CONTRIBUTING.md · LICENSE
```

---

## Documentation Index

| Topic | Document |
| :--- | :--- |
| Install, upgrade, repair & uninstall | [docs/WINDOWS_AND_LINUX_INSTALL.md](docs/WINDOWS_AND_LINUX_INSTALL.md) · [docs/AGENT_INSTALL_GUIDE.md](docs/AGENT_INSTALL_GUIDE.md) |
| Threat model & enforcement matrix | [docs/v2/THREAT_MODEL_V2.md](docs/v2/THREAT_MODEL_V2.md) · [docs/v2/PRIVACY_GUARD_PLATFORM_MATRIX.md](docs/v2/PRIVACY_GUARD_PLATFORM_MATRIX.md) |
| Post-quantum cryptography & keystore | [docs/v2/CRYPTO_AND_PQC_READINESS.md](docs/v2/CRYPTO_AND_PQC_READINESS.md) |
| Consumer AI browser extension | [integrations/browser_extension/README.md](integrations/browser_extension/README.md) · [docs/v2/CONSUMER_AI_FEASIBILITY.md](docs/v2/CONSUMER_AI_FEASIBILITY.md) |
| Release evidence & changelog | [docs/v2/FINAL_COMPLETION_EVIDENCE_REPORT.md](docs/v2/FINAL_COMPLETION_EVIDENCE_REPORT.md) · [CHANGELOG.md](CHANGELOG.md) |
| Privacy inventory & legal drafts | [docs/DATA_PRIVACY_INVENTORY.md](docs/DATA_PRIVACY_INVENTORY.md) · [docs/legal/PRIVACY_POLICY.md](docs/legal/PRIVACY_POLICY.md) · [docs/legal/TERMS_OF_SERVICE.md](docs/legal/TERMS_OF_SERVICE.md) |
| Community & citation | [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CITATION.cff](CITATION.cff) · [SECURITY.md](SECURITY.md) |

Report vulnerabilities privately to [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com) (general support: [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com)).

---

## Contributors & License

Jointly built and maintained by **Mohan Mallempudi** ([@mohanmallempudi](https://github.com/mohanmallempudi)) and **Vignesh Koustubha Dhar Appana** ([@AVKD1279](https://github.com/AVKD1279)).

Licensed under the [MIT License](LICENSE) — `Copyright (c) 2026 Mohan Mallempudi and Vignesh Koustubha Dhar Appana`. Third-party notices live in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No Microsoft certification, antivirus approval, or 100% security guarantee is claimed.

---

<p align="center">
  <em>Perfect security doesn't exist. Responsibility does.<br />Stay curious. Stay cautious. Stay secure.</em>
</p>
