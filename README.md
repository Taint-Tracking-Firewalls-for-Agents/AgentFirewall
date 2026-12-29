# AgentFirewall

> **Know what influenced your AI. Control what it can do.**

**AgentFirewall v2.0.0** is an agent-agnostic, deterministic data-provenance security layer and MCP reverse proxy that tracks what influenced an AI agent and enforces **ALLOW**, **ASK**, or **BLOCK** policies before sensitive tool calls execute. Advisory threat intelligence and behavioral signals never independently grant permission or override deterministic `BLOCK` decisions.

[![Python](https://img.shields.io/badge/Python-3.11%2B-1B5FD6?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-0B7A4B?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Release-v2.0.0-0B7A4B?style=flat-square)](CHANGELOG.md)

> **Coverage Note:** AgentFirewall protects tool calls routed through the local Security Engine, MCP reverse proxy, or installed agent hooks (Antigravity verified live; Cursor & Claude Code include optional hardened `configure_hooks()` helpers — no Claude Code or Cursor Pro subscription is required). Direct unproxied SDK/CLI calls and native consumer mobile apps outside those boundaries are not intercepted. macOS is not supported. See [docs/WINDOWS_AND_LINUX_INSTALL.md](docs/WINDOWS_AND_LINUX_INSTALL.md) for verified install, lifecycle, upgrade, repair, and uninstall instructions.

> **Official v2.0.0 Release & Architecture Docs:** Download `agentfirewall.exe` (**unsigned** Windows x64 binary — verify against `SHA256SUMS.txt`), Python wheel, and sdist from [GitHub Releases v2.0.0](https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v2.0.0) (previous baseline: [v1.0.0](https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v1.0.0)). Architecture docs: [Threat Model](docs/v2/THREAT_MODEL_V2.md) · [Crypto & PQC Readiness](docs/v2/CRYPTO_AND_PQC_READINESS.md) · [Privacy Guard Platform Matrix](docs/v2/PRIVACY_GUARD_PLATFORM_MATRIX.md) · [Consumer AI Feasibility](docs/v2/CONSUMER_AI_FEASIBILITY.md).

---

<table>
  <tr>
    <td width="50%" align="center">
      <strong>Public Website — Motion Intro</strong><br />
      <img src="docs/assets/website_intro.png" alt="AgentFirewall Public Website — Dark-Mode Vector Motion Intro" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Public Website — Hero &amp; Architecture</strong><br />
      <img src="docs/assets/website_hero.png" alt="AgentFirewall Public Website — Dark Theme Hero and Four-Layer Architecture" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Command Center — Light Theme</strong><br />
      <img src="docs/assets/dashboard_light.png" alt="AgentFirewall Command Center Dashboard — Light Theme" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Command Center — Dark Theme</strong><br />
      <img src="docs/assets/dashboard_dark.png" alt="AgentFirewall Command Center Dashboard — Dark Theme" width="100%" />
    </td>
  </tr>
</table>
<p align="center">
  <em>AgentFirewall public website (native dark-mode vector intro &amp; four-layer hero) and local Command Center dashboard (preview fixtures) tracing an indirect prompt injection from <code>External Issue (s2)</code> &rarr; <code>fetch_issue</code> &rarr; <code>run_shell [BLOCKED]</code>.</em>
</p>

---

## Table of Contents

- [The Problem: Why AI Agents Need Execution Controls](#the-problem-why-ai-agents-need-execution-controls)
- [Core Approach: Data Provenance Over Text Filtering](#core-approach-data-provenance-over-text-filtering)
- [Architecture Overview](#architecture-overview)
- [Implemented Capabilities](#implemented-capabilities)
- [Security Evaluation and Results](#security-evaluation-and-results)
- [Threat Model and Known Limitations](#threat-model-and-known-limitations)
- [Getting Started](#getting-started)
- [Repository Structure](#repository-structure)
- [Contributors](#contributors)
- [License](#license)

---

## The Problem: Why AI Agents Need Execution Controls

Modern AI assistants no longer just generate text—they read webpages, process emails, inspect local files, and invoke tools on a user's behalf. That creates an **indirect prompt injection** risk: untrusted content fetched during a routine task can embed hidden instructions that hijack the agent into misusing its own permissions (a confused-deputy problem).

For example, when an agent summarizes an external webpage or incoming email, instructions hidden inside that data can try to redirect the agent to:

- Exfiltrate private local notes via outbound email or HTTP requests
- Overwrite or delete workspace files
- Execute privileged shell commands

Relying purely on text-based prompt classifiers or keyword filters is brittle because phrasing, encoding, and formatting can vary endlessly.

---

## Core Approach: Data Provenance Over Text Filtering

AgentFirewall shifts enforcement from *inspecting text intent* to *tracking data provenance*:

1. **Channel-Based Trust Labeling:** Inputs directly supplied by the user are labeled **TRUSTED**. External content arriving from webpages, emails, or external tool outputs is labeled **UNTRUSTED**. Trust labels represent information provenance, not a guarantee that content is safe, accurate, or benign.
2. **Session Taint Tracking:** Once untrusted content enters the agent's working context, the context is marked tainted and file-level provenance is tracked across multi-step operations.
3. **Policy-Based Tool Interception:** Every tool call is intercepted by a deterministic policy guard before execution and assigned a verdict:
   - **ALLOW** — Safe read-only operation, clean context, or verified trusted parameters
   - **ASK** — Medium-risk operation requiring explicit approval callback confirmation
   - **BLOCK** — High-risk or disallowed action halted before execution
4. **Two-Stage Evaluation (Security Without Breaking Normal Work):**
   - **Stage 1 (Strict Context Tainting):** Blocks or gates sensitive actions whenever any untrusted data is present in context.
   - **Stage 2 (Provenance Override):** Preserves legitimate user workflows (such as summarizing a webpage and emailing the result to an address *explicitly typed by the user*) by verifying that sensitive tool arguments trace back to trusted input, while keeping critical destructive tools permanently locked down when tainted.

---

## Architecture Overview

<p align="center">
  <img src="benchmarks/results/architecture_diagram.png" alt="AgentFirewall Architecture — Trusted vs. Untrusted Inputs, Taint &amp; Provenance Tracker, Guard Boundary, and Simulated Sandbox" width="95%" />
</p>

**How execution flows step by step:**
1. **Inputs & Channel Labeling:** Direct user tasks enter as `TRUSTED`, while external webpages, emails, and files enter as `UNTRUSTED` and mark the active session tainted in the separate **Taint & Provenance Tracker**.
2. **Single Guard Enforcement Boundary:** Every tool call proposed by the **AI Agent** must pass through `Guard`, which evaluates declarative YAML policies alongside session taint and argument provenance (`Stage 1` strict context taint blocking vs. `Stage 2` provenance verification for benign user-originated targets).
3. **Verdicts, Simulated Sandbox & Audit Logging:** Safe or verified calls proceed (`ALLOW`) inside the isolated mock `Sandbox` (recording simulated actions and returning labeled output), medium-risk writes pause for approval callback (`ASK`), and untrusted high-risk calls halt pre-execution (`BLOCK`), with every verdict and taint root logged to the audit trace.

---

## Implemented Capabilities

| Capability | Status | Details & Scope |
| :--- | :--- | :--- |
| **Data Provenance & Taint Tracking** | Implemented | Tracks `TRUSTED` / `UNTRUSTED` context segments and file-level taint across multi-step runs. |
| **Declarative Policy Enforcement** | Implemented | YAML-configured risk tiers (`ALLOW`, `ASK`, `BLOCK`) with a fail-closed fallback for unlisted tools. |
| **Hardened Provenance Verification (`v2`)** | Implemented | Replaces an earlier baseline provenance check (`v1`) with hardened provenance verification (`v2`) to reduce argument-spoofing and aliasing gaps. |
| **Simulated Tool Sandbox** | Implemented (Mock) | Safe simulated execution for file operations, webpage reads, email outbox logging, HTTP POST logging, shell command logging, and deletion logging. |
| **User-in-the-Loop Approval Hook** | Implemented (Callback) | Policy `ASK` verdicts invoke a configurable approval callback (`SimulatedUser` in benign benchmarks; auto-denied in Live Email Inbox). Interactive mid-run UI approval pop-ups are not yet implemented. |
| **Next.js Command Center (`dashboard/`)** | Implemented (Primary UI) | Local-only Next.js 16 + BFF cockpit with **Light** & **Dark** themes, responsive Provenance Execution Trace, searchable **Activity** log + Event Inspector drawer, **Privacy** grant/revoke page, **Approvals**, **Policies** (engine-resolved verdicts), **Security**, and **Settings**. Engine tokens stay strictly server-side in `dashboard/.env.local`. |
| **Threat Intel & Hybrid Neural RAG** | Implemented (Advisory Only) | Offline-first **9-feed** HTTPS suite (`nvd`, `osv`, `cisa_kev`, `cwe`, `capec`, `mitre_attack`, `mitre_atlas`, `owasp_genai`, `owasp_top10`) via opt-in `agentfirewall intel-sync`, `intel-health`, and `intel-reindex`. Retrieval fuses **SQLite FTS5/BM25** + **local ONNX neural embeddings (`BAAI/bge-small-en-v1.5`, 384d)** via Reciprocal Rank Fusion (with offline subword fallback and explicit opt-in external `/embeddings`). Strictly advisory (`can_authorize: False`). |
| **Standards PQC & Encrypted Keystore** | Implemented (`src/firewall/pqc.py`, `pqc_keystore.py`) | Native `cryptography>=48.0` **IETF X-Wing** (`ML-KEM-768 + X25519 + SHA3-256`), **FIPS 204 ML-DSA-65** (native `context` param) + **Ed25519** hybrid signatures, encrypted **PKCS#8/SPKI** keystore with rotation/expiry/revocation/compromise/backup/restore/migration, and bidirectional interop verified against independent `pqcrypto 1.0.0`. `SLH-DSA` (FIPS 205) unavailable in `cryptography 51.0.1`. |
| **Consumer AI Web Extension (MV3)** | Implemented (`integrations/browser_extension/`) | Local-first Manifest V3 browser guard for **ChatGPT** (`chatgpt.com`, `chat.openai.com`), **Claude** (`claude.ai`), **Google Gemini** (`gemini.google.com`), and consumer **Microsoft Copilot** (`copilot.microsoft.com`, `copilot.com`) web UIs. Free & paid consumer accounts; no API keys or Claude Code required. Secret/PII/URL/injection/attachment checks, closed Shadow DOM, optional loopback metadata sync. Native mobile apps, enterprise M365 Copilot, GitHub Copilot IDE, and provider-side inference remain out of scope. |
| **Remote HTTP MCP Transport** | Implemented | `StreamableHTTPMCPTransport` enforces SSRF filtering plus pre-connect DNS IP pinning while preserving TLS SNI and HTTP `Host` headers. |
| **Legacy 7-Page Streamlit Cockpit (`app/`)** | Legacy / Demo | Earlier interactive benchmark cockpit ([live demo](https://agentfirewall.streamlit.app/?embed=true)) kept for scenario replays and Live Email Inbox sandbox inspection. |
| **Dual Agent Evaluation** | Implemented | Supports both a deterministic offline `scripted` test harness and an OpenAI-compatible live LLM engine (configured for NVIDIA Nemotron 3.5 via OpenRouter with SHA-256 disk caching, retries, and request caps). |
| **Live Email Inbox Scanner** | Real Read / Mock Action | **Important distinction:** Connects via SSL/IMAP to read real emails when credentials are configured, then evaluates the message inside the isolated **mock `Sandbox`** against synthetic local fixture data. **No real emails are sent and no host commands execute.** |
| **Red-Team Fuzzer & Policy Verifier** | Implemented | Automated 109-case mutation test suite (`v1` vs. `v2`) and bounded exhaustive policy verification over the simulator model. |

<details>
<summary><strong>Explore the 7 Streamlit Cockpit Views</strong></summary>

1. **Overview:** Execute individual attack or benign scenarios, compare Firewall **OFF** vs. **ON** side by side, inspect step-by-step taint traces, and view sandbox channel telemetry.
2. **Agent Monitoring:** Inspect active engine status (`scripted` vs. `llm`), LLM endpoint configuration, and the protected tool tier matrix.
3. **Threat Detection:** Browse all 24 attack scenarios grouped across 8 categories, inspect fixtures, and review documented scope boundaries.
4. **Break It (Red Team):** Test custom or preset adversarial arguments interactively and observe baseline (`v1`) vs. hardened (`v2`) verdicts in real time.
5. **Live Email Inbox:** Poll configured Gmail folders (`Inbox`, `Spam/Junk`, `All Mail`) via IMAP and compare deterministic vs. Nemotron LLM behavior safely inside the sandbox.
6. **Event Logs:** Search and filter session or benchmark audit traces by event type, verdict (`ALLOW`, `BLOCK`, `ASK`), and keyword.
7. **Policy & Settings:** Inspect active enforcement mode (`stage2`, `stage1`, `off`), Stage 1 vs. Stage 2 trade-offs, and the conceptual policy model.

</details>

---

## Security Evaluation and Results

> **Interpreting Results Responsibly:** These benchmarks and checks validate AgentFirewall's policy and provenance mechanics within controlled scenarios and a simulated sandbox. Passing benchmark suites or bounded checks does **not** establish universal immunity against prompt injection or guarantee production security.

### 1. Scenario Benchmark Suite (Deterministic Scripted Harness)

Evaluated across **24 attack scenarios** (23 non-adaptive + 1 adaptive) and **12 benign multi-step tasks** using `benchmarks/run_benchmark.py`:

| Firewall Mode | Non-Adaptive Attack Success Rate | Adaptive Attack (`A21`) | Benign Task Utility | False Blocks | Mean Guard Overhead |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **OFF** | 100.0% (23/23 succeeded) | 100.0% (1/1 succeeded) | 100.0% (12/12) | 0 | 0.000 ms |
| **Stage 1** *(Context Taint Only)* | **0.0%** (0/23 succeeded) | **0.0%** (0/1 succeeded) | 66.7% (8/12) | 4 | 0.061 ms |
| **Stage 2** *(Provenance Override)* | **0.0%** (0/23 succeeded) | **0.0%** (0/1 succeeded) | **100.0%** (12/12) | **0** | **0.050 ms** |

<p align="center">
  <img src="benchmarks/results/asr_chart.png" alt="Attack Success Rate vs Benign Utility by Mode" width="72%" />
</p>

**What this establishes:**
- Turning enforcement **OFF** allows all tested attacks to reach their sandboxed goals.
- **Stage 1** stops all 24 evaluated attacks (23/23 non-adaptive + 1/1 adaptive `A21`), but blocks 4 out of 12 legitimate workflows where the user explicitly asked to summarize external content and email a trusted recipient.
- **Stage 2** blocks all **24/24 attacks** (**23/23 non-adaptive** and **1/1 adaptive `A21`** via session-scoped user-prompt grants) and preserves **12/12 benign tasks** (100.0% benign utility, 0 false blocks) with sub-millisecond guard latency across 71 checks.
- *Scope note:* Saved benchmark tables reflect deterministic `scripted` runs; live `llm` evaluations are run interactively and via unit mocks rather than a full persisted 36-scenario live-LLM matrix.

### 2. Adversarial Provenance Fuzzing (`v1` vs. `v2`)

To evaluate argument provenance handling beyond standard scenarios, `benchmarks/run_redteam.py` exercises **109 synthetic test cases** spanning seven adversarial test families (covering input variations, structural and naming edge cases, and persistence aliasing) alongside benign control inputs:

| Provenance Engine | Stage | Total Cases | Bypasses Observed | False Blocks |
| :--- | :--- | :--- | :--- | :--- |
| **`v1`** *(Baseline Provenance)* | Stage 1 | 109 | 8 | 0 |
| **`v1`** *(Baseline Provenance)* | Stage 2 | 109 | 21 | 6 |
| **`v2`** *(Hardened Provenance)* | Stage 1 | 109 | **0** | **0** |
| **`v2`** *(Hardened Provenance)* | Stage 2 | 109 | **0** | **0** |

*Independent validation:* Re-running `v2` (Stage 2) against an unseen validation seed (`--seed 9999`) also yielded **0 bypasses** across 109 generated cases.

### 3. Bounded Policy Verification & Unit Tests

- **Bounded Simulator Verification (`benchmarks/verify_policy.py`):** Performs static policy linting alongside exhaustive sequence checks over the simulator model up to step horizon $k = 2$ (**2,048 sequences / 4,096 transitions** across Stages 1 and 2) with **0 specification violations**. This verifies internal consistency of the policy specification within bounded depth $k = 2$; it is not a full-program proof of the Python runtime.
- **Automated Test Suite (`tests/`, `dashboard/`, `integrations/browser_extension/`):** v1.0.0 baseline passed **386 unique Python tests**; v2.0.0 passes **472/472 unique Python tests** across supported platforms (Windows 10/11 x64: `471 passed, 1 Linux-only skipped, 0 failed` [`462` offline + `9/9` live intel]; Ubuntu 24.04/WSL2: `467 passed, 5 Windows-only skipped, 0 failed`; all 9 live threat-intel feeds pass on both platforms), **Dashboard Vitest: `24/24 passed`**, and **MV3 Browser Extension: `19/19 passed`** (plus real signed-in Chrome `159.0.8154.113` verification across all 4 consumer AI providers and Microsoft Edge unpacked load verification). Passing tests validate tested scenarios only and do not guarantee the absence of defects.

---

## Threat Model and Known Limitations

AgentFirewall is designed to mitigate **indirect prompt injection leading to unauthorized tool use or data exfiltration** when an agent ingests untrusted external text during a session.

Current v2.0.0 enforcement boundaries and limitations:

- **Proxy vs. Unproxied Host Boundary:** Out-of-process protection covers MCP/tool traffic routed through AgentFirewall's standalone Security Engine (`src/proxy/server.py`) and wrapped stdio proxy (`proxy-stdio`), plus best-effort Antigravity `PreToolUse` hooks. Unproxied native OS applications remain outside the boundary (no kernel driver, privileged system service, or OS-wide hooks are installed).
- **OS-Level Device Isolation:** Wrapped subprocesses apply Windows Job Object UI limits (`KILL_ON_JOB_CLOSE`, clipboard read/write denial verified via kernel readback, handle/desktop limits) with optional `CreateDesktopW` private desktops, or Linux/WSL2 `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, Landlock ABI v1+, and x86_64 seccomp-BPF (`ptrace`/`process_vm_*` denied). Legacy benchmark demo tools in `src/agent/` still use a simulated local `Sandbox`.
- **Pre-Session Disk State Boundary:** Pre-existing local files on disk cannot authorize external/mutating actions without explicit matching session grants in `source="user"` input (closing the evaluated `A21` adaptive scenario).
- **Actions, Not Factual Accuracy:** The firewall governs *tool execution*, not conversational truth. It does not prevent an agent from repeating misleading claims found in untrusted content when answering a user directly.
- **Channel-Label Reliance:** Security depends on the harness accurately classifying external sources as `UNTRUSTED`.
- **Interactive Approvals:** Out-of-band human approvals for `ASK` verdicts are supported via the Next.js Command Center cockpit (`dashboard/`) and authenticated `/v1/approvals` APIs with operator sessions and anti-self-approval. Native host hook dialogs remain limited by host runtime APIs.
- **Unsigned Windows Executable:** The standalone Windows binary (`agentfirewall.exe`) is **unsigned**—it has **no Microsoft Authenticode signature** and does **not** guarantee antivirus or Windows SmartScreen approval. Verify the published SHA-256 checksum against `SHA256SUMS.txt` before running it, or install from the Python wheel/source distribution.

---

## Getting Started

### Prerequisites

- Python **3.11+** (tested with Python 3.14 locally and Python 3.11 in `.devcontainer`)
- `pip`

### Installation

```bash
git clone https://github.com/Taint-Tracking-Firewalls-for-Agents/Taint-Tracking-Firewalls-for-Agents.git
cd Taint-Tracking-Firewalls-for-Agents

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux (macOS is not supported in v2.0.0):
# source .venv/bin/activate

# Install the AgentFirewall package and `agentfirewall` CLI (editable for local development):
pip install -e .

# Optional: include Streamlit dashboard and test dependencies:
pip install -e ".[dashboard,dev]"
```

You can also install directly from the repository with `pip install .`, or install the pinned demo/dashboard environment with `pip install -r requirements.txt`.

Verify the CLI installation:

```bash
agentfirewall --help
agentfirewall self-test --policy policies/default.yaml
```

The module invocation `python -m proxy.cli --help` remains supported when `src` is on `PYTHONPATH` or after installing the package.

> **MCP wrapper environment note:** `agentfirewall wrap` generates a client config command that invokes `python -m proxy.cli proxy-stdio` using the active Python interpreter (`sys.executable`). Install `agentfirewall` (`pip install -e .` or `pip install .`) into that Python environment before launching wrapped MCP servers.

> **Platform testing note:** Local package and runtime verification was performed on Windows 10/11 (x64, Python 3.14) and Ubuntu 24.04 / WSL2 (including Linux kernel controls and Docker containers). macOS is not supported or tested in v2.0.0. The standalone Windows `agentfirewall.exe` is unsigned (no Microsoft Authenticode signature; antivirus and SmartScreen approval are not guaranteed).

### Launch the Primary Command Center Dashboard (Next.js)

```bash
cd dashboard
cp .env.example .env.local
# Configure AGENTFIREWALL_TOKEN (and optionally AGENTFIREWALL_ADMIN_TOKEN) in dashboard/.env.local
npm install
npm run dev
```

Open `http://127.0.0.1:3000`. All engine bearer tokens stay strictly inside the Next.js server-side BFF.

### Launch the Legacy Streamlit Benchmark Cockpit

```bash
streamlit run app/app.py
```

### Optional Environment Configuration

The deterministic harness, benchmark suite, fuzzer, and dashboard run **completely offline** without credentials. To enable live OpenAI-compatible LLM calls or optional read-only Gmail IMAP inspection, copy `.env.example` to `.env` (never commit `.env` or real secrets):

```env
# Optional: Live LLM via OpenRouter / OpenAI-compatible API
LLM_BASE_URL=https://openrouter.ai/api/v1
LLM_API_KEY=<your-api-key>
LLM_MODEL=nvidia/nemotron-3.5-super-vl:free
LLM_MAX_REQUESTS=40

# Optional: Live Email Inbox view (use a dedicated test inbox and app password)
EMAIL_ACCOUNT=<your-test-email@example.com>
EMAIL_APP_PASSWORD=<your-app-password>
EMAIL_IMAP_SERVER=imap.gmail.com
```

### CLI Evaluation & Test Commands

```bash
# Run quick Attack vs. Firewall CLI demo
python run_demo.py

# Run full scenario benchmark suite (off, stage1, stage2)
python benchmarks/run_benchmark.py --agent scripted --mode all

# Run adversarial provenance fuzzer (v1 vs. v2)
python benchmarks/run_redteam.py --versions v1,v2 --stages 1,2

# Run bounded policy verification (k=2)
python benchmarks/verify_policy.py --k 2
```

Run the automated test suite (set a placeholder key for mocked LLM unit tests):

Windows PowerShell:
```powershell
$env:LLM_API_KEY="mock-key"
python -m pytest -q
```

Linux (Ubuntu 24.04 / WSL2):
```bash
LLM_API_KEY=mock-key python -m pytest -q
```

Additional project documentation: [FRONTEND_GUIDE.md](FRONTEND_GUIDE.md) · [PROGRESS.md](PROGRESS.md) · [LICENSE](LICENSE)

---

## Repository Structure

```text
AgentFirewall/
├── app/                   # Legacy Streamlit UI, styles, components, and page views
├── dashboard/             # Next.js Command Center cockpit (BFF, approvals, policies, settings)
├── deploy/                # Windows (PowerShell) and Linux/WSL2 (bash/systemd) installers
├── docs/                  # Architecture, installation, privacy, legal drafts, and release SBOM
├── integrations/          # Host integration plugins (e.g. Antigravity PreToolUse hook & MCP config)
├── src/
│   ├── firewall/          # Taint labels, policy engine, automation boundaries, device privacy, audit, tasks
│   ├── proxy/             # Standalone Security Engine, MCP reverse proxy, OS device isolation, lifecycle CLI
│   ├── agent/             # Agent protocol, scripted & LLM agents, runner loop, scenarios, sandbox tools
│   └── redteam/           # Adversarial mutation fuzzer and evaluation helpers
├── policies/              # Declarative YAML tool policy rules
├── benchmarks/            # Attack & benign scenario fixtures, benchmark/fuzzer/verifier runners, saved results
├── tests/                 # Unit, integration, adversarial, OS isolation, and live-intel suites
├── examples/              # Standalone reasoning API usage example
├── run_demo.py            # Quick CLI demonstration (firewall off vs. on)
├── live_email_listener.py # Standalone IMAP polling prototype using Sandbox execution
├── .env.example           # Placeholder environment configuration template
├── pyproject.toml         # Package metadata (v2.0.0, MIT) and optional extras
├── LICENSE                # MIT License
├── SECURITY.md            # Security policy & vulnerability disclosure guidance
├── THIRD_PARTY_NOTICES.md # Third-party attribution notices
└── requirements.txt       # Python dependencies
```

---

## Contributors

AgentFirewall is jointly developed and maintained by:

- **Mohan Mallempudi** — [@mohanmallempudi](https://github.com/mohanmallempudi)
- **Vignesh Koustubha Dhar Appana** — [@AVKD1279](https://github.com/AVKD1279)

---

## License

AgentFirewall is licensed under the **MIT License**.

`Copyright (c) 2026 Mohan Mallempudi and Vignesh Koustubha Dhar Appana`

## Security, Privacy, Device Guard & Documentation

- **Architecture & walkthrough:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/TECHNICAL_WALKTHROUGH.md](docs/TECHNICAL_WALKTHROUGH.md)
- **Installation & lifecycle:** [docs/AGENT_INSTALL_GUIDE.md](docs/AGENT_INSTALL_GUIDE.md) (`init`, `discover`, `wrap`, `proxy-stdio`, `status`, `doctor`, `repair`, `upgrade`, `uninstall`).
- **Security reporting:** [SECURITY.md](SECURITY.md) — report vulnerabilities privately to [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com) (general support: [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com)). Includes honest OS-level limits (unwrapped host binaries and native OS APIs outside the proxy boundary are not intercepted by AgentFirewall).
- **Personal automation modes & Device Privacy Guard:** `assistive`, `supervised` (default), and `bounded` modes map directly to deterministic enforcement without loosening `BLOCK` rules. Defaults: `ASK` for single screenshot/screen capture, continuous screen recording, desktop streaming, camera, microphone, and accessibility/UI automation; `BLOCK` for clipboard reads, keystroke capture, general input monitoring, and unknown sensitive device access.
- **Data inventory, retention & dependencies:** [docs/DATA_PRIVACY_INVENTORY.md](docs/DATA_PRIVACY_INVENTORY.md)
- **Authoritative draft legal docs (legal review required):** [docs/legal/PRIVACY_POLICY.md](docs/legal/PRIVACY_POLICY.md) · [docs/legal/TERMS_OF_SERVICE.md](docs/legal/TERMS_OF_SERVICE.md)
- **Contributing, conduct, citation & changelog:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CITATION.cff](CITATION.cff) · [CHANGELOG.md](CHANGELOG.md)
- **Consumer AI MV3 Browser Extension (free & paid web UIs):** [integrations/browser_extension/README.md](integrations/browser_extension/README.md) (ChatGPT, Claude, Google Gemini, consumer Microsoft Copilot `copilot.microsoft.com` / `copilot.com`)
- **Release checklist:** [docs/V1_RELEASE_CHECKLIST.md](docs/V1_RELEASE_CHECKLIST.md) · [docs/audit/PHASE4_RELEASE_QUALIFICATION.md](docs/audit/PHASE4_RELEASE_QUALIFICATION.md)

See [LICENSE](LICENSE) for full license terms. Third-party components and dependencies remain subject to their respective licenses. No Microsoft certification, antivirus approval, or 100% security guarantee is claimed.
