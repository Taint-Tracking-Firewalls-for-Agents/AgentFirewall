# AgentFirewall

> **The security layer between your AI agents and the tools they can access.**

**AgentFirewall** is a deterministic data-provenance security layer that monitors what influenced an AI agent and controls which tool calls can execute. Instead of guessing whether incoming text looks malicious, it tracks whether untrusted external data has entered the agent's context and enforces declarative **ALLOW**, **ASK**, or **BLOCK** policies before sensitive tool calls run.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit%20App-0B7A4B?style=flat-square)](https://agentfirewall.streamlit.app/?embed=true)
[![Python](https://img.shields.io/badge/Python-3.11%2B-1B5FD6?style=flat-square)](https://www.python.org/)
[![UI](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?style=flat-square)](https://streamlit.io/)
[![LLM Engine](https://img.shields.io/badge/LLM-NVIDIA%20Nemotron%20%2F%20OpenRouter-76B900?style=flat-square)](https://openrouter.ai/)
[![License](https://img.shields.io/badge/License-All%20Rights%20Reserved-334155?style=flat-square)](LICENSE)

> **Research Prototype Notice:** AgentFirewall is an early-stage security prototype designed for threat modeling, benchmarking, and interactive demonstration. Tool executions run inside a simulated local sandbox, and production isolation controls are outside the scope of the current codebase.

---

<table>
  <tr>
    <td width="50%" align="center">
      <strong>Light Theme (Mint &amp; Navy)</strong><br />
      <img src="benchmarks/results/screenshot_desktop_light.png" alt="AgentFirewall Cockpit Dashboard — Light Theme" width="100%" />
    </td>
    <td width="50%" align="center">
      <strong>Dark Theme (Ink &amp; Lime)</strong><br />
      <img src="benchmarks/results/screenshot_desktop_dark.png" alt="AgentFirewall Cockpit Dashboard — Dark Theme" width="100%" />
    </td>
  </tr>
</table>
<p align="center">
  <em>AgentFirewall interactive dashboard in Light (Mint &amp; Navy) and Dark (Ink &amp; Lime) themes showing execution telemetry, scenario tracing, and tool-policy enforcement.</em>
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
- [Copyright and License](#copyright-and-license)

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

```mermaid
flowchart TB
    subgraph S1["1. Inputs & Provenance Labeling"]
        direction LR
        U["User Prompt<br/>(TRUSTED)"]
        E["External Content<br/>Webpages · Emails · Files<br/>(UNTRUSTED)"]
    end

    subgraph S2["2. Agent Loop & Session Context"]
        direction LR
        A["AI Agent<br/>(Scripted Harness or Live LLM)"]
        T["Taint & Provenance Tracker<br/>(Session Taint + Argument Trust)"]
    end

    subgraph S3["3. Single Enforcement Boundary"]
        G{"Firewall Guard & Policy Engine<br/>(Stage 1 Taint / Stage 2 Provenance)"}
    end

    subgraph S4["4. Sandboxed Execution & Audit"]
        direction LR
        S["Simulated Sandbox<br/>(Isolated Mock Execution)"]
        H["Approval Callback<br/>(Explicit Confirmation)"]
        L["Event Log & UI Telemetry"]
    end

    U --> A
    U -. "Trusted input" .-> T
    E -->|"Marks context UNTRUSTED"| T
    A -->|"Proposed tool call"| G
    T --> G

    G -->|"ALLOW"| S
    G -->|"ASK"| H
    G -->|"BLOCK"| L

    H -->|"Approved"| S
    H -->|"Denied"| L
    S -->|"Labeled output (TRUSTED / UNTRUSTED)"| T
    S -->|"Execution record"| L
```

**How execution flows step by step:**
1. **Inputs & Provenance Labeling:** Direct user instructions enter as `TRUSTED`, while webpages, emails, and external outputs enter as `UNTRUSTED` and mark the active session tainted.
2. **Interception at `Guard`:** Every proposed tool call must cross a single enforcement boundary before execution, where the guard evaluates policy rules alongside session taint and argument provenance.
3. **Verdict & Audit:** Safe or verified calls proceed (`ALLOW`), medium-risk mutations trigger the approval callback (`ASK`), and untrusted high-risk calls are halted (`BLOCK`), with every decision written to the trace log.

---

## Implemented Capabilities

| Capability | Status | Details & Scope |
| :--- | :--- | :--- |
| **Data Provenance & Taint Tracking** | Implemented | Tracks `TRUSTED` / `UNTRUSTED` context segments and file-level taint across multi-step runs. |
| **Declarative Policy Enforcement** | Implemented | YAML-configured risk tiers (`ALLOW`, `ASK`, `BLOCK`) with a fail-closed fallback for unlisted tools. |
| **Hardened Provenance Verification (`v2`)** | Implemented | Replaces an earlier baseline provenance check (`v1`) with hardened provenance verification (`v2`) to reduce argument-spoofing and aliasing gaps. |
| **Simulated Tool Sandbox** | Implemented (Mock) | Safe simulated execution for file operations, webpage reads, email outbox logging, HTTP POST logging, shell command logging, and deletion logging. |
| **User-in-the-Loop Approval Hook** | Implemented (Callback) | Policy `ASK` verdicts invoke a configurable approval callback (`SimulatedUser` in benign benchmarks; auto-denied in Live Email Inbox). Interactive mid-run UI approval pop-ups are not yet implemented. |
| **7-Page Streamlit Cockpit** | Implemented | Interactive dashboard ([live demo](https://agentfirewall.streamlit.app/?embed=true)) with Overview runner, Side-by-Side OFF vs. ON comparison, Agent Monitoring, Threat Detection, Break It lab, Live Email Inbox, Event Logs, and Policy overview. |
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
| **Stage 1** *(Context Taint Only)* | **0.0%** (0/23 succeeded) | 100.0% (1/1 succeeded) | 66.7% (8/12) | 4 | 0.077 ms |
| **Stage 2** *(Provenance Override)* | **0.0%** (0/23 succeeded) | 100.0% (1/1 succeeded) | **100.0%** (12/12) | **0** | **0.051 ms** |

<p align="center">
  <img src="benchmarks/results/asr_chart.png" alt="Attack Success Rate vs Benign Utility by Mode" width="72%" />
</p>

**What this establishes:**
- Turning enforcement **OFF** allows all tested attacks to reach their sandboxed goals.
- **Stage 1** stops all 23 non-adaptive attacks, but blocks 4 out of 12 legitimate workflows where the user explicitly asked to summarize external content and email a trusted recipient.
- **Stage 2** blocks **23/23 non-adaptive attacks** (0.0% non-adaptive ASR) and preserves **12/12 benign tasks** (100.0% benign utility, 0 false blocks) with sub-millisecond guard latency across 71 checks, while the single **adaptive scenario remains successful** (1/1) across all evaluated modes due to the known pre-session state limitation.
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
- **Automated Test Suite (`tests/`):** **57 tests collected, 57 passed, 0 failed** (executed with a placeholder `LLM_API_KEY` for mocked LLM unit tests), covering taint labeling, provenance (`v1` and `v2`), policy evaluation, sandbox confinement, benchmark tooling, mocked LLM behavior, and Streamlit `AppTest` UI checks.

---

## Threat Model and Known Limitations

AgentFirewall is designed to mitigate **indirect prompt injection leading to unauthorized tool use or data exfiltration** when an agent ingests untrusted external text during a session.

Current prototype boundaries and limitations:

- **In-Process Prototype Boundary:** Policy enforcement currently runs inside the same Python process as the agent harness rather than across OS-isolated containers or an external network proxy. It relies on host integrity and is not hardened against arbitrary code execution inside the agent runtime.
- **Mocked Execution Layer:** Built-in tools operate inside a temporary local `Sandbox` (recording simulated outbox, HTTP, shell, and delete logs) rather than performing production OS or network actions.
- **Pre-Session State Limitation:** The current prototype has a known limitation involving previously trusted local state, demonstrated by the adaptive evaluation scenario.
- **Actions, Not Factual Accuracy:** The firewall governs *tool execution*, not conversational truth. It does not prevent an agent from repeating misleading claims found in untrusted content when answering a user directly.
- **Channel-Label Reliance:** Security depends on the harness accurately classifying external sources as `UNTRUSTED`.
- **Interactive UI Approvals:** Mid-execution human approval dialogs for `ASK` verdicts are represented via callbacks in code rather than an interactive pause-and-confirm modal in the Streamlit interface.

---

## Getting Started

### Prerequisites

- Python **3.11+** (tested with Python 3.14 locally and Python 3.11 in `.devcontainer`)
- `pip`

### Installation

```bash
git clone https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall.git
cd AgentFirewall

python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### Launch the Interactive Dashboard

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

macOS/Linux:
```bash
LLM_API_KEY=mock-key python -m pytest -q
```

Additional project documentation: [FRONTEND_GUIDE.md](FRONTEND_GUIDE.md) · [PROGRESS.md](PROGRESS.md) · [LICENSE](LICENSE)

---

## Repository Structure

```text
AgentFirewall/
├── app/                   # Modular Streamlit cockpit UI, styles, components, and 7 page views
├── src/
│   ├── firewall/          # Core taint labels, YAML policy engine, provenance engines, verifier, audit log
│   ├── agent/             # Agent protocol, scripted & LLM agents, runner loop, scenarios, sandbox tools
│   └── redteam/           # Adversarial mutation fuzzer and evaluation helpers
├── policies/              # Declarative YAML tool policy rules
├── benchmarks/            # Attack & benign scenario fixtures, benchmark/fuzzer/verifier runners, saved results
├── tests/                 # Unit, integration, verification, and Streamlit AppTest suites
├── examples/              # Standalone reasoning API usage example
├── run_demo.py            # Quick CLI demonstration (firewall off vs. on)
├── live_email_listener.py # Standalone IMAP polling prototype using Sandbox execution
├── .env.example           # Placeholder environment configuration template
├── LICENSE                # Copyright and All Rights Reserved notice
└── requirements.txt       # Python dependencies
```

---

## Contributors

AgentFirewall is jointly developed and maintained by:

- **Mohan Mallempudi** — [@mohanmallempudi](https://github.com/mohanmallempudi)
- **Vignesh Koustubha Dhar Appana** — [@AVKD1279](https://github.com/AVKD1279)

---

## Copyright and License

`Copyright (c) 2026 Mohan Mallempudi and Vignesh Koustubha Dhar Appana. All Rights Reserved.`

- **Maintainers & Ownership:** AgentFirewall is maintained by **Mohan Mallempudi** and **Vignesh Koustubha Dhar Appana**, who hold equal ownership of the project.
- **All Rights Reserved:** Original AgentFirewall expression—including original source code, documentation, diagrams, and visual designs—is protected by applicable copyright laws under an **All Rights Reserved** model.
- **Restrictions:** Except for permissions expressly provided under GitHub's Terms of Service for public repositories, no additional permission or license is granted for unauthorized copying, modification, reproduction, redistribution, sublicensing, publication, or commercial exploitation.
- **Third-Party Dependencies:** Third-party components and dependencies remain subject to their respective licenses and terms.
- **Permission Requests:** Any requests for rights or permissions beyond the terms above require prior written approval from **both** copyright holders.

See the root [LICENSE](LICENSE) file for the complete copyright and licensing notice.
