# AgentFirewall — Privacy Guard Platform Matrices

> **Core Rule:** *Detection is not prevention. Process recognition is not enforcement. A host hook is not an OS-level security boundary.*
> **Default Verdicts:** Screenshot / Screen Recording / Live Screen Capture / Camera / Microphone / Accessibility Automation = **`ASK`**. Clipboard Reading / Keystroke Logging / Input Monitoring / Browser Data Extraction / Unknown Sensitive = **`BLOCK`**.

## 1. Windows 10/11 x64 Matrix

| Activity | Default | Detection | Prevention | Enforcement Boundary | Process ID | Known Bypasses & Limitations |
|---|---|---|---|---|---|---|
| **Screenshot capture** | `ASK` | Policy rules + command/tool classifier (`device_privacy.py`) | Blocks mediated MCP/tool/shell calls unless expiring grant exists | `APP` (`AUTH` on wrapped MCP) + partial `OS` desktop isolation | Principal/session ID (wrapped tool); child PID on Job Object | Unproxied native apps (Snipping Tool, PowerShell run outside proxy) are **not** OS-blocked. |
| **Continuous screen recording / live capture** | `ASK` | Policy rules + command/tool classifier | Same as above; optional `CreateDesktopW` private desktop for wrapped children | `APP` (`AUTH` mediated) + optional `OS` desktop isolation | Principal/session + child PID | Physical display / external capture / unproxied host apps bypass. |
| **Camera access** | `ASK` | Policy rules + command/tool classifier | Blocks mediated tool calls without grant | `APP` (`AUTH` mediated only) | Principal/session ID | **No unprivileged per-child OS camera lock on stock Windows**; relies on Windows Settings → Privacy → Camera for unproxied apps. |
| **Microphone access** | `ASK` | Policy rules + command/tool classifier | Blocks mediated tool calls without grant | `APP` (`AUTH` mediated only) | Principal/session ID | Same as camera — relies on Windows OS privacy settings outside proxy. |
| **Clipboard reading** | `BLOCK` | Policy rules + OS limit verification | Blocks mediated calls **AND** Job Object `JOB_OBJECT_UILIMIT_READCLIPBOARD` / `WRITECLIPBOARD` on wrapped child processes (verified by kernel readback) | `AUTH` + **`OS` (Windows Job Object)** | Child process in Job Object | Unproxied native OS apps outside the Job Object retain normal user clipboard access. |
| **Keystroke logging / input monitoring** | `BLOCK` | Policy rules + command/tool classifier | Blocks mediated calls **AND** Job Object UI handle/global-atom limits | `AUTH` + partial `OS` (Job Object) | Child process in Job Object | Kernel/driver keyloggers & unproxied processes outside Job Object are outside boundary. |
| **Browser data / credential theft** | `BLOCK` | Policy rules + `workspace_scope.py` + `audit.py` secret redaction | Hard-blocks mediated access to browser stores, cookies, `.env`, SSH keys | `AUTH` | Principal/session ID | Unproxied native OS apps running as same user are outside boundary. |

## 2. Linux (Ubuntu 24.04) & WSL2 Matrix

| Activity | Default | Detection | Prevention | Enforcement Boundary | Process ID | Known Bypasses & Limitations |
|---|---|---|---|---|---|---|
| **Screenshot / screen recording / live capture** | `ASK` | Policy rules + command/tool classifier | Blocks mediated MCP/tool/shell calls without grant | `APP` (`AUTH` mediated) | Principal/session + child PID | Host X11/Wayland compositor permissions control unproxied apps (WSL2 has limited WSLg exposure). |
| **Camera / microphone access** | `ASK` | Policy rules + command/tool classifier | Blocks mediated calls without grant; Landlock restricts `/dev/video*` / `/dev/snd/*` on wrapped children when ABI allows | `AUTH` + partial `OS` (Landlock ABI v1+) | Child PID | Depends on kernel Landlock ABI version; unproxied host apps bypass. |
| **Clipboard reading** | `BLOCK` | Policy rules + command/tool classifier | Blocks mediated calls without grant | `AUTH` (`APP`) | Principal/session ID | No universal unprivileged Wayland/X11 clipboard trap for unproxied apps. |
| **Keystroke logging / input monitoring** | `BLOCK` | Policy rules + seccomp-BPF | Blocks mediated calls **AND** Linux x86_64 seccomp-BPF blocks `ptrace`/`process_vm_*`; Landlock omits `/dev/input/*`; `PR_SET_NO_NEW_PRIVS` + `RLIMIT_CORE=0` | `AUTH` + **`OS` (Landlock + seccomp-BPF)** | Child PID | ARM64 seccomp-BPF filter parity differs from x86_64; unproxied root/user processes bypass. |
| **Browser data / credential theft** | `BLOCK` | Policy rules + Landlock RO path allowlist | Blocks mediated access + Landlock denies undeclared paths for wrapped children | `AUTH` + **`OS` (Landlock)** | Child PID | Requires kernel with Landlock enabled (verified on Ubuntu 24.04/WSL2 CI). |

## 3. macOS
- **Status:** **Unsupported / Untested** in 2.0. Do not advertise macOS OS-level or installer support.

## 4. Grant / Revoke & Audit Workflow
- Issued exclusively by authenticated human operators via `POST /v1/device-privacy/grants` (and the 2.0 **Privacy** dashboard page).
- Every grant is capability-specific, purpose-bound, resource-scoped, TTL-limited, max-use-limited, anti-self-approved, immediately revocable (`POST /v1/device-privacy/grants/{grant_id}/revoke`), suspended automatically during global lockdown, and recorded in the HMAC-SHA256 audit log without storing raw clipboard text, keystrokes, audio, video, or frames.
