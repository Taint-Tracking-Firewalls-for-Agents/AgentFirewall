# AgentFirewall v2.0.0 — Windows & Linux/WSL2 Installation Guide

## Supported Platforms

| Platform | Status | Installer |
|---|---|---|
| Windows 10/11 (Python 3.11+) | Supported (verified locally) | `deploy/windows/install.ps1` |
| Linux / WSL2 (Python 3.11+) | Supported (verified on Ubuntu 24.04 / WSL2 with Python 3.12) | `deploy/linux/install.sh` |
| macOS | Not supported in v2.0.0 | — |

> **Code-signing & trust note:** No Authenticode signing certificate, Microsoft certification, or antivirus vendor approval is included with `v2.0.0`. Windows installer scripts run as transparent PowerShell source, and standalone `agentfirewall.exe` binaries are distributed **unsigned** with SHA-256 checksums (`SHA256SUMS.txt`). Windows SmartScreen may warn on unsigned executables. Always verify the SHA-256 hash before execution:
> ```powershell
> # Windows (PowerShell):
> Get-FileHash .\agentfirewall.exe -Algorithm SHA256
> # Compare output with SHA256SUMS.txt
> ```
> ```bash
> # Linux / WSL2:
> sha256sum -c SHA256SUMS.txt
> ```

---

## Windows Installation

```powershell
.\deploy\windows\install.ps1
```

Optional flags:
- `-WheelPath <path>` — install from a pre-built `agentfirewall-2.0.0-py3-none-any.whl`
- `-InstallDir <dir>` — default: `%LOCALAPPDATA%\AgentFirewall`
- `-HomeDir <dir>` — default: `%USERPROFILE%\.agentfirewall`
- `-SkipInit` / `-SkipStart` — stage installation without initializing or starting the engine

What it does:
1. Provisions an isolated virtual environment inside `%LOCALAPPDATA%\AgentFirewall\venv` (with staging & rollback on failure).
2. Applies owner-only NTFS ACLs (`icacls`) to `%USERPROFILE%\.agentfirewall`, `config.env`, and `data\`.
3. Runs `agentfirewall init` to generate distinct credentials, copy the packaged `default.yaml` policy, and initialize all 10 SQLite stores.
4. Starts the Security Engine bound strictly to loopback (`127.0.0.1`).

---

## Linux / WSL2 Installation

On clean Ubuntu 24.04 / WSL2 (Python 3.12 default), ensure virtual environment support is installed first:

```bash
sudo apt-get update && sudo apt-get install -y python3-venv
```

Then install AgentFirewall into a user-level isolated virtual environment:

```bash
bash deploy/linux/install.sh
```

Or install from a pre-built wheel with optional extras (`dashboard`, `signing`, `dev` — see `pyproject.toml`):

```bash
python3 -m venv "$HOME/.local/share/agentfirewall/venv"
"$HOME/.local/share/agentfirewall/venv/bin/pip" install ./agentfirewall-2.0.0-py3-none-any.whl
# Optional extras (only if needed):
# pip install "agentfirewall[signing]"    # Standards PQC & keystore (cryptography>=48.0)
# pip install "agentfirewall[rag]"        # Local ONNX neural RAG embeddings (fastembed>=0.10.0)
# pip install "agentfirewall[dashboard]"  # Legacy Streamlit dashboard (streamlit, matplotlib)
# pip install "agentfirewall[dev]"        # Test runner (pytest>=8.0)
```

Optional flags:
- `--wheel <path>` — install from a pre-built wheel
- `--install-dir <dir>` — default: `${XDG_DATA_HOME:-$HOME/.local/share}/agentfirewall`
- `--home <dir>` — default: `${AGENTFIREWALL_HOME:-$HOME/.agentfirewall}`
- `--systemd-user` — install the loopback-only user systemd unit (`deploy/linux/agentfirewall.service`)
- `--skip-init` / `--skip-start`

---

## Lifecycle Commands

```bash
agentfirewall start      # Start supervised background engine (loopback-only by default)
agentfirewall stop       # Gracefully stop managed engine and clean PID state
agentfirewall restart    # Stop then start managed engine
agentfirewall health     # Show state: not_installed | stopped | running | healthy | degraded
agentfirewall status     # Show installation, DB inventory, and honest protection coverage
agentfirewall doctor     # Run config, audit-integrity, and offline self-test checks
agentfirewall integrations  # Read-only inspection of Antigravity, Claude Code, and Cursor
```

---

## Verifying the Security Engine Is Running

```bash
# Quick lifecycle check:
agentfirewall health

# Authenticated HTTP check (replace $TOKEN with AGENTFIREWALL_TOKEN from config.env):
curl -sS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/health
```

Expected healthy response: HTTP `200` with `"status": "ok"`, `"audit_integrity": "hmac-sha256"`, and `"authoritative_sessions": true`. Unauthenticated requests to `/health` must return HTTP `401`.

---

## Troubleshooting

- **Legacy CWD-relative database warning on startup:** AgentFirewall refuses to silently abandon existing databases in your working directory if both CWD and `~/.agentfirewall/data/` contain stores. Pass explicit flags (`--db`, `--session-db`, `--workspace-grants-db`, etc.) or archive/migrate the legacy file intentionally.
- **Ubuntu 24.04 / WSL2 `venv` creation fails:** Install `python3-venv` (`sudo apt-get update && sudo apt-get install -y python3-venv`).
- **Antigravity plugin changes not taking effect:** Antigravity does **not** hot-reload `config.json` plugin enablement mid-session. Restart Antigravity after enabling the plugin and verify new records appear in the audit DB.
- **Port `8080` already in use:** Pass `--port <free-port>` on `agentfirewall start`; subsequent `restart` commands preserve the configured port.
- **General support:** [`support.agentfirewall@gmail.com`](mailto:support.agentfirewall@gmail.com) · **Security reports:** [`security.agentfirewall@gmail.com`](mailto:security.agentfirewall@gmail.com).

---

## Upgrade, Repair & Uninstall

- **Upgrade:** Re-run the installer (or `agentfirewall upgrade`). Existing `config.env`, `policy.yaml`, and `data/` are preserved and backed up first.
- **Repair:** `agentfirewall repair` prints a dry-run plan; `agentfirewall repair --yes` backs up config/policy, restores missing stores/policy, and re-applies restrictive permissions. Returns `ok: false` if any required store (including `workspace_grants.db`) is skipped or remains missing.
- **Uninstall (preserves data by default):**
  - Windows: `.\deploy\windows\uninstall.ps1 -ConfirmUninstall` (add `-PurgeData` to delete `%USERPROFILE%\.agentfirewall`).
  - Linux/WSL2: `bash deploy/linux/uninstall.sh --confirm` (add `--purge-data` to delete `~/.agentfirewall`).

---

## Security Boundaries & Limitations

- AgentFirewall **only** enforces tool calls routed through its Security Engine, MCP reverse proxy, or installed agent hooks. Unproxied direct SDK/shell/native OS app calls are `OUTSIDE_BOUNDARY` (no kernel driver, privileged system service, or OS-wide hooks are installed).
- Installing AgentFirewall does **not** automatically wrap configs or enable disabled agent plugins.
- Advisory threat intelligence and ML/behavioral signals never grant permissions or override a deterministic `BLOCK`.
- **Personal automation modes:** `assistive` (reads quiet, edits/shell/writes ask), `supervised` (default: routine authorized dev ops flow quietly), and `bounded` (broader workflows inside explicit duration, server, and step limits). Modes never loosen `BLOCK` defaults or allow destructive actions automatically.
- **Device privacy & OS-level isolation:** Screenshots, screen recording, desktop streaming, camera, microphone, and accessibility automation default to `ASK`; clipboard reads, keystroke capture, input monitoring, and unknown sensitive capabilities default to `BLOCK`. On wrapped subprocesses, Windows enforces Job Object UI limits (`PREVENTED` clipboard reads verified via kernel readback; optional `CreateDesktopW` private desktop), and Linux/WSL2 enforces `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, Landlock ABI v1+, and x86_64 seccomp-BPF (`PREVENTED` `ptrace`/`process_vm_*`).
