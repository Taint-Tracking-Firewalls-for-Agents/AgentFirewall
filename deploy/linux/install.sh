#!/usr/bin/env bash
# User-level Linux / WSL2 installer for AgentFirewall v1.0.0.
# Installs into ${XDG_DATA_HOME:-$HOME/.local/share}/agentfirewall without modifying
# system Python, preserves existing user data on upgrade, and rolls back on failure.
set -euo pipefail

WHEEL_PATH=""
INSTALL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/agentfirewall"
AFW_HOME="${AGENTFIREWALL_HOME:-$HOME/.agentfirewall}"
SKIP_INIT=0
SKIP_START=0
INSTALL_SYSTEMD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --wheel) [[ $# -ge 2 ]] || { echo "Missing value for --wheel" >&2; exit 2; }; WHEEL_PATH="$2"; shift 2 ;;
    --install-dir) [[ $# -ge 2 ]] || { echo "Missing value for --install-dir" >&2; exit 2; }; INSTALL_DIR="$2"; shift 2 ;;
    --home) [[ $# -ge 2 ]] || { echo "Missing value for --home" >&2; exit 2; }; AFW_HOME="$2"; shift 2 ;;
    --skip-init) SKIP_INIT=1; shift ;;
    --skip-start) SKIP_START=1; shift ;;
    --systemd-user) INSTALL_SYSTEMD=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
INSTALL_SOURCE="${WHEEL_PATH:-$REPO_ROOT}"

PYTHON_BIN=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
      PYTHON_BIN="$(command -v "$cand")"
      break
    fi
  fi
done
if [[ -z "$PYTHON_BIN" ]]; then
  echo "ERROR: Python 3.11+ is required." >&2
  exit 1
fi

INSTALL_DIR="$("$PYTHON_BIN" -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$INSTALL_DIR")"
AFW_HOME="$("$PYTHON_BIN" -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$AFW_HOME")"

mkdir -p "$INSTALL_DIR" "$AFW_HOME"
chmod 700 "$AFW_HOME"

VENV_DIR="$INSTALL_DIR/venv"
STAGING_DIR="$INSTALL_DIR/venv.staging.$$"
BACKUP_DIR="$INSTALL_DIR/venv.backup.$(date -u +%Y%m%dT%H%M%SZ)"
SWAPPED=0

cleanup() {
  if [[ -d "$STAGING_DIR" ]]; then
    rm -rf "$STAGING_DIR"
  fi
  if [[ "$SWAPPED" -eq 0 && -d "$BACKUP_DIR" && ! -d "$VENV_DIR" ]]; then
    echo "[AgentFirewall] Rolling back previous runtime..." >&2
    mv "$BACKUP_DIR" "$VENV_DIR"
  fi
}
trap cleanup EXIT

echo "[AgentFirewall] Creating isolated virtual environment..."
"$PYTHON_BIN" -m venv "$STAGING_DIR"
"$STAGING_DIR/bin/python" -m pip install --upgrade pip --quiet
"$STAGING_DIR/bin/python" -m pip install "$INSTALL_SOURCE"

if [[ -d "$VENV_DIR" ]]; then
  mv "$VENV_DIR" "$BACKUP_DIR"
fi
mv "$STAGING_DIR" "$VENV_DIR"

if [[ "$SKIP_INIT" -eq 0 ]]; then
  echo "[AgentFirewall] Initializing $AFW_HOME..."
  "$VENV_DIR/bin/python" -m proxy.cli init --home "$AFW_HOME"
  chmod 700 "$AFW_HOME"
  [[ -f "$AFW_HOME/config.env" ]] && chmod 600 "$AFW_HOME/config.env"
  [[ -d "$AFW_HOME/data" ]] && chmod 700 "$AFW_HOME/data"
fi

SWAPPED=1
rm -rf "$BACKUP_DIR"

mkdir -p "$HOME/.local/bin"
ln -sf "$VENV_DIR/bin/agentfirewall" "$HOME/.local/bin/agentfirewall"

if [[ "$INSTALL_SYSTEMD" -eq 1 ]]; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  mkdir -p "$UNIT_DIR"
  "$PYTHON_BIN" -c '
import pathlib, sys
tpl = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
venv_s = sys.argv[2].replace("%", "%%").replace("\\", "\\\\").replace("\"", "\\\"")
home_s = sys.argv[3].replace("%", "%%").replace("\\", "\\\\").replace("\"", "\\\"")
out = tpl.replace("__AFW_VENV__", venv_s).replace("__AFW_HOME__", home_s)
pathlib.Path(sys.argv[4]).write_text(out, encoding="utf-8")
' "$SCRIPT_DIR/agentfirewall.service" "$VENV_DIR" "$AFW_HOME" "$UNIT_DIR/agentfirewall.service"
  chmod 644 "$UNIT_DIR/agentfirewall.service"
  echo "[AgentFirewall] Installed systemd user unit at $UNIT_DIR/agentfirewall.service"
  echo "  Enable with: systemctl --user daemon-reload && systemctl --user enable --now agentfirewall"
elif [[ "$SKIP_INIT" -eq 0 && "$SKIP_START" -eq 0 ]]; then
  "$VENV_DIR/bin/python" -m proxy.cli start --home "$AFW_HOME"
fi

echo "[AgentFirewall] Installation complete."
echo "  App dir : $INSTALL_DIR"
echo "  Home dir: $AFW_HOME"
echo "  CLI     : $HOME/.local/bin/agentfirewall"
echo "  Note    : Installing AgentFirewall does NOT automatically wrap or enable agent plugins."
