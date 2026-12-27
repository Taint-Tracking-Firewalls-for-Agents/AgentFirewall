#!/usr/bin/env bash
# Safe uninstaller for AgentFirewall v1.0.0 on Linux / WSL2.
# Requires --confirm; preserves user data/policy/backups unless --purge-data is passed.
set -euo pipefail

INSTALL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/agentfirewall"
AFW_HOME="${AGENTFIREWALL_HOME:-$HOME/.agentfirewall}"
CONFIRM=0
PURGE_DATA=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) [[ $# -ge 2 ]] || { echo "Missing value for --install-dir" >&2; exit 2; }; INSTALL_DIR="$2"; shift 2 ;;
    --home) [[ $# -ge 2 ]] || { echo "Missing value for --home" >&2; exit 2; }; AFW_HOME="$2"; shift 2 ;;
    --confirm) CONFIRM=1; shift ;;
    --purge-data) PURGE_DATA=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

INSTALL_DIR="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$INSTALL_DIR" 2>/dev/null || echo "$INSTALL_DIR")"
AFW_HOME="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$AFW_HOME" 2>/dev/null || echo "$AFW_HOME")"

if [[ -z "$INSTALL_DIR" || "$INSTALL_DIR" == "/" || "$INSTALL_DIR" == "$HOME" ]]; then
  echo "Refusing to remove unsafe install directory: '$INSTALL_DIR'" >&2
  exit 2
fi

if [[ "$CONFIRM" -ne 1 ]]; then
  echo "Uninstall refused without --confirm." >&2
  echo "Would remove app dir: $INSTALL_DIR"
  if [[ "$PURGE_DATA" -eq 1 ]]; then
    echo "Would ALSO DELETE all data, backups, and policy in: $AFW_HOME"
  else
    echo "Would preserve data, backups, and policy in: $AFW_HOME"
  fi
  exit 1
fi

UNIT_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/agentfirewall.service"
if command -v systemctl >/dev/null 2>&1 && [[ -f "$UNIT_FILE" ]]; then
  systemctl --user stop agentfirewall >/dev/null 2>&1 || true
  systemctl --user disable agentfirewall >/dev/null 2>&1 || true
fi

VENV_PY="$INSTALL_DIR/venv/bin/python"
if [[ -x "$VENV_PY" ]]; then
  "$VENV_PY" -m proxy.cli stop --home "$AFW_HOME" >/dev/null 2>&1 || true
  ARGS=("-m" "proxy.cli" "uninstall" "--home" "$AFW_HOME" "--confirm")
  [[ "$PURGE_DATA" -eq 1 ]] && ARGS+=("--purge-data")
  "$VENV_PY" "${ARGS[@]}"
fi

rm -f "$HOME/.local/bin/agentfirewall"
if [[ -f "$UNIT_FILE" ]]; then
  rm -f "$UNIT_FILE"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
fi
if [[ -d "$INSTALL_DIR/venv" ]]; then
  rm -rf "$INSTALL_DIR"
fi

echo "[AgentFirewall] Uninstall complete."
if [[ "$PURGE_DATA" -ne 1 ]]; then
  echo "Preserved user data/policy/backups in: $AFW_HOME"
fi
