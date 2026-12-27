#!/usr/bin/env bash
# Reproducible isolated Linux/WSL2 validation for AgentFirewall v1.0.0.
# Runs entirely inside a temporary directory without touching ~/.agentfirewall or repo DBs.
set -euo pipefail

WHEEL_PATH="${1:-}"
if [[ -z "$WHEEL_PATH" || ! -f "$WHEEL_PATH" ]]; then
  echo "Usage: bash deploy/linux/validate_linux.sh /path/to/agentfirewall-1.0.0-py3-none-any.whl" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_ROOT="$(mktemp -d -t afw-linux-validate-XXXXXX)"
cleanup() {
  if [[ -x "$TMP_ROOT/install/venv/bin/python" ]]; then
    "$TMP_ROOT/install/venv/bin/python" -m proxy.cli stop --home "$TMP_ROOT/home" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

export AGENTFIREWALL_HOME="$TMP_ROOT/home"
export HOME="$TMP_ROOT/user"
mkdir -p "$HOME"

echo "=== 1. Fresh install ==="
bash "$SCRIPT_DIR/install.sh" --wheel "$WHEEL_PATH" --install-dir "$TMP_ROOT/install" --home "$TMP_ROOT/home" --skip-start

AFW_PY="$TMP_ROOT/install/venv/bin/python"
test -x "$AFW_PY"
test -f "$TMP_ROOT/home/config.env"
test -f "$TMP_ROOT/home/policy.yaml"

echo "=== 2. Permissions check ==="
stat -c "%a %n" "$TMP_ROOT/home" "$TMP_ROOT/home/config.env" "$TMP_ROOT/home/data"
MODE_CFG="$(stat -c "%a" "$TMP_ROOT/home/config.env")"
test "$MODE_CFG" = "600"

echo "=== 3. Start / Health / Restart / Stop ==="
"$AFW_PY" -m proxy.cli start --home "$TMP_ROOT/home" --port 18891 --wait-seconds 12
"$AFW_PY" -m proxy.cli health --home "$TMP_ROOT/home"
"$AFW_PY" -m proxy.cli restart --home "$TMP_ROOT/home" --port 18891 --wait-seconds 12
"$AFW_PY" -m proxy.cli stop --home "$TMP_ROOT/home"

echo "=== 4. Doctor & Repair ==="
"$AFW_PY" -m proxy.cli doctor --home "$TMP_ROOT/home"
rm -f "$TMP_ROOT/home/data/workspace_grants.db"
"$AFW_PY" -m proxy.cli repair --home "$TMP_ROOT/home" --yes

echo "=== 5. Upgrade (preserves config and audit DB) ==="
SHA_BEFORE="$(sha256sum "$TMP_ROOT/home/config.env" | awk '{print $1}')"
"$AFW_PY" -m proxy.cli upgrade --home "$TMP_ROOT/home"
SHA_AFTER="$(sha256sum "$TMP_ROOT/home/config.env" | awk '{print $1}')"
test "$SHA_BEFORE" = "$SHA_AFTER"

echo "=== 6. Safe uninstall (preserves data by default) ==="
bash "$SCRIPT_DIR/uninstall.sh" --install-dir "$TMP_ROOT/install" --home "$TMP_ROOT/home" --confirm
test -d "$TMP_ROOT/home/data"
test -f "$TMP_ROOT/home/policy.yaml"
test ! -d "$TMP_ROOT/install"

echo "LINUX_WSL2_VALIDATION=PASS"
