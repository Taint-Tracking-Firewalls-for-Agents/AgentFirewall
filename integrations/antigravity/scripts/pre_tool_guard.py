"""Google Antigravity hook adapter for AgentFirewall.

Handles PreInvocation and PreToolUse events.
Authoritative decisions always come from the AgentFirewall Security Engine
(POST /v1/guard/evaluate and authenticated GET /health).

IMPORTANT: Antigravity plugin hooks fail open on non-zero exit codes, crashes,
timeouts, or invalid JSON. This script therefore catches all errors and always
exits 0 with a valid JSON decision payload (`{"decision": "deny", "reason": ...}`
on errors/missing tokens/engine unreachable). Because the host runtime itself can
still fail open on OS-level timeouts or launch failures, wrapped MCP execution
through `agentfirewall proxy-stdio` remains the authoritative fail-closed boundary.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import urllib.error
import urllib.request
from typing import Any

# Timeout budget relative to hooks.json's 10-second host limit.
# Leaving >=4s of headroom avoids host-level timeout kills that fail open.
HOST_HOOK_TIMEOUT_SECONDS = 10.0
DEFAULT_PRE_TOOL_TIMEOUT_SECONDS = 3.0
DEFAULT_PRE_INVOCATION_TIMEOUT_SECONDS = 2.0
MIN_SAFE_HOOK_TIMEOUT_SECONDS = 0.2
MAX_SAFE_HOOK_TIMEOUT_SECONDS = 6.0


def _resolve_hook_timeout(default_seconds: float) -> float:
    """Parse AGENTFIREWALL_HOOK_TIMEOUT safely and clamp well below the host hook limit."""
    raw = os.environ.get("AGENTFIREWALL_HOOK_TIMEOUT", "").strip()
    if not raw:
        return default_seconds
    try:
        parsed = float(raw)
    except ValueError:
        return default_seconds
    if not math.isfinite(parsed) or parsed <= 0:
        return default_seconds
    return min(max(parsed, MIN_SAFE_HOOK_TIMEOUT_SECONDS), MAX_SAFE_HOOK_TIMEOUT_SECONDS)


def resolve_hook_command(hook_script: Path, *, mode: str = "pre-tool-use") -> list[str]:
    """Resolve an explicit verified Python interpreter for launching pre_tool_guard.py.

    Prefers AGENTFIREWALL_PYTHON, then PATH-resolved python3/python.
    Raises FileNotFoundError if no interpreter can be verified (fail closed).
    """
    env_py = os.environ.get("AGENTFIREWALL_PYTHON", "").strip()
    if env_py:
        cand = Path(env_py).expanduser()
        if cand.is_file():
            return [str(cand.resolve()), str(hook_script), "--mode", mode]
        raise FileNotFoundError(f"AGENTFIREWALL_PYTHON does not exist: {cand}")
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            return [found, str(hook_script), "--mode", mode]
    raise FileNotFoundError("No verified Python interpreter found for AgentFirewall hook launch.")

# Strict identifier pattern for MCP server/tool names inside call_mcp_tool.
_SAFE_MCP_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

# Explicit mapping for AgentFirewall's own Antigravity plugin MCP server identity
# (mcp_config.json wraps it with `--server-id antigravity-fs`).
# Unknown/third-party ServerName values are NEVER mapped to this trusted ID.
_PLUGIN_MCP_SERVER_MAP: dict[str, str] = {
    "agentfirewall_agentfirewall-protected-fs": "antigravity-fs",
    "agentfirewall-protected-fs": "antigravity-fs",
}


def _unwrap_call_mcp_tool(args: dict[str, Any]) -> tuple[str, str, dict[str, Any]] | tuple[None, None, str]:
    """Safely extract (server_id, tool_name, tool_args) from Antigravity's call_mcp_tool meta-tool.

    Returns (None, None, reason) on any missing, malformed, or unsafe field so the caller
    fails closed without ever falling back to a default server or permissive evaluation.
    """
    raw_server = args.get("ServerName")
    raw_tool = args.get("ToolName")
    raw_inner_args = args.get("Arguments")

    if not isinstance(raw_server, str) or not _SAFE_MCP_ID_RE.fullmatch(raw_server):
        return None, None, "AgentFirewall fail-closed: missing or invalid ServerName in call_mcp_tool."
    if not isinstance(raw_tool, str) or not _SAFE_MCP_ID_RE.fullmatch(raw_tool):
        return None, None, "AgentFirewall fail-closed: missing or invalid ToolName in call_mcp_tool."
    if raw_inner_args is None:
        inner_args: dict[str, Any] = {}
    elif isinstance(raw_inner_args, dict):
        inner_args = dict(raw_inner_args)
    else:
        return None, None, "AgentFirewall fail-closed: Arguments in call_mcp_tool must be a JSON object."

    # Never allow a spoofed proxy-only credential or task key to flow from the meta-tool payload.
    inner_args.pop("_proxy_credential", None)
    inner_args.pop("_task_id", None)

    # Never allow an external MCP call to impersonate the trusted host control plane.
    if raw_server.lower() == "antigravity":
        return None, None, "AgentFirewall fail-closed: call_mcp_tool cannot impersonate host server 'antigravity'."

    server_id = _PLUGIN_MCP_SERVER_MAP.get(raw_server, raw_server)
    if server_id.lower() == "antigravity":
        return None, None, "AgentFirewall fail-closed: call_mcp_tool cannot map to host server 'antigravity'."
    return server_id, raw_tool, inner_args


def _load_local_config() -> dict[str, str]:
    """Read key=value pairs from ~/.agentfirewall/config.env without printing values."""
    home = os.environ.get("AGENTFIREWALL_HOME", "").strip()
    cfg_path = (Path(home).expanduser() if home else Path.home() / ".agentfirewall") / "config.env"
    if not cfg_path.is_file():
        return {}
    out: dict[str, str] = {}
    try:
        for raw_line in cfg_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and val:
                out[key] = val
    except OSError:
        return {}
    return out


def _resolve_engine_and_token() -> tuple[str, str]:
    """Return (engine_url, token), preferring os.environ over ~/.agentfirewall/config.env."""
    env_url = os.environ.get("AGENTFIREWALL_ENGINE_URL", "").strip()
    env_tok = os.environ.get("AGENTFIREWALL_TOKEN", "").strip()
    if env_url and env_tok:
        return env_url.rstrip("/"), env_tok
    cfg = _load_local_config()
    if not env_url:
        host = cfg.get("AGENTFIREWALL_HOST", "127.0.0.1")
        port = cfg.get("AGENTFIREWALL_PORT", "8080")
        env_url = f"http://{host}:{port}"
    if not env_tok:
        env_tok = cfg.get("AGENTFIREWALL_TOKEN", "").strip()
    return env_url.rstrip("/"), env_tok


def _emit(decision: str, reason: str) -> int:
    payload = {
        "decision": decision,
        "reason": reason,
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    return 0


def _evaluate_tool(event: dict[str, Any]) -> tuple[str, str]:
    engine_url, token = _resolve_engine_and_token()
    if not token:
        return "deny", "AgentFirewall fail-closed: AGENTFIREWALL_TOKEN is not configured."

    tool_call = event.get("toolCall") if isinstance(event.get("toolCall"), dict) else {}
    tool_name = str(
        tool_call.get("name")
        or event.get("tool_name")
        or event.get("toolName")
        or event.get("tool")
        or ""
    ).strip()
    if not tool_name:
        return "deny", "AgentFirewall fail-closed: missing tool_name in PreToolUse event."

    if "args" in tool_call:
        raw_args = tool_call.get("args")
    else:
        raw_args = event.get("tool_input")
        if raw_args is None:
            raw_args = event.get("arguments")
    args = raw_args if isinstance(raw_args, dict) else ({"raw_input": raw_args} if raw_args is not None else {})

    server_id = os.environ.get("AGENTFIREWALL_SERVER_ID", "antigravity")
    eval_tool_name = tool_name
    eval_args = args
    if tool_name == "call_mcp_tool":
        unwrapped_server, unwrapped_tool, unwrapped_payload = _unwrap_call_mcp_tool(args)
        if unwrapped_server is None or unwrapped_tool is None:
            return "deny", str(unwrapped_payload)
        server_id = unwrapped_server
        eval_tool_name = unwrapped_tool
        eval_args = unwrapped_payload  # type: ignore[assignment]

    call_id = str(tool_call.get("id") or event.get("call_id") or "antigravity_hook_call")
    req_body: dict[str, Any] = {
        "server_id": server_id,
        "tool_name": eval_tool_name,
        "call_id": call_id,
        "args": eval_args,
    }
    # Host conversationId is NOT an AgentFirewall server-created session_id (POST /v1/sessions).
    # Sending an unregistered conversationId causes HTTP 404 from sessions.get_authorized().
    # Only attach session_id when explicitly supplied as an AgentFirewall session identifier.
    session_id = event.get("session_id") or os.environ.get("AGENTFIREWALL_SESSION_ID")
    if isinstance(session_id, str) and session_id.strip():
        req_body["session_id"] = session_id.strip()
    else:
        # Fail conservatively when no authoritative server-side session is attached:
        # never let unknown provenance appear untainted to tainted:block/ask rules.
        req_body["segments"] = [
            {"text": "antigravity_hook_stateless", "label": "untrusted", "source": "antigravity_hook"}
        ]

    req = urllib.request.Request(
        url=f"{engine_url}/v1/guard/evaluate",
        data=json.dumps(req_body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    timeout_s = _resolve_hook_timeout(DEFAULT_PRE_TOOL_TIMEOUT_SECONDS)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return "deny", f"AgentFirewall engine rejected evaluation (HTTP {exc.code}); failing closed."
    except Exception:
        return "deny", "AgentFirewall engine unreachable or errored; failing closed."

    if not isinstance(data, dict):
        return "deny", "AgentFirewall fail-closed: engine returned non-object JSON response."

    verdict = str(data.get("verdict") or "").upper()
    reason = str(data.get("reason") or data.get("rule_id") or f"verdict={verdict}")
    explanation = data.get("explanation") if isinstance(data.get("explanation"), dict) else {}
    safe_alt = str(explanation.get("safe_alternative") or "").strip()
    boundary = str(explanation.get("policy_boundary") or "").strip()
    if verdict == "ALLOW":
        return "allow", f"AgentFirewall ALLOW: {reason}"
    if verdict == "ASK":
        nonce = str(data.get("approval_nonce") or "").strip()
        approval_url = str(data.get("approval_url") or "http://127.0.0.1:3000/approvals").strip()
        expires = str(data.get("approval_expires_at") or "").strip()
        alt_note = f" Safe alternative: {safe_alt}" if safe_alt else ""
        if nonce:
            exp_note = f" (expires {expires})" if expires else ""
            return (
                "deny",
                f"AgentFirewall ASK (no native hook dialog): paused until approved out-of-band. "
                f"Pending one-time request {nonce}{exp_note}. Approve or deny at {approval_url}, "
                f"then retry this exact tool call with _approval_nonce='{nonce}'. Reason: {reason}.{alt_note}",
            )
        return "deny", f"AgentFirewall ASK (explicit approval required via engine): {reason}.{alt_note}"
    if verdict == "BLOCK":
        b_note = f" [{boundary}]" if boundary else ""
        alt_note = f" Safe alternative: {safe_alt}" if safe_alt else ""
        return "deny", f"AgentFirewall BLOCK{b_note}: {reason}.{alt_note}"
    return "deny", f"AgentFirewall fail-closed: unrecognized verdict '{verdict}'."


def _check_engine_health() -> tuple[str, str]:
    engine_url, token = _resolve_engine_and_token()
    if not token:
        return "deny", "AgentFirewall fail-closed: AGENTFIREWALL_TOKEN is not configured."

    timeout_s = _resolve_hook_timeout(DEFAULT_PRE_INVOCATION_TIMEOUT_SECONDS)
    try:
        req = urllib.request.Request(
            url=f"{engine_url}/health",
            headers={"Authorization": f"Bearer {token}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status == 200:
                return "allow", "AgentFirewall Security Engine reachable."
            return "deny", f"AgentFirewall Security Engine unhealthy (HTTP {resp.status})."
    except urllib.error.HTTPError as exc:
        return "deny", f"AgentFirewall Security Engine rejected health check (HTTP {exc.code}); failing closed."
    except Exception:
        return "deny", "AgentFirewall Security Engine unreachable; protected tool actions must fail closed."


def main() -> int:
    try:
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--mode", choices=["pre-invocation", "pre-tool-use"], default="pre-tool-use")
        ns, _ = parser.parse_known_args()
        if ns.mode == "pre-invocation":
            decision, reason = _check_engine_health()
            return _emit(decision, reason)
        raw = sys.stdin.read()
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            return _emit("deny", "AgentFirewall fail-closed: invalid PreToolUse event payload.")
        decision, reason = _evaluate_tool(event)
        return _emit(decision, reason)
    except Exception:
        return _emit("deny", "AgentFirewall fail-closed: hook execution error.")


if __name__ == "__main__":
    raise SystemExit(main())
