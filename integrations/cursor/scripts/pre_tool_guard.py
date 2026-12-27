"""Cursor lifecycle hook adapter for AgentFirewall.

Handles preToolUse, beforeShellExecution, and beforeMCPExecution events.
Authoritative decisions always come from the AgentFirewall Security Engine
(POST /v1/guard/evaluate). On missing credentials, engine downtime, invalid
responses, or unexpected errors, this hook returns permission="deny" (and
hooks.json sets failClosed=true so crashes/timeouts also block).

Official docs: https://cursor.com/docs/hooks
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any


def _emit(permission: str, reason: str) -> int:
    payload = {
        "permission": permission,
        "user_message": reason,
        "agent_message": reason,
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    return 0


def _extract_tool_and_args(event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tool_name = str(
        event.get("tool_name")
        or event.get("toolName")
        or event.get("mcp_tool_name")
        or ""
    ).strip()
    if tool_name:
        raw_args = event.get("tool_input")
        if raw_args is None:
            raw_args = event.get("arguments")
        args = raw_args if isinstance(raw_args, dict) else ({"raw_input": raw_args} if raw_args is not None else {})
        return tool_name, args
    if "command" in event:
        return "shell_exec", {
            "command": event.get("command"),
            "cwd": event.get("cwd"),
        }
    return "", {}


def _evaluate(event: dict[str, Any]) -> tuple[str, str]:
    engine_url = os.environ.get("AGENTFIREWALL_ENGINE_URL", "http://127.0.0.1:8080").rstrip("/")
    token = os.environ.get("AGENTFIREWALL_TOKEN", "").strip()
    if not token:
        return "deny", "AgentFirewall fail-closed: AGENTFIREWALL_TOKEN is not configured."

    tool_name, args = _extract_tool_and_args(event)
    if not tool_name:
        return "deny", "AgentFirewall fail-closed: missing tool_name or command in Cursor hook event."

    req_body: dict[str, Any] = {
        "server_id": os.environ.get("AGENTFIREWALL_SERVER_ID", "cursor"),
        "tool_name": tool_name,
        "call_id": str(event.get("call_id") or event.get("generation_id") or "cursor_hook_call"),
        "args": args,
    }
    session_id = event.get("conversation_id") or event.get("session_id")
    if isinstance(session_id, str) and session_id.strip():
        req_body["session_id"] = session_id.strip()

    req = urllib.request.Request(
        url=f"{engine_url}/v1/guard/evaluate",
        data=json.dumps(req_body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    timeout_s = float(os.environ.get("AGENTFIREWALL_HOOK_TIMEOUT", "5"))
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return "deny", f"AgentFirewall engine rejected evaluation (HTTP {exc.code}); failing closed."
    except Exception:
        return "deny", "AgentFirewall engine unreachable or errored; failing closed."

    verdict = str(data.get("verdict") or "").upper()
    reason = str(data.get("reason") or data.get("rule_id") or f"verdict={verdict}")
    if verdict == "ALLOW":
        return "allow", f"AgentFirewall ALLOW: {reason}"
    if verdict == "ASK":
        return "ask", f"AgentFirewall ASK (approval required): {reason}"
    if verdict == "BLOCK":
        return "deny", f"AgentFirewall BLOCK: {reason}"
    return "deny", f"AgentFirewall fail-closed: unrecognized verdict '{verdict}'."


def main() -> int:
    try:
        raw = sys.stdin.read()
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            return _emit("deny", "AgentFirewall fail-closed: invalid Cursor hook event payload.")
        permission, reason = _evaluate(event)
        return _emit(permission, reason)
    except Exception:
        return _emit("deny", "AgentFirewall fail-closed: hook execution error.")


if __name__ == "__main__":
    raise SystemExit(main())
