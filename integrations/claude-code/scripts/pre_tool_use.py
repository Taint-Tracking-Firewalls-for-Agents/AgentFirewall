"""Claude Code PreToolUse hook adapter for AgentFirewall.

Authoritative decisions always come from the AgentFirewall Security Engine
(POST /v1/guard/evaluate). On missing credentials, engine downtime, invalid
responses, or unexpected errors, this hook fails closed with permissionDecision="deny".

Official docs: https://code.claude.com/docs/en/hooks
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any


def _emit(decision: str, reason: str) -> int:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    return 0


def _evaluate(event: dict[str, Any]) -> tuple[str, str]:
    engine_url = os.environ.get("AGENTFIREWALL_ENGINE_URL", "http://127.0.0.1:8080").rstrip("/")
    token = os.environ.get("AGENTFIREWALL_TOKEN", "").strip()
    if not token:
        return "deny", "AgentFirewall fail-closed: AGENTFIREWALL_TOKEN is not configured."

    tool_name = str(event.get("tool_name") or event.get("tool") or "").strip()
    if not tool_name:
        return "deny", "AgentFirewall fail-closed: missing tool_name in PreToolUse event."

    tool_input = event.get("tool_input")
    args = tool_input if isinstance(tool_input, dict) else {"raw_input": tool_input}
    session_id = event.get("session_id")
    call_id = str(event.get("tool_use_id") or "claude_hook_call")

    req_body: dict[str, Any] = {
        "server_id": os.environ.get("AGENTFIREWALL_SERVER_ID", "claude-code"),
        "tool_name": tool_name,
        "call_id": call_id,
        "args": args,
    }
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
            return _emit("deny", "AgentFirewall fail-closed: invalid PreToolUse event payload.")
        decision, reason = _evaluate(event)
        return _emit(decision, reason)
    except Exception:
        return _emit("deny", "AgentFirewall fail-closed: hook execution error.")


if __name__ == "__main__":
    raise SystemExit(main())
