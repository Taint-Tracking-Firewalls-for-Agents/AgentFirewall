"""Strict allowlist for harmless, non-I/O Antigravity host control-plane UI tools.

Security invariants:
- Exact server_id == "antigravity" only (never wildcards, never external MCP servers).
- Exact tool_name membership in HOST_CONTROL_PLANE_TOOLS (no prefixes, no globs, no aliases).
- Strict closed argument schemas: unknown keys, nested structures outside the schema,
  oversized raw strings/lists, and Unicode control/format/bidi/line-separator characters
  are deterministically BLOCKed.
- No file, shell, network, policy, grant, approval, or credential capability is ever permitted.
- Decisions are always audited by the caller and classified as ``read_only``
  (non-I/O UI status updates; permitted during standard lockdown while audited).
"""
from __future__ import annotations

from typing import Any
import unicodedata

from firewall.labels import Decision, ToolCall, Verdict

HOST_CONTROL_PLANE_SERVER_ID = "antigravity"
HOST_CONTROL_PLANE_TOOLS = frozenset({"update_focus", "update_steps"})

_ALLOWED_STEP_STATUSES = frozenset({"pending", "in_progress", "done", "skipped", "failed"})
_MAX_TEXT_LEN = 200
_MAX_STEPS = 20


def _has_control_chars(value: str) -> bool:
    return any(
        unicodedata.category(ch)[0] == "C" or ch in ("\u2028", "\u2029")
        for ch in value
    )


def _validate_text(value: Any, *, field: str) -> str | None:
    if not isinstance(value, str):
        return f"{field} must be a string"
    if len(value) > _MAX_TEXT_LEN:
        return f"{field} exceeds maximum length ({_MAX_TEXT_LEN})"
    if _has_control_chars(value):
        return f"{field} contains forbidden control characters"
    if not value.strip():
        return f"{field} must be non-empty"
    return None


def _validate_args(tool_name: str, args: Any) -> str | None:
    if not isinstance(args, dict):
        return "arguments must be a JSON object"

    if tool_name == "update_focus":
        if set(args.keys()) != {"focus"}:
            return "update_focus accepts only the exact key 'focus'"
        return _validate_text(args.get("focus"), field="focus")

    if tool_name == "update_steps":
        if set(args.keys()) != {"steps"}:
            return "update_steps accepts only the exact key 'steps'"
        steps = args.get("steps")
        if not isinstance(steps, list) or not (1 <= len(steps) <= _MAX_STEPS):
            return f"steps must be a list of 1..{_MAX_STEPS} items"
        for idx, item in enumerate(steps):
            if not isinstance(item, dict):
                return f"steps[{idx}] must be an object"
            if set(item.keys()) != {"title", "status"}:
                return f"steps[{idx}] accepts only exact keys 'title' and 'status'"
            err = _validate_text(item.get("title"), field=f"steps[{idx}].title")
            if err is not None:
                return err
            status = item.get("status")
            if not isinstance(status, str) or status not in _ALLOWED_STEP_STATUSES:
                return f"steps[{idx}].status must be one of {sorted(_ALLOWED_STEP_STATUSES)}"
        return None

    return f"unsupported host control-plane tool '{tool_name}'"


def evaluate_host_control_plane(*, server_id: str, call: ToolCall) -> Decision | None:
    """Evaluate strictly scoped Antigravity host UI control-plane calls.

    Returns:
      - None when server_id or tool_name is not an exact host control-plane match
        (caller proceeds with workspace-grant check / default-deny mcp_unregistered_tool).
      - Decision(ALLOW, rule_id="host_control_plane_allow") on exact schema match.
      - Decision(BLOCK, rule_id="host_control_plane_invalid_args") on malformed/spoofed args.
    """
    if server_id != HOST_CONTROL_PLANE_SERVER_ID:
        return None
    if call.name not in HOST_CONTROL_PLANE_TOOLS:
        return None

    err = _validate_args(call.name, call.args)
    if err is not None:
        return Decision(
            verdict=Verdict.BLOCK,
            reason=f"Invalid arguments for host control-plane tool '{call.name}': {err}",
            rule_id="host_control_plane_invalid_args",
            tainted_by=[],
            call=call,
        )
    return Decision(
        verdict=Verdict.ALLOW,
        reason=f"Trusted Antigravity host control-plane UI tool permitted ({call.name})",
        rule_id="host_control_plane_allow",
        tainted_by=[],
        call=call,
    )
