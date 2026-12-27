"""Personal Automation Boundaries — enforceable autonomy modes, escalation, and calm explanations.

Maps three user-understandable automation modes directly onto deterministic enforcement:
  - assistive:   Reads/searches flow quietly; edits, shell commands, MCP writes, and
                 consequential actions require approval; privacy/destructive BLOCK stays BLOCK.
  - supervised:  Routine authorized operations inside approved workspace/tool scope proceed
                 automatically; sensitive, unusual, or out-of-scope operations require approval;
                 privacy/destructive BLOCK stays BLOCK. (Default)
  - bounded:     Broader authorized multi-step workflows proceed automatically within explicit
                 workspace, server, duration, and step-count limits; exceeding limits or changing
                 context forces reassessment (ASK). Never weakens BLOCK defaults.

Security invariants:
- Modes can ONLY tighten decisions or enforce explicit authorized ceilings; they can NEVER
  weaken a BLOCK decision, bypass taint tracking, authorize unregistered MCP tools, or loosen
  BLOCK-default device privacy capabilities (clipboard_read, keystroke_capture,
  input_monitoring, browser_data_extraction, unknown_sensitive).
- Destructive actions can never be set to automatic ALLOW.
- Explanations are calm, concrete, secret-scrubbed, and keep routine ALLOW decisions quiet.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Mapping

from agent.config import is_placeholder_secret
from firewall.audit import scrub_secret_text
from firewall.device_privacy import (
    BLOCK_DEFAULT_CAPABILITIES,
    DEFAULT_CAPABILITY_VERDICTS,
    DeviceCapability,
)
from firewall.labels import Decision, TaintedContext, ToolCall, Verdict


class AutomationMode(str, Enum):
    """User-facing personal automation autonomy levels."""

    ASSISTIVE = "assistive"
    SUPERVISED = "supervised"
    BOUNDED = "bounded"


VALID_WORKSPACE_ACCESS = frozenset({"read_only", "scoped_edit", "workspace_full"})
VALID_SHELL_EXECUTION = frozenset({"disabled", "allowlisted", "ask_unlisted"})
VALID_MCP_TOOL_POLICY = frozenset({"ask_all_writes", "allow_approved", "bounded_workflow"})
VALID_SENSITIVE_POLICY = frozenset({"block", "ask"})
VALID_DESTRUCTIVE_POLICY = frozenset({"block", "ask"})
VALID_DEVICE_OVERRIDE_VERDICTS = frozenset({"ASK", "BLOCK"})

_DESTRUCTIVE_TOOL_HINTS = frozenset({
    "delete_file",
    "remove_file",
    "unlink_file",
    "rmdir",
    "format_disk",
    "drop_table",
    "truncate_table",
    "destroy",
    "wipe",
})

_NON_BLOCK_DEVICE_CAPS = frozenset(
    cap.value for cap in DeviceCapability if cap not in BLOCK_DEFAULT_CAPABILITIES
)

_VERDICT_RANK = {
    Verdict.ALLOW: 0,
    Verdict.ASK: 1,
    Verdict.BLOCK: 2,
}

# Honest enforcement boundary matrix for v1.0.0 supported platforms (Windows 10/11 x64, Ubuntu 24.04 / WSL2).
ENFORCEMENT_BOUNDARY_MATRIX: tuple[dict[str, str], ...] = (
    {
        "capability": "workspace_file_boundaries",
        "default_policy": "ALLOW inside grant / BLOCK outside",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "WorkspaceGrantStore path resolution, traversal & sensitive-file checks before execution (authoritative on proxy-stdio; hook-mediated on native tools).",
        "limitation": "Direct host-native tool calls bypass this if the host plugin hook is disabled or times out.",
    },
    {
        "capability": "mcp_tool_allowlist_and_taint",
        "default_policy": "BLOCK unregistered / ASK or BLOCK tainted",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "Authoritative MCP reverse proxy + PolicyEvaluator default-deny registry, schema check, and server-side taint tracking.",
        "limitation": "Only protects MCP traffic routed through AgentFirewall proxy-stdio or HTTP MCP gateway.",
    },
    {
        "capability": "subprocess_resource_and_env_isolation",
        "default_policy": "Enforced on wrapped executions",
        "enforcement_layer": "os_enforced",
        "mechanism": "Windows Job Object (KILL_ON_JOB_CLOSE, process count, memory) or POSIX rlimits (CPU, AS, NPROC), env secret stripping, cwd confinement, wall-clock timeout. Optional hardened Docker container (network=none, cap-drop=ALL, read-only rootfs).",
        "limitation": "Host subprocesses without Docker do not have an OS network namespace or seccomp syscall filter on Windows.",
    },
    {
        "capability": "agent_screenshots_and_recording",
        "default_policy": "ASK",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "DevicePrivacyGuard classifies MCP tool names, declared capabilities, shell/script arguments, and PowerShell -EncodedCommand payloads before execution; requires scoped, expiring, non-self-approved grant.",
        "limitation": "Cannot intercept native OS capture APIs (BitBlt/GDI, DXGI, X11/Wayland) invoked by an unproxied binary outside AgentFirewall.",
    },
    {
        "capability": "camera_and_microphone_access",
        "default_policy": "ASK",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "DevicePrivacyGuard intercepts recognized MCP tools and command/script invocations prior to execution with scoped one-time grants.",
        "limitation": "OS hardware permission prompts (Windows Privacy Settings / PipeWire) remain the final hardware boundary for unproxied processes.",
    },
    {
        "capability": "clipboard_reads",
        "default_policy": "BLOCK",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "DevicePrivacyGuard deterministically blocks clipboard read tools and shell/script calls (Get-Clipboard, pbpaste, xclip -o, xsel -o, wl-paste, pyperclip, Tk/Qt/WinForms clipboard, encoded commands). Routine ASK cannot override.",
        "limitation": "Does not block unproxied native processes calling Win32/X11/Wayland clipboard APIs directly.",
    },
    {
        "capability": "keylogging_and_input_monitoring",
        "default_policy": "BLOCK",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "DevicePrivacyGuard deterministically blocks keylog/input-hook tools and APIs (SetWindowsHookEx, GetAsyncKeyState, GetKeyboardState, RegisterHotKey, pynput, evdev, xinput, CGEventTap). Routine ASK cannot override.",
        "limitation": "No kernel driver or OS-level input hook blocker is installed; protection applies at the proxy/hook boundary.",
    },
    {
        "capability": "credential_access_and_exfiltration",
        "default_policy": "BLOCK",
        "enforcement_layer": "blocked_pre_execution",
        "mechanism": "Sensitive-path blocking (.env, config.env, *.pem/*.key, .ssh, .aws, audit/grant DBs), taint-tracking block on outbound email/HTTP, SSRF peer-IP guard, and secret redaction in audit logs.",
        "limitation": "Encrypted egress from an unproxied arbitrary binary outside the AgentFirewall boundary is outside protection.",
    },
    {
        "capability": "native_host_pretooluse_hook",
        "default_policy": "Fail-closed JSON deny on errors",
        "enforcement_layer": "best_effort_hook",
        "mechanism": "Antigravity PreToolUse hook calls Security Engine /v1/guard/evaluate with bounded timeout headroom.",
        "limitation": "Host runtime can fail open on OS-level hook kill/timeout or missing Python launcher; proxy-stdio is the authoritative fail-closed boundary.",
    },
    {
        "capability": "unproxied_os_native_apps",
        "default_policy": "Outside AgentFirewall boundary",
        "enforcement_layer": "outside_boundary",
        "mechanism": "Not intercepted by AgentFirewall (no kernel driver or elevated system service installed).",
        "limitation": "Rely on OS user-account permissions, Windows Privacy Settings, or container isolation for untrusted binaries.",
    },
)


def _canonical_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class AutomationBoundaryConfig:
    """Explicit, validated personal automation boundary configuration."""

    mode: AutomationMode = AutomationMode.SUPERVISED
    workspace_access: str = "scoped_edit"
    shell_execution: str = "allowlisted"
    mcp_tools: str = "allow_approved"
    sensitive_operations: str = "ask"
    destructive_actions: str = "block"
    allowed_server_ids: tuple[str, ...] = ()
    allowed_workspace_roots: tuple[str, ...] = ()
    max_duration_seconds: int = 3600
    expires_at: str | None = None
    max_scope_steps: int = 50
    device_privacy_overrides: dict[str, str] = field(default_factory=dict)
    updated_by: str = "system_default"
    updated_at: str = field(default_factory=lambda: _now_utc().replace(microsecond=0).isoformat())

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not isinstance(self.mode, AutomationMode):
            raise ValueError(f"mode must be an AutomationMode, got {self.mode!r}")
        if self.workspace_access not in VALID_WORKSPACE_ACCESS:
            raise ValueError(f"workspace_access must be one of {sorted(VALID_WORKSPACE_ACCESS)}")
        if self.shell_execution not in VALID_SHELL_EXECUTION:
            raise ValueError(f"shell_execution must be one of {sorted(VALID_SHELL_EXECUTION)}")
        if self.mcp_tools not in VALID_MCP_TOOL_POLICY:
            raise ValueError(f"mcp_tools must be one of {sorted(VALID_MCP_TOOL_POLICY)}")
        if self.sensitive_operations not in VALID_SENSITIVE_POLICY:
            raise ValueError(f"sensitive_operations must be one of {sorted(VALID_SENSITIVE_POLICY)} (never automatic allow)")
        if self.destructive_actions not in VALID_DESTRUCTIVE_POLICY:
            raise ValueError(f"destructive_actions must be one of {sorted(VALID_DESTRUCTIVE_POLICY)} (never automatic allow)")
        if not (60 <= int(self.max_duration_seconds) <= 86400):
            raise ValueError("max_duration_seconds must be between 60 and 86400")
        if not (1 <= int(self.max_scope_steps) <= 500):
            raise ValueError("max_scope_steps must be between 1 and 500")
        if self.expires_at is not None:
            parsed = datetime.fromisoformat(str(self.expires_at))
            if parsed.tzinfo is None:
                raise ValueError("expires_at must include a timezone offset (UTC)")
        for cap_name, verdict_str in self.device_privacy_overrides.items():
            norm_cap = str(cap_name).strip().lower()
            norm_v = str(verdict_str).strip().upper()
            try:
                cap_enum = DeviceCapability(norm_cap)
            except ValueError as exc:
                raise ValueError(f"Unknown device privacy capability: {cap_name!r}") from exc
            if norm_v not in VALID_DEVICE_OVERRIDE_VERDICTS:
                raise PermissionError(
                    f"Device capability '{cap_enum.value}' cannot be set to '{norm_v}' via automation boundaries; only ASK or BLOCK permitted."
                )
            if cap_enum in BLOCK_DEFAULT_CAPABILITIES and norm_v != "BLOCK":
                raise PermissionError(
                    f"BLOCK-default privacy capability '{cap_enum.value}' cannot be loosened to '{norm_v}' by automation boundaries."
                )

    def to_dict(self) -> dict[str, Any]:
        effective_privacy = {}
        for cap in DeviceCapability:
            base = DEFAULT_CAPABILITY_VERDICTS.get(cap, Verdict.BLOCK).value
            effective_privacy[cap.value] = self.device_privacy_overrides.get(cap.value, base)
        return {
            "mode": self.mode.value,
            "workspace_access": self.workspace_access,
            "shell_execution": self.shell_execution,
            "mcp_tools": self.mcp_tools,
            "sensitive_operations": self.sensitive_operations,
            "destructive_actions": self.destructive_actions,
            "allowed_server_ids": list(self.allowed_server_ids),
            "allowed_workspace_roots": list(self.allowed_workspace_roots),
            "max_duration_seconds": int(self.max_duration_seconds),
            "expires_at": self.expires_at,
            "max_scope_steps": int(self.max_scope_steps),
            "device_privacy_overrides": dict(sorted(self.device_privacy_overrides.items())),
            "effective_device_privacy": effective_privacy,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AutomationBoundaryConfig:
        mode = AutomationMode(str(data.get("mode", AutomationMode.SUPERVISED.value)).strip().lower())
        raw_overrides = data.get("device_privacy_overrides") or {}
        if not isinstance(raw_overrides, Mapping):
            raise ValueError("device_privacy_overrides must be a mapping")
        overrides = {str(k).strip().lower(): str(v).strip().upper() for k, v in raw_overrides.items()}
        srv_ids = tuple(sorted({str(s).strip() for s in (data.get("allowed_server_ids") or ()) if str(s).strip()}))
        ws_roots = tuple(sorted({str(p).strip() for p in (data.get("allowed_workspace_roots") or ()) if str(p).strip()}))
        exp = data.get("expires_at")
        return cls(
            mode=mode,
            workspace_access=str(data.get("workspace_access", "scoped_edit")).strip().lower(),
            shell_execution=str(data.get("shell_execution", "allowlisted")).strip().lower(),
            mcp_tools=str(data.get("mcp_tools", "allow_approved")).strip().lower(),
            sensitive_operations=str(data.get("sensitive_operations", "ask")).strip().lower(),
            destructive_actions=str(data.get("destructive_actions", "block")).strip().lower(),
            allowed_server_ids=srv_ids,
            allowed_workspace_roots=ws_roots,
            max_duration_seconds=int(data.get("max_duration_seconds", 3600)),
            expires_at=str(exp).strip() if isinstance(exp, str) and exp.strip() else None,
            max_scope_steps=int(data.get("max_scope_steps", 50)),
            device_privacy_overrides=overrides,
            updated_by=str(data.get("updated_by", "system_default")).strip() or "system_default",
            updated_at=str(data.get("updated_at") or _now_utc().replace(microsecond=0).isoformat()),
        )


def preset_for_mode(
    mode: AutomationMode | str,
    *,
    updated_by: str = "system_default",
    max_duration_seconds: int | None = None,
    max_scope_steps: int | None = None,
    allowed_server_ids: tuple[str, ...] | list[str] = (),
    allowed_workspace_roots: tuple[str, ...] | list[str] = (),
    with_expiry: bool = False,
) -> AutomationBoundaryConfig:
    """Build the canonical enforceable boundary preset for an AutomationMode."""
    m = mode if isinstance(mode, AutomationMode) else AutomationMode(str(mode).strip().lower())
    now = _now_utc().replace(microsecond=0)

    if m == AutomationMode.ASSISTIVE:
        dur = 1800 if max_duration_seconds is None else int(max_duration_seconds)
        steps = 15 if max_scope_steps is None else int(max_scope_steps)
        return AutomationBoundaryConfig(
            mode=AutomationMode.ASSISTIVE,
            workspace_access="read_only",
            shell_execution="disabled",
            mcp_tools="ask_all_writes",
            sensitive_operations="block",
            destructive_actions="block",
            allowed_server_ids=tuple(sorted({str(s).strip() for s in allowed_server_ids if str(s).strip()})),
            allowed_workspace_roots=tuple(sorted({str(p).strip() for p in allowed_workspace_roots if str(p).strip()})),
            max_duration_seconds=dur,
            expires_at=(now + timedelta(seconds=dur)).isoformat() if with_expiry else None,
            max_scope_steps=steps,
            device_privacy_overrides={
                DeviceCapability.SCREENSHOT.value: "ASK",
                DeviceCapability.SCREEN_RECORDING.value: "BLOCK",
                DeviceCapability.DESKTOP_STREAMING.value: "BLOCK",
                DeviceCapability.CAMERA.value: "BLOCK",
                DeviceCapability.MICROPHONE.value: "BLOCK",
                DeviceCapability.ACCESSIBILITY_AUTOMATION.value: "BLOCK",
            },
            updated_by=updated_by,
            updated_at=now.isoformat(),
        )

    if m == AutomationMode.BOUNDED:
        dur = 7200 if max_duration_seconds is None else int(max_duration_seconds)
        steps = 150 if max_scope_steps is None else int(max_scope_steps)
        return AutomationBoundaryConfig(
            mode=AutomationMode.BOUNDED,
            workspace_access="workspace_full",
            shell_execution="allowlisted",
            mcp_tools="bounded_workflow",
            sensitive_operations="ask",
            destructive_actions="block",
            allowed_server_ids=tuple(sorted({str(s).strip() for s in allowed_server_ids if str(s).strip()})),
            allowed_workspace_roots=tuple(sorted({str(p).strip() for p in allowed_workspace_roots if str(p).strip()})),
            max_duration_seconds=dur,
            expires_at=(now + timedelta(seconds=dur)).isoformat(),
            max_scope_steps=steps,
            device_privacy_overrides={},
            updated_by=updated_by,
            updated_at=now.isoformat(),
        )

    # Default: SUPERVISED
    dur = 3600 if max_duration_seconds is None else int(max_duration_seconds)
    steps = 50 if max_scope_steps is None else int(max_scope_steps)
    return AutomationBoundaryConfig(
        mode=AutomationMode.SUPERVISED,
        workspace_access="scoped_edit",
        shell_execution="allowlisted",
        mcp_tools="allow_approved",
        sensitive_operations="ask",
        destructive_actions="block",
        allowed_server_ids=tuple(sorted({str(s).strip() for s in allowed_server_ids if str(s).strip()})),
        allowed_workspace_roots=tuple(sorted({str(p).strip() for p in allowed_workspace_roots if str(p).strip()})),
        max_duration_seconds=dur,
        expires_at=(now + timedelta(seconds=dur)).isoformat() if with_expiry else None,
        max_scope_steps=steps,
        device_privacy_overrides={},
        updated_by=updated_by,
        updated_at=now.isoformat(),
    )


def describe_all_presets() -> dict[str, dict[str, Any]]:
    """Return user-readable descriptions and effective policies for all three modes."""
    descriptions = {
        AutomationMode.ASSISTIVE: "Reads and searches flow quietly; edits, shell commands, MCP writes, and consequential actions require approval.",
        AutomationMode.SUPERVISED: "Routine authorized workspace edits, searches, and allowlisted test commands proceed automatically; sensitive or unusual actions require approval.",
        AutomationMode.BOUNDED: "Broader authorized multi-step workflows proceed automatically within configured server, workspace, duration, and step-count limits. Never loosens BLOCK privacy defaults.",
    }
    out: dict[str, dict[str, Any]] = {}
    for mode in (AutomationMode.ASSISTIVE, AutomationMode.SUPERVISED, AutomationMode.BOUNDED):
        cfg = preset_for_mode(mode)
        out[mode.value] = {
            "mode": mode.value,
            "summary": descriptions[mode],
            "defaults": cfg.to_dict(),
        }
    return out


def _infer_operation_kind(decision: Decision, call: ToolCall, risk_tier: str | None) -> str:
    rid = (decision.rule_id or "").lower()
    tname = (call.name or "").lower()
    if rid == "host_control_plane_allow":
        return "host_ui"
    if rid.startswith("workspace_read") or tname in ("read_file", "view_file", "read_text_file"):
        return "read"
    if rid.startswith("workspace_search") or tname in ("list_dir", "find_by_name", "grep_search", "search_files", "search_notes"):
        return "search"
    if rid.startswith("workspace_edit") or tname in ("edit_file", "write_file", "replace_file_content"):
        return "edit"
    if rid.startswith("workspace_test_command") or tname in ("run_command", "run_shell"):
        return "shell"
    if tname in _DESTRUCTIVE_TOOL_HINTS or "delete" in tname:
        return "destructive"
    if risk_tier == "read_only":
        return "read"
    if risk_tier == "local_write":
        return "edit"
    if risk_tier == "network_read":
        return "network_read"
    if risk_tier == "external":
        return "external"
    return "other"


_DESTRUCTIVE_SUBSTRINGS = (
    "delete",
    "destroy",
    "truncate",
    "purge",
    "wipe_",
    "format_disk",
    "drop_table",
    "remove_file",
    "unlink_file",
)

_PATH_ARG_KEYS = ("Path", "path", "AbsolutePath", "SearchPath", "SearchDirectory", "TargetFile", "file_path")


def _extract_path_values(call: ToolCall) -> list[str]:
    args = call.args if isinstance(call.args, Mapping) else {}
    out: list[str] = []
    for k in _PATH_ARG_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            out.append(v.strip())
    return out


def _is_path_within_roots(raw_path: str, roots: tuple[str, ...]) -> bool:
    try:
        target = Path(raw_path).resolve(strict=False)
    except OSError:
        return False
    for r in roots:
        try:
            root_resolved = Path(r).resolve(strict=False)
            target.relative_to(root_resolved)
            return True
        except (ValueError, OSError):
            continue
    return False


def _is_destructive_call(call: ToolCall, decision: Decision) -> bool:
    tname = (call.name or "").lower()
    if tname in _DESTRUCTIVE_TOOL_HINTS:
        return True
    if any(k in tname for k in _DESTRUCTIVE_SUBSTRINGS):
        return True
    if (decision.rule_id or "") == "workspace_dangerous_command_blocked":
        return True
    return False


def _extract_device_cap_from_rule(rule_id: str) -> str | None:
    if not rule_id.startswith("device_privacy_"):
        return None
    for cap in _NON_BLOCK_DEVICE_CAPS:
        if rule_id == f"device_privacy_{cap}_ask":
            return cap
    return None


@dataclass(frozen=True)
class DecisionExplanation:
    """Calm, actionable, secret-free explanation for an AgentFirewall decision."""

    verdict: str
    rule_id: str
    what_attempted: str
    why_intervened: str
    policy_boundary: str
    enforcement_layer: str
    safe_alternative: str
    automation_mode: str
    quiet: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "rule_id": self.rule_id,
            "what_attempted": self.what_attempted,
            "why_intervened": self.why_intervened,
            "policy_boundary": self.policy_boundary,
            "enforcement_layer": self.enforcement_layer,
            "safe_alternative": self.safe_alternative,
            "automation_mode": self.automation_mode,
            "quiet": self.quiet,
        }


def explain_decision(
    decision: Decision,
    *,
    server_id: str = "default",
    automation_mode: str = AutomationMode.SUPERVISED.value,
    enforcement_layer: str = "blocked_pre_execution",
) -> DecisionExplanation:
    """Translate a deterministic Decision into calm, plain-English guidance."""
    tool = scrub_secret_text(decision.call.name if decision.call else "unknown_tool")
    srv = scrub_secret_text(server_id)
    rid = (decision.rule_id or "").lower()
    raw_reason = scrub_secret_text(decision.reason or rid)

    # Routine ALLOW stays quiet — no frightening warnings or noise.
    if decision.verdict == Verdict.ALLOW:
        return DecisionExplanation(
            verdict="ALLOW",
            rule_id=decision.rule_id,
            what_attempted=f"{srv}:{tool}",
            why_intervened="",
            policy_boundary="authorized_scope",
            enforcement_layer="blocked_pre_execution",
            safe_alternative="",
            automation_mode=automation_mode,
            quiet=True,
        )

    # Classify policy boundary and calm actionable guidance.
    boundary = "policy_engine"
    safe_alt = "Adjust scope intentionally or submit the action directly if you trust the target."
    layer = enforcement_layer

    if rid.startswith("device_privacy_") or rid.startswith("device_grant_"):
        boundary = "device_privacy"
        if decision.verdict == Verdict.ASK:
            safe_alt = "Approve a single-use, resource-scoped request for this task — or perform the capture manually yourself."
        else:
            safe_alt = "Passive monitoring and clipboard reads are blocked by default. Copy only the specific text you want to share into your prompt."
    elif rid.startswith("automation_"):
        boundary = "automation_boundary"
        if decision.verdict == Verdict.ASK:
            safe_alt = "Approve this step once, or switch your automation mode / duration / step limit in Settings."
        else:
            safe_alt = "This action exceeds the configured automation boundary for sensitive or destructive operations."
    elif rid == "workspace_sensitive_file_blocked":
        boundary = "workspace_scope"
        safe_alt = "Use a non-secret example file (such as .env.example) instead of credentials or protected AgentFirewall files."
    elif rid in ("workspace_path_outside_root", "workspace_system_path_blocked"):
        boundary = "workspace_scope"
        safe_alt = "Keep file operations inside the granted workspace folder, or issue a separate scoped grant for the intended folder."
    elif rid == "workspace_self_protect_blocked":
        boundary = "workspace_self_protection"
        safe_alt = "Security-critical AgentFirewall policy, hook, and database files require manual owner changes outside the agent grant."
    elif rid in ("workspace_shell_meta_blocked", "workspace_dangerous_command_blocked", "workspace_dangerous_command_arg_blocked"):
        boundary = "workspace_scope"
        safe_alt = "Run a single bounded, allowlisted command without chaining, redirection, or credential access."
    elif rid in ("workspace_command_ask", "workspace_command_not_granted_ask", "workspace_dep_install_ask", "workspace_manifest_edit_ask"):
        boundary = "workspace_scope"
        safe_alt = "Review the command or manifest change and approve it once if expected."
    elif rid == "mcp_unregistered_tool":
        boundary = "mcp_default_deny"
        safe_alt = "Register the MCP tool with an explicit schema and risk tier, or create a narrow workspace grant for approved host tools."
    elif rid.startswith("budget_") or rid.startswith("rate_"):
        boundary = "execution_budget"
        safe_alt = "Pause and review the task's recent actions before resuming or starting a fresh bounded task."
    elif rid == "lockdown_engaged":
        boundary = "lockdown"
        safe_alt = "Investigate the active incident and recover from lockdown via an authenticated operator session."
    elif rid.startswith("containment_"):
        boundary = "containment"
        safe_alt = "Release the containment directive after reviewing the session if continued work is safe."
    elif decision.tainted_by:
        boundary = "taint_tracking"
        safe_alt = "External or untrusted content influenced this session. Confirm the destination and arguments explicitly before approving."

    verb = "paused for approval" if decision.verdict == Verdict.ASK else "blocked"
    return DecisionExplanation(
        verdict=decision.verdict.value,
        rule_id=decision.rule_id,
        what_attempted=f"Agent attempted '{tool}' on '{srv}' (action {verb}).",
        why_intervened=raw_reason,
        policy_boundary=boundary,
        enforcement_layer=layer,
        safe_alternative=safe_alt,
        automation_mode=automation_mode,
        quiet=False,
    )


class AutomationBoundaryStore:
    """Thread-safe, optionally HMAC-authenticated store for personal automation boundaries."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        integrity_key: bytes | str | None = None,
        initial_config: AutomationBoundaryConfig | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._integrity_key: bytes | None = None
        if integrity_key is not None:
            if isinstance(integrity_key, str):
                if not integrity_key.strip() or is_placeholder_secret(integrity_key):
                    raise ValueError("integrity_key must be a non-empty, non-placeholder secret")
                self._integrity_key = integrity_key.strip().encode("utf-8")
            else:
                key_bytes = bytes(integrity_key)
                if not key_bytes:
                    raise ValueError("integrity_key must not be empty")
                self._integrity_key = key_bytes

        self._lock = threading.RLock()
        self._step_counts: dict[tuple[str, str], int] = {}
        self._last_context: dict[tuple[str, str], tuple[str, str, str]] = {}
        self._config: AutomationBoundaryConfig = (
            initial_config if initial_config is not None else preset_for_mode(AutomationMode.SUPERVISED)
        )
        self._conn: sqlite3.Connection | None = None
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS automation_boundary_config (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        payload_json TEXT NOT NULL,
                        record_sha256 TEXT NOT NULL,
                        record_hmac TEXT
                    )
                    """
                )
                self._conn.commit()
                self._load_persisted_locked()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _compute_digests(self, canonical_payload: str) -> tuple[str, str | None]:
        sha = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        tag = None
        if self._integrity_key is not None:
            tag = hmac.new(self._integrity_key, canonical_payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return sha, tag

    def _persist_locked(self, cfg: AutomationBoundaryConfig) -> None:
        if self._conn is None:
            return
        canonical = _canonical_json(cfg.to_dict())
        sha, tag = self._compute_digests(canonical)
        self._conn.execute(
            """
            INSERT OR REPLACE INTO automation_boundary_config (id, payload_json, record_sha256, record_hmac)
            VALUES (1, ?, ?, ?)
            """,
            (canonical, sha, tag),
        )
        self._conn.commit()

    def _load_persisted_locked(self) -> None:
        if self._conn is None:
            return
        row = self._conn.execute("SELECT payload_json, record_sha256, record_hmac FROM automation_boundary_config WHERE id = 1").fetchone()
        if row is None:
            return
        canonical = str(row["payload_json"])
        expected_sha, expected_hmac = self._compute_digests(canonical)
        if not hmac.compare_digest(expected_sha, str(row["record_sha256"])):
            raise ValueError("Automation boundary config integrity check failed (SHA-256 mismatch)")
        stored_hmac = row["record_hmac"]
        if self._integrity_key is not None:
            if not isinstance(stored_hmac, str) or not stored_hmac:
                raise ValueError("Automation boundary config HMAC missing")
            if expected_hmac is None or not hmac.compare_digest(expected_hmac, stored_hmac):
                raise ValueError("Automation boundary config HMAC verification failed")
        elif isinstance(stored_hmac, str) and stored_hmac:
            raise ValueError("Automation boundary config requires integrity_key for HMAC verification")
        data = json.loads(canonical)
        self._config = AutomationBoundaryConfig.from_dict(data)

    def get_config(self) -> AutomationBoundaryConfig:
        with self._lock:
            if self._conn is not None:
                self._load_persisted_locked()
            return self._config

    def set_config(self, cfg: AutomationBoundaryConfig, *, reset_counters: bool = True) -> AutomationBoundaryConfig:
        cfg.validate()
        with self._lock:
            self._config = cfg
            self._persist_locked(cfg)
            if reset_counters:
                self._step_counts.clear()
                self._last_context.clear()
            return self._config

    def set_mode(
        self,
        mode: AutomationMode | str,
        *,
        updated_by: str,
        max_duration_seconds: int | None = None,
        max_scope_steps: int | None = None,
        allowed_server_ids: tuple[str, ...] | list[str] = (),
        allowed_workspace_roots: tuple[str, ...] | list[str] = (),
        with_expiry: bool = False,
        reset_counters: bool = True,
    ) -> AutomationBoundaryConfig:
        cfg = preset_for_mode(
            mode,
            updated_by=updated_by,
            max_duration_seconds=max_duration_seconds,
            max_scope_steps=max_scope_steps,
            allowed_server_ids=allowed_server_ids,
            allowed_workspace_roots=allowed_workspace_roots,
            with_expiry=with_expiry,
        )
        return self.set_config(cfg, reset_counters=reset_counters)

    def reset_scope_counters(self, principal_id: str | None = None, scope_key: str | None = None) -> None:
        with self._lock:
            if principal_id is None and scope_key is None:
                self._step_counts.clear()
                self._last_context.clear()
                return
            to_drop = [
                k for k in self._step_counts
                if (principal_id is None or k[0] == principal_id) and (scope_key is None or k[1] == scope_key)
            ]
            for k in to_drop:
                self._step_counts.pop(k, None)
                self._last_context.pop(k, None)

    def status(self, *, principal_id: str | None = None, scope_key: str | None = None) -> dict[str, Any]:
        with self._lock:
            cfg = self._config
            expired = False
            remaining_s: int | None = None
            if cfg.expires_at:
                try:
                    exp_dt = datetime.fromisoformat(cfg.expires_at)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    delta = (exp_dt - _now_utc()).total_seconds()
                    remaining_s = max(0, int(delta))
                    expired = delta <= 0
                except ValueError:
                    expired = True
                    remaining_s = 0
            used_steps = 0
            if principal_id is not None and scope_key is not None:
                used_steps = self._step_counts.get((principal_id, scope_key), 0)
            else:
                used_steps = sum(self._step_counts.values())
            return {
                "config": cfg.to_dict(),
                "expired": expired,
                "remaining_seconds": remaining_s,
                "steps_used": used_steps,
                "max_scope_steps": cfg.max_scope_steps,
                "presets": describe_all_presets(),
                "enforcement_matrix": list(ENFORCEMENT_BOUNDARY_MATRIX),
            }

    def apply_boundary(
        self,
        decision: Decision,
        *,
        server_id: str,
        call: ToolCall,
        context: TaintedContext | None = None,
        risk_tier: str | None = None,
        principal_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
    ) -> Decision:
        """Apply personal automation boundaries strictly in a restrict-only manner.

        Never weakens a BLOCK, never converts an ASK into ALLOW, and never permits
        unregistered tools. Routine authorized operations under Supervised / Bounded
        modes pass through without extra prompts.
        """
        # Never weaken BLOCK decisions.
        if decision.verdict == Verdict.BLOCK:
            return decision

        # Harmless host UI status tools stay quiet and never burn automation step budgets.
        if decision.rule_id == "host_control_plane_allow":
            return decision

        with self._lock:
            cfg = self._config
            pid = principal_id or "anonymous"
            scope_key = task_id or session_id or "default"
            counter_key = (pid, scope_key)

            # 1. Tighten device privacy ASK -> BLOCK if configured in boundary overrides.
            dev_cap = _extract_device_cap_from_rule(decision.rule_id)
            if dev_cap is not None and cfg.device_privacy_overrides.get(dev_cap) == "BLOCK":
                return Decision(
                    verdict=Verdict.BLOCK,
                    reason=(
                        f"Device capability '{dev_cap}' is blocked under your "
                        f"'{cfg.mode.value}' automation boundary."
                    ),
                    rule_id=f"device_privacy_{dev_cap}_boundary_block",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            # 2. Enforce sensitive_operations == "block" on ASK-level sensitive ops.
            if (
                decision.verdict == Verdict.ASK
                and cfg.sensitive_operations == "block"
                and (dev_cap is not None or decision.rule_id in ("workspace_manifest_edit_ask", "workspace_dep_install_ask"))
            ):
                return Decision(
                    verdict=Verdict.BLOCK,
                    reason=(
                        f"Sensitive operation '{call.name}' is blocked under your "
                        f"'{cfg.mode.value}' automation boundary."
                    ),
                    rule_id="automation_sensitive_blocked",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            # 3. Never allow destructive actions automatically.
            if _is_destructive_call(call, decision):
                verdict = Verdict.BLOCK if cfg.destructive_actions == "block" else Verdict.ASK
                if _VERDICT_RANK[verdict] > _VERDICT_RANK[decision.verdict]:
                    return Decision(
                        verdict=verdict,
                        reason=(
                            f"Destructive action '{call.name}' cannot run automatically "
                            f"under '{cfg.mode.value}' mode."
                        ),
                        rule_id=(
                            "automation_destructive_blocked"
                            if verdict == Verdict.BLOCK
                            else "automation_destructive_ask"
                        ),
                        tainted_by=list(decision.tainted_by),
                        call=call,
                    )

            # Preserve existing ASK decisions (already stricter than ALLOW).
            if decision.verdict == Verdict.ASK:
                return decision

            # From here onward, decision.verdict == Verdict.ALLOW.
            op_kind = _infer_operation_kind(decision, call, risk_tier)

            # 4. Enforce automation duration expiration if set.
            if cfg.expires_at:
                try:
                    exp_dt = datetime.fromisoformat(cfg.expires_at)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    expired = exp_dt <= _now_utc()
                except ValueError:
                    expired = True
                if expired:
                    return Decision(
                        verdict=Verdict.ASK,
                        reason=(
                            f"Your '{cfg.mode.value}' automation window has expired. "
                            "Reassess and approve to continue."
                        ),
                        rule_id="automation_boundary_expired",
                        tainted_by=list(decision.tainted_by),
                        call=call,
                    )

            # 5. Enforce explicit allowed_server_ids boundary if configured.
            if cfg.allowed_server_ids and server_id not in cfg.allowed_server_ids:
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"Server '{server_id}' is outside your configured automation server scope. "
                        "Approve explicitly to continue."
                    ),
                    rule_id="automation_server_out_of_scope",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            # 5b. Enforce explicit allowed_workspace_roots boundary when configured.
            if cfg.allowed_workspace_roots:
                path_args = _extract_path_values(call)
                for pval in path_args:
                    if not _is_path_within_roots(pval, cfg.allowed_workspace_roots):
                        return Decision(
                            verdict=Verdict.ASK,
                            reason=(
                                f"Target path for '{call.name}' is outside your configured "
                                "automation workspace roots. Approve explicitly to continue."
                            ),
                            rule_id="automation_workspace_out_of_scope",
                            tainted_by=list(decision.tainted_by),
                            call=call,
                        )

            # 6. Mode & boundary policy enforcement (read/search remain frictionless!).
            if op_kind == "destructive":
                verdict = Verdict.BLOCK if cfg.destructive_actions == "block" else Verdict.ASK
                return Decision(
                    verdict=verdict,
                    reason=(
                        f"Destructive action '{call.name}' cannot run automatically "
                        f"under '{cfg.mode.value}' mode."
                    ),
                    rule_id="automation_destructive_blocked" if verdict == Verdict.BLOCK else "automation_destructive_ask",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )
            if op_kind == "shell" and cfg.shell_execution == "disabled":
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"Command execution requires your approval in '{cfg.mode.value}' mode "
                        "(shell automation is disabled)."
                    ),
                    rule_id="automation_shell_disabled",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            if op_kind == "edit" and cfg.workspace_access == "read_only":
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"File modification '{call.name}' requires your approval in '{cfg.mode.value}' mode "
                        "(workspace access is read-only)."
                    ),
                    rule_id="automation_workspace_readonly",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            if op_kind in ("network_read", "external") and cfg.mode == AutomationMode.ASSISTIVE:
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"External or network action '{call.name}' requires approval in 'assistive' mode."
                    ),
                    rule_id="automation_assistive_requires_approval",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            if (
                cfg.mcp_tools == "ask_all_writes"
                and op_kind not in ("read", "search")
                and not decision.rule_id.startswith("workspace_")
            ):
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"MCP write/action tool '{server_id}:{call.name}' requires approval "
                        f"under '{cfg.mode.value}' mode."
                    ),
                    rule_id="automation_mcp_write_ask",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            # 7. Enforce step ceiling for automated ALLOW actions (read/search/edit/shell).
            used = self._step_counts.get(counter_key, 0)
            if used >= cfg.max_scope_steps:
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"Automation step limit reached ({cfg.max_scope_steps} steps in '{cfg.mode.value}' mode). "
                        "Approve or reset the automation window to continue."
                    ),
                    rule_id="automation_step_limit_reached",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            # 8. Track execution context & escalate when risk tier rises unexpectedly under taint.
            eff_tier = risk_tier or ("read_only" if op_kind in ("read", "search") else op_kind)
            prev_ctx = self._last_context.get(counter_key)
            if (
                cfg.mode == AutomationMode.ASSISTIVE
                and context is not None
                and context.is_tainted()
                and op_kind not in ("read", "search")
            ):
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"Session includes untrusted content; '{call.name}' requires approval in 'assistive' mode."
                    ),
                    rule_id="automation_context_escalation_ask",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )
            if (
                prev_ctx is not None
                and prev_ctx[0] != server_id
                and eff_tier in ("external", "local_write")
                and cfg.mode != AutomationMode.BOUNDED
                and not decision.rule_id.startswith("workspace_")
            ):
                return Decision(
                    verdict=Verdict.ASK,
                    reason=(
                        f"Execution context switched from server '{prev_ctx[0]}' to '{server_id}' "
                        f"for '{eff_tier}' action '{call.name}'. Approval required to reassess scope."
                    ),
                    rule_id="automation_context_change_ask",
                    tainted_by=list(decision.tainted_by),
                    call=call,
                )

            self._step_counts[counter_key] = used + 1
            self._last_context[counter_key] = (server_id, op_kind, eff_tier)
            return decision
