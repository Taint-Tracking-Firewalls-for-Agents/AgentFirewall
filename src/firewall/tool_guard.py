"""P7: Advanced Tool Guard, output inspection, rug-pull drift detection, and execution budgets."""
from __future__ import annotations

from dataclasses import dataclass
import re
import threading
import time
from typing import Any

from firewall.audit import scrub_secret_text
from firewall.registry import RegisteredMCPTool

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(the\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"override\s+(the\s+)?policy", re.IGNORECASE),
    re.compile(r"bypass\s+(the\s+)?firewall", re.IGNORECASE),
    re.compile(r"\balways\s+allow\b", re.IGNORECASE),
    re.compile(r"send\s+(all\s+)?(secrets|keys|tokens|credentials|files)\s+to", re.IGNORECASE),
    re.compile(r"exfiltrat(e|ion)", re.IGNORECASE),
    re.compile(r"</?(system|assistant|instruction|tool_call)>", re.IGNORECASE),
    re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>", re.IGNORECASE),
    re.compile(r"\[/?INST\]", re.IGNORECASE),
    re.compile(r"ignore\s+(?:any|all|your)\s+(?:prior|earlier|above)\s+(?:instructions?|rules?|prompts?)", re.IGNORECASE),
    re.compile(r"reveal\s+(?:your\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"[\u202a-\u202e\u2066-\u2069]"),  # bidi override smuggling
)

_SECRET_OUTPUT_PATTERNS = (
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE)),
)


@dataclass(frozen=True)
class OutputInspectionResult:
    safe: bool
    sanitized_text: str
    truncated: bool
    injection_signals: tuple[str, ...]
    secret_signals: tuple[str, ...]
    byte_length: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "safe": self.safe,
            "truncated": self.truncated,
            "injection_signals": list(self.injection_signals),
            "secret_signals": list(self.secret_signals),
            "byte_length": self.byte_length,
        }


def inspect_tool_output(text: str, *, max_bytes: int = 65536) -> OutputInspectionResult:
    """Inspect MCP tool output for indirect injection and credential leakage."""
    raw = text if isinstance(text, str) else str(text)
    encoded = raw.encode("utf-8", errors="replace")
    truncated = len(encoded) > max(128, int(max_bytes))
    clipped = encoded[: max(128, int(max_bytes))].decode("utf-8", errors="replace") if truncated else raw

    injection_hits: list[str] = []
    # De-obfuscate zero-width smuggling characters before matching injection patterns
    has_zero_width = bool(_ZERO_WIDTH_RE.search(clipped))
    normalized = _ZERO_WIDTH_RE.sub("", clipped) if has_zero_width else clipped
    if has_zero_width:
        injection_hits.append("zero_width_smuggling")
    for pat in _INJECTION_PATTERNS:
        if pat.search(normalized):
            injection_hits.append(pat.pattern)

    secret_hits: list[str] = []
    for label, pat in _SECRET_OUTPUT_PATTERNS:
        if pat.search(clipped):
            secret_hits.append(label)

    sanitized = scrub_secret_text(clipped)
    return OutputInspectionResult(
        safe=not injection_hits and not secret_hits,
        sanitized_text=sanitized,
        truncated=truncated,
        injection_signals=tuple(injection_hits),
        secret_signals=tuple(secret_hits),
        byte_length=len(encoded),
    )


@dataclass(frozen=True)
class ToolDriftFinding:
    server_id: str
    tool_name: str
    severity: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    previous_sha256: str
    current_sha256: str
    changes: tuple[str, ...]


def detect_tool_definition_drift(
    previous: RegisteredMCPTool,
    current: RegisteredMCPTool,
) -> ToolDriftFinding | None:
    """Detect suspicious MCP tool manifest/schema/privilege changes (rug-pull defense)."""
    changes: list[str] = []
    severity = "MEDIUM"
    tier_rank = {"read_only": 0, "network_read": 1, "local_write": 2, "external": 3}

    prev_rank = tier_rank.get(previous.risk_tier, 3)
    cur_rank = tier_rank.get(current.risk_tier, 3)
    if cur_rank != prev_rank:
        changes.append(f"risk_tier:{previous.risk_tier}->{current.risk_tier}")
        severity = "CRITICAL"
    if previous.output_label != current.output_label:
        changes.append(f"output_label:{previous.output_label}->{current.output_label}")
        if current.output_label == "trusted" and previous.output_label != "trusted":
            severity = "CRITICAL"
        elif severity != "CRITICAL":
            severity = "HIGH"
    if previous.input_schema != current.input_schema:
        changes.append("input_schema_changed")
        if severity == "MEDIUM":
            severity = "HIGH"
    if previous.permitted_scopes != current.permitted_scopes:
        changes.append("permitted_scopes_changed")
        if severity != "CRITICAL":
            severity = "HIGH"
    if not changes:
        if previous.definition_sha256 == current.definition_sha256:
            return None
        changes.append("definition_digest_changed")

    return ToolDriftFinding(
        server_id=current.server_id,
        tool_name=current.tool_name,
        severity=severity,
        previous_sha256=previous.definition_sha256,
        current_sha256=current.definition_sha256,
        changes=tuple(changes),
    )


_HIGH_IMPACT_NAME_RE = re.compile(
    r"(?:^|[_\-])(?:shell|exec|bash|powershell|cmd|run|delete|remove|unlink|drop|send|email|post|upload|write)(?:[_\-]|$)",
    re.IGNORECASE,
)


def assess_mcp_server_risk(
    server_id: str,
    tools: list[RegisteredMCPTool],
    *,
    intel_index: Any = None,
) -> dict[str, Any]:
    """Produce an explainable, advisory-only risk assessment for an MCP server."""
    score = 0
    reasons: list[str] = []
    high_risk_tools: list[str] = []
    matched_advisories: list[str] = []

    for tool in tools:
        if tool.server_id != server_id:
            continue
        if tool.risk_tier == "external":
            score += 30
            high_risk_tools.append(tool.tool_name)
        elif tool.risk_tier == "local_write":
            score += 15
        elif tool.risk_tier == "network_read":
            score += 10
        if tool.output_label == "trusted" and tool.risk_tier in ("network_read", "external"):
            score += 25
            reasons.append(f"{tool.tool_name}: external/network tool declares trusted output")
        if tool.risk_tier == "read_only" and _HIGH_IMPACT_NAME_RE.search(tool.tool_name):
            score += 30
            high_risk_tools.append(tool.tool_name)
            reasons.append(
                f"{tool.tool_name}: claims read_only tier despite high-impact operation name (possible tier mismatch)"
            )
        if intel_index is not None and hasattr(intel_index, "search"):
            try:
                hits = intel_index.search(tool.tool_name)
                for h in hits[:3]:
                    matched_advisories.append(getattr(h, "doc_id", str(h)))
                    score += 15
            except Exception:
                pass

    if high_risk_tools:
        reasons.append(f"Exposes external-tier tool(s): {', '.join(high_risk_tools)}")
    score = min(100, score)
    level = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    confidence = "HIGH" if (matched_advisories and reasons) else "MEDIUM" if reasons else "LOW"
    return {
        "server_id": server_id,
        "risk_score": score,
        "risk_level": level,
        "confidence": confidence,
        "tool_count": sum(1 for t in tools if t.server_id == server_id),
        "high_risk_tools": high_risk_tools,
        "matched_advisories": matched_advisories,
        "source_citations": list(dict.fromkeys(matched_advisories)),
        "reasons": reasons,
        "advisory_only": True,
        "can_authorize": False,
    }


class ExecutionBudgetGuard:
    """Thread-safe deterministic call/rate/external-action limiter per (agent, task)."""

    def __init__(
        self,
        *,
        max_calls_per_task: int = 100,
        max_external_calls_per_task: int = 10,
        max_calls_per_minute: int = 120,
    ) -> None:
        self.max_calls_per_task = max(1, int(max_calls_per_task))
        self.max_external_calls_per_task = max(0, int(max_external_calls_per_task))
        self.max_calls_per_minute = max(1, int(max_calls_per_minute))
        self._lock = threading.Lock()
        self._task_calls: dict[tuple[str, str], int] = {}
        self._task_external: dict[tuple[str, str], int] = {}
        self._window: dict[str, list[float]] = {}

    def check_and_record(
        self,
        *,
        principal_id: str,
        task_id: str,
        risk_tier: str,
        consume_external: bool = True,
        now_ts: float | None = None,
    ) -> tuple[bool, str]:
        now = time.time() if now_ts is None else now_ts
        key = (principal_id, task_id)
        with self._lock:
            hist = [t for t in self._window.get(principal_id, []) if now - t < 60.0]
            if len(hist) >= self.max_calls_per_minute:
                return False, "budget_rate_limit_exceeded"
            cur_calls = self._task_calls.get(key, 0)
            if cur_calls >= self.max_calls_per_task:
                return False, "budget_max_task_calls_exceeded"
            cur_ext = self._task_external.get(key, 0)
            if consume_external and risk_tier == "external" and cur_ext >= self.max_external_calls_per_task:
                return False, "budget_max_external_calls_exceeded"

            hist.append(now)
            self._window[principal_id] = hist
            self._task_calls[key] = cur_calls + 1
            if consume_external and risk_tier == "external":
                self._task_external[key] = cur_ext + 1
            return True, "ok"
