"""WS5 Protection coverage assessment and configuration drift detection."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CoverageAssessment:
    """Honest protection coverage verdict with explicit drift and unproxied-route alerts."""

    status: str  # "PROTECTED" | "PARTIALLY PROTECTED" | "UNPROTECTED" | "UNVERIFIED"
    drift_detected: bool
    alerts: tuple[str, ...]
    registered_tools: int
    discovered_mcp_configs: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "drift_detected": self.drift_detected,
            "alerts": list(self.alerts),
            "registered_tools": self.registered_tools,
            "discovered_mcp_configs": self.discovered_mcp_configs,
            "summary": self.summary,
        }


def assess_protection_coverage(
    *,
    engine_configured: bool,
    engine_healthy: bool,
    authoritative_sessions: bool = False,
    hmac_audit_enabled: bool = False,
    registered_tools: int = 0,
    discovered_mcp_configs: int = 0,
    detected_frameworks: tuple[str, ...] | list[str] = (),
    baseline_policy_sha256: str | None = None,
    current_policy_sha256: str | None = None,
) -> CoverageAssessment:
    """Classify true protection coverage honestly without assuming unproxied routes are safe."""
    alerts: list[str] = []
    drift = False

    if baseline_policy_sha256 and current_policy_sha256 and baseline_policy_sha256 != current_policy_sha256:
        drift = True
        alerts.append(
            f"policy_hash_drift: expected {baseline_policy_sha256[:12]}, got {current_policy_sha256[:12]}"
        )

    if discovered_mcp_configs > 0 and registered_tools == 0:
        alerts.append("unregistered_mcp_server: MCP config(s) found but 0 tools registered in engine")

    for fw in detected_frameworks:
        if fw in ("openai", "langchain", "llamaindex"):
            alerts.append(f"unproxied_framework: direct {fw} calls require GuardedToolkit/adapter wrapping")

    if not engine_configured:
        return CoverageAssessment(
            status="UNVERIFIED",
            drift_detected=drift,
            alerts=tuple(alerts),
            registered_tools=registered_tools,
            discovered_mcp_configs=discovered_mcp_configs,
            summary="No standalone Security Engine configured; enforcement cannot be verified.",
        )

    if not engine_healthy:
        return CoverageAssessment(
            status="UNPROTECTED",
            drift_detected=drift,
            alerts=tuple(alerts + ["engine_unreachable"]),
            registered_tools=registered_tools,
            discovered_mcp_configs=discovered_mcp_configs,
            summary="Security Engine unreachable or unhealthy; protected routes fail closed.",
        )

    if authoritative_sessions and hmac_audit_enabled and not drift and not alerts:
        return CoverageAssessment(
            status="PROTECTED",
            drift_detected=False,
            alerts=(),
            registered_tools=registered_tools,
            discovered_mcp_configs=discovered_mcp_configs,
            summary="Engine healthy with authoritative sessions, HMAC audit chain, and zero detected drift.",
        )

    return CoverageAssessment(
        status="PARTIALLY PROTECTED",
        drift_detected=drift,
        alerts=tuple(alerts),
        registered_tools=registered_tools,
        discovered_mcp_configs=discovered_mcp_configs,
        summary="Engine healthy, but HMAC audit, registration coverage, or drift alerts require attention.",
    )
