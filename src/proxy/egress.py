"""WS9 Advanced Agent Protection: Egress Controls, Secret-Leak Prevention, and Model Gateway."""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any
import urllib.parse

from firewall.coverage import CoverageAssessment, assess_protection_coverage
from firewall.threat_monitor import NetworkEgressMonitor
from proxy.ssrf import SSRFBlockedError, resolve_and_validate_destination, validate_url_syntax

_SECRET_LEAK_PATTERNS = (
    re.compile(r"\bsk-(?:proj-|or-v1-)?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bnvapi-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}"),
    re.compile(r"\bAIza[A-Za-z0-9_\-]{16,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
)


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    rule_id: str
    reason: str
    destination_host: str = ""
    intel_assessment: dict[str, Any] | None = None


def scan_outbound_for_secrets(
    payload: Any,
    *,
    known_secrets: tuple[str, ...] | list[str] = (),
) -> tuple[bool, str]:
    """Scan outbound API/model payload for leaked credentials or known vault secrets."""
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str, ensure_ascii=True)
    for sec in known_secrets:
        if sec and len(sec) >= 6 and sec in text:
            return True, "known_vault_secret_leak"
    for pat in _SECRET_LEAK_PATTERNS:
        if pat.search(text):
            return True, "secret_pattern_detected"
    return False, ""


class EgressGuard:
    """Enforces outbound domain allowlist, SSRF checks, and secret-leak prevention."""

    def __init__(
        self,
        *,
        allowed_hosts: set[str] | frozenset[str] = frozenset(),
        known_secrets: tuple[str, ...] | list[str] = (),
        resolve_dns: bool = False,
        monitor: NetworkEgressMonitor | None = None,
        intel_pipeline: Any = None,
    ) -> None:
        self.allowed_hosts = frozenset(h.lower().strip().rstrip(".") for h in allowed_hosts)
        self.known_secrets = tuple(known_secrets)
        self.resolve_dns = resolve_dns
        self.monitor = monitor
        self.intel_pipeline = intel_pipeline

    def _assess_egress_intel(self, url: str, norm_host: str = "") -> dict[str, Any] | None:
        if self.intel_pipeline is None:
            return None
        try:
            payload: dict[str, Any] = {"url": url}
            if norm_host:
                payload["domain"] = norm_host
            return self.intel_pipeline.assess_event("egress_check", payload).to_dict()
        except Exception as exc:
            return {
                "status": "UNKNOWN",
                "event_type": "egress_check",
                "cache_hit": False,
                "sources_selected": [],
                "matched_advisories": [],
                "source_citations": [],
                "package_vulnerabilities": None,
                "external_lookup_attempted": False,
                "lookup_error": f"intel_pipeline:{type(exc).__name__}",
                "advisory_only": True,
                "can_authorize": False,
                "safety_note": "no_finding_does_not_prove_safety",
            }

    def _emit(self, url: str, decision: EgressDecision, principal_id: str) -> EgressDecision:
        if self.monitor is not None:
            import urllib.parse as _up
            from firewall.audit import scrub_secret_text

            safe_dest = scrub_secret_text(url)
            for ks in self.known_secrets:
                if ks:
                    safe_dest = safe_dest.replace(ks, "[REDACTED_SECRET]")
                    safe_dest = safe_dest.replace(_up.quote(ks, safe=""), "[REDACTED_SECRET]")
            self.monitor.record(
                principal_id=principal_id,
                destination=safe_dest,
                verdict="ALLOW" if decision.allowed else "BLOCK",
                reason=decision.reason,
            )
        return decision

    def check_request(
        self,
        url: str,
        *,
        body: Any = None,
        headers: dict[str, str] | None = None,
        principal_id: str = "unknown",
    ) -> EgressDecision:
        try:
            _scheme, hostname, _port = validate_url_syntax(url)
            if self.resolve_dns:
                resolve_and_validate_destination(url)
        except SSRFBlockedError as exc:
            return self._emit(
                url,
                EgressDecision(allowed=False, rule_id="egress_ssrf_blocked", reason=str(exc)),
                principal_id,
            )

        norm_host = hostname.lower().rstrip(".")
        if self.allowed_hosts and norm_host not in self.allowed_hosts:
            return self._emit(
                url,
                EgressDecision(
                    allowed=False,
                    rule_id="egress_host_denied",
                    reason=f"Destination host {norm_host!r} not in egress allowlist",
                    destination_host=norm_host,
                ),
                principal_id,
            )

        import urllib.parse as _up
        url_candidates: list[str] = [url]
        cur_u = url
        for _ in range(4):
            nxt_u = _up.unquote(cur_u)
            if nxt_u == cur_u:
                break
            url_candidates.append(nxt_u)
            cur_u = nxt_u
        leaked_u, reason_u = scan_outbound_for_secrets(tuple(url_candidates), known_secrets=self.known_secrets)
        if leaked_u:
            return self._emit(
                url,
                EgressDecision(
                    allowed=False,
                    rule_id=reason_u,
                    reason="Outbound URL blocked: secret or credential detected",
                    destination_host=norm_host,
                ),
                principal_id,
            )

        if body is not None:
            leaked, reason = scan_outbound_for_secrets(body, known_secrets=self.known_secrets)
            if leaked:
                return self._emit(
                    url,
                    EgressDecision(
                        allowed=False,
                        rule_id=reason,
                        reason="Outbound payload blocked: secret or credential detected",
                        destination_host=norm_host,
                    ),
                    principal_id,
                )

        if headers:
            leaked_h, reason_h = scan_outbound_for_secrets(
                {k: v for k, v in headers.items() if k.lower() != "authorization"},
                known_secrets=self.known_secrets,
            )
            if leaked_h:
                return self._emit(
                    url,
                    EgressDecision(
                        allowed=False,
                        rule_id=reason_h,
                        reason="Outbound headers blocked: secret leaked in non-auth header",
                        destination_host=norm_host,
                    ),
                    principal_id,
                )
            # Always check Authorization header against known vault secrets (prevents cross-service exfil).
            if self.known_secrets:
                auth_vals = [str(v) for k, v in headers.items() if k.lower() == "authorization"]
                for av in auth_vals:
                    for ks in self.known_secrets:
                        if ks and ks in av:
                            return self._emit(
                                url,
                                EgressDecision(
                                    allowed=False,
                                    rule_id="egress_secret_leak_known_secret",
                                    reason="Outbound Authorization header blocked: known secret detected",
                                    destination_host=norm_host,
                                ),
                                principal_id,
                            )

        return self._emit(
            url,
            EgressDecision(
                allowed=True,
                rule_id="egress_allowed",
                reason="Destination and payload cleared egress checks",
                destination_host=norm_host,
                intel_assessment=self._assess_egress_intel(url, norm_host),
            ),
            principal_id,
        )


class ModelGatewayGuard:
    """Intercepts outbound LLM API calls enforcing provider allowlists and secret-leak blocks."""

    DEFAULT_ALLOWED_PROVIDER_HOSTS = frozenset({
        "api.openai.com",
        "api.anthropic.com",
        "openrouter.ai",
        "integrate.api.nvidia.com",
    })

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_PROVIDER_HOSTS,
        known_secrets: tuple[str, ...] | list[str] = (),
        resolve_dns: bool | None = None,
        monitor: NetworkEgressMonitor | None = None,
    ) -> None:
        import os

        dns_enabled = (
            bool(resolve_dns)
            if resolve_dns is not None
            else os.environ.get("AGENTFIREWALL_GATEWAY_DNS_CHECK", "").strip() in ("1", "true", "TRUE", "yes")
        )
        self.egress = EgressGuard(
            allowed_hosts=allowed_hosts,
            known_secrets=known_secrets,
            resolve_dns=dns_enabled,
            monitor=monitor,
        )

    def inspect_llm_request(
        self,
        *,
        endpoint_url: str,
        messages: list[dict[str, Any]],
        extra_headers: dict[str, str] | None = None,
    ) -> EgressDecision:
        """Validate provider endpoint and block accidental secret/vault leaks in prompt context."""
        parsed = urllib.parse.urlsplit(endpoint_url)
        if parsed.scheme.lower() != "https":
            return EgressDecision(
                allowed=False,
                rule_id="gateway_tls_required",
                reason="Model gateway requires HTTPS provider endpoints",
            )
        return self.egress.check_request(
            endpoint_url,
            body={"messages": messages},
            headers=extra_headers,
        )


def verify_runtime_protection(
    *,
    engine_configured: bool,
    engine_healthy: bool,
    authoritative_sessions: bool,
    hmac_audit_enabled: bool,
    registered_tools: int,
    discovered_mcp_configs: int,
    detected_frameworks: tuple[str, ...] | list[str] = (),
    egress_guard_active: bool = False,
) -> dict[str, Any]:
    """Return honest combined runtime protection verification report."""
    cov: CoverageAssessment = assess_protection_coverage(
        engine_configured=engine_configured,
        engine_healthy=engine_healthy,
        authoritative_sessions=authoritative_sessions,
        hmac_audit_enabled=hmac_audit_enabled,
        registered_tools=registered_tools,
        discovered_mcp_configs=discovered_mcp_configs,
        detected_frameworks=detected_frameworks,
    )
    return {
        **cov.to_dict(),
        "egress_guard_active": egress_guard_active,
        "unmonitored_paths_exist": bool(cov.alerts) or not egress_guard_active,
    }
