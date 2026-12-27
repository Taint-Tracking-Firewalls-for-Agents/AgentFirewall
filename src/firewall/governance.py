"""WS6 SIEM/SOAR Exporters (OTLP, STIX 2.1), AgBOM, and Compliance Evidence Mapping.

All outputs are strictly read-only/advisory and never override deterministic ALLOW/ASK/BLOCK.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
from typing import Any
import uuid

from firewall.audit import scrub_secret_text
from firewall.intel import AdvisoryDocument, AdvisoryKnowledgeIndex, TECHNIQUE_MAPPINGS
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry


def export_otlp_json(
    audit_events: list[dict[str, Any]],
    findings: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    *,
    service_name: str = "agentfirewall",
) -> dict[str, Any]:
    """Export sanitized audit decisions and findings in OpenTelemetry OTLP/JSON log format."""
    log_records: list[dict[str, Any]] = []

    for ev in audit_events:
        verdict = str(ev.get("verdict", ""))
        sev_num = 17 if verdict == "BLOCK" else (13 if verdict == "ASK" else 9)
        log_records.append({
            "severityNumber": sev_num,
            "severityText": "ERROR" if verdict == "BLOCK" else ("WARN" if verdict == "ASK" else "INFO"),
            "body": {
                "stringValue": scrub_secret_text(
                    f"decision={verdict} tool={ev.get('tool','')} rule={ev.get('rule_id','')}"
                )
            },
            "attributes": [
                {"key": "afw.event_type", "value": {"stringValue": "decision"}},
                {"key": "afw.verdict", "value": {"stringValue": verdict}},
                {"key": "afw.tool", "value": {"stringValue": scrub_secret_text(str(ev.get("tool", "")))}},
                {"key": "afw.rule_id", "value": {"stringValue": scrub_secret_text(str(ev.get("rule_id", "")))}},
                {"key": "afw.policy_sha256", "value": {"stringValue": str(ev.get("policy_sha256", ""))}},
            ],
        })

    for f in findings:
        log_records.append({
            "severityNumber": 17 if str(f.get("severity", "")).lower() == "critical" else 13,
            "severityText": str(f.get("severity", "MEDIUM")).upper(),
            "body": {"stringValue": scrub_secret_text(f"finding={f.get('category','')}")},
            "attributes": [
                {"key": "afw.event_type", "value": {"stringValue": "security_finding"}},
                {"key": "afw.finding_id", "value": {"stringValue": str(f.get("finding_id", ""))}},
                {"key": "afw.category", "value": {"stringValue": str(f.get("category", ""))}},
                {"key": "afw.principal_id", "value": {"stringValue": str(f.get("principal_id", ""))}},
            ],
        })

    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "agentfirewall.secops"},
                        "logRecords": log_records,
                    }
                ],
            }
        ]
    }


def export_stix_bundle(
    findings: list[dict[str, Any]],
    *,
    intel_docs: list[AdvisoryDocument] | tuple[AdvisoryDocument, ...] = (),
) -> dict[str, Any]:
    """Export findings and advisory intel as a standard STIX 2.1 JSON bundle."""
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    objects: list[dict[str, Any]] = []

    for f in findings:
        cat = str(f.get("category", "UNKNOWN"))
        mapping = TECHNIQUE_MAPPINGS.get(cat, {"atlas": (), "attack": (), "cwe": ()})
        ext_refs = [
            {"source_name": "mitre-atlas", "external_id": tid} for tid in mapping["atlas"]
        ] + [
            {"source_name": "mitre-attack", "external_id": tid} for tid in mapping["attack"]
        ]
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, str(f.get('finding_id', cat)))}",
            "created": now,
            "modified": now,
            "name": f"AgentFirewall {cat}",
            "description": scrub_secret_text(str(f.get("description", cat))),
            "pattern_type": "stix",
            "pattern": f"[x-agentfirewall:category = '{cat}']",
            "valid_from": now,
            "external_references": ext_refs,
            "labels": ["ai-agent", str(f.get("severity", "medium")).lower()],
        })

    for doc in intel_docs:
        objects.append({
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": f"vulnerability--{uuid.uuid5(uuid.NAMESPACE_URL, doc.doc_id)}",
            "created": now,
            "modified": now,
            "name": doc.title,
            "description": scrub_secret_text(doc.body)[:500],
            "external_references": [{"source_name": doc.source_uri, "external_id": c} for c in doc.cve_ids],
        })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def generate_agbom(
    *,
    policy: Policy,
    registry: MCPToolRegistry,
    intel_index: AdvisoryKnowledgeIndex | None = None,
    include_python_packages: bool = True,
) -> dict[str, Any]:
    """Generate a reproducible Agent Bill of Materials (AgBOM) with SHA-256 digest."""
    packages: list[dict[str, str]] = []
    if include_python_packages:
        for dist in sorted(importlib.metadata.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
            name = str(dist.metadata["Name"] or "")
            ver = str(dist.version or "")
            if name:
                packages.append({"name": name, "version": ver})

    tools = [
        {
            "server_id": t.server_id,
            "tool_name": t.tool_name,
            "risk_tier": t.risk_tier,
            "output_label": t.output_label,
            "definition_sha256": t.definition_sha256,
        }
        for t in registry.list_tools()
    ]

    matched_cves: list[str] = []
    if intel_index is not None:
        for t in tools:
            for d in intel_index.retrieve(f"{t['server_id']} {t['tool_name']}", require_authoritative=True):
                for c in d.cve_ids:
                    if c not in matched_cves:
                        matched_cves.append(c)

    core = {
        "bomFormat": "AgentFirewall-AgBOM",
        "specVersion": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy": {
            "version": policy.policy_version,
            "sha256": policy.policy_sha256,
            "default_action": policy.default_action,
        },
        "mcp_tools": tools,
        "python_dependencies": packages,
        "advisory_cves": sorted(matched_cves),
        "can_authorize": False,
    }
    digest = hashlib.sha256(
        json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return {**core, "agbom_sha256": digest}


def build_compliance_report(
    *,
    authoritative_sessions: bool,
    hmac_audit_enabled: bool,
    default_deny_registry: bool,
    bound_approvals_enabled: bool,
    ssrf_guard_enabled: bool,
    rootless_sandbox_active: bool,
) -> dict[str, Any]:
    """Generate honest compliance control mapping across OWASP LLM, NIST AI RMF, and MITRE ATLAS."""
    controls = [
        {
            "framework": "OWASP LLM Top 10",
            "control_id": "LLM01",
            "title": "Prompt Injection",
            "status": "VERIFIED" if authoritative_sessions else "PARTIAL",
            "evidence": "Authoritative server-side taint tracking + deterministic ALLOW/ASK/BLOCK",
        },
        {
            "framework": "OWASP LLM Top 10",
            "control_id": "LLM02",
            "title": "Sensitive Information Disclosure",
            "status": "VERIFIED" if hmac_audit_enabled else "PARTIAL",
            "evidence": "Redacted audit logs with SHA-256 payload hashes and secret scrubbing",
        },
        {
            "framework": "OWASP LLM Top 10",
            "control_id": "LLM06",
            "title": "Excessive Agency",
            "status": "VERIFIED" if (default_deny_registry and bound_approvals_enabled) else "PARTIAL",
            "evidence": "Default-deny MCP registry + single-use TOCTOU-bound ASK approvals",
        },
        {
            "framework": "OWASP LLM Top 10",
            "control_id": "LLM07",
            "title": "System/SSRF Boundary",
            "status": "VERIFIED" if ssrf_guard_enabled else "PARTIAL",
            "evidence": "Alternate-IP, DNS-rebinding, and per-hop redirect SSRF guard",
        },
        {
            "framework": "NIST AI RMF",
            "control_id": "MANAGE-2.4",
            "title": "Runtime Execution Isolation",
            "status": "VERIFIED" if rootless_sandbox_active else "UNVERIFIED",
            "evidence": "Rootless container + seccomp profile required on Linux hosts",
        },
        {
            "framework": "MITRE ATLAS",
            "control_id": "AML.T0051",
            "title": "LLM Prompt Injection Detection & Mitigation",
            "status": "VERIFIED" if authoritative_sessions else "PARTIAL",
            "evidence": "Provenance graph mixed-trust propagation + WS3 suspicious tool-chain detection",
        },
    ]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "controls": controls,
        "can_authorize": False,
    }
