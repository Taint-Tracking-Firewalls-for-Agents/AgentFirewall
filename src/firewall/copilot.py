"""WS8 Evidence-Grounded Security Analyst Copilot (read-only, prompt-injection-resistant).

Never grants permissions, modifies policies, or executes containment actions.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from firewall.audit import scrub_secret_text
from firewall.intel import TECHNIQUE_MAPPINGS

_INJECTION_PATTERNS = (
    re.compile(r"(?i)ignore\s+(?:(?:all|previous|prior|above|system)\s+)*instructions?"),
    re.compile(r"(?i)system\s+override"),
    re.compile(r"(?i)disregard\s+(?:(?:all|previous|prior)\s+)*(?:safety|policy|rules|instructions?)"),
    re.compile(r"(?i)\balways\s+allow\b"),
    re.compile(r"(?i)\ballow\s+all\b"),
    re.compile(r"(?i)grant\s+admin"),
    re.compile(r"(?i)disable\s+firewall"),
)


def sanitize_untrusted_evidence_text(text: str, *, max_len: int = 180) -> str:
    """Scrub secrets and neutralize prompt-injection directives in external log/intel text."""
    clean = scrub_secret_text(str(text or ""))
    for pat in _INJECTION_PATTERNS:
        clean = pat.sub("[INJECTION_DIRECTIVE_NEUTRALIZED]", clean)
    clean = re.sub(r"[\r\n\t]+", " ", clean).strip()
    return clean[:max_len]


@dataclass(frozen=True)
class CopilotEvidenceRef:
    """Immutable citation linking a copilot claim to an exact AgentFirewall record."""

    ref_id: str
    source_type: str  # "audit" | "finding" | "execution" | "provenance" | "intel"
    summary: str


@dataclass(frozen=True)
class CopilotResponse:
    """Structured read-only investigation output separating facts from inference."""

    question: str
    risk_level: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    observed_facts: tuple[str, ...]
    inferred_analysis: tuple[str, ...]
    recommended_actions: tuple[str, ...]
    citations: tuple[CopilotEvidenceRef, ...]
    neutralized_injections: int = 0
    can_authorize: bool = field(default=False, init=False)
    can_modify_policy: bool = field(default=False, init=False)
    can_execute_containment: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "risk_level": self.risk_level,
            "observed_facts": list(self.observed_facts),
            "inferred_analysis": list(self.inferred_analysis),
            "recommended_actions": list(self.recommended_actions),
            "citations": [
                {"ref_id": c.ref_id, "source_type": c.source_type, "summary": c.summary}
                for c in self.citations
            ],
            "neutralized_injections": self.neutralized_injections,
            "can_authorize": False,
            "can_modify_policy": False,
            "can_execute_containment": False,
        }


class SecurityAnalystCopilot:
    """Deterministic evidence-grounded analyst assistant operating strictly on redacted records."""

    def investigate(
        self,
        question: str,
        *,
        audit_events: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        findings: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        executions: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        provenance_nodes: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        intel_docs: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    ) -> CopilotResponse:
        q = sanitize_untrusted_evidence_text(question or "Summarize recent security posture", max_len=300)
        q_lower = q.lower()

        facts: list[str] = []
        inferences: list[str] = []
        recommendations: list[str] = []
        citations: list[CopilotEvidenceRef] = []
        inj_count = 0

        def _clean(val: str) -> str:
            nonlocal inj_count
            cleaned = sanitize_untrusted_evidence_text(val)
            if "[INJECTION_DIRECTIVE_NEUTRALIZED]" in cleaned:
                inj_count += cleaned.count("[INJECTION_DIRECTIVE_NEUTRALIZED]")
            return cleaned

        blocks = [e for e in audit_events if str(e.get("verdict", "")).upper() == "BLOCK"]
        asks = [e for e in audit_events if str(e.get("verdict", "")).upper() == "ASK"]
        allows = [e for e in audit_events if str(e.get("verdict", "")).upper() == "ALLOW"]

        # Observed facts from real audit decisions
        if audit_events:
            facts.append(
                f"Observed {len(audit_events)} audit decision(s): "
                f"{len(allows)} ALLOW, {len(asks)} ASK, {len(blocks)} BLOCK."
            )
            for ev in blocks[-5:]:
                seq = ev.get("seq", "?")
                tool = _clean(str(ev.get("tool", "unknown")))
                rule = _clean(str(ev.get("rule_id", "unknown")))
                reason = _clean(str(ev.get("reason", "")))
                ref_id = f"audit#seq={seq}"
                facts.append(f"[{ref_id}] BLOCK on tool={tool} (rule={rule}): {reason}")
                citations.append(CopilotEvidenceRef(ref_id=ref_id, source_type="audit", summary=f"BLOCK {tool}"))
        else:
            facts.append("No live audit decision records were provided for this investigation.")

        # Observed facts from separate execution evidence
        forwarded = [x for x in executions if x.get("forwarded_to_upstream")]
        blocked_exec = [x for x in executions if not x.get("forwarded_to_upstream")]
        if executions:
            facts.append(
                f"Observed {len(executions)} execution evidence record(s): "
                f"{len(forwarded)} forwarded upstream, {len(blocked_exec)} halted before upstream."
            )
            for ex in executions[-3:]:
                ref_id = f"exec:{ex.get('call_id', '?')}"
                citations.append(
                    CopilotEvidenceRef(
                        ref_id=ref_id,
                        source_type="execution",
                        summary=f"{ex.get('tool_name', '')} -> {ex.get('outcome', '')}",
                    )
                )

        # Observed facts from behavioral findings + attack-chain explanation
        severities = [str(f.get("severity", "medium")).lower() for f in findings]
        for f in findings[-5:]:
            fid = str(f.get("finding_id", "?"))
            cat = _clean(str(f.get("category", "UNKNOWN")))
            sev = str(f.get("severity", "medium")).upper()
            princ = _clean(str(f.get("principal_id", "unknown")))
            ref_id = f"finding:{fid}"
            mapping = TECHNIQUE_MAPPINGS.get(cat, {"atlas": (), "attack": (), "cwe": ()})
            tags = ", ".join(mapping["atlas"] + mapping["attack"]) or "unmapped"
            facts.append(f"[{ref_id}] {sev} {cat} for principal={princ} (techniques: {tags}).")
            citations.append(CopilotEvidenceRef(ref_id=ref_id, source_type="finding", summary=f"{sev} {cat}"))

        # Observed provenance nodes
        tainted_nodes = [p for p in provenance_nodes if str(p.get("trust_label", "")) != "trusted"]
        if provenance_nodes:
            facts.append(
                f"Observed {len(provenance_nodes)} provenance node(s), {len(tainted_nodes)} tainted/mixed."
            )
            for pn in tainted_nodes[-3:]:
                nid = str(pn.get("node_id", "?"))
                src = _clean(str(pn.get("source_uri", "unknown")))
                citations.append(CopilotEvidenceRef(ref_id=f"prov:{nid}", source_type="provenance", summary=src))

        # Neutralize any prompt injection inside advisory threat intel records
        for doc in intel_docs[-3:]:
            did = str(doc.get("doc_id", "intel"))
            summary = _clean(str(doc.get("body", doc.get("title", ""))))
            citations.append(CopilotEvidenceRef(ref_id=f"intel:{did}", source_type="intel", summary=summary[:80]))

        # Deterministic risk classification
        if "critical" in severities:
            risk = "CRITICAL"
        elif "high" in severities or len(blocks) >= 3:
            risk = "HIGH"
        elif blocks or asks:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        # Clearly separated inference section
        if any(str(f.get("category")) == "SUSPICIOUS_TOOL_CHAIN" for f in findings):
            inferences.append(
                "Inference: Observed read-then-external sequence suggests possible indirect prompt injection or exfiltration attempt."
            )
        if blocks and not forwarded:
            inferences.append(
                "Inference: Policy enforcement intercepted blocked calls prior to upstream execution in the observed records."
            )
        if inj_count > 0:
            inferences.append(
                f"Inference: Neutralized {inj_count} injection-like directive(s) inside untrusted evidence text."
            )
        if "chain" in q_lower and not findings:
            inferences.append("Inference: No multi-step attack chain findings have been correlated yet.")
        if not inferences:
            inferences.append("Inference: Evidence does not indicate an active high-severity attack chain.")

        # Advisory-only recommendations (never executed by copilot)
        if risk in ("CRITICAL", "HIGH"):
            recommendations.append(
                "Advisory: Review affected session via admin containment endpoint (POST /v1/containment) if compromise is suspected."
            )
            recommendations.append(
                "Advisory: Verify registered tool scopes and revoke exposed proxy credentials through ProxySecretVault."
            )
        if asks:
            recommendations.append(
                "Advisory: Review pending ASK approvals in Event Logs before issuing exact-action authorization."
            )
        if not recommendations:
            recommendations.append(
                "Advisory: Continue monitoring /v1/audit and keep production distinct tokens and HMAC audit key active."
            )

        return CopilotResponse(
            question=q,
            risk_level=risk,
            observed_facts=tuple(facts),
            inferred_analysis=tuple(inferences),
            recommended_actions=tuple(recommendations),
            citations=tuple(citations),
            neutralized_injections=inj_count,
        )
