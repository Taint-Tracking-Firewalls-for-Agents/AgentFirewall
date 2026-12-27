"""P10: Stateful threat correlation, deduplication, baselines, and lifecycle incident response."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import threading
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class CorrelatedIncident:
    incident_id: str
    fingerprint: str
    principal_id: str
    session_id: str | None
    severity: str
    confidence: float
    status: str  # OPEN | INVESTIGATING | CONTAINED | RESOLVED
    summary: str
    indicators: tuple[str, ...]
    timeline: tuple[dict[str, Any], ...]
    recommended_action: str
    evidence_count: int
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "fingerprint": self.fingerprint,
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
            "status": self.status,
            "summary": self.summary,
            "indicators": list(self.indicators),
            "timeline": list(self.timeline),
            "recommended_action": self.recommended_action,
            "evidence_count": self.evidence_count,
            "updated_at": self.updated_at,
            "requires_admin_authorization": True,
        }


def _detect_indicators(events: list[dict[str, Any]]) -> list[str]:
    indicators: list[str] = []
    tools = [str(e.get("tool_name") or "") for e in events]
    verdicts = [str(e.get("verdict") or "").upper() for e in events]
    rules = [str(e.get("rule_id") or "") for e in events]

    blocks = verdicts.count("BLOCK")
    if blocks >= 3:
        indicators.append("repeated_policy_blocks")
    if any(r in ("capability_denied", "lockdown_engaged", "forged_trust_label") for r in rules):
        indicators.append("privilege_escalation_attempt")
    if any(t in ("send_email", "http_post") for t in tools) and "BLOCK" in verdicts:
        indicators.append("potential_exfiltration_chain")
    if any("budget" in r for r in rules):
        indicators.append("execution_budget_exhausted")
    if any("ssrf" in r or "egress" in r for r in rules):
        indicators.append("suspicious_network_egress")
    return indicators


def correlate_incidents_from_events(
    audit_events: list[dict[str, Any]],
) -> list[CorrelatedIncident]:
    """Group related BLOCK/ASK audit events per (principal, session) with dedup & confidence."""
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for ev in audit_events:
        verdict = str(ev.get("verdict", "")).upper()
        if verdict not in ("BLOCK", "ASK"):
            continue
        principal = str(ev.get("principal_id") or "unknown")
        sid = str(ev.get("session_id") or "no-session")
        grouped.setdefault((principal, sid), []).append(ev)

    incidents: list[CorrelatedIncident] = []
    now = _now_iso()
    for (principal, sid), events in grouped.items():
        fp = hashlib.sha256(f"{principal}:{sid}".encode("utf-8")).hexdigest()[:16]
        blocks = sum(1 for e in events if str(e.get("verdict", "")).upper() == "BLOCK")
        indicators = _detect_indicators(events)
        if blocks >= 2 or "privilege_escalation_attempt" in indicators:
            severity, rec, conf = "HIGH", "suspend_session", min(0.95, 0.65 + 0.1 * blocks)
        elif blocks == 1:
            severity, rec, conf = "MEDIUM", "restrict_tool", 0.65
        else:
            severity, rec, conf = "LOW", "review_approvals", 0.45

        timeline = tuple(
            {
                "seq": e.get("seq"),
                "timestamp": e.get("timestamp"),
                "tool_name": e.get("tool_name"),
                "verdict": e.get("verdict"),
                "rule_id": e.get("rule_id"),
            }
            for e in events[-25:]
        )
        incidents.append(CorrelatedIncident(
            incident_id=f"inc-{fp[:8]}",
            fingerprint=fp,
            principal_id=principal,
            session_id=None if sid == "no-session" else sid,
            severity=severity,
            confidence=conf,
            status="OPEN",
            summary=f"{len(events)} security event(s) ({blocks} BLOCK) for {principal}",
            indicators=tuple(indicators),
            timeline=timeline,
            recommended_action=rec,
            evidence_count=len(events),
            updated_at=now,
        ))
    return incidents


_VALID_TRANSITIONS = frozenset({"OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"})


class IncidentManager:
    """Thread-safe deduplicating incident registry with audited lifecycle transitions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._status_overrides: dict[str, str] = {}
        self._history: list[dict[str, str]] = []

    def sync_and_list(self, audit_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        correlated = correlate_incidents_from_events(audit_events)
        with self._lock:
            out: list[dict[str, Any]] = []
            for inc in correlated:
                status = self._status_overrides.get(inc.incident_id, inc.status)
                d = inc.to_dict()
                d["status"] = status
                out.append(d)
            return out

    def update_status(
        self,
        incident_id: str,
        *,
        new_status: str,
        actor_id: str,
        reason: str = "",
    ) -> dict[str, str]:
        norm = new_status.strip().upper()
        if norm not in _VALID_TRANSITIONS:
            raise ValueError(f"Invalid incident status: {new_status!r}")
        rec = {
            "incident_id": incident_id,
            "status": norm,
            "updated_by": actor_id,
            "reason": reason[:200],
            "updated_at": _now_iso(),
        }
        with self._lock:
            self._status_overrides[incident_id] = norm
            self._history.append(rec)
        return rec

    def audit_history(self) -> list[dict[str, str]]:
        with self._lock:
            return list(self._history)
