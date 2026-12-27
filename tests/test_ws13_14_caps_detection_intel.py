"""Tests for persistent AgentCapabilityStore, WS13 detection/response, and WS14 CISA KEV intel."""
from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from firewall.detection import BehaviorDetector, ContainmentController
from firewall.identity import AgentCapabilityStore
from firewall.intel import (
    AdvisoryKnowledgeIndex,
    TECHNIQUE_MAPPINGS,
    correlate_finding_with_intel,
    ingest_cisa_kev_payload,
)
from firewall.labels import Label


def test_capability_store_persistence_revocation_and_tamper_fail_closed(tmp_path: Path):
    db = tmp_path / "caps.db"
    st1 = AgentCapabilityStore(db_path=db)
    st1.grant_root(
        owner_principal_id="agent-a",
        task_id="task_root",
        allowed_tools=["read_inbox", "send_email"],
        allowed_scopes=["inbox.read", "mail.send"],
        max_risk_tier="external",
        ttl_seconds=300,
        actor_role="admin",
    )
    st1.delegate(
        caller_principal_id="agent-a",
        caller_role="runtime",
        parent_task_id="task_root",
        child_principal_id="agent-b",
        child_task_id="task_child",
        allowed_tools=["read_inbox"],
        allowed_scopes=["inbox.read"],
        max_risk_tier="read_only",
    )
    st1.close()

    # Restart preserves ownership and attenuated delegation
    st2 = AgentCapabilityStore(db_path=db)
    assert st2.authorize(principal_id="agent-b", task_id="task_child", tool_name="read_inbox", scope="inbox.read", risk_tier="read_only")[0] is True
    assert st2.authorize(principal_id="agent-b", task_id="task_child", tool_name="send_email")[0] is False
    assert st2.authorize(principal_id="agent-b", task_id="task_root", tool_name="read_inbox")[0] is False

    # Admin revokes persistently; runtime cannot revoke
    with pytest.raises(PermissionError):
        st2.revoke("task_child", actor_role="runtime")
    assert st2.revoke("task_child", actor_role="admin", reason="compromised") is True
    st2.close()

    st3 = AgentCapabilityStore(db_path=db)
    ok, reason = st3.authorize(principal_id="agent-b", task_id="task_child", tool_name="read_inbox", scope="inbox.read")
    assert ok is False
    assert "capability_revoked" in reason
    st3.close()

    # Tampering directly with SQLite row fails closed on restart
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE agent_capabilities SET payload_json = replace(payload_json, '\"revoked\":true', '\"revoked\":false')")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="integrity check failed"):
        AgentCapabilityStore(db_path=db)


def test_ws13_privilege_escalation_warmup_and_alert_flood_cap():
    det = BehaviorDetector(min_baseline_calls=2, max_findings_per_category=3)

    # First 2 calls are warmup; unseen tool does not fire false-positive NEW_TOOL_AFTER_TAINT
    f1 = det.observe_event(principal_id="a1", session_id="s1", call_id="c1", tool_name="read_file", verdict="ALLOW", is_tainted=True)
    f2 = det.observe_event(principal_id="a1", session_id="s1", call_id="c2", tool_name="read_inbox", verdict="ALLOW", is_tainted=True)
    assert not any(f.category == "NEW_TOOL_AFTER_TAINT" for f in f1 + f2)

    # Alert flooding privilege escalation attempts is capped at max_findings_per_category=3
    for i in range(10):
        det.observe_event(
            principal_id="a1",
            session_id="s1",
            call_id=f"esc_{i}",
            tool_name="send_email",
            verdict="BLOCK",
            rule_id="capability_denied",
            is_tainted=True,
        )
    esc_findings = [f for f in det.findings if f.category == "PRIVILEGE_ESCALATION_ATTEMPT"]
    assert len(esc_findings) == 3

    # Unauthorized containment release rejected
    ctrl = ContainmentController()
    ctrl.suspend_session("s1", authorized_by="admin", role="admin", reason="incident")
    with pytest.raises(PermissionError):
        ctrl.release_session("s1", authorized_by="agent", role="runtime", reason="self-release")
    assert ctrl.check_containment(principal_id="a1", session_id="s1")[0] is True


def test_ws14_cisa_kev_malformed_handling_and_owasp_correlation():
    idx = AdvisoryKnowledgeIndex()
    # Malformed payloads safely return []
    assert ingest_cisa_kev_payload(idx, "not-a-dict") == []  # type: ignore[arg-type]
    assert ingest_cisa_kev_payload(idx, {"vulnerabilities": [{"cveID": "BAD"}]}) == []

    docs = ingest_cisa_kev_payload(
        idx,
        {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-7777",
                    "vendorProject": "Acme",
                    "product": "MCPServer",
                    "shortDescription": "PRIVILEGE_ESCALATION_ATTEMPT exploit in Acme MCPServer",
                }
            ]
        },
    )
    assert len(docs) == 1
    assert docs[0].provenance_label == Label.UNTRUSTED
    assert docs[0].authoritative_source is True

    assert "LLM06" in TECHNIQUE_MAPPINGS["PRIVILEGE_ESCALATION_ATTEMPT"]["owasp"]

    class _FakeFinding:
        finding_id = "fnd_kev"
        category = "PRIVILEGE_ESCALATION_ATTEMPT"
        severity = "critical"
        principal_id = "a1"
        session_id = "s1"
        description = "CVE-2026-7777"
        recommended_action = "restrict_tool"
        taint_roots = ()

    corr = correlate_finding_with_intel(_FakeFinding(), idx)
    assert "CVE-2026-7777" in corr.related_cves
    assert corr.can_authorize is False
