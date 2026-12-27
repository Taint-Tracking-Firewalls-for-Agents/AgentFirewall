"""Tests for event-driven threat intelligence pipeline & real execution-path integration."""
from __future__ import annotations

import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.intel_kb import PersistentKnowledgeBase
from firewall.intel_pipeline import (
    EventDrivenIntelPipeline,
    extract_indicators,
    select_relevant_sources,
)
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app


def test_indicator_extraction_and_selective_source_selection():
    ind = extract_indicators(
        "dependency_use",
        {"package_name": "mcp-mail", "package_version": "1.2.0", "ecosystem": "pypi", "url": "https://evil.example/a"},
    )
    assert ind.package_name == "mcp-mail"
    assert ind.domains == ("evil.example",)
    srcs = select_relevant_sources(ind)
    assert "osv" in srcs and "nvd" in srcs and "cwe" in srcs

    ind_beh = extract_indicators("behavior_alert", {"tool_name": "send_email", "indicators": ["potential_exfiltration_chain"]})
    srcs_beh = select_relevant_sources(ind_beh)
    assert "owasp_genai" in srcs_beh and "mitre_atlas" in srcs_beh
    assert "osv" not in srcs_beh


def test_pipeline_cache_hit_offline_unknown_and_opt_in_external_failure():
    kb = PersistentKnowledgeBase(":memory:")
    try:
        # Offline default: missing local evidence returns UNKNOWN cleanly
        pipe = EventDrivenIntelPipeline(kb, enable_external_lookup=False)
        r1 = pipe.assess_event("behavior_alert", {"tool_name": "send_email", "tags": ["injection"]})
        assert r1.status == "UNKNOWN"
        assert r1.external_lookup_attempted is False
        assert r1.advisory_only is True and r1.can_authorize is False
        assert "no_finding_does_not_prove_safety" in r1.safety_note

        # Second identical event hits cache
        r2 = pipe.assess_event("behavior_alert", {"tool_name": "send_email", "tags": ["injection"]})
        assert r2.cache_hit is True

        # Opt-in external lookup failure fails safely without raising or granting permissions
        def _boom(_feed: str, _url: str):
            raise RuntimeError("network down")

        pipe_ext = EventDrivenIntelPipeline(kb, enable_external_lookup=True, external_fetcher=_boom)
        r3 = pipe_ext.assess_event("dependency_use", {"package_name": "bad-pkg", "package_version": "0.1.0"})
        assert r3.status == "UNKNOWN"
        assert r3.external_lookup_attempted is True
        assert r3.lookup_error is not None
        assert r3.can_authorize is False
    finally:
        kb.close()


def test_event_driven_intel_wired_into_register_and_mcp_risk():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "edti-runtime-token-1234567890"
    adm_tok = "edti-admin-token-9876543210ab"
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="edti-hmac-key-1234567890abcdef"),
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    while not uv.started:
        time.sleep(0.02)
    base = f"http://127.0.0.1:{port}"
    hr = {"Authorization": f"Bearer {rt_tok}"}
    ha = {"Authorization": f"Bearer {adm_tok}"}
    try:
        # Seed OWASP GenAI advisory mentioning send_email / exfiltration
        requests.post(
            f"{base}/v1/intel/refresh",
            headers=ha,
            json={
                "source": "owasp_genai",
                "records": [{"id": "LLM01", "title": "Exfiltration via send_email", "description": "Prompt injection triggers send_email.", "tags": ["exfiltration"]}],
            },
            timeout=2,
        )

        # Registering tool triggers inline event-driven assessment
        reg = requests.post(
            f"{base}/v1/tools/register",
            headers=ha,
            json={
                "server_id": "mail",
                "tool_name": "send_email",
                "input_schema": {"type": "object"},
                "risk_tier": "external",
                "output_label": "trusted",
            },
            timeout=2,
        )
        assert reg.status_code == 200
        ia = reg.json()["intel_assessment"]
        assert ia["status"] == "ASSESSED"
        assert ia["advisory_only"] is True and ia["can_authorize"] is False
        assert len(ia["matched_advisories"]) >= 1

        # GET /v1/mcp/risk also includes inline intel_assessment
        risk = requests.get(f"{base}/v1/mcp/risk", params={"server_id": "mail"}, headers=hr, timeout=2).json()
        assert "intel_assessment" in risk["servers"][0]
    finally:
        uv.should_exit = True
        thr.join(timeout=3)


def test_phase1_task_resume_and_egress_intel_integration(tmp_path):
    from firewall.intel_kb import PersistentKnowledgeBase
    from firewall.intel_pipeline import EventDrivenIntelPipeline
    from proxy.egress import EgressGuard

    kb = PersistentKnowledgeBase(db_path=str(tmp_path / "intel_p1.db"))
    try:
        pipeline = EventDrivenIntelPipeline(kb, enable_external_lookup=False)
        eg = EgressGuard(allowed_hosts=frozenset({"example.com"}), intel_pipeline=pipeline)
        dec = eg.check_request("https://example.com/data", principal_id="agent-1")
        assert dec.allowed is True
        assert dec.intel_assessment is not None
        assert dec.intel_assessment["advisory_only"] is True
        assert dec.intel_assessment["can_authorize"] is False
    finally:
        kb.close()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "p1-runtime-token-1234567890"
    adm_tok = "p1-admin-token-9876543210ab"
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="p1-hmac-key-1234567890abcdef"),
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    while not uv.started:
        time.sleep(0.02)
    base = f"http://127.0.0.1:{port}"
    hr = {"Authorization": f"Bearer {rt_tok}"}
    ha = {"Authorization": f"Bearer {adm_tok}"}
    try:
        reg = requests.post(
            f"{base}/v1/tools/register",
            headers=ha,
            json={
                "server_id": "mail",
                "tool_name": "send_email",
                "input_schema": {"type": "object", "properties": {"to": {"type": "string"}}},
                "risk_tier": "external",
                "output_label": "trusted",
            },
            timeout=2,
        )
        assert reg.status_code == 200

        task_res = requests.post(
            f"{base}/v1/tasks",
            headers=hr,
            json={
                "title": "Send email with intel gate",
                "allowed_tools": ["send_email"],
                "require_intel_before_exec": True,
                "steps": [{"step_id": "s1", "server_id": "mail", "tool_name": "send_email", "args": {"to": "a@example.com"}}],
            },
            timeout=2,
        )
        assert task_res.status_code == 201
        t = task_res.json()
        assert t["status"] == "WAITING_APPROVAL"
        assert len(t["intel_assessments"]) >= 1
        assert t["intel_assessments"][0]["status"] == "UNKNOWN"
        assert t["intel_assessments"][0]["advisory_only"] is True
        assert "source_citations" in t["intel_assessments"][0]

        # Lockdown must block resume BEFORE consuming approval nonce.
        ld_on = requests.post(
            f"{base}/v1/lockdown",
            headers=ha,
            json={"action": "engage", "reason": "phase1-test"},
            timeout=2,
        )
        assert ld_on.status_code == 200
        locked = requests.post(
            f"{base}/v1/tasks/{t['task_id']}/resume",
            headers=hr,
            json={"approval_nonce": t["pending_approval_nonce"]},
            timeout=2,
        )
        assert locked.status_code == 403
        assert locked.json()["code"] == "lockdown_engaged"
        ld_off = requests.post(
            f"{base}/v1/lockdown",
            headers=ha,
            json={"action": "release"},
            timeout=2,
        )
        assert ld_off.status_code == 200

        # Unapproved nonce must be rejected (409) even after lockdown release.
        unapproved = requests.post(
            f"{base}/v1/tasks/{t['task_id']}/resume",
            headers=hr,
            json={"approval_nonce": t["pending_approval_nonce"]},
            timeout=2,
        )
        assert unapproved.status_code == 409

        # Authenticated operator approves the exact bound nonce.
        op_tok = requests.post(
            f"{base}/v1/operators/login",
            headers=ha,
            json={"operator_id": "mohan.p1"},
            timeout=2,
        ).json()["operator_token"]
        appr = requests.post(
            f"{base}/v1/approvals/{t['pending_approval_nonce']}/approve",
            headers=ha,
            json={"operator_token": op_tok},
            timeout=2,
        )
        assert appr.status_code == 200

        # After operator approval, resume works and records fresh resume intel.
        resumed = requests.post(
            f"{base}/v1/tasks/{t['task_id']}/resume",
            headers=hr,
            json={"approval_nonce": t["pending_approval_nonce"]},
            timeout=2,
        )
        assert resumed.status_code == 200
        rt = resumed.json()
        assert rt["status"] == "COMPLETED"
        assert any(a["event_type"] == "task_tool_resume" for a in rt["intel_assessments"])

        eg_resp = requests.get(f"{base}/v1/egress", headers=ha, timeout=2)
        assert eg_resp.status_code == 200
        assert "intel_by_destination" in eg_resp.json()
    finally:
        uv.should_exit = True
        thr.join(timeout=3)
