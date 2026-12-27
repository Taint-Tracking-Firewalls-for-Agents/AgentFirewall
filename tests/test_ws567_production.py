"""Integration & adversarial tests for WS5 (Persistence/Coverage), WS6 (SIEM/AgBOM/Compliance), WS7 (Deploy/CLI)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import threading
import time

import pytest
import requests
import uvicorn
import yaml

from firewall.audit import AuditLog
from firewall.coverage import assess_protection_coverage
from firewall.governance import (
    build_compliance_report,
    export_otlp_json,
    export_stix_bundle,
    generate_agbom,
)
from firewall.intel import AdvisoryKnowledgeIndex
from firewall.labels import Decision, ToolCall, Verdict
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from firewall.storage import PolicyVersionStore, SQLiteAuditStore
from proxy.cli import main as cli_main, validate_startup_config
from proxy.server import create_security_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LoopbackUvicorn:
    def __init__(self, app):
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self):
        self._thread.start()
        deadline = time.time() + 5.0
        while not self._server.started:
            if time.time() > deadline:
                raise RuntimeError("Uvicorn server timeout")
            time.sleep(0.02)
        return self

    def stop(self):
        self._server.should_exit = True
        self._thread.join(timeout=3.0)

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()


def test_ws5_ops_persistence_restart_containment_and_provenance_api(tmp_path: Path):
    ops_db = tmp_path / "ops.db"
    prov_db = tmp_path / "prov.db"
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="read_inbox",
        input_schema={"type": "object", "properties": {"folder": {"type": "string"}}, "required": ["folder"]},
        risk_tier="read_only",
        output_label="untrusted",
    )
    tok_r = "ws5-runtime-secret-token-1"
    tok_a = "ws5-admin-secret-token-999"

    # First engine boot: allow read_inbox (writes provenance node), suspend session, record execution
    ops1 = OpsStateStore(ops_db)
    prov1 = ProvenanceGraphStore(prov_db)
    app1 = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="ws5-hmac-secret-key-9999"),
        ops_store=ops1,
        provenance_graph=prov1,
        production_mode=True,
    )
    with _LoopbackUvicorn(app1) as srv:
        h_r = {"Authorization": f"Bearer {tok_r}"}
        h_a = {"Authorization": f"Bearer {tok_a}"}
        sid = requests.post(f"{srv.base_url}/v1/sessions", headers=h_r, json={}, timeout=2.0).json()["session_id"]

        requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=h_r,
            json={"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "session_id": sid},
            timeout=2.0,
        )
        requests.post(
            f"{srv.base_url}/v1/evidence/execution",
            headers=h_r,
            json={
                "call_id": "c1",
                "server_id": "mail",
                "tool_name": "read_inbox",
                "verdict": "ALLOW",
                "forwarded_to_upstream": True,
                "outcome": "executed",
            },
            timeout=2.0,
        )
        requests.post(
            f"{srv.base_url}/v1/containment",
            headers=h_a,
            json={"action_type": "suspend_session", "target": sid, "reason": "persist test", "ttl_seconds": 300},
            timeout=2.0,
        )

        # Provenance endpoint requires admin and verifies integrity
        assert requests.get(f"{srv.base_url}/v1/provenance/{sid}", headers=h_r, timeout=2.0).status_code == 403
        p_resp = requests.get(f"{srv.base_url}/v1/provenance/{sid}", headers=h_a, timeout=2.0).json()
        assert p_resp["enabled"] is True
        assert p_resp["verified"] is True
        assert len(p_resp["nodes"]) == 1

        # WS6 endpoints return real structured data (admin-only)
        assert requests.get(f"{srv.base_url}/v1/agbom", headers=h_r, timeout=2.0).status_code == 403
        agbom = requests.get(f"{srv.base_url}/v1/agbom", headers=h_a, timeout=2.0).json()
        assert agbom["bomFormat"] == "AgentFirewall-AgBOM"
        assert agbom["can_authorize"] is False
        assert len(agbom["mcp_tools"]) == 1

        comp = requests.get(f"{srv.base_url}/v1/compliance", headers=h_a, timeout=2.0).json()
        assert comp["can_authorize"] is False
        assert any(c["control_id"] == "LLM01" and c["status"] == "VERIFIED" for c in comp["controls"])

        otlp = requests.get(f"{srv.base_url}/v1/export/otlp", headers=h_a, timeout=2.0).json()
        assert "resourceLogs" in otlp

        stix = requests.get(f"{srv.base_url}/v1/export/stix", headers=h_a, timeout=2.0).json()
        assert stix["type"] == "bundle"

    ops1.close()
    prov1.close()

    # Restart engine from persisted SQLite stores -> containment and execution evidence SURVIVE!
    ops2 = OpsStateStore(ops_db)
    prov2 = ProvenanceGraphStore(prov_db)
    app2 = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="ws5-hmac-secret-key-9999"),
        ops_store=ops2,
        provenance_graph=prov2,
        production_mode=True,
    )
    with _LoopbackUvicorn(app2) as srv2:
        h_r = {"Authorization": f"Bearer {tok_r}"}
        h_a = {"Authorization": f"Bearer {tok_a}"}
        blocked = requests.post(
            f"{srv2.base_url}/v1/guard/evaluate",
            headers=h_r,
            json={"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "session_id": sid},
            timeout=2.0,
        ).json()
        assert blocked["verdict"] == "BLOCK"
        assert "containment_session_suspended" in blocked["rule_id"]

        aud = requests.get(f"{srv2.base_url}/v1/audit", headers=h_a, timeout=2.0).json()
        assert len(aud["executions"]) == 1
    ops2.close()
    prov2.close()


def test_ws5_coverage_drift_and_cli_workflows(tmp_path: Path, capsys, monkeypatch):
    # Coverage states & drift detection
    assert assess_protection_coverage(engine_configured=False, engine_healthy=False).status == "UNVERIFIED"
    assert assess_protection_coverage(engine_configured=True, engine_healthy=False).status == "UNPROTECTED"
    c_drift = assess_protection_coverage(
        engine_configured=True,
        engine_healthy=True,
        authoritative_sessions=True,
        hmac_audit_enabled=True,
        baseline_policy_sha256="aaa",
        current_policy_sha256="bbb",
    )
    assert c_drift.status == "PARTIALLY PROTECTED"
    assert c_drift.drift_detected is True

    c_full = assess_protection_coverage(
        engine_configured=True,
        engine_healthy=True,
        authoritative_sessions=True,
        hmac_audit_enabled=True,
        registered_tools=2,
        discovered_mcp_configs=1,
    )
    assert c_full.status == "PROTECTED"

    # CLI dry-run, audit-inspect, policy-rollback
    assert cli_main(["dry-run", "--policy", "policies/default.yaml"]) == 0
    out_dry = json.loads(capsys.readouterr().out)
    assert out_dry["ok"] is True

    db_file = tmp_path / "cli_audit.db"
    st = SQLiteAuditStore(db_file)
    aud = AuditLog(hmac_key="cli-test-hmac-key-01", store=st)
    aud.record(Decision(Verdict.BLOCK, "denied", "r", [], ToolCall("c1", "send_email", {"to": "x@y.z"})))
    pstore = PolicyVersionStore(st)
    p1 = Policy.from_yaml("policies/default.yaml")
    p2 = Policy({"version": "2.1", "default": "block", "tools": dict(p1.tools)})
    pstore.record_revision(p1, updated_by="admin")
    pstore.record_revision(p2, updated_by="admin")
    st.close()

    assert cli_main(["audit-inspect", "--db", str(db_file), "--limit", "5"]) == 0
    out_insp = json.loads(capsys.readouterr().out)
    assert out_insp["count"] == 1

    assert cli_main(["policy-rollback", "--db", str(db_file), "--sha256", p1.policy_sha256]) == 0
    out_rb = json.loads(capsys.readouterr().out)
    assert out_rb["policy_sha256"] == p1.policy_sha256

    # WS7 config-check rejects identical tokens and never echoes secrets
    monkeypatch.setenv("AGENTFIREWALL_TOKEN", "identical-secret-token-1234")
    monkeypatch.setenv("AGENTFIREWALL_ADMIN_TOKEN", "identical-secret-token-1234")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "valid-hmac-secret-key-5678")
    issues = validate_startup_config()
    assert any("distinct" in i for i in issues)
    assert "identical-secret-token-1234" not in str(issues)

    monkeypatch.setenv("AGENTFIREWALL_ADMIN_TOKEN", "different-admin-token-9999")
    assert validate_startup_config() == []


def test_ws6_exporters_privacy_and_ws7_compose_hardening():
    otlp = export_otlp_json(
        [{"verdict": "BLOCK", "tool": "send_email", "rule_id": "send_email:block", "policy_sha256": "abc"}],
        [{"finding_id": "f1", "category": "SUSPICIOUS_TOOL_CHAIN", "severity": "critical", "principal_id": "a1"}],
    )
    assert "sk-" not in json.dumps(otlp)

    stix = export_stix_bundle(
        [{"finding_id": "f1", "category": "SUSPICIOUS_TOOL_CHAIN", "severity": "critical", "description": "chain"}]
    )
    assert stix["type"] == "bundle"
    assert stix["objects"][0]["spec_version"] == "2.1"

    idx = AdvisoryKnowledgeIndex()
    idx.ingest(
        doc_id="nvd:CVE-2026-5555",
        title="mail read_inbox vuln",
        body="advisory",
        source_uri="https://nvd.nist.gov",
        authoritative_source=True,
        tags=["mail", "read_inbox"],
        cve_ids=("CVE-2026-5555",),
    )
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="read_inbox",
        input_schema={"type": "object", "properties": {}},
        risk_tier="read_only",
    )
    agbom = generate_agbom(policy=Policy.from_yaml("policies/default.yaml"), registry=reg, intel_index=idx)
    assert "CVE-2026-5555" in agbom["advisory_cves"]
    assert agbom["can_authorize"] is False

    # Validate WS7 docker-compose hardening flags & zero hardcoded secrets
    compose = yaml.safe_load(Path("deploy/docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["agentfirewall-engine"]
    assert svc["read_only"] is True
    assert "ALL" in svc["cap_drop"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert svc["user"] == "65534:65534"
    assert "${AGENTFIREWALL_TOKEN}" == svc["environment"]["AGENTFIREWALL_TOKEN"]
