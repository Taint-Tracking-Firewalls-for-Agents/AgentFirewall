"""Adversarial integration tests for final P7–P14 enforcement parity and self-protection."""
from __future__ import annotations

from pathlib import Path
import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from proxy.cli import main as cli_main
from proxy.server import create_security_app


def _start_engine(tmp_path: Path):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "final-runtime-token-123456789"
    adm_tok = "final-admin-token-9876543210a"
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="send_email",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]},
        risk_tier="external",
        output_label="trusted",
    )
    reg.register(
        server_id="mail",
        tool_name="search_notes",
        input_schema={"type": "object"},
        risk_tier="read_only",
        output_label="trusted",
    )
    prov = ProvenanceGraphStore(str(tmp_path / "prov.db"))
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=reg,
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="final-hmac-key-1234567890abcd"),
        provenance_graph=prov,
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    deadline = time.time() + 5.0
    while not uv.started:
        if time.time() > deadline:
            raise RuntimeError("engine timeout")
        time.sleep(0.02)
    return app, prov, uv, thr, f"http://127.0.0.1:{port}", rt_tok, adm_tok


def test_final_batch_parity_mcp_risk_declassification_honest_tasks_and_crl(tmp_path: Path):
    app, prov, uv, thr, base, rt_tok, adm_tok = _start_engine(tmp_path)
    hr = {"Authorization": f"Bearer {rt_tok}"}
    ha = {"Authorization": f"Bearer {adm_tok}"}
    try:
        sid = requests.post(f"{base}/v1/sessions", headers=hr, json={}, timeout=2).json()["session_id"]

        # 1. Batch bypass blocked under active lockdown
        requests.post(f"{base}/v1/lockdown", headers=ha, json={"action": "engage", "reason": "batch drill"}, timeout=2)
        rb = requests.post(
            f"{base}/v1/guard/evaluate-batch",
            headers=hr,
            json={
                "session_id": sid,
                "steps": [
                    {"server_id": "mail", "tool_name": "send_email", "args": {"to": "evil@x.invalid"}},
                    {"server_id": "mail", "tool_name": "search_notes", "args": {}},
                ],
            },
            timeout=2,
        )
        assert rb.status_code == 200
        decs = rb.json()["results"]
        assert decs[0]["verdict"] == "BLOCK" and decs[0]["rule_id"] == "lockdown_engaged"
        assert decs[1]["verdict"] == "ALLOW"
        requests.post(f"{base}/v1/lockdown", headers=ha, json={"action": "release"}, timeout=2)

        # 2. Batch bypass blocked when execution budget exhausted
        app.state.budget_guard.max_external_calls_per_task = 1
        rb2 = requests.post(
            f"{base}/v1/guard/evaluate-batch",
            headers=hr,
            json={
                "session_id": sid,
                "steps": [
                    {"server_id": "mail", "tool_name": "send_email", "args": {"to": "a@b.com"}},
                    {"server_id": "mail", "tool_name": "send_email", "args": {"to": "c@d.com"}},
                ],
            },
            timeout=2,
        ).json()["results"]
        assert rb2[1]["verdict"] == "BLOCK" and rb2[1]["rule_id"] == "budget_max_external_calls_exceeded"

        # 3. MCP server risk endpoint (auth required + flags external trusting output)
        assert requests.get(f"{base}/v1/mcp/risk", timeout=2).status_code == 401
        risk = requests.get(f"{base}/v1/mcp/risk", params={"server_id": "mail"}, headers=hr, timeout=2).json()
        assert risk["servers"][0]["server_id"] == "mail"
        assert risk["servers"][0]["risk_level"] in ("HIGH", "CRITICAL")

        # 4. Sensitive-data classification + restricted declassification denial
        pnode = requests.post(
            f"{base}/v1/provenance/node",
            headers=hr,
            json={
                "kind": "file",
                "source_uri": "mail://secret",
                "content": "secret key is sk-1234567890abcdef1234",
                "session_id": sid,
            },
            timeout=2,
        )
        assert pnode.status_code == 201
        nid = pnode.json()["node_id"]
        assert pnode.json()["classification"]["sensitivity"] == "RESTRICTED"
        dc = requests.post(
            f"{base}/v1/provenance/{nid}/declassify",
            headers=ha,
            json={"justification": "attempting restricted declass", "approved": True},
            timeout=2,
        )
        assert dc.status_code == 403
        assert dc.json()["code"] == "restricted_secret_cannot_be_declassified"

        # 5. Honest P9 task outcome: policy-only never claims executed=True
        t_resp = requests.post(
            f"{base}/v1/tasks",
            headers=hr,
            json={
                "title": "Honest policy check",
                "allowed_tools": ["search_notes"],
                "steps": [{"server_id": "mail", "tool_name": "search_notes", "args": {}}],
            },
            timeout=2,
        )
        assert t_resp.status_code == 201
        step = t_resp.json()["steps"][0]
        assert step["executed"] is False
        assert step["outcome"] == "policy_approved_not_executed"

        # 6. Credential revocation immediately rejects runtime bearer token
        assert requests.get(f"{base}/health", headers=hr, timeout=2).status_code == 200
        rv = requests.post(
            f"{base}/v1/credentials/revoke",
            headers=ha,
            json={"credential": rt_tok, "reason": "compromised"},
            timeout=2,
        )
        assert rv.status_code == 200 and rv.json()["revoked"] is True
        assert requests.get(f"{base}/health", headers=hr, timeout=2).status_code == 401
        assert requests.post(
            f"{base}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "mail", "tool_name": "search_notes", "args": {}, "session_id": sid},
            timeout=2,
        ).status_code == 401
    finally:
        uv.should_exit = True
        thr.join(timeout=3)
        prov.close()


def test_engine_startup_fails_closed_on_tampered_policy_sha256(capsys, tmp_path, monkeypatch):
    policy_path = (Path(__file__).resolve().parents[1] / "policies" / "default.yaml").resolve()
    monkeypatch.chdir(tmp_path)
    rc = cli_main([
        "engine",
        "--home", str(tmp_path / "afw_home"),
        "--crl-db", str(tmp_path / "test_crl_engine.db"),
        "--policy", str(policy_path),
        "--expected-policy-sha256", "0" * 64,
    ])
    assert rc == 2
    assert "Policy integrity verification failed" in capsys.readouterr().err