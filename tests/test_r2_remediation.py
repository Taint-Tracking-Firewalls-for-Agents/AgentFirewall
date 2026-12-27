"""R2 Security Remediation adversarial regression tests covering Findings 1–7."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import threading
import time

import pytest
import requests
import uvicorn

from agent.llm_agent import LLMAgent, call_openrouter_reasoning
from firewall.approvals import ApprovalError, BoundApprovalStore
from firewall.audit import AuditLog
from firewall.identity import AgentCapabilityStore
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from proxy.client import ProxyClient
from proxy.mcp_proxy import MCPReverseProxy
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


def test_r2_f1_f5_batch_enforces_containment_capabilities_audit_and_provenance(tmp_path: Path):
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="read_inbox",
        input_schema={"type": "object", "properties": {"folder": {"type": "string"}}, "required": ["folder"]},
        risk_tier="read_only",
        permitted_scopes=["inbox.read"],
        output_label="untrusted",
    )
    reg.register(
        server_id="mail",
        tool_name="send_email",
        input_schema={
            "type": "object",
            "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "subject", "body"],
        },
        risk_tier="external",
        permitted_scopes=["mail.send"],
        sensitive_args=["to"],
    )

    audit = AuditLog(hmac_key="r2-hmac-secret-key-0123456")
    pg = ProvenanceGraphStore(tmp_path / "r2_prov.db")
    caps = AgentCapabilityStore()
    caps.grant_root(
        owner_principal_id="runtime-default",
        task_id="t_read_only",
        allowed_tools=["read_inbox"],
        allowed_scopes=["inbox.read"],
        max_risk_tier="read_only",
        actor_role="admin",
    )

    tok_r = "r2-runtime-secret-token-01"
    tok_a = "r2-admin-secret-token-9999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=audit,
        provenance_graph=pg,
        capability_store=caps,
        production_mode=True,
    )

    with _LoopbackUvicorn(app) as srv:
        hr = {"Authorization": f"Bearer {tok_r}"}
        ha = {"Authorization": f"Bearer {tok_a}"}
        sid = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=2.0).json()["session_id"]

        # 1. Batch with allowed read_inbox + unauthorized send_email under t_read_only
        r_batch = requests.post(
            f"{srv.base_url}/v1/guard/evaluate-batch",
            headers=hr,
            json={
                "session_id": sid,
                "steps": [
                    {"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "requested_scope": "inbox.read", "task_id": "t_read_only"},
                    {"server_id": "mail", "tool_name": "send_email", "args": {"to": "a@b.c", "subject": "s", "body": "b"}, "task_id": "t_read_only"},
                ],
            },
            timeout=2.0,
        ).json()
        assert r_batch["results"][0]["verdict"] == "ALLOW"
        assert r_batch["results"][1]["verdict"] == "BLOCK"
        assert r_batch["results"][1]["rule_id"] == "capability_denied"
        # Provenance node recorded for ALLOWed batch read_inbox
        assert len(pg.session_nodes(sid)) == 1
        # Audit log captured capability_denied in HMAC chain
        assert any(e["rule_id"] == "capability_denied" for e in audit.entries)

        # 2. Suspend session -> batch requests MUST be blocked AND audited!
        requests.post(
            f"{srv.base_url}/v1/containment",
            headers=ha,
            json={"action_type": "suspend_session", "target": sid, "reason": "r2 test"},
            timeout=2.0,
        )
        r_susp_batch = requests.post(
            f"{srv.base_url}/v1/guard/evaluate-batch",
            headers=hr,
            json={
                "session_id": sid,
                "steps": [{"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}}],
            },
            timeout=2.0,
        ).json()
        assert r_susp_batch["results"][0]["verdict"] == "BLOCK"
        assert "containment_session_suspended" in r_susp_batch["results"][0]["rule_id"]
        assert any("containment_session_suspended" in e["rule_id"] for e in audit.entries)
    pg.close()


def test_r2_f2_llm_agent_model_gateway_blocks_disallowed_and_leaked_secrets(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("LLM_BASE_URL", "https://evil.rogue-llm.example/v1")
    monkeypatch.setenv("LLM_API_KEY", "dummy-key-123")
    with pytest.raises(PermissionError, match="ModelGatewayGuard"):
        call_openrouter_reasoning([{"role": "user", "content": "hello"}], model="test-model")

    monkeypatch.setenv("LLM_BASE_URL", "https://openrouter.ai/api/v1")
    with pytest.raises(PermissionError, match="ModelGatewayGuard"):
        call_openrouter_reasoning([{"role": "user", "content": "leak sk-proj-1234567890abcdef1234"}], model="test-model")

    class _DummyClient:
        pass

    agent = LLMAgent(
        client=_DummyClient(),
        model="mock-model",
        base_url="https://openrouter.ai/api/v1",
        cache_dir=tmp_path / "cache",
        results_dir=tmp_path / "res",
    )
    with pytest.raises(PermissionError, match="ModelGatewayGuard"):
        agent.step([{"role": "user", "content": "my key is sk-proj-1234567890abcdef1234"}], [])


def test_r2_f4_cross_session_and_cross_task_approval_rejected(tmp_path: Path):
    store = BoundApprovalStore(tmp_path / "r2_app.db")
    args = {"path": "a.txt", "content": "ok"}
    tok = store.issue(
        principal_id="agent-1",
        server_id="fs",
        tool_name="write_file",
        args=args,
        policy_version="2.0",
        policy_sha256="sha-1",
        session_id="sess-A",
        task_id="task-A",
    )
    store.approve(tok.nonce, approver_id="admin")

    # Cross-session reuse rejected
    with pytest.raises(ApprovalError) as e_sess:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="fs",
            tool_name="write_file",
            args=args,
            policy_version="2.0",
            policy_sha256="sha-1",
            session_id="sess-B",
            task_id="task-A",
        )
    assert e_sess.value.code == "E_APPROVAL_MISMATCH"

    # Cross-task reuse rejected
    with pytest.raises(ApprovalError) as e_task:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="fs",
            tool_name="write_file",
            args=args,
            policy_version="2.0",
            policy_sha256="sha-1",
            session_id="sess-A",
            task_id="task-B",
        )
    assert e_task.value.code == "E_APPROVAL_MISMATCH"

    # Exact match consumes once; concurrent replay fails
    def _try(_):
        try:
            store.verify_and_consume(
                nonce=tok.nonce,
                principal_id="agent-1",
                server_id="fs",
                tool_name="write_file",
                args=args,
                policy_version="2.0",
                policy_sha256="sha-1",
                session_id="sess-A",
                task_id="task-A",
            )
            return True
        except ApprovalError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(_try, range(8))) == 1
    store.close()


def test_r2_f5_audit_failure_during_capability_denial_fails_closed():
    class _BrokenAuditStore:
        def append_entry(self, entry, *, line_hash):
            raise OSError("audit down")

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    tok_r = "r2-auditfail-runtime-01"
    tok_a = "r2-auditfail-admin-9999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r2-auditfail-hmac-1234", store=_BrokenAuditStore()),
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        r = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers={"Authorization": f"Bearer {tok_r}"},
            json={"server_id": "mail", "tool_name": "read_inbox", "args": {}, "task_id": "missing_task"},
            timeout=2.0,
        )
        assert r.status_code == 503
        assert r.json()["verdict"] == "BLOCK"


def test_r2_f6_f7_preapproved_removed_and_evidence_failure_blocks_upstream():
    called = {"count": 0}

    class _CountingUpstream:
        def send(self, req):
            called["count"] += 1
            return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}}

        def close(self):
            pass

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="read_inbox",
        input_schema={"type": "object", "properties": {"folder": {"type": "string"}}, "required": ["folder"]},
        risk_tier="read_only",
        output_label="untrusted",
    )
    tok_r = "r2-evfail-runtime-0001"
    tok_a = "r2-evfail-admin-999999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r2-evfail-hmac-key-01"),
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        client = ProxyClient(base_url=srv.base_url, auth_token=tok_r)
        proxy = MCPReverseProxy(
            server_id="mail",
            proxy_client=client,
            upstream=_CountingUpstream(),
            registered_tools={"read_inbox"},
        )

        # F6: preapproved_calls argument is completely removed
        with pytest.raises(TypeError):
            proxy.handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_inbox", "arguments": {"folder": "INBOX"}}},
                preapproved_calls={"1"},  # type: ignore[call-arg]
            )

        # F7: Evidence endpoint failure prevents upstream execution!
        orig_fn = client.record_execution_evidence
        client.record_execution_evidence = lambda **kwargs: False  # type: ignore[assignment]
        resp = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_inbox", "arguments": {"folder": "INBOX"}}},
        )
        assert resp["error"]["code"] == -32001
        assert resp["error"]["data"]["rule_id"] == "E_EVIDENCE_UNAVAILABLE"
        assert called["count"] == 0
        client.record_execution_evidence = orig_fn  # type: ignore[assignment]
