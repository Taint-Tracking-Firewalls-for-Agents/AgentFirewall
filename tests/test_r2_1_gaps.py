"""Adversarial regression tests for the 4 remaining R2 security gaps."""
from __future__ import annotations

from pathlib import Path
import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.identity import AgentCapabilityStore
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.client import ProxyClient
from proxy.mcp_proxy import MCPReverseProxy
from proxy.server import ServerSessionStore, create_security_app
from proxy.telemetry import fetch_engine_telemetry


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


def test_r2_1_batch_denial_findings_persisted_and_partial_failure_rolled_back(tmp_path: Path):
    fail_flag = {"fail": False}

    class _SwitchFailStore:
        def append_entry(self, entry, *, line_hash):
            if fail_flag["fail"]:
                raise OSError("audit write failed mid-batch")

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

    ops = OpsStateStore(tmp_path / "ops_r21.db")
    sessions = ServerSessionStore(db_path=tmp_path / "sess_r21.db")
    caps = AgentCapabilityStore()
    caps.grant_root(
        owner_principal_id="runtime-default",
        task_id="t_empty",
        allowed_tools=["read_inbox"],
        allowed_scopes=["inbox.read"],
        max_risk_tier="read_only",
        actor_role="admin",
    )
    tok_r = "r21-runtime-secret-token-1"
    tok_a = "r21-admin-secret-token-999"

    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r21-hmac-secret-key-01", store=_SwitchFailStore()),
        ops_store=ops,
        session_store=sessions,
        capability_store=caps,
        production_mode=True,
    )

    with _LoopbackUvicorn(app) as srv:
        hr = {"Authorization": f"Bearer {tok_r}"}
        sid = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=2.0).json()["session_id"]

        # Capability denial inside batch MUST persist finding into OpsStateStore
        r_den = requests.post(
            f"{srv.base_url}/v1/guard/evaluate-batch",
            headers=hr,
            json={
                "session_id": sid,
                "steps": [{"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "task_id": "missing"}],
            },
            timeout=2.0,
        )
        assert r_den.json()["results"][0]["rule_id"] == "capability_denied"
        persisted = ops.list_findings()
        assert any(f["category"] == "PRIVILEGE_ESCALATION_ATTEMPT" for f in persisted)

        # Partial batch failure: audit fails -> 503 AND session taint state stays rolled back (clean)!
        fail_flag["fail"] = True
        r_fail = requests.post(
            f"{srv.base_url}/v1/guard/evaluate-batch",
            headers=hr,
            json={
                "session_id": sid,
                "steps": [
                    {"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}},
                ],
            },
            timeout=2.0,
        )
        assert r_fail.status_code == 503
        s_after = requests.get(f"{srv.base_url}/v1/sessions/{sid}", headers=hr, timeout=2.0).json()
        assert s_after["is_tainted"] is False
        assert s_after["version"] == 1
    ops.close()
    sessions.close()


def test_r2_1_prod_approvals_require_session_task_and_individual_operator():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    tok_r = "r21-app-runtime-token-01"
    tok_a = "r21-app-admin-token-9999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r21-app-hmac-key-1234"),
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        ha = {"Authorization": f"Bearer {tok_a}"}

        # Unbound approval (missing session_id / task_id) rejected in production_mode
        r_unbound = requests.post(
            f"{srv.base_url}/v1/approvals/issue",
            headers=ha,
            json={"principal_id": "runtime-default", "server_id": "fs", "tool_name": "write_file", "args": {"path": "a"}},
            timeout=2.0,
        )
        assert r_unbound.status_code == 400
        assert r_unbound.json()["code"] == "E_APPROVAL_BINDING_REQUIRED"

        # Properly bound approval succeeds
        r_ok = requests.post(
            f"{srv.base_url}/v1/approvals/issue",
            headers=ha,
            json={
                "principal_id": "runtime-default",
                "server_id": "fs",
                "tool_name": "write_file",
                "args": {"path": "a"},
                "session_id": "s1",
                "task_id": "t1",
            },
            timeout=2.0,
        )
        assert r_ok.status_code == 201
        nonce = r_ok.json()["nonce"]

        # Calling approve with caller-supplied operator_id (NO operator_token) MUST fail with 401
        r_no_tok = requests.post(
            f"{srv.base_url}/v1/approvals/{nonce}/approve",
            headers=ha,
            json={"operator_id": "bob@secops"},
            timeout=2.0,
        )
        assert r_no_tok.status_code == 401
        assert r_no_tok.json()["code"] == "E_OPERATOR_TOKEN_REQUIRED"

        # Valid server-issued operator_token succeeds with attributed approver_id
        login = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "bob@secops"},
            timeout=2.0,
        )
        assert login.status_code == 201
        op_tok = login.json()["operator_token"]
        r_ind = requests.post(
            f"{srv.base_url}/v1/approvals/{nonce}/approve",
            headers=ha,
            json={"operator_token": op_tok},
            timeout=2.0,
        )
        assert r_ind.status_code == 200
        assert r_ind.json()["approver_id"] == "bob@secops"


def test_r2_1_post_execution_evidence_failure_surfaces_unresolved():
    class _OkUpstream:
        def send(self, req):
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
    tok_r = "r21-ev-runtime-token-01"
    tok_a = "r21-ev-admin-token-9999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r21-ev-hmac-key-1234"),
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        client = ProxyClient(base_url=srv.base_url, auth_token=tok_r)
        proxy = MCPReverseProxy(
            server_id="mail",
            proxy_client=client,
            upstream=_OkUpstream(),
            registered_tools={"read_inbox"},
        )
        real_rec = client.record_execution_evidence
        # Let pre-dispatch pending_execution succeed, fail terminal executed write!
        client.record_execution_evidence = lambda **kw: (
            real_rec(**kw) if kw.get("outcome") == "pending_execution" else False
        )  # type: ignore[assignment]

        resp = proxy.handle_message(
            {"jsonrpc": "2.0", "id": "u1", "method": "tools/call", "params": {"name": "read_inbox", "arguments": {"folder": "INBOX"}}},
        )
        assert resp["error"]["code"] == -32004
        assert resp["error"]["data"]["outcome"] == "unresolved_evidence"

        # Telemetry surfaces unresolved pending_execution record cleanly
        snap = fetch_engine_telemetry(srv.base_url, admin_token=tok_a)
        assert len(snap.unresolved_executions) == 1
        assert snap.unresolved_executions[0]["call_id"] == "u1"
