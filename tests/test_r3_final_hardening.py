"""R3 final hardening regression tests: server-side operator session expiry/logout and durable unresolved reconciliation."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.egress import ModelGatewayGuard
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


def test_r3_server_side_operator_session_expiry_and_logout():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    tok_r = "r3-runtime-secret-token-01"
    tok_a = "r3-admin-secret-token-9999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r3-hmac-secret-key-0123"),
        production_mode=True,
    )

    with _LoopbackUvicorn(app) as srv:
        ha = {"Authorization": f"Bearer {tok_a}"}
        hr = {"Authorization": f"Bearer {tok_r}"}

        # Runtime cannot mint operator sessions
        assert requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=hr,
            json={"operator_id": "alice@secops"},
            timeout=2.0,
        ).status_code == 403

        # Generic 'admin' rejected
        assert requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "admin"},
            timeout=2.0,
        ).status_code == 400

        # Valid login issues server-tracked operator token
        login = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "alice@secops"},
            timeout=2.0,
        )
        assert login.status_code == 201
        op_tok = login.json()["operator_token"]

        # Issue bound approval
        nonce = requests.post(
            f"{srv.base_url}/v1/approvals/issue",
            headers=ha,
            json={
                "principal_id": "runtime-default",
                "server_id": "fs",
                "tool_name": "write_file",
                "args": {"path": "x"},
                "session_id": "s1",
                "task_id": "t1",
            },
            timeout=2.0,
        ).json()["nonce"]

        # Logout revokes operator token server-side -> approval rejected with 401
        requests.post(
            f"{srv.base_url}/v1/operators/logout",
            headers=ha,
            json={"operator_token": op_tok},
            timeout=2.0,
        )
        r_after_logout = requests.post(
            f"{srv.base_url}/v1/approvals/{nonce}/approve",
            headers=ha,
            json={"operator_token": op_tok},
            timeout=2.0,
        )
        assert r_after_logout.status_code == 401
        assert r_after_logout.json()["code"] == "E_OPERATOR_SESSION_EXPIRED"

        # Missing & forged operator_token rejected on BOTH approve and revoke
        assert requests.post(f"{srv.base_url}/v1/approvals/{nonce}/approve", headers=ha, json={}, timeout=2.0).status_code == 401
        assert requests.post(f"{srv.base_url}/v1/approvals/{nonce}/approve", headers=ha, json={"operator_token": "forged"}, timeout=2.0).status_code == 401
        assert requests.post(f"{srv.base_url}/v1/approvals/{nonce}/revoke", headers=ha, json={"operator_id": "alice@secops"}, timeout=2.0).status_code == 401


def test_r3_operator_session_capacity_and_expiry_cleanup():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    tok_r = "r3cap-runtime-token-0001"
    tok_a = "r3cap-admin-token-999999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="r3cap-hmac-key-012345"),
        max_operator_sessions=2,
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        ha = {"Authorization": f"Bearer {tok_a}"}
        # Two active sessions fill capacity
        l1 = requests.post(f"{srv.base_url}/v1/operators/login", headers=ha, json={"operator_id": "op1", "ttl_seconds": 1}, timeout=2.0)
        l2 = requests.post(f"{srv.base_url}/v1/operators/login", headers=ha, json={"operator_id": "op2", "ttl_seconds": 60}, timeout=2.0)
        assert l1.status_code == 201 and l2.status_code == 201
        # 3rd login blocked with 429 without evicting active sessions
        l3 = requests.post(f"{srv.base_url}/v1/operators/login", headers=ha, json={"operator_id": "op3"}, timeout=2.0)
        assert l3.status_code == 429
        assert l3.json()["code"] == "E_OPERATOR_SESSION_LIMIT"
        # After op1 expires, expired entry is pruned and op3 succeeds while op2 stays active
        time.sleep(1.15)
        l3_ok = requests.post(f"{srv.base_url}/v1/operators/login", headers=ha, json={"operator_id": "op3"}, timeout=2.0)
        assert l3_ok.status_code == 201


def test_r3_durable_unresolved_executions_across_restart_and_gt_200(tmp_path: Path):
    ops_db = tmp_path / "r3_ops.db"
    ops1 = OpsStateStore(ops_db)
    # Record 1 unresolved pending_execution at the very beginning, followed by 210 resolved calls
    ops1.save_execution_evidence({
        "call_id": "stuck_call_0",
        "server_id": "mail",
        "tool_name": "send_email",
        "verdict": "ALLOW",
        "forwarded_to_upstream": False,
        "outcome": "pending_execution",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    for i in range(210):
        ops1.save_execution_evidence({
            "call_id": f"ok_{i}",
            "server_id": "mail",
            "tool_name": "read_inbox",
            "verdict": "ALLOW",
            "forwarded_to_upstream": True,
            "outcome": "executed",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    ops1.close()

    ops2 = OpsStateStore(ops_db)
    unres = ops2.list_unresolved_executions()
    assert len(unres) == 1
    assert unres[0]["call_id"] == "stuck_call_0"
    ops2.close()


def test_r3_gateway_dns_env_toggle(monkeypatch):
    monkeypatch.setenv("AGENTFIREWALL_GATEWAY_DNS_CHECK", "1")
    gw = ModelGatewayGuard()
    assert gw.egress.resolve_dns is True
    monkeypatch.setenv("AGENTFIREWALL_GATEWAY_DNS_CHECK", "0")
    gw2 = ModelGatewayGuard()
    assert gw2.egress.resolve_dns is False
