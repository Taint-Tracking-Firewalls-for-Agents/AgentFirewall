"""Focused adversarial & integration tests for WS11 (Provenance Graph) and WS12 (Agent Capabilities)."""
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


def test_ws11_live_provenance_lineage_isolation_and_declassification(tmp_path: Path):
    prov_db = tmp_path / "ws11_prov.db"
    pg = ProvenanceGraphStore(prov_db)
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()

    tok_a = "ws11-agent-a-token-123456"
    tok_b = "ws11-agent-b-token-654321"
    tok_adm = "ws11-admin-token-99999999"

    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_a,
        admin_token=tok_adm,
        principal_tokens={tok_b: "agent-b"},
        audit=AuditLog(hmac_key="ws11-hmac-secret-key-111"),
        provenance_graph=pg,
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        ha = {"Authorization": f"Bearer {tok_a}"}
        hb = {"Authorization": f"Bearer {tok_b}"}
        hadm = {"Authorization": f"Bearer {tok_adm}"}

        sid_a = requests.post(f"{srv.base_url}/v1/sessions", headers=ha, json={}, timeout=2.0).json()["session_id"]
        sid_b = requests.post(f"{srv.base_url}/v1/sessions", headers=hb, json={}, timeout=2.0).json()["session_id"]

        # Runtime cannot create explicit trusted node
        assert requests.post(
            f"{srv.base_url}/v1/provenance/node",
            headers=ha,
            json={"kind": "file", "source_uri": "f://a", "content": "x", "session_id": sid_a, "explicit_label": "trusted"},
            timeout=2.0,
        ).status_code == 403

        # Admin creates trusted user root, runtime creates untrusted file
        r_user = requests.post(
            f"{srv.base_url}/v1/provenance/node",
            headers=hadm,
            json={"kind": "user", "source_uri": "prompt://u", "content": "hi", "session_id": sid_a, "explicit_label": "trusted"},
            timeout=2.0,
        )
        assert r_user.status_code == 201
        user_id = r_user.json()["node_id"]

        r_file = requests.post(
            f"{srv.base_url}/v1/provenance/node",
            headers=ha,
            json={"kind": "file", "source_uri": "file://doc", "content": "untrusted", "session_id": sid_a},
            timeout=2.0,
        )
        assert r_file.status_code == 201
        file_id = r_file.json()["node_id"]
        assert r_file.json()["trust_label"] == "untrusted"

        # Mixed summary retains untrusted taint root
        r_sum = requests.post(
            f"{srv.base_url}/v1/provenance/node",
            headers=ha,
            json={"kind": "summary", "source_uri": "sum://1", "content": "s", "session_id": sid_a, "parent_ids": [user_id, file_id]},
            timeout=2.0,
        )
        assert r_sum.status_code == 201
        assert r_sum.json()["trust_label"] == "mixed"
        assert file_id in r_sum.json()["taint_roots"]

        # Cross-session parent reference denied
        assert requests.post(
            f"{srv.base_url}/v1/provenance/node",
            headers=hb,
            json={"kind": "summary", "source_uri": "sum://b", "content": "x", "session_id": sid_b, "parent_ids": [file_id]},
            timeout=2.0,
        ).status_code == 403

        # Admin-only declassification preserves original untrusted node
        assert requests.post(
            f"{srv.base_url}/v1/provenance/{file_id}/declassify",
            headers=ha,
            json={"justification": "self", "approved": True},
            timeout=2.0,
        ).status_code == 403
        r_dec = requests.post(
            f"{srv.base_url}/v1/provenance/{file_id}/declassify",
            headers=hadm,
            json={"justification": "reviewed clean", "approved": True},
            timeout=2.0,
        )
        assert r_dec.status_code == 201
        assert pg.get_node(file_id).trust_label == "untrusted"
        assert pg.verify_integrity()[0] is True
    pg.close()


def test_ws12_capability_grant_attenuation_and_confused_deputy_blocked():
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

    tok_a = "ws12-agent-a-token-123456"
    tok_b = "ws12-agent-b-token-654321"
    tok_adm = "ws12-admin-token-99999999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_a,
        admin_token=tok_adm,
        principal_tokens={tok_b: "agent-b"},
        audit=AuditLog(hmac_key="ws12-hmac-secret-key-222"),
        production_mode=True,
    )

    with _LoopbackUvicorn(app) as srv:
        ha = {"Authorization": f"Bearer {tok_a}"}
        hb = {"Authorization": f"Bearer {tok_b}"}
        hadm = {"Authorization": f"Bearer {tok_adm}"}

        # Runtime cannot grant root capability
        assert requests.post(
            f"{srv.base_url}/v1/capabilities/grant",
            headers=ha,
            json={"owner_principal_id": "runtime-default", "task_id": "t1", "allowed_tools": ["read_inbox"], "allowed_scopes": ["inbox.read"], "max_risk_tier": "read_only"},
            timeout=2.0,
        ).status_code == 403

        # Admin grants root capability to runtime-default (agent A)
        r_grant = requests.post(
            f"{srv.base_url}/v1/capabilities/grant",
            headers=hadm,
            json={
                "owner_principal_id": "runtime-default",
                "task_id": "task_parent",
                "allowed_tools": ["read_inbox", "send_email"],
                "allowed_scopes": ["inbox.read", "mail.send"],
                "max_risk_tier": "external",
                "ttl_seconds": 300,
            },
            timeout=2.0,
        )
        assert r_grant.status_code == 201

        # Agent A delegates narrower read-only capability to agent-b
        r_del = requests.post(
            f"{srv.base_url}/v1/capabilities/delegate",
            headers=ha,
            json={
                "parent_task_id": "task_parent",
                "child_principal_id": "agent-b",
                "child_task_id": "task_child",
                "allowed_tools": ["read_inbox"],
                "allowed_scopes": ["inbox.read"],
                "max_risk_tier": "read_only",
            },
            timeout=2.0,
        )
        assert r_del.status_code == 201

        # Privilege escalation on delegation rejected (403)
        assert requests.post(
            f"{srv.base_url}/v1/capabilities/delegate",
            headers=hb,
            json={
                "parent_task_id": "task_child",
                "child_principal_id": "agent-b",
                "child_task_id": "task_esc",
                "allowed_tools": ["read_inbox", "send_email"],
                "max_risk_tier": "external",
            },
            timeout=2.0,
        ).status_code == 403

        # Cross-agent confused-deputy: agent-b cannot invoke task_parent
        r_deputy = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hb,
            json={"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "task_id": "task_parent"},
            timeout=2.0,
        )
        assert r_deputy.json()["verdict"] == "BLOCK"
        assert r_deputy.json()["rule_id"] == "capability_denied"

        # agent-b can run read_inbox under task_child, but NOT send_email
        r_ok = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hb,
            json={"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "requested_scope": "inbox.read", "task_id": "task_child"},
            timeout=2.0,
        )
        assert r_ok.json()["verdict"] == "ALLOW"

        r_out = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hb,
            json={"server_id": "mail", "tool_name": "send_email", "args": {"to": "a@b.c", "subject": "s", "body": "b"}, "task_id": "task_child"},
            timeout=2.0,
        )
        assert r_out.json()["verdict"] == "BLOCK"
        assert r_out.json()["rule_id"] == "capability_denied"
