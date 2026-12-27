"""Tests for WS15 (Unified SecOps Telemetry & Containment) and WS16 (Onboard & Self-Test CLI)."""
from __future__ import annotations

import json
import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.cli import main as cli_main
from proxy.server import create_security_app
from proxy.telemetry import fetch_engine_telemetry, submit_containment_action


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


def test_ws15_unified_inventory_and_containment_workflow():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="read_inbox",
        input_schema={"type": "object", "properties": {"folder": {"type": "string"}}, "required": ["folder"]},
        risk_tier="read_only",
        output_label="untrusted",
    )
    tok_r = "ws15-runtime-secret-token-1"
    tok_a = "ws15-admin-secret-token-999"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="ws15-hmac-integrity-key-1"),
        production_mode=True,
    )

    with _LoopbackUvicorn(app) as srv:
        hr = {"Authorization": f"Bearer {tok_r}"}
        sid = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=2.0).json()["session_id"]
        requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "mail", "tool_name": "read_inbox", "args": {"folder": "INBOX"}, "session_id": sid},
            timeout=2.0,
        )

        # Runtime token cannot apply containment
        ok_bad, _ = submit_containment_action(
            srv.base_url,
            admin_token=tok_r,
            action_type="suspend_session",
            target=sid,
            reason="unauthorized",
        )
        assert ok_bad is False

        # Admin suspends session and releases cleanly
        ok_susp, _ = submit_containment_action(
            srv.base_url,
            admin_token=tok_a,
            action_type="suspend_session",
            target=sid,
            reason="investigation",
        )
        assert ok_susp is True

        snap = fetch_engine_telemetry(srv.base_url, admin_token=tok_a)
        assert snap.coverage_status == "PROTECTED"
        assert len(snap.inventory) == 1
        assert snap.inventory[0]["principal_id"] == "runtime-default"
        assert any(c["action_type"] == "suspend_session" for c in snap.containment_history)

        ok_rel, _ = submit_containment_action(
            srv.base_url,
            admin_token=tok_a,
            action_type="release_session",
            target=sid,
            reason="cleared",
        )
        assert ok_rel is True


def test_ws16_onboard_and_self_test_cli(capsys):
    assert cli_main(["self-test", "--policy", "policies/default.yaml"]) == 0
    out_self = json.loads(capsys.readouterr().out)
    assert out_self["ok"] is True
    assert all(out_self["checks"].values())

    assert cli_main(["onboard", "--path", ".", "--policy", "policies/default.yaml"]) == 0
    out_onb = json.loads(capsys.readouterr().out)
    assert "discovery" in out_onb
    assert "remediation_steps" in out_onb
