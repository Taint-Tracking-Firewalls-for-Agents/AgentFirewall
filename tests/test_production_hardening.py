"""Regression tests for production auth hardening, durable sessions, and dashboard telemetry."""
from __future__ import annotations

from pathlib import Path
import socket
import sqlite3
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.labels import Label
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import AuthenticatedPrincipal, ServerSessionStore, create_security_app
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


def test_production_mode_rejects_weak_missing_identical_or_legacy_config():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()

    # Missing admin_token
    with pytest.raises(ValueError):
        create_security_app(
            policy=policy,
            registry=reg,
            auth_token="strong-runtime-token-1234",
            production_mode=True,
        )

    # Identical tokens
    with pytest.raises(ValueError):
        create_security_app(
            policy=policy,
            registry=reg,
            auth_token="same-strong-token-123456",
            admin_token="same-strong-token-123456",
            production_mode=True,
        )

    # Weak/short tokens
    with pytest.raises(ValueError):
        create_security_app(
            policy=policy,
            registry=reg,
            auth_token="short-tok",
            admin_token="strong-admin-token-987654",
            production_mode=True,
        )

    # Legacy stateless forbidden in production
    with pytest.raises(ValueError):
        create_security_app(
            policy=policy,
            registry=reg,
            auth_token="strong-runtime-token-1234",
            admin_token="strong-admin-token-987654",
            allow_legacy_stateless=True,
            production_mode=True,
        )

    # Duplicate principal tokens rejected
    with pytest.raises(ValueError):
        create_security_app(
            policy=policy,
            registry=reg,
            auth_token="strong-runtime-token-1234",
            admin_token="strong-admin-token-987654",
            principal_tokens={"strong-runtime-token-1234": "agent-dup"},
            production_mode=True,
        )


def test_durable_session_persistence_restart_and_tamper_detection(tmp_path: Path):
    db_path = tmp_path / "sessions.db"
    owner = AuthenticatedPrincipal(principal_id="agent-alpha", role="runtime")
    other = AuthenticatedPrincipal(principal_id="agent-beta", role="runtime")

    store1 = ServerSessionStore(db_path=db_path)
    rec = store1.create(owner)
    store1.append_segment(rec.session_id, owner, text="untrusted email", label=Label.UNTRUSTED, source="imap")
    store1.close()

    # Reopen from disk simulating engine restart
    store2 = ServerSessionStore(db_path=db_path)
    snap = store2.snapshot(rec.session_id, owner)
    assert snap["is_tainted"] is True
    assert snap["version"] == 1
    assert snap["durable"] is True

    with pytest.raises(PermissionError):
        store2.get_authorized(rec.session_id, other)
    store2.close()

    # Direct DB tamper causes fail-closed integrity failure on restart
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE engine_sessions SET segments_json = '[]' WHERE session_id = ?", (rec.session_id,))
    conn.commit()
    conn.close()
    with pytest.raises(ValueError):
        ServerSessionStore(db_path=db_path)


def test_in_memory_restart_invalidates_prior_sessions():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    tok_r = "prod-runtime-secret-token-01"
    tok_a = "prod-admin-secret-token-9999"

    app1 = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        production_mode=True,
    )
    with _LoopbackUvicorn(app1) as srv1:
        r = requests.post(
            f"{srv1.base_url}/v1/sessions",
            headers={"Authorization": f"Bearer {tok_r}"},
            json={},
            timeout=2.0,
        )
        old_sid = r.json()["session_id"]
        old_instance = r.json()["engine_instance_id"]

    # Restart with fresh in-memory store -> stale session rejected with 404
    app2 = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        production_mode=True,
    )
    with _LoopbackUvicorn(app2) as srv2:
        h = requests.get(f"{srv2.base_url}/health", headers={"Authorization": f"Bearer {tok_r}"}, timeout=2.0).json()
        assert h["sessions"]["engine_instance_id"] != old_instance
        r_stale = requests.get(
            f"{srv2.base_url}/v1/sessions/{old_sid}",
            headers={"Authorization": f"Bearer {tok_r}"},
            timeout=2.0,
        )
        assert r_stale.status_code == 404


def test_dashboard_telemetry_honest_coverage_states(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    # Unconfigured -> UNVERIFIED
    s_none = fetch_engine_telemetry(None)
    assert s_none.coverage_status == "UNVERIFIED"
    assert s_none.connected is False

    # Unreachable -> UNPROTECTED
    dead_port = _free_port()
    s_dead = fetch_engine_telemetry(f"http://127.0.0.1:{dead_port}", timeout=0.4)
    assert s_dead.coverage_status == "UNPROTECTED"
    assert s_dead.connected is False

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    tok_r = "tel-runtime-secret-token-01"
    tok_a = "tel-admin-secret-token-9999"

    # Hash-only audit -> PARTIALLY PROTECTED (isolate from real AUDIT_HMAC_KEY / config.env)
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    monkeypatch.setenv("AGENTFIREWALL_HOME", str(tmp_path / "empty_afw_home"))
    app_hash = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(),
        production_mode=True,
    )
    with _LoopbackUvicorn(app_hash) as srv:
        s_part = fetch_engine_telemetry(srv.base_url, admin_token=tok_a)
        assert s_part.coverage_status == "PARTIALLY PROTECTED"
        assert s_part.audit_authorized is True

        # Wrong token -> UNVERIFIED, no leak
        s_unauth = fetch_engine_telemetry(srv.base_url, admin_token="wrong-token-value-123")
        assert s_unauth.coverage_status == "UNVERIFIED"
        assert s_unauth.audit_authorized is False
        assert "wrong-token-value-123" not in s_unauth.summary

    # Authoritative sessions + HMAC audit -> PROTECTED
    app_full = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="telemetry-hmac-secret-key-999"),
        production_mode=True,
    )
    with _LoopbackUvicorn(app_full) as srv:
        # Generate a real blocked event
        requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers={"Authorization": f"Bearer {tok_r}"},
            json={"server_id": "mail", "tool_name": "unregistered", "args": {}},
            timeout=2.0,
        )
        s_prot = fetch_engine_telemetry(srv.base_url, admin_token=tok_a)
        assert s_prot.coverage_status == "PROTECTED"
        assert s_prot.block_count == 1
        assert s_prot.audit_authorized is True
