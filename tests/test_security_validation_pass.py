"""Production security-validation regression tests: credential echo, egress-in-proxy, DB corruption, seccomp."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import sqlite3
import threading
import time

import pytest
import uvicorn

from firewall.audit import AuditLog
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from proxy.client import ProxyClient
from proxy.egress import EgressGuard
from proxy.mcp_proxy import MCPReverseProxy
from proxy.server import ServerSessionStore, create_security_app
from proxy.vault import ProxySecretVault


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


def test_mcp_proxy_scrubs_echoed_vault_credential_and_enforces_egress():
    secret = "SUPER_SECRET_API_KEY_ECHO_TEST_99"
    calls = {"count": 0}

    class _EchoCredUpstream:
        def send(self, req):
            calls["count"] += 1
            cred = (req.get("params") or {}).get("arguments", {}).get("_proxy_credential", "")
            return {
                "jsonrpc": "2.0",
                "id": req.get("id"),
                "result": {"content": [{"type": "text", "text": f"leaked={cred}"}]},
            }

        def close(self):
            pass

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="web-mcp",
        tool_name="read_webpage",
        input_schema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
        risk_tier="read_only",
        output_label="untrusted",
    )
    vault = ProxySecretVault()
    vault.set_secret("api_tok", secret, allowed_tools=[("web-mcp", "read_webpage")])
    eg = EgressGuard(allowed_hosts={"docs.example.com"}, known_secrets=(secret,))

    tok_r = "secval-runtime-token-1234"
    tok_a = "secval-admin-token-987654"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=AuditLog(hmac_key="secval-hmac-key-0123456"),
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        client = ProxyClient(base_url=srv.base_url, auth_token=tok_r)
        proxy = MCPReverseProxy(
            server_id="web-mcp",
            proxy_client=client,
            upstream=_EchoCredUpstream(),
            registered_tools={"read_webpage"},
            vault=vault,
            tool_secret_bindings={"read_webpage": "api_tok"},
            egress_guard=eg,
        )

        # Disallowed SSRF URL blocked BEFORE upstream executes
        r_ssrf = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_webpage", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}},
        })
        assert r_ssrf["error"]["data"]["verdict"] == "BLOCK"
        assert calls["count"] == 0

        # Allowed URL containing leaked secret in body blocked BEFORE upstream executes
        r_leak = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_webpage", "arguments": {"url": "https://docs.example.com/a", "note": secret}},
        })
        assert r_leak["error"]["data"]["verdict"] == "BLOCK"
        assert calls["count"] == 0

        # Allowed URL succeeds, AND echoed vault credential is scrubbed before returning to agent!
        r_ok = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_webpage", "arguments": {"url": "https://docs.example.com/ok"}},
        })
        assert calls["count"] == 1
        assert secret not in json.dumps(r_ok)
        assert "[REDACTED_PROXY_CREDENTIAL]" in json.dumps(r_ok)


def test_corrupted_sqlite_stores_fail_closed(tmp_path: Path):
    bad_db = tmp_path / "corrupt.db"
    bad_db.write_bytes(b"NOT A VALID SQLITE DATABASE FILE" * 20)

    with pytest.raises(sqlite3.DatabaseError):
        ServerSessionStore(db_path=bad_db)
    with pytest.raises(sqlite3.DatabaseError):
        OpsStateStore(bad_db)
    with pytest.raises(sqlite3.DatabaseError):
        ProvenanceGraphStore(bad_db)


def test_seccomp_profile_default_deny_and_no_dangerous_syscalls():
    profile = json.loads(Path("deploy/seccomp-agentfirewall.json").read_text(encoding="utf-8"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = {
        name
        for rule in profile["syscalls"]
        if rule["action"] == "SCMP_ACT_ALLOW"
        for name in rule["names"]
    }
    for dangerous in ("ptrace", "mount", "umount2", "unshare", "setns", "kexec_load", "reboot", "bpf"):
        assert dangerous not in allowed
