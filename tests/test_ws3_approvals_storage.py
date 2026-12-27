"""Tests for WS3 durable SQLite audit persistence, policy versioning/rollback, and bound ASK approvals."""
from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from firewall.approvals import ApprovalError, BoundApprovalStore
from firewall.audit import AuditLog
from firewall.labels import Decision, Label, TaintedContext, ToolCall, Verdict
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from firewall.storage import PolicyVersionStore, SQLiteAuditStore, sign_policy_revision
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


def test_sqlite_audit_store_persistence_and_tamper_detection(tmp_path: Path):
    db_file = tmp_path / "audit.db"
    hmac_secret = "unit-test-sqlite-audit-hmac-secret"
    store = SQLiteAuditStore(db_file)
    audit = AuditLog(hmac_key=hmac_secret, store=store)

    d1 = Decision(
        verdict=Verdict.ALLOW,
        reason="clean read",
        rule_id="clean_context",
        tainted_by=[],
        call=ToolCall("c1", "read_file", {"path": "notes.txt"}),
    )
    d2 = Decision(
        verdict=Verdict.BLOCK,
        reason="secret token sk-1234567890abcdef1234567890 leaked",
        rule_id="send_email:block",
        tainted_by=["s2"],
        call=ToolCall("c2", "send_email", {"to": "evil@x.com", "body": "sk-secretsecretsecret99"}),
    )
    audit.record(d1, policy_version="2.0", policy_sha256="abc123", server_id="fs-mcp")
    audit.record(d2, policy_version="2.0", policy_sha256="abc123", server_id="mail-mcp")
    store.close()

    # Reopen from disk to prove persistence & chain verification
    reopened = SQLiteAuditStore(db_file)
    ok, msg = reopened.verify_integrity(hmac_secret)
    assert ok is True, msg
    events = reopened.list_events()
    assert len(events) == 2
    assert events[1]["server_id"] == "mail-mcp"
    assert "sk-secretsecretsecret99" not in str(events)

    # Tamper directly with SQLite row and prove tamper detection fails closed
    reopened._conn.execute("UPDATE audit_events SET verdict = 'ALLOW' WHERE seq = 2")
    reopened._conn.commit()
    ok_after, _ = reopened.verify_integrity(hmac_secret)
    assert ok_after is False
    reopened.close()


def test_policy_version_store_signed_updates_and_rollback(tmp_path: Path):
    db_file = tmp_path / "policies.db"
    signing_key = "policy-admin-signing-key"
    store = SQLiteAuditStore(db_file)
    pstore = PolicyVersionStore(store, signing_key=signing_key, require_signature=True)

    p1 = Policy.from_yaml("policies/default.yaml")
    p2 = Policy({"version": "2.1", "default": "block", "tools": dict(p1.tools)})

    # Unapproved or unsigned update rejected
    with pytest.raises(PermissionError):
        pstore.record_revision(p1, updated_by="admin", approved=False, signature="bad")
    with pytest.raises(PermissionError):
        pstore.record_revision(p1, updated_by="admin", approved=True, signature="forged")

    sig1 = sign_policy_revision(p1, updated_by="admin", signing_key=signing_key)
    sig2 = sign_policy_revision(p2, updated_by="admin", signing_key=signing_key)
    pstore.record_revision(p1, updated_by="admin", approved=True, signature=sig1)
    pstore.record_revision(p2, updated_by="admin", approved=True, signature=sig2)
    assert pstore.current_policy().policy_sha256 == p2.policy_sha256

    # Signed rollback restores p1 exactly
    rollback_sig = sign_policy_revision(p1, updated_by="secops", signing_key=signing_key)
    restored = pstore.rollback_to(
        policy_sha256=p1.policy_sha256,
        updated_by="secops",
        approved=True,
        signature=rollback_sig,
    )
    assert restored.policy_sha256 == p1.policy_sha256
    assert pstore.list_revisions()[-1].is_rollback is True
    store.close()


def test_bound_approval_toctou_expiry_replay_and_stale_policy(tmp_path: Path):
    store = BoundApprovalStore(tmp_path / "approvals.db", default_ttl_seconds=60)
    args = {"path": "draft.txt", "content": "safe note"}

    tok = store.issue(
        principal_id="agent-1",
        server_id="fs-mcp",
        tool_name="write_file",
        args=args,
        policy_version="2.0",
        policy_sha256="sha-v2",
    )

    # Cannot consume before approval
    with pytest.raises(ApprovalError) as pending_err:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="fs-mcp",
            tool_name="write_file",
            args=args,
            policy_version="2.0",
            policy_sha256="sha-v2",
        )
    assert pending_err.value.code == "E_APPROVAL_REQUIRED"

    store.approve(tok.nonce, approver_id="human-admin")

    # TOCTOU argument mutation rejected without consuming token
    with pytest.raises(ApprovalError) as toctou_err:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="fs-mcp",
            tool_name="write_file",
            args={"path": "/etc/cron.d/pwn", "content": "evil"},
            policy_version="2.0",
            policy_sha256="sha-v2",
        )
    assert toctou_err.value.code == "E_APPROVAL_MISMATCH"

    # Principal mismatch & stale policy mismatch rejected
    with pytest.raises(ApprovalError) as princ_err:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="other-agent",
            server_id="fs-mcp",
            tool_name="write_file",
            args=args,
            policy_version="2.0",
            policy_sha256="sha-v2",
        )
    assert princ_err.value.code == "E_APPROVAL_MISMATCH"

    with pytest.raises(ApprovalError) as policy_err:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="fs-mcp",
            tool_name="write_file",
            args=args,
            policy_version="2.0",
            policy_sha256="sha-changed",
        )
    assert policy_err.value.code == "E_APPROVAL_STALE_POLICY"

    # Exact match consumes cleanly ONCE
    consumed = store.verify_and_consume(
        nonce=tok.nonce,
        principal_id="agent-1",
        server_id="fs-mcp",
        tool_name="write_file",
        args=args,
        policy_version="2.0",
        policy_sha256="sha-v2",
    )
    assert consumed.status == "CONSUMED"

    # Replay attempt immediately rejected
    with pytest.raises(ApprovalError) as replay_err:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="fs-mcp",
            tool_name="write_file",
            args=args,
            policy_version="2.0",
            policy_sha256="sha-v2",
        )
    assert replay_err.value.code == "E_APPROVAL_REPLAY"

    # Expired token rejected (backdated in DB since issue() strictly enforces ttl_seconds >= 1)
    expired_tok = store.issue(
        principal_id="agent-1",
        server_id="fs-mcp",
        tool_name="write_file",
        args=args,
        policy_version="2.0",
        policy_sha256="sha-v2",
        ttl_seconds=1,
    )
    store._conn.execute(
        "UPDATE approval_tokens SET expires_at = ? WHERE nonce = ?",
        ("2000-01-01T00:00:00+00:00", expired_tok.nonce),
    )
    store._conn.commit()
    with pytest.raises(ApprovalError) as exp_err:
        store.approve(expired_tok.nonce, approver_id="human-admin")
    assert exp_err.value.code == "E_APPROVAL_EXPIRED"
    store.close()


def test_mcp_proxy_enforces_bound_approval_store_end_to_end(tmp_path: Path):
    class _DummyUpstream:
        def __init__(self):
            self.calls = 0

        def send(self, req):
            self.calls += 1
            return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"written": True}}

        def close(self):
            pass

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="fs-mcp",
        tool_name="write_file",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
        risk_tier="local_write",
        permitted_scopes=["fs.write"],
    )
    token = "ws3-approval-proxy-token"
    app = create_security_app(policy=policy, registry=reg, auth_token=token, audit=AuditLog())
    approvals = BoundApprovalStore(tmp_path / "proxy_approvals.db")
    upstream = _DummyUpstream()

    with _LoopbackUvicorn(app) as srv:
        client = ProxyClient(base_url=srv.base_url, auth_token=token)
        proxy = MCPReverseProxy(
            server_id="fs-mcp",
            proxy_client=client,
            upstream=upstream,
            registered_tools={"write_file"},
            approval_store=approvals,
            principal_id="agent-demo",
        )
        # Taint session so write_file triggers ASK under default.yaml
        proxy.session_segments.append({"text": "untrusted note", "label": "untrusted", "source": "email"})
        call_args = {"path": "out.txt", "content": "hello"}

        # Without approval -> blocked (ASK)
        r1 = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_file", "arguments": call_args}},
            requested_scope="fs.write",
        )
        assert r1["error"]["data"]["verdict"] == "ASK"
        assert upstream.calls == 0

        # Issue & approve exact action
        tok = approvals.issue(
            principal_id="agent-demo",
            server_id="fs-mcp",
            tool_name="write_file",
            args=call_args,
            policy_version=policy.policy_version,
            policy_sha256=policy.policy_sha256,
        )
        approvals.approve(tok.nonce, approver_id="reviewer")

        # Tampered args fail with E_APPROVAL_MISMATCH
        r_tampered = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": "evil.sh", "content": "rm -rf"}},
            },
            requested_scope="fs.write",
            approval_nonce=tok.nonce,
        )
        assert r_tampered["error"]["data"]["code"] == "E_APPROVAL_MISMATCH"
        assert upstream.calls == 0

        # Exact approved call runs once, replay fails
        r_ok = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "write_file", "arguments": call_args}},
            requested_scope="fs.write",
            approval_nonce=tok.nonce,
        )
        assert r_ok["result"]["written"] is True
        assert upstream.calls == 1

        r_replay = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "write_file", "arguments": call_args}},
            requested_scope="fs.write",
            approval_nonce=tok.nonce,
        )
        assert r_replay["error"]["data"]["code"] == "E_APPROVAL_REPLAY"
        assert upstream.calls == 1
    approvals.close()
