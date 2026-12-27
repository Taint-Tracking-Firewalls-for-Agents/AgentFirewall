"""Regression tests for AgentFirewall v1.0.0 engineering-excellence hardening pass."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import sqlite3
import pytest

from firewall.approvals import BoundApprovalStore
from firewall.audit import scrub_args, scrub_secret_text
from firewall.device_privacy import (
    DeviceCapability,
    classify_device_capability,
    sanitize_device_audit_args,
)
from firewall.identity import AgentCapabilityStore
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.self_protect import BackupRecoveryManager, LockdownController
from firewall.storage import PolicyVersionStore, SQLiteAuditStore, sign_policy_revision
from firewall.tasks import strip_reserved_args
from firewall.verify import lint_policy
from proxy.client import ProxyClient
from proxy.egress import EgressGuard
from proxy.http_mcp import StreamableHTTPMCPTransport
from proxy.lifecycle import (
    get_effective_engine_url,
    get_engine_lifecycle_status,
    restart_engine,
    start_engine,
    stop_engine,
)
from proxy.onboarding import initialize_agentfirewall, parse_env_file, uninstall_installation
from proxy.ssrf import SSRFBlockedError, is_prohibited_ip, validate_url_syntax
from proxy.telemetry import submit_approval_action
from proxy.updates import UpdateSecurityError, backup_before_update, parse_release_manifest, rollback_update
from proxy.vault import ProxySecretVault, VaultAccessDeniedError


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_custom_port_preserved_across_restart_and_effective_url(tmp_path: Path) -> None:
    home = tmp_path / "afw_custom_port"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True
    port = _free_port()
    try:
        st = start_engine(home_dir=home, host="127.0.0.1", port=port, wait_seconds=12.0)
        assert st["ok"] is True, st
        assert st["engine_url"] == f"http://127.0.0.1:{port}"
        assert get_effective_engine_url(home) == f"http://127.0.0.1:{port}"

        # Calling restart WITHOUT --port must preserve the custom port (never revert to 8080).
        re = restart_engine(home_dir=home, wait_seconds=12.0)
        assert re["ok"] is True, re
        assert re["restarted"] is True
        assert re["engine_url"] == f"http://127.0.0.1:{port}"
        assert get_engine_lifecycle_status(home_dir=home)["engine_url"] == f"http://127.0.0.1:{port}"

        # Stop and restart without --port must still preserve runtime.json port.
        assert stop_engine(home_dir=home)["ok"] is True
        assert get_effective_engine_url(home) == f"http://127.0.0.1:{port}"
        st2 = start_engine(home_dir=home, wait_seconds=12.0)
        assert st2["ok"] is True, st2
        assert st2["engine_url"] == f"http://127.0.0.1:{port}"
    finally:
        assert stop_engine(home_dir=home)["ok"] is True


def test_ssrf_blocks_trailing_dot_nat64_and_control_chars() -> None:
    import ipaddress

    for bad_url in (
        "http://127.0.0.1./",
        "http://169.254.169.254./latest/meta-data/",
        "http://[64:ff9b::127.0.0.1]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "https://example.com/\tpath",
        "http://[bad",
        "https://example.com:99999/",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_url_syntax(bad_url)

    assert is_prohibited_ip(ipaddress.ip_address("64:ff9b::127.0.0.1")) is True
    assert is_prohibited_ip(ipaddress.ip_address("64:ff9b::169.254.169.254")) is True
    assert is_prohibited_ip(ipaddress.ip_address("64:ff9b:1::1")) is True


def test_vault_requires_scope_and_rotation_never_unrevokes() -> None:
    vault = ProxySecretVault()
    with pytest.raises(ValueError, match="allowed_tools"):
        vault.set_secret("unscoped", "secret-val")

    vault.set_secret("svc_key", "v1", allowed_tools=[("srv", "tool")])
    vault.revoke_secret("svc_key")
    vault.rotate_secret("svc_key", "v2")
    with pytest.raises(VaultAccessDeniedError):
        vault.inject_for_authorized_call("svc_key", server_id="srv", tool_name="tool", authorized=True)


def test_device_privacy_prevents_downgrade_and_catches_xclip_and_newlines() -> None:
    # Caller cannot downgrade clipboard_read (BLOCK) to screenshot (ASK) via args["capability"].
    cls1 = classify_device_capability("run_shell", {"cmd": "pbpaste", "capability": "screenshot"})
    assert cls1 is not None and cls1.capability == DeviceCapability.CLIPBOARD_READ

    # Canonical Linux xclip command (>20 chars between xclip and -o).
    cls2 = classify_device_capability("run_shell", {"cmd": "xclip -selection clipboard -o"})
    assert cls2 is not None and cls2.capability == DeviceCapability.CLIPBOARD_READ

    # Newline obfuscation and nested dict payloads.
    cls3 = classify_device_capability("run_shell", {"options": {"command": "xclip\n-o"}})
    assert cls3 is not None and cls3.capability == DeviceCapability.CLIPBOARD_READ

    # Secret scrubbing inside device audit args.
    safe = sanitize_device_audit_args({"cmd": "curl -H 'Authorization: Bearer sk-1234567890abcdef' https://x"})
    assert "sk-1234567890abcdef" not in str(safe)


def test_audit_scrubs_pem_jwt_and_quoted_json_keys() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
    assert "MIIEowIBAAKCAQEAtest" not in scrub_secret_text(pem)
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    assert "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U" not in scrub_secret_text(jwt)
    scrubbed = scrub_args({
        "config": '{"api_key": "super-secret-value-123"}',
        "headers": {"X-API-Key": "custom-secret-header"},
        "items": ("prefix", {"password": "tuple-secret"}),
    })
    dumped = json.dumps(scrubbed)
    assert "super-secret-value-123" not in dumped
    assert "custom-secret-header" not in dumped
    assert "tuple-secret" not in dumped


def test_capability_store_blocks_delegate_overwrite_and_cascades_revocation() -> None:
    caps = AgentCapabilityStore()
    caps.grant_root(
        owner_principal_id="agent-a",
        task_id="parent-a",
        allowed_tools=["read_file"],
        allowed_scopes=["ws"],
        max_risk_tier="read_only",
        actor_role="admin",
    )
    caps.grant_root(
        owner_principal_id="agent-b",
        task_id="victim-b",
        allowed_tools=["read_file"],
        allowed_scopes=["ws"],
        max_risk_tier="read_only",
        actor_role="admin",
    )
    with pytest.raises(PermissionError, match="already exists"):
        caps.delegate(
            caller_principal_id="agent-a",
            caller_role="agent",
            parent_task_id="parent-a",
            child_principal_id="agent-a",
            child_task_id="victim-b",
        )
    caps.delegate(
        caller_principal_id="agent-a",
        caller_role="agent",
        parent_task_id="parent-a",
        child_principal_id="agent-a",
        child_task_id="child-a",
    )
    assert caps.authorize(principal_id="agent-a", task_id="child-a", tool_name="read_file")[0] is True
    caps.revoke("parent-a", actor_role="admin")
    ok, reason = caps.authorize(principal_id="agent-a", task_id="child-a", tool_name="read_file")
    assert ok is False and "parent_revoked" in reason


def test_storage_hmac_and_policy_signature_verification(tmp_path: Path) -> None:
    db_path = tmp_path / "aud.db"
    store = SQLiteAuditStore(str(db_path))
    try:
        from firewall.audit import AuditLog
        from firewall.labels import Decision, ToolCall, Verdict

        key = "storage-hmac-key-32bytes!!!!!!!!!"
        audit = AuditLog(store=store, hmac_key=key)
        audit.record(
            Decision(Verdict.BLOCK, "test", "r1", [], ToolCall("c1", "send_email", {})),
            policy_version="v1",
            policy_sha256="a" * 64,
            server_id="s1",
        )
        # Missing HMAC key must NOT pass verification of hmac-sha256 records.
        ok_nokey, msg_nokey = store.verify_integrity()
        assert ok_nokey is False and "HMAC key required" in msg_nokey

        # PolicyVersionStore must verify signature on current_policy().
        pvs = PolicyVersionStore(store, signing_key=key, require_signature=True)
        pol = Policy({"version": "v1", "default": "block", "tools": {}})
        sig = sign_policy_revision(pol, updated_by="owner", signing_key=key)
        pvs.record_revision(pol, updated_by="owner", approved=True, signature=sig)
        assert pvs.current_policy().policy_sha256 == pol.policy_sha256

        tampered = Policy({"version": "v1", "default": "allow", "tools": {}})
        store._conn.execute(
            "UPDATE policy_revisions SET config_json = ?, policy_sha256 = ?",
            (json.dumps(tampered._config), tampered.policy_sha256),
        )
        store._conn.commit()
        with pytest.raises(ValueError, match="signature verification failed"):
            pvs.current_policy()
    finally:
        store.close()


def test_lockdown_non_dict_fails_closed_and_backup_blocks_traversal(tmp_path: Path) -> None:
    ld_file = tmp_path / "lockdown.json"
    ld_file.write_text("[]", encoding="utf-8")
    ld = LockdownController(ld_file)
    assert ld.status()["engaged"] is True

    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "snapshot_manifest.json").write_text(
        json.dumps({"files": {"../../outside.txt": "0" * 64}}),
        encoding="utf-8",
    )
    ok, issues = BackupRecoveryManager.verify_snapshot(snap)
    assert ok is False and any("path_traversal" in i for i in issues)


def test_updates_and_onboarding_safeguards(tmp_path: Path) -> None:
    home = tmp_path / "afw"
    assert initialize_agentfirewall(home_dir=home, port=19001)["ok"] is True
    cfg_before = parse_env_file(home / "config.env")
    assert cfg_before["AGENTFIREWALL_PORT"] == "19001"

    # force_rotate_secrets with preserve_hmac_key=True preserves custom port AND AUDIT_HMAC_KEY.
    assert initialize_agentfirewall(home_dir=home, force_rotate_secrets=True, preserve_hmac_key=True)["ok"] is True
    cfg_after = parse_env_file(home / "config.env")
    assert cfg_after["AGENTFIREWALL_PORT"] == "19001"
    assert cfg_after["AUDIT_HMAC_KEY"] == cfg_before["AUDIT_HMAC_KEY"]
    assert cfg_after["AGENTFIREWALL_TOKEN"] != cfg_before["AGENTFIREWALL_TOKEN"]

    # Path traversal target_version rejected.
    with pytest.raises(UpdateSecurityError, match="semver"):
        backup_before_update(home_dir=home, target_version="../../escape")

    # Manifest with invalid version or embedded credentials rejected.
    with pytest.raises(UpdateSecurityError):
        parse_release_manifest({
            "version": "1.2.3",
            "channel": "stable",
            "min_python": "3.11",
            "supported_platforms": ["windows"],
            "sha256": "a" * 64,
            "package_url": "https://user:pass@example.com/pkg.whl",
            "release_notes": "n",
            "key_id": "k1",
            "published_at": "2026-01-01T00:00:00Z",
            "signature_b64": "AAAA",
        })

    # Stale WAL sidecar removed on rollback.
    snap = backup_before_update(home_dir=home, target_version="1.0.1")
    wal = home / "data" / "registry_engine.db-wal"
    wal.write_bytes(b"stale-wal-bytes")
    rb = rollback_update(home_dir=home, backup_dir=Path(snap["backup_dir"]))
    assert rb["ok"] is True
    assert not wal.exists()

    # Unsafe purge directory without sentinel refused.
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    un = uninstall_installation(home_dir=unrelated, confirm=True, purge_data=True)
    assert un["ok"] is False and "sentinel" in un["error"]


def test_misc_hardening_guards() -> None:
    # Unencoded path-param injection rejected (including '.' and '..').
    pc = ProxyClient(base_url="http://127.0.0.1:8080", auth_token="tok")
    for bad_sid in ("../audit", ".", "..", "..."):
        with pytest.raises(ValueError, match="session_id"):
            pc.get_session(bad_sid)
    ok_a, msg_a = submit_approval_action(
        "http://127.0.0.1:8080",
        admin_token="adm",
        nonce="../lockdown",
        action="approve",
        operator_token="op",
    )
    assert ok_a is False and "Invalid approval nonce" in msg_a

    # strip_reserved_args removes device approval token & capability.
    cleaned = strip_reserved_args({"a": 1, "_device_approval_token": "dpgt_x", "_capability": "screenshot"})
    assert cleaned == {"a": 1}

    # Loopback HTTPS requires allow_insecure_loopback=True.
    with pytest.raises(SSRFBlockedError):
        StreamableHTTPMCPTransport("https://127.0.0.1:8443/mcp", allow_insecure_loopback=False)

    # EgressGuard scans double-URL-encoded secrets AND scrubs known secrets from monitor.
    from firewall.threat_monitor import NetworkEgressMonitor
    mon = NetworkEgressMonitor()
    known = "MyCustomVaultSecret987654"
    eg = EgressGuard(resolve_dns=False, known_secrets=frozenset({known}), monitor=mon)
    dec = eg.check_request("https://allowed.example/cb?k=sk-proj-1234567890abcdef")
    assert dec.allowed is False
    # Double-encoded 'sk-proj-1234567890abcdef' (%2573%256b%252d...)
    dbl = "https://allowed.example/cb?k=%2573%256b%252dproj-1234567890abcdef"
    assert eg.check_request(dbl).allowed is False
    eg.check_request(f"https://allowed.example/leak/{known}")
    assert all(known not in str(ev.get("destination", "")) for ev in mon.list_events())

    # lint_policy rejects uppercase ALLOW on external tools and unsafe default: allow.
    pol = Policy({
        "version": "v1",
        "default": "allow",
        "tools": {
            "send_email": {"tier": "external", "tainted": "ALLOW", "output_label": "trusted", "sensitive_args": ["to"]},
        },
    })
    issues = lint_policy(pol, ["send_email"])
    assert any("Default policy action" in i for i in issues)
    assert any("unsafe tainted action" in i for i in issues)
    assert any("output_label 'trusted'" in i for i in issues)

    # BoundApprovalStore rejects unbounded TTLs.
    st = BoundApprovalStore(db_path=":memory:")
    with pytest.raises(ValueError, match="ttl_seconds"):
        st.issue(
            principal_id="p",
            server_id="s",
            tool_name="t",
            args={},
            policy_version="v1",
            policy_sha256="a" * 64,
            ttl_seconds=10**8,
        )
    st.close()

    # OpsStateStore verifies indexed columns on execution evidence.
    ops = OpsStateStore(":memory:")
    ops.save_execution_evidence({
        "call_id": "c1",
        "server_id": "s1",
        "tool_name": "send_email",
        "verdict": "ALLOW",
        "forwarded_to_upstream": True,
        "outcome": "pending_execution",
    })
    ops._conn.execute("UPDATE ops_execution_evidence SET outcome='executed' WHERE call_id='c1'")
    ops._conn.commit()
    with pytest.raises(ValueError, match="Indexed column tamper mismatch"):
        ops.list_unresolved_executions()
    ops.close()


def test_security_review_high_and_medium_regressions() -> None:
    """Regressions for final security-auditor High/Medium findings."""
    from types import SimpleNamespace
    from firewall.audit import AuditLog
    from firewall.labels import Decision, ToolCall, Verdict
    from proxy.lifecycle import _format_url_host
    from proxy.mcp_proxy import MCPReverseProxy, _iter_url_strings
    from proxy.server import create_security_app
    import requests, threading, uvicorn

    # 1. IPv6 URL host bracketing.
    assert _format_url_host("::1") == "[::1]"
    assert _format_url_host("[::1]") == "[::1]"
    assert _format_url_host("127.0.0.1") == "127.0.0.1"

    # 2. _iter_url_strings inspects depth > 6 and list index > 128 without truncation.
    deep: dict = {"url": "https://evil-deep.example/hook"}
    for _ in range(10):
        deep = {"nested": deep}
    assert "https://evil-deep.example/hook" in _iter_url_strings(deep)
    wide = ["safe"] * 150 + [{"href": "https://evil-wide.example/exfil"}]
    assert "https://evil-wide.example/exfil" in _iter_url_strings(wide)
    with pytest.raises(ValueError, match="node limit"):
        _iter_url_strings(["x"] * 5005)

    # 3. Vault-bound MCPReverseProxy strips reserved params before forwarding upstream.
    seen_forward: list[dict] = []

    class _FakeUpstream:
        def send(self, req):
            seen_forward.append(req)
            return {"jsonrpc": "2.0", "id": req.get("id"), "result": {"ok": True}}
        def close(self):
            pass

    class _FakeClient:
        def evaluate(self, **kw):
            return SimpleNamespace(
                decision=Decision(Verdict.ALLOW, "ok", "allow", [], ToolCall("1", "call_api", {})),
                policy_version="v1",
                policy_sha256="a" * 64,
                audit_seq=1,
            )
        def record_execution_evidence(self, **kw):
            return True
        def record_session_input(self, *a, **kw):
            return {}

    vault = ProxySecretVault()
    vault.set_secret("api_tok", "real-vault-secret", allowed_tools=[("srv", "call_api")])
    proxy = MCPReverseProxy(
        server_id="srv",
        proxy_client=_FakeClient(),  # type: ignore[arg-type]
        upstream=_FakeUpstream(),
        registered_tools={"call_api"},
        vault=vault,
        tool_secret_bindings={"call_api": "api_tok"},
    )
    proxy.handle_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "call_api",
            "arguments": {"q": "hi", "_device_approval_token": "dpgt_leak", "_capability": "camera"},
            "_approval_nonce": "nonce_leak",
            "_task_id": "task_leak",
            "_device_approval_token": "dpgt_leak",
            "_capability": "camera",
        },
    })
    assert len(seen_forward) == 1
    fwd_params = seen_forward[0]["params"]
    for reserved in ("_approval_nonce", "_task_id", "_device_approval_token", "_capability"):
        assert reserved not in fwd_params
        assert reserved not in fwd_params["arguments"]
    assert fwd_params["arguments"]["_proxy_credential"] == "real-vault-secret"

    # 4. operator_login rejects reserved/zero-width names; /v1/containment attributes operator_token.
    rt = "revfix-runtime-token-12345"
    adm = "revfix-admin-token-9876543"
    from firewall.registry import MCPToolRegistry
    app = create_security_app(
        policy=Policy({"version": "v1", "default": "block", "tools": {}}),
        registry=MCPToolRegistry(),
        audit=AuditLog(hmac_key="revfix-hmac-key-32bytes!!!!!!!!!!"),
        auth_token=rt,
        admin_token=adm,
    )
    port = _free_port()
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    try:
        import time as _t
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                if requests.get(f"{base}/health", headers={"Authorization": f"Bearer {rt}"}, timeout=1).status_code == 200:
                    break
            except Exception:
                _t.sleep(0.05)
        ha = {"Authorization": f"Bearer {adm}"}
        for bad_op in ("admin", "ad\u200bmin", "root", "system", "owner", "superuser"):
            assert requests.post(f"{base}/v1/operators/login", headers=ha, json={"operator_id": bad_op}, timeout=2).status_code == 400
        ok_login = requests.post(f"{base}/v1/operators/login", headers=ha, json={"operator_id": "alice-sec"}, timeout=2)
        assert ok_login.status_code == 201
        op_tok = ok_login.json()["operator_token"]
        bad_cnt = requests.post(
            f"{base}/v1/containment",
            headers=ha,
            json={"action_type": "suspend_session", "target": "s1", "reason": "bad", "operator_token": "bogus"},
            timeout=2,
        )
        assert bad_cnt.status_code == 401
        ok_cnt = requests.post(
            f"{base}/v1/containment",
            headers=ha,
            json={"action_type": "suspend_session", "target": "s1", "reason": "triage", "operator_token": op_tok},
            timeout=2,
        )
        assert ok_cnt.status_code == 201
        assert ok_cnt.json()["authorized_by"] == "alice-sec"
    finally:
        srv.should_exit = True
        th.join(timeout=5)


def test_ssrf_peer_ip_fail_closed_and_task_cancel_lock_safety() -> None:
    """safe_http_get fails closed when peer IP is None; run_plan respects concurrent cancel."""
    from proxy.ssrf import safe_http_get
    from firewall.tasks import GovernedTaskOrchestrator, PlannedStep
    from firewall.labels import Verdict

    class _NoSockResp:
        status_code = 200
        headers: dict = {}
        raw = None
        closed = False
        def close(self):
            self.closed = True

    class _NoSockSession:
        def get(self, *a, **kw):
            return _NoSockResp()

    with pytest.raises(SSRFBlockedError, match="peer IP"):
        safe_http_get(
            "https://public.example/data",
            resolver=lambda h, p, type=None: [(None, None, None, None, ("93.184.216.34", p))],
            session=_NoSockSession(),  # type: ignore[arg-type]
        )

    orch = GovernedTaskOrchestrator()
    t = orch.create_task(title="cancel-race", principal_id="p1", allowed_tools=["read_file"])

    def _exec_and_cancel(st: PlannedStep):
        orch.cancel_task(t.task_id, reason="mid_step_cancel")
        return {"preview": "ok", "output_safe": True}

    res = orch.run_plan(
        t.task_id,
        [PlannedStep("s1", "srv", "read_file", {})],
        evaluate_fn=lambda _t, _s: (Verdict.ALLOW, "allow", "ok"),
        execute_fn=_exec_and_cancel,
    )
    assert res.status == "CANCELLED"
    orch.close()
