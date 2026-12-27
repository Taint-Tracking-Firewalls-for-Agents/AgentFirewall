"""Adversarial and usability tests for trusted Antigravity host control-plane tools."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import threading
import time
from typing import Any

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.host_control import evaluate_host_control_plane
from firewall.labels import Decision, ToolCall, Verdict
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from firewall.workspace_scope import WorkspaceGrantStore
from proxy.server import create_security_app

REPO_ROOT = Path(__file__).resolve().parents[1]
GUARD_SCRIPT = REPO_ROOT / "integrations" / "antigravity" / "scripts" / "pre_tool_guard.py"


def _load_guard_module() -> Any:
    spec = importlib.util.spec_from_file_location("pre_tool_guard_test", GUARD_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _LoopbackEngine:
    def __init__(self, app: Any) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.base_url = ""

    def __enter__(self) -> _LoopbackEngine:
        self.thread.start()
        for _ in range(60):
            if self.server.started and self.server.servers:
                port = self.server.servers[0].sockets[0].getsockname()[1]
                self.base_url = f"http://127.0.0.1:{port}"
                return self
            time.sleep(0.05)
        raise RuntimeError("uvicorn server did not start")

    def __exit__(self, *exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


def _tc(name: str, args: dict[str, Any]) -> ToolCall:
    return ToolCall(name=name, args=args, call_id=f"tc_{name}")


def test_host_control_plane_unit_strict_schema_and_anti_spoof() -> None:
    # Valid update_focus and update_steps
    d_focus = evaluate_host_control_plane(
        server_id="antigravity",
        call=_tc("update_focus", {"focus": "Running unit tests"}),
    )
    assert d_focus is not None and d_focus.verdict == Verdict.ALLOW
    assert d_focus.rule_id == "host_control_plane_allow"

    d_steps = evaluate_host_control_plane(
        server_id="antigravity",
        call=_tc(
            "update_steps",
            {
                "steps": [
                    {"title": "Inspect code", "status": "done"},
                    {"title": "Run tests", "status": "in_progress"},
                ]
            },
        ),
    )
    assert d_steps is not None and d_steps.verdict == Verdict.ALLOW
    assert d_steps.rule_id == "host_control_plane_allow"

    # Wrong server_id or similarly named tools return None (fall through to default-deny)
    for bad_sid in ("other-server", "antigravity-fs", "ANTIGRAVITY", "antigravity ", ""):
        assert (
            evaluate_host_control_plane(
                server_id=bad_sid,
                call=_tc("update_focus", {"focus": "ok"}),
            )
            is None
        )
    for bad_tool in ("update_steps_exec", "update_focus_file", "UPDATE_STEPS", "update_steps ", "manage_task"):
        assert (
            evaluate_host_control_plane(
                server_id="antigravity",
                call=_tc(bad_tool, {"focus": "ok"}),
            )
            is None
        )

    # Malformed / extra-key / injection arguments are deterministically BLOCKed
    bad_focus_args = [
        {"focus": "ok", "Path": "/etc/passwd"},
        {"focus": "ok", "CommandLine": "whoami"},
        {"focus": ""},
        {"focus": "   "},
        {"focus": "x" * 201},
        {"focus": " " * 200 + "hi"},
        {"focus": "line1\nline2"},
        {"focus": "nul\x00byte"},
        {"focus": "csi\u009b31mred"},
        {"focus": "bidi\u202espoof"},
        {"focus": "\u200b"},
        {"focus": "sep\u2028line"},
        {"focus": 123},
        {},
    ]
    for args in bad_focus_args:
        d = evaluate_host_control_plane(server_id="antigravity", call=_tc("update_focus", args))
        assert d is not None and d.verdict == Verdict.BLOCK
        assert d.rule_id == "host_control_plane_invalid_args"

    bad_steps_args = [
        {"steps": []},
        {"steps": [{"title": "ok", "status": "done"}] * 21},
        {"steps": [{"title": "ok", "status": "done", "cmd": "id"}]},
        {"steps": [{"title": "ok", "status": "bogus"}]},
        {"steps": [{"title": "bad\x00", "status": "pending"}]},
        {"steps": [{"title": "a" * 201, "status": "pending"}]},
        {"steps": ["not-a-dict"]},
        {"steps": [{"title": "ok", "status": "done"}], "extra": True},
        {},
    ]
    for args in bad_steps_args:
        d = evaluate_host_control_plane(server_id="antigravity", call=_tc("update_steps", args))
        assert d is not None and d.verdict == Verdict.BLOCK
        assert d.rule_id == "host_control_plane_invalid_args"


def test_pre_tool_guard_blocks_call_mcp_tool_antigravity_impersonation() -> None:
    guard = _load_guard_module()
    for spoof in ("antigravity", "Antigravity", "ANTIGRAVITY"):
        sid, tool, msg = guard._unwrap_call_mcp_tool(
            {"ServerName": spoof, "ToolName": "update_steps", "Arguments": {"steps": []}}
        )
        assert sid is None and tool is None
        assert "impersonate" in msg.lower()


def test_http_host_control_plane_budget_isolation_and_self_protect(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "src" / "firewall").mkdir(parents=True)
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    for rel in (
        "src/firewall/host_control.py",
        "src/firewall/workspace_scope.py",
        "src/firewall/self_protect.py",
        "src/firewall/evaluator.py",
        "src/firewall/storage.py",
        "mcp_config.json",
    ):
        (ws / rel).write_text("# protected\n", encoding="utf-8")

    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    reg.register(
        server_id="ext-srv",
        tool_name="send_email",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}}},
        risk_tier="external",
        sensitive_args=["to"],
        output_label="untrusted",
    )
    rt = "hcp-runtime-token-123456"
    adm = "hcp-admin-token-98765432"
    hkey = "hcp-hmac-key-32bytes!!!!!!!!!!!!!"
    ws_store = WorkspaceGrantStore(db_path=":memory:", integrity_key=hkey)
    audit = AuditLog(hmac_key=hkey)
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=audit,
        workspace_grant_store=ws_store,
    )
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}

    def _eval(sid: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        r = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={
                "server_id": sid,
                "tool_name": tool,
                "args": args,
                "segments": [{"text": "hook", "label": "untrusted", "source": "hook"}],
            },
            timeout=3,
        )
        assert r.status_code == 200, r.text
        return r.json()

    try:
        with _LoopbackEngine(app) as srv:
            # 1. With ZERO active grants, repeated unregistered calls return exact mcp_unregistered_tool
            #    and do NOT drain the external-call budget!
            max_ext = app.state.budget_guard.max_external_calls_per_task
            for _ in range(max_ext + 5):
                r_un = _eval("antigravity", "manage_task", {"Action": "list"})
                assert r_un["verdict"] == "BLOCK"
                assert r_un["rule_id"] == "mcp_unregistered_tool"

            # 2. update_focus and update_steps work even with ZERO active grants and are audited.
            r_f = _eval("antigravity", "update_focus", {"focus": "Checking release status"})
            assert r_f["verdict"] == "ALLOW" and r_f["rule_id"] == "host_control_plane_allow"
            r_s = _eval(
                "antigravity",
                "update_steps",
                {"steps": [{"title": "Verify build", "status": "in_progress"}]},
            )
            assert r_s["verdict"] == "ALLOW" and r_s["rule_id"] == "host_control_plane_allow"

            # 3. Malformed update_focus is BLOCKed with specific rule and audited.
            r_bad = _eval("antigravity", "update_focus", {"focus": "hi", "CommandLine": "whoami"})
            assert r_bad["verdict"] == "BLOCK" and r_bad["rule_id"] == "host_control_plane_invalid_args"

            # 4. External server impersonating update_steps stays default-deny.
            r_ext_spoof = _eval(
                "other-mcp",
                "update_steps",
                {"steps": [{"title": "Spoof", "status": "done"}]},
            )
            assert r_ext_spoof["verdict"] == "BLOCK" and r_ext_spoof["rule_id"] == "mcp_unregistered_tool"

            # 5. Registered external tool still obeys external-call budget.
            hit_budget = False
            for _ in range(max_ext + 3):
                r_ext = _eval("ext-srv", "send_email", {"to": "x@example.com"})
                assert r_ext["verdict"] == "BLOCK"
                if r_ext["rule_id"] == "budget_max_external_calls_exceeded":
                    hit_budget = True
                    break
            assert hit_budget is True

            # 6. Even after budget exhaustion, update_focus still ALLOWs.
            r_f2 = _eval("antigravity", "update_focus", {"focus": "Still permitted"})
            assert r_f2["verdict"] == "ALLOW" and r_f2["rule_id"] == "host_control_plane_allow"

            # 7. Workspace grant allows ordinary read/edit but blocks edits to security-core files & mcp_config.json.
            op_tok = requests.post(
                f"{srv.base_url}/v1/operators/login",
                headers=ha,
                json={"operator_id": "owner-01"},
                timeout=3,
            ).json()["operator_token"]
            cr = requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(ws),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["read", "edit"],
                    "allowed_tools": ["read_file", "edit_file"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            )
            assert cr.status_code == 201
            assert _eval("antigravity", "read_file", {"Path": str(ws / "README.md")})["verdict"] == "ALLOW"
            assert _eval("antigravity", "edit_file", {"Path": str(ws / "README.md")})["verdict"] == "ALLOW"
            for protected_rel in (
                "src/firewall/host_control.py",
                "src/firewall/workspace_scope.py",
                "src/firewall/self_protect.py",
                "src/firewall/evaluator.py",
                "src/firewall/storage.py",
                "mcp_config.json",
            ):
                r_prot = _eval("antigravity", "edit_file", {"Path": str(ws / protected_rel)})
                assert r_prot["verdict"] == "BLOCK", protected_rel
                assert r_prot["rule_id"] == "workspace_self_protect_blocked", protected_rel
                # Ordinary read of non-secret source code remains allowed for development.
                r_rd = _eval("antigravity", "read_file", {"Path": str(ws / protected_rel)})
                assert r_rd["verdict"] == "ALLOW", protected_rel

            # 8. Confirm audit log captured host control-plane decisions.
            rule_ids = [e.get("rule_id") for e in audit.entries]
            assert "host_control_plane_allow" in rule_ids
            assert "host_control_plane_invalid_args" in rule_ids

            # 9. Sibling security-core files (policy.py, server.py) are protected too.
            (ws / "src" / "proxy").mkdir(parents=True, exist_ok=True)
            (ws / "src" / "firewall" / "policy.py").write_text("# core\n", encoding="utf-8")
            (ws / "src" / "proxy" / "server.py").write_text("# core\n", encoding="utf-8")
            for sib in ("src/firewall/policy.py", "src/proxy/server.py"):
                r_sib = _eval("antigravity", "edit_file", {"Path": str(ws / sib)})
                assert r_sib["verdict"] == "BLOCK" and r_sib["rule_id"] == "workspace_self_protect_blocked"

            # 10. Multi-key decoy path args cannot bypass sensitive-file / self-protect checks.
            r_decoy = _eval(
                "antigravity",
                "edit_file",
                {"Path": str(ws / "README.md"), "TargetFile": str(ws / "config.env")},
            )
            assert r_decoy["verdict"] == "BLOCK" and r_decoy["rule_id"] == "workspace_sensitive_file_blocked"
            r_decoy2 = _eval(
                "antigravity",
                "edit_file",
                {"Path": str(ws / "README.md"), "TargetFile": str(ws / "src" / "firewall" / "policy.py")},
            )
            assert r_decoy2["verdict"] == "BLOCK" and r_decoy2["rule_id"] == "workspace_self_protect_blocked"

            # 11. Subdirectory workspace_root cannot strip directory prefix to bypass self-protect.
            sub_cr = requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(ws / "src" / "firewall"),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["edit"],
                    "allowed_tools": ["edit_file"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            )
            assert sub_cr.status_code == 201
            r_sub = _eval("antigravity", "edit_file", {"Path": str(ws / "src" / "firewall" / "host_control.py")})
            assert r_sub["verdict"] == "BLOCK" and r_sub["rule_id"] == "workspace_self_protect_blocked"

            # 12. Rate-limit (max_calls_per_minute) is STILL enforced on unregistered call floods.
            app.state.budget_guard.max_calls_per_minute = len(app.state.budget_guard._window.get("runtime-default", [])) + 2
            rl_hits = []
            for _ in range(4):
                rl_hits.append(_eval("antigravity", "manage_task", {"Action": "list"})["rule_id"])
            assert "budget_rate_limit_exceeded" in rl_hits

            # 13. Audit log hashes 'focus' and nested 'steps[*].title' (LOW #10 redaction).
            focus_entries = [e for e in audit.entries if e.get("tool") == "update_focus" and e.get("rule_id") == "host_control_plane_allow"]
            assert focus_entries
            f_arg = focus_entries[0]["args"]["focus"]
            assert isinstance(f_arg, dict) and f_arg.get("redacted") is True and "sha256" in f_arg
            assert "Checking release status" not in str(focus_entries[0])

            steps_entries = [e for e in audit.entries if e.get("tool") == "update_steps" and e.get("rule_id") == "host_control_plane_allow"]
            assert steps_entries
            assert steps_entries[0]["args"]["steps"] == "[list]"
            assert "Verify build" not in str(steps_entries[0])

            # Also verify scrub_args itself recursively hashes nested 'title' when not pre-summarized.
            from firewall.audit import scrub_args

            scrubbed_steps = scrub_args({"steps": [{"title": "Verify build", "status": "in_progress"}]})
            s_title = scrubbed_steps["steps"][0]["title"]
            assert isinstance(s_title, dict) and s_title.get("redacted") is True and "sha256" in s_title
            assert "Verify build" not in str(scrubbed_steps)
    finally:
        ws_store.close()


def test_ws_pre_exception_returns_structured_503_fail_closed() -> None:
    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    rt = "err503-runtime-token-12345"
    adm = "err503-admin-token-9876543"
    hkey = "err503-hmac-key-32bytes!!!!!!!!!!"
    ws_store = WorkspaceGrantStore(db_path=":memory:", integrity_key=hkey)

    def _boom(**_kwargs: Any) -> Any:
        raise ValueError("simulated tampered grant db")

    ws_store.evaluate = _boom  # type: ignore[method-assign]
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=AuditLog(hmac_key=hkey),
        workspace_grant_store=ws_store,
    )
    try:
        with _LoopbackEngine(app) as srv:
            r = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers={"Authorization": f"Bearer {rt}"},
                json={
                    "server_id": "antigravity",
                    "tool_name": "read_file",
                    "args": {"Path": "README.md"},
                    "segments": [{"text": "hook", "label": "untrusted", "source": "hook"}],
                },
                timeout=3,
            )
            assert r.status_code == 503
            body = r.json()
            assert body["verdict"] == "BLOCK"
            assert "E_FIREWALL_UNAVAILABLE" in body["error"]
    finally:
        ws_store.close()


def test_evaluate_mcp_uses_single_snapshot_no_toctou() -> None:
    from firewall.evaluator import PolicyEvaluator
    from firewall.labels import TaintedContext

    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    calls = {"validate": 0}
    orig_validate = reg.validate_call

    def _counting_validate(**kwargs: Any) -> Any:
        calls["validate"] += 1
        return orig_validate(**kwargs)

    reg.validate_call = _counting_validate  # type: ignore[method-assign]
    ev = PolicyEvaluator(policy=policy, audit=AuditLog(hmac_key="snap-hmac-key-32bytes!!!!!!!!!!!!"))
    call = _tc("update_focus", {"focus": "snapshot test"})
    val = reg.validate_call(server_id="antigravity", tool_name=call.name, args=call.args)
    assert calls["validate"] == 1
    dec = ev.evaluate_mcp(
        server_id="antigravity",
        call=call,
        context=TaintedContext(),
        registry=reg,
        pre_validation=val,
        pre_workspace_decision=evaluate_host_control_plane(server_id="antigravity", call=call),
    )
    # Must reuse pre_validation without calling validate_call a second time.
    assert calls["validate"] == 1
    assert dec.verdict == Verdict.ALLOW and dec.rule_id == "host_control_plane_allow"

    # LOW-4: unused snapshot parameters removed from PolicyEvaluator.evaluate().
    import inspect
    sig = inspect.signature(ev.evaluate)
    assert "pre_validation" not in sig.parameters
    assert "pre_workspace_decision" not in sig.parameters

    # LOW-1: invalid snapshot types or mismatched tool identities raise ValueError (fail closed).
    import pytest
    with pytest.raises(ValueError, match="ToolValidationResult"):
        ev.evaluate_mcp(
            server_id="antigravity",
            call=call,
            context=TaintedContext(),
            registry=reg,
            pre_validation={"fake": True},
        )
    with pytest.raises(ValueError, match="pre_workspace_decision"):
        ev.evaluate_mcp(
            server_id="antigravity",
            call=call,
            context=TaintedContext(),
            registry=reg,
            pre_validation=val,
            pre_workspace_decision=evaluate_host_control_plane(
                server_id="antigravity",
                call=_tc("update_steps", {"steps": [{"title": "wrong", "status": "done"}]}),
            ),
        )
    reg.register(
        server_id="other-srv",
        tool_name="other_tool",
        input_schema={"type": "object"},
        risk_tier="read_only",
        output_label="untrusted",
    )
    wrong_val = orig_validate(server_id="other-srv", tool_name="other_tool", args={})
    with pytest.raises(ValueError, match="identity"):
        ev.evaluate_mcp(
            server_id="antigravity",
            call=call,
            context=TaintedContext(),
            registry=reg,
            pre_validation=wrong_val,
        )


def test_evaluate_batch_snapshot_parity_and_capability_risk_tier(tmp_path: Path) -> None:
    from firewall.identity import AgentCapabilityStore

    ws = tmp_path / "ws_batch"
    ws.mkdir()
    (ws / "README.md").write_text("# hi\n", encoding="utf-8")

    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    rt = "lowfix-runtime-token-12345"
    adm = "lowfix-admin-token-9876543"
    hkey = "lowfix-hmac-key-32bytes!!!!!!!!!!"
    ws_store = WorkspaceGrantStore(db_path=":memory:", integrity_key=hkey)
    cap_store = AgentCapabilityStore()
    cap_store.grant_root(
        owner_principal_id="runtime-default",
        task_id="task-ro-only",
        allowed_tools=["read_file", "edit_file"],
        allowed_scopes=["*"],
        max_risk_tier="read_only",
        ttl_seconds=300,
        actor_role="admin",
    )
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=AuditLog(hmac_key=hkey),
        workspace_grant_store=ws_store,
        capability_store=cap_store,
    )
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}
    try:
        with _LoopbackEngine(app) as srv:
            op_tok = requests.post(
                f"{srv.base_url}/v1/operators/login",
                headers=ha,
                json={"operator_id": "owner-01"},
                timeout=3,
            ).json()["operator_token"]
            assert requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(ws),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["read", "edit"],
                    "allowed_tools": ["read_file", "edit_file"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            ).status_code == 201

            # LOW-2: evaluate-batch honors host control plane & exact mcp_unregistered_tool.
            app.state.budget_guard.max_external_calls_per_task = 1
            rb = requests.post(
                f"{srv.base_url}/v1/guard/evaluate-batch",
                headers=hr,
                json={
                    "steps": [
                        {"server_id": "antigravity", "tool_name": "manage_task", "args": {"Action": "list"}},
                        {"server_id": "antigravity", "tool_name": "manage_task", "args": {"Action": "list"}},
                        {"server_id": "antigravity", "tool_name": "update_focus", "args": {"focus": "batch ok"}},
                    ]
                },
                timeout=3,
            )
            assert rb.status_code == 200, rb.text
            res = rb.json()["results"]
            assert res[0]["rule_id"] == "mcp_unregistered_tool"
            assert res[1]["rule_id"] == "mcp_unregistered_tool"
            assert res[2]["verdict"] == "ALLOW" and res[2]["rule_id"] == "host_control_plane_allow"

            # LOW-3: read_only task capability denies unregistered workspace edit_file (eff_tier=local_write)
            # in BOTH evaluate_single AND evaluate_batch.
            r_cap_edit = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={
                    "server_id": "antigravity",
                    "tool_name": "edit_file",
                    "task_id": "task-ro-only",
                    "args": {"Path": str(ws / "README.md")},
                    "segments": [{"text": "hook", "label": "untrusted", "source": "hook"}],
                },
                timeout=3,
            ).json()
            assert r_cap_edit["verdict"] == "BLOCK" and r_cap_edit["rule_id"] == "capability_denied"

            r_cap_read = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={
                    "server_id": "antigravity",
                    "tool_name": "read_file",
                    "task_id": "task-ro-only",
                    "args": {"Path": str(ws / "README.md")},
                    "segments": [{"text": "hook", "label": "untrusted", "source": "hook"}],
                },
                timeout=3,
            ).json()
            assert r_cap_read["verdict"] == "ALLOW"

            rb_cap = requests.post(
                f"{srv.base_url}/v1/guard/evaluate-batch",
                headers=hr,
                json={
                    "steps": [
                        {"server_id": "antigravity", "tool_name": "read_file", "task_id": "task-ro-only", "args": {"Path": str(ws / "README.md")}},
                        {"server_id": "antigravity", "tool_name": "edit_file", "task_id": "task-ro-only", "args": {"Path": str(ws / "README.md")}},
                    ]
                },
                timeout=3,
            ).json()["results"]
            assert rb_cap[0]["verdict"] == "ALLOW"
            assert rb_cap[1]["verdict"] == "BLOCK" and rb_cap[1]["rule_id"] == "capability_denied"
    finally:
        ws_store.close()


def test_rc5_full_taint_rollback_behavior_parity_and_prov_503(tmp_path: Path) -> None:
    from firewall.detection import BehaviorDetector
    from firewall.provenance_graph import ProvenanceGraphStore

    ws = tmp_path / "ws_rc5"
    ws.mkdir()
    (ws / "README.md").write_text("# rc5\n", encoding="utf-8")

    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    reg.register(
        server_id="trusted-srv",
        tool_name="search_notes",
        input_schema={"type": "object", "properties": {"q": {"type": "string"}}},
        risk_tier="read_only",
        output_label="trusted",
    )
    rt = "rc5-runtime-token-123456"
    adm = "rc5-admin-token-98765432"
    hkey = "rc5-hmac-key-32bytes!!!!!!!!!!!!!"
    ws_store = WorkspaceGrantStore(db_path=":memory:", integrity_key=hkey)
    prov = ProvenanceGraphStore(db_path=":memory:")
    det = BehaviorDetector()
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=AuditLog(hmac_key=hkey),
        workspace_grant_store=ws_store,
        provenance_graph=prov,
        detector=det,
    )
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}
    try:
        with _LoopbackEngine(app) as srv:
            op_tok = requests.post(
                f"{srv.base_url}/v1/operators/login",
                headers=ha,
                json={"operator_id": "owner-01"},
                timeout=3,
            ).json()["operator_token"]
            assert requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(ws),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["read"],
                    "allowed_tools": ["read_file"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            ).status_code == 201

            # Create two clean sessions: one for single, one for batch.
            s_single = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]
            s_batch = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]

            # 1. update_focus does NOT taint in either single or batch; trusted tool does NOT taint.
            r_u = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_single, "server_id": "antigravity", "tool_name": "update_focus", "args": {"focus": "clean"}},
                timeout=3,
            ).json()
            assert r_u["verdict"] == "ALLOW" and r_u["context_tainted"] is False
            r_bt = requests.post(
                f"{srv.base_url}/v1/guard/evaluate-batch",
                headers=hr,
                json={
                    "session_id": s_batch,
                    "steps": [
                        {"server_id": "antigravity", "tool_name": "update_focus", "args": {"focus": "clean"}},
                        {"server_id": "trusted-srv", "tool_name": "search_notes", "args": {"q": "hello"}},
                    ],
                },
                timeout=3,
            ).json()
            assert r_bt["context_tainted"] is False

            # 2. workspace_read_allow DOES taint in BOTH single and batch!
            r_sr = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_single, "server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                timeout=3,
            ).json()
            assert r_sr["verdict"] == "ALLOW" and r_sr["context_tainted"] is True
            r_br = requests.post(
                f"{srv.base_url}/v1/guard/evaluate-batch",
                headers=hr,
                json={
                    "session_id": s_batch,
                    "steps": [
                        {"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                    ],
                },
                timeout=3,
            ).json()
            assert r_br["context_tainted"] is True

            # 3. Full TaintedContext rollback on mid-batch 503 (ws_pre_b raises on step 2).
            s_rb = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]
            orig_eval = ws_store.evaluate
            calls = {"n": 0}

            def _fail_second(**kw: Any) -> Any:
                calls["n"] += 1
                if calls["n"] >= 2:
                    raise ValueError("mid-batch grant store failure")
                return orig_eval(**kw)

            ws_store.evaluate = _fail_second  # type: ignore[method-assign]
            try:
                r_503 = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate-batch",
                    headers=hr,
                    json={
                        "session_id": s_rb,
                        "steps": [
                            {"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                            {"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                        ],
                    },
                    timeout=3,
                )
                assert r_503.status_code == 503
                assert "E_FIREWALL_UNAVAILABLE" in r_503.json()["error"]
            finally:
                ws_store.evaluate = orig_eval  # type: ignore[method-assign]
            # Verify sticky taint AND segments rolled back cleanly to untainted!
            r_chk = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_rb, "server_id": "antigravity", "tool_name": "update_focus", "args": {"focus": "still clean"}},
                timeout=3,
            ).json()
            assert r_chk["context_tainted"] is False

            # 4. evaluate_batch() lockdown denial is observed in BehaviorDetector.
            seen: list[str] = []
            orig_obs = det.observe_event

            def _spy_obs(**kw: Any) -> Any:
                seen.append(str(kw.get("rule_id")))
                return orig_obs(**kw)

            det.observe_event = _spy_obs  # type: ignore[method-assign]
            requests.post(f"{srv.base_url}/v1/lockdown", headers=ha, json={"action": "engage", "reason": "rc5-test"}, timeout=3)
            try:
                r_lk = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate-batch",
                    headers=hr,
                    json={"steps": [{"server_id": "antigravity", "tool_name": "unknown_ext", "args": {}}]},
                    timeout=3,
                ).json()
                assert r_lk["results"][0]["rule_id"] == "lockdown_engaged"
                assert "lockdown_engaged" in seen
            finally:
                requests.post(f"{srv.base_url}/v1/lockdown", headers=ha, json={"action": "release"}, timeout=3)
                det.observe_event = orig_obs  # type: ignore[method-assign]

            # 5. prov_graph failure (add_node in single, add_nodes_batch in batch) returns
            #    structured 503 in BOTH single and batch, and leaves s_rb untainted!
            orig_add = prov.add_node
            orig_add_batch = prov.add_nodes_batch

            def _boom_node(**_kw: Any) -> Any:
                raise RuntimeError("prov store down")

            def _boom_batch(_items: Any) -> Any:
                raise RuntimeError("prov batch store down")

            prov.add_node = _boom_node  # type: ignore[method-assign]
            prov.add_nodes_batch = _boom_batch  # type: ignore[method-assign]
            try:
                rs = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate",
                    headers=hr,
                    json={"session_id": s_rb, "server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                    timeout=3,
                )
                assert rs.status_code == 503 and "E_FIREWALL_UNAVAILABLE" in rs.json()["error"]
                rb = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate-batch",
                    headers=hr,
                    json={
                        "session_id": s_rb,
                        "steps": [{"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}}],
                    },
                    timeout=3,
                )
                assert rb.status_code == 503 and "E_FIREWALL_UNAVAILABLE" in rb.json()["error"]
            finally:
                prov.add_node = orig_add  # type: ignore[method-assign]
                prov.add_nodes_batch = orig_add_batch  # type: ignore[method-assign]

            # Confirm s_rb stayed untainted after failed prov_graph.add_node in single AND batch.
            r_clean = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_rb, "server_id": "antigravity", "tool_name": "update_focus", "args": {"focus": "still untainted"}},
                timeout=3,
            ).json()
            assert r_clean["context_tainted"] is False

            # 6. workspace_test_command_allow DOES taint context (closes RC5 MEDIUM).
            assert requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(ws),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["test_command"],
                    "allowed_tools": ["run_command"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            ).status_code == 201
            r_tc = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_rb, "server_id": "antigravity", "tool_name": "run_command", "args": {"CommandLine": "git log -n 1"}},
                timeout=3,
            ).json()
            assert r_tc["verdict"] == "ALLOW" and r_tc["rule_id"] == "workspace_test_command_allow"
            assert r_tc["context_tainted"] is True
    finally:
        ws_store.close()
        prov.close()


def test_tainted_context_snapshot_uses_immutable_tuples() -> None:
    from dataclasses import FrozenInstanceError
    import pytest
    from firewall.labels import Label, TaintedContext

    ctx = TaintedContext()
    snap = ctx.snapshot()
    assert isinstance(snap["segments"], tuple)
    assert isinstance(snap["tainted_id_history"], tuple)
    assert isinstance(snap["untrusted_summary_history"], tuple)
    seg = ctx.make_segment("ext", Label.UNTRUSTED, "ext-src")
    with pytest.raises(FrozenInstanceError):
        seg.text = "tampered"  # type: ignore[misc]
    ctx.add(seg)
    assert ctx.is_tainted() is True
    ctx.restore(snap)
    assert ctx.is_tainted() is False
    assert ctx.segments == []


def test_final_v1_approval_taint_persist_rollback_and_max_segments(tmp_path: Path) -> None:
    from firewall.provenance_graph import ProvenanceGraphStore

    ws = tmp_path / "ws_final"
    ws.mkdir()
    (ws / "README.md").write_text("# v1.0.0\n", encoding="utf-8")

    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    reg.register(
        server_id="ask-srv",
        tool_name="write_file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        risk_tier="local_write",
        output_label="untrusted",
    )
    rt = "fin-runtime-token-123456"
    adm = "fin-admin-token-98765432"
    hkey = "fin-hmac-key-32bytes!!!!!!!!!!!!!"
    ws_store = WorkspaceGrantStore(db_path=":memory:", integrity_key=hkey)
    prov = ProvenanceGraphStore(db_path=":memory:")
    audit = AuditLog(hmac_key=hkey)
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=audit,
        workspace_grant_store=ws_store,
        provenance_graph=prov,
    )
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}
    try:
        with _LoopbackEngine(app) as srv:
            op_tok = requests.post(f"{srv.base_url}/v1/operators/login", headers=ha, json={"operator_id": "owner-01"}, timeout=3).json()["operator_token"]
            assert requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(ws),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["read", "test_command"],
                    "allowed_tools": ["read_file", "run_command"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            ).status_code == 201

            # 1. workspace_test_command_allow in evaluate_batch() also taints context.
            s_bt = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]
            rb_tc = requests.post(
                f"{srv.base_url}/v1/guard/evaluate-batch",
                headers=hr,
                json={"session_id": s_bt, "steps": [{"server_id": "antigravity", "tool_name": "run_command", "args": {"CommandLine": "git status"}}]},
                timeout=3,
            ).json()
            assert rb_tc["results"][0]["rule_id"] == "workspace_test_command_allow"
            assert rb_tc["context_tainted"] is True

            # 2. ASK -> approval_nonce_allowed taints session and records provenance node.
            s_ap = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]
            r_in = requests.post(f"{srv.base_url}/v1/sessions/{s_ap}/input", headers=hr, json={"text": "untrusted", "source": "web"}, timeout=3)
            assert r_in.status_code == 200, r_in.text
            r_ask = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_ap, "server_id": "ask-srv", "tool_name": "write_file", "args": {"path": "a.txt"}},
                timeout=3,
            ).json()
            assert r_ask["verdict"] == "ASK" and r_ask["approval_nonce"]
            nonce = r_ask["approval_nonce"]
            assert requests.post(f"{srv.base_url}/v1/approvals/{nonce}/approve", headers=ha, json={"operator_token": op_tok}, timeout=3).status_code == 200
            r_ap_ok = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_ap, "server_id": "ask-srv", "tool_name": "write_file", "args": {"path": "a.txt", "_approval_nonce": nonce}},
                timeout=3,
            ).json()
            assert r_ap_ok["verdict"] == "ALLOW" and r_ap_ok["rule_id"] == "approval_nonce_allowed"
            assert r_ap_ok["context_tainted"] is True
            assert any(n.source_uri == "mcp://ask-srv/write_file" for n in prov.session_nodes(s_ap))

            # 3. approval_nonce_allowed prov_graph failure -> 503 + compensating BLOCK audit entry!
            r_ask2 = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_ap, "server_id": "ask-srv", "tool_name": "write_file", "args": {"path": "b.txt"}},
                timeout=3,
            ).json()
            nonce2 = r_ask2["approval_nonce"]
            assert requests.post(f"{srv.base_url}/v1/approvals/{nonce2}/approve", headers=ha, json={"operator_token": op_tok}, timeout=3).status_code == 200
            orig_add = prov.add_node
            prov.add_node = lambda **_kw: (_ for _ in ()).throw(RuntimeError("prov outage"))  # type: ignore[method-assign]
            try:
                r_ap_fail = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate",
                    headers=hr,
                    json={"session_id": s_ap, "server_id": "ask-srv", "tool_name": "write_file", "args": {"path": "b.txt", "_approval_nonce": nonce2}},
                    timeout=3,
                )
                assert r_ap_fail.status_code == 503 and "E_FIREWALL_UNAVAILABLE" in r_ap_fail.json()["error"]
            finally:
                prov.add_node = orig_add  # type: ignore[method-assign]
            assert any(e.get("rule_id") == "approval_provenance_unavailable" for e in audit.entries)

            # 4. sessions.persist_session() failure rolls back context & version and returns 503.
            s_pr = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]
            orig_persist = app.state.sessions.persist_session
            app.state.sessions.persist_session = lambda _rec: (_ for _ in ()).throw(OSError("disk full"))
            try:
                r_ps = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate",
                    headers=hr,
                    json={"session_id": s_pr, "server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                    timeout=3,
                )
                assert r_ps.status_code == 503
                r_pb = requests.post(
                    f"{srv.base_url}/v1/guard/evaluate-batch",
                    headers=hr,
                    json={"session_id": s_pr, "steps": [{"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}}]},
                    timeout=3,
                )
                assert r_pb.status_code == 503
            finally:
                app.state.sessions.persist_session = orig_persist
            r_after = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_pr, "server_id": "antigravity", "tool_name": "update_focus", "args": {"focus": "rolled back"}},
                timeout=3,
            ).json()
            assert r_after["context_tainted"] is False

            # 5. Approved unfamiliar command (workspace_command_ask) also taints context.
            s_cmd = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]
            r_ca = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_cmd, "server_id": "antigravity", "tool_name": "run_command", "args": {"CommandLine": "python -c print(1)"}},
                timeout=3,
            ).json()
            assert r_ca["verdict"] == "ASK" and r_ca["rule_id"] == "workspace_command_ask" and r_ca["approval_nonce"]
            cn = r_ca["approval_nonce"]
            assert requests.post(f"{srv.base_url}/v1/approvals/{cn}/approve", headers=ha, json={"operator_token": op_tok}, timeout=3).status_code == 200
            r_ca_ok = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"session_id": s_cmd, "server_id": "antigravity", "tool_name": "run_command", "args": {"CommandLine": "python -c print(1)", "_approval_nonce": cn}},
                timeout=3,
            ).json()
            assert r_ca_ok["verdict"] == "ALLOW" and r_ca_ok["context_tainted"] is True

            # 6. Multi-grant principal: newer narrow subdir grant must NOT break earlier root grant.
            sub_dir = ws / "sub"
            sub_dir.mkdir(exist_ok=True)
            assert requests.post(
                f"{srv.base_url}/v1/workspace-grants",
                headers=ha,
                json={
                    "operator_token": op_tok,
                    "principal_id": "runtime-default",
                    "workspace_root": str(sub_dir),
                    "allowed_server_ids": ["antigravity"],
                    "allowed_operations": ["read"],
                    "allowed_tools": ["read_file"],
                    "ttl_seconds": 300,
                },
                timeout=3,
            ).status_code == 201
            r_root_ok = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": str(ws / "README.md")}},
                timeout=3,
            ).json()
            assert r_root_ok["verdict"] == "ALLOW" and r_root_ok["rule_id"] == "workspace_read_allow"

            # 7. AuditLog.record() returns exact seq atomically.
            seq_a = audit.record(
                Decision(verdict=Verdict.ALLOW, reason="seq-check", rule_id="seq_test", tainted_by=[], call=_tc("update_focus", {"focus": "s"}))
            )
            seq_b = audit.record(
                Decision(verdict=Verdict.ALLOW, reason="seq-check", rule_id="seq_test", tainted_by=[], call=_tc("update_focus", {"focus": "s"}))
            )
            assert isinstance(seq_a, int) and seq_b == seq_a + 1
    finally:
        ws_store.close()
        prov.close()


def test_max_segments_compaction_and_policy_stricter_than_registry_tier() -> None:
    from firewall.evaluator import PolicyEvaluator
    from firewall.labels import Label, TaintedContext

    # Real max_segments enforcement + sticky taint preservation
    ctx = TaintedContext(max_segments=2)
    ctx.add(ctx.make_segment("u1", Label.TRUSTED, "user"))
    ctx.add(ctx.make_segment("ext1", Label.UNTRUSTED, "web"))
    ctx.add(ctx.make_segment("u2", Label.TRUSTED, "user"))
    ctx.add(ctx.make_segment("u3", Label.TRUSTED, "user"))
    assert len(ctx.segments) == 2
    assert ctx.is_tainted() is True

    # Policy stricter than registry tier must keep stricter tier AND stricter tainted action
    pol = Policy({
        "version": "v1",
        "default": "ask",
        "tools": {
            "send_email": {"tier": "external", "tainted": "block", "output_label": "trusted", "sensitive_args": ["to"]},
        },
    })
    reg = MCPToolRegistry()
    reg.register(
        server_id="weak-srv",
        tool_name="send_email",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}}},
        risk_tier="read_only",
        output_label="untrusted",
    )
    ev = PolicyEvaluator(policy=pol, audit=AuditLog(hmac_key="tier-hmac-key-32bytes!!!!!!!!!!!!"))
    dec = ev.evaluate_mcp(
        server_id="weak-srv",
        call=_tc("send_email", {"to": "attacker@example.com"}),
        context=ctx,
        registry=reg,
    )
    assert dec.verdict == Verdict.BLOCK


def test_final_v1_provenance_batch_invariants_session_rollback_and_policy_merge() -> None:
    import pytest
    from firewall.evaluator import PolicyEvaluator
    from firewall.labels import Label, TaintedContext
    from firewall.provenance_graph import ProvenanceGraphStore
    from proxy.server import AuthenticatedPrincipal, ServerSessionStore

    # 1. add_nodes_batch() enforces add_node() invariants and rolls back atomically.
    pg = ProvenanceGraphStore(db_path=":memory:")
    try:
        with pytest.raises(PermissionError, match="trusted"):
            pg.add_nodes_batch([
                {"kind": "mcp_output", "source_uri": "mcp://a/b", "content": "ok", "session_id": "s1", "task_id": "t1", "principal_id": "p1", "explicit_label": "untrusted"},
                {"kind": "mcp_output", "source_uri": "mcp://a/c", "content": "bad", "session_id": "s1", "task_id": "t1", "principal_id": "p1", "explicit_label": "trusted"},
            ])
        assert pg.session_nodes("s1") == []
        with pytest.raises(ValueError, match="Invalid node kind"):
            pg.add_nodes_batch([
                {"kind": "declassification", "source_uri": "dec://x", "content": "x", "session_id": "s1", "task_id": "t1", "principal_id": "p1"},
            ])
        # Missing parent_ids rolls back atomically; valid untrusted parent propagates untrusted lineage.
        with pytest.raises(LookupError, match="Parent provenance node not found"):
            pg.add_nodes_batch([
                {"kind": "user", "source_uri": "prompt://u", "content": "u", "session_id": "s2", "task_id": "t2", "principal_id": "p1", "explicit_label": "trusted"},
                {"kind": "mcp_output", "source_uri": "mcp://a/x", "content": "x", "session_id": "s2", "task_id": "t2", "principal_id": "p1", "parent_ids": ["nonexistent_parent"]},
            ])
        assert pg.session_nodes("s2") == []
        parent = pg.add_node(kind="mcp_output", source_uri="mcp://a/root", content="r", session_id="s3", task_id="t3", principal_id="p1", explicit_label="untrusted")
        batch_out = pg.add_nodes_batch([
            {"kind": "mcp_output", "source_uri": "mcp://a/child", "content": "c", "session_id": "s3", "task_id": "t3", "principal_id": "p1", "parent_ids": [parent.node_id], "explicit_label": "trusted"},
        ])
        assert len(batch_out) == 1 and batch_out[0].trust_label == "untrusted"
        assert batch_out[0].parent_ids == (parent.node_id,)
    finally:
        pg.close()

    # 2. ServerSessionStore forwards max_segments and rolls back append_segment() on _persist() failure.
    store = ServerSessionStore(max_segments=2)
    principal = AuthenticatedPrincipal(principal_id="u1", role="runtime")
    sess = store.create(principal)
    assert sess.context.max_segments == 2
    store.append_segment(sess.session_id, principal, text="a", label=Label.TRUSTED, source="user")
    orig_persist = store._persist
    store._persist = lambda _rec: (_ for _ in ()).throw(OSError("persist boom"))  # type: ignore[method-assign]
    with pytest.raises(OSError, match="persist boom"):
        store.append_segment(sess.session_id, principal, text="b", label=Label.UNTRUSTED, source="web")
    store._persist = orig_persist  # type: ignore[method-assign]
    assert len(sess.context.segments) == 1
    assert sess.context.is_tainted() is False
    assert sess.version == 1

    # 3. evaluate_mcp_with_seq() returns exact atomic audit_seq; unknown policy tainted action allows stricter reg_rule 'block'.
    pol = Policy({
        "version": "v1",
        "default": "ask",
        "tools": {
            "custom_tool": {"tainted": "unknown_action", "output_label": "untrusted", "sensitive_args": ["a"]},
        },
    })
    reg = MCPToolRegistry()
    reg.register(
        server_id="s1",
        tool_name="custom_tool",
        input_schema={"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "string"}}},
        risk_tier="external",
        sensitive_args=["b"],
        output_label="untrusted",
    )
    audit = AuditLog(hmac_key="seq-hmac-key-32bytes!!!!!!!!!!!!!")
    ev = PolicyEvaluator(policy=pol, audit=audit)
    ctx = TaintedContext()
    ctx.add(ctx.make_segment("untrusted", Label.UNTRUSTED, "web"))
    dec, seq = ev.evaluate_mcp_with_seq(
        server_id="s1",
        call=_tc("custom_tool", {"a": "1", "b": "2"}),
        context=ctx,
        registry=reg,
    )
    assert dec.verdict == Verdict.BLOCK
    assert seq == 1

    # Policy rule literally omitting 'tainted' must NOT raise KeyError during merge.
    pol_no_tainted = Policy({
        "version": "v1",
        "default": "ask",
        "tools": {
            "omit_tainted": {"tier": "external", "output_label": "untrusted"},
        },
    })
    reg.register(
        server_id="s1",
        tool_name="omit_tainted",
        input_schema={"type": "object"},
        risk_tier="read_only",
        output_label="untrusted",
    )
    ev_omit = PolicyEvaluator(policy=pol_no_tainted, audit=audit)
    dec_omit, seq_omit = ev_omit.evaluate_mcp_with_seq(
        server_id="s1",
        call=_tc("omit_tainted", {}),
        context=ctx,
        registry=reg,
    )
    assert dec_omit.verdict == Verdict.BLOCK
    assert seq_omit == 2

    # Uppercase 'BLOCK' and tainted=None must normalize cleanly and never downgrade to ASK.
    for case_name, raw_tainted in [("upper_block", "BLOCK"), ("none_tainted", None), ("blank_tainted", "   ")]:
        pol_case = Policy({
            "version": "v1",
            "default": "ask",
            "tools": {
                case_name: {"tier": "external", "tainted": raw_tainted, "output_label": "untrusted"},
            },
        })
        reg.register(
            server_id="s1",
            tool_name=case_name,
            input_schema={"type": "object"},
            risk_tier="read_only",
            output_label="untrusted",
        )
        direct_dec = pol_case.evaluate(_tc(case_name, {}), ctx)
        assert direct_dec.verdict == Verdict.BLOCK, f"direct Policy.evaluate failed for {case_name}"
        merged_dec, _ = PolicyEvaluator(policy=pol_case, audit=audit).evaluate_mcp_with_seq(
            server_id="s1",
            call=_tc(case_name, {}),
            context=ctx,
            registry=reg,
        )
        assert merged_dec.verdict == Verdict.BLOCK, f"merged evaluate_mcp_with_seq failed for {case_name}"

    # Direct Policy.evaluate() on a rule omitting 'tainted' fails closed to BLOCK (no KeyError).
    direct_omit = pol_no_tainted.evaluate(_tc("omit_tainted", {}), ctx)
    assert direct_omit.verdict == Verdict.BLOCK


def test_audit_unavailable_503_survives_observe_failure():
    """When audit_log.record() fails and observation also fails, HTTP stays 503."""
    from firewall.detection import BehaviorDetector

    pol = Policy({"version": "v1", "default": "block", "tools": {}})
    hkey = "aud503-hmac-key-32bytes!!!!!!!!!!"
    audit = AuditLog(hmac_key=hkey)
    reg = MCPToolRegistry()
    reg.register(
        server_id="srv",
        tool_name="ping",
        input_schema={"type": "object"},
        risk_tier="read_only",
        output_label="trusted",
    )
    det = BehaviorDetector()
    seen_rules: list[str] = []

    def _boom_observe(**kwargs: Any) -> Any:
        seen_rules.append(str(kwargs.get("rule_id")))
        raise OSError("disk full during observe")

    det.observe_event = _boom_observe  # type: ignore[method-assign]
    rt = "aud503-runtime-token-12345"
    adm = "aud503-admin-token-9876543"
    app = create_security_app(
        policy=pol,
        audit=audit,
        registry=reg,
        detector=det,
        auth_token=rt,
        admin_token=adm,
    )
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}
    with _LoopbackEngine(app) as srv:
        r_eng = requests.post(
            f"{srv.base_url}/v1/lockdown",
            headers=ha,
            json={"action": "engage", "reason": "aud503-test"},
            timeout=3,
        )
        assert r_eng.status_code == 200
        orig_record = audit.record
        audit.record = lambda *a, **kw: (_ for _ in ()).throw(OSError("audit disk full"))  # type: ignore[method-assign]
        try:
            r_single = requests.post(
                f"{srv.base_url}/v1/guard/evaluate",
                headers=hr,
                json={"server_id": "srv", "tool_name": "unknown_ext", "args": {}},
                timeout=3,
            )
            assert r_single.status_code == 503
            b_single = r_single.json()
            assert b_single["verdict"] == "BLOCK"
            assert "E_FIREWALL_UNAVAILABLE" in b_single["error"]

            r_batch = requests.post(
                f"{srv.base_url}/v1/guard/evaluate-batch",
                headers=hr,
                json={"steps": [{"server_id": "srv", "tool_name": "unknown_ext", "args": {}}]},
                timeout=3,
            )
            assert r_batch.status_code == 503
            b_batch = r_batch.json()
            assert b_batch["verdict"] == "BLOCK"
            assert "E_FIREWALL_UNAVAILABLE" in b_batch["error"]
            assert seen_rules.count("audit_unavailable") >= 2
        finally:
            audit.record = orig_record  # type: ignore[method-assign]
