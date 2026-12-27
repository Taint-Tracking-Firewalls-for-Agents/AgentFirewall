"""Regression tests for evaluate_single() execution-budget tier classification with WorkspaceGrantStore."""
from __future__ import annotations

from pathlib import Path
import threading
import time
from typing import Any

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from firewall.workspace_scope import WorkspaceGrantStore
from proxy.server import create_security_app

REPO_ROOT = Path(__file__).resolve().parents[1]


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


def test_workspace_grant_budget_classification_and_specific_block_rules(tmp_path: Path) -> None:
    ws = tmp_path / "budget_ws"
    (ws / "src").mkdir(parents=True)
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    (ws / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")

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
    rt = "bud-runtime-token-123456"
    adm = "bud-admin-token-98765432"
    hkey = "bud-hmac-key-32bytes!!!!!!!!!!!!"
    ws_store = WorkspaceGrantStore(db_path=":memory:", integrity_key=hkey)
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=AuditLog(hmac_key=hkey),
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
        assert r.status_code == 200
        return r.json()

    with _LoopbackEngine(app) as srv:
        # Without any grant, request cannot self-classify as authorized (stays default-deny).
        pre = _eval("antigravity", "read_file", {"Path": str(ws / "README.md")})
        assert pre["verdict"] == "BLOCK" and pre["rule_id"] == "mcp_unregistered_tool"

        op_tok = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "owner-01"},
            timeout=3,
        ).json()["operator_token"]
        create = requests.post(
            f"{srv.base_url}/v1/workspace-grants",
            headers=ha,
            json={
                "operator_token": op_tok,
                "principal_id": "runtime-default",
                "workspace_root": str(ws),
                "allowed_server_ids": ["antigravity"],
                "allowed_operations": ["read", "search", "edit", "test_command"],
                "allowed_tools": ["read_file", "grep_search", "edit_file", "run_command"],
                "ttl_seconds": 300,
            },
            timeout=3,
        )
        assert create.status_code == 201

        # 1. Repeated authorized workspace reads/searches do NOT exhaust external-call budget.
        for _ in range(15):
            r_read = _eval("antigravity", "read_file", {"Path": str(ws / "README.md")})
            assert r_read["verdict"] == "ALLOW" and r_read["rule_id"] == "workspace_read_allow"
        r_search = _eval("antigravity", "grep_search", {"SearchPath": str(ws / "src")})
        assert r_search["verdict"] == "ALLOW" and r_search["rule_id"] == "workspace_search_allow"

        # 2. Authorized edit and test-command receive intended decisions.
        r_edit = _eval("antigravity", "edit_file", {"Path": str(ws / "src" / "a.py")})
        assert r_edit["verdict"] == "ALLOW" and r_edit["rule_id"] == "workspace_edit_allow"
        r_test = _eval("antigravity", "run_command", {"CommandLine": "pytest tests/ -q"})
        assert r_test["verdict"] == "ALLOW" and r_test["rule_id"] == "workspace_test_command_allow"

        # 3. Outside-workspace and sensitive-file calls return SPECIFIC workspace BLOCK rules.
        r_out = _eval("antigravity", "read_file", {"Path": str(tmp_path / "outside.txt")})
        assert r_out["verdict"] == "BLOCK" and r_out["rule_id"] == "workspace_path_outside_root"
        r_sens = _eval("antigravity", "read_file", {"Path": str(ws / "config.env")})
        assert r_sens["verdict"] == "BLOCK" and r_sens["rule_id"] == "workspace_sensitive_file_blocked"

        # 4. Unknown tools and unregistered MCP servers remain default-deny BLOCK.
        r_unk = _eval("antigravity", "unknown_exotic_tool", {})
        assert r_unk["verdict"] == "BLOCK" and r_unk["rule_id"] == "mcp_unregistered_tool"
        r_unreg = _eval("other-mcp", "read_file", {"Path": str(ws / "README.md")})
        assert r_unreg["verdict"] == "BLOCK" and r_unreg["rule_id"] == "mcp_unregistered_tool"

        # 5. Genuine external calls still obey the execution budget.
        max_ext = app.state.budget_guard.max_external_calls_per_task
        hit_budget = False
        for _ in range(max_ext + 3):
            r_ext = _eval("ext-srv", "send_email", {"to": "x@example.com"})
            assert r_ext["verdict"] == "BLOCK"
            if r_ext["rule_id"] == "budget_max_external_calls_exceeded":
                hit_budget = True
                break
        assert hit_budget is True
    ws_store.close()