"""Regression test ensuring excluded workspace tools return workspace_tool_not_allowed."""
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
        config = uvicorn.Config(
            app, host="127.0.0.1", port=0, log_level="error"
        )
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


def test_excluded_workspace_tool_returns_specific_block_when_external_budget_exhausted(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")

    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    reg.register(
        server_id="ext-srv",
        tool_name="send_email",
        input_schema={
            "type": "object",
            "properties": {"to": {"type": "string"}},
        },
        risk_tier="external",
        sensitive_args=["to"],
        output_label="untrusted",
    )

    rt = "wtna-runtime-token-123456"
    adm = "wtna-admin-token-98765432"
    hkey = "wtna-hmac-key-32bytes!!!!!!!!!!!"

    ws_store = WorkspaceGrantStore(
        db_path=":memory:",
        integrity_key=hkey,
    )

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

    def _eval(
        srv: _LoopbackEngine,
        sid: str,
        tool: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        response = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={
                "server_id": sid,
                "tool_name": tool,
                "args": args,
                "segments": [
                    {
                        "text": "hook",
                        "label": "untrusted",
                        "source": "hook",
                    }
                ],
            },
            timeout=3,
        )
        assert response.status_code == 200, response.text
        return response.json()

    try:
        with _LoopbackEngine(app) as srv:
            login = requests.post(
                f"{srv.base_url}/v1/operators/login",
                headers=ha,
                json={"operator_id": "owner-01"},
                timeout=3,
            )
            assert login.status_code == 201, login.text
            op_tok = login.json()["operator_token"]

            create = requests.post(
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
            assert create.status_code == 201, create.text

            # Another MCP server remains default-deny.
            r_other = _eval(
                srv,
                "other-mcp",
                "write_file",
                {"Path": str(ws / "new.txt")},
            )
            assert r_other["verdict"] == "BLOCK"
            assert r_other["rule_id"] == "mcp_unregistered_tool"

            # Exhaust the genuine external-call budget.
            max_ext = app.state.budget_guard.max_external_calls_per_task
            hit_budget = False

            for _ in range(max_ext + 3):
                r_ext = _eval(
                    srv,
                    "ext-srv",
                    "send_email",
                    {"to": "x@example.com"},
                )
                assert r_ext["verdict"] == "BLOCK"
                if r_ext["rule_id"] == "budget_max_external_calls_exceeded":
                    hit_budget = True
                    break

            assert hit_budget is True

            # Excluded write_file gets the specific workspace denial.
            r_wf = _eval(
                srv,
                "antigravity",
                "write_file",
                {"Path": str(ws / "new.txt")},
            )
            assert r_wf["verdict"] == "BLOCK"
            assert r_wf["rule_id"] == "workspace_tool_not_allowed"
            assert "write_file" in r_wf["reason"]
            assert "antigravity" in r_wf["reason"]

            # Authorized read_file remains ALLOW.
            r_rf = _eval(
                srv,
                "antigravity",
                "read_file",
                {"Path": str(ws / "README.md")},
            )
            assert r_rf["verdict"] == "ALLOW"
            assert r_rf["rule_id"] == "workspace_read_allow"

            # Genuine external calls remain budget-blocked.
            r_ext_after = _eval(
                srv,
                "ext-srv",
                "send_email",
                {"to": "x@example.com"},
            )
            assert r_ext_after["verdict"] == "BLOCK"
            assert r_ext_after["rule_id"] == "budget_max_external_calls_exceeded"

    finally:
        ws_store.close()