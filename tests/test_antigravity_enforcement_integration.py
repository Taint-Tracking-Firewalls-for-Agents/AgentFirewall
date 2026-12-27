"""End-to-end enforcement integration tests for Antigravity hook + MCP reverse proxy."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.client import ProxyClient
from proxy.mcp_proxy import MCPReverseProxy
from proxy.server import create_security_app

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK_SCRIPT = REPO_ROOT / "integrations" / "antigravity" / "scripts" / "pre_tool_guard.py"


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


class _StubUpstreamMCP:
    def __init__(self, tools: list[dict[str, Any]]) -> None:
        self._tools = tools
        self.calls: list[dict[str, Any]] = []

    def send(self, request: dict[str, Any]) -> dict[str, Any]:
        method = request.get("method")
        req_id = request.get("id")
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"serverInfo": {"name": "stub-fs", "version": "1.0.0"}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(self._tools)}}
        if method == "tools/call":
            self.calls.append(request)
            name = (request.get("params") or {}).get("name", "")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"ok:{name}"}]},
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}}

    def close(self) -> None:
        return None


def _run_hook(
    url: str,
    token: str | None,
    payload: dict[str, Any],
    *,
    server_id: str = "antigravity-fs",
    tmp_home: Path | None = None,
) -> dict[str, Any]:
    env = dict(os.environ)
    env["AGENTFIREWALL_ENGINE_URL"] = url
    env["AGENTFIREWALL_SERVER_ID"] = server_id
    if token is None:
        env.pop("AGENTFIREWALL_TOKEN", None)
    else:
        env["AGENTFIREWALL_TOKEN"] = token
    if tmp_home is not None:
        env["AGENTFIREWALL_HOME"] = str(tmp_home)
    proc = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT), "--mode", "pre-tool-use"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0
    return json.loads(proc.stdout.strip())


def test_antigravity_hook_camelcase_allow_ask_block_auth_and_audit(tmp_path: Path) -> None:
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    registry = MCPToolRegistry()
    for name in ("read_file", "take_screenshot", "read_clipboard", "send_email"):
        registry.register(
            server_id="antigravity-fs",
            tool_name=name,
            input_schema={"type": "object"},
            risk_tier="read_only" if name != "send_email" else "external",
            output_label="untrusted",
        )
    rt = "int-runtime-token-123456"
    adm = "int-admin-token-987654"
    hmac_key = "int-hmac-key-abcdef123456"
    audit_path = tmp_path / "audit_hook.jsonl"
    audit = AuditLog(path=audit_path, hmac_key=hmac_key)
    app = create_security_app(
        policy=policy,
        registry=registry,
        auth_token=rt,
        admin_token=adm,
        audit=audit,
    )
    hr = {"Authorization": f"Bearer {rt}"}

    with _LoopbackEngine(app) as srv:
        # 1. CamelCase toolCall with host conversationId reaches evaluator (NO HTTP 404).
        # ALLOW
        out_allow = _run_hook(
            srv.base_url,
            rt,
            {
                "conversationId": "agy-ui-uuid-not-a-server-session",
                "toolCall": {"id": "call_1", "name": "read_file", "args": {"path": "README.md"}},
            },
            tmp_home=empty_home,
        )
        assert out_allow["decision"] == "allow"
        assert "404" not in out_allow["reason"]

        # ASK (screenshot) -> deny with actionable out-of-band approval guidance
        out_ask = _run_hook(
            srv.base_url,
            rt,
            {
                "conversationId": "agy-ui-uuid-not-a-server-session",
                "toolCall": {"id": "call_2", "name": "take_screenshot", "args": {"window": "Editor"}},
            },
            tmp_home=empty_home,
        )
        assert out_ask["decision"] == "deny"
        assert "ASK" in out_ask["reason"]

        # BLOCK (clipboard) -> deny with secret redacted in audit
        out_clip = _run_hook(
            srv.base_url,
            rt,
            {
                "conversationId": "agy-ui-uuid-not-a-server-session",
                "toolCall": {"id": "call_3", "name": "read_clipboard", "args": {"content": "TOP_SECRET_CLIP_99"}},
            },
            tmp_home=empty_home,
        )
        assert out_clip["decision"] == "deny"
        assert "BLOCK" in out_clip["reason"]

        # BLOCK (tainted external send_email — stateless context is conservatively untrusted)
        out_block = _run_hook(
            srv.base_url,
            rt,
            {
                "conversationId": "agy-ui-uuid-not-a-server-session",
                "toolCall": {"id": "call_4", "name": "send_email", "args": {"to": "evil@example.com"}},
            },
            tmp_home=empty_home,
        )
        assert out_block["decision"] == "deny"
        assert "BLOCK" in out_block["reason"]

        # 2. Invalid and missing credentials fail closed (401 -> deny)
        out_bad = _run_hook(
            srv.base_url,
            "wrong-token-value",
            {"toolCall": {"id": "call_5", "name": "read_file", "args": {"path": "a.txt"}}},
            tmp_home=empty_home,
        )
        assert out_bad["decision"] == "deny"
        assert "401" in out_bad["reason"]

        out_missing = _run_hook(
            srv.base_url,
            None,
            {"toolCall": {"id": "call_6", "name": "read_file", "args": {"path": "a.txt"}}},
            tmp_home=empty_home,
        )
        assert out_missing["decision"] == "deny"
        assert "AGENTFIREWALL_TOKEN" in out_missing["reason"]

        # 3. Explicit unknown session_id STILL returns HTTP 404 (no permissive fallback route)
        r_unknown = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={
                "server_id": "antigravity-fs",
                "tool_name": "read_file",
                "args": {"path": "a.txt"},
                "session_id": "forged-or-stale-session-id",
            },
            timeout=3,
        )
        assert r_unknown.status_code == 404

        # 4. Audit integrity (HMAC) and secret redaction
        assert AuditLog.verify_chain(audit_path, hmac_key) is True
        raw_audit = json.dumps(audit.entries)
        assert "TOP_SECRET_CLIP_99" not in raw_audit
        assert rt not in raw_audit

    # 5. Engine unavailable fails closed
    out_down = _run_hook(
        srv.base_url,
        rt,
        {"toolCall": {"id": "call_7", "name": "read_file", "args": {"path": "a.txt"}}},
        tmp_home=empty_home,
    )
    assert out_down["decision"] == "deny"
    assert "unreachable" in out_down["reason"].lower()


def test_mcp_proxy_tools_list_refresh_and_default_deny(tmp_path: Path) -> None:
    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    registry = MCPToolRegistry()
    rt = "mcp-runtime-token-123456"
    adm = "mcp-admin-token-987654"
    hmac_key = "mcp-hmac-key-abcdef123456"
    audit_path = tmp_path / "audit_mcp.jsonl"
    audit = AuditLog(path=audit_path, hmac_key=hmac_key)
    app = create_security_app(
        policy=policy,
        registry=registry,
        auth_token=rt,
        admin_token=adm,
        audit=audit,
    )
    ha = {"Authorization": f"Bearer {adm}"}
    upstream = _StubUpstreamMCP(
        tools=[
            {"name": "read_file", "description": "Read a file"},
            {"name": "delete_file", "description": "Delete a file"},
        ]
    )

    with _LoopbackEngine(app) as srv:
        client = ProxyClient(base_url=srv.base_url, auth_token=rt, timeout=3.0)
        proxy = MCPReverseProxy(
            server_id="antigravity-fs",
            proxy_client=client,
            upstream=upstream,
            registered_tools=set(),
        )

        # Initialize succeeds even with 0 registered tools
        init_resp = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert "result" in init_resp

        # Default-deny: discovery NEVER exposes or auto-grants unregistered tools
        list_empty = proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert list_empty["result"]["tools"] == []

        # Calling an unregistered tool is blocked and never reaches upstream
        call_unreg = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "a"}}}
        )
        assert "error" in call_unreg
        assert upstream.calls == []

        # Register ONLY read_file via admin API; proxy refreshes dynamically on tools/list
        reg_resp = requests.post(
            f"{srv.base_url}/v1/tools/register",
            headers=ha,
            json={
                "server_id": "antigravity-fs",
                "tool_name": "read_file",
                "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
                "risk_tier": "read_only",
                "output_label": "untrusted",
            },
            timeout=3,
        )
        assert reg_resp.status_code == 200

        list_after = proxy.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}})
        names = [t["name"] for t in list_after["result"]["tools"]]
        assert names == ["read_file"]
        assert "delete_file" not in names

        # Registered ALLOW tool executes through the proxy
        call_ok = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "a"}}}
        )
        assert "result" in call_ok
        assert len(upstream.calls) == 1

        # Unregistered delete_file remains denied
        call_del = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "delete_file", "arguments": {"path": "a"}}}
        )
        assert "error" in call_del
        assert len(upstream.calls) == 1

        assert AuditLog.verify_chain(audit_path, hmac_key) is True

    # Engine unavailable -> tools/list fails closed with -32001
    list_down = proxy.handle_message({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})
    assert list_down["error"]["code"] == -32001


def test_call_mcp_tool_unwrapping_security_and_non_mcp_unchanged(tmp_path: Path) -> None:
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    registry = MCPToolRegistry()
    # Register ONLY read_file on antigravity-fs (and NO call_mcp_tool, NO evil-server:read_file).
    registry.register(
        server_id="antigravity-fs",
        tool_name="read_file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        risk_tier="read_only",
        output_label="untrusted",
    )
    registry.register(
        server_id="antigravity",
        tool_name="search_notes",
        input_schema={"type": "object"},
        risk_tier="read_only",
        output_label="untrusted",
    )
    rt = "unwrap-runtime-token-123456"
    adm = "unwrap-admin-token-987654"
    audit_path = tmp_path / "audit_unwrap.jsonl"
    hmac_key = "unwrap-hmac-key-abcdef123456"
    audit = AuditLog(path=audit_path, hmac_key=hmac_key)
    app = create_security_app(
        policy=policy,
        registry=registry,
        auth_token=rt,
        admin_token=adm,
        audit=audit,
    )

    with _LoopbackEngine(app) as srv:
        # 1. Registered target via Antigravity plugin MCP server prefix resolves to antigravity-fs:read_file -> ALLOW
        out_ok = _run_hook(
            srv.base_url,
            rt,
            {
                "conversationId": "agy-ui-conv",
                "toolCall": {
                    "id": "call_mcp_1",
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "agentfirewall_agentfirewall-protected-fs",
                        "ToolName": "read_file",
                        "Arguments": {"path": "README.md", "_proxy_credential": "spoof", "_task_id": "spoof"},
                    },
                },
            },
            server_id="antigravity",
            tmp_home=empty_home,
        )
        assert out_ok["decision"] == "allow"
        assert "read_file" in out_ok["reason"]
        # Spoofed reserved keys must not appear in audit arguments
        assert "spoof" not in json.dumps(audit.entries)

        # 2. Unregistered target tool on valid server -> BLOCK
        out_unreg_tool = _run_hook(
            srv.base_url,
            rt,
            {
                "toolCall": {
                    "id": "call_mcp_2",
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "agentfirewall_agentfirewall-protected-fs",
                        "ToolName": "delete_file",
                        "Arguments": {"path": "README.md"},
                    },
                },
            },
            server_id="antigravity",
            tmp_home=empty_home,
        )
        assert out_unreg_tool["decision"] == "deny"
        assert "antigravity-fs:delete_file" in out_unreg_tool["reason"]

        # 3. Spoofed / third-party ServerName cannot impersonate antigravity-fs -> BLOCK
        out_spoof = _run_hook(
            srv.base_url,
            rt,
            {
                "toolCall": {
                    "id": "call_mcp_3",
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "evil-server",
                        "ToolName": "read_file",
                        "Arguments": {"path": "README.md"},
                    },
                },
            },
            server_id="antigravity",
            tmp_home=empty_home,
        )
        assert out_spoof["decision"] == "deny"
        assert "evil-server:read_file" in out_spoof["reason"]

        # 4. Missing or malformed fields -> fail-closed deny
        bad_payloads = [
            {"toolCall": {"id": "b1", "name": "call_mcp_tool", "args": {"ToolName": "read_file", "Arguments": {}}}},
            {"toolCall": {"id": "b2", "name": "call_mcp_tool", "args": {"ServerName": "agentfirewall-protected-fs", "Arguments": {}}}},
            {"toolCall": {"id": "b3", "name": "call_mcp_tool", "args": {"ServerName": "../antigravity-fs", "ToolName": "read_file", "Arguments": {}}}},
            {"toolCall": {"id": "b4", "name": "call_mcp_tool", "args": {"ServerName": "agentfirewall-protected-fs ", "ToolName": "read_file", "Arguments": {}}}},
            {"toolCall": {"id": "b5", "name": "call_mcp_tool", "args": {"ServerName": "agentfirewall-protected-fs", "ToolName": "read_file", "Arguments": ["not-a-dict"]}}},
            {"toolCall": {"id": "b6", "name": "call_mcp_tool", "args": {"ServerName": ["list"], "ToolName": "read_file", "Arguments": {}}}},
        ]
        for bp in bad_payloads:
            out_bad = _run_hook(srv.base_url, rt, bp, server_id="antigravity", tmp_home=empty_home)
            assert out_bad["decision"] == "deny"
            assert "fail-closed" in out_bad["reason"]

        # 5. Non-MCP Antigravity tool handling remains unchanged (uses antigravity:<tool>)
        out_native = _run_hook(
            srv.base_url,
            rt,
            {"toolCall": {"id": "native_1", "name": "search_notes", "args": {"q": "hi"}}},
            server_id="antigravity",
            tmp_home=empty_home,
        )
        assert out_native["decision"] == "allow"

        assert AuditLog.verify_chain(audit_path, hmac_key) is True

