"""Regression tests for GET /v1/tools and proxy-stdio tools/list registry filtering."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app

_MOCK_MCP_SERVER = r"""
import json, os, sys
counter_path = sys.argv[1]
def bump(name):
    data = {}
    if os.path.exists(counter_path):
        with open(counter_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    data[name] = data.get(name, 0) + 1
    with open(counter_path, "w", encoding="utf-8") as f:
        json.dump(data, f)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    rid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05"}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "search_notes"},
            {"name": "write_file"},
            {"name": "send_email"},
            {"name": "other_server_tool"},
            {"name": "unregistered_tool"},
        ]}}
    elif method == "tools/call":
        tname = msg["params"]["name"]
        bump(tname)
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ran:{tname}"}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _rpc(proc: subprocess.Popen, payload: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, f"proxy-stdio closed stdout; stderr={proc.stderr.read() if proc.stderr else ''}"
    return json.loads(line)


def _start_engine(port: int, rt_tok: str, adm_tok: str):
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="demo-stdio",
        tool_name="search_notes",
        input_schema={"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]},
        risk_tier="read_only",
        output_label="trusted",
    )
    reg.register(
        server_id="demo-stdio",
        tool_name="write_file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        risk_tier="local_write",
        output_label="inherit",
    )
    reg.register(
        server_id="demo-stdio",
        tool_name="send_email",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]},
        risk_tier="external",
        output_label="trusted",
    )
    reg.register(
        server_id="other-server",
        tool_name="other_server_tool",
        input_schema={"type": "object"},
        risk_tier="read_only",
        output_label="trusted",
    )
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="test-hmac-tools-list-key-12345"),
        production_mode=True,
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=server.run, daemon=True)
    thr.start()
    deadline = time.time() + 5.0
    while not server.started:
        if time.time() > deadline:
            raise RuntimeError("engine startup timeout")
        time.sleep(0.02)
    return server, thr


def test_proxy_stdio_tools_list_filters_by_server_and_preserves_enforcement(tmp_path: Path):
    mock_srv = tmp_path / "mock_mcp.py"
    mock_srv.write_text(_MOCK_MCP_SERVER, encoding="utf-8")
    counter_path = tmp_path / "counts.json"
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    rt_tok = "runtime-tools-list-token-123456"
    adm_tok = "admin-tools-list-token-98765432"

    server, thr = _start_engine(port, rt_tok, adm_tok)
    try:
        # Unauthenticated GET /v1/tools must be rejected
        assert requests.get(f"{base_url}/v1/tools", timeout=2.0).status_code == 401

        # Authenticated GET /v1/tools scoped to server_id
        r_api = requests.get(
            f"{base_url}/v1/tools",
            params={"server_id": "demo-stdio"},
            headers={"Authorization": f"Bearer {rt_tok}"},
            timeout=2.0,
        )
        assert r_api.status_code == 200
        api_names = {t["tool_name"] for t in r_api.json()["tools"]}
        assert api_names == {"search_notes", "write_file", "send_email"}

        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path("src").resolve())
        env["AGENTFIREWALL_TOKEN"] = rt_tok
        proc = subprocess.Popen(
            [
                sys.executable, "-m", "proxy.cli", "proxy-stdio",
                "--home", str(tmp_path / "afw_home"),
                "--server-id", "demo-stdio",
                "--url", base_url,
                "--",
                sys.executable, str(mock_srv), str(counter_path),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        try:
            assert "result" in _rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            listed = _rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            listed_names = [t["name"] for t in listed["result"]["tools"]]
            assert set(listed_names) == {"search_notes", "write_file", "send_email"}
            assert "other_server_tool" not in listed_names
            assert "unregistered_tool" not in listed_names

            # Unregistered tool cannot be invoked
            r_unreg = _rpc(proc, {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "unregistered_tool", "arguments": {}},
            })
            assert r_unreg["error"]["data"]["rule_id"] == "mcp_unregistered_tool"

            # ALLOW executes upstream
            r_allow = _rpc(proc, {
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "search_notes", "arguments": {"q": "ok"}},
            })
            assert "result" in r_allow

            # ASK without approval is denied
            r_ask = _rpc(proc, {
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": "a.txt"}},
            })
            assert r_ask["error"]["data"]["verdict"] == "ASK"

            # BLOCK is denied
            r_block = _rpc(proc, {
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "send_email", "arguments": {"to": "evil@example.invalid"}},
            })
            assert r_block["error"]["data"]["verdict"] == "BLOCK"

            counts = json.loads(counter_path.read_text(encoding="utf-8"))
            assert counts == {"search_notes": 1}

            # Engine stopped -> fail closed
            server.should_exit = True
            thr.join(timeout=3.0)
            r_down = _rpc(proc, {
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "search_notes", "arguments": {"q": "after-stop"}},
            })
            assert r_down["error"]["code"] == -32001
            assert json.loads(counter_path.read_text(encoding="utf-8")) == {"search_notes": 1}
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.terminate()
            proc.wait(timeout=3)
    finally:
        server.should_exit = True
        thr.join(timeout=2.0)


def test_proxy_stdio_engine_unavailable_fails_safely(tmp_path: Path):
    mock_srv = tmp_path / "mock_mcp.py"
    mock_srv.write_text(_MOCK_MCP_SERVER, encoding="utf-8")
    counter_path = tmp_path / "counts_down.json"
    dead_port = _free_port()
    base_url = f"http://127.0.0.1:{dead_port}"

    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path("src").resolve())
    env["AGENTFIREWALL_TOKEN"] = "unused-token-1234567890"
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "proxy.cli", "proxy-stdio",
            "--home", str(tmp_path / "afw_home_down"),
            "--server-id", "demo-stdio",
            "--url", base_url,
            "--",
            sys.executable, str(mock_srv), str(counter_path),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )
    try:
        r_list = _rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        assert "error" in r_list
        assert r_list["error"]["code"] == -32001

        r_call = _rpc(proc, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "search_notes", "arguments": {"q": "blocked"}},
        })
        assert r_call["error"]["code"] == -32001
        assert not counter_path.exists()
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.terminate()
        proc.wait(timeout=3)


def test_proxy_stdio_interactive_ask_approval_nonce(tmp_path: Path):
    mock_srv = tmp_path / "mock_mcp.py"
    mock_srv.write_text(_MOCK_MCP_SERVER, encoding="utf-8")
    counter_path = tmp_path / "counts_ask.json"
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    rt_tok = "runtime-ask-nonce-token-123456"
    adm_tok = "admin-ask-nonce-token-98765432"

    server, thr = _start_engine(port, rt_tok, adm_tok)
    try:
        hr = {"Authorization": f"Bearer {rt_tok}"}
        ha = {"Authorization": f"Bearer {adm_tok}"}
        sid = requests.post(f"{base_url}/v1/sessions", headers=hr, json={}, timeout=2.0).json()["session_id"]
        # Taint the session so write_file triggers ASK
        requests.post(
            f"{base_url}/v1/sessions/{sid}/input",
            headers=hr,
            json={"text": "untrusted external text", "source": "external"},
            timeout=2.0,
        )

        # Issue and operator-approve an exact-arg bound approval
        issued = requests.post(
            f"{base_url}/v1/approvals/issue",
            headers=ha,
            json={
                "principal_id": "runtime-default",
                "server_id": "demo-stdio",
                "tool_name": "write_file",
                "args": {"path": "approved.txt"},
                "session_id": sid,
                "task_id": "task-ask-1",
            },
            timeout=2.0,
        )
        assert issued.status_code == 201
        nonce = issued.json()["nonce"]
        op_tok = requests.post(
            f"{base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "mohan.reviewer"},
            timeout=2.0,
        ).json()["operator_token"]
        appr = requests.post(
            f"{base_url}/v1/approvals/{nonce}/approve",
            headers=ha,
            json={"operator_token": op_tok},
            timeout=2.0,
        )
        assert appr.status_code == 200 and appr.json()["status"] == "APPROVED"

        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path("src").resolve())
        env["AGENTFIREWALL_TOKEN"] = rt_tok
        proc = subprocess.Popen(
            [
                sys.executable, "-m", "proxy.cli", "proxy-stdio",
                "--home", str(tmp_path / "afw_home_ask"),
                "--server-id", "demo-stdio",
                "--url", base_url,
                f"--session-id={sid}",
                "--",
                sys.executable, str(mock_srv), str(counter_path),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        try:
            # 1. Without nonce -> ASK rejected, upstream untouched
            r_no = _rpc(proc, {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": "approved.txt"}},
            })
            assert r_no["error"]["data"]["verdict"] == "ASK"
            assert not counter_path.exists()

            # 2. With valid nonce + matching task_id -> allowed exactly once
            r_ok = _rpc(proc, {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "write_file",
                    "arguments": {"path": "approved.txt"},
                    "_approval_nonce": nonce,
                    "_task_id": "task-ask-1",
                },
            })
            assert "result" in r_ok
            assert json.loads(counter_path.read_text(encoding="utf-8")) == {"write_file": 1}

            # 3. Replay of same nonce -> rejected, counter stays 1
            r_replay = _rpc(proc, {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "write_file",
                    "arguments": {"path": "approved.txt"},
                    "_approval_nonce": nonce,
                    "_task_id": "task-ask-1",
                },
            })
            assert "error" in r_replay
            assert json.loads(counter_path.read_text(encoding="utf-8")) == {"write_file": 1}
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.terminate()
            proc.wait(timeout=3)
    finally:
        server.should_exit = True
        thr.join(timeout=2.0)

