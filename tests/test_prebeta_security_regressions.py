"""Final pre-beta security regression tests: expired approvals & MCP subprocess crash/malformed JSON."""
from __future__ import annotations

from pathlib import Path
import sys
import time

import pytest

from firewall.approvals import ApprovalError, BoundApprovalStore
from proxy.mcp_executor import StdioMCPExecutorRegistry


def test_expired_approval_rejected():
    store = BoundApprovalStore()
    tok = store.issue(
        principal_id="agent-1",
        server_id="mail",
        tool_name="write_file",
        args={"path": "a.txt"},
        policy_version="v1",
        policy_sha256="abc",
        session_id="s1",
        task_id="t1",
        ttl_seconds=1,
    )
    store.approve(tok.nonce, approver_id="mohan")
    time.sleep(1.15)
    with pytest.raises(ApprovalError) as exc_info:
        store.verify_and_consume(
            nonce=tok.nonce,
            principal_id="agent-1",
            server_id="mail",
            tool_name="write_file",
            args={"path": "a.txt"},
            policy_version="v1",
            policy_sha256="abc",
            session_id="s1",
            task_id="t1",
        )
    assert "EXPIRED" in exc_info.value.code.upper() or "expired" in str(exc_info.value).lower()


def test_mcp_subprocess_crash_and_malformed_json_fail_closed(tmp_path: Path):
    # 1. Subprocess that emits malformed non-JSON on stdout
    bad_srv = tmp_path / "bad_json_mcp.py"
    bad_srv.write_text(
        "import sys\nfor _ in sys.stdin:\n    sys.stdout.write('NOT-JSON\\n'); sys.stdout.flush()\n",
        encoding="utf-8",
    )
    reg_bad = StdioMCPExecutorRegistry({"bad": [sys.executable, str(bad_srv)]})
    try:
        with pytest.raises(Exception):
            reg_bad.call_tool("bad", "anything", {})
    finally:
        reg_bad.close()

    # 2. Subprocess that crashes immediately on exit
    crash_srv = tmp_path / "crash_mcp.py"
    crash_srv.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
    reg_crash = StdioMCPExecutorRegistry({"crash": [sys.executable, str(crash_srv)]})
    try:
        with pytest.raises(RuntimeError):
            reg_crash.call_tool("crash", "anything", {})
    finally:
        reg_crash.close()
