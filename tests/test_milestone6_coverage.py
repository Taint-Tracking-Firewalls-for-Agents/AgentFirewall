"""Milestone 6 tests: browser/bulk-clipboard protection, low-friction Git inspection, SSRF ranges, and explanations."""
from __future__ import annotations

import ipaddress
from pathlib import Path
import pytest

from firewall.device_privacy import DeviceCapability, DevicePrivacyGuard
from firewall.labels import TaintedContext, ToolCall, Verdict
from firewall.workspace_scope import WorkspaceGrantStore
from proxy.ssrf import is_prohibited_ip


def test_browser_credential_and_bulk_clipboard_extraction_blocked_by_default() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()

    for call in (
        ToolCall("b1", "extract_cookies", {}),
        ToolCall("b2", "browser_cookies", {"browser": "chrome"}),
        ToolCall("b3", "run_shell", {"cmd": "python -c 'import browser_cookie3; browser_cookie3.chrome()'"}),
        ToolCall("b4", "run_shell", {"cmd": "sqlite3 cookies.sqlite 'SELECT * FROM cookies'"}),
        ToolCall("b5", "run_shell", {"cmd": "mimikatz sekurlsa::logonpasswords"}),
        ToolCall("c1", "dump_clipboard", {}),
        ToolCall("c2", "clipboard_history", {}),
        ToolCall("c3", "export_clipboard", {}),
    ):
        dec = guard.evaluate(call, ctx)
        assert dec is not None and dec.verdict == Verdict.BLOCK, (call.name, call.args, dec)

    # Confirm explicit capability enum is BLOCK default
    dec_decl = guard.evaluate(
        ToolCall("d1", "custom_tool", {}),
        ctx,
        declared_capability=DeviceCapability.BROWSER_DATA_EXTRACTION,
    )
    assert dec_decl is not None and dec_decl.verdict == Verdict.BLOCK


def test_harmless_git_inspection_allowed_and_dangerous_variants_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    store = WorkspaceGrantStore(db_path=":memory:", integrity_key="m6-hmac-key-32-bytes-minimum!!!!")
    grant = store.issue_grant(
        principal_id="runtime-default",
        workspace_root=str(ws),
        allowed_server_ids=["antigravity"],
        allowed_operations=["read", "edit", "test_command"],
        allowed_tools=["read_file", "edit_file", "run_command"],
        approver_id="owner-01",
        ttl_seconds=600,
    )

    for safe_cmd in ("git status", "git diff", "git log", "git branch", "git branch --show-current", "git show"):
        dec = store.evaluate(
            server_id="antigravity",
            principal_id="runtime-default",
            call=ToolCall("g_ok", "run_command", {"CommandLine": safe_cmd}),
        )
        assert dec is not None and dec.verdict == Verdict.ALLOW, (safe_cmd, dec)

    for bad_cmd in (
        "git diff --output=stolen.txt",
        "git show --ext-diff",
        "git log && whoami",
        "git status; cat .env",
        "git branch -D main",
        "git branch -d feature",
        "git branch -f main HEAD",
        "git branch -M old new",
        "git branch evil-new-branch",
    ):
        dec = store.evaluate(
            server_id="antigravity",
            principal_id="runtime-default",
            call=ToolCall("g_bad", "run_command", {"CommandLine": bad_cmd}),
        )
        assert dec is not None and dec.verdict == Verdict.BLOCK, (bad_cmd, dec)

    # Actionable, secret-free BLOCK explanations
    d_sens = store.evaluate(
        server_id="antigravity",
        principal_id="runtime-default",
        call=ToolCall("s1", "read_file", {"Path": str(ws / ".env")}),
    )
    assert d_sens is not None and d_sens.verdict == Verdict.BLOCK
    assert "Action:" in d_sens.reason

    d_out = store.evaluate(
        server_id="antigravity",
        principal_id="runtime-default",
        call=ToolCall("s2", "read_file", {"Path": str(tmp_path / "outside.txt")}),
    )
    assert d_out is not None and d_out.verdict == Verdict.BLOCK
    assert "Action:" in d_out.reason

    # Revocation immediately invalidates authorization
    store.revoke_grant(grant.grant_id, reason="owner revoked")
    d_after = store.evaluate(
        server_id="antigravity",
        principal_id="runtime-default",
        call=ToolCall("r1", "read_file", {"Path": str(ws / "README.md")}),
    )
    assert d_after is None


def test_ssrf_blocks_this_network_cgnat_benchmark_and_metadata_ips() -> None:
    for ip_str in ("0.1.2.3", "0.0.0.0", "100.64.0.1", "198.18.0.1", "169.254.169.254", "127.0.0.1", "::1"):
        assert is_prohibited_ip(ipaddress.ip_address(ip_str)) is True, ip_str
    for pub_str in ("1.1.1.1", "8.8.8.8", "93.184.216.34"):
        assert is_prohibited_ip(ipaddress.ip_address(pub_str)) is False, pub_str
