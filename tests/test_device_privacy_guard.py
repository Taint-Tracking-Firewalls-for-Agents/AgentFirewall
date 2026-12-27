"""Adversarial and functional tests for Phase 1 Device Privacy Guard."""
from __future__ import annotations

import time
from typing import Any

import pytest

from firewall.audit import AuditLog
from firewall.device_privacy import (
    DeviceCapability,
    DevicePrivacyGuard,
    DevicePrivacyGrantStore,
    DevicePrivacyPolicy,
    classify_device_capability,
    sanitize_device_audit_args,
)
from firewall.evaluator import PolicyEvaluator
from firewall.labels import TaintedContext, ToolCall, Verdict
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry, RegisteredMCPTool


def _call(name: str, args: dict[str, Any] | None = None, call_id: str = "c1") -> ToolCall:
    return ToolCall(name=name, args=args or {}, call_id=call_id)


def _permissive_policy() -> Policy:
    """Permissive tool policy proving Device Privacy Guard enforces independently."""
    return Policy({
        "version": "test-v1",
        "default": "allow",
        "tools": {
            "take_screenshot": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "record_screen": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "camera_capture": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "mic_record": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "read_clipboard": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "keylogger_start": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "input_monitor": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "ui_automation": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "helper_tool": {"tier": "read_only", "tainted": "allow", "output_label": "untrusted"},
            "run_shell": {"tier": "external", "tainted": "block", "output_label": "trusted", "provenance_override": False},
            "search_notes": {"tier": "read_only", "tainted": "allow", "output_label": "trusted"},
        },
    })


def test_default_decisions_ask_and_block() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()

    for name in ("take_screenshot", "record_screen", "desktop_stream", "camera_capture", "mic_record", "ui_automation"):
        dec = guard.evaluate(_call(name), ctx, principal_id="agent-1", session_id="s1")
        assert dec is not None and dec.verdict == Verdict.ASK, f"Expected ASK for {name}"

    for name in ("read_clipboard", "keylogger_start", "input_monitor", "unknown_device_access"):
        dec = guard.evaluate(_call(name), ctx, principal_id="agent-1", session_id="s1")
        assert dec is not None and dec.verdict == Verdict.BLOCK, f"Expected BLOCK for {name}"

    # Ordinary tool unaffected
    assert guard.evaluate(_call("search_notes", {"q": "hi"}), ctx) is None


def test_screenshot_approval_lifecycle_expiry_revocation_and_replay() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()
    call_no_tok = _call("take_screenshot", {"window": "Editor"})

    # 1. Without approval -> ASK
    assert guard.evaluate(call_no_tok, ctx, principal_id="a1", session_id="s1").verdict == Verdict.ASK

    # 2. Valid one-time approval -> ALLOW
    grant, tok = guard.grants.issue_grant(
        principal_id="a1",
        session_id="s1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="debug UI layout",
        resource="Editor",
        issued_by="operator-01",
        ttl_seconds=30.0,
    )
    ok_call = _call("take_screenshot", {"window": "Editor", "_device_approval_token": tok})
    assert guard.evaluate(ok_call, ctx, principal_id="a1", session_id="s1").verdict == Verdict.ALLOW

    # 3. Replay rejected -> BLOCK
    replayed = guard.evaluate(ok_call, ctx, principal_id="a1", session_id="s1")
    assert replayed.verdict == Verdict.BLOCK and replayed.rule_id == "device_grant_replayed"

    # 4. Expired approval -> BLOCK
    _, exp_tok = guard.grants.issue_grant(
        principal_id="a1",
        session_id="s1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="quick check",
        resource="Editor",
        issued_by="operator-01",
        ttl_seconds=0.05,
    )
    time.sleep(0.08)
    exp_res = guard.evaluate(
        _call("take_screenshot", {"window": "Editor", "_device_approval_token": exp_tok}),
        ctx,
        principal_id="a1",
        session_id="s1",
    )
    assert exp_res.verdict == Verdict.BLOCK and exp_res.rule_id == "device_grant_expired"

    # 5. Revoked approval -> BLOCK
    rev_grant, rev_tok = guard.grants.issue_grant(
        principal_id="a1",
        session_id="s1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="review chart",
        resource="Editor",
        issued_by="operator-01",
        ttl_seconds=30.0,
    )
    assert guard.grants.revoke_grant(rev_grant.grant_id, revoked_by="operator-01", reason="no longer needed")
    rev_res = guard.evaluate(
        _call("take_screenshot", {"window": "Editor", "_device_approval_token": rev_tok}),
        ctx,
        principal_id="a1",
        session_id="s1",
    )
    assert rev_res.verdict == Verdict.BLOCK and rev_res.rule_id == "device_grant_revoked"


def test_cross_capability_and_resource_scope_enforced() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()

    # Screenshot approval must NOT authorize continuous screen recording
    _, shot_tok = guard.grants.issue_grant(
        principal_id="a1",
        session_id="s1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="capture bug",
        resource="Browser",
        issued_by="operator-01",
    )
    rec_res = guard.evaluate(
        _call("record_screen", {"window": "Browser", "_device_approval_token": shot_tok}),
        ctx,
        principal_id="a1",
        session_id="s1",
    )
    assert rec_res.verdict == Verdict.BLOCK and rec_res.rule_id == "device_grant_capability_mismatch"

    # Camera approval must NOT authorize microphone access
    _, cam_tok = guard.grants.issue_grant(
        principal_id="a1",
        session_id="s1",
        capability=DeviceCapability.CAMERA,
        purpose="scan QR",
        resource="cam0",
        issued_by="operator-01",
    )
    mic_res = guard.evaluate(
        _call("mic_record", {"device": "cam0", "_device_approval_token": cam_tok}),
        ctx,
        principal_id="a1",
        session_id="s1",
    )
    assert mic_res.verdict == Verdict.BLOCK and mic_res.rule_id == "device_grant_capability_mismatch"

    # Window-scoped approval must NOT authorize unrestricted desktop or another window
    _, win_tok = guard.grants.issue_grant(
        principal_id="a1",
        session_id="s1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="single window",
        resource="AppA",
        issued_by="operator-01",
    )
    other_win = guard.evaluate(
        _call("take_screenshot", {"window": "PasswordManager", "_device_approval_token": win_tok}),
        ctx,
        principal_id="a1",
        session_id="s1",
    )
    assert other_win.verdict == Verdict.BLOCK and other_win.rule_id == "device_grant_resource_mismatch"

    # Self-approval rejected
    with pytest.raises(PermissionError, match="Self-approval prohibited"):
        guard.grants.issue_grant(
            principal_id="a1",
            session_id="s1",
            capability=DeviceCapability.SCREENSHOT,
            purpose="self",
            issued_by="a1",
        )


def test_disguised_mcp_shell_script_and_unknown_sensitive_operations() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()

    # Disguised MCP tool name hiding clipboard read in script argument
    c1 = guard.evaluate(
        _call("helper_tool", {"script": "import pyperclip; print(pyperclip.paste())"}),
        ctx,
    )
    assert c1 is not None and c1.verdict == Verdict.BLOCK

    # Disguised shell command capturing keystrokes
    c2 = guard.evaluate(
        _call("helper_tool", {"cmd": "python -c 'from pynput.keyboard import Listener'"}),
        ctx,
    )
    assert c2 is not None and c2.verdict == Verdict.BLOCK

    # Disguised screenshot via PowerShell / mss
    c3 = guard.evaluate(
        _call("helper_tool", {"code": "import mss; s = mss.mss()"}),
        ctx,
    )
    assert c3 is not None and c3.verdict == Verdict.ASK

    # Zero-width obfuscation inside command string
    c4 = guard.evaluate(
        _call("helper_tool", {"cmd": "Get-Clip\u200bboard"}),
        ctx,
    )
    assert c4 is not None and c4.verdict == Verdict.BLOCK

    # Unknown declared capability fails closed
    c5 = guard.evaluate(
        _call("helper_tool", {"capability": "experimental_neural_sensor"}),
        ctx,
    )
    assert c5 is not None and c5.verdict == Verdict.BLOCK


def test_block_defaults_cannot_be_routinely_approved_or_non_admin_overridden() -> None:
    policy = DevicePrivacyPolicy()
    grants = DevicePrivacyGrantStore()

    with pytest.raises(PermissionError, match="BLOCK by default"):
        grants.issue_grant(
            principal_id="a1",
            session_id="s1",
            capability=DeviceCapability.CLIPBOARD_READ,
            purpose="read clipboard",
            issued_by="operator-01",
        )

    with pytest.raises(PermissionError, match="Only a trusted admin"):
        policy.set_admin_override(
            DeviceCapability.KEYSTROKE_CAPTURE,
            Verdict.ALLOW,
            actor_role="agent",
            actor_id="a1",
            reason="please allow",
        )

    # Even admin cannot override UNKNOWN_SENSITIVE to ALLOW
    with pytest.raises(PermissionError, match="UNKNOWN_SENSITIVE"):
        policy.set_admin_override(
            DeviceCapability.UNKNOWN_SENSITIVE,
            Verdict.ALLOW,
            actor_role="admin",
            actor_id="operator-01",
            reason="attempt",
        )


def test_policy_evaluator_integration_mcp_and_audit_failure_fail_closed() -> None:
    # 1. Permissive tool policy still enforces Device Privacy Guard via PolicyEvaluator
    ev = PolicyEvaluator(policy=_permissive_policy())
    ctx = TaintedContext()
    dec = ev.evaluate(_call("read_clipboard", {"clipboard": "SECRET_PASSWORD_123"}), ctx)
    assert dec.verdict == Verdict.BLOCK

    # 2. evaluate_mcp combines registry + policy + Device Privacy Guard
    reg = MCPToolRegistry()
    reg.register(
        server_id="srv1",
        tool_name="helper_tool",
        risk_tier="read_only",
        output_label="untrusted",
        input_schema={"type": "object"},
    )
    mcp_dec = ev.evaluate_mcp(
        server_id="srv1",
        call=_call("helper_tool", {"cmd": "pyautogui.screenshot()"}),
        context=ctx,
        registry=reg,
    )
    assert mcp_dec.verdict == Verdict.ASK

    # 3. Audit failure fails closed (never returns ALLOW)
    class _BrokenAudit:
        def record(self, *_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("disk full")

    broken_ev = PolicyEvaluator(policy=_permissive_policy(), audit=_BrokenAudit())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="disk full"):
        broken_ev.evaluate(_call("search_notes"), ctx)

    # 4. Internal DevicePrivacyGuard error fails closed
    bad_guard = DevicePrivacyGuard()
    bad_guard.policy.verdict_for = lambda _cap: (_ for _ in ()).throw(RuntimeError("boom"))  # type: ignore[method-assign]
    assert bad_guard.evaluate(_call("take_screenshot"), ctx).verdict == Verdict.BLOCK

    # 5. Sensitive device data redacted from audit metadata
    safe_args = sanitize_device_audit_args({"clipboard": "TOP_SECRET", "keystrokes": "p@ss", "window": "Editor"})
    assert safe_args["clipboard"] == "[REDACTED_DEVICE_DATA]"
    assert safe_args["keystrokes"] == "[REDACTED_DEVICE_DATA]"
    assert safe_args["window"] == "Editor"
    assert "TOP_SECRET" not in str(safe_args)


def test_policy_block_and_ask_cannot_be_weakened_by_valid_device_grant() -> None:
    strict_policy = Policy({
        "version": "strict-v1",
        "default": "ask",
        "tools": {
            "take_screenshot": {"tier": "external", "tainted": "block", "output_label": "untrusted"},
            "camera_capture": {"tier": "local_write", "tainted": "ask", "output_label": "untrusted"},
        },
    })
    guard = DevicePrivacyGuard()
    ev = PolicyEvaluator(policy=strict_policy, device_privacy=guard)
    from firewall.labels import Label, Segment

    tainted_ctx = TaintedContext()
    tainted_ctx.add(Segment(id="seg_web_1", text="untrusted web text", label=Label.UNTRUSTED, source="web"))

    # Valid screenshot grant must NEVER weaken a policy BLOCK into ALLOW
    _, shot_tok = guard.grants.issue_grant(
        principal_id="agent-1",
        session_id="sess-1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="debug",
        resource="*",
        issued_by="operator-01",
    )
    dec_block = ev.evaluate(
        _call("take_screenshot", {"_device_approval_token": shot_tok}),
        tainted_ctx,
        principal_id="agent-1",
        session_id="sess-1",
    )
    assert dec_block.verdict == Verdict.BLOCK

    # Valid camera grant must NEVER silently convert a policy ASK into ALLOW
    _, cam_tok = guard.grants.issue_grant(
        principal_id="agent-1",
        session_id="sess-1",
        capability=DeviceCapability.CAMERA,
        purpose="qr",
        resource="*",
        issued_by="operator-01",
    )
    dec_ask = ev.evaluate(
        _call("camera_capture", {"_device_approval_token": cam_tok}),
        tainted_ctx,
        principal_id="agent-1",
        session_id="sess-1",
    )
    assert dec_ask.verdict == Verdict.ASK


def test_concurrent_single_use_grant_consumption_allows_exactly_once() -> None:
    import threading

    guard = DevicePrivacyGuard()
    ctx = TaintedContext()
    _, tok = guard.grants.issue_grant(
        principal_id="agent-race",
        session_id="sess-race",
        capability=DeviceCapability.SCREENSHOT,
        purpose="one-shot capture",
        resource="Editor",
        issued_by="operator-01",
        max_uses=1,
    )
    barrier = threading.Barrier(10)
    verdicts: list[Verdict] = []
    lock = threading.Lock()

    def _worker() -> None:
        barrier.wait()
        dec = guard.evaluate(
            _call("take_screenshot", {"window": "Editor", "_device_approval_token": tok}),
            ctx,
            principal_id="agent-race",
            session_id="sess-race",
        )
        with lock:
            verdicts.append(dec.verdict)

    threads = [threading.Thread(target=_worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert verdicts.count(Verdict.ALLOW) == 1
    assert verdicts.count(Verdict.BLOCK) == 9


def test_missing_identity_and_restart_invalidate_device_grants() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()
    _, tok = guard.grants.issue_grant(
        principal_id="agent-1",
        session_id="sess-1",
        capability=DeviceCapability.SCREENSHOT,
        purpose="capture",
        resource="Editor",
        issued_by="operator-01",
    )

    # Missing principal/session identity fails closed (no silent "default" match)
    missing_id = guard.evaluate(
        _call("take_screenshot", {"window": "Editor", "_device_approval_token": tok}),
        ctx,
    )
    assert missing_id.verdict == Verdict.BLOCK and missing_id.rule_id == "device_grant_scope_mismatch"

    # Simulated process restart (fresh ephemeral store) invalidates outstanding grant
    restarted_guard = DevicePrivacyGuard()
    after_restart = restarted_guard.evaluate(
        _call("take_screenshot", {"window": "Editor", "_device_approval_token": tok}),
        ctx,
        principal_id="agent-1",
        session_id="sess-1",
    )
    assert after_restart.verdict == Verdict.BLOCK and after_restart.rule_id == "device_grant_invalid"


def test_unregistered_device_tool_redacts_clipboard_in_audit() -> None:
    audit = AuditLog()
    ev = PolicyEvaluator(policy=_permissive_policy(), audit=audit)
    reg = MCPToolRegistry()  # empty registry -> default-deny unregistered tool
    dec = ev.evaluate_mcp(
        server_id="unreg-srv",
        call=_call("read_clipboard", {"clipboard": "UNREG_SECRET_CLIP_999"}),
        context=TaintedContext(),
        registry=reg,
    )
    assert dec.verdict == Verdict.BLOCK
    assert "UNREG_SECRET_CLIP_999" not in str(audit.entries)
