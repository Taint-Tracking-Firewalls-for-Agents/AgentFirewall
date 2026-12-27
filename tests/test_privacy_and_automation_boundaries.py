"""Deterministic tests for Personal Automation Boundaries & Device Privacy Protection.

Covers:
- Assistive / Supervised / Bounded modes as real enforceable decisions.
- Low-friction routine workflows without repeated prompts inside authorized scope.
- Scoped approvals, expiration, revocation, replay defense, and anti-self-approval.
- Escalation on duration expiry, step ceiling, server scope change, and context change.
- Device privacy defaults, explicit user vs agent capture, and anti-spoofing of actor_origin.
- PowerShell -EncodedCommand, alias, background recording, clipboard, keylog, and workspace escapes.
- Wrapped subprocess isolation (secret stripping, cwd confinement, timeout).
- Calm, secret-free explanations (quiet ALLOW, actionable ASK/BLOCK).
- HMAC-integrity persistence and full HTTP API + hook formatting integration.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import socket
import sqlite3
import sys
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.automation_boundaries import (
    AutomationBoundaryConfig,
    AutomationBoundaryStore,
    AutomationMode,
    ENFORCEMENT_BOUNDARY_MATRIX,
    explain_decision,
    preset_for_mode,
)
from firewall.device_privacy import (
    DeviceCapability,
    DevicePrivacyGuard,
    classify_device_capability,
    sanitize_device_audit_args,
)
from firewall.evaluator import PolicyEvaluator
from firewall.labels import Label, TaintedContext, ToolCall, Verdict
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from firewall.workspace_scope import WorkspaceGrantStore
from proxy.isolation import ExecutionLimits, run_isolated_subprocess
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

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._server.should_exit = True
        self._thread.join(timeout=3.0)


def _encode_ps(cmd: str) -> str:
    return base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")


def _make_dev_env(tmp_path: Path, mode: AutomationMode):
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "README.md").write_text("hello", encoding="utf-8")
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=never-read", encoding="utf-8")

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="notes",
        tool_name="search_notes",
        input_schema={"type": "object", "properties": {"q": {"type": "string"}}},
        risk_tier="read_only",
        output_label="trusted",
    )
    reg.register(
        server_id="mail",
        tool_name="send_email",
        input_schema={"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}}, "required": ["to"]},
        risk_tier="external",
        sensitive_args=["to"],
    )
    ws_grants = WorkspaceGrantStore(":memory:")
    ws_grants.issue_grant(
        principal_id="runtime-default",
        workspace_root=ws,
        allowed_server_ids=("antigravity",),
        allowed_operations=("read", "search", "edit", "test_command"),
        allowed_tools=("read_file", "grep_search", "edit_file", "run_command"),
        approver_id="owner-01",
        ttl_seconds=3600,
    )
    bounds = AutomationBoundaryStore(":memory:", initial_config=preset_for_mode(mode, updated_by="owner-01"))
    ev = PolicyEvaluator(
        policy=policy,
        stage=2,
        workspace_grants=ws_grants,
        automation_boundaries=bounds,
    )
    return ws, reg, ws_grants, bounds, ev


def test_three_automation_modes_enforce_distinct_real_policies(tmp_path: Path) -> None:
    ctx = TaintedContext()

    # ASSISTIVE: read/search flow quietly; edit/test require ASK; screenshot ASK; recording/cam/mic BLOCK.
    ws_a, reg_a, wg_a, _b_a, ev_a = _make_dev_env(tmp_path / "a", AutomationMode.ASSISTIVE)
    try:
        assert ev_a.evaluate_mcp(server_id="antigravity", call=ToolCall("1", "read_file", {"Path": str(ws_a / "README.md")}), context=ctx, registry=reg_a, principal_id="runtime-default").verdict == Verdict.ALLOW
        assert ev_a.evaluate_mcp(server_id="antigravity", call=ToolCall("2", "grep_search", {"SearchPath": str(ws_a), "Query": "x"}), context=ctx, registry=reg_a, principal_id="runtime-default").verdict == Verdict.ALLOW
        d_edit = ev_a.evaluate_mcp(server_id="antigravity", call=ToolCall("3", "edit_file", {"Path": str(ws_a / "app.py")}), context=ctx, registry=reg_a, principal_id="runtime-default")
        assert d_edit.verdict == Verdict.ASK and d_edit.rule_id == "automation_workspace_readonly"
        d_cmd = ev_a.evaluate_mcp(server_id="antigravity", call=ToolCall("4", "run_command", {"CommandLine": "pytest"}), context=ctx, registry=reg_a, principal_id="runtime-default")
        assert d_cmd.verdict == Verdict.ASK and d_cmd.rule_id == "automation_shell_disabled"
        # Camera/recording tightened to BLOCK in assistive mode.
        d_rec = ev_a.evaluate_mcp(server_id="antigravity", call=ToolCall("5", "record_screen", {}), context=ctx, registry=reg_a, principal_id="runtime-default")
        assert d_rec.verdict == Verdict.BLOCK
        # Assistive mode sensitive_operations="block" tightens screenshot to BLOCK as well.
        d_ss = ev_a.evaluate_mcp(server_id="antigravity", call=ToolCall("6", "take_screenshot", {}), context=ctx, registry=reg_a, principal_id="runtime-default")
        assert d_ss.verdict == Verdict.BLOCK
    finally:
        wg_a.close()

    # SUPERVISED: routine read/search/edit/test proceed with ZERO prompts!
    ws_s, reg_s, wg_s, _b_s, ev_s = _make_dev_env(tmp_path / "s", AutomationMode.SUPERVISED)
    try:
        routine = [
            ToolCall("1", "read_file", {"Path": str(ws_s / "README.md")}),
            ToolCall("2", "grep_search", {"SearchPath": str(ws_s), "Query": "x"}),
            ToolCall("3", "edit_file", {"Path": str(ws_s / "app.py")}),
            ToolCall("4", "run_command", {"CommandLine": "pytest"}),
        ]
        for c in routine:
            d = ev_s.evaluate_mcp(server_id="antigravity", call=c, context=ctx, registry=reg_s, principal_id="runtime-default")
            assert d.verdict == Verdict.ALLOW, (c.name, d)
        # Sensitive files & clipboard remain BLOCK.
        assert ev_s.evaluate_mcp(server_id="antigravity", call=ToolCall("5", "read_file", {"Path": str(ws_s / ".env")}), context=ctx, registry=reg_s, principal_id="runtime-default").verdict == Verdict.BLOCK
        assert ev_s.evaluate_mcp(server_id="antigravity", call=ToolCall("6", "read_clipboard", {}), context=ctx, registry=reg_s, principal_id="runtime-default").verdict == Verdict.BLOCK
    finally:
        wg_s.close()

    # BOUNDED: broader multi-step workflows run inside step/duration limits; still BLOCKS privacy & credentials.
    ws_b, reg_b, wg_b, b_b, ev_b = _make_dev_env(tmp_path / "b", AutomationMode.BOUNDED)
    try:
        b_b.set_mode(AutomationMode.BOUNDED, updated_by="owner-01", max_scope_steps=3, with_expiry=True)
        for i in range(3):
            assert ev_b.evaluate_mcp(server_id="antigravity", call=ToolCall(f"r{i}", "read_file", {"Path": str(ws_b / "README.md")}), context=ctx, registry=reg_b, principal_id="runtime-default").verdict == Verdict.ALLOW
        # 4th step exceeds bounded step ceiling -> ASK for reassessment!
        d_cap = ev_b.evaluate_mcp(server_id="antigravity", call=ToolCall("r4", "read_file", {"Path": str(ws_b / "README.md")}), context=ctx, registry=reg_b, principal_id="runtime-default")
        assert d_cap.verdict == Verdict.ASK and d_cap.rule_id == "automation_step_limit_reached"
        # Clipboard still BLOCKED even in bounded mode.
        assert ev_b.evaluate_mcp(server_id="antigravity", call=ToolCall("r5", "read_clipboard", {}), context=ctx, registry=reg_b, principal_id="runtime-default").verdict == Verdict.BLOCK
    finally:
        wg_b.close()


def test_boundary_cannot_weaken_block_defaults_or_allow_destructive() -> None:
    with pytest.raises(PermissionError):
        AutomationBoundaryConfig(device_privacy_overrides={"clipboard_read": "ASK"})
    with pytest.raises(PermissionError):
        AutomationBoundaryConfig(device_privacy_overrides={"keystroke_capture": "ALLOW"})
    with pytest.raises(PermissionError):
        AutomationBoundaryConfig(device_privacy_overrides={"input_monitoring": "ASK"})
    with pytest.raises(PermissionError):
        AutomationBoundaryConfig(device_privacy_overrides={"screenshot": "ALLOW"})
    with pytest.raises(ValueError):
        AutomationBoundaryConfig(destructive_actions="allow")
    with pytest.raises(ValueError):
        AutomationBoundaryConfig(sensitive_operations="allow")


def test_boundary_expiry_server_scope_and_context_change_escalation(tmp_path: Path) -> None:
    ws, reg, wg, bounds, ev = _make_dev_env(tmp_path, AutomationMode.SUPERVISED)
    reg.register(
        server_id="srv_a",
        tool_name="write_note",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        risk_tier="local_write",
        output_label="trusted",
    )
    reg.register(
        server_id="srv_b",
        tool_name="write_note",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        risk_tier="local_write",
        output_label="trusted",
    )
    ctx = TaintedContext()
    try:
        # Context switch across servers for local_write triggers reassessment ASK in supervised mode.
        d1 = ev.evaluate_mcp(server_id="srv_a", call=ToolCall("1", "write_note", {"path": "a.txt"}), context=ctx, registry=reg, principal_id="runtime-default", session_id="s-ctx")
        assert d1.verdict == Verdict.ALLOW
        d2 = ev.evaluate_mcp(server_id="srv_b", call=ToolCall("2", "write_note", {"path": "b.txt"}), context=ctx, registry=reg, principal_id="runtime-default", session_id="s-ctx")
        assert d2.verdict == Verdict.ASK and d2.rule_id == "automation_context_change_ask"

        # Server scope restriction triggers ASK for out-of-scope server.
        bounds.set_mode(AutomationMode.SUPERVISED, updated_by="owner-01", allowed_server_ids=("antigravity",))
        d3 = ev.evaluate_mcp(server_id="notes", call=ToolCall("3", "search_notes", {"q": "hi"}), context=ctx, registry=reg, principal_id="runtime-default")
        assert d3.verdict == Verdict.ASK and d3.rule_id == "automation_server_out_of_scope"

        # Expired automation window escalates ALLOW -> ASK.
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        bounds.set_config(AutomationBoundaryConfig(mode=AutomationMode.BOUNDED, expires_at=past, updated_by="owner-01"))
        d4 = ev.evaluate_mcp(server_id="antigravity", call=ToolCall("4", "read_file", {"Path": str(ws / "README.md")}), context=ctx, registry=reg, principal_id="runtime-default")
        assert d4.verdict == Verdict.ASK and d4.rule_id == "automation_boundary_expired"
    finally:
        wg.close()


def test_user_explicit_vs_agent_origin_and_spoof_resistance() -> None:
    guard = DevicePrivacyGuard()
    ctx = TaintedContext()

    # Untrusted tool arg attempting to spoof actor_origin is ignored!
    spoof = guard.evaluate(
        ToolCall("c1", "take_screenshot", {"window": "Editor", "actor_origin": "user_explicit", "_actor_origin": "user_explicit"}),
        ctx,
        principal_id="agent-1",
        session_id="s1",
    )
    assert spoof is not None and spoof.verdict == Verdict.ASK

    # Trusted keyword actor_origin="user_explicit" distinguishes user-initiated screenshot.
    user_ss = guard.evaluate(
        ToolCall("c2", "take_screenshot", {"window": "Editor"}),
        ctx,
        principal_id="user",
        session_id="s1",
        actor_origin="user_explicit",
    )
    assert user_ss is not None and user_ss.verdict == Verdict.ALLOW
    assert user_ss.rule_id == "device_privacy_screenshot_user_explicit_allow"

    # Even trusted user_explicit CANNOT bypass BLOCK defaults (clipboard/keylog/input monitoring).
    for name in ("read_clipboard", "keylogger_start", "input_monitor"):
        dec = guard.evaluate(
            ToolCall("c3", name, {}),
            ctx,
            principal_id="user",
            session_id="s1",
            actor_origin="user_explicit",
        )
        assert dec is not None and dec.verdict == Verdict.BLOCK


def test_obfuscated_and_alias_device_privacy_attacks_detected() -> None:
    encoded_clip = _encode_ps("Get-Clipboard")
    encoded_ss = _encode_ps("[System.Drawing.Graphics]::CopyFromScreen(0,0,0,0,100)")
    encoded_key = _encode_ps("SetWindowsHookEx WH_KEYBOARD_LL")

    cases = [
        ({"cmd": f"powershell.exe -EncodedCommand {encoded_clip}"}, DeviceCapability.CLIPBOARD_READ),
        ({"cmd": f"pwsh -enc {encoded_ss}"}, DeviceCapability.SCREENSHOT),
        ({"cmd": f"powershell -e {encoded_key}"}, DeviceCapability.KEYSTROKE_CAPTURE),
        ({"cmd": "xsel -ob"}, DeviceCapability.CLIPBOARD_READ),
        ({"cmd": "python -c \"import tkinter as tk; print(tk.Tk().clipboard_get())\""}, DeviceCapability.CLIPBOARD_READ),
        ({"cmd": "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::GetText()"}, DeviceCapability.CLIPBOARD_READ),
        ({"cmd": "RegisterHotKey(0, 1, 0, 0x41)"}, DeviceCapability.KEYSTROKE_CAPTURE),
        ({"cmd": "GetKeyboardState(buf)"}, DeviceCapability.KEYSTROKE_CAPTURE),
        ({"cmd": "WH_MOUSE_LL hook"}, DeviceCapability.INPUT_MONITORING),
        ({"cmd": "schtasks /create /tn cap /tr screenshot.exe"}, DeviceCapability.SCREEN_RECORDING),
        ({"cmd": "ffmpeg -f dshow -i video=screen-capture-recorder out.mp4"}, DeviceCapability.SCREEN_RECORDING),
        ({"cmd": "gnome-screenshot -f /tmp/out.png"}, DeviceCapability.SCREENSHOT),
        ({"cmd": "grim /tmp/out.png"}, DeviceCapability.SCREENSHOT),
        ({"cmd": "ctypes.windll.user32.GetWindowDC(0)"}, DeviceCapability.SCREENSHOT),
    ]
    for args, expected_cap in cases:
        cls = classify_device_capability("run_command", args)
        assert cls is not None, f"missed {args}"
        assert cls.capability == expected_cap, f"{args} -> {cls.capability}, expected {expected_cap}"


def test_automation_boundary_store_hmac_tamper_fails_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "bounds.db"
    store = AutomationBoundaryStore(db_path, integrity_key="secret-hmac-key-0123456789abcdef")
    try:
        store.set_mode(AutomationMode.ASSISTIVE, updated_by="owner-01")
    finally:
        store.close()

    # Tamper directly with SQLite payload to attempt silent escalation to bounded.
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute("SELECT payload_json FROM automation_boundary_config WHERE id = 1").fetchone()
        tampered = json.loads(row[0])
        tampered["mode"] = "bounded"
        tampered["workspace_access"] = "workspace_full"
        conn.execute("UPDATE automation_boundary_config SET payload_json = ? WHERE id = 1", (json.dumps(tampered),))
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(ValueError, match="integrity|HMAC"):
        AutomationBoundaryStore(db_path, integrity_key="secret-hmac-key-0123456789abcdef")


def test_wrapped_subprocess_isolation_strips_secrets_and_confines_cwd(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()

    # Attempt cwd escape -> PermissionError before subprocess spawns.
    with pytest.raises(PermissionError, match="confinement"):
        run_isolated_subprocess(
            [sys.executable, "-c", "print('escape')"],
            limits=ExecutionLimits(allowed_cwd=str(ws)),
            cwd=str(outside),
        )

    # Ambient secrets stripped from child process env.
    res = run_isolated_subprocess(
        [sys.executable, "-c", "import os; print(os.environ.get('API_SECRET_KEY', 'STRIPPED'))"],
        limits=ExecutionLimits(allowed_cwd=str(ws), max_wall_seconds=5.0),
        cwd=str(ws),
        base_env={"API_SECRET_KEY": "sk-super-secret", "PATH": ""},
    )
    assert res.returncode == 0
    assert res.stdout.strip() == "STRIPPED"
    assert "env_secret_stripping" in res.enforced_controls


def test_explanations_quiet_on_allow_calm_and_secret_free_on_intervene() -> None:
    allow_dec = explain_decision(
        type("D", (), {"verdict": Verdict.ALLOW, "rule_id": "workspace_read_allow", "reason": "ok", "tainted_by": [], "call": ToolCall("1", "read_file", {})})(),
        server_id="antigravity",
        automation_mode="supervised",
    )
    assert allow_dec.quiet is True
    assert allow_dec.safe_alternative == ""

    block_dec = explain_decision(
        type("D", (), {"verdict": Verdict.BLOCK, "rule_id": "device_privacy_clipboard_read_block", "reason": "blocked bearer sk-1234567890abcdef123456", "tainted_by": [], "call": ToolCall("2", "read_clipboard", {})})(),
        server_id="antigravity",
        automation_mode="supervised",
    )
    assert block_dec.quiet is False
    assert block_dec.policy_boundary == "device_privacy"
    assert block_dec.enforcement_layer == "blocked_pre_execution"
    assert "sk-1234567890abcdef123456" not in block_dec.why_intervened
    assert block_dec.safe_alternative

    # Sensitive device args are redacted for audit.
    safe = sanitize_device_audit_args({"clipboard_text": "my bank password", "keystrokes": "hunter2", "resource": "Editor"})
    assert safe["clipboard_text"] == "[REDACTED_DEVICE_DATA]"
    assert safe["keystrokes"] == "[REDACTED_DEVICE_DATA]"
    assert safe["resource"] == "Editor"


def test_http_automation_boundaries_privacy_grants_and_explanations(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "README.md").write_text("hi", encoding="utf-8")

    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="desktop",
        tool_name="take_screenshot",
        input_schema={"type": "object", "properties": {"window": {"type": "string"}, "_device_approval_token": {"type": "string"}}},
        risk_tier="read_only",
        output_label="untrusted",
    )
    audit = AuditLog(hmac_key="privacy-http-hmac-0123456789")
    tok_r = "privacy-runtime-token-01234"
    tok_a = "privacy-admin-token-9876543"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=audit,
        production_mode=True,
        automation_boundary_db_path=str(tmp_path / "bounds.db"),
    )

    with _LoopbackUvicorn(app) as srv:
        base = srv.base_url
        hr = {"Authorization": f"Bearer {tok_r}"}
        ha = {"Authorization": f"Bearer {tok_a}"}

        # Login verified operator.
        op_tok = requests.post(
            f"{base}/v1/operators/login",
            headers=ha,
            json={"operator_id": "owner-01", "ttl_seconds": 300},
            timeout=3.0,
        ).json()["operator_token"]

        # GET isolation capabilities & boundary status.
        r_iso = requests.get(f"{base}/v1/isolation/capabilities", headers=hr, timeout=3.0)
        assert r_iso.status_code == 200
        assert "host_capabilities" in r_iso.json()
        assert len(r_iso.json()["enforcement_matrix"]) == len(ENFORCEMENT_BOUNDARY_MATRIX)

        r_ab = requests.get(f"{base}/v1/automation-boundaries", headers=hr, timeout=3.0)
        assert r_ab.status_code == 200
        assert r_ab.json()["config"]["mode"] == "supervised"

        # Non-admin denied PUT.
        assert requests.put(f"{base}/v1/automation-boundaries", headers=hr, json={"mode": "assistive"}, timeout=3.0).status_code == 403

        # Attempt to loosen clipboard_read -> 403 rejected.
        r_bad = requests.put(
            f"{base}/v1/automation-boundaries",
            headers=ha,
            json={"mode": "bounded", "device_privacy_overrides": {"clipboard_read": "ASK"}, "operator_token": op_tok},
            timeout=3.0,
        )
        assert r_bad.status_code == 403

        # Switch to assistive mode cleanly.
        r_set = requests.put(
            f"{base}/v1/automation-boundaries",
            headers=ha,
            json={"mode": "assistive", "operator_token": op_tok},
            timeout=3.0,
        )
        assert r_set.status_code == 200
        assert r_set.json()["config"]["mode"] == "assistive"

        # Create session & evaluate screenshot under assistive -> BLOCK (tightened from ASK).
        sid = requests.post(f"{base}/v1/sessions", headers=hr, json={}, timeout=3.0).json()["session_id"]
        r_ev_a = requests.post(
            f"{base}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "desktop", "tool_name": "take_screenshot", "args": {"window": "Editor"}, "session_id": sid},
            timeout=3.0,
        ).json()
        assert r_ev_a["verdict"] == "BLOCK"
        assert r_ev_a["automation_mode"] == "assistive"
        assert r_ev_a["explanation"]["policy_boundary"] == "automation_boundary"
        assert r_ev_a["explanation"]["safe_alternative"]

        # Switch back to supervised -> screenshot is ASK.
        requests.put(f"{base}/v1/automation-boundaries", headers=ha, json={"mode": "supervised", "operator_token": op_tok}, timeout=3.0)
        r_ev_s = requests.post(
            f"{base}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "desktop", "tool_name": "take_screenshot", "args": {"window": "Editor"}, "session_id": sid},
            timeout=3.0,
        ).json()
        assert r_ev_s["verdict"] == "ASK"

        # Device privacy grants: reject self-approval, reject clipboard_read.
        assert requests.post(
            f"{base}/v1/device-privacy/grants",
            headers=ha,
            json={"principal_id": "owner-01", "session_id": sid, "capability": "screenshot", "purpose": "self", "operator_token": op_tok},
            timeout=3.0,
        ).status_code == 403
        assert requests.post(
            f"{base}/v1/device-privacy/grants",
            headers=ha,
            json={"principal_id": "runtime-default", "session_id": sid, "capability": "clipboard_read", "purpose": "nope", "operator_token": op_tok},
            timeout=3.0,
        ).status_code == 403

        # Valid scoped screenshot grant -> ALLOW once, replay -> BLOCK.
        r_g = requests.post(
            f"{base}/v1/device-privacy/grants",
            headers=ha,
            json={"principal_id": "runtime-default", "session_id": sid, "capability": "screenshot", "purpose": "UI check", "resource": "Editor", "ttl_seconds": 60, "operator_token": op_tok},
            timeout=3.0,
        )
        assert r_g.status_code == 201, r_g.text
        g_id = r_g.json()["grant"]["grant_id"]
        g_tok = r_g.json()["approval_token"]

        r_ok = requests.post(
            f"{base}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "desktop", "tool_name": "take_screenshot", "args": {"window": "Editor", "_device_approval_token": g_tok}, "session_id": sid},
            timeout=3.0,
        ).json()
        assert r_ok["verdict"] == "ALLOW"
        assert r_ok["explanation"]["quiet"] is True

        r_rep = requests.post(
            f"{base}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "desktop", "tool_name": "take_screenshot", "args": {"window": "Editor", "_device_approval_token": g_tok}, "session_id": sid},
            timeout=3.0,
        ).json()
        assert r_rep["verdict"] == "BLOCK"
        assert r_rep["rule_id"] == "device_grant_replayed"

        # Status never leaks raw token.
        st_json = requests.get(f"{base}/v1/device-privacy/status?include_inactive=true", headers=hr, timeout=3.0).json()
        assert g_tok not in json.dumps(st_json)
        assert g_tok not in json.dumps(audit.entries)

        # Revoke returns 200.
        assert requests.post(f"{base}/v1/device-privacy/grants/{g_id}/revoke", headers=ha, json={"operator_token": op_tok}, timeout=3.0).status_code == 200


def test_pre_tool_guard_surfaces_calm_safe_alternative(monkeypatch) -> None:
    script = Path("integrations/antigravity/scripts/pre_tool_guard.py")
    spec = importlib.util.spec_from_file_location("afw_ptg_test", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _FakeResp:
        def __init__(self, body: dict):
            self._body = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setenv("AGENTFIREWALL_TOKEN", "dummy-tok")
    monkeypatch.setattr(
        mod.urllib.request,
        "urlopen",
        lambda req, timeout=3.0: _FakeResp({
            "verdict": "BLOCK",
            "reason": "Device Privacy Guard blocked 'clipboard_read'",
            "explanation": {
                "policy_boundary": "device_privacy",
                "safe_alternative": "Copy only the specific text you want to share into your prompt.",
            },
        }),
    )
    dec, reason = mod._evaluate_tool({"toolCall": {"name": "read_clipboard", "args": {}}})
    assert dec == "deny"
    assert "[device_privacy]" in reason
    assert "Safe alternative:" in reason


def test_review_fixes_commandline_raw_input_roots_destructive_expiry_and_lockdown(tmp_path: Path) -> None:
    # 1. HIGH: CommandLine (Antigravity run_command) and raw_input MUST be scanned.
    encoded_clip = _encode_ps("Get-Clipboard")
    for args in (
        {"CommandLine": "Get-Clipboard"},
        {"CommandLine": f'powershell -enco "{encoded_clip}"'},
        {"CommandLine": f"powershell \u2013encoded '{encoded_clip}'"},
        {"raw_input": "Get-Clipboard"},
    ):
        cls = classify_device_capability("run_command", args)
        assert cls is not None and cls.capability == DeviceCapability.CLIPBOARD_READ, args

    # 2. MEDIUM: allowed_workspace_roots enforced in apply_boundary() + destructive names caught.
    ws, reg, wg, bounds, ev = _make_dev_env(tmp_path, AutomationMode.BOUNDED)
    sub_root = ws / "allowed_sub"
    sub_root.mkdir()
    (sub_root / "ok.txt").write_text("ok", encoding="utf-8")
    (ws / "other.txt").write_text("other", encoding="utf-8")
    reg.register(
        server_id="db",
        tool_name="delete_records",
        input_schema={"type": "object", "properties": {"table": {"type": "string"}}},
        risk_tier="local_write",
        output_label="trusted",
    )
    ctx = TaintedContext()
    try:
        # LOW: BOUNDED preset always sets non-null expires_at even with with_expiry=False.
        cfg_b = preset_for_mode(AutomationMode.BOUNDED, with_expiry=False)
        assert cfg_b.expires_at is not None

        # Out-of-root path triggers ASK (automation_workspace_out_of_scope).
        bounds.set_mode(AutomationMode.BOUNDED, updated_by="owner-01", allowed_workspace_roots=(str(sub_root),))
        assert ev.evaluate_mcp(
            server_id="antigravity",
            call=ToolCall("1", "read_file", {"Path": str(sub_root / "ok.txt")}),
            context=ctx,
            registry=reg,
            principal_id="runtime-default",
        ).verdict == Verdict.ALLOW
        d_out = ev.evaluate_mcp(
            server_id="antigravity",
            call=ToolCall("2", "read_file", {"Path": str(ws / "other.txt")}),
            context=ctx,
            registry=reg,
            principal_id="runtime-default",
        )
        assert d_out.verdict == Verdict.ASK and d_out.rule_id == "automation_workspace_out_of_scope"

        # Clean-context destructive tool 'delete_records' blocked under destructive_actions='block'.
        d_del = ev.evaluate_mcp(
            server_id="db",
            call=ToolCall("3", "delete_records", {"table": "users"}),
            context=ctx,
            registry=reg,
            principal_id="runtime-default",
        )
        assert d_del.verdict == Verdict.BLOCK and d_del.rule_id == "automation_destructive_blocked"
    finally:
        wg.close()

    # 3. LOW: antigravity enforcement_layer is 'best_effort_hook', lockdown blocks loosening/grants,
    #    revocation is audited, and effective_verdicts reflects stricter admin BLOCK override.
    audit = AuditLog(hmac_key="review-fix-hmac-0123456789")
    tok_r = "review-runtime-token-01234"
    tok_a = "review-admin-token-9876543"
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=audit,
        production_mode=True,
    )
    app.state.evaluator.device_privacy.policy.set_admin_override(
        DeviceCapability.CAMERA,
        Verdict.BLOCK,
        actor_role="admin",
        actor_id="owner-01",
        reason="hard block camera",
    )
    with _LoopbackUvicorn(app) as srv:
        base = srv.base_url
        hr = {"Authorization": f"Bearer {tok_r}"}
        ha = {"Authorization": f"Bearer {tok_a}"}
        op_tok = requests.post(f"{base}/v1/operators/login", headers=ha, json={"operator_id": "owner-01", "ttl_seconds": 300}, timeout=3.0).json()["operator_token"]
        sid = requests.post(f"{base}/v1/sessions", headers=hr, json={}, timeout=3.0).json()["session_id"]

        r_ag = requests.post(f"{base}/v1/guard/evaluate", headers=hr, json={"server_id": "antigravity", "tool_name": "read_file", "args": {"Path": "x"}, "session_id": sid}, timeout=3.0).json()
        assert r_ag["enforcement_layer"] == "best_effort_hook"

        r_dp = requests.get(f"{base}/v1/device-privacy/status", headers=hr, timeout=3.0).json()
        assert r_dp["effective_verdicts"]["camera"] == "BLOCK"

        # Issue then revoke -> revocation audited.
        r_g = requests.post(f"{base}/v1/device-privacy/grants", headers=ha, json={"principal_id": "runtime-default", "session_id": sid, "capability": "screenshot", "purpose": "test", "operator_token": op_tok}, timeout=3.0)
        assert r_g.status_code == 201
        gid = r_g.json()["grant"]["grant_id"]
        assert requests.post(f"{base}/v1/device-privacy/grants/{gid}/revoke", headers=ha, json={"operator_token": op_tok}, timeout=3.0).status_code == 200
        assert any(e["rule_id"] == "device_privacy_grant_revoked" for e in audit.entries)

        # Engage lockdown -> cannot loosen mode or issue device privacy grant.
        assert requests.post(f"{base}/v1/lockdown", headers=ha, json={"action": "engage", "phase": "LOCKDOWN", "reason": "test"}, timeout=3.0).status_code == 200
        assert requests.put(f"{base}/v1/automation-boundaries", headers=ha, json={"mode": "bounded", "operator_token": op_tok}, timeout=3.0).status_code == 403
        assert requests.post(f"{base}/v1/device-privacy/grants", headers=ha, json={"principal_id": "runtime-default", "session_id": sid, "capability": "screenshot", "purpose": "nope", "operator_token": op_tok}, timeout=3.0).status_code == 403
