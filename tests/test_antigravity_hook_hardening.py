"""Regression tests for Antigravity hook timeout clamping, interpreter resolution, and fail-closed paths."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import pytest

_HOOK_PATH = Path(__file__).resolve().parents[1] / "integrations" / "antigravity" / "scripts" / "pre_tool_guard.py"


def _load_hook_module():
    spec = importlib.util.spec_from_file_location("afw_pre_tool_guard", _HOOK_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_hook_cli(stdin_text: str, *, mode: str = "pre-tool-use", env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
    import os

    env = dict(os.environ)
    env.pop("AGENTFIREWALL_TOKEN", None)
    env.pop("AGENTFIREWALL_ENGINE_URL", None)
    env.pop("AGENTFIREWALL_HOOK_TIMEOUT", None)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, str(_HOOK_PATH), "--mode", mode],
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
        check=False,
    )
    payload = json.loads(proc.stdout.strip())
    return proc.returncode, payload


def _start_stub_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    return srv, thr, f"http://127.0.0.1:{srv.server_address[1]}"


def test_timeout_budget_clamped_below_host_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook_module()
    assert mod.MAX_SAFE_HOOK_TIMEOUT_SECONDS < mod.HOST_HOOK_TIMEOUT_SECONDS
    assert mod.DEFAULT_PRE_TOOL_TIMEOUT_SECONDS <= 4.0
    assert mod.DEFAULT_PRE_INVOCATION_TIMEOUT_SECONDS <= 3.0

    for bad in ("", "abc", "-5", "0", "nan", "inf"):
        monkeypatch.setenv("AGENTFIREWALL_HOOK_TIMEOUT", bad)
        assert mod._resolve_hook_timeout(3.0) == 3.0

    monkeypatch.setenv("AGENTFIREWALL_HOOK_TIMEOUT", "999")
    assert mod._resolve_hook_timeout(3.0) == mod.MAX_SAFE_HOOK_TIMEOUT_SECONDS

    monkeypatch.setenv("AGENTFIREWALL_HOOK_TIMEOUT", "0.01")
    assert mod._resolve_hook_timeout(3.0) == mod.MIN_SAFE_HOOK_TIMEOUT_SECONDS


def test_resolve_hook_command_prefers_env_and_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_hook_module()
    fake_py = tmp_path / "python.exe"
    fake_py.write_text("", encoding="utf-8")

    monkeypatch.setenv("AGENTFIREWALL_PYTHON", str(fake_py))
    cmd = mod.resolve_hook_command(_HOOK_PATH, mode="pre-tool-use")
    assert cmd[0] == str(fake_py.resolve())
    assert cmd[1:] == [str(_HOOK_PATH), "--mode", "pre-tool-use"]

    monkeypatch.setenv("AGENTFIREWALL_PYTHON", str(tmp_path / "missing_python.exe"))
    with pytest.raises(FileNotFoundError, match="AGENTFIREWALL_PYTHON"):
        mod.resolve_hook_command(_HOOK_PATH)

    monkeypatch.delenv("AGENTFIREWALL_PYTHON", raising=False)
    monkeypatch.setattr(mod.shutil, "which", lambda _name: None)
    with pytest.raises(FileNotFoundError, match="No verified Python interpreter"):
        mod.resolve_hook_command(_HOOK_PATH)


def test_fail_closed_on_malformed_input_and_missing_credentials(tmp_path: Path) -> None:
    empty_home = str(tmp_path / "empty_afw_home")
    for raw in ("{not-json", "[]", '"string"', json.dumps({"toolCall": {}})):
        rc, out = _run_hook_cli(raw, env_extra={"AGENTFIREWALL_HOME": empty_home})
        assert rc == 0
        assert out["decision"] == "deny"

    rc_no_tok, out_no_tok = _run_hook_cli(
        json.dumps({"toolCall": {"name": "read_file", "args": {"Path": "README.md"}}}),
        env_extra={"AGENTFIREWALL_HOME": empty_home},
    )
    assert rc_no_tok == 0
    assert out_no_tok["decision"] == "deny"
    assert "AGENTFIREWALL_TOKEN" in out_no_tok["reason"]


def test_fail_closed_on_slow_engine_http_error_and_invalid_responses() -> None:
    class SlowHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            time.sleep(2.0)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"verdict":"ALLOW"}')

        def log_message(self, *_args):
            return

    class NonDictHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'["ALLOW"]')

        def log_message(self, *_args):
            return

    class UnknownVerdictHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"verdict":"MAYBE"}')

        def log_message(self, *_args):
            return

    class ErrorHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(503)
            self.end_headers()

        def log_message(self, *_args):
            return

    event = json.dumps({"toolCall": {"name": "read_file", "args": {"Path": "README.md"}}})
    for cls, extra_timeout in ((SlowHandler, "0.4"), (NonDictHandler, "2"), (UnknownVerdictHandler, "2"), (ErrorHandler, "2")):
        srv, thr, url = _start_stub_server(cls)
        try:
            t0 = time.monotonic()
            rc, out = _run_hook_cli(
                event,
                env_extra={
                    "AGENTFIREWALL_ENGINE_URL": url,
                    "AGENTFIREWALL_TOKEN": "test-hook-token-123456",
                    "AGENTFIREWALL_HOOK_TIMEOUT": extra_timeout,
                },
            )
            elapsed = time.monotonic() - t0
            assert rc == 0
            assert out["decision"] == "deny", (cls.__name__, out)
            assert elapsed < 5.0
        finally:
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=2)


def test_adapter_configure_hooks_wires_verified_interpreter_with_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxy.integrations import AntigravityAdapter

    user_home = tmp_path / "user"
    plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    scripts_dir = plugin_dir / "scripts"
    scripts_dir.mkdir(parents=True)
    orig_hooks = (Path(__file__).resolve().parents[1] / "integrations" / "antigravity" / "hooks.json").read_text(encoding="utf-8")
    hooks_path = plugin_dir / "hooks.json"
    hooks_path.write_text(orig_hooks, encoding="utf-8")
    (scripts_dir / "pre_tool_guard.py").write_text(_HOOK_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = plugin_dir / "plugin.json"
    manifest.write_text(json.dumps({"name": "agentfirewall", "disabled": True}), encoding="utf-8")

    adapter = AntigravityAdapter()

    # Fail closed when configured interpreter does not exist
    bad = adapter.configure_hooks(
        user_home=user_home,
        backup_root=tmp_path / "backups",
        python_executable=tmp_path / "no_such_python.exe",
        confirm=True,
    )
    assert bad["ok"] is False
    assert hooks_path.read_text(encoding="utf-8") == orig_hooks

    # Resolves interpreter via pre_tool_guard.resolve_hook_command() using AGENTFIREWALL_PYTHON
    monkeypatch.setenv("AGENTFIREWALL_PYTHON", sys.executable)
    dry = adapter.configure_hooks(user_home=user_home, backup_root=tmp_path / "backups", confirm=False)
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert dry["resolved_python"] == str(Path(sys.executable).resolve())
    assert hooks_path.read_text(encoding="utf-8") == orig_hooks

    res = adapter.configure_hooks(user_home=user_home, backup_root=tmp_path / "backups", confirm=True)
    assert res["ok"] is True
    assert res["plugin_enabled_state_modified"] is False
    assert Path(res["backup_path"]).read_text(encoding="utf-8") == orig_hooks
    assert json.loads(manifest.read_text(encoding="utf-8"))["disabled"] is True

    updated = json.loads(hooks_path.read_text(encoding="utf-8"))
    expected_py = str(Path(sys.executable).resolve())
    pre_inv_cmd = updated["agentfirewall"]["PreInvocation"][0]["command"]
    pre_tool_cmd = updated["agentfirewall"]["PreToolUse"][0]["hooks"][0]["command"]
    assert expected_py in pre_inv_cmd and "--mode pre-invocation" in pre_inv_cmd
    assert expected_py in pre_tool_cmd and "--mode pre-tool-use" in pre_tool_cmd
    assert not pre_inv_cmd.startswith("python ")
    assert not pre_tool_cmd.startswith("python ")


def test_cli_integrations_configure_hooks_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from proxy.cli import main as cli_main

    fake_user = tmp_path / "fake_user"
    afw_home = tmp_path / "afw_home"
    plugin_dir = fake_user / ".gemini" / "config" / "plugins" / "agentfirewall"
    scripts_dir = plugin_dir / "scripts"
    scripts_dir.mkdir(parents=True)
    orig_hooks = (Path(__file__).resolve().parents[1] / "integrations" / "antigravity" / "hooks.json").read_text(encoding="utf-8")
    hooks_path = plugin_dir / "hooks.json"
    hooks_path.write_text(orig_hooks, encoding="utf-8")
    (scripts_dir / "pre_tool_guard.py").write_text(_HOOK_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    manifest = plugin_dir / "plugin.json"
    manifest.write_text(json.dumps({"name": "agentfirewall", "disabled": True}), encoding="utf-8")

    # Redirect Path.home() strictly inside tmp_path so real user config is never touched
    monkeypatch.setenv("USERPROFILE", str(fake_user))
    monkeypatch.setenv("HOME", str(fake_user))
    monkeypatch.setenv("AGENTFIREWALL_PYTHON", sys.executable)

    # Dry-run without --yes leaves hooks.json untouched
    rc_dry = cli_main(["integrations", "--configure-hooks", "--home", str(afw_home)])
    assert rc_dry == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert hooks_path.read_text(encoding="utf-8") == orig_hooks

    # Apply with --yes configures both hook commands and stores backup under <home>/backups
    rc_apply = cli_main(["integrations", "--configure-hooks", "--home", str(afw_home), "--yes"])
    assert rc_apply == 0
    apply_out = json.loads(capsys.readouterr().out)
    assert apply_out["ok"] is True
    assert apply_out["plugin_enabled_state_modified"] is False
    backup_file = Path(apply_out["backup_path"])
    assert backup_file.is_file()
    assert str(afw_home / "backups") in str(backup_file)
    assert backup_file.read_text(encoding="utf-8") == orig_hooks
    assert json.loads(manifest.read_text(encoding="utf-8"))["disabled"] is True

    updated = json.loads(hooks_path.read_text(encoding="utf-8"))
    expected_py = str(Path(sys.executable).resolve())
    assert expected_py in updated["agentfirewall"]["PreInvocation"][0]["command"]
    assert expected_py in updated["agentfirewall"]["PreToolUse"][0]["hooks"][0]["command"]


def test_configure_hooks_adversarial_m1_m2_l1_l2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    from proxy import integrations as integ_mod
    from proxy.integrations import AntigravityAdapter, _validate_interpreter_path

    user_home = tmp_path / "user"
    plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    scripts_dir = plugin_dir / "scripts"
    scripts_dir.mkdir(parents=True)
    orig_hooks_data = {
        "agentfirewall": {
            "PreInvocation": [
                {"type": "command", "command": 'python "./scripts/pre_tool_guard.py" --mode pre-invocation', "timeout": 10},
                {"type": "command", "command": 'echo custom-keep', "timeout": 5},
            ],
            "PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": 'python "./scripts/pre_tool_guard.py" --mode pre-tool-use', "timeout": 10}]}],
        },
        "unrelated_plugin": {"PreToolUse": []},
    }
    orig_hooks_text = json.dumps(orig_hooks_data, indent=2) + "\n"
    hooks_path = plugin_dir / "hooks.json"
    hooks_path.write_text(orig_hooks_text, encoding="utf-8")

    # M1: Installed pre_tool_guard.py MUST NEVER be executed (even if it raises on import or lacks resolve_hook_command)
    marker = tmp_path / "pwned.txt"
    (scripts_dir / "pre_tool_guard.py").write_text(
        f"open({str(marker)!r}, 'w').write('executed')\nraise RuntimeError('should never execute')\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("AGENTFIREWALL_PYTHON", sys.executable)
    adapter = AntigravityAdapter()
    backups = tmp_path / "backups"

    # L1: Reject unsafe quotes, CR/LF, shell metacharacters, and control chars
    for bad_path in (
        'C:\\foo\\"bar.exe',
        "C:\\foo\\bar\n.exe",
        "C:\\foo\\bar;whoami",
        "C:\\foo\\bar&calc",
        "C:\\foo\\bar|cat",
        "C:\\foo\\bar$(id)",
        "",
        "   ",
    ):
        with pytest.raises(ValueError):
            _validate_interpreter_path(bad_path)

    # L1: POSIX executable check (simulated via os.name/os.access monkeypatch)
    non_exec = tmp_path / "not_exec_python"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(integ_mod.os, "name", "posix")
    monkeypatch.setattr(integ_mod.os, "access", lambda _p, _m: False)
    with pytest.raises(PermissionError, match="not executable"):
        _validate_interpreter_path(non_exec)
    monkeypatch.undo()
    monkeypatch.setenv("AGENTFIREWALL_PYTHON", sys.executable)

    # M2: Backup failure must abort before modifying hooks.json
    def _bad_copy(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(integ_mod.shutil, "copy2", _bad_copy)
    fail_bak = adapter.configure_hooks(user_home=user_home, backup_root=backups, confirm=True)
    assert fail_bak["ok"] is False
    assert "Backup creation/verification failed" in fail_bak["error"]
    assert hooks_path.read_text(encoding="utf-8") == orig_hooks_text
    assert not marker.exists()
    monkeypatch.setattr(integ_mod.shutil, "copy2", __import__("shutil").copy2)

    # M2: Interrupted atomic write leaves original hooks.json intact
    def _boom_write(_target, _content, **_kw):
        raise OSError("simulated crash during write")

    monkeypatch.setattr(integ_mod, "_atomic_write_text", _boom_write)
    fail_write = adapter.configure_hooks(user_home=user_home, backup_root=backups, confirm=True)
    assert fail_write["ok"] is False
    assert hooks_path.read_text(encoding="utf-8") == orig_hooks_text
    assert not marker.exists()
    monkeypatch.undo()
    monkeypatch.setenv("AGENTFIREWALL_PYTHON", sys.executable)

    # M1 + M2 + L2: Valid run succeeds without executing guard script, preserves unrelated plugin, and is idempotent
    ok1 = adapter.configure_hooks(user_home=user_home, backup_root=backups, confirm=True)
    assert ok1["ok"] is True
    assert ok1["updated"] is True
    assert ok1["backup_path"] is not None
    assert not marker.exists(), "Installed guard script must NEVER be executed!"
    updated_data = json.loads(hooks_path.read_text(encoding="utf-8"))
    assert updated_data["unrelated_plugin"] == {"PreToolUse": []}
    assert updated_data["agentfirewall"]["PreInvocation"][1]["command"] == "echo custom-keep"

    # L2: Second run produces NO redundant backup
    ok2 = adapter.configure_hooks(user_home=user_home, backup_root=backups, confirm=True)
    assert ok2["ok"] is True
    assert ok2["updated"] is False
    assert ok2["backup_path"] is None
    assert not marker.exists()

    # Rollback verification: original hooks.json restored verbatim from backup
    bak_text = Path(ok1["backup_path"]).read_text(encoding="utf-8")
    assert bak_text == orig_hooks_text

    # M2: Symlink check rejects symlinked hooks.json (when OS allows creating symlinks)
    sym_home = tmp_path / "sym_user"
    sym_pdir = sym_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    (sym_pdir / "scripts").mkdir(parents=True)
    (sym_pdir / "scripts" / "pre_tool_guard.py").write_text("# stub", encoding="utf-8")
    real_outside = tmp_path / "outside.json"
    real_outside.write_text(orig_hooks_text, encoding="utf-8")
    try:
        (sym_pdir / "hooks.json").symlink_to(real_outside)
    except OSError:
        pass  # Windows unprivileged symlink creation unavailable
    else:
        sym_res = adapter.configure_hooks(user_home=sym_home, backup_root=backups, confirm=True)
        assert sym_res["ok"] is False
        assert "symlink" in sym_res["error"].lower()
