"""Adversarial security tests for engine lifecycle management and Integration Manager."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import pytest

from proxy.integrations import (
    AntigravityAdapter,
    ClaudeCodeAdapter,
    CursorAdapter,
    verify_live_interception,
)
from proxy.lifecycle import (
    _lifecycle_lock,
    _lock_path,
    _reject_symlink,
    _write_state,
    get_engine_lifecycle_status,
    start_engine,
    stop_engine,
)
from proxy.onboarding import initialize_agentfirewall, parse_env_file


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_stop_refuses_pid_reuse_spoofing_and_leaves_unrelated_process_alive(tmp_path: Path) -> None:
    home = tmp_path / "spoof_home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True

    # Spawn a harmless unrelated child process and spoof its PID with a bogus creation timestamp
    victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    try:
        _write_state(
            home,
            {
                "pid": victim.pid,
                "process_create_time": 12345,  # definitely does not match real creation time
                "host": "127.0.0.1",
                "port": _free_port(),
            },
        )
        status = get_engine_lifecycle_status(home_dir=home)
        assert status["pid_ownership_mismatch"] is True
        assert status["pid_alive"] is False
        assert status["state"] == "stopped"

        stop_res = stop_engine(home_dir=home)
        assert stop_res["ok"] is False
        assert stop_res["pid_ownership_mismatch"] is True
        # Victim process MUST still be alive!
        assert victim.poll() is None
        assert not (home / "run" / "engine.json").exists()
    finally:
        victim.terminate()
        victim.wait(timeout=5)


def test_concurrent_lifecycle_lock_serializes_and_times_out_cleanly(tmp_path: Path) -> None:
    home = tmp_path / "lock_home"
    home.mkdir()
    lp = _lock_path(home)
    lp.parent.mkdir(parents=True, exist_ok=True)
    # Create an active lock owned by the current live process
    lp.write_text(f"{os.getpid()}:9999999999.0\n", encoding="ascii")

    with pytest.raises(TimeoutError, match="lifecycle lock"):
        with _lifecycle_lock(home, timeout=0.6):
            raise AssertionError("Should not acquire active lock")


def test_stale_lifecycle_lock_from_dead_pid_is_recovered(tmp_path: Path) -> None:
    home = tmp_path / "stale_lock_home"
    home.mkdir()
    lp = _lock_path(home)
    lp.parent.mkdir(parents=True, exist_ok=True)
    lp.write_text("99999999:1.0\n", encoding="ascii")

    with _lifecycle_lock(home, timeout=2.0):
        assert lp.is_file()
    assert not lp.exists()


def test_symlink_runtime_file_rejected_deterministic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Deterministic symlink-rejection test that executes on unprivileged Windows too."""
    fake_link = tmp_path / "engine.json"
    fake_link.write_text("{}", encoding="utf-8")
    orig_is_symlink = Path.is_symlink

    def _fake_is_symlink(self: Path) -> bool:
        if self == fake_link:
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    with pytest.raises(PermissionError, match="symlink"):
        _reject_symlink(fake_link)


def test_symlink_runtime_file_rejected(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("sensitive", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
        is_junction = False
    except OSError:
        if os.name != "nt":
            raise
        import _winapi

        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        link = tmp_path / "link_junction"
        _winapi.CreateJunction(str(real_dir), str(link))
        is_junction = True

    try:
        with pytest.raises(PermissionError, match=r"symlink|junction|reparse"):
            _reject_symlink(link)
    finally:
        if is_junction and link.exists():
            link.unlink()


def test_antigravity_repair_scripts_backs_up_and_preserves_disabled_state(tmp_path: Path) -> None:
    user_home = tmp_path / "user"
    plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    scripts_dir = plugin_dir / "scripts"
    scripts_dir.mkdir(parents=True)
    manifest = plugin_dir / "plugin.json"
    manifest.write_text(json.dumps({"name": "agentfirewall", "disabled": True}), encoding="utf-8")
    (scripts_dir / "pre_tool_guard.py").write_text("# old tampered hook", encoding="utf-8")

    repo = tmp_path / "repo"
    src_scripts = repo / "integrations" / "antigravity" / "scripts"
    src_scripts.mkdir(parents=True)
    (src_scripts / "pre_tool_guard.py").write_text("# authoritative hook", encoding="utf-8")
    (src_scripts / "launch_mcp_proxy.py").write_text("# authoritative launcher", encoding="utf-8")

    adapter = AntigravityAdapter()
    plan = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=tmp_path / "backups", confirm=False)
    assert plan["dry_run"] is True
    assert set(plan["would_sync"]) == {"pre_tool_guard.py", "launch_mcp_proxy.py"}
    assert (scripts_dir / "pre_tool_guard.py").read_text(encoding="utf-8") == "# old tampered hook"

    applied = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=tmp_path / "backups", confirm=True)
    assert applied["ok"] is True
    assert applied["plugin_enabled_state_modified"] is False
    assert (scripts_dir / "pre_tool_guard.py").read_text(encoding="utf-8") == "# authoritative hook"
    assert (scripts_dir / "launch_mcp_proxy.py").read_text(encoding="utf-8") == "# authoritative launcher"
    assert json.loads(manifest.read_text(encoding="utf-8"))["disabled"] is True
    assert (Path(applied["backup_dir"]) / "pre_tool_guard.py").read_text(encoding="utf-8") == "# old tampered hook"


def test_claude_and_cursor_configure_rollback_and_live_interception(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    (proj / ".cursor").mkdir(parents=True)
    original_cursor = json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "fs-srv"]}}})
    cursor_cfg = proj / ".cursor" / "mcp.json"
    cursor_cfg.write_text(original_cursor, encoding="utf-8")

    home = tmp_path / "afw_home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True

    cursor = CursorAdapter()
    dry = cursor.configure(project_dir=proj, home_dir=home, apply=False)
    assert dry["ok"] is True
    assert cursor_cfg.read_text(encoding="utf-8") == original_cursor

    applied = cursor.configure(project_dir=proj, home_dir=home, apply=True)
    assert applied["ok"] is True
    assert "proxy-stdio" in cursor_cfg.read_text(encoding="utf-8")

    rb = cursor.rollback(config_path=cursor_cfg, home_dir=home)
    assert rb["ok"] is True
    assert json.loads(cursor_cfg.read_text(encoding="utf-8")) == json.loads(original_cursor)

    # Verify live interception against an isolated real engine
    port = _free_port()
    try:
        started = start_engine(home_dir=home, host="127.0.0.1", port=port, wait_seconds=12.0)
        assert started["ok"] is True, started
        cfg = parse_env_file(home / "config.env")
        probe = verify_live_interception(
            engine_url=f"http://127.0.0.1:{port}",
            auth_token=cfg["AGENTFIREWALL_TOKEN"],
        )
        assert probe["verified"] is True
        assert probe["verdict"] == "BLOCK"
        assert probe["rule_id"] == "mcp_unregistered_tool"
    finally:
        stop_engine(home_dir=home, timeout=6.0)
