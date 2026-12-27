"""Tests for supervised engine lifecycle management and Integration Manager adapters."""
from __future__ import annotations

import json
from pathlib import Path
import socket

from proxy.integrations import (
    AntigravityAdapter,
    ClaudeCodeAdapter,
    CursorAdapter,
    IntegrationManager,
)
from proxy.lifecycle import (
    _is_loopback_host,
    _write_state,
    get_engine_lifecycle_status,
    restart_engine,
    start_engine,
    stop_engine,
)
from proxy.onboarding import initialize_agentfirewall, wrap_mcp_config


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_loopback_host_check() -> None:
    assert _is_loopback_host("127.0.0.1") is True
    assert _is_loopback_host("::1") is True
    assert _is_loopback_host("localhost") is True
    assert _is_loopback_host("0.0.0.0") is False
    assert _is_loopback_host("::") is False
    assert _is_loopback_host("192.168.1.5") is False


def test_lifecycle_not_installed_and_refuses_public_bind(tmp_path: Path) -> None:
    empty_home = tmp_path / "uninit"
    status = get_engine_lifecycle_status(home_dir=empty_home)
    assert status["state"] == "not_installed"
    assert start_engine(home_dir=empty_home)["ok"] is False

    home = tmp_path / "afw_home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True

    pub = start_engine(home_dir=home, host="0.0.0.0", port=_free_port())
    assert pub["ok"] is False
    assert "non-loopback" in pub["error"]


def test_lifecycle_stale_pid_detected_and_cleaned(tmp_path: Path) -> None:
    home = tmp_path / "afw_stale"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True
    _write_state(home, {"pid": 99999999, "host": "127.0.0.1", "port": _free_port()})

    status = get_engine_lifecycle_status(home_dir=home)
    assert status["state"] == "stopped"
    assert status["stale_state_detected"] is True
    assert status["pid"] is None

    stop_res = stop_engine(home_dir=home)
    assert stop_res["ok"] is True
    assert stop_res["stale_state_cleaned"] is True
    assert not (home / "run" / "engine.json").exists()


def test_lifecycle_start_health_restart_stop_isolated(tmp_path: Path) -> None:
    home = tmp_path / "afw_live"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True
    port = _free_port()

    try:
        started = start_engine(home_dir=home, host="127.0.0.1", port=port, wait_seconds=12.0)
        assert started["ok"] is True, started
        assert started["state"] == "healthy"
        assert isinstance(started["pid"], int)

        st = get_engine_lifecycle_status(home_dir=home)
        assert st["state"] == "healthy"
        assert st["pid_alive"] is True
        assert st["health"]["ok"] is True
        # Ensure no secret token leaks into status payload
        assert "AGENTFIREWALL_TOKEN" not in json.dumps(st)

        # Repeated start returns already_running cleanly
        again = start_engine(home_dir=home, host="127.0.0.1", port=port)
        assert again["ok"] is True
        assert again["already_running"] is True

        # Restart succeeds with clean PID transition
        restarted = restart_engine(home_dir=home, host="127.0.0.1", port=port, wait_seconds=12.0)
        assert restarted["ok"] is True, restarted
        assert restarted["restarted"] is True
        assert restarted["state"] == "healthy"
    finally:
        stopped = stop_engine(home_dir=home, timeout=6.0)
        assert stopped["ok"] is True
        assert stopped["state"] == "stopped"

    after = get_engine_lifecycle_status(home_dir=home)
    assert after["state"] == "stopped"
    assert after["pid_alive"] is False


def test_integration_manager_antigravity_disabled_and_drift(tmp_path: Path) -> None:
    user_home = tmp_path / "user"
    proj = tmp_path / "proj"
    proj.mkdir()

    # Not installed
    mgr = IntegrationManager(adapters=[AntigravityAdapter(), ClaudeCodeAdapter(), CursorAdapter()])
    r0 = mgr.get_report(user_home=user_home, project_dir=proj)
    assert r0["count"] == 3
    assert all(item["status"] == "not_installed" for item in r0["integrations"])

    # Antigravity installed & disabled — must report installed_disabled and NEVER modify plugin.json
    pdir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    (pdir / "scripts").mkdir(parents=True)
    manifest = pdir / "plugin.json"
    manifest.write_text(json.dumps({"name": "agentfirewall", "disabled": True}), encoding="utf-8")
    (pdir / "hooks.json").write_text("{}", encoding="utf-8")
    (pdir / "mcp_config.json").write_text("{}", encoding="utf-8")
    (pdir / "scripts" / "pre_tool_guard.py").write_text("# stale", encoding="utf-8")

    fake_repo = tmp_path / "repo"
    (fake_repo / "integrations" / "antigravity" / "scripts").mkdir(parents=True)
    (fake_repo / "integrations" / "antigravity" / "scripts" / "pre_tool_guard.py").write_text(
        "# current", encoding="utf-8"
    )
    (fake_repo / "integrations" / "antigravity" / "scripts" / "launch_mcp_proxy.py").write_text(
        "# launcher", encoding="utf-8"
    )

    rep = AntigravityAdapter().inspect(user_home=user_home, project_dir=proj, repo_root=fake_repo)
    assert rep.status == "installed_disabled"
    assert rep.enabled is False
    assert any("pre_tool_guard.py" in d for d in rep.drift_issues)
    assert any("launch_mcp_proxy.py" in d for d in rep.drift_issues)
    # Must remain disabled (read-only guarantee)
    assert json.loads(manifest.read_text(encoding="utf-8"))["disabled"] is True


def test_integration_manager_detects_unwrapped_and_wrapped_mcp(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    mcp_cfg = proj / ".mcp.json"
    mcp_cfg.write_text(
        json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "server-fs"]}}}),
        encoding="utf-8",
    )

    c1 = ClaudeCodeAdapter().inspect(user_home=tmp_path, project_dir=proj)
    assert c1.status == "drift_detected"
    assert c1.details["unwrapped_servers"] == ["fs"]

    home = tmp_path / "afw_home"
    initialize_agentfirewall(home_dir=home)
    wrap_res = wrap_mcp_config(config_path=mcp_cfg, home_dir=home, apply=True)
    assert wrap_res["ok"] is True

    c2 = ClaudeCodeAdapter().inspect(user_home=tmp_path, project_dir=proj)
    assert c2.status == "installed_unverified"
    assert c2.details["wrapped_servers"] == ["fs"]
    assert c2.details["unwrapped_servers"] == []
