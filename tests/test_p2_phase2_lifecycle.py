"""Phase 2 tests: environment detection, approval-gated repair, honest status, and Device Privacy self-test."""
from __future__ import annotations

import json
from pathlib import Path

from proxy.cli import main as cli_main
from proxy.onboarding import (
    detect_platform_environment,
    get_status,
    initialize_agentfirewall,
    parse_env_file,
    repair_installation,
    run_offline_self_test,
    upgrade_installation,
    uninstall_installation,
)


def test_detect_platform_environment_read_only() -> None:
    env = detect_platform_environment()
    assert env["platform"] in ("windows_native", "linux_wsl2", "linux_native") or bool(env["platform"])
    assert isinstance(env["python_supported"], bool)
    assert isinstance(env["cli_on_path"], bool)
    assert "antigravity_plugin_present" in env["clients"]
    assert "cursor_dir_present" in env["clients"]
    assert "claude_cli_on_path" in env["clients"]


def test_offline_self_test_includes_device_privacy_guard(tmp_path: Path) -> None:
    home = tmp_path / "afw-home"
    init_res = initialize_agentfirewall(home_dir=home)
    assert init_res["ok"] is True
    checks = run_offline_self_test(home / "policy.yaml")
    assert checks["device_privacy_guard_ok"] is True
    assert all(checks.values())


def test_repair_dry_run_and_apply_preserve_secrets_and_user_policy(tmp_path: Path) -> None:
    home = tmp_path / "afw-home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True

    cfg_before = parse_env_file(home / "config.env")
    policy_path = home / "policy.yaml"
    custom_marker = "# user-custom-policy-marker\n"
    policy_path.write_text(policy_path.read_text(encoding="utf-8") + custom_marker, encoding="utf-8")

    # Simulate missing audit DB (partial corruption / incomplete install)
    audit_db = home / "data" / "audit_engine.db"
    assert audit_db.is_file()
    audit_db.unlink()

    # Without confirm=True -> dry-run plan only, nothing modified
    plan = repair_installation(home_dir=home, confirm=False)
    assert plan["ok"] is True and plan["dry_run"] is True
    assert any("audit_engine.db" in item for item in plan["planned_actions"])
    assert not audit_db.exists()

    # With confirm=True -> backs up, repairs missing DB, preserves secrets & user policy
    repaired = repair_installation(home_dir=home, confirm=True)
    assert repaired["ok"] is True and repaired["dry_run"] is False
    assert repaired["secrets_preserved"] is True
    assert repaired["user_policy_preserved"] is True
    assert audit_db.is_file()
    assert Path(repaired["backup_dir"]).is_dir()
    assert parse_env_file(home / "config.env") == cfg_before
    assert custom_marker in policy_path.read_text(encoding="utf-8")
    assert repaired["self_test"]["device_privacy_guard_ok"] is True


def test_repair_cli_command_and_status_device_privacy_defaults(tmp_path: Path, capsys) -> None:
    home = tmp_path / "afw-home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True
    (home / "data" / "audit_engine.db").unlink()

    # Dry-run via CLI
    assert cli_main(["repair", "--home", str(home)]) == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True

    # Apply via CLI --yes
    assert cli_main(["repair", "--home", str(home), "--yes"]) == 0
    rep_out = json.loads(capsys.readouterr().out)
    assert rep_out["ok"] is True and rep_out["dry_run"] is False

    # Status reports honest environment & Device Privacy Guard defaults
    status = get_status(home_dir=home, project_dir=tmp_path)
    assert "environment" in status
    assert "clipboard_read" in status["device_privacy_defaults"]["block"]
    assert "keystroke_capture" in status["device_privacy_defaults"]["block"]
    assert "input_monitoring" in status["device_privacy_defaults"]["block"]
    assert "screenshot" in status["device_privacy_defaults"]["ask"]
    assert "camera" in status["device_privacy_defaults"]["ask"]
    assert "microphone" in status["device_privacy_defaults"]["ask"]
    assert "does not by itself protect" in status["note"]

    # Upgrade + uninstall preserves user data by default
    upg = upgrade_installation(home_dir=home)
    assert upg["ok"] is True and upg["secrets_preserved"] is True
    un = uninstall_installation(home_dir=home, confirm=True, purge_data=False)
    assert un["ok"] is True
    assert (home / "data").is_dir()
    assert (home / "policy.yaml").is_file()


def test_engine_loads_config_env_and_fails_closed_without_secrets(tmp_path: Path, monkeypatch, capsys) -> None:
    import uvicorn

    home = tmp_path / "afw-home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True
    cfg = parse_env_file(home / "config.env")
    assert cfg["AGENTFIREWALL_TOKEN"] and cfg["AGENTFIREWALL_ADMIN_TOKEN"] and cfg["AUDIT_HMAC_KEY"]

    # Clear env vars so engine must read from config.env
    for k in ("AGENTFIREWALL_TOKEN", "AGENTFIREWALL_ADMIN_TOKEN", "AUDIT_HMAC_KEY"):
        monkeypatch.delenv(k, raising=False)

    captured: dict[str, object] = {}

    def _fake_run(app, **kwargs):
        captured["app"] = app
        captured["host"] = kwargs.get("host")
        captured["port"] = kwargs.get("port")

    monkeypatch.setattr(uvicorn, "run", _fake_run)
    rc = cli_main([
        "engine",
        "--home", str(home),
        "--policy", str(home / "policy.yaml"),
        "--db", str(tmp_path / "a.db"),
        "--session-db", str(tmp_path / "s.db"),
        "--ops-db", str(tmp_path / "o.db"),
        "--prov-db", str(tmp_path / "p.db"),
        "--registry-db", str(tmp_path / "r.db"),
        "--cap-db", str(tmp_path / "c.db"),
        "--task-db", str(tmp_path / "t.db"),
        "--intel-db", str(tmp_path / "i.db"),
        "--lockdown-state", str(tmp_path / "l.json"),
        "--crl-db", str(tmp_path / "crl.db"),
    ])
    out = capsys.readouterr()
    assert rc == 0
    assert captured["app"] is not None
    # Secrets must never be printed
    for secret in (cfg["AGENTFIREWALL_TOKEN"], cfg["AGENTFIREWALL_ADMIN_TOKEN"], cfg["AUDIT_HMAC_KEY"]):
        assert secret not in out.out and secret not in out.err

    # Empty home (no config.env, no env vars) must still fail closed
    empty_home = tmp_path / "empty-home"
    empty_home.mkdir()
    rc_fail = cli_main([
        "engine",
        "--home", str(empty_home),
        "--policy", str(home / "policy.yaml"),
        "--db", str(tmp_path / "a2.db"),
        "--session-db", str(tmp_path / "s2.db"),
        "--ops-db", str(tmp_path / "o2.db"),
        "--prov-db", str(tmp_path / "p2.db"),
        "--registry-db", str(tmp_path / "r2.db"),
        "--cap-db", str(tmp_path / "c2.db"),
        "--task-db", str(tmp_path / "t2.db"),
        "--intel-db", str(tmp_path / "i2.db"),
        "--lockdown-state", str(tmp_path / "l2.json"),
        "--crl-db", str(tmp_path / "crl2.db"),
    ])
    err_out = capsys.readouterr().err
    assert rc_fail != 0
    assert "auth_token" in err_out
