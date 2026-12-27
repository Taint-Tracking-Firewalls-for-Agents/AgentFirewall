"""Focused tests for Milestone P2: First-Run Init, MCP Wrap, and Lifecycle CLI."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

import pytest

from proxy.cli import main as cli_main
from proxy.onboarding import (
    _atomic_write_text,
    initialize_agentfirewall,
    parse_env_file,
    rollback_mcp_config,
    wrap_mcp_config,
)


def test_init_generates_distinct_secrets_without_leaking(tmp_path: Path, capsys):
    home = tmp_path / ".agentfirewall"
    rc = cli_main(["init", "--home", str(home)])
    captured = capsys.readouterr()
    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["reused_existing_config"] is False
    assert all(payload["self_test"].values())
    assert "does NOT automatically protect" in payload["protection_warning"]

    cfg_path = home / "config.env"
    assert cfg_path.is_file()
    cfg = parse_env_file(cfg_path)
    secrets = [cfg["AGENTFIREWALL_TOKEN"], cfg["AGENTFIREWALL_ADMIN_TOKEN"], cfg["AUDIT_HMAC_KEY"]]
    assert all(len(s) >= 32 for s in secrets)
    assert len(set(secrets)) == 3

    # Never leak secret values into CLI output
    for s in secrets:
        assert s not in captured.out
        assert s not in captured.err

    # POSIX permission verification (Windows reports honest NTFS ACL note)
    perm_info = payload["permissions"]["config_env"]
    if os.name == "posix":
        mode = stat.S_IMODE(os.stat(cfg_path).st_mode)
        assert (mode & 0o077) == 0
        assert perm_info["posix_mode_enforced"] is True
    else:
        assert perm_info["posix_mode_enforced"] is False
        assert "NTFS ACL" in perm_info["note"]


def test_init_preserves_existing_secrets_and_explicit_rotation_backs_up(tmp_path: Path):
    home = tmp_path / ".agentfirewall"
    first = initialize_agentfirewall(home_dir=home)
    assert first["ok"] is True
    cfg1 = parse_env_file(home / "config.env")

    # Repeated init must preserve existing secrets
    second = initialize_agentfirewall(home_dir=home)
    assert second["ok"] is True
    assert second["reused_existing_config"] is True
    cfg2 = parse_env_file(home / "config.env")
    assert cfg2 == cfg1

    # Explicit rotation backs up previous config.env and produces distinct new secrets
    rotated = initialize_agentfirewall(home_dir=home, force_rotate_secrets=True)
    assert rotated["ok"] is True
    assert rotated["secrets_rotated"] is True
    assert rotated["backup_created"] is not None
    bak_cfg = parse_env_file(Path(rotated["backup_created"]))
    assert bak_cfg == cfg1
    cfg3 = parse_env_file(home / "config.env")
    assert cfg3["AGENTFIREWALL_TOKEN"] != cfg1["AGENTFIREWALL_TOKEN"]
    assert cfg3["AGENTFIREWALL_ADMIN_TOKEN"] != cfg1["AGENTFIREWALL_ADMIN_TOKEN"]
    assert cfg3["AUDIT_HMAC_KEY"] != cfg1["AUDIT_HMAC_KEY"]


def test_init_invalid_policy_fails_validation_and_atomic_write_recovers(tmp_path: Path, monkeypatch):
    bad_policy = tmp_path / "bad.yaml"
    bad_policy.write_text("not: [valid: yaml", encoding="utf-8")
    home = tmp_path / ".agentfirewall"
    res = initialize_agentfirewall(home_dir=home, policy_source=str(bad_policy))
    assert res["ok"] is False
    assert any("policy_load_error" in msg for msg in res["config_issues"])

    # Atomic write failure must leave existing target untouched and remove temp files
    target = tmp_path / "keep.txt"
    target.write_text("original", encoding="utf-8")

    def _fail_replace(src, dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(OSError):
        _atomic_write_text(target, "new-content")
    assert target.read_text(encoding="utf-8") == "original"
    assert not list(tmp_path.glob(".afw_tmp_*"))


def test_wrap_dry_run_apply_idempotent_and_rollback(tmp_path: Path):
    home = tmp_path / ".agentfirewall"
    initialize_agentfirewall(home_dir=home)

    mcp_cfg = tmp_path / ".mcp.json"
    original = {
        "customSetting": {"theme": "dark"},
        "mcpServers": {
            "local-fs": {
                "command": "node",
                "args": ["server.js", "--root", "/tmp"],
                "env": {"KEEP_ME": "yes"},
            },
            "remote-sse": {
                "url": "https://example.com/mcp",
            },
        },
    }
    original_text = json.dumps(original, indent=2)
    mcp_cfg.write_text(original_text, encoding="utf-8")

    # Preview without --yes never modifies file
    preview = wrap_mcp_config(config_path=mcp_cfg, home_dir=home)
    assert preview["ok"] is True
    assert preview["modified"] is False
    assert preview["would_wrap"] == ["local-fs"]
    assert any(u["server"] == "remote-sse" for u in preview["unsupported_servers"])
    assert mcp_cfg.read_text(encoding="utf-8") == original_text

    # Dry-run never modifies file or creates backup
    dry = wrap_mcp_config(config_path=mcp_cfg, home_dir=home, dry_run=True)
    assert dry["modified"] is False
    assert dry["mode"] == "dry-run"
    assert mcp_cfg.read_text(encoding="utf-8") == original_text

    # Apply backs up and wraps only supported stdio server, preserving settings & env
    applied = wrap_mcp_config(config_path=mcp_cfg, home_dir=home, apply=True)
    assert applied["ok"] is True
    assert applied["modified"] is True
    assert applied["wrapped"] == ["local-fs"]
    backup_path = Path(applied["backup_path"])
    assert backup_path.is_file()
    updated = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    assert updated["customSetting"] == {"theme": "dark"}
    assert updated["mcpServers"]["remote-sse"] == {"url": "https://example.com/mcp"}
    fs_entry = updated["mcpServers"]["local-fs"]
    assert "proxy-stdio" in fs_entry["args"]
    assert "local-fs" in fs_entry["args"]
    assert fs_entry["env"] == {"KEEP_ME": "yes"}
    assert fs_entry["args"][-3:] == ["node", "server.js", "--root"] or "node" in fs_entry["args"]

    # Idempotent: running wrap again skips already wrapped server
    again = wrap_mcp_config(config_path=mcp_cfg, home_dir=home, apply=True)
    assert again["ok"] is True
    assert again["modified"] is False
    assert again["skipped_already_wrapped"] == ["local-fs"]

    # Rollback restores exact original text
    rb = rollback_mcp_config(config_path=mcp_cfg, home_dir=home)
    assert rb["ok"] is True
    assert mcp_cfg.read_text(encoding="utf-8") == original_text


def test_wrap_rejects_malformed_and_unsupported_configs(tmp_path: Path):
    home = tmp_path / ".agentfirewall"
    initialize_agentfirewall(home_dir=home)

    malformed = tmp_path / "bad.json"
    malformed.write_text("{not-json", encoding="utf-8")
    r_bad = wrap_mcp_config(config_path=malformed, home_dir=home, apply=True)
    assert r_bad["ok"] is False
    assert r_bad["supported"] is False
    assert malformed.read_text(encoding="utf-8") == "{not-json"

    unsupported = tmp_path / "other.json"
    unsupported.write_text(json.dumps({"servers": {}}), encoding="utf-8")
    r_unsup = wrap_mcp_config(config_path=unsupported, home_dir=home, apply=True)
    assert r_unsup["ok"] is False
    assert r_unsup["supported"] is False


def test_lifecycle_status_doctor_upgrade_uninstall(tmp_path: Path, capsys):
    home = tmp_path / ".agentfirewall"

    # Doctor fails cleanly before init
    assert cli_main(["doctor", "--home", str(home)]) == 1
    doc_pre = json.loads(capsys.readouterr().out)
    assert doc_pre["ok"] is False
    assert doc_pre["checks"]["home_initialized"]["ok"] is False

    # Init
    assert cli_main(["init", "--home", str(home)]) == 0
    capsys.readouterr()
    cfg_before = parse_env_file(home / "config.env")

    # Status must NOT claim PROTECTED just because AgentFirewall is installed
    assert cli_main(["status", "--home", str(home), "--path", str(tmp_path)]) == 0
    stat_out = json.loads(capsys.readouterr().out)
    assert stat_out["initialized"] is True
    assert stat_out["coverage"]["status"] != "PROTECTED"
    assert stat_out["engine_healthy"] is False

    # Doctor passes after init
    assert cli_main(["doctor", "--home", str(home), "--path", str(tmp_path)]) == 0
    doc_post = json.loads(capsys.readouterr().out)
    assert doc_post["ok"] is True

    # Upgrade creates backup and preserves secrets
    assert cli_main(["upgrade", "--home", str(home)]) == 0
    upg = json.loads(capsys.readouterr().out)
    assert upg["ok"] is True
    assert upg["secrets_preserved"] is True
    assert Path(upg["backup_dir"]).is_dir()
    assert parse_env_file(home / "config.env") == cfg_before

    # Uninstall refuses without --confirm
    assert cli_main(["uninstall", "--home", str(home)]) == 1
    un_ref = json.loads(capsys.readouterr().out)
    assert un_ref["ok"] is False
    assert (home / "config.env").is_file()

    # Uninstall with --confirm preserves user data by default
    assert cli_main(["uninstall", "--home", str(home), "--confirm"]) == 0
    un_ok = json.loads(capsys.readouterr().out)
    assert un_ok["ok"] is True
    assert un_ok["data_preserved"] is True
    assert not (home / "config.env").exists()
    assert (home / "data").is_dir()
    assert (home / "backups").is_dir()
    assert (home / "policy.yaml").is_file()

    # Explicit --purge-data deletes home dir
    assert cli_main(["uninstall", "--home", str(home), "--confirm", "--purge-data"]) == 0
    assert not home.exists()
