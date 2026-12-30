"""Adversarial security tests for AntigravityAdapter.repair_scripts()."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import pytest

from proxy import integrations as integ_mod
from proxy.integrations import AntigravityAdapter, _repair_lock


def _setup_plugin_and_repo(tmp_path: Path):
    user_home = tmp_path / "user"
    plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    dst_scripts = plugin_dir / "scripts"
    dst_scripts.mkdir(parents=True)
    manifest = plugin_dir / "plugin.json"
    manifest.write_text(json.dumps({"name": "agentfirewall", "disabled": True}), encoding="utf-8")
    (dst_scripts / "pre_tool_guard.py").write_text("# old guard\n", encoding="utf-8")
    (dst_scripts / "launch_mcp_proxy.py").write_text("# old launcher\n", encoding="utf-8")

    repo = tmp_path / "repo"
    src_scripts = repo / "integrations" / "antigravity" / "scripts"
    src_scripts.mkdir(parents=True)
    (src_scripts / "pre_tool_guard.py").write_text("# new guard\n", encoding="utf-8")
    (src_scripts / "launch_mcp_proxy.py").write_text("# new launcher\n", encoding="utf-8")

    backups = tmp_path / "backups"
    return user_home, plugin_dir, dst_scripts, manifest, repo, src_scripts, backups


def test_repair_scripts_idempotent_and_preserves_plugin_state(tmp_path: Path) -> None:
    user_home, _pdir, dst_scripts, manifest, repo, _src, backups = _setup_plugin_and_repo(tmp_path)
    adapter = AntigravityAdapter()

    r1 = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert r1["ok"] is True
    assert r1["plugin_enabled_state_modified"] is False
    assert len(r1["synced"]) == 2
    assert r1["backup_dir"] is not None
    assert (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8") == "# new guard\n"
    assert (dst_scripts / "launch_mcp_proxy.py").read_text(encoding="utf-8") == "# new launcher\n"
    assert json.loads(manifest.read_text(encoding="utf-8"))["disabled"] is True

    # Repeat: must be no-op with NO redundant backup
    r2 = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert r2["ok"] is True
    assert r2["synced"] == []
    assert r2["backup_dir"] is None


def test_repair_scripts_rejects_non_utf8_and_unexpected_file_type(tmp_path: Path) -> None:
    user_home, _pdir, dst_scripts, _manifest, repo, src_scripts, backups = _setup_plugin_and_repo(tmp_path)
    adapter = AntigravityAdapter()

    # Binary/corrupt source rejected
    (src_scripts / "pre_tool_guard.py").write_bytes(b"\xff\xfe\x00\x01")
    r_bin = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert r_bin["ok"] is False
    assert (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8") == "# old guard\n"

    # Directory in place of script rejected
    (src_scripts / "pre_tool_guard.py").unlink()
    (src_scripts / "pre_tool_guard.py").mkdir()
    r_dir = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert r_dir["ok"] is False
    assert "not a regular file" in r_dir["error"]


def test_repair_scripts_backup_failure_aborts_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    user_home, _pdir, dst_scripts, _manifest, repo, _src, backups = _setup_plugin_and_repo(tmp_path)
    adapter = AntigravityAdapter()

    def _boom_copy(_s, _d):
        raise OSError("backup disk full")

    monkeypatch.setattr(integ_mod.shutil, "copy2", _boom_copy)
    res = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert res["ok"] is False
    assert "backup disk full" in res["error"]
    assert (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8") == "# old guard\n"
    assert (dst_scripts / "launch_mcp_proxy.py").read_text(encoding="utf-8") == "# old launcher\n"


def test_repair_scripts_partial_write_rolls_back_first_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_home, _pdir, dst_scripts, _manifest, repo, _src, backups = _setup_plugin_and_repo(tmp_path)
    adapter = AntigravityAdapter()
    real_atomic = integ_mod._atomic_write_text
    calls = {"n": 0}

    def _fail_on_second(target: Path, content: str, *, mode: int = 0o600):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated crash on second script")
        return real_atomic(target, content, mode=mode)

    monkeypatch.setattr(integ_mod, "_atomic_write_text", _fail_on_second)
    res = adapter.repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert res["ok"] is False
    assert "pre_tool_guard.py" in res["rolled_back"]
    # First file MUST be rolled back to original content
    assert (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8") == "# old guard\n"
    assert (dst_scripts / "launch_mcp_proxy.py").read_text(encoding="utf-8") == "# old launcher\n"


def test_repair_scripts_concurrent_lock_blocks_overlapping_run(tmp_path: Path) -> None:
    backups = tmp_path / "backups"
    with _repair_lock(backups, timeout=1.0):
        with pytest.raises(TimeoutError, match="repair lock"):
            with _repair_lock(backups, timeout=0.3):
                raise AssertionError("Should not acquire active repair lock")


def test_repair_scripts_rejects_symlinks_when_supported(tmp_path: Path) -> None:
    user_home, _pdir, dst_scripts, _manifest, repo, _src, backups = _setup_plugin_and_repo(tmp_path)
    outside = tmp_path / "outside.py"
    outside.write_text("# attacker", encoding="utf-8")
    target = dst_scripts / "pre_tool_guard.py"
    target.unlink()
    junction_created = False
    try:
        target.symlink_to(outside)
    except OSError:
        if os.name != "nt":
            raise
        # Real OS NTFS directory junction (unprivileged on Windows — no mock, real reparse-point check!)
        import _winapi
        import shutil

        outside_dir = tmp_path / "outside_scripts_dir"
        outside_dir.mkdir()
        (outside_dir / "pre_tool_guard.py").write_text("# attacker", encoding="utf-8")
        shutil.rmtree(dst_scripts)
        _winapi.CreateJunction(str(outside_dir), str(dst_scripts))
        junction_created = True

    try:
        res = AntigravityAdapter().repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
        assert res["ok"] is False
        err_low = res["error"].lower()
        assert ("symlink" in err_low) or ("junction" in err_low) or ("reparse" in err_low), res["error"]
        assert outside.read_text(encoding="utf-8") == "# attacker"
    finally:
        if junction_created and dst_scripts.exists():
            dst_scripts.unlink()


def test_repair_scripts_rejects_simulated_symlinks_on_all_platforms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic symlink-rejection test that runs even on unprivileged Windows."""
    user_home, _pdir, dst_scripts, _manifest, repo, _src, backups = _setup_plugin_and_repo(tmp_path)
    target = dst_scripts / "pre_tool_guard.py"
    orig_is_symlink = Path.is_symlink

    def _fake_is_symlink(self: Path) -> bool:
        if self == target:
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    res = AntigravityAdapter().repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert res["ok"] is False
    assert "symlink" in res["error"].lower()
    assert target.read_text(encoding="utf-8") == "# old guard\n"


def test_repair_scripts_strips_group_other_write_bits_on_posix(tmp_path: Path) -> None:
    user_home, _pdir, dst_scripts, _manifest, repo, _src, backups = _setup_plugin_and_repo(tmp_path)
    if os.name == "posix":
        os.chmod(dst_scripts / "pre_tool_guard.py", 0o666)
    res = AntigravityAdapter().repair_scripts(user_home=user_home, repo_root=repo, backup_root=backups, confirm=True)
    assert res["ok"] is True
    if os.name == "posix":
        mode = stat.S_IMODE(os.lstat(dst_scripts / "pre_tool_guard.py").st_mode)
        assert (mode & 0o077) == 0, f"Unsafe group/other bits survived: {oct(mode)}"
    assert (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8") == "# new guard\n"
    expected_sha = hashlib.sha256(
        (repo / "integrations" / "antigravity" / "scripts" / "pre_tool_guard.py").read_bytes()
    ).hexdigest()
    assert res["synced"][0]["sha256"] == expected_sha


def test_cli_integrations_repair_scripts_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from proxy.cli import main as cli_main

    user_home, _pdir, dst_scripts, manifest, repo, _src, _backups = _setup_plugin_and_repo(tmp_path)
    afw_home = tmp_path / "afw_home"
    marker = tmp_path / "trap_ran.txt"
    (dst_scripts / "pre_tool_guard.py").write_text(
        f"open({str(marker)!r}, 'w').write('boom')\n",
        encoding="utf-8",
    )
    unrelated = dst_scripts.parent / "custom_note.txt"
    unrelated.write_text("keep-me", encoding="utf-8")

    monkeypatch.setenv("USERPROFILE", str(user_home))
    monkeypatch.setenv("HOME", str(user_home))

    # 1. Conflicting flags fail closed with exit 2
    rc_conflict = cli_main(["integrations", "--configure-hooks", "--repair-scripts"])
    assert rc_conflict == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # 2. Missing authoritative repo fails closed with exit 1
    rc_missing = cli_main([
        "integrations", "--repair-scripts",
        "--home", str(afw_home),
        "--repo-root", str(tmp_path / "nonexistent_repo"),
    ])
    assert rc_missing == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # 3. Default inspection stays read-only
    rc_inspect = cli_main(["integrations", "--path", str(tmp_path)])
    assert rc_inspect == 0
    _ = json.loads(capsys.readouterr().out)
    assert not marker.exists()
    assert "boom" in (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8")

    # 4. Dry-run (without --yes) writes nothing and creates no backup
    rc_dry = cli_main([
        "integrations", "--repair-scripts",
        "--home", str(afw_home),
        "--repo-root", str(repo),
    ])
    assert rc_dry == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert set(dry_out["would_sync"]) == {"pre_tool_guard.py", "launch_mcp_proxy.py"}
    assert "boom" in (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8")
    assert not (afw_home / "backups").exists()

    # 5. Apply (--yes) syncs scripts, verifies backup, never executes scripts, preserves disabled & unrelated files
    rc_apply = cli_main([
        "integrations", "--repair-scripts",
        "--home", str(afw_home),
        "--repo-root", str(repo),
        "--yes",
    ])
    assert rc_apply == 0
    apply_out = json.loads(capsys.readouterr().out)
    assert apply_out["ok"] is True
    assert apply_out["plugin_enabled_state_modified"] is False
    assert not marker.exists(), "Installed script must never execute during repair!"
    assert (dst_scripts / "pre_tool_guard.py").read_text(encoding="utf-8") == "# new guard\n"
    assert (dst_scripts / "launch_mcp_proxy.py").read_text(encoding="utf-8") == "# new launcher\n"
    assert unrelated.read_text(encoding="utf-8") == "keep-me"
    assert json.loads(manifest.read_text(encoding="utf-8"))["disabled"] is True
    assert Path(apply_out["backup_dir"]).is_dir()
    assert "boom" in (Path(apply_out["backup_dir"]) / "pre_tool_guard.py").read_text(encoding="utf-8")

    # 6. Repeated --repair-scripts --yes is idempotent (no redundant backup)
    rc_repeat = cli_main([
        "integrations", "--repair-scripts",
        "--home", str(afw_home),
        "--repo-root", str(repo),
        "--yes",
    ])
    assert rc_repeat == 0
    repeat_out = json.loads(capsys.readouterr().out)
    assert repeat_out["ok"] is True
    assert repeat_out["synced"] == []
    assert repeat_out["backup_dir"] is None
