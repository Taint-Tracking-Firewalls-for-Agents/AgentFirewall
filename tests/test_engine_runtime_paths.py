"""Tests for Windows- and CWD-independent engine runtime path resolution."""
from __future__ import annotations

from pathlib import Path
import pytest

from firewall import workspace_scope
from proxy.cli import (
    DEFAULT_DB_FILENAMES,
    DEFAULT_LOCKDOWN_STATE_FILENAME,
    resolve_engine_runtime_paths,
)
from proxy.onboarding import (
    DB_FILENAMES,
    STATE_FILENAMES,
    _init_sqlite_stores_detailed,
    get_status,
    initialize_agentfirewall,
    parse_env_file,
    repair_installation,
    uninstall_installation,
)


def _touch_file(path: Path, content: str = "existing-data") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_default_paths_resolve_under_home_independent_of_cwd(tmp_path: Path) -> None:
    home = tmp_path / "afw_home"
    home_policy = _touch_file(home / "policy.yaml", "default: ask\ntools: {}\n")
    cwd_a = tmp_path / "cwd_a"
    cwd_b = tmp_path / "cwd_b"
    cwd_a.mkdir()
    cwd_b.mkdir()

    paths_a = resolve_engine_runtime_paths(home_dir=home, cwd=cwd_a)
    paths_b = resolve_engine_runtime_paths(home_dir=home, cwd=cwd_b)

    assert paths_a == paths_b
    assert paths_a.home_dir == home.resolve()
    assert paths_a.data_dir == (home / "data").resolve()
    assert paths_a.policy == home_policy.resolve()
    assert paths_a.policy_source == "home"
    assert paths_a.db == (home / "data" / "audit_engine.db").resolve()
    assert paths_a.session_db == (home / "data" / "sessions_engine.db").resolve()
    assert paths_a.ops_db == (home / "data" / "ops_engine.db").resolve()
    assert paths_a.prov_db == (home / "data" / "provenance_engine.db").resolve()
    assert paths_a.registry_db == (home / "data" / "registry_engine.db").resolve()
    assert paths_a.cap_db == (home / "data" / "capabilities_engine.db").resolve()
    assert paths_a.task_db == (home / "data" / "tasks_engine.db").resolve()
    assert paths_a.intel_db == (home / "data" / "intel_engine.db").resolve()
    assert paths_a.crl_db == (home / "data" / "crl_engine.db").resolve()
    assert paths_a.workspace_grants_db == (home / "data" / "workspace_grants.db").resolve()
    assert paths_a.lockdown_state == (home / "data" / "lockdown_state.json").resolve()


def test_default_paths_respect_agentfirewall_home_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_home = tmp_path / "env_home"
    _touch_file(env_home / "policy.yaml", "default: block\ntools: {}\n")
    other_cwd = tmp_path / "other_cwd"
    other_cwd.mkdir()
    monkeypatch.setenv("AGENTFIREWALL_HOME", str(env_home))

    paths = resolve_engine_runtime_paths(cwd=other_cwd)

    assert paths.home_dir == env_home.resolve()
    assert paths.db == (env_home / "data" / "audit_engine.db").resolve()
    assert paths.lockdown_state == (env_home / "data" / "lockdown_state.json").resolve()


def test_empty_and_whitespace_overrides_including_home_dir_use_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_home = tmp_path / "env_home"
    home_policy = _touch_file(env_home / "policy.yaml", "default: ask\ntools: {}\n")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.setenv("AGENTFIREWALL_HOME", str(env_home))

    for blank in ("", "   \t  "):
        paths = resolve_engine_runtime_paths(
            home_dir=blank,
            cwd=cwd,
            policy=blank,
            db=blank,
            session_db=blank,
            ops_db=blank,
            prov_db=blank,
            registry_db=blank,
            cap_db=blank,
            task_db=blank,
            intel_db=blank,
            crl_db=blank,
            lockdown_state=blank,
            workspace_grants_db=blank,
        )
        assert paths.home_dir == env_home.resolve()
        assert paths.policy == home_policy.resolve()
        assert paths.policy_source == "home"
        assert paths.lockdown_state == (env_home / "data" / DEFAULT_LOCKDOWN_STATE_FILENAME).resolve()
        for attr, filename in DEFAULT_DB_FILENAMES.items():
            assert getattr(paths, attr) == (env_home / "data" / filename).resolve()


def test_explicit_relative_and_absolute_overrides_preserved(tmp_path: Path) -> None:
    home = tmp_path / "afw_home"
    cwd = tmp_path / "workspace"
    cwd.mkdir()
    custom_policy = _touch_file(cwd / "custom_policy.yaml", "default: ask\ntools: {}\n")
    abs_db = tmp_path / "external" / "custom_audit.db"
    abs_lockdown = tmp_path / "external" / "custom_lockdown.json"

    paths = resolve_engine_runtime_paths(
        home_dir=home,
        cwd=cwd,
        policy="custom_policy.yaml",
        db=abs_db,
        session_db="rel_sessions.db",
        ops_db="rel_ops.db",
        prov_db="rel_prov.db",
        registry_db="rel_registry.db",
        cap_db="rel_cap.db",
        task_db="rel_task.db",
        intel_db="rel_intel.db",
        crl_db="rel_crl.db",
        lockdown_state=abs_lockdown,
        workspace_grants_db="rel_grants.db",
    )

    assert paths.policy == custom_policy.resolve()
    assert paths.policy_source == "explicit"
    assert paths.db == abs_db
    assert paths.session_db == (cwd / "rel_sessions.db").resolve()
    assert paths.ops_db == (cwd / "rel_ops.db").resolve()
    assert paths.prov_db == (cwd / "rel_prov.db").resolve()
    assert paths.registry_db == (cwd / "rel_registry.db").resolve()
    assert paths.cap_db == (cwd / "rel_cap.db").resolve()
    assert paths.task_db == (cwd / "rel_task.db").resolve()
    assert paths.intel_db == (cwd / "rel_intel.db").resolve()
    assert paths.crl_db == (cwd / "rel_crl.db").resolve()
    assert paths.lockdown_state == abs_lockdown
    assert paths.workspace_grants_db == (cwd / "rel_grants.db").resolve()


def test_memory_sqlite_overrides_preserved_verbatim(tmp_path: Path) -> None:
    home = tmp_path / "afw_home"
    _touch_file(home / "policy.yaml", "default: ask\ntools: {}\n")
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    paths = resolve_engine_runtime_paths(
        home_dir=home,
        cwd=cwd,
        **{attr: ":memory:" for attr in DEFAULT_DB_FILENAMES},
    )
    for attr in DEFAULT_DB_FILENAMES:
        assert str(getattr(paths, attr)) == ":memory:"
    assert paths.lockdown_state == (home / "data" / DEFAULT_LOCKDOWN_STATE_FILENAME).resolve()


def test_missing_home_policy_uses_bundled_default_or_fails_explicitly(tmp_path: Path) -> None:
    home = tmp_path / "afw_home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    bundled = _touch_file(tmp_path / "bundled" / "default.yaml", "default: ask\ntools: {}\n")

    paths = resolve_engine_runtime_paths(home_dir=home, cwd=cwd, bundled_policy_path=bundled)
    assert paths.policy == bundled.resolve()
    assert paths.policy_source == "bundled"

    missing_bundled = tmp_path / "bundled" / "does_not_exist.yaml"
    with pytest.raises(FileNotFoundError, match="agentfirewall init"):
        resolve_engine_runtime_paths(home_dir=home, cwd=cwd, bundled_policy_path=missing_bundled)

    with pytest.raises(FileNotFoundError, match="Explicit policy file not found"):
        resolve_engine_runtime_paths(home_dir=home, cwd=cwd, policy="missing.yaml")


def test_legacy_cwd_db_conflict_fails_closed_without_modifying_files(tmp_path: Path) -> None:
    home = tmp_path / "afw_home"
    _touch_file(home / "policy.yaml", "default: ask\ntools: {}\n")
    cwd = tmp_path / "legacy_cwd"
    legacy_db = _touch_file(cwd / "audit_engine.db", "legacy-audit-bytes")

    with pytest.raises(ValueError, match="audit_engine.db"):
        resolve_engine_runtime_paths(home_dir=home, cwd=cwd)
    assert legacy_db.read_text(encoding="utf-8") == "legacy-audit-bytes"
    assert not (home / "data" / "audit_engine.db").exists()

    home_db = _touch_file(home / "data" / "audit_engine.db", "home-audit-bytes")
    with pytest.raises(ValueError, match="found both legacy"):
        resolve_engine_runtime_paths(home_dir=home, cwd=cwd)
    assert legacy_db.read_text(encoding="utf-8") == "legacy-audit-bytes"
    assert home_db.read_text(encoding="utf-8") == "home-audit-bytes"

    explicit = resolve_engine_runtime_paths(home_dir=home, cwd=cwd, db=legacy_db)
    assert explicit.db == legacy_db


def test_legacy_cwd_lockdown_state_conflict_fails_closed(tmp_path: Path) -> None:
    home = tmp_path / "afw_home"
    _touch_file(home / "policy.yaml", "default: ask\ntools: {}\n")
    cwd = tmp_path / "legacy_cwd"
    legacy_state = _touch_file(cwd / DEFAULT_LOCKDOWN_STATE_FILENAME, '{"engaged": true}')

    with pytest.raises(ValueError, match="lockdown_state.json"):
        resolve_engine_runtime_paths(home_dir=home, cwd=cwd)

    explicit = resolve_engine_runtime_paths(home_dir=home, cwd=cwd, lockdown_state=legacy_state)
    assert explicit.lockdown_state == legacy_state


def test_onboarding_inventory_and_uninstall_safeguards(tmp_path: Path) -> None:
    assert set(DB_FILENAMES) == set(DEFAULT_DB_FILENAMES.values())
    assert DEFAULT_LOCKDOWN_STATE_FILENAME in STATE_FILENAMES
    assert DEFAULT_LOCKDOWN_STATE_FILENAME not in DB_FILENAMES

    home = tmp_path / "onboard_home"
    init_res = initialize_agentfirewall(home_dir=home)
    assert init_res["ok"] is True

    data_dir = home / "data"
    for db_name in DB_FILENAMES:
        assert (data_dir / db_name).is_file(), f"Missing initialized DB: {db_name}"

    status = get_status(home_dir=home, project_dir=tmp_path)
    assert set(status["databases_present"].keys()) == set(DB_FILENAMES)
    assert all(status["databases_present"].values())
    assert status["state_files_present"] == {DEFAULT_LOCKDOWN_STATE_FILENAME: False}

    repair_plan = repair_installation(home_dir=home, confirm=False)
    assert repair_plan["dry_run"] is True
    assert not any("SQLite" in item for item in repair_plan["planned_actions"])

    uninst_refused = uninstall_installation(home_dir=home, confirm=False, purge_data=False)
    assert uninst_refused["ok"] is False

    uninst = uninstall_installation(home_dir=home, confirm=True, purge_data=False)
    assert uninst["ok"] is True
    assert uninst["data_preserved"] is True
    assert data_dir.is_dir()
    assert (home / "policy.yaml").is_file()


def test_bundled_policy_package_data_matches_repo_default(tmp_path: Path) -> None:
    from proxy.onboarding import get_bundled_default_policy_path

    repo_policy = Path(__file__).resolve().parents[1] / "policies" / "default.yaml"
    pkg_policy = Path(__file__).resolve().parents[1] / "src" / "proxy" / "policies" / "default.yaml"
    assert repo_policy.is_file()
    assert pkg_policy.is_file()
    assert pkg_policy.read_text(encoding="utf-8").replace("\r\n", "\n").strip() == (
        repo_policy.read_text(encoding="utf-8").replace("\r\n", "\n").strip()
    )

    bundled = get_bundled_default_policy_path()
    assert bundled is not None and bundled.is_file()

    home = tmp_path / "empty_home"
    cwd = tmp_path / "empty_cwd"
    home.mkdir()
    cwd.mkdir()
    paths = resolve_engine_runtime_paths(home_dir=home, cwd=cwd)
    assert paths.policy == bundled
    assert paths.policy_source == "bundled"


def test_repair_reports_skipped_workspace_grants_when_hmac_missing_or_placeholder(
    tmp_path: Path,
) -> None:
    home = tmp_path / "missing_hmac_home"
    initialize_agentfirewall(home_dir=home)
    cfg_path = home / "config.env"
    cfg = parse_env_file(cfg_path)
    cfg["AUDIT_HMAC_KEY"] = "<AUDIT_HMAC_KEY>"
    cfg_path.write_text(
        "\n".join(f"{k}={v}" for k, v in cfg.items()) + "\n",
        encoding="utf-8",
    )
    ws_db = home / "data" / "workspace_grants.db"
    ws_db.unlink()

    res = repair_installation(home_dir=home, confirm=True)
    assert res["ok"] is False
    assert not ws_db.exists()
    assert any("skipped workspace_grants.db: AUDIT_HMAC_KEY missing or placeholder" in r for r in res["repaired"])
    assert not any("initialized SQLite store(s): workspace_grants.db" in r for r in res["repaired"])


def test_repair_reports_ok_false_and_truthful_exception_on_ws_store_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "ws_fail_home"
    initialize_agentfirewall(home_dir=home)
    ws_db = home / "data" / "workspace_grants.db"
    ws_db.unlink()

    def _boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(workspace_scope, "WorkspaceGrantStore", _boom)

    initialized, skipped = _init_sqlite_stores_detailed(home / "data", hmac_key="a" * 32)
    assert str(ws_db) not in initialized
    assert skipped["workspace_grants.db"] == "WorkspaceGrantStore initialization failed (OSError)"

    res = repair_installation(home_dir=home, confirm=True)
    assert res["ok"] is False
    assert any("skipped workspace_grants.db: WorkspaceGrantStore initialization failed (OSError)" in r for r in res["repaired"])