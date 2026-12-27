"""Focused gap-closure tests: Windows Job Object OS isolation and full update/rollback lifecycle."""
from __future__ import annotations

import hashlib
import os
import sys

from proxy.isolation import ExecutionLimits, host_isolation_capabilities, run_isolated_subprocess
from proxy.updates import (
    backup_before_update,
    detect_interrupted_update,
    rollback_update,
    verify_package_integrity,
)


def test_windows_job_object_attached_and_reported():
    caps = host_isolation_capabilities()
    if os.name != "nt":
        assert caps["windows_job_object"] is False
        return

    assert caps["windows_job_object"] is True
    res = run_isolated_subprocess(
        [sys.executable, "-c", "print('job_ok')"],
        limits=ExecutionLimits(max_wall_seconds=5.0, max_memory_mb=256, max_pids=8),
    )
    assert res.returncode == 0
    assert res.stdout.strip() == "job_ok"
    assert "windows_job_object" in res.enforced_controls


def test_complete_backup_interrupted_update_and_rollback_lifecycle(tmp_path):
    home = tmp_path / ".agentfirewall"
    data = home / "data"
    data.mkdir(parents=True)
    (home / "config.env").write_text("AGENTFIREWALL_RUNTIME_TOKEN=secret-keep\n", encoding="utf-8")
    (home / "policy.yaml").write_text("version: '1'\n", encoding="utf-8")
    (home / "install.json").write_text('{"version":"0.1.0"}\n', encoding="utf-8")
    (data / "audit_engine.db").write_bytes(b"AUDIT-ORIGINAL")
    (data / "ops_engine.db").write_bytes(b"OPS-ORIGINAL")

    bak = backup_before_update(home_dir=home, target_version="0.2.0", active_sessions=0)
    assert bak["state"]["status"] == "in_progress"
    assert detect_interrupted_update(home_dir=home) is not None

    # Simulate partial upgrade corrupting install.json and ops_engine.db, plus new audit records written.
    (home / "install.json").write_text('{"version":"0.2.0-broken"}\n', encoding="utf-8")
    (data / "ops_engine.db").write_bytes(b"OPS-BROKEN")
    (data / "audit_engine.db").write_bytes(b"AUDIT-WITH-NEW-EVENTS")

    # Tampered package digest must fail integrity check before install.
    pkg = tmp_path / "pkg.whl"
    pkg.write_bytes(b"valid-bytes")
    good_sha = hashlib.sha256(b"valid-bytes").hexdigest()
    assert verify_package_integrity(pkg, good_sha) is True
    pkg.write_bytes(b"tampered-bytes")
    assert verify_package_integrity(pkg, good_sha) is False

    rb = rollback_update(home_dir=home, preserve_audit_db=True)
    assert rb["ok"] is True
    assert detect_interrupted_update(home_dir=home) is None
    assert (home / "install.json").read_text(encoding="utf-8") == '{"version":"0.1.0"}\n'
    assert (data / "ops_engine.db").read_bytes() == b"OPS-ORIGINAL"
    # Secrets, policy, and live audit DB are preserved.
    assert (home / "config.env").read_text(encoding="utf-8") == "AGENTFIREWALL_RUNTIME_TOKEN=secret-keep\n"
    assert (home / "policy.yaml").read_text(encoding="utf-8") == "version: '1'\n"
    assert (data / "audit_engine.db").read_bytes() == b"AUDIT-WITH-NEW-EVENTS"
