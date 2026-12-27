"""Regression tests for precise workspace self-protection (fixes overblocking false positives)."""
from __future__ import annotations

from pathlib import Path

from firewall.labels import ToolCall, Verdict
from firewall.workspace_scope import WorkspaceGrantStore


def test_self_protect_blocks_real_dbs_and_policies_without_blocking_test_files(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    (ws / "tests").mkdir(parents=True)
    (ws / "src" / "proxy" / "policies").mkdir(parents=True)
    (ws / "policies").mkdir(parents=True)

    store = WorkspaceGrantStore(db_path=":memory:", integrity_key="test-hmac-key-32-bytes-minimum!!")
    grant = store.issue_grant(
        principal_id="runtime-default",
        workspace_root=str(ws),
        allowed_server_ids=["antigravity"],
        allowed_operations=["read", "edit"],
        allowed_tools=["read_file", "edit_file"],
        approver_id="owner-01",
        ttl_seconds=600,
    )
    assert grant.grant_id.startswith("wsg_")

    # Legitimate test file whose name happens to contain 'workspace_grants' must NOT be falsely blocked
    ok_test = store.evaluate(
        server_id="antigravity",
        principal_id="runtime-default",
        call=ToolCall("c1", "edit_file", {"Path": str(ws / "tests" / "test_workspace_grants_http.py")}),
    )
    assert ok_test is not None and ok_test.verdict == Verdict.ALLOW

    # Real audit/grant DBs and SQLite journals MUST remain blocked
    for bad_rel in (
        "audit_engine.db",
        "audit_engine.db-wal",
        "audit_engine.db-shm",
        "audit_engine.pre-recovery.db",
        "workspace_grants.db",
        "workspace_grants.db-journal",
        "policies/default.yaml",
        "src/proxy/policies/default.yaml",
        "integrations/antigravity/scripts/pre_tool_guard.py",
        "plugin.json",
        "hooks.json",
    ):
        dec = store.evaluate(
            server_id="antigravity",
            principal_id="runtime-default",
            call=ToolCall("c2", "edit_file", {"Path": str(ws / bad_rel)}),
        )
        assert dec is not None and dec.verdict == Verdict.BLOCK, f"Expected BLOCK for {bad_rel}, got {dec}"
