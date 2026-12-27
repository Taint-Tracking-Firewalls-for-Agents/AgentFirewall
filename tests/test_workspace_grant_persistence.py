"""Persistence, restart, and CLI wiring tests for WorkspaceGrantStore."""
from __future__ import annotations

import os
from pathlib import Path
import threading
import time
from typing import Any

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from firewall.workspace_scope import WorkspaceGrantStore
from proxy.cli import main as cli_main
from proxy.server import create_security_app

REPO_ROOT = Path(__file__).resolve().parents[1]


class _LoopbackEngine:
    def __init__(self, app: Any) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.base_url = ""

    def __enter__(self) -> _LoopbackEngine:
        self.thread.start()
        for _ in range(60):
            if self.server.started and self.server.servers:
                port = self.server.servers[0].sockets[0].getsockname()[1]
                self.base_url = f"http://127.0.0.1:{port}"
                return self
            time.sleep(0.05)
        raise RuntimeError("uvicorn server did not start")

    def __exit__(self, *exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)


def test_workspace_grants_persist_revoke_and_expire_across_restart(tmp_path: Path) -> None:
    ws = tmp_path / "proj"
    ws.mkdir()
    (ws / "README.md").write_text("# Demo\n", encoding="utf-8")
    grant_db = tmp_path / "data" / "workspace_grants.db"
    rt = "persist-rt-token-123456"
    adm = "persist-adm-token-654321"
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}
    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))

    def _start_app():
        gs = WorkspaceGrantStore(db_path=grant_db, integrity_key="persist-hmac-key-32bytes!!!!!!!!")
        app = create_security_app(
            policy=policy,
            registry=MCPToolRegistry(),
            auth_token=rt,
            admin_token=adm,
            audit=AuditLog(hmac_key="persist-hmac-key-32bytes!!!!!!!!"),
            workspace_grant_store=gs,
        )
        return app, gs

    def _eval(base_url: str, path: Path) -> str:
        r = requests.post(
            f"{base_url}/v1/guard/evaluate",
            headers=hr,
            json={
                "server_id": "antigravity",
                "tool_name": "read_file",
                "args": {"Path": str(path)},
                "segments": [{"text": "hook", "label": "untrusted", "source": "hook"}],
            },
            timeout=3,
        )
        assert r.status_code == 200
        return r.json()["verdict"]

    # Run 1: No grants created automatically; create one long-lived grant + one short-lived grant.
    app1, gs1 = _start_app()
    with _LoopbackEngine(app1) as srv:
        assert requests.get(f"{srv.base_url}/v1/workspace-grants", headers=ha, timeout=3).json()["grants"] == []
        assert _eval(srv.base_url, ws / "README.md") == "BLOCK"
        op_tok = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "owner-01"},
            timeout=3,
        ).json()["operator_token"]
        g_keep = requests.post(
            f"{srv.base_url}/v1/workspace-grants",
            headers=ha,
            json={"operator_token": op_tok, "principal_id": "runtime-default", "workspace_root": str(ws), "ttl_seconds": 600},
            timeout=3,
        ).json()["grant"]["grant_id"]
        assert _eval(srv.base_url, ws / "README.md") == "ALLOW"
    gs1.close()

    # Run 2: Grant survives restart; revoke it.
    app2, gs2 = _start_app()
    with _LoopbackEngine(app2) as srv:
        assert len(requests.get(f"{srv.base_url}/v1/workspace-grants", headers=ha, timeout=3).json()["grants"]) == 1
        assert _eval(srv.base_url, ws / "README.md") == "ALLOW"
        op_tok2 = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "owner-01"},
            timeout=3,
        ).json()["operator_token"]
        assert requests.post(
            f"{srv.base_url}/v1/workspace-grants/{g_keep}/revoke",
            headers=ha,
            json={"operator_token": op_tok2},
            timeout=3,
        ).status_code == 200
        # Also issue a 1s grant that will expire before Run 3.
        requests.post(
            f"{srv.base_url}/v1/workspace-grants",
            headers=ha,
            json={"operator_token": op_tok2, "principal_id": "runtime-default", "workspace_root": str(ws), "ttl_seconds": 1},
            timeout=3,
        )
    gs2.close()
    time.sleep(1.1)

    # Run 3: Revoked grant stays revoked AND expired grant stays ineffective after restart.
    app3, gs3 = _start_app()
    with _LoopbackEngine(app3) as srv:
        assert requests.get(f"{srv.base_url}/v1/workspace-grants?include_inactive=false", headers=ha, timeout=3).json()["grants"] == []
        assert _eval(srv.base_url, ws / "README.md") == "BLOCK"
    gs3.close()


def test_cli_engine_uses_home_workspace_grants_db_and_fails_on_invalid_db(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    import proxy.cli as cli_mod

    home = tmp_path / "afw_home"
    home.mkdir()
    monkeypatch.setenv("AGENTFIREWALL_TOKEN", "cli-ws-runtime-token-123456")
    monkeypatch.setenv("AGENTFIREWALL_ADMIN_TOKEN", "cli-ws-admin-token-98765432")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "cli-ws-hmac-key-32bytes!!!!!!!!!")

    captured: dict[str, Any] = {}

    def _fake_uvicorn_run(app: Any, host: str, port: int) -> None:
        captured["db_path"] = app.state.workspace_grants.db_path
        captured["grants"] = app.state.workspace_grants.list_grants()

    monkeypatch.setattr(uvicorn, "run", _fake_uvicorn_run)

    # 1. Default resolves to <home>/data/workspace_grants.db and creates zero automatic grants.
    rc = cli_main([
        "engine",
        "--home", str(home),
        "--policy", str(REPO_ROOT / "policies" / "default.yaml"),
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
    assert rc == 0
    assert Path(captured["db_path"]) == home / "data" / "workspace_grants.db"
    assert Path(captured["db_path"]).is_file()
    assert captured["grants"] == []

    # 2. Explicit --workspace-grants-db override respected.
    custom_db = tmp_path / "custom" / "my_grants.db"
    rc2 = cli_main([
        "engine",
        "--home", str(home),
        "--policy", str(REPO_ROOT / "policies" / "default.yaml"),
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
        "--workspace-grants-db", str(custom_db),
    ])
    assert rc2 == 0
    assert Path(captured["db_path"]) == custom_db
    assert custom_db.is_file()

    # 3. Corrupt non-SQLite grant DB fails safely with exit code 2 (does not overwrite file).
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_bytes = b"not a sqlite database!!!"
    corrupt_db.write_bytes(corrupt_bytes)
    rc3 = cli_main([
        "engine",
        "--home", str(home),
        "--policy", str(REPO_ROOT / "policies" / "default.yaml"),
        "--db", str(tmp_path / "a3.db"),
        "--session-db", str(tmp_path / "s3.db"),
        "--ops-db", str(tmp_path / "o3.db"),
        "--prov-db", str(tmp_path / "p3.db"),
        "--registry-db", str(tmp_path / "r3.db"),
        "--cap-db", str(tmp_path / "c3.db"),
        "--task-db", str(tmp_path / "t3.db"),
        "--intel-db", str(tmp_path / "i3.db"),
        "--lockdown-state", str(tmp_path / "l3.json"),
        "--crl-db", str(tmp_path / "crl3.db"),
        "--workspace-grants-db", str(corrupt_db),
    ])
    assert rc3 == 2
    assert "Workspace grant store initialization failed" in capsys.readouterr().err
    assert corrupt_db.read_bytes() == corrupt_bytes
