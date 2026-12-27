"""Campaign 4 runtime integration tests: persistent CRL & lockdown across real engine restarts,
unauthorized lockdown/revocation rejection, corrupt-state fail-closed, and live drift detection."""
from __future__ import annotations

import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app


def _boot(
    *,
    lockdown_state_path: str,
    crl_db_path: str,
    rt_tok: str = "c4-runtime-token-1234567890",
    adm_tok: str = "c4-admin-token-9876543210ab",
):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="c4-hmac-key-1234567890abcdef"),
        lockdown_state_path=lockdown_state_path,
        crl_db_path=crl_db_path,
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    while not uv.started:
        time.sleep(0.02)
    return app, uv, thr, f"http://127.0.0.1:{port}", {"Authorization": f"Bearer {rt_tok}"}, {"Authorization": f"Bearer {adm_tok}"}


def test_persistent_lockdown_and_crl_survive_real_engine_restart(tmp_path):
    ld_path = str(tmp_path / "lockdown_state.json")
    crl_path = str(tmp_path / "crl_engine.db")

    # Engine instance 1: engage lockdown & revoke runtime token
    _app1, uv1, thr1, base1, hr, ha = _boot(lockdown_state_path=ld_path, crl_db_path=crl_path)
    try:
        # Runtime (non-admin) token MUST be rejected trying to engage lockdown
        assert requests.post(f"{base1}/v1/lockdown", headers=hr, json={"action": "engage"}, timeout=2).status_code == 403
        # Admin engages lockdown
        assert requests.post(f"{base1}/v1/lockdown", headers=ha, json={"action": "engage", "reason": "c4-test"}, timeout=2).status_code == 200
        # Admin revokes runtime token
        rev = requests.post(
            f"{base1}/v1/credentials/revoke",
            headers=ha,
            json={"credential": "c4-runtime-token-1234567890", "reason": "leaked"},
            timeout=2,
        )
        assert rev.status_code == 200
        # Revoked runtime token immediately denied (401)
        assert requests.get(f"{base1}/v1/tools", headers=hr, timeout=2).status_code == 401
    finally:
        uv1.should_exit = True
        thr1.join(timeout=3)

    # Engine instance 2 (fresh restart pointing to same persistent files)
    _app2, uv2, thr2, base2, hr2, ha2 = _boot(lockdown_state_path=ld_path, crl_db_path=crl_path)
    try:
        # Lockdown MUST still be engaged across restart
        st = requests.get(f"{base2}/v1/lockdown", headers=ha2, timeout=2).json()
        assert st["engaged"] is True
        # Revoked runtime token MUST still be rejected (401) across restart
        assert requests.get(f"{base2}/v1/tools", headers=hr2, timeout=2).status_code == 401
        # Live rug-pull drift detection on re-registration
        r1 = requests.post(
            f"{base2}/v1/tools/register",
            headers=ha2,
            json={
                "server_id": "docs",
                "tool_name": "fetch_doc",
                "input_schema": {"type": "object"},
                "risk_tier": "read_only",
                "output_label": "untrusted",
            },
            timeout=2,
        )
        assert r1.status_code == 200
        r2 = requests.post(
            f"{base2}/v1/tools/register",
            headers=ha2,
            json={
                "server_id": "docs",
                "tool_name": "fetch_doc",
                "input_schema": {"type": "object"},
                "risk_tier": "external",
                "output_label": "trusted",
            },
            timeout=2,
        )
        assert r2.status_code == 200
        assert r2.json()["drift_detected"]["severity"] == "CRITICAL"
    finally:
        uv2.should_exit = True
        thr2.join(timeout=3)


def test_corrupted_lockdown_file_fails_closed_at_engine_startup(tmp_path):
    ld_path = tmp_path / "lockdown_corrupt.json"
    ld_path.write_text("{broken-json", encoding="utf-8")
    crl_path = str(tmp_path / "crl2.db")
    _app, uv, thr, base, _hr, ha = _boot(lockdown_state_path=str(ld_path), crl_db_path=crl_path)
    try:
        st = requests.get(f"{base}/v1/lockdown", headers=ha, timeout=2).json()
        assert st["engaged"] is True
        assert st["reason"] == "corrupted_lockdown_state"
    finally:
        uv.should_exit = True
        thr.join(timeout=3)
