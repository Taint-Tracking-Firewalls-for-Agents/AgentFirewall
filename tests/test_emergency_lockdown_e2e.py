"""E2E emergency lockdown, server-side integrity verification, incident-ID replay defense,
restart persistence, and CRL preservation tests."""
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


def _boot(ld_path: str, crl_path: str):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "el-runtime-token-1234567890"
    adm_tok = "el-admin-token-9876543210ab"
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="el-hmac-key-1234567890abcdef"),
        lockdown_state_path=ld_path,
        crl_db_path=crl_path,
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    while not uv.started:
        time.sleep(0.02)
    return app, uv, thr, f"http://127.0.0.1:{port}", {"Authorization": f"Bearer {rt_tok}"}, {"Authorization": f"Bearer {adm_tok}"}


def test_server_verified_lockdown_recovery_replay_and_crl_preservation(tmp_path):
    ld_path = str(tmp_path / "lockdown.json")
    crl_path = str(tmp_path / "crl.db")
    app1, uv1, thr1, base1, hr, ha = _boot(ld_path, crl_path)
    try:
        # Transition: SUSPECTED -> LOCKDOWN with bound incident_id
        r_susp = requests.post(f"{base1}/v1/lockdown", headers=ha, json={"action": "engage", "phase": "SUSPECTED", "reason": "anomaly"}, timeout=2)
        assert r_susp.status_code == 200 and r_susp.json()["phase"] == "SUSPECTED"
        inc_id = r_susp.json()["incident_id"]
        assert inc_id and inc_id.startswith("inc-")

        r_lock = requests.post(f"{base1}/v1/lockdown", headers=ha, json={"action": "engage", "phase": "LOCKDOWN", "reason": "confirmed"}, timeout=2)
        assert r_lock.status_code == 200 and r_lock.json()["incident_id"] == inc_id

        # Revoke runtime token during incident
        assert requests.post(
            f"{base1}/v1/credentials/revoke",
            headers=ha,
            json={"credential": "el-runtime-token-1234567890", "reason": "compromised"},
            timeout=2,
        ).status_code == 200

        # Forged integrity_verified=True must NOT bypass a failing server-side audit check!
        app1.state.audit.verify_integrity = lambda: (False, "tampered_chain")
        bad_audit = requests.post(
            f"{base1}/v1/lockdown",
            headers=ha,
            json={"action": "recover", "incident_id": inc_id, "integrity_verified": True},
            timeout=2,
        )
        assert bad_audit.status_code == 409
        assert bad_audit.json()["code"] == "recovery_integrity_failed"
        assert bad_audit.json()["verified_checks"]["audit_chain_intact"] is False
        delattr(app1.state.audit, "verify_integrity")

        # Mismatched incident_id rejected
        bad_inc = requests.post(
            f"{base1}/v1/lockdown",
            headers=ha,
            json={"action": "recover", "incident_id": "inc-wrong-id"},
            timeout=2,
        )
        assert bad_inc.status_code == 409
        assert bad_inc.json()["code"] == "stale_or_mismatched_incident_id"

        # Non-admin agent cannot recover
        assert requests.post(f"{base1}/v1/lockdown", headers=hr, json={"action": "recover", "incident_id": inc_id}, timeout=2).status_code in (401, 403)
    finally:
        uv1.should_exit = True
        thr1.join(timeout=3)

    # Restart engine -> LOCKDOWN, incident_id, and history persist
    _app2, uv2, thr2, base2, hr2, ha2 = _boot(ld_path, crl_path)
    try:
        st = requests.get(f"{base2}/v1/lockdown", headers=ha2, timeout=2).json()
        assert st["engaged"] is True and st["phase"] == "LOCKDOWN" and st["incident_id"] == inc_id

        # Valid server-verified recovery with matching incident_id exits lockdown
        ok_rec = requests.post(
            f"{base2}/v1/lockdown",
            headers=ha2,
            json={"action": "recover", "incident_id": inc_id, "reason": "server_verified"},
            timeout=2,
        )
        assert ok_rec.status_code == 200
        assert ok_rec.json()["engaged"] is False
        assert ok_rec.json()["phase"] == "RECOVERED"
        assert ok_rec.json()["verified_checks"]["audit_chain_intact"] is True

        # Replaying the exact same incident_id MUST fail closed (409)
        replay = requests.post(
            f"{base2}/v1/lockdown",
            headers=ha2,
            json={"action": "recover", "incident_id": inc_id},
            timeout=2,
        )
        assert replay.status_code == 409

        # Revoked credential MUST stay revoked after recovery (never silently restored!)
        assert requests.get(f"{base2}/v1/tools", headers=hr2, timeout=2).status_code == 401
    finally:
        uv2.should_exit = True
        thr2.join(timeout=3)
