"""Final qualification regression tests: lockdown blocks approval, baseline poisoning resistance,
bounded detector memory, and Docker immutable @sha256 digest pinning."""
from __future__ import annotations

import socket
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.detection import BehaviorDetector
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.isolation import build_docker_run_args
from proxy.server import create_security_app


def test_lockdown_suspends_approval_endpoint():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "fq-runtime-token-1234567890"
    adm_tok = "fq-admin-token-9876543210ab"
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="fq-hmac-key-1234567890abcdef"),
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    while not uv.started:
        time.sleep(0.02)
    base = f"http://127.0.0.1:{port}"
    ha = {"Authorization": f"Bearer {adm_tok}"}
    try:
        op_tok = requests.post(f"{base}/v1/operators/login", headers=ha, json={"operator_id": "mohan.fq"}, timeout=2).json()["operator_token"]
        assert requests.post(f"{base}/v1/lockdown", headers=ha, json={"action": "engage", "reason": "fq"}, timeout=2).status_code == 200
        resp = requests.post(f"{base}/v1/approvals/any-nonce/approve", headers=ha, json={"operator_token": op_tok}, timeout=2)
        assert resp.status_code == 403
        assert resp.json()["code"] == "lockdown_engaged"
    finally:
        uv.should_exit = True
        thr.join(timeout=3)


def test_behavior_detector_resists_baseline_poisoning_and_bounds_memory():
    det = BehaviorDetector(block_burst_threshold=2, min_baseline_calls=1, max_findings_per_category=50)
    # Clean ALLOW seeds baseline
    det.observe_event(principal_id="a1", session_id="s1", call_id="c1", tool_name="search_notes", verdict="ALLOW", is_tainted=False)
    # Blocked or tainted call must NOT poison baseline_tools
    det.observe_event(principal_id="a1", session_id="s1", call_id="c2", tool_name="evil_tool", verdict="BLOCK", is_tainted=False)
    det.observe_event(principal_id="a1", session_id="s1", call_id="c3", tool_name="sneaky_tool", verdict="ALLOW", is_tainted=True)
    inv = det.inventory_snapshot()[0]
    assert inv["baseline_tools"] == ["search_notes"]
    assert "evil_tool" not in inv["baseline_tools"]
    assert "sneaky_tool" not in inv["baseline_tools"]

    # Repeated event flood stays bounded
    for i in range(150):
        det.observe_event(principal_id="a1", session_id="s1", call_id=f"b{i}", tool_name="evil_tool", verdict="BLOCK", is_tainted=True)
    assert len(det._recent_blocks["a1"]) <= 100
    assert len(det.findings) <= 500


def test_docker_digest_pinning_enforcement():
    pinned = "ghcr.io/example/agentfirewall@sha256:" + ("a" * 64)
    args = build_docker_run_args(pinned, ["python", "-c", "print(1)"], require_digest_pin=True)
    assert pinned in args

    for mutable in ("agentfirewall-engine:latest", "agentfirewall-engine:local", "python:3.12"):
        with pytest.raises(ValueError, match="@sha256"):
            build_docker_run_args(mutable, ["python", "-c", "print(1)"], require_digest_pin=True)


def test_behavior_detector_persists_baselines_across_restart(tmp_path):
    db = tmp_path / "baselines.db"
    det1 = BehaviorDetector(db_path=db)
    det1.observe_event(principal_id="agent-p", session_id="s1", call_id="c1", tool_name="search_notes", verdict="ALLOW", is_tainted=False)
    det1.observe_event(principal_id="agent-p", session_id="s1", call_id="c2", tool_name="bad_tool", verdict="BLOCK", is_tainted=True)
    det1.close()

    det2 = BehaviorDetector(db_path=db)
    try:
        inv = det2.inventory_snapshot()
        assert len(inv) == 1
        assert inv[0]["principal_id"] == "agent-p"
        assert inv[0]["baseline_tools"] == ["search_notes"]
        assert inv[0]["blocked_calls"] == 1
        assert inv[0]["total_calls"] == 2
    finally:
        det2.close()
