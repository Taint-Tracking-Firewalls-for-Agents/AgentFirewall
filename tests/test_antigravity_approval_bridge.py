"""E2E tests for the Antigravity out-of-band Approval Bridge reusing existing ApprovalStore."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import requests
import uvicorn

from firewall.approvals import BoundApprovalStore
from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK_SCRIPT = REPO_ROOT / "integrations" / "antigravity" / "scripts" / "pre_tool_guard.py"


class _LoopbackServer:
    def __init__(self, app):
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.base_url = ""

    def __enter__(self):
        self.thread.start()
        import time
        for _ in range(50):
            if self.server.started and self.server.servers:
                port = self.server.servers[0].sockets[0].getsockname()[1]
                self.base_url = f"http://127.0.0.1:{port}"
                return self
            time.sleep(0.05)
        raise RuntimeError("uvicorn server did not start")

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=5)


def _run_agy_hook(url: str, token: str, payload: dict) -> dict:
    env = dict(os.environ)
    env["AGENTFIREWALL_ENGINE_URL"] = url
    env["AGENTFIREWALL_TOKEN"] = token
    env["AGENTFIREWALL_SERVER_ID"] = "antigravity-bridge"
    p = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT), "--mode", "pre-tool-use"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        check=False,
    )
    assert p.returncode == 0
    return json.loads(p.stdout.strip())


def test_antigravity_approval_bridge_end_to_end(tmp_path: Path) -> None:
    policy = Policy.from_yaml(str(REPO_ROOT / "policies" / "default.yaml"))
    reg = MCPToolRegistry()
    for name in ("take_screenshot", "record_screen", "read_clipboard", "camera_capture", "mic_record"):
        reg.register(
            server_id="antigravity-bridge",
            tool_name=name,
            input_schema={"type": "object"},
            risk_tier="read_only",
            output_label="untrusted",
        )
    rt = "bridge-runtime-token-123456"
    adm = "bridge-admin-token-987654"
    approvals = BoundApprovalStore(tmp_path / "approvals.db")
    audit = AuditLog(hmac_key="bridge-hmac-key-abcdef123456")
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=rt,
        admin_token=adm,
        audit=audit,
    )
    hr = {"Authorization": f"Bearer {rt}"}
    ha = {"Authorization": f"Bearer {adm}"}

    with _LoopbackServer(app) as srv:
        sid = requests.post(f"{srv.base_url}/v1/sessions", headers=hr, json={}, timeout=3).json()["session_id"]

        # 1. Operator logs in with individual identity
        op_tok = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "operator-01"},
            timeout=3,
        ).json()["operator_token"]
        ho = {"Authorization": f"Bearer {adm}", "X-Operator-Token": op_tok}

        # 2. ASK creates pending approval request and hook surfaces actionable deny message (no fake native dialog)
        r_ask = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "antigravity-bridge", "tool_name": "take_screenshot", "args": {"window": "Editor"}, "session_id": sid},
            timeout=3,
        )
        assert r_ask.status_code == 200
        body = r_ask.json()
        assert body["verdict"] == "ASK"
        nonce = body["approval_nonce"]
        assert nonce and "/approvals" in body["approval_url"]

        hook_out = _run_agy_hook(
            srv.base_url,
            rt,
            {"tool_name": "take_screenshot", "arguments": {"window": "Editor"}, "session_id": sid},
        )
        assert hook_out["decision"] == "deny"
        assert "no native hook dialog" in hook_out["reason"]
        assert "/approvals" in hook_out["reason"]

        # 3. Missing operator token rejected (401/403)
        assert requests.post(f"{srv.base_url}/v1/approvals/{nonce}/approve", headers=ha, json={}, timeout=3).status_code in (401, 403)

        # 4. Authenticated operator approves -> one-time retry succeeds
        assert requests.post(f"{srv.base_url}/v1/approvals/{nonce}/approve", headers=ha, json={"operator_token": op_tok}, timeout=3).status_code == 200
        r_ok = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={
                "server_id": "antigravity-bridge",
                "tool_name": "take_screenshot",
                "args": {"window": "Editor", "_approval_nonce": nonce},
                "session_id": sid,
            },
            timeout=3,
        )
        assert r_ok.status_code == 200 and r_ok.json()["verdict"] == "ALLOW"

        # 5. Replay rejected (BLOCK)
        r_replay = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={
                "server_id": "antigravity-bridge",
                "tool_name": "take_screenshot",
                "args": {"window": "Editor", "_approval_nonce": nonce},
                "session_id": sid,
            },
            timeout=3,
        )
        assert r_replay.status_code == 200 and r_replay.json()["verdict"] == "BLOCK"

        # 6. Screenshot nonce cannot authorize continuous screen recording
        r_rec_ask = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "antigravity-bridge", "tool_name": "record_screen", "args": {"window": "Editor"}, "session_id": sid},
            timeout=3,
        ).json()
        assert r_rec_ask["verdict"] == "ASK" and r_rec_ask["approval_nonce"] != nonce

        # 7. Clipboard read is BLOCK and creates NO pending approval request
        before_count = len(requests.get(f"{srv.base_url}/v1/approvals", headers=ha, timeout=3).json()["approvals"])
        r_clip = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "antigravity-bridge", "tool_name": "read_clipboard", "args": {"clipboard": "SECRET_CLIP"}, "session_id": sid},
            timeout=3,
        )
        assert r_clip.status_code == 200 and r_clip.json()["verdict"] == "BLOCK"
        assert "approval_nonce" not in r_clip.json()
        after_count = len(requests.get(f"{srv.base_url}/v1/approvals", headers=ha, timeout=3).json()["approvals"])
        assert after_count == before_count

        # 8. Revoked approval rejected on retry
        r_cam = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "antigravity-bridge", "tool_name": "camera_capture", "args": {"device": "cam0"}, "session_id": sid},
            timeout=3,
        ).json()
        cam_nonce = r_cam["approval_nonce"]
        assert requests.post(f"{srv.base_url}/v1/approvals/{cam_nonce}/revoke", headers=ha, json={"operator_token": op_tok}, timeout=3).status_code == 200
        r_cam_retry = requests.post(
            f"{srv.base_url}/v1/guard/evaluate",
            headers=hr,
            json={"server_id": "antigravity-bridge", "tool_name": "camera_capture", "args": {"device": "cam0", "_approval_nonce": cam_nonce}, "session_id": sid},
            timeout=3,
        ).json()
        assert r_cam_retry["verdict"] == "BLOCK"

        # 9. Audit contains no clipboard secret or runtime token
        aud_raw = json.dumps(requests.get(f"{srv.base_url}/v1/audit", headers=ha, timeout=3).json())
        assert "SECRET_CLIP" not in aud_raw
        assert rt not in aud_raw
