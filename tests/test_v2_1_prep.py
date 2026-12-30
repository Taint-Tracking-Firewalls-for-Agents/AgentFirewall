"""Tests for v2.1 preparation assets (uv.lock, security.txt, multi-model eval, DOM drift check)."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_security_txt_rfc9116_fields() -> None:
    sec_txt = REPO_ROOT / "website" / "public" / ".well-known" / "security.txt"
    assert sec_txt.is_file(), "Missing website/public/.well-known/security.txt"
    text = sec_txt.read_text(encoding="utf-8")
    assert "Contact: mailto:security.agentfirewall@gmail.com" in text
    assert "Expires:" in text
    assert "Canonical: https://agentfirewall-website.vercel.app/.well-known/security.txt" in text
    assert "Policy: https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/blob/main/SECURITY.md" in text


def test_uv_lock_present_and_hash_pinned() -> None:
    uv_lock = REPO_ROOT / "uv.lock"
    assert uv_lock.is_file(), "Missing uv.lock"
    content = uv_lock.read_text(encoding="utf-8")
    assert "version = 1" in content
    assert content.count("sha256:") > 100, "uv.lock must contain pinned sha256 hashes"

    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "uv lock --check" in ci_yml


def test_multi_model_eval_dry_run(tmp_path: Path) -> None:
    script = REPO_ROOT / "benchmarks" / "run_multi_model_eval.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--dry-run",
            "--models",
            "nvidia/nemotron-3.5-super-vl:free",
            "--modes",
            "off,stage2",
            "--limit",
            "2",
            "--out-dir",
            str(tmp_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Multi-Model Evaluation Report (DRY-RUN" in proc.stdout
    latest_json = tmp_path / "multi_model_latest.json"
    latest_md = tmp_path / "multi_model_latest.md"
    assert latest_json.is_file()
    assert latest_md.is_file()

    payload = json.loads(latest_json.read_text(encoding="utf-8"))
    assert payload["dry_run"] is True
    assert payload["models"] == ["nvidia/nemotron-3.5-super-vl:free"]
    assert len(payload["results"]) == 2
    assert all(r["error_count"] == 0 for r in payload["results"])
    assert "api_key" not in json.dumps(payload).lower()


def test_consumer_ai_selector_drift_checker() -> None:
    script = REPO_ROOT / "scripts" / "check_consumer_ai_selectors.mjs"
    proc = subprocess.run(
        ["node", str(script), "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    data = json.loads(proc.stdout)
    assert data["status"] == "PASS"
    ids = {p["provider"] for p in data["providers"]}
    assert ids == {"chatgpt", "claude", "gemini", "copilot"}
    for row in data["providers"]:
        assert row["composer_ok"] is True
        assert row["send_ok"] is True
        assert row["file_input_ok"] is True
        assert row["spoof_rejected"] is True
        assert row["non_send_ignored"] is True
