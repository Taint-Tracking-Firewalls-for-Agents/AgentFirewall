"""Tests for remaining WS4 operational gaps: --intel-db persistence, opt-in fetch adapters, and Copilot RAG."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.intel_feeds import FeedFetchError, fetch_feed_json, normalize_feed_records
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app


def _make_app(intel_db: str):
    return create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token="ws4gap-runtime-token-12345678",
        admin_token="ws4gap-admin-token-9876543210",
        audit=AuditLog(hmac_key="ws4gap-hmac-key-1234567890abc"),
        intel_db_path=intel_db,
        production_mode=True,
    )


def test_ws4_intel_db_persists_across_restart_and_feeds_copilot(tmp_path: Path):
    intel_db = str(tmp_path / "intel_persist.db")
    hr = {"Authorization": "Bearer ws4gap-runtime-token-12345678"}
    ha = {"Authorization": "Bearer ws4gap-admin-token-9876543210"}

    # Instance 1: ingest OWASP GenAI record into persistent SQLite KB
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        p1 = int(s.getsockname()[1])
    app1 = _make_app(intel_db)
    uv1 = uvicorn.Server(uvicorn.Config(app1, host="127.0.0.1", port=p1, log_level="error"))
    t1 = threading.Thread(target=uv1.run, daemon=True)
    t1.start()
    while not uv1.started:
        time.sleep(0.02)
    try:
        ref = requests.post(
            f"http://127.0.0.1:{p1}/v1/intel/refresh",
            headers=ha,
            json={
                "source": "owasp_genai",
                "records": [{
                    "id": "LLM01",
                    "title": "Prompt Injection",
                    "description": "Indirect prompt injection via external email body.",
                    "tags": ["injection"],
                }],
            },
            timeout=2,
        )
        assert ref.status_code == 200 and ref.json()["ingested"] == 1
    finally:
        uv1.should_exit = True
        t1.join(timeout=3)
        app1.state.intel_kb.close()

    # Instance 2 (simulated restart): verify KB persisted & Copilot cites WS4 evidence while read-only
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        p2 = int(s.getsockname()[1])
    app2 = _make_app(intel_db)
    uv2 = uvicorn.Server(uvicorn.Config(app2, host="127.0.0.1", port=p2, log_level="error"))
    t2 = threading.Thread(target=uv2.run, daemon=True)
    t2.start()
    while not uv2.started:
        time.sleep(0.02)
    try:
        rag = requests.get(f"http://127.0.0.1:{p2}/v1/intel/rag?q=injection", headers=hr, timeout=2).json()
        assert rag["count"] == 1
        assert rag["results"][0]["doc_id"] == "owasp_genai:LLM01"

        cop = requests.post(
            f"http://127.0.0.1:{p2}/v1/copilot/investigate",
            headers=ha,
            json={"question": "Explain prompt injection risk"},
            timeout=2,
        )
        assert cop.status_code == 200
        cdata = cop.json()
        assert cdata["can_authorize"] is False
        assert cdata["can_modify_policy"] is False
        assert cdata["can_execute_containment"] is False
        assert any(c.get("source_type") == "intel" for c in cdata.get("citations", []))
    finally:
        uv2.should_exit = True
        t2.join(timeout=3)
        app2.state.intel_kb.close()


def test_ws4_fetch_adapters_enforce_https_ssrf_size_limit_and_normalize():
    # Plain HTTP rejected
    with pytest.raises(FeedFetchError):
        fetch_feed_json("cisa_kev", "http://www.cisa.gov/feed.json")

    # Loopback SSRF rejected
    with pytest.raises(FeedFetchError):
        fetch_feed_json("nvd", "https://127.0.0.1/feed.json")

    # Unsupported feed rejected
    with pytest.raises(FeedFetchError):
        fetch_feed_json("evil_feed", "https://example.com/feed.json")

    # Oversized payload rejected cleanly
    class _BigResp:
        status_code = 200

        def iter_content(self, chunk_size=16384):
            yield b"a" * 4096

    with pytest.raises(FeedFetchError):
        fetch_feed_json(
            "cisa_kev",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            max_bytes=1024,
            http_get=lambda *a, **kw: _BigResp(),
        )

    # Normalizer parses CISA KEV shape
    norm = normalize_feed_records(
        "cisa_kev",
        {"vulnerabilities": [{"cveID": "CVE-2026-1111", "vulnerabilityName": "Test", "shortDescription": "Desc"}]},
    )
    assert len(norm) == 1 and norm[0]["id"] == "CVE-2026-1111"
