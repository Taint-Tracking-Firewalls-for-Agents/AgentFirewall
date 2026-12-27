"""Campaign 1: WS4 end-to-end persistence, freshness/stale detection, pkg cleanup,
poisoned RAG boundaries, and resume invalidation regression tests."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import socket
import threading
import time

import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.intel_feeds import normalize_feed_records
from firewall.intel_kb import PersistentKnowledgeBase, ingest_taxonomy_records
from firewall.intel_pipeline import EventDrivenIntelPipeline
from firewall.labels import Label, TaintedContext
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app


def test_kb_persistence_dedup_conflict_pkg_overwrite_and_stale(tmp_path):
    db = tmp_path / "ws4_c1.db"
    past = datetime.now(timezone.utc) - timedelta(hours=2)

    kb = PersistentKnowledgeBase(db_path=db, default_ttl_seconds=3600)
    try:
        o1 = kb.ingest_safe(
            doc_id="nvd:CVE-2025-1111",
            title="CVE-2025-1111",
            body="Critical RCE in demo-pkg <2.0.0",
            source_uri="https://nvd.nist.gov/vuln/detail/CVE-2025-1111",
            cve_ids=("CVE-2025-1111",),
            affected_packages=({"package": "demo-pkg", "affected": "<2.0.0", "severity": "HIGH"},),
            tags=("nvd", "demo-pkg"),
        )
        assert o1.status == "ingested"

        # Deduplication by identical sanitized body
        o_dup = kb.ingest_safe(
            doc_id="osv:GHSA-dup",
            title="Dup",
            body="Critical RCE in demo-pkg <2.0.0",
            source_uri="https://osv.dev/GHSA-dup",
        )
        assert o_dup.status == "deduplicated"

        # Conflict detection for same CVE with different body
        o_conf = kb.ingest_safe(
            doc_id="cisa_kev:CVE-2025-1111",
            title="KEV note",
            body="Different authoritative summary for CVE-2025-1111",
            source_uri="https://www.cisa.gov/kev",
            cve_ids=("CVE-2025-1111",),
        )
        assert o_conf.status == "conflict_detected"
        assert o_conf.conflict_with == "nvd:CVE-2025-1111"

        # Overwriting doc_id replaces old package range (no stale range leak)
        kb.ingest_safe(
            doc_id="nvd:CVE-2025-1111",
            title="CVE-2025-1111",
            body="Updated RCE in demo-pkg <1.5.0",
            source_uri="https://nvd.nist.gov/vuln/detail/CVE-2025-1111",
            cve_ids=("CVE-2025-1111",),
            affected_packages=({"package": "demo-pkg", "affected": "<1.5.0", "severity": "HIGH"},),
            tags=("nvd", "demo-pkg"),
        )
        assert kb.match_package_vulnerabilities("demo-pkg", "1.4.0")["vulnerable"] is True
        assert kb.match_package_vulnerabilities("demo-pkg", "1.8.0")["vulnerable"] is False

        # Taxonomy ingestion + stale doc
        tax = normalize_feed_records(
            "mitre_atlas",
            "collection:\n  version: '2026.12'\ntechniques:\n  - id: AML.T0051\n    name: Prompt Injection\n    description: Override instructions.\n",
        )
        ingest_taxonomy_records(kb, source_name="mitre_atlas", records=tax)

        kb.ingest_safe(
            doc_id="old:advisory",
            title="Old advisory",
            body="Old advisory affecting stale_tool",
            source_uri="https://example.com/old",
            tags=("stale_tool",),
            ttl_seconds=60,
            ingested_at=past,
        )
    finally:
        kb.close()

    # Reopen DB to verify persistence across restarts + content_sha256 + freshness/stale + UNTRUSTED provenance
    kb2 = PersistentKnowledgeBase(db_path=db, default_ttl_seconds=3600)
    try:
        ctx = TaintedContext()
        # Fresh doc persists across restarts with SHA-256 hash, freshness metadata, and UNTRUSTED label
        rag_fresh = kb2.retrieve_advisory_rag("AML.T0051", context=ctx)
        assert rag_fresh["advisory_only"] is True
        assert rag_fresh["can_authorize"] is False
        assert rag_fresh["provenance_label"] == Label.UNTRUSTED.value
        assert rag_fresh["results"][0]["content_sha256"]
        assert rag_fresh["results"][0]["is_stale"] is False
        assert rag_fresh["results"][0]["freshness"] == "fresh"

        # Expired doc is excluded by AdvisoryKnowledgeIndex.retrieve(), so pipeline reports UNKNOWN (not ASSESSED)
        rag_expired = kb2.retrieve_advisory_rag("stale_tool", context=ctx)
        assert rag_expired["count"] == 0

        pipe = EventDrivenIntelPipeline(kb2, enable_external_lookup=False)
        res = pipe.assess_event("task_tool_eval", {"tool_name": "stale_tool"})
        assert res.status == "UNKNOWN"
        assert res.can_authorize is False
    finally:
        kb2.close()


def test_resume_rejects_invalidated_intelligence_without_consuming_nonce():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    rt_tok = "c1-runtime-token-1234567890"
    adm_tok = "c1-admin-token-9876543210ab"
    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token=rt_tok,
        admin_token=adm_tok,
        audit=AuditLog(hmac_key="c1-hmac-key-1234567890abcdef"),
        production_mode=True,
    )
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=uv.run, daemon=True)
    thr.start()
    while not uv.started:
        time.sleep(0.02)
    base = f"http://127.0.0.1:{port}"
    hr = {"Authorization": f"Bearer {rt_tok}"}
    ha = {"Authorization": f"Bearer {adm_tok}"}
    try:
        # Seed a fresh advisory for send_email
        past = datetime.now(timezone.utc) - timedelta(hours=2)
        app.state.intel_kb.ingest_safe(
            doc_id="owasp:LLM01",
            title="LLM01 write_file",
            body="Prompt injection modifying files via write_file",
            source_uri="https://genai.owasp.org/llm01",
            tags=("write_file", "injection"),
            ttl_seconds=3600,
        )
        assert requests.post(
            f"{base}/v1/tools/register",
            headers=ha,
            json={
                "server_id": "fs",
                "tool_name": "write_file",
                "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}},
                "risk_tier": "local_write",
                "output_label": "trusted",
            },
            timeout=2,
        ).status_code == 200

        # Seed a real tainted session so send_email is deterministically ASK by policy while intel is ASSESSED
        sess_res = requests.post(f"{base}/v1/sessions", headers=hr, timeout=2)
        assert sess_res.status_code == 201
        sid = sess_res.json()["session_id"]
        sess_obj = app.state.sessions._sessions[sid]
        sess_obj.context.add(
            sess_obj.context.make_segment("Untrusted email content", Label.UNTRUSTED, "imap:test")
        )

        # Submit task -> write_file gets ASSESSED intel, paused at WAITING_APPROVAL by deterministic policy (ASK)
        t_res = requests.post(
            f"{base}/v1/tasks",
            headers=hr,
            json={
                "title": "Write file gated",
                "session_id": sid,
                "allowed_tools": ["write_file"],
                "require_intel_before_exec": True,
                "steps": [{"step_id": "s1", "server_id": "fs", "tool_name": "write_file", "args": {"path": "out.txt", "content": "hi"}}],
            },
            timeout=2,
        )
        assert t_res.status_code == 201
        t = t_res.json()
        assert t["status"] == "WAITING_APPROVAL"
        assert t["intel_assessments"][0]["status"] == "ASSESSED"

        # Expire the advisory and clear cache -> fresh resume assessment becomes UNKNOWN -> resume MUST fail 409!
        app.state.intel_kb.ingest_safe(
            doc_id="owasp:LLM01",
            title="LLM01 write_file",
            body="Prompt injection modifying files via write_file",
            source_uri="https://genai.owasp.org/llm01",
            tags=("write_file", "injection"),
            ttl_seconds=60,
            ingested_at=past,
        )
        app.state.intel_pipeline._cache.clear()

        op_tok = requests.post(f"{base}/v1/operators/login", headers=ha, json={"operator_id": "mohan.c1"}, timeout=2).json()["operator_token"]
        nonce = t["pending_approval_nonce"]
        assert requests.post(f"{base}/v1/approvals/{nonce}/approve", headers=ha, json={"operator_token": op_tok}, timeout=2).status_code == 200

        res = requests.post(f"{base}/v1/tasks/{t['task_id']}/resume", headers=hr, json={"approval_nonce": nonce}, timeout=2)
        assert res.status_code == 409
        assert res.json()["code"] == "intel_evidence_invalidated"
    finally:
        uv.should_exit = True
        thr.join(timeout=3)
