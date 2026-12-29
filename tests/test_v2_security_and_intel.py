"""AgentFirewall 2.0 regression tests for Milestones 1-5:
- Pre-connect DNS IP pinning in StreamableHTTPMCPTransport
- Real resolved policy metadata in GET /v1/tools (no UI ternary guessing)
- SQLite FTS5 / BM25 ranked advisory retrieval (non-semantic, advisory-only)
- Opt-in `agentfirewall intel-sync --dry-run` CLI
- Byte-identical SHA-256 between policies/default.yaml and src/proxy/policies/default.yaml
- Hardened Cursor/Claude Code configure_hooks() (atomic write, backup, symlink rejection, timeout margin)
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

import pytest
from starlette.testclient import TestClient

from firewall.audit import AuditLog
from firewall.intel_kb import PersistentKnowledgeBase
from firewall.labels import TaintedContext
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy import cli
from proxy.http_mcp import _PinnedIPHTTPSAdapter, StreamableHTTPMCPTransport
from proxy.integrations import CursorAdapter
from proxy.ssrf import VerifiedDestination
from proxy.server import create_security_app


def test_default_policy_files_are_byte_identical():
    root = Path(__file__).resolve().parents[1]
    p1 = (root / "policies" / "default.yaml").read_bytes()
    p2 = (root / "src" / "proxy" / "policies" / "default.yaml").read_bytes()
    assert hashlib.sha256(p1).hexdigest() == hashlib.sha256(p2).hexdigest()


def test_pinned_ip_https_adapter_rewrites_url_and_keeps_host_header(monkeypatch):
    adapter = _PinnedIPHTTPSAdapter("203.0.113.10", "mcp.example.com")
    assert adapter._build_pinned_url("https://mcp.example.com/v1/mcp") == "https://203.0.113.10/v1/mcp"
    assert adapter._build_pinned_url("https://mcp.example.com:8443/v1/mcp?a=1") == "https://203.0.113.10:8443/v1/mcp?a=1"

    adapter_v6 = _PinnedIPHTTPSAdapter("2001:db8::1", "mcp.example.com")
    assert adapter_v6._build_pinned_url("https://mcp.example.com/mcp") == "https://[2001:db8::1]/mcp"

    # Confirm Transport uses pinned adapter for non-loopback HTTPS when no custom session is injected
    monkeypatch.setattr(
        "proxy.http_mcp.resolve_and_validate_destination",
        lambda url, **_kw: VerifiedDestination(
            url=url,
            scheme="https",
            hostname="example.com",
            port=443,
            resolved_ips=("93.184.216.34",),
            pinned_ip="93.184.216.34",
        ),
    )
    tr = StreamableHTTPMCPTransport("https://example.com/mcp")
    assert tr._uses_custom_session is False
    tr.close()


def test_list_tools_returns_real_resolved_policy_verdicts():
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(server_id="mail-mcp", tool_name="send_email", input_schema={"type": "object"}, risk_tier="external", output_label="untrusted")
    reg.register(server_id="web-mcp", tool_name="read_webpage", input_schema={"type": "object"}, risk_tier="network_read", output_label="untrusted")
    reg.register(server_id="repo-mcp", tool_name="search_notes", input_schema={"type": "object"}, risk_tier="read_only", output_label="trusted")
    reg.register(server_id="repo-mcp", tool_name="write_file", input_schema={"type": "object"}, risk_tier="local_write", output_label="inherit")

    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token="v2-test-runtime-token-123456",
        admin_token="v2-test-admin-token-987654",
        audit=AuditLog(hmac_key="v2-test-hmac-key-0123456789"),
    )
    tc = TestClient(app)
    resp = tc.get("/v1/tools", headers={"Authorization": "Bearer v2-test-runtime-token-123456"})
    assert resp.status_code == 200
    by_name = {t["tool_name"]: t for t in resp.json()["tools"]}
    assert by_name["send_email"]["default_tainted_verdict"] == "BLOCK"
    assert by_name["send_email"]["tainted_action"] == "block"
    assert by_name["read_webpage"]["default_tainted_verdict"] == "ASK"
    assert by_name["read_webpage"]["tainted_action"] == "allow_if_args_trusted"
    assert by_name["search_notes"]["default_tainted_verdict"] == "ALLOW"
    assert by_name["write_file"]["default_tainted_verdict"] == "ASK"


def test_fts5_bm25_advisory_retrieval_is_ranked_and_safe(tmp_path: Path):
    kb = PersistentKnowledgeBase(tmp_path / "intel_fts.db", embedding_mode="local")
    kb.ingest_safe(
        doc_id="doc-ssrf-strong",
        title="SSRF Mitigation Guide",
        body="Server-side request forgery SSRF DNS rebinding protection SSRF.",
        source_uri="https://cwe.mitre.org/data/definitions/918.html",
        tags=["ssrf", "network"],
    )
    kb.ingest_safe(
        doc_id="doc-other",
        title="SQL Injection",
        body="Parameterized queries prevent SQL injection.",
        source_uri="https://cwe.mitre.org/data/definitions/89.html",
        tags=["sqli"],
    )
    ctx = TaintedContext()
    res = kb.retrieve_advisory_rag("ssrf rebinding", limit=5, context=ctx)
    assert res["advisory_only"] is True
    assert res["can_authorize"] is False
    assert res["semantic_vector_rag"] is False
    assert res["retrieval_mode"] in ("hybrid_rrf_dense_fts5", "sqlite_fts5_bm25", "lexical_substring")
    assert res["results"][0]["doc_id"] == "doc-ssrf-strong"
    assert ctx.is_tainted() is True

    # Untrusted FTS5 operator syntax must not throw
    evil = kb.retrieve_advisory_rag('NEAR(ssrf, 5) OR "foo* AND NOT', limit=5)
    assert evil["can_authorize"] is False


def test_intel_sync_cli_dry_run(tmp_path: Path, capsys):
    rc = cli.main([
        "intel-sync",
        "--home", str(tmp_path),
        "--sources", "cisa_kev,osv",
        "--dry-run",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["dry_run"] is True
    assert [s["source"] for s in out["sources"]] == ["cisa_kev", "osv"]
    assert not (tmp_path / "data" / "intel_engine.db").exists()


def test_cursor_configure_hooks_dry_run_apply_backup_and_idempotent(tmp_path: Path):
    plugin_root = tmp_path / "cursor-plugin"
    (plugin_root / "hooks").mkdir(parents=True)
    (plugin_root / "scripts").mkdir(parents=True)
    script = plugin_root / "scripts" / "pre_tool_guard.py"
    script.write_text("# dummy\n", encoding="utf-8")
    hooks = plugin_root / "hooks" / "hooks.json"
    hooks.write_text(json.dumps({
        "version": 1,
        "hooks": {
            "preToolUse": [{"command": "python \"./scripts/pre_tool_guard.py\"", "timeout": 5, "failClosed": True}],
            "otherHook": [{"command": "echo keep-me"}],
        },
    }, indent=2), encoding="utf-8")
    backups = tmp_path / "backups"
    adapter = CursorAdapter()

    dry = adapter.configure_hooks(
        hooks_path=hooks, script_path=script, plugin_root=plugin_root,
        backup_root=backups, python_executable=sys.executable, confirm=False,
    )
    assert dry["ok"] is True and dry["dry_run"] is True and dry["changed"] is True
    assert dry["timeout"] == 10
    assert not backups.exists()

    applied = adapter.configure_hooks(
        hooks_path=hooks, script_path=script, plugin_root=plugin_root,
        backup_root=backups, python_executable=sys.executable, confirm=True,
    )
    assert applied["ok"] is True and applied["changed"] is True
    assert Path(applied["backup_path"]).is_file()
    new_data = json.loads(hooks.read_text(encoding="utf-8"))
    assert new_data["hooks"]["otherHook"] == [{"command": "echo keep-me"}]
    assert new_data["hooks"]["preToolUse"][0]["timeout"] == 10

    # Repeating is idempotent (changed=False)
    again = adapter.configure_hooks(
        hooks_path=hooks, script_path=script, plugin_root=plugin_root,
        backup_root=backups, python_executable=sys.executable, confirm=True,
    )
    assert again["ok"] is True and again["changed"] is False
