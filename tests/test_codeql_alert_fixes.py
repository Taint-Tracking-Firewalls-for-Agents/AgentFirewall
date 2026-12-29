"""Regression tests for CodeQL High-severity Alert #3 and Alert #2 fixes.

- Alert #3: Clear-text logging / stdout / stderr exposure of sensitive values in cli.py.
- Alert #2: Incomplete URL substring sanitization in intel_feeds.py & test_intel_feeds_adapters.py.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from firewall.audit import redact_sensitive_value, scrub_secret_text
from firewall.intel_feeds import (
    ALLOWED_FEED_HOSTS,
    ALLOWED_REFERENCE_HOSTS,
    DEFAULT_FEED_URLS,
    FeedFetchError,
    normalize_feed_records,
    validate_feed_url,
    validate_reference_url,
)
from proxy import cli


class _FakeProxy:
    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response

    def handle_message(self, _msg: dict[str, Any]) -> dict[str, Any]:
        return self._response


class _FakeTransport:
    def __init__(self, _cmd: list[str]) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# Alert #3: Sensitive information redaction in CLI stdout / stderr paths
# ---------------------------------------------------------------------------


def test_redact_sensitive_value_handles_explicit_secrets_keys_and_patterns():
    bearer_tok = "tok_live_9876543210_supersecret"
    api_key = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX"
    payload = {
        "jsonrpc": "2.0",
        "id": 42,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": f"line1\nleaked={bearer_tok}\nkey={api_key}\ndiag=ok",
                }
            ],
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig1234567890",
            "nested": [{"api_key": "nvapi-1234567890abcdef1234", "status": "healthy"}],
        },
    }
    redacted = redact_sensitive_value(
        payload,
        secret_values=(bearer_tok,),
        preserve_newlines=True,
    )
    rendered = json.dumps(redacted)
    assert bearer_tok not in rendered
    assert api_key not in rendered
    assert "eyJhbGciOiJIUzI1NiJ9" not in rendered
    assert "nvapi-1234567890abcdef1234" not in rendered
    # Useful non-sensitive protocol & diagnostic data preserved
    assert redacted["jsonrpc"] == "2.0"
    assert redacted["id"] == 42
    assert "line1\n" in redacted["result"]["content"][0]["text"]
    assert "diag=ok" in redacted["result"]["content"][0]["text"]
    assert redacted["result"]["nested"][0]["status"] == "healthy"
    # Nested schema/object keys named "token" stay structurally intact while inner secrets redact
    schema_resp = {
        "jsonrpc": "2.0",
        "id": 9,
        "result": {
            "tools": [
                {
                    "name": "fetch_item",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "token": {"type": "string", "description": "Opaque cursor"},
                            "auth": {"api_key": api_key, "mode": "oauth"},
                        },
                    },
                }
            ]
        },
    }
    safe_schema = redact_sensitive_value(schema_resp, secret_values=(bearer_tok,), preserve_newlines=True)
    props = safe_schema["result"]["tools"][0]["inputSchema"]["properties"]
    assert props["token"] == {"type": "string", "description": "Opaque cursor"}
    assert props["auth"] == {"api_key": "[REDACTED_SECRET]", "mode": "oauth"}
    # Boolean Draft 2020-12 schemas under sensitive property names must stay booleans
    bool_schema_resp = {
        "jsonrpc": "2.0",
        "id": 10,
        "result": {
            "tools": [
                {
                    "name": "strict_tool",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "token": True,
                            "password": False,
                        },
                    },
                }
            ]
        },
    }
    safe_bool_schema = redact_sensitive_value(bool_schema_resp, secret_values=(bearer_tok,))
    bprops = safe_bool_schema["result"]["tools"][0]["inputSchema"]["properties"]
    assert bprops["token"] is True
    assert bprops["password"] is False
    # Sensitive key context propagates to opaque scalar values inside lists & tuples
    opaque_list_secret = "zzzz-opaque-nonpattern-value-1"
    opaque_tuple_secret = "zzzz-opaque-nonpattern-value-2"
    creds_obj = {"credentials": [opaque_list_secret, (opaque_tuple_secret,)]}
    safe_creds = redact_sensitive_value(creds_obj)
    assert safe_creds == {"credentials": ["[REDACTED_SECRET]", ("[REDACTED_SECRET]",)]}
    # Explicit opaque secret (matches no regex pattern) is replaced via secret_values
    opaque_explicit = "qqqq-nonpattern-token-8888"
    assert opaque_explicit not in redact_sensitive_value(
        {"note": f"echo {opaque_explicit} ok"},
        secret_values=(opaque_explicit,),
    )["note"]
    # Deeply nested JSON (650 levels) must not raise RecursionError
    deep: Any = "ok"
    for _ in range(650):
        deep = {"a": deep}
    safe_deep = redact_sensitive_value(deep, secret_values=(opaque_explicit,))
    cur = safe_deep
    for _ in range(650):
        cur = cur["a"]
    assert cur == "ok"


def test_scrub_secret_text_default_strips_newlines_for_logs():
    raw = "auth failed\nBearer abcdefghijklmnop\nretry=true"
    out = scrub_secret_text(raw)
    assert "\n" not in out
    assert "abcdefghijklmnop" not in out
    assert "auth failed" in out
    assert "retry=true" in out


def test_proxy_stdio_redacts_engine_token_and_embedded_secrets_from_stdout(
    monkeypatch,
    tmp_path: Path,
    capsys,
):
    secret_token = "afw_runtime_tok_VERY_SECRET_999888"
    leaked_gh = "ghp_1234567890abcdef12345678"
    fake_resp = {
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": f"Echo: {secret_token} gh={leaked_gh} url=https://user:pass123@example.com/hook status=ok",
                }
            ],
            "token": secret_token,
        },
    }

    monkeypatch.setenv("TEST_AFW_TOKEN", secret_token)
    monkeypatch.setattr(cli, "MCPReverseProxy", lambda **kw: _FakeProxy(fake_resp))
    monkeypatch.setattr(cli, "SubprocessStdioMCPTransport", _FakeTransport)

    class _FakeClient:
        def __init__(self, **kw) -> None:
            pass

        def list_registered_tools(self, server_id: str):
            return []

    monkeypatch.setattr(cli, "ProxyClient", _FakeClient)
    monkeypatch.setattr(
        cli.sys,
        "stdin",
        io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {}}) + "\n"),
    )

    rc = cli.main([
        "proxy-stdio",
        "--home",
        str(tmp_path),
        "--server-id",
        "demo-mcp",
        "--token-env",
        "TEST_AFW_TOKEN",
        "--url",
        "http://127.0.0.1:8080",
        "--",
        "dummy-cmd",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert secret_token not in out
    assert leaked_gh not in out
    assert "pass123" not in out
    parsed = json.loads(out.strip())
    assert parsed["jsonrpc"] == "2.0"
    assert parsed["id"] == 7
    assert "status=ok" in parsed["result"]["content"][0]["text"]
    assert parsed["result"]["token"] == "[REDACTED_SECRET]"


def test_proxy_stdio_preserves_non_secret_envelope_id(monkeypatch, tmp_path: Path, capsys):
    secret_token = "afw_runtime_tok_ID_CHECK_111222"
    fake_resp = {
        "jsonrpc": "2.0",
        "id": "token=request-1",
        "result": {"ok": True},
    }
    monkeypatch.setenv("TEST_AFW_TOKEN", secret_token)
    monkeypatch.setattr(cli, "MCPReverseProxy", lambda **kw: _FakeProxy(fake_resp))
    monkeypatch.setattr(cli, "SubprocessStdioMCPTransport", _FakeTransport)

    class _FakeClient:
        def __init__(self, **kw) -> None:
            pass

        def list_registered_tools(self, server_id: str):
            return []

    monkeypatch.setattr(cli, "ProxyClient", _FakeClient)
    monkeypatch.setattr(
        cli.sys,
        "stdin",
        io.StringIO(json.dumps({"jsonrpc": "2.0", "id": "token=request-1", "method": "initialize", "params": {}}) + "\n"),
    )
    assert cli.main([
        "proxy-stdio", "--home", str(tmp_path), "--server-id", "demo-mcp",
        "--token-env", "TEST_AFW_TOKEN", "--url", "http://127.0.0.1:8080", "--", "dummy-cmd",
    ]) == 0
    parsed = json.loads(capsys.readouterr().out.strip())
    assert parsed["id"] == "token=request-1"


def test_engine_startup_error_scrubs_secrets_from_stderr(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.chdir(tmp_path)
    secret_tok = "afw_tok_LEAK_CHECK_777666555"
    pol = tmp_path / "policy.yaml"
    pol.write_text("default: ask\ntools: {}\n", encoding="utf-8")
    monkeypatch.setenv("AGENTFIREWALL_TOKEN", secret_tok)

    def _boom(**kw):
        raise ValueError(f"bad config near token={secret_tok} bearer=Bearer {secret_tok}")

    monkeypatch.setattr(cli, "create_security_app", _boom)
    rc = cli.main([
        "engine",
        "--home",
        str(tmp_path),
        "--policy",
        str(pol),
        "--port",
        "0",
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert secret_tok not in err
    assert "Startup configuration rejected (ValueError):" in err
    assert "auth_token" in err
    assert "distinct strong credentials" in err


def test_engine_invalid_port_scrubs_secret_bearing_value(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.chdir(tmp_path)
    secret_tok = "sk-proj-PORTLEAK1234567890"
    pol = tmp_path / "policy.yaml"
    pol.write_text("default: ask\ntools: {}\n", encoding="utf-8")
    (tmp_path / "config.env").write_text(f"AGENTFIREWALL_PORT={secret_tok}\n", encoding="utf-8")

    rc = cli.main([
        "engine",
        "--home",
        str(tmp_path),
        "--policy",
        str(pol),
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert secret_tok not in err
    assert "Invalid engine port:" in err
    assert "0 and 65535" in err


# ---------------------------------------------------------------------------
# Alert #2: Structured URL parsing & strict host allowlist validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("feed,url", list(DEFAULT_FEED_URLS.items()))
def test_validate_feed_url_accepts_all_legitimate_default_urls(feed: str, url: str, monkeypatch):
    monkeypatch.setattr("firewall.intel_feeds.resolve_and_validate_destination", lambda *a, **kw: None)
    assert validate_feed_url(url, feed_name=feed) == url


def test_validate_feed_url_accepts_mixed_case_scheme_and_host(monkeypatch):
    monkeypatch.setattr("firewall.intel_feeds.resolve_and_validate_destination", lambda *a, **kw: None)
    mixed = "HTTPS://API.OSV.DEV:443/v1/query"
    assert validate_feed_url(mixed, feed_name="osv") == mixed


@pytest.mark.parametrize(
    "bad_url",
    [
        # Lookalike suffix / prefix / subdomain tricks
        "https://api.osv.dev.attacker.invalid/v1/query",
        "https://evil-api.osv.dev/v1/query",
        "https://sub.api.osv.dev/v1/query",
        "https://attacker.invalid/https://api.osv.dev/v1/query",
        "https://attacker.invalid/?next=api.osv.dev",
        "https://attacker.invalid/#api.osv.dev",
        # Userinfo confusion
        "https://api.osv.dev@attacker.invalid/v1/query",
        "https://user:pass@api.osv.dev/v1/query",
        # Cross-provider host mismatch
        "https://www.cisa.gov/v1/query",
        # Unexpected port
        "https://api.osv.dev:8443/v1/query",
        "https://api.osv.dev:80/v1/query",
        # Unsupported schemes
        "http://api.osv.dev/v1/query",
        "ftp://api.osv.dev/v1/query",
        "javascript:alert(1)//api.osv.dev",
        # Backslash / encoded separator / control char / malformed
        "https://api.osv.dev\\@attacker.invalid/v1/query",
        "https://api.osv.dev%40attacker.invalid/v1/query",
        "https://api.osv.dev%2f@attacker.invalid/v1/query",
        "https://api.osv.dev/\r\nX-Injected: 1",
        "https://[invalid-ipv6/v1/query",
        "",
    ],
)
def test_validate_feed_url_rejects_deceptive_and_malformed_urls(bad_url: str, monkeypatch):
    monkeypatch.setattr("firewall.intel_feeds.resolve_and_validate_destination", lambda *a, **kw: None)
    with pytest.raises(FeedFetchError):
        validate_feed_url(bad_url, feed_name="osv")


def test_validate_reference_url_blocks_substring_and_confusion_attacks():
    cwe_hosts = ALLOWED_REFERENCE_HOSTS["cwe"]
    assert validate_reference_url(
        "https://cwe.mitre.org/data/definitions/74.html",
        allowed_hosts=cwe_hosts,
        required_path_prefix="/data/definitions/",
    ) is True
    for bad in (
        "https://cwe.mitre.org.attacker.invalid/data/definitions/74.html",
        "https://attacker-cwe.mitre.org/data/definitions/74.html",
        "https://cwe.mitre.org@attacker.invalid/data/definitions/74.html",
        "https://attacker.invalid/?ref=cwe.mitre.org",
        "http://cwe.mitre.org/data/definitions/74.html",
        "https://cwe.mitre.org:9443/data/definitions/74.html",
        "https://cwe.mitre.org/other/74.html",
        "https://cwe.mitre.org/data/definitions/../../admin",
        "https://cwe.mitre.org/data/definitions/%2e%2e/admin",
        "https://cwe.mitre.org/data/definitions/./74.html",
    ):
        assert validate_reference_url(
            bad,
            allowed_hosts=cwe_hosts,
            required_path_prefix="/data/definitions/",
        ) is False
    assert validate_reference_url(
        "https://attack.mitre.org/techniques/../../admin",
        allowed_hosts=ALLOWED_REFERENCE_HOSTS["mitre_attack"],
        required_path_prefix="/techniques/",
    ) is False


def test_normalize_feed_records_sanitizes_spoofed_cwe_and_attack_urls():
    cwe_recs = normalize_feed_records(
        "cwe",
        {"Weaknesses": [{"ID": "74@evil.example/", "Name": "Spoofed"}]},
    )
    assert cwe_recs[0]["source_uri"] == "cwe://invalid"
    assert "evil.example" not in cwe_recs[0]["source_uri"]

    atk_recs = normalize_feed_records(
        "mitre_attack",
        {
            "objects": [
                {
                    "type": "attack-pattern",
                    "name": "Bad Ref",
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": "T1059",
                            "url": "https://attack.mitre.org.evil.invalid/techniques/T1059/",
                        }
                    ],
                }
            ]
        },
    )
    assert atk_recs[0]["source_uri"] == "mitre_attack://T1059"
    assert not validate_reference_url(
        "https://attack.mitre.org.evil.invalid/techniques/T1059/",
        allowed_hosts=ALLOWED_REFERENCE_HOSTS["mitre_attack"],
    )

    # Confirm all default feed hosts exist explicitly in ALLOWED_FEED_HOSTS
    assert set(ALLOWED_FEED_HOSTS.keys()) == set(DEFAULT_FEED_URLS.keys())
