"""Mocked unit & security tests for OSV POST adapter and all 7 WS4 feed adapters."""
from __future__ import annotations

import json
from typing import Any

import pytest

from firewall.intel_feeds import (
    ALLOWED_REFERENCE_HOSTS,
    DEFAULT_FEED_URLS,
    FeedFetchError,
    build_osv_query_payload,
    fetch_feed_json,
    fetch_mitre_atlas_yaml,
    normalize_feed_records,
    query_osv_package,
    validate_reference_url,
)


class _FakeResponse:
    def __init__(self, status_code: int, body: bytes) -> None:
        self.status_code = status_code
        self._body = body

    def iter_content(self, chunk_size: int = 16384):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]


def test_all_seven_default_urls_configured():
    expected = {"nvd", "osv", "cisa_kev", "cwe", "mitre_attack", "mitre_atlas", "owasp_genai"}
    assert expected.issubset(set(DEFAULT_FEED_URLS.keys()))


def test_osv_payload_validation():
    assert build_osv_query_payload(ecosystem="PyPI", package_name="requests", version="2.31.0") == {
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "version": "2.31.0",
    }
    assert build_osv_query_payload(commit="abcdef123456") == {"commit": "abcdef123456"}
    with pytest.raises(FeedFetchError):
        build_osv_query_payload(package_name="requests")
    with pytest.raises(FeedFetchError):
        build_osv_query_payload(ecosystem="PyPI", package_name="requests", commit="abcdef123456")
    with pytest.raises(FeedFetchError):
        build_osv_query_payload(commit="not-a-hex-sha!")


def test_fetch_feed_json_refuses_get_for_osv():
    with pytest.raises(FeedFetchError, match="POST"):
        fetch_feed_json("osv", DEFAULT_FEED_URLS["osv"])


def test_query_osv_package_post_security_and_errors(monkeypatch):
    monkeypatch.setattr("firewall.intel_feeds.resolve_and_validate_destination", lambda url: None)
    captured: dict[str, Any] = {}

    def fake_post(url, *, json: dict, headers: dict, timeout: float, allow_redirects: bool, stream: bool):
        captured["url"] = url
        captured["json"] = json
        captured["allow_redirects"] = allow_redirects
        captured["stream"] = stream
        return _FakeResponse(
            200,
            b'{"vulns":[{"id":"GHSA-test-1","summary":"Test issue","aliases":["CVE-2024-0001"]}]}',
        )

    out = query_osv_package(
        ecosystem="PyPI",
        package_name="requests",
        version="2.31.0",
        http_post=fake_post,
    )
    assert captured["json"] == {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"}
    assert captured["allow_redirects"] is False
    assert captured["stream"] is True
    recs = normalize_feed_records("osv", out)
    assert recs[0]["id"] == "GHSA-test-1"
    assert recs[0]["cve_ids"] == ["CVE-2024-0001"]

    # Non-200 HTTP 405 must raise FeedFetchError.
    with pytest.raises(FeedFetchError, match="HTTP 405"):
        query_osv_package(
            ecosystem="PyPI",
            package_name="requests",
            http_post=lambda *a, **kw: _FakeResponse(405, b""),
        )

    # Non-list 'vulns' must fail validation.
    with pytest.raises(FeedFetchError, match="vulns"):
        query_osv_package(
            ecosystem="PyPI",
            package_name="requests",
            http_post=lambda *a, **kw: _FakeResponse(200, b'{"vulns":"bad"}'),
        )

    # Oversized body must trip byte cap.
    with pytest.raises(FeedFetchError, match="exceeded max size"):
        query_osv_package(
            ecosystem="PyPI",
            package_name="requests",
            max_bytes=1024,
            http_post=lambda *a, **kw: _FakeResponse(200, b"x" * 4096),
        )

    # Non-HTTPS URL rejected before network call.
    with pytest.raises(FeedFetchError, match="https://"):
        query_osv_package(ecosystem="PyPI", package_name="requests", url="http://api.osv.dev/v1/query")

    # Transient failure retries bounded times then raises.
    calls = {"n": 0}

    def flaky_post(*a, **kw):
        calls["n"] += 1
        raise RuntimeError("boom")

    with pytest.raises(FeedFetchError, match="failed after 2 attempts"):
        query_osv_package(
            ecosystem="PyPI",
            package_name="requests",
            max_retries=1,
            backoff_seconds=0.0,
            http_post=flaky_post,
        )
    assert calls["n"] == 2


def test_normalize_four_taxonomy_sources():
    cwe_recs = normalize_feed_records(
        "cwe",
        {"Weaknesses": [{"ID": "74", "Name": "Injection", "Description": "Improper neutralization."}]},
    )
    assert cwe_recs[0]["id"] == "CWE-74"
    assert validate_reference_url(
        cwe_recs[0]["source_uri"],
        allowed_hosts=ALLOWED_REFERENCE_HOSTS["cwe"],
        required_path_prefix="/data/definitions/",
    )

    atk_recs = normalize_feed_records(
        "mitre_attack",
        {
            "objects": [
                {
                    "type": "attack-pattern",
                    "name": "Command and Scripting Interpreter",
                    "description": "Adversaries abuse interpreters.",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1059", "url": "https://attack.mitre.org/techniques/T1059/"}
                    ],
                }
            ]
        },
    )
    assert atk_recs[0]["id"] == "T1059"

    atlas_yaml = (
        "collection:\n"
        "  version: '2026.10'\n"
        "techniques:\n"
        "  - id: AML.T0051\n"
        "    name: LLM Prompt Injection\n"
        "    description: Adversary crafts prompts to override instructions.\n"
    )
    atlas_recs = normalize_feed_records("mitre_atlas", atlas_yaml)
    assert atlas_recs[0]["id"] == "AML.T0051"
    assert "atlas:2026.10" in atlas_recs[0]["tags"]
    assert validate_reference_url(
        atlas_recs[0]["source_uri"],
        allowed_hosts=ALLOWED_REFERENCE_HOSTS["mitre_atlas"],
        required_path_prefix="/techniques/AML.T0051",
    )

    atlas_dict = normalize_feed_records(
        "mitre_atlas",
        {
            "collection": {"version": "2026.10"},
            "techniques": {
                "AML.T0054": {"name": "LLM Jailbreak", "description": "Bypass safety guardrails."}
            },
        },
    )
    assert atlas_dict[0]["id"] == "AML.T0054"

    # Empty, unresolved symlink pointer, and malformed datasets must fail closed instead of fabricating records.
    for bad_atlas in ("", "v6/ATLAS-2026.10.yaml", "collection:\n  version: '2026.10'\n", "not: [valid: yaml"):
        with pytest.raises(FeedFetchError):
            normalize_feed_records("mitre_atlas", bad_atlas)

    owasp_recs = normalize_feed_records(
        "owasp_genai",
        "- LLM01:2026: Prompt Injection\n- LLM02: Sensitive Information Disclosure\n",
    )
    assert [r["id"] for r in owasp_recs] == ["LLM01", "LLM02"]


def test_fetch_mitre_atlas_yaml_resolves_safe_symlink_and_blocks_traversal(monkeypatch):
    monkeypatch.setattr("firewall.intel_feeds.resolve_and_validate_destination", lambda url: None)
    seen_urls: list[str] = []
    full_yaml = (
        b"collection:\n"
        b"  version: '2026.10'\n"
        b"techniques:\n"
        b"  - id: AML.T0051\n"
        b"    name: LLM Prompt Injection\n"
        b"    description: Prompt injection.\n"
    )

    def fake_get(url, *, timeout: float, allow_redirects: bool, stream: bool):
        seen_urls.append(url)
        if url.endswith("ATLAS-latest.yaml"):
            return _FakeResponse(200, b"v6/ATLAS-2026.10.yaml\n")
        return _FakeResponse(200, full_yaml)

    text, resolved = fetch_mitre_atlas_yaml(http_get=fake_get)
    assert resolved == "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.10.yaml"
    assert len(seen_urls) == 2
    assert normalize_feed_records("mitre_atlas", text)[0]["id"] == "AML.T0051"

    # Path traversal, cross-host, query/fragment injection symlink pointers must be blocked.
    for bad_ptr in (
        b"../../other-org/evil.yaml",
        b"https://evil.example/ATLAS.yaml",
        b"v6/ATLAS-2026.12.yaml?token=bad",
        b"v6/ATLAS-2026.12.yaml#frag",
    ):
        with pytest.raises(FeedFetchError, match="unsafe MITRE ATLAS symlink"):
            fetch_mitre_atlas_yaml(http_get=lambda *a, **kw: _FakeResponse(200, bad_ptr))


def test_fetch_mitre_atlas_yaml_chains_same_dir_cycles_and_hop_limit(monkeypatch):
    monkeypatch.setattr("firewall.intel_feeds.resolve_and_validate_destination", lambda url: None)
    full_yaml = (
        b"collection:\n"
        b"  version: '2026.12'\n"
        b"techniques:\n"
        b"  - id: AML.T0051\n"
        b"    name: LLM Prompt Injection\n"
        b"    description: Prompt injection.\n"
    )

    # Exact regression: v6/ATLAS-latest.yaml -> same-directory ATLAS-2026.12.yaml -> YAML
    def chain_get(url, *, timeout: float, allow_redirects: bool, stream: bool):
        if url.endswith("/dist/ATLAS-latest.yaml"):
            return _FakeResponse(200, b"v6/ATLAS-latest.yaml")
        if url.endswith("/dist/v6/ATLAS-latest.yaml"):
            return _FakeResponse(200, b"ATLAS-2026.12.yaml")
        if url.endswith("/dist/v6/ATLAS-2026.12.yaml"):
            return _FakeResponse(200, full_yaml)
        raise AssertionError(f"Unexpected URL: {url}")

    text, resolved = fetch_mitre_atlas_yaml(http_get=chain_get)
    assert resolved == "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.12.yaml"
    recs = normalize_feed_records("mitre_atlas", text)
    assert recs[0]["id"] == "AML.T0051"
    assert "atlas:2026.12" in recs[0]["tags"]

    # Direct same-directory pointer: dist/ATLAS-latest.yaml -> ATLAS-2026.12.yaml
    def same_dir_get(url, *, timeout: float, allow_redirects: bool, stream: bool):
        if url.endswith("/dist/ATLAS-latest.yaml"):
            return _FakeResponse(200, b"ATLAS-2026.12.yaml")
        if url.endswith("/dist/ATLAS-2026.12.yaml"):
            return _FakeResponse(200, full_yaml)
        raise AssertionError(f"Unexpected URL: {url}")

    _, resolved2 = fetch_mitre_atlas_yaml(http_get=same_dir_get)
    assert resolved2 == "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS-2026.12.yaml"

    # Cycle detection
    def cycle_get(url, *, timeout: float, allow_redirects: bool, stream: bool):
        if url.endswith("ATLAS-latest.yaml"):
            return _FakeResponse(200, b"ATLAS-b.yaml")
        return _FakeResponse(200, b"ATLAS-latest.yaml")

    with pytest.raises(FeedFetchError, match="cycle"):
        fetch_mitre_atlas_yaml(http_get=cycle_get)

    # Excessive hop count
    counter = {"n": 0}

    def endless_chain(url, *, timeout: float, allow_redirects: bool, stream: bool):
        counter["n"] += 1
        return _FakeResponse(200, f"hop-{counter['n']}.yaml".encode("ascii"))

    with pytest.raises(FeedFetchError, match="exceeded max hops"):
        fetch_mitre_atlas_yaml(max_hops=2, http_get=endless_chain)
