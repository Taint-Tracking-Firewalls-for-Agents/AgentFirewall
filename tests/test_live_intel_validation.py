"""Opt-in bounded live validation harness for all 7 WS4 threat-intelligence sources.

Disabled by default so offline CI stays deterministic. Enable with:
    AGENTFIREWALL_RUN_LIVE_INTEL=1 pytest tests/test_live_intel_validation.py -q
"""
from __future__ import annotations

import os

import pytest

from firewall.intel_feeds import (
    DEFAULT_FEED_URLS,
    fetch_feed_json,
    fetch_feed_text,
    fetch_mitre_atlas_yaml,
    normalize_feed_records,
    query_osv_package,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("AGENTFIREWALL_RUN_LIVE_INTEL", "").strip() not in ("1", "true", "TRUE"),
    reason="Live threat-intel validation is opt-in (set AGENTFIREWALL_RUN_LIVE_INTEL=1).",
)

ALL_SEVEN_SOURCES = (
    "nvd",
    "osv",
    "cisa_kev",
    "cwe",
    "mitre_attack",
    "mitre_atlas",
    "owasp_genai",
)


@pytest.mark.parametrize("source", ALL_SEVEN_SOURCES)
def test_live_intel_source_bounded_fetch(source: str):
    url = os.environ.get(f"AGENTFIREWALL_INTEL_URL_{source.upper()}") or DEFAULT_FEED_URLS[source]
    if source == "osv":
        raw = query_osv_package(
            ecosystem="PyPI",
            package_name="requests",
            version="2.31.0",
            url=url,
            timeout=10.0,
        )
    elif source == "mitre_attack":
        raw = fetch_feed_json(source, url, timeout=20.0, max_bytes=64 * 1024 * 1024)
    elif source == "mitre_atlas":
        raw, _resolved_url = fetch_mitre_atlas_yaml(url, timeout=15.0)
    elif source == "owasp_genai":
        raw = fetch_feed_text(source, url, timeout=10.0)
    else:
        raw = fetch_feed_json(source, url, timeout=10.0)

    records = normalize_feed_records(source, raw)
    assert isinstance(records, list)
    assert len(records) >= 1, f"Expected >= 1 normalized record from {source}"
