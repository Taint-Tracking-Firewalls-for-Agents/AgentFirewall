"""Tests for Consumer AI Web Protection registry and loopback engine endpoints."""

from __future__ import annotations

from starlette.testclient import TestClient

from firewall.consumer_ai import ConsumerAIEventIn, ConsumerAIRegistry, PROVIDER_IDS
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.server import create_security_app


def _make_client() -> tuple[TestClient, str]:
    policy = Policy.from_yaml("policies/default.yaml")
    admin_tok = "test-admin-token-consumer-ai-123456"
    auth_tok = "test-runtime-token-agent-a-123456"
    app = create_security_app(
        policy=policy,
        registry=MCPToolRegistry(),
        auth_token=auth_tok,
        admin_token=admin_tok,
    )
    return TestClient(app), admin_tok


def test_registry_lists_all_four_providers_without_api_key_requirement() -> None:
    reg = ConsumerAIRegistry(max_events=5)
    st = reg.status()
    assert st["requires_api_key"] is False
    assert st["requires_paid_subscription"] is False
    assert st["raw_prompts_stored"] is False
    assert PROVIDER_IDS == {"chatgpt", "claude", "gemini", "copilot"}

    by_id = {p["id"]: p for p in st["providers"]}
    assert set(by_id["chatgpt"]["origins"]) == {"https://chatgpt.com", "https://chat.openai.com"}
    assert set(by_id["claude"]["origins"]) == {"https://claude.ai"}
    assert set(by_id["gemini"]["origins"]) == {"https://gemini.google.com"}
    assert set(by_id["copilot"]["origins"]) == {"https://copilot.microsoft.com", "https://copilot.com"}
    assert all(p["protection_state"] == "extension_ready" for p in st["providers"])


def test_registry_bounded_ring_buffer_and_states() -> None:
    reg = ConsumerAIRegistry(max_events=10)
    reg.record_event(
        ConsumerAIEventIn(
            event_id="hb-1",
            provider_id="copilot",
            surface="heartbeat",
            enabled=True,
            compatible=True,
            composer_found=True,
        )
    )
    reg.record_event(
        ConsumerAIEventIn(
            event_id="hb-2",
            provider_id="claude",
            surface="heartbeat",
            enabled=False,
            compatible=False,
        )
    )
    for i in range(12):
        reg.record_event(
            ConsumerAIEventIn(
                event_id=f"ev-{i}",
                provider_id="copilot",
                surface="submit",
                verdict="BLOCK",
                action="blocked",
                rule_ids=["secret_openai_key"],
                categories=["secret"],
                finding_count=1,
                summary="Possible API secret key",
            )
        )
    st = reg.status(limit=25)
    by_id = {p["id"]: p for p in st["providers"]}
    assert by_id["copilot"]["protection_state"] == "protected"
    assert by_id["copilot"]["blocks"] == 12
    assert by_id["claude"]["protection_state"] == "paused"
    assert len(st["recent_events"]) == 10
    assert st["recent_events"][0]["event_id"] == "ev-11"


def test_consumer_ai_endpoints_require_auth_and_reject_raw_prompts() -> None:
    client, tok = _make_client()
    headers = {"Authorization": f"Bearer {tok}"}

    # Unauthenticated fails closed
    assert client.get("/v1/consumer-ai/status").status_code == 401
    assert client.post("/v1/consumer-ai/events", json={}).status_code == 401

    # Raw prompt/secret fields are structurally refused (extra="forbid")
    # and rejected input_value must NOT be echoed back in the 400 body.
    sentinel = "sk-proj-SENTINELSHOULDNOTECHO999999"
    for forbidden_key in ("prompt", "text", "content", "secret", "file_bytes"):
        resp = client.post(
            "/v1/consumer-ai/events",
            headers=headers,
            json={
                "event_id": f"bad-{forbidden_key}",
                "provider_id": "chatgpt",
                "surface": "submit",
                "verdict": "BLOCK",
                forbidden_key: sentinel,
            },
        )
        assert resp.status_code == 400, f"Expected 400 for forbidden field {forbidden_key}"
        assert sentinel not in resp.text, "400 response must not reflect rejected input_value"

    # Oversized rule_ids item rejected at schema boundary
    oversized = client.post(
        "/v1/consumer-ai/events",
        headers=headers,
        json={
            "event_id": "bad-item-len",
            "provider_id": "chatgpt",
            "surface": "submit",
            "verdict": "BLOCK",
            "rule_ids": ["r" * 200],
        },
    )
    assert oversized.status_code == 400

    # Summary text containing secret patterns is scrubbed before storage
    scrub_resp = client.post(
        "/v1/consumer-ai/events",
        headers=headers,
        json={
            "event_id": "cai-scrub-1",
            "provider_id": "copilot",
            "surface": "submit",
            "verdict": "BLOCK",
            "summary": f"Leaked {sentinel}",
        },
    )
    assert scrub_resp.status_code == 202
    assert sentinel not in scrub_resp.text

    # Valid metadata-only BLOCK event is accepted and reflected in status + audit chain
    ok = client.post(
        "/v1/consumer-ai/events",
        headers=headers,
        json={
            "event_id": "cai-ok-1",
            "provider_id": "gemini",
            "surface": "attachment",
            "verdict": "BLOCK",
            "action": "blocked_attachment",
            "rule_ids": ["attachment_sensitive_file"],
            "categories": ["attachment"],
            "finding_count": 1,
            "summary": "Sensitive credential/key file blocked (.env)",
            "enabled": True,
            "compatible": True,
        },
    )
    assert ok.status_code == 202
    st_resp = client.get("/v1/consumer-ai/status", headers=headers)
    assert st_resp.status_code == 200
    data = st_resp.json()
    assert data["extension_connected"] is True
    assert data["totals"]["blocks"] == 2  # cai-scrub-1 + cai-ok-1
    by_id = {p["id"]: p for p in data["providers"]}
    assert by_id["gemini"]["protection_state"] == "protected"
    assert by_id["gemini"]["attachments_checked"] == 1

    audit = client.get("/v1/audit", headers=headers).json()
    assert any("consumer_ai_gemini_" in str(e.get("rule_id", "")) for e in audit.get("events", []))
