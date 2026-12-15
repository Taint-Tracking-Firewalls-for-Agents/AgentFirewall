"""Tests for Gate 03: allowlisted audit log redaction and secret scrubbing."""
from __future__ import annotations

import json
from pathlib import Path

from firewall.audit import AuditLog
from firewall.labels import Decision, ToolCall, Verdict


def test_audit_jsonl_redacts_raw_payloads_nested_and_secrets(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    audit = AuditLog(path=log_file)

    secret_token = "sk-proj-SuperSecretTokenValue987654321"
    nv_key = "nvapi-SecretKeyValue123456"
    raw_body = f"Confidential patient report with Bearer {secret_token} inside."

    dec = Decision(
        verdict=Verdict.BLOCK,
        reason=f'Failed using password="my secret phrase" and {nv_key}',
        rule_id="send_email:block",
        tainted_by=["s2"],
        call=ToolCall(
            call_id="c_redact",
            name="send_email",
            args={
                "to": "alice@example.com",
                "subject": f"Key {secret_token}",
                "meta": {"nested_url": "https://admin:topsecret@api.example.com/v1", "body": "nested secret"},
                "body": raw_body,
            },
        ),
    )
    audit.record(dec)

    disk_text = log_file.read_text(encoding="utf-8")
    for leaked in (secret_token, nv_key, "my secret phrase", "topsecret", "Confidential patient report", "nested secret"):
        assert leaked not in disk_text

    record = json.loads(disk_text.strip())
    assert record["tool"] == "send_email"
    assert record["args"]["to"] == "alice@example.com"
    assert "[REDACTED_SECRET]" in record["args"]["subject"]
    assert "[REDACTED_SECRET]" in record["reason"]
    assert isinstance(record["args"]["body"], dict)
    assert record["args"]["body"]["redacted"] is True
    assert record["args"]["body"]["length"] == len(raw_body)
    assert len(record["args"]["body"]["sha256"]) == 64
    assert record["args"]["meta"]["body"]["redacted"] is True
    assert "[REDACTED_SECRET]@" in record["args"]["meta"]["nested_url"]

    # explain() must also redact body and reason secrets
    explained = AuditLog.explain(dec)
    assert "Confidential patient report" not in explained
    assert "my secret phrase" not in explained
    assert nv_key not in explained
    assert "body=[REDACTED:" in explained
