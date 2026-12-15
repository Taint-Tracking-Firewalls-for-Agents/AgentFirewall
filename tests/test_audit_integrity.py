"""Tests for Gate 03: tamper-evident HMAC audit log chaining."""
from __future__ import annotations

import json
from pathlib import Path
import pytest

from firewall.audit import AuditLog
from firewall.labels import Decision, ToolCall, Verdict


def test_audit_hmac_chain_verification_multi_instance_and_tamper_detection(tmp_path: Path) -> None:
    log_file = tmp_path / "chained_audit.jsonl"
    hmac_key = b"unit-test-audit-hmac-key-32bytes!"

    # First session writes 2 records
    audit1 = AuditLog(path=log_file, hmac_key=hmac_key)
    for idx, verdict in enumerate((Verdict.ALLOW, Verdict.BLOCK)):
        audit1.record(
            Decision(
                verdict=verdict,
                reason=f"step {idx}",
                rule_id="test_rule",
                tainted_by=[] if verdict == Verdict.ALLOW else ["s2"],
                call=ToolCall(call_id=f"c{idx}", name="send_email", args={"to": "user@example.com"}),
            )
        )

    # Second AuditLog instance appends seamlessly to same file
    audit2 = AuditLog(path=log_file, hmac_key=hmac_key)
    audit2.record(
        Decision(
            verdict=Verdict.ASK,
            reason="step 2",
            rule_id="test_rule",
            tainted_by=["s3"],
            call=ToolCall(call_id="c2", name="write_file", args={"path": "user/out.txt", "text": "hi"}),
        )
    )

    assert AuditLog.verify_chain(log_file, hmac_key=hmac_key) is True

    # Tamper with second record's verdict and verify chain check fails
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    tampered = json.loads(lines[1])
    tampered["verdict"] = "ALLOW"
    lines[1] = json.dumps(tampered, ensure_ascii=True)
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert AuditLog.verify_chain(log_file, hmac_key=hmac_key) is False


def test_audit_rejects_empty_hmac_key(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        AuditLog(path=tmp_path / "empty.jsonl", hmac_key=b"")
    with pytest.raises(ValueError):
        AuditLog(path=tmp_path / "empty.jsonl", hmac_key="")
