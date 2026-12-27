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


def _sample_decision(call_id: str, verdict: Verdict = Verdict.ALLOW) -> Decision:
    return Decision(
        verdict=verdict,
        reason=f"step {call_id}",
        rule_id="test_rule",
        tainted_by=[],
        call=ToolCall(call_id=call_id, name="read_file", args={"path": "README.md"}),
    )


def test_sqlite_audit_chain_resumes_across_restarts(tmp_path: Path) -> None:
    from firewall.storage import SQLiteAuditStore

    db_path = tmp_path / "audit_restart.db"
    hmac_key = b"restart-test-hmac-key-32bytes!!!"

    # Empty DB initializes cleanly at seq=0 and first write gets seq=1.
    store1 = SQLiteAuditStore(db_path)
    audit1 = AuditLog(store=store1, hmac_key=hmac_key)
    audit1.record(_sample_decision("c1", Verdict.ALLOW), server_id="antigravity-fs")
    audit1.record(_sample_decision("c2", Verdict.BLOCK), server_id="antigravity-fs")
    assert [e["seq"] for e in audit1.entries] == [1, 2]
    ok1, msg1 = store1.verify_integrity(hmac_key=hmac_key)
    assert ok1 is True, msg1
    store1.close()

    # Simulated restart #1: second AuditLog resumes seamlessly at seq=3.
    store2 = SQLiteAuditStore(db_path)
    audit2 = AuditLog(store=store2, hmac_key=hmac_key)
    audit2.record(_sample_decision("c3", Verdict.ASK), server_id="antigravity-fs")
    assert audit2.entries[0]["seq"] == 3
    ok2, msg2 = store2.verify_integrity(hmac_key=hmac_key)
    assert ok2 is True, msg2
    store2.close()

    # Simulated restart #2: third AuditLog resumes seamlessly at seq=4.
    store3 = SQLiteAuditStore(db_path)
    audit3 = AuditLog(store=store3, hmac_key=hmac_key)
    audit3.record(_sample_decision("c4", Verdict.ALLOW), server_id="antigravity-fs")
    assert audit3.entries[0]["seq"] == 4
    ok3, msg3 = store3.verify_integrity(hmac_key=hmac_key)
    assert ok3 is True, msg3
    assert len(store3.list_events()) == 4
    store3.close()


def test_sqlite_audit_recovery_rejects_tamper_gaps_reorder_and_bad_hmac(tmp_path: Path) -> None:
    import sqlite3
    from firewall.storage import SQLiteAuditStore

    hmac_key = b"tamper-test-hmac-key-32bytes!!!!"
    wrong_key = b"wrong-test-hmac-key-32bytes!!!!!"

    def _seed(db_path: Path) -> None:
        s = SQLiteAuditStore(db_path)
        a = AuditLog(store=s, hmac_key=hmac_key)
        a.record(_sample_decision("c1"))
        a.record(_sample_decision("c2"))
        a.record(_sample_decision("c3"))
        s.close()

    # 1. Wrong HMAC key rejected on recovery.
    db_key = tmp_path / "bad_key.db"
    _seed(db_key)
    s_key = SQLiteAuditStore(db_key)
    with pytest.raises(ValueError, match="integrity failure"):
        AuditLog(store=s_key, hmac_key=wrong_key)
    s_key.close()

    # 2. Tampered indexed column rejected on recovery.
    db_col = tmp_path / "tamper_col.db"
    _seed(db_col)
    conn = sqlite3.connect(db_col)
    conn.execute("UPDATE audit_events SET verdict='BLOCK' WHERE seq=2")
    conn.commit()
    conn.close()
    s_col = SQLiteAuditStore(db_col)
    assert s_col.verify_integrity(hmac_key=hmac_key)[0] is False
    with pytest.raises(ValueError, match="integrity failure"):
        AuditLog(store=s_col, hmac_key=hmac_key)
    s_col.close()

    # 3. Missing middle entry (sequence gap) rejected on recovery.
    db_gap = tmp_path / "gap.db"
    _seed(db_gap)
    conn = sqlite3.connect(db_gap)
    conn.execute("DELETE FROM audit_events WHERE seq=2")
    conn.commit()
    conn.close()
    s_gap = SQLiteAuditStore(db_gap)
    assert s_gap.verify_integrity(hmac_key=hmac_key)[0] is False
    with pytest.raises(ValueError, match="integrity failure"):
        AuditLog(store=s_gap, hmac_key=hmac_key)
    s_gap.close()

    # 4. Reordered rows rejected on recovery.
    db_ord = tmp_path / "reordered.db"
    _seed(db_ord)
    conn = sqlite3.connect(db_ord)
    rows = conn.execute("SELECT * FROM audit_events ORDER BY seq DESC").fetchall()
    conn.execute("DELETE FROM audit_events")
    conn.executemany(
        "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.close()
    s_ord = SQLiteAuditStore(db_ord)
    assert s_ord.verify_integrity(hmac_key=hmac_key)[0] is False
    with pytest.raises(ValueError, match="integrity failure"):
        AuditLog(store=s_ord, hmac_key=hmac_key)
    s_ord.close()

    # 5. Tampered payload_json rejected on recovery.
    db_pay = tmp_path / "tamper_payload.db"
    _seed(db_pay)
    conn = sqlite3.connect(db_pay)
    raw = conn.execute("SELECT payload_json FROM audit_events WHERE seq=1").fetchone()[0]
    obj = json.loads(raw)
    obj["reason"] = "forged"
    conn.execute("UPDATE audit_events SET payload_json=? WHERE seq=1", (json.dumps(obj, ensure_ascii=True),))
    conn.commit()
    conn.close()
    s_pay = SQLiteAuditStore(db_pay)
    assert s_pay.verify_integrity(hmac_key=hmac_key)[0] is False
    with pytest.raises(ValueError, match="integrity failure"):
        AuditLog(store=s_pay, hmac_key=hmac_key)
    s_pay.close()


def test_audit_persistence_failure_does_not_advance_chain_state() -> None:
    class _FlakyStore:
        def __init__(self) -> None:
            self.fail_next = True
            self.rows: list[dict] = []

        def chain_tip(self, hmac_key=None):
            return 0, "0" * 64

        def append_entry(self, entry, *, line_hash: str) -> None:
            if self.fail_next:
                self.fail_next = False
                raise RuntimeError("simulated disk full")
            self.rows.append(entry)

    store = _FlakyStore()
    audit = AuditLog(store=store, hmac_key=b"flaky-test-hmac-key-32bytes!!!!!")

    with pytest.raises(RuntimeError, match="simulated disk full"):
        audit.record(_sample_decision("fail_1"))

    # In-memory state must NOT advance when persistence fails.
    assert audit._seq == 0
    assert audit._prev_hash == "0" * 64
    assert audit.entries == []

    # Subsequent write succeeds with seq=1 and genesis prev_hash (no gap).
    audit.record(_sample_decision("ok_1"))
    assert len(audit.entries) == 1
    assert audit.entries[0]["seq"] == 1
    assert audit.entries[0]["prev_hash"] == "0" * 64


def test_sqlite_concurrent_stale_writer_rejected(tmp_path: Path) -> None:
    from firewall.storage import SQLiteAuditStore

    db_path = tmp_path / "concurrent.db"
    hmac_key = b"concur-test-hmac-key-32bytes!!!!"

    s1 = SQLiteAuditStore(db_path)
    s2 = SQLiteAuditStore(db_path)
    a1 = AuditLog(store=s1, hmac_key=hmac_key)
    a2 = AuditLog(store=s2, hmac_key=hmac_key)

    a1.record(_sample_decision("writer1_seq1"))
    # a2 still believes tip is seq=0; attempting to append seq=1 must fail closed.
    with pytest.raises(ValueError, match="Audit chain conflict"):
        a2.record(_sample_decision("writer2_stale_seq1"))

    # Existing DB chain remains strictly valid with only writer1's entry.
    ok, msg = s1.verify_integrity(hmac_key=hmac_key)
    assert ok is True, msg
    assert len(s1.list_events()) == 1
    # a2's failed write did not advance its in-memory seq/prev_hash either.
    assert a2._seq == 0
    assert a2.entries == []
    s1.close()
    s2.close()


def test_legacy_multi_chain_migration_preserves_evidence_and_starts_fresh_chain(tmp_path: Path) -> None:
    from firewall.storage import SQLiteAuditStore

    db_path = tmp_path / "legacy_14.db"
    hmac_key = b"legacy-mig-hmac-key-32bytes!!!!!"
    # Note: seed directly using raw INSERT so append_entry's new chain guard doesn't block reproducing legacy state.
    import hashlib
    import sqlite3

    store = SQLiteAuditStore(db_path)
    store.close()
    conn = sqlite3.connect(db_path)
    original_events: list[dict] = []
    for seg_specs in (
        [("antigravity-fs", Verdict.ALLOW)] * 2,
        [("antigravity", Verdict.BLOCK)] * 2,
        [("antigravity-fs" if i % 2 == 0 else "antigravity", Verdict.ALLOW if i % 2 == 0 else Verdict.ASK) for i in range(10)],
    ):
        a = AuditLog(hmac_key=hmac_key)
        for idx, (srv_id, verdict) in enumerate(seg_specs):
            a.record(_sample_decision(f"{srv_id}_{idx}", verdict), server_id=srv_id)
            e = a.entries[-1]
            payload_json = json.dumps(e, ensure_ascii=True)
            lh = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO audit_events (seq, timestamp, verdict, tool, server_id, rule_id, "
                "policy_version, policy_sha256, integrity, prev_hash, line_hash, hmac, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    e["seq"], e["timestamp"], e["verdict"], e["tool"], e.get("server_id"),
                    e["rule_id"], e.get("policy_version"), e.get("policy_sha256"),
                    e["integrity"], e["prev_hash"], lh, e["hmac"], payload_json,
                ),
            )
            original_events.append(e)
    conn.commit()
    conn.close()

    # 1. Normal engine startup MUST fail closed on unmigrated legacy DB.
    s = SQLiteAuditStore(db_path)
    ok_before, msg_before = s.verify_integrity(hmac_key=hmac_key)
    assert ok_before is False and "Sequence gap/mismatch" in msg_before
    with pytest.raises(ValueError, match="integrity failure"):
        AuditLog(store=s, hmac_key=hmac_key)

    # 2. Read-only detection accurately identifies 3 independent chains (14 rows).
    det = s.detect_legacy_multi_chain(hmac_key=hmac_key)
    assert det["is_legacy_multi_chain"] is True
    assert det["segment_count"] == 3
    assert det["source_row_count"] == 14
    assert det["hmac_verified_segments"] == 3
    assert [seg["row_count"] for seg in det["segments"]] == [2, 2, 10]

    # 3. Execute atomic migration.
    res = s.migrate_legacy_multi_chain(hmac_key=hmac_key, operator="operator-01")
    assert res["migrated"] is True
    assert res["status"] == "COMPLETED"
    assert res["legacy_row_count"] == 14
    assert res["segment_count"] == 3
    assert res["archive_verified"] is False

    # 4. Every historical event, timestamp, hash, and HMAC is preserved verbatim.
    archived = s.list_legacy_events(limit=50)
    assert len(archived) == 14
    assert all(item["archive_verified"] is False for item in archived)
    assert [item["event"] for item in archived] == original_events
    assert [item["legacy_segment"] for item in archived] == ([1] * 2 + [2] * 2 + [3] * 10)
    assert s.verify_legacy_archive(hmac_key=hmac_key)[0] is True

    # 5. Migration provenance recorded.
    migs = s.list_migrations()
    assert len(migs) == 1
    assert migs[0]["migration_id"] == res["migration_id"]
    assert migs[0]["archive_sha256"] == res["archive_sha256"]
    assert migs[0]["operator"] == "operator-01"

    # 6. Repeated migration is idempotent.
    res_again = s.migrate_legacy_multi_chain(hmac_key=hmac_key, operator="operator-01")
    assert res_again["migrated"] is False
    assert res_again["status"] == "already_migrated"
    assert res_again["migration_id"] == res["migration_id"]

    # 7. Fresh verified continuous chain starts at seq=1 and persists across restart.
    audit_new = AuditLog(store=s, hmac_key=hmac_key)
    audit_new.record(_sample_decision("fresh_1", Verdict.ALLOW), server_id="antigravity-fs")
    audit_new.record(_sample_decision("fresh_2", Verdict.BLOCK), server_id="antigravity-fs")
    assert [e["seq"] for e in audit_new.entries] == [1, 2]
    ok_new, msg_new = s.verify_integrity(hmac_key=hmac_key)
    assert ok_new is True, msg_new
    s.close()

    # Reopen after simulated restart: chain resumes at seq=3 and idempotency still holds.
    s_re = SQLiteAuditStore(db_path)
    audit_re = AuditLog(store=s_re, hmac_key=hmac_key)
    audit_re.record(_sample_decision("fresh_3", Verdict.ALLOW), server_id="antigravity-fs")
    assert audit_re.entries[0]["seq"] == 3
    assert s_re.verify_integrity(hmac_key=hmac_key)[0] is True
    assert s_re.migrate_legacy_multi_chain(hmac_key=hmac_key)["status"] == "already_migrated"
    assert s_re.verify_legacy_archive(hmac_key=hmac_key)[0] is True
    s_re.close()


def test_legacy_migration_rejects_tamper_bad_hmac_and_rolls_back(tmp_path: Path) -> None:
    import hashlib
    import sqlite3
    from firewall.storage import SQLiteAuditStore

    hmac_key = b"legacy-bad-hmac-key-32bytes!!!!!"
    wrong_key = b"legacy-wrong-hmac-key-32bytes!!!"

    def _build_legacy(db_path: Path) -> None:
        st = SQLiteAuditStore(db_path)
        st.close()
        conn = sqlite3.connect(db_path)
        for seg_idx in range(2):
            a = AuditLog(hmac_key=hmac_key)
            for j in range(2):
                a.record(_sample_decision(f"s{seg_idx}_{j}"), server_id="antigravity-fs")
                e = a.entries[-1]
                pj = json.dumps(e, ensure_ascii=True)
                lh = hashlib.sha256(pj.encode("utf-8")).hexdigest()
                conn.execute(
                    "INSERT INTO audit_events (seq, timestamp, verdict, tool, server_id, rule_id, "
                    "policy_version, policy_sha256, integrity, prev_hash, line_hash, hmac, payload_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        e["seq"], e["timestamp"], e["verdict"], e["tool"], e.get("server_id"),
                        e["rule_id"], e.get("policy_version"), e.get("policy_sha256"),
                        e["integrity"], e["prev_hash"], lh, e["hmac"], pj,
                    ),
                )
        conn.commit()
        conn.close()

    # 1. Wrong HMAC key refused, zero rows moved.
    db1 = tmp_path / "wrong_key.db"
    _build_legacy(db1)
    s1 = SQLiteAuditStore(db1)
    with pytest.raises(ValueError, match="Legacy migration refused"):
        s1.migrate_legacy_multi_chain(hmac_key=wrong_key)
    assert len(s1.list_events()) == 4
    assert len(s1.list_legacy_events()) == 0
    assert len(s1.list_migrations()) == 0
    s1.close()

    # 2. Tampered row inside a legacy segment refused, zero rows moved.
    db2 = tmp_path / "tampered.db"
    _build_legacy(db2)
    conn = sqlite3.connect(db2)
    conn.execute("UPDATE audit_events SET verdict='BLOCK' WHERE rowid=2")
    conn.commit()
    conn.close()
    s2 = SQLiteAuditStore(db2)
    det2 = s2.detect_legacy_multi_chain(hmac_key=hmac_key)
    assert det2["is_legacy_multi_chain"] is False
    assert det2["tampered"] is True
    with pytest.raises(ValueError, match="Legacy migration refused"):
        s2.migrate_legacy_multi_chain(hmac_key=hmac_key)
    assert len(s2.list_events()) == 4
    assert len(s2.list_legacy_events()) == 0
    s2.close()

    # 3. Interrupted migration (failure right before DELETE/COMMIT) rolls back cleanly.
    db3 = tmp_path / "interrupted.db"
    _build_legacy(db3)
    s3 = SQLiteAuditStore(db3)

    def _boom(_rows):
        raise RuntimeError("simulated power loss")

    s3._compute_archive_sha256 = _boom  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="simulated power loss"):
        s3.migrate_legacy_multi_chain(hmac_key=hmac_key)
    # Restore and verify ZERO data loss and clean retry succeeds.
    s3._compute_archive_sha256 = SQLiteAuditStore._compute_archive_sha256  # type: ignore[method-assign]
    assert len(s3.list_events()) == 4
    assert len(s3.list_legacy_events()) == 0
    assert len(s3.list_migrations()) == 0
    res3 = s3.migrate_legacy_multi_chain(hmac_key=hmac_key)
    assert res3["migrated"] is True and res3["legacy_row_count"] == 4
    s3.close()

    # 4. Post-migration tampered legacy archive is detected on verify & repeat migrate.
    conn = sqlite3.connect(db3)
    conn.execute("UPDATE audit_events_legacy SET verdict='BLOCK' WHERE legacy_rowid=1")
    conn.commit()
    conn.close()
    s4 = SQLiteAuditStore(db3)
    assert s4.verify_legacy_archive()[0] is False
    with pytest.raises(ValueError, match="Legacy archive digest mismatch"):
        s4.migrate_legacy_multi_chain(hmac_key=hmac_key)
    s4.close()


def test_legacy_migration_concurrent_attempts(tmp_path: Path) -> None:
    import hashlib
    import sqlite3
    import threading
    from firewall.storage import SQLiteAuditStore

    db_path = tmp_path / "concurrent_mig.db"
    hmac_key = b"legacy-conc-hmac-key-32bytes!!!!"
    st = SQLiteAuditStore(db_path)
    st.close()
    conn = sqlite3.connect(db_path)
    for seg_idx in range(2):
        a = AuditLog(hmac_key=hmac_key)
        for j in range(2):
            a.record(_sample_decision(f"c{seg_idx}_{j}"), server_id="antigravity-fs")
            e = a.entries[-1]
            pj = json.dumps(e, ensure_ascii=True)
            lh = hashlib.sha256(pj.encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO audit_events (seq, timestamp, verdict, tool, server_id, rule_id, "
                "policy_version, policy_sha256, integrity, prev_hash, line_hash, hmac, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    e["seq"], e["timestamp"], e["verdict"], e["tool"], e.get("server_id"),
                    e["rule_id"], e.get("policy_version"), e.get("policy_sha256"),
                    e["integrity"], e["prev_hash"], lh, e["hmac"], pj,
                ),
            )
    conn.commit()
    conn.close()

    results: list[dict] = []
    errors: list[Exception] = []

    def _run_mig() -> None:
        s = SQLiteAuditStore(db_path)
        try:
            results.append(s.migrate_legacy_multi_chain(hmac_key=hmac_key, operator="op-conc"))
        except Exception as exc:
            errors.append(exc)
        finally:
            s.close()

    t1 = threading.Thread(target=_run_mig)
    t2 = threading.Thread(target=_run_mig)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    # Exactly one migration performs the archive; the other either sees already_migrated
    # or hits SQLite's write lock cleanly — never duplicate archival or data loss.
    migrated = [r for r in results if r.get("migrated") is True]
    assert len(migrated) == 1
    assert all("locked" in str(e).lower() for e in errors)

    s_chk = SQLiteAuditStore(db_path)
    assert len(s_chk.list_events()) == 0
    assert len(s_chk.list_legacy_events()) == 4
    assert len(s_chk.list_migrations()) == 1
    assert s_chk.verify_legacy_archive(hmac_key=hmac_key)[0] is True
    s_chk.close()


def test_legacy_migration_f1_f2_f3_security_remediation(tmp_path: Path) -> None:
    import hashlib
    import sqlite3
    from firewall.storage import SQLiteAuditStore

    hmac_key = b"remed-hmac-key-32bytes!!!!!!!!!!"
    wrong_key = b"remed-wrong-key-32bytes!!!!!!!!!"

    def _build_legacy(db_path: Path) -> None:
        st = SQLiteAuditStore(db_path)
        st.close()
        conn = sqlite3.connect(db_path)
        for seg_idx in range(2):
            a = AuditLog(hmac_key=hmac_key)
            for j in range(2):
                a.record(_sample_decision(f"f{seg_idx}_{j}"), server_id="antigravity-fs")
                e = a.entries[-1]
                pj = json.dumps(e, ensure_ascii=True)
                lh = hashlib.sha256(pj.encode("utf-8")).hexdigest()
                conn.execute(
                    "INSERT INTO audit_events (seq, timestamp, verdict, tool, server_id, rule_id, "
                    "policy_version, policy_sha256, integrity, prev_hash, line_hash, hmac, payload_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        e["seq"], e["timestamp"], e["verdict"], e["tool"], e.get("server_id"),
                        e["rule_id"], e.get("policy_version"), e.get("policy_sha256"),
                        e["integrity"], e["prev_hash"], lh, e["hmac"], pj,
                    ),
                )
        conn.commit()
        conn.close()

    # F1-1 & F1-2: HMAC-tagged legacy DB with no key or wrong key MUST be refused;
    # detection must report verification_incomplete=True when key is missing.
    db1 = tmp_path / "f1_nokey.db"
    _build_legacy(db1)
    s1 = SQLiteAuditStore(db1)
    det_no_key = s1.detect_legacy_multi_chain(hmac_key=None)
    assert det_no_key["is_legacy_multi_chain"] is False
    assert det_no_key["verification_incomplete"] is True
    assert det_no_key["hmac_required"] is True
    with pytest.raises(ValueError, match="HMAC key required"):
        s1.migrate_legacy_multi_chain(hmac_key=None)
    with pytest.raises(ValueError, match="HMAC signature failure"):
        s1.migrate_legacy_multi_chain(hmac_key=wrong_key)
    assert len(s1.list_events()) == 4
    assert len(s1.list_legacy_events()) == 0

    # F1-3: Correct key migrates and authenticates archive with archive_hmac.
    res1 = s1.migrate_legacy_multi_chain(hmac_key=hmac_key, operator="operator-01")
    assert res1["migrated"] is True
    assert res1["archive_authenticated"] is True
    orig_hmac = s1._conn.execute("SELECT archive_hmac FROM audit_migrations").fetchone()[0]
    assert isinstance(orig_hmac, str) and len(orig_hmac) == 64

    # Repeated migration does not regenerate or replace archive_hmac.
    res1_repeat = s1.migrate_legacy_multi_chain(hmac_key=hmac_key, operator="operator-01")
    assert res1_repeat["migrated"] is False and res1_repeat["status"] == "already_migrated"
    after_hmac = s1._conn.execute("SELECT archive_hmac FROM audit_migrations").fetchone()[0]
    assert after_hmac == orig_hmac

    # Missing key cannot verify an authenticated archive.
    ok_missing, msg_missing = s1.verify_legacy_archive(hmac_key=None)
    assert ok_missing is False and "HMAC key required" in msg_missing
    assert s1.verify_legacy_archive(hmac_key=hmac_key)[0] is True
    s1.close()

    # F2: Orphan archive row / unknown migration_id (even with archive_verified=1) fails verification.
    db2 = tmp_path / "f2_orphan.db"
    db2.write_bytes(db1.read_bytes())
    conn = sqlite3.connect(db2)
    conn.execute(
        "INSERT INTO audit_events_legacy (migration_id, legacy_segment, legacy_rowid, seq, timestamp, "
        "verdict, tool, server_id, rule_id, policy_version, policy_sha256, integrity, prev_hash, "
        "line_hash, hmac, payload_json, archive_verified) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("rogue-mig", 99, 999, 1, "2026-01-01T00:00:00+00:00", "ALLOW", "fake", "fake", "fake", None, None, "hmac-sha256", "0" * 64, "a" * 64, "b" * 64, "{}", 1),
    )
    conn.commit()
    conn.close()
    s2 = SQLiteAuditStore(db2)
    ok_orp, msg_orp = s2.verify_legacy_archive(hmac_key=hmac_key)
    assert ok_orp is False and "unknown migration_id" in msg_orp
    s2.close()

    # F2: Incorrect source_row_count fails verification.
    db2b = tmp_path / "f2_count.db"
    db2b.write_bytes(db1.read_bytes())
    conn = sqlite3.connect(db2b)
    conn.execute("UPDATE audit_migrations SET source_row_count=99")
    conn.commit()
    conn.close()
    s2b = SQLiteAuditStore(db2b)
    ok_cnt, msg_cnt = s2b.verify_legacy_archive(hmac_key=hmac_key)
    assert ok_cnt is False and "row count mismatch" in msg_cnt
    s2b.close()

    # F3: Modifying archived row AND recomputing archive_sha256 still fails archive_hmac.
    db3 = tmp_path / "f3_rehash.db"
    db3.write_bytes(db1.read_bytes())
    conn = sqlite3.connect(db3)
    conn.execute("UPDATE audit_events_legacy SET verdict='FORGED' WHERE legacy_rowid=1")
    cols = [d[0] for d in conn.execute("SELECT * FROM audit_events_legacy LIMIT 0").description]
    rows = [dict(zip(cols, r)) for r in conn.execute("SELECT * FROM audit_events_legacy ORDER BY legacy_rowid ASC").fetchall()]
    new_digest = SQLiteAuditStore._compute_archive_sha256(rows)
    conn.execute("UPDATE audit_migrations SET archive_sha256=?", (new_digest,))
    conn.commit()
    conn.close()
    s3 = SQLiteAuditStore(db3)
    ok_reh, msg_reh = s3.verify_legacy_archive(hmac_key=hmac_key)
    assert ok_reh is False and "HMAC verification failed" in msg_reh
    s3.close()

    # F3: Modifying migration provenance (operator) still fails archive_hmac.
    db3b = tmp_path / "f3_prov.db"
    db3b.write_bytes(db1.read_bytes())
    conn = sqlite3.connect(db3b)
    conn.execute("UPDATE audit_migrations SET operator='attacker'")
    conn.commit()
    conn.close()
    s3b = SQLiteAuditStore(db3b)
    ok_prov, msg_prov = s3b.verify_legacy_archive(hmac_key=hmac_key)
    assert ok_prov is False and "HMAC verification failed" in msg_prov
    s3b.close()

    # Schema upgrade: pre-F3 audit_migrations table without archive_hmac upgrades non-destructively,
    # and an old unauthenticated migration fails closed when keyed verification is requested.
    db4 = tmp_path / "f3_upgrade.db"
    conn = sqlite3.connect(db4)
    conn.execute(
        "CREATE TABLE audit_migrations ("
        "migration_id TEXT PRIMARY KEY, migrated_at TEXT NOT NULL, reason TEXT NOT NULL, "
        "source_row_count INTEGER NOT NULL, segment_count INTEGER NOT NULL, segments_json TEXT NOT NULL, "
        "archive_sha256 TEXT NOT NULL, hmac_verified_segments INTEGER NOT NULL, "
        "new_chain_genesis_hash TEXT NOT NULL, status TEXT NOT NULL, operator TEXT NOT NULL)"
    )
    empty_sha = SQLiteAuditStore._compute_archive_sha256([])
    conn.execute(
        "INSERT INTO audit_migrations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("old-mig", "2026-01-01T00:00:00+00:00", "old", 0, 0, "[]", empty_sha, 0, "0" * 64, "COMPLETED", "op"),
    )
    conn.commit()
    conn.close()
    s4 = SQLiteAuditStore(db4)
    cols_after = {r["name"] for r in s4._conn.execute("PRAGMA table_info(audit_migrations)").fetchall()}
    assert "archive_hmac" in cols_after
    ok_old_auth, msg_old_auth = s4.verify_legacy_archive(hmac_key=hmac_key)
    assert ok_old_auth is False and "missing archive_hmac" in msg_old_auth
    s4.close()


def test_engine_startup_cli_fails_closed_on_unmigrated_legacy_db(tmp_path: Path) -> None:
    import hashlib
    import sqlite3
    import subprocess
    import sys
    from firewall.storage import SQLiteAuditStore

    db_path = tmp_path / "legacy_cli.db"
    hmac_key = "cli-legacy-hmac-key-32bytes!!!!!"
    st = SQLiteAuditStore(db_path)
    st.close()
    conn = sqlite3.connect(db_path)
    for seg_idx in range(2):
        a = AuditLog(hmac_key=hmac_key)
        a.record(_sample_decision(f"cli_{seg_idx}"), server_id="antigravity-fs")
        e = a.entries[-1]
        pj = json.dumps(e, ensure_ascii=True)
        lh = hashlib.sha256(pj.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO audit_events (seq, timestamp, verdict, tool, server_id, rule_id, "
            "policy_version, policy_sha256, integrity, prev_hash, line_hash, hmac, payload_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                e["seq"], e["timestamp"], e["verdict"], e["tool"], e.get("server_id"),
                e["rule_id"], e.get("policy_version"), e.get("policy_sha256"),
                e["integrity"], e["prev_hash"], lh, e["hmac"], pj,
            ),
        )
    conn.commit()
    conn.close()

    repo_root = Path(__file__).resolve().parents[1]
    policy_path = (repo_root / "policies" / "default.yaml").resolve()

    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = str((repo_root / "src").resolve())
    env["AGENTFIREWALL_TOKEN"] = "cli-runtime-token-123456"
    env["AUDIT_HMAC_KEY"] = hmac_key

    proc = subprocess.run(
        [
            sys.executable, "-m", "proxy.cli", "engine",
            "--home", str(tmp_path / "afw_home"),
            "--db", str(db_path),
            "--crl-db", str(tmp_path / "test_crl_engine.db"),
            "--policy", str(policy_path),
            "--port", "0",
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )

    assert proc.returncode != 0
    assert (
        "integrity failure" in proc.stderr.lower()
        or "sequence gap" in proc.stderr.lower()
    )