"""Deterministic regression tests for AgentFirewall v1.0.0 Final Security Closure Milestone.

Covers:
1. Terminal CANCELLED semantics in GovernedTaskOrchestrator.run_plan() across concurrent cancellation
   during evaluation, ASK callback, exception, policy-only, and execution paths.
2. /v1/containment authentication contract (admin token required, explicit operator_token fails
   closed on null/empty/whitespace/invalid values, omitted operator_token preserves admin contract,
   and auth failures are audited without leaking secrets).
3. Consistent task persistence locking across configure_task(), record_intel_assessment(),
   persist_task(), cancel_task(), and HTTP /v1/tasks submit+resume flow.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.labels import Verdict
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from firewall.tasks import GovernedTaskOrchestrator, PlannedStep
from proxy.server import create_security_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LoopbackUvicorn:
    def __init__(self, app):
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self):
        self._thread.start()
        deadline = time.time() + 5.0
        while not self._server.started:
            if time.time() > deadline:
                raise RuntimeError("Uvicorn server timeout")
            time.sleep(0.02)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._server.should_exit = True
        self._thread.join(timeout=3.0)


def _cancel_from_other_thread(orch: GovernedTaskOrchestrator, task_id: str) -> None:
    """Cancel task synchronously from a worker thread to prove no lock re-entrancy/deadlock."""
    done = threading.Event()
    err: list[BaseException] = []

    def _do_cancel() -> None:
        try:
            orch.cancel_task(task_id, reason="concurrent_test_cancel")
        except BaseException as exc:  # pragma: no cover
            err.append(exc)
        finally:
            done.set()

    t = threading.Thread(target=_do_cancel, daemon=True)
    t.start()
    assert done.wait(timeout=3.0), "cancel_task deadlocked (lock held during callback?)"
    t.join(timeout=1.0)
    assert not err, err[0]


def _reload_task_status(db_path: Path, task_id: str) -> dict:
    reloaded = GovernedTaskOrchestrator(db_path=db_path)
    try:
        task = reloaded.get_task(task_id)
        assert task is not None
        return {
            "status": task.status,
            "cancelled": task.cancelled,
            "pending_approval_nonce": task.pending_approval_nonce,
            "outcomes": [s.outcome for s in task.steps],
        }
    finally:
        reloaded.close()


def _make_orch_and_task(tmp_path: Path, name: str):
    db_path = tmp_path / f"{name}.db"
    orch = GovernedTaskOrchestrator(db_path=db_path)
    task = orch.create_task(
        title=f"Closure {name}",
        principal_id="runtime-default",
        allowed_tools=["read_note", "send_email"],
    )
    step = PlannedStep(step_id="s1", server_id="srv", tool_name="send_email", args={"to": "a@b.c"}, risk_tier="external")
    return db_path, orch, task, step


def test_cancel_during_evaluate_returning_ask_skips_on_ask_and_stays_cancelled(tmp_path: Path) -> None:
    db_path, orch, task, step = _make_orch_and_task(tmp_path, "eval_ask")
    on_ask_called = False

    def _eval(t_obj, st):
        _cancel_from_other_thread(orch, t_obj.task_id)
        return Verdict.ASK, "ask_rule", "needs approval"

    def _on_ask(t_obj, st):
        nonlocal on_ask_called
        on_ask_called = True
        return "should-not-be-issued"

    try:
        res = orch.run_plan(task.task_id, [step], evaluate_fn=_eval, execute_fn=lambda st: "ok", on_ask_fn=_on_ask)
        assert not on_ask_called
        assert res.status == "CANCELLED"
        assert res.cancelled is True
        assert res.pending_approval_nonce is None
    finally:
        orch.close()

    snap = _reload_task_status(db_path, task.task_id)
    assert snap["status"] == "CANCELLED"
    assert snap["cancelled"] is True
    assert snap["pending_approval_nonce"] is None


def test_cancel_during_on_ask_callback_stays_cancelled_without_nonce(tmp_path: Path) -> None:
    db_path, orch, task, step = _make_orch_and_task(tmp_path, "on_ask")

    def _eval(t_obj, st):
        return Verdict.ASK, "ask_rule", "needs approval"

    def _on_ask(t_obj, st):
        _cancel_from_other_thread(orch, t_obj.task_id)
        return "stale-nonce-123"

    try:
        res = orch.run_plan(task.task_id, [step], evaluate_fn=_eval, execute_fn=lambda st: "ok", on_ask_fn=_on_ask)
        assert res.status == "CANCELLED"
        assert res.cancelled is True
        assert res.pending_approval_nonce is None
    finally:
        orch.close()

    snap = _reload_task_status(db_path, task.task_id)
    assert snap["status"] == "CANCELLED"
    assert snap["pending_approval_nonce"] is None


def test_cancel_during_evaluate_returning_block_stays_cancelled(tmp_path: Path) -> None:
    db_path, orch, task, step = _make_orch_and_task(tmp_path, "eval_block")

    def _eval(t_obj, st):
        _cancel_from_other_thread(orch, t_obj.task_id)
        return Verdict.BLOCK, "deny_rule", "denied"

    try:
        res = orch.run_plan(task.task_id, [step], evaluate_fn=_eval, execute_fn=lambda st: "ok")
        assert res.status == "CANCELLED"
        assert res.cancelled is True
    finally:
        orch.close()

    assert _reload_task_status(db_path, task.task_id)["status"] == "CANCELLED"


def test_cancel_during_evaluate_exception_stays_cancelled(tmp_path: Path) -> None:
    db_path, orch, task, step = _make_orch_and_task(tmp_path, "eval_exc")

    def _eval(t_obj, st):
        _cancel_from_other_thread(orch, t_obj.task_id)
        raise RuntimeError("boom in evaluator")

    try:
        res = orch.run_plan(task.task_id, [step], evaluate_fn=_eval, execute_fn=lambda st: "ok")
        assert res.status == "CANCELLED"
        assert res.cancelled is True
    finally:
        orch.close()

    assert _reload_task_status(db_path, task.task_id)["status"] == "CANCELLED"


def test_cancel_during_execute_failure_preserves_cancelled_and_records_evidence(tmp_path: Path) -> None:
    db_path, orch, task, step = _make_orch_and_task(tmp_path, "exec_fail")

    def _exec(st):
        _cancel_from_other_thread(orch, task.task_id)
        raise RuntimeError("upstream failed")

    try:
        res = orch.run_plan(
            task.task_id,
            [step],
            evaluate_fn=lambda t_obj, st: (Verdict.ALLOW, "allow_rule", "ok"),
            execute_fn=_exec,
            max_retries=0,
        )
        assert res.status == "CANCELLED"
        assert res.cancelled is True
        assert any(s.outcome == "execution_failed" for s in res.steps)
    finally:
        orch.close()

    snap = _reload_task_status(db_path, task.task_id)
    assert snap["status"] == "CANCELLED"
    assert "execution_failed" in snap["outcomes"]


def test_cancel_during_execute_success_and_policy_only_stays_cancelled(tmp_path: Path) -> None:
    db_path, orch, task, step = _make_orch_and_task(tmp_path, "exec_ok")

    def _exec(st):
        _cancel_from_other_thread(orch, task.task_id)
        return {"preview": "done", "output_safe": True}

    try:
        res = orch.run_plan(
            task.task_id,
            [step],
            evaluate_fn=lambda t_obj, st: (Verdict.ALLOW, "allow_rule", "ok"),
            execute_fn=_exec,
        )
        assert res.status == "CANCELLED"
        assert res.cancelled is True
        assert any(s.outcome == "executed" for s in res.steps)

        task2 = orch.create_task(
            title="Policy only cancel",
            principal_id="runtime-default",
            allowed_tools=["send_email"],
        )

        def _eval_po(t_obj, st):
            _cancel_from_other_thread(orch, t_obj.task_id)
            return Verdict.ALLOW, "allow_rule", "ok"

        res2 = orch.run_plan(
            task2.task_id,
            [step],
            evaluate_fn=_eval_po,
            execute_fn=lambda st: "unused",
            policy_only=True,
        )
        assert res2.status == "CANCELLED"
        assert res2.cancelled is True
    finally:
        orch.close()

    assert _reload_task_status(db_path, task.task_id)["status"] == "CANCELLED"
    assert _reload_task_status(db_path, task2.task_id)["status"] == "CANCELLED"


def test_concurrent_task_persistence_helpers_no_deadlock_or_corruption(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_tasks.db"
    orch = GovernedTaskOrchestrator(db_path=db_path)
    task = orch.create_task(
        title="Concurrent persist",
        principal_id="runtime-default",
        allowed_tools=["read_note"],
    )

    def _worker(i: int) -> None:
        orch.configure_task(task, session_id=f"sess-{i % 3}", require_intel_before_exec=(i % 2 == 0))
        orch.record_intel_assessment(task, {"step_id": "s1", "status": "ASSESSED", "seq": i})
        orch.persist_task(task)
        if i == 15:
            orch.cancel_task(task.task_id, reason="concurrent_cancel")

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_worker, i) for i in range(40)]
            for f in futs:
                f.result(timeout=5.0)
        assert task.status == "CANCELLED"
        assert task.cancelled is True
        assert len(task.intel_assessments) == 40
    finally:
        orch.close()

    reloaded = GovernedTaskOrchestrator(db_path=db_path)
    try:
        rt = reloaded.get_task(task.task_id)
        assert rt is not None
        assert rt.status == "CANCELLED"
        assert len(rt.intel_assessments) == 40
    finally:
        reloaded.close()


def _make_closure_app(tmp_path: Path):
    policy = Policy.from_yaml("policies/default.yaml")
    reg = MCPToolRegistry()
    reg.register(
        server_id="mail",
        tool_name="read_email",
        input_schema={"type": "object", "properties": {"id": {"type": "string"}}},
        risk_tier="read_only",
        output_label="untrusted",
    )
    reg.register(
        server_id="mail",
        tool_name="write_file",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path"],
        },
        risk_tier="local_write",
        sensitive_args=["path"],
        output_label="untrusted",
    )
    reg.register(
        server_id="mail",
        tool_name="send_email",
        input_schema={
            "type": "object",
            "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to"],
        },
        risk_tier="external",
        sensitive_args=["to"],
    )
    audit = AuditLog(hmac_key="closure-hmac-key-0123456789")
    tok_r = "closure-runtime-token-01234"
    tok_a = "closure-admin-token-9876543"
    app = create_security_app(
        policy=policy,
        registry=reg,
        auth_token=tok_r,
        admin_token=tok_a,
        audit=audit,
        production_mode=True,
        mcp_executors={"mail": lambda name, args: {"preview": f"exec:{name}", "output_safe": True}},
        task_db_path=str(tmp_path / "tasks.db"),
    )
    return app, audit, tok_r, tok_a


def test_containment_auth_contract_and_secret_free_audit(tmp_path: Path) -> None:
    app, audit, tok_r, tok_a = _make_closure_app(tmp_path)
    bogus_bearer = "bogus-bearer-secret-999"
    bogus_op_tok = "bogus-operator-secret-xyz-12345"

    with _LoopbackUvicorn(app) as srv:
        base = srv.base_url
        ha = {"Authorization": f"Bearer {tok_a}"}
        hr = {"Authorization": f"Bearer {tok_r}"}

        # 1. Missing bearer token -> 401 + audited
        r_missing = requests.post(
            f"{base}/v1/containment",
            json={"action_type": "suspend_session", "target": "s1", "reason": "test"},
            timeout=2.0,
        )
        assert r_missing.status_code == 401

        # 2. Invalid bearer token -> 401 + audited (no secret leaked)
        r_bad_tok = requests.post(
            f"{base}/v1/containment",
            headers={"Authorization": f"Bearer {bogus_bearer}"},
            json={"action_type": "suspend_session", "target": "s1", "reason": "test"},
            timeout=2.0,
        )
        assert r_bad_tok.status_code == 401

        # 3. Runtime (non-admin) bearer token -> 403 + audited
        r_rt = requests.post(
            f"{base}/v1/containment",
            headers=hr,
            json={"action_type": "suspend_session", "target": "s1", "reason": "test"},
            timeout=2.0,
        )
        assert r_rt.status_code == 403

        # 4. Non-dict JSON body -> 400
        r_list = requests.post(f"{base}/v1/containment", headers=ha, json=[], timeout=2.0)
        assert r_list.status_code == 400

        # 5. Explicit null / empty / whitespace operator_token -> 401 fail-closed (no silent fallback)
        for bad_val in (None, "", "   "):
            r_op_empty = requests.post(
                f"{base}/v1/containment",
                headers=ha,
                json={"action_type": "suspend_session", "target": "s1", "reason": "test", "operator_token": bad_val},
                timeout=2.0,
            )
            assert r_op_empty.status_code == 401, f"expected 401 for operator_token={bad_val!r}, got {r_op_empty.status_code}"
            assert r_op_empty.json().get("code") == "E_OPERATOR_TOKEN_REQUIRED"

        # 6. Invalid/expired operator_token -> 401 fail-closed + audited without token leak
        r_op_bad = requests.post(
            f"{base}/v1/containment",
            headers=ha,
            json={"action_type": "suspend_session", "target": "s1", "reason": "test", "operator_token": bogus_op_tok},
            timeout=2.0,
        )
        assert r_op_bad.status_code == 401
        assert r_op_bad.json().get("code") == "E_OPERATOR_SESSION_EXPIRED"

        # 7. Omitted operator_token preserves existing admin-token contract -> 201, authorized_by="admin"
        r_admin_ok = requests.post(
            f"{base}/v1/containment",
            headers=ha,
            json={"action_type": "suspend_session", "target": "s-admin", "reason": "admin direct"},
            timeout=2.0,
        )
        assert r_admin_ok.status_code == 201
        assert r_admin_ok.json().get("authorized_by") == "admin"

        # 8. Valid operator session token -> 201, authorized_by=<operator_id>
        r_login = requests.post(
            f"{base}/v1/operators/login",
            headers=ha,
            json={"operator_id": "sec-op-01", "ttl_seconds": 300},
            timeout=2.0,
        )
        assert r_login.status_code == 201
        op_tok = r_login.json()["operator_token"]
        r_op_ok = requests.post(
            f"{base}/v1/containment",
            headers=ha,
            json={"action_type": "suspend_session", "target": "s-op", "reason": "op verified", "operator_token": op_tok},
            timeout=2.0,
        )
        assert r_op_ok.status_code == 201
        assert r_op_ok.json().get("authorized_by") == "sec-op-01"

    rule_ids = [e["rule_id"] for e in audit.entries]
    assert "containment_auth_unauthorized" in rule_ids
    assert "containment_auth_forbidden" in rule_ids
    assert "containment_operator_token_missing" in rule_ids
    assert "containment_operator_session_invalid" in rule_ids

    serialized = json.dumps(audit.entries)
    assert bogus_bearer not in serialized
    assert bogus_op_tok not in serialized
    assert tok_a not in serialized
    assert tok_r not in serialized
    assert op_tok not in serialized


def test_http_task_submit_and_resume_locked_persistence_end_to_end(tmp_path: Path) -> None:
    app, _audit, tok_r, tok_a = _make_closure_app(tmp_path)
    with _LoopbackUvicorn(app) as srv:
        hr = {"Authorization": f"Bearer {tok_r}"}
        ha = {"Authorization": f"Bearer {tok_a}"}
        r_sub = requests.post(
            f"{srv.base_url}/v1/tasks",
            headers=hr,
            json={
                "title": "Closure submit+resume",
                "allowed_tools": ["read_email", "write_file"],
                "steps": [
                    {"step_id": "s1", "server_id": "mail", "tool_name": "read_email", "args": {"id": "1"}, "risk_tier": "read_only"},
                    {"step_id": "s2", "server_id": "mail", "tool_name": "write_file", "args": {"path": "notes.txt", "content": "hi"}, "risk_tier": "local_write"},
                ],
            },
            timeout=5.0,
        )
        assert r_sub.status_code == 201, r_sub.text
        data = r_sub.json()
        assert data["status"] == "WAITING_APPROVAL", data
        assert data["pending_approval_nonce"]
        assert data["session_id"]
        assert len(data["intel_assessments"]) >= 2

        r_login = requests.post(
            f"{srv.base_url}/v1/operators/login",
            headers=ha,
            json={"operator_id": "sec-op-02", "ttl_seconds": 300},
            timeout=5.0,
        )
        assert r_login.status_code == 201, r_login.text
        op_tok = r_login.json()["operator_token"]

        r_app = requests.post(
            f"{srv.base_url}/v1/approvals/{data['pending_approval_nonce']}/approve",
            headers=ha,
            json={"operator_token": op_tok},
            timeout=5.0,
        )
        assert r_app.status_code == 200, r_app.text

        r_res = requests.post(
            f"{srv.base_url}/v1/tasks/{data['task_id']}/resume",
            headers=hr,
            json={"approval_nonce": data["pending_approval_nonce"]},
            timeout=5.0,
        )
        assert r_res.status_code == 200, r_res.text
        res_data = r_res.json()
        assert res_data["status"] == "COMPLETED", res_data
        assert len(res_data["intel_assessments"]) >= 3

    reloaded = GovernedTaskOrchestrator(db_path=tmp_path / "tasks.db")
    try:
        rt = reloaded.get_task(data["task_id"])
        assert rt is not None
        assert rt.status == "COMPLETED"
        assert rt.session_id == data["session_id"]
    finally:
        reloaded.close()
