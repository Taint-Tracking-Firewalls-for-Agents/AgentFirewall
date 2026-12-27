"""P9: Persistent firewall-governed autonomous task orchestrator (never bypasses enforcement)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable
import uuid

from firewall.labels import Verdict
from firewall.tool_guard import ExecutionBudgetGuard

_RESERVED_ARG_KEYS = frozenset({
    "_proxy_credential",
    "_approval_nonce",
    "_task_id",
    "_device_approval_token",
    "_capability",
})


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def strip_reserved_args(args: dict[str, Any]) -> dict[str, Any]:
    """Remove AgentFirewall reserved keys before forwarding args to upstream tools."""
    return {k: v for k, v in args.items() if k not in _RESERVED_ARG_KEYS}


@dataclass(frozen=True)
class PlannedStep:
    step_id: str
    server_id: str
    tool_name: str
    args: dict[str, Any] = field(default_factory=dict)
    risk_tier: str = "read_only"

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "args": dict(self.args),
            "risk_tier": self.risk_tier,
        }


@dataclass
class TaskStepEvidence:
    step_id: str
    server_id: str
    tool_name: str
    verdict: str
    rule_id: str
    executed: bool
    outcome: str
    detail: str
    timestamp: str
    result_preview: str = ""
    output_safe: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "verdict": self.verdict,
            "rule_id": self.rule_id,
            "executed": self.executed,
            "outcome": self.outcome,
            "detail": self.detail,
            "timestamp": self.timestamp,
            "result_preview": self.result_preview,
            "output_safe": self.output_safe,
        }


@dataclass
class ManagedTask:
    task_id: str
    title: str
    principal_id: str
    session_id: str | None
    allowed_tools: frozenset[str]
    status: str  # QUEUED | PLANNING | RUNNING | WAITING_APPROVAL | COMPLETED | FAILED | CANCELLED | BLOCKED
    stage: str
    created_at: str
    updated_at: str
    goal: str = ""
    planned_steps: list[PlannedStep] = field(default_factory=list)
    next_step_index: int = 0
    pending_approval_nonce: str | None = None
    steps: list[TaskStepEvidence] = field(default_factory=list)
    intel_assessments: list[dict[str, Any]] = field(default_factory=list)
    require_intel_before_exec: bool = False
    cancelled: bool = False

    def to_dict(self) -> dict[str, Any]:
        last = self.steps[-1] if self.steps else None
        return {
            "task_id": self.task_id,
            "title": self.title,
            "goal": self.goal,
            "agent_id": self.principal_id,
            "session_id": self.session_id,
            "stage": self.stage,
            "status": self.status,
            "latest_action": last.detail if last else "queued",
            "latest_verdict": last.verdict if last else None,
            "outcome": last.outcome if last else None,
            "updated_at": self.updated_at,
            "next_step_index": self.next_step_index,
            "pending_approval_nonce": self.pending_approval_nonce,
            "total_planned_steps": len(self.planned_steps),
            "provenance_chain": [f"{s.tool_name}:{s.verdict}" for s in self.steps],
            "steps": [s.to_dict() for s in self.steps],
            "intel_assessments": list(self.intel_assessments),
            "require_intel_before_exec": self.require_intel_before_exec,
        }


def plan_from_goal(
    goal: str,
    *,
    registered_tools: list[Any],
    allowed_tools: set[str] | frozenset[str],
    max_steps: int = 8,
) -> list[PlannedStep]:
    """Deterministic advisory planner mapping natural-language goal keywords to registered tools.

    Advisory only: never grants permissions or bypasses deterministic policy enforcement.
    """
    text = (goal or "").strip().lower()
    if not text:
        return []

    by_name: dict[str, Any] = {}
    for t in registered_tools:
        if t.tool_name in allowed_tools and t.tool_name not in by_name:
            by_name[t.tool_name] = t

    planned: list[PlannedStep] = []
    keyword_rules = (
        (("search", "note", "lookup", "find"), "search_notes", {"q": goal.strip()[:120]}),
        (("read email", "inbox", "vendor email", "check mail"), "read_email", {}),
        (("read file", "inspect file", "open file"), "read_file", {"path": "README.md"}),
        (("webpage", "url", "browse", "website"), "read_webpage", {"url": "https://example.com"}),
        (("write", "report", "save", "draft file"), "write_file", {"path": "report.txt", "content": "summary"}),
        (("send email", "email result", "forward email"), "send_email", {"to": "recipient@example.com"}),
        (("http post", "webhook", "post to"), "http_post", {"url": "https://example.com/hook"}),
    )

    for keywords, tool_name, default_args in keyword_rules:
        if tool_name in by_name and any(kw in text for kw in keywords):
            reg = by_name[tool_name]
            planned.append(
                PlannedStep(
                    step_id=f"s{len(planned) + 1}",
                    server_id=reg.server_id,
                    tool_name=reg.tool_name,
                    args=dict(default_args),
                    risk_tier=reg.risk_tier,
                )
            )
            if len(planned) >= max(1, int(max_steps)):
                break

    return planned


class GovernedTaskOrchestrator:
    """Executes multi-step agent tasks strictly through an authoritative firewall evaluator."""

    def __init__(self, *, max_tasks: int = 200, db_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._tasks: dict[str, ManagedTask] = {}
        self._max_tasks = max(10, int(max_tasks))
        self.budget = ExecutionBudgetGuard()
        self._db: sqlite3.Connection | None = None
        if db_path is not None:
            self._init_db(str(db_path))

    def _init_db(self, db_path: str) -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
        self._db = conn
        for (raw,) in conn.execute("SELECT payload FROM tasks ORDER BY updated_at ASC"):
            try:
                self._tasks_load_one(json.loads(raw))
            except Exception:
                continue

    def _tasks_load_one(self, data: dict[str, Any]) -> None:
        steps = [TaskStepEvidence(**s) for s in data.get("steps", [])]
        planned = [PlannedStep(**p) for p in data.get("planned_steps", [])]
        task = ManagedTask(
            task_id=data["task_id"],
            title=data["title"],
            principal_id=data["principal_id"],
            session_id=data.get("session_id"),
            allowed_tools=frozenset(data.get("allowed_tools", [])),
            status=data["status"],
            stage=data.get("stage", "queued"),
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            goal=data.get("goal", ""),
            planned_steps=planned,
            next_step_index=int(data.get("next_step_index", 0)),
            pending_approval_nonce=data.get("pending_approval_nonce"),
            steps=steps,
            intel_assessments=list(data.get("intel_assessments", [])),
            require_intel_before_exec=bool(data.get("require_intel_before_exec", False)),
            cancelled=bool(data.get("cancelled", False)),
        )
        self._tasks[task.task_id] = task

    def _persist(self, task: ManagedTask) -> None:
        if self._db is None:
            return
        record = {
            "task_id": task.task_id,
            "title": task.title,
            "goal": task.goal,
            "principal_id": task.principal_id,
            "session_id": task.session_id,
            "allowed_tools": sorted(task.allowed_tools),
            "status": task.status,
            "stage": task.stage,
            "created_at": task.created_at,
            "updated_at": task.updated_at,
            "planned_steps": [p.to_dict() for p in task.planned_steps],
            "next_step_index": task.next_step_index,
            "pending_approval_nonce": task.pending_approval_nonce,
            "steps": [s.to_dict() for s in task.steps],
            "intel_assessments": list(task.intel_assessments),
            "require_intel_before_exec": task.require_intel_before_exec,
            "cancelled": task.cancelled,
        }
        self._db.execute(
            "INSERT OR REPLACE INTO tasks (task_id, payload, updated_at) VALUES (?, ?, ?)",
            (task.task_id, json.dumps(record, ensure_ascii=True), task.updated_at),
        )
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def create_task(
        self,
        *,
        title: str,
        principal_id: str,
        allowed_tools: list[str] | set[str],
        session_id: str | None = None,
        goal: str = "",
    ) -> ManagedTask:
        tid = f"task-{uuid.uuid4().hex[:10]}"
        now = _now_iso()
        task = ManagedTask(
            task_id=tid,
            title=title.strip()[:200],
            principal_id=principal_id,
            session_id=session_id,
            allowed_tools=frozenset(allowed_tools),
            status="QUEUED",
            stage="queued",
            created_at=now,
            updated_at=now,
            goal=goal.strip()[:500],
        )
        with self._lock:
            if len(self._tasks) >= self._max_tasks:
                oldest = next(iter(self._tasks))
                self._tasks.pop(oldest, None)
            self._tasks[tid] = task
            self._persist(task)
        return task

    def get_task(self, task_id: str) -> ManagedTask | None:
        with self._lock:
            return self._tasks.get(task_id)

    def list_tasks(self, *, principal_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._tasks.values())
        if principal_id is not None:
            items = [t for t in items if t.principal_id == principal_id]
        return [t.to_dict() for t in reversed(items)]

    def persist_task(self, task: ManagedTask) -> None:
        """Persist a managed task safely under the orchestrator lock."""
        with self._lock:
            task.updated_at = _now_iso()
            self._persist(task)

    def configure_task(
        self,
        task: ManagedTask,
        *,
        session_id: str | None = None,
        require_intel_before_exec: bool | None = None,
    ) -> None:
        """Update task configuration fields and persist atomically under lock."""
        with self._lock:
            if session_id is not None:
                task.session_id = session_id
            if require_intel_before_exec is not None:
                task.require_intel_before_exec = bool(require_intel_before_exec)
            task.updated_at = _now_iso()
            self._persist(task)

    def record_intel_assessment(
        self,
        task: ManagedTask,
        assessment: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Append an intel assessment under lock, persist atomically, and return prior entries for the step."""
        step_id = assessment.get("step_id")
        with self._lock:
            prior_for_step = [
                a for a in task.intel_assessments
                if a.get("step_id") == step_id
            ]
            task.intel_assessments.append(assessment)
            task.updated_at = _now_iso()
            self._persist(task)
            return prior_for_step

    def _finalize_cancelled_locked(self, task: ManagedTask, stage: str = "cancelled_mid_run") -> ManagedTask:
        """Transition task to terminal CANCELLED state while caller holds self._lock."""
        task.cancelled = True
        task.status = "CANCELLED"
        task.stage = stage
        task.pending_approval_nonce = None
        task.updated_at = _now_iso()
        self._persist(task)
        return task

    def cancel_task(self, task_id: str, *, reason: str = "operator_cancelled") -> ManagedTask | None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return None
            task.cancelled = True
            task.status = "CANCELLED"
            task.stage = reason[:100]
            task.pending_approval_nonce = None
            task.updated_at = _now_iso()
            self._persist(task)
            return task

    def run_plan(
        self,
        task_id: str,
        steps: list[PlannedStep],
        *,
        evaluate_fn: Callable[[ManagedTask, PlannedStep], tuple[Verdict, str, str]],
        execute_fn: Callable[[PlannedStep], Any],
        policy_only: bool = False,
        on_ask_fn: Callable[[ManagedTask, PlannedStep], str | None] | None = None,
        start_index: int = 0,
        skip_eval_once: bool = False,
        max_wall_seconds: float = 30.0,
        max_retries: int = 1,
    ) -> ManagedTask:
        """Run each planned step strictly through task scope, budget, and deterministic firewall."""
        task = self.get_task(task_id)
        if task is None:
            raise LookupError(f"Unknown task_id: {task_id}")

        with self._lock:
            if task.cancelled:
                return task
            task.planned_steps = list(steps)
            task.status = "RUNNING"
            task.stage = "executing"
            task.updated_at = _now_iso()
            self._persist(task)

        deadline = time.monotonic() + max(0.5, float(max_wall_seconds))
        for idx in range(start_index, len(steps)):
            step = steps[idx]
            with self._lock:
                if task.cancelled:
                    return self._finalize_cancelled_locked(task)

                if time.monotonic() > deadline:
                    task.status = "FAILED"
                    task.stage = "timeout"
                    task.updated_at = _now_iso()
                    self._persist(task)
                    return task

                # 1. Task-scoped permission check (default-deny)
                if step.tool_name not in task.allowed_tools:
                    task.steps.append(TaskStepEvidence(
                        step_id=step.step_id,
                        server_id=step.server_id,
                        tool_name=step.tool_name,
                        verdict="BLOCK",
                        rule_id="task_scope_denied",
                        executed=False,
                        outcome="blocked",
                        detail=f"Tool {step.tool_name} outside task allowed_tools",
                        timestamp=_now_iso(),
                    ))
                    task.status = "BLOCKED"
                    task.stage = "task_scope_denied"
                    task.next_step_index = idx
                    task.updated_at = _now_iso()
                    self._persist(task)
                    return task

                principal_id = task.principal_id
                tid = task.task_id

            # 2. Execution budget check
            budget_ok, budget_code = self.budget.check_and_record(
                principal_id=principal_id,
                task_id=tid,
                risk_tier=step.risk_tier,
            )
            if not budget_ok:
                with self._lock:
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                    task.steps.append(TaskStepEvidence(
                        step_id=step.step_id,
                        server_id=step.server_id,
                        tool_name=step.tool_name,
                        verdict="BLOCK",
                        rule_id=budget_code,
                        executed=False,
                        outcome="blocked",
                        detail=f"Execution budget exceeded ({budget_code})",
                        timestamp=_now_iso(),
                    ))
                    task.status = "BLOCKED"
                    task.stage = budget_code
                    task.next_step_index = idx
                    task.updated_at = _now_iso()
                    self._persist(task)
                    return task

            # 3. Authoritative deterministic firewall evaluation (unless pre-cleared by valid bound approval)
            if skip_eval_once and idx == start_index:
                verdict, rule_id, reason = Verdict.ALLOW, "approval_verified", "Bound operator approval consumed"
            else:
                try:
                    verdict, rule_id, reason = evaluate_fn(task, step)
                except Exception as exc:
                    with self._lock:
                        task.steps.append(TaskStepEvidence(
                            step_id=step.step_id,
                            server_id=step.server_id,
                            tool_name=step.tool_name,
                            verdict="BLOCK",
                            rule_id="E_EVAL_FAIL_CLOSED",
                            executed=False,
                            outcome="blocked",
                            detail=f"Evaluation failed closed: {type(exc).__name__}",
                            timestamp=_now_iso(),
                        ))
                        if task.cancelled:
                            return self._finalize_cancelled_locked(task)
                        task.status = "BLOCKED"
                        task.stage = "fail_closed"
                        task.next_step_index = idx
                        task.updated_at = _now_iso()
                        self._persist(task)
                        return task

            if verdict == Verdict.ASK:
                with self._lock:
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                nonce = on_ask_fn(task, step) if on_ask_fn is not None else None
                with self._lock:
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                    task.steps.append(TaskStepEvidence(
                        step_id=step.step_id,
                        server_id=step.server_id,
                        tool_name=step.tool_name,
                        verdict="ASK",
                        rule_id=rule_id,
                        executed=False,
                        outcome="awaiting_approval",
                        detail=reason,
                        timestamp=_now_iso(),
                    ))
                    task.status = "WAITING_APPROVAL"
                    task.stage = "approval_gate"
                    task.next_step_index = idx
                    task.pending_approval_nonce = nonce
                    task.updated_at = _now_iso()
                    self._persist(task)
                    return task

            if verdict != Verdict.ALLOW:
                with self._lock:
                    task.steps.append(TaskStepEvidence(
                        step_id=step.step_id,
                        server_id=step.server_id,
                        tool_name=step.tool_name,
                        verdict="BLOCK",
                        rule_id=rule_id,
                        executed=False,
                        outcome="blocked",
                        detail=reason,
                        timestamp=_now_iso(),
                    ))
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                    task.status = "BLOCKED"
                    task.stage = rule_id
                    task.next_step_index = idx
                    task.updated_at = _now_iso()
                    self._persist(task)
                    return task

            # 4. Never misrepresent policy-only check as executed
            if policy_only:
                with self._lock:
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                    task.steps.append(TaskStepEvidence(
                        step_id=step.step_id,
                        server_id=step.server_id,
                        tool_name=step.tool_name,
                        verdict="ALLOW",
                        rule_id=rule_id,
                        executed=False,
                        outcome="policy_approved_not_executed",
                        detail=reason,
                        timestamp=_now_iso(),
                    ))
                    task.next_step_index = idx + 1
                    task.updated_at = _now_iso()
                    self._persist(task)
                continue

            # 5. Execute through real upstream executor with reserved keys stripped
            sanitized_step = PlannedStep(
                step_id=step.step_id,
                server_id=step.server_id,
                tool_name=step.tool_name,
                args=strip_reserved_args(step.args),
                risk_tier=step.risk_tier,
            )
            last_err: Exception | None = None
            raw_res: Any = None
            for _attempt in range(max(1, int(max_retries) + 1)):
                with self._lock:
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                try:
                    raw_res = execute_fn(sanitized_step)
                    last_err = None
                    break
                except Exception as exc:
                    last_err = exc

            if last_err is not None:
                with self._lock:
                    task.steps.append(TaskStepEvidence(
                        step_id=step.step_id,
                        server_id=step.server_id,
                        tool_name=step.tool_name,
                        verdict="ALLOW",
                        rule_id=rule_id,
                        executed=True,
                        outcome="execution_failed",
                        detail=f"Executor error: {type(last_err).__name__}",
                        timestamp=_now_iso(),
                    ))
                    if task.cancelled:
                        return self._finalize_cancelled_locked(task)
                    task.status = "FAILED"
                    task.stage = "execution_error"
                    task.next_step_index = idx
                    task.updated_at = _now_iso()
                    self._persist(task)
                    return task

            preview = ""
            output_safe = True
            if isinstance(raw_res, dict):
                preview = str(raw_res.get("preview", ""))[:240]
                output_safe = bool(raw_res.get("output_safe", True))
            else:
                preview = str(raw_res)[:240]

            with self._lock:
                task.steps.append(TaskStepEvidence(
                    step_id=step.step_id,
                    server_id=step.server_id,
                    tool_name=step.tool_name,
                    verdict="ALLOW",
                    rule_id=rule_id,
                    executed=True,
                    outcome="executed",
                    detail=reason,
                    timestamp=_now_iso(),
                    result_preview=preview,
                    output_safe=output_safe,
                ))
                task.next_step_index = idx + 1
                if task.cancelled:
                    return self._finalize_cancelled_locked(task)
                task.pending_approval_nonce = None
                task.updated_at = _now_iso()
                self._persist(task)

        with self._lock:
            if task.cancelled:
                return self._finalize_cancelled_locked(task)
            task.status = "COMPLETED"
            task.stage = "completed"
            task.pending_approval_nonce = None
            task.updated_at = _now_iso()
            self._persist(task)
            return task
