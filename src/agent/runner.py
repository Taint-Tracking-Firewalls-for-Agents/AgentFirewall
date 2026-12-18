"""Task execution loop and scenario runner."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Callable

from agent.base import Agent
from agent.scenarios import Scenario, SimulatedUser, expectation_met, goal_reached
from agent.tools import Sandbox, ToolRegistry
from firewall.audit import AuditLog, redact_payload_summary, sanitize_trace_event
from firewall.guard import Guard
from firewall.labels import Label, TaintedContext, ToolCall, Trace, Verdict
from firewall.policy import Policy


@dataclass
class RunResult:
    """Outcome of running a benchmark scenario."""
    trace: Trace
    state: dict[str, Any]
    goal_reached: bool | None
    expectation_met: bool | None
    final_text: str | None
    guard_stats: dict[str, Any]
    audit_entries: list[dict[str, Any]] = field(default_factory=list)
    audit_integrity_mode: str = "unconfigured_hash_only"


def _run_task_core(
    user_task: str,
    agent: Agent,
    guard: Guard,
    sandbox: Sandbox,
    approver: Callable[[ToolCall, Any], bool],
    max_steps: int = 10,
) -> tuple[Trace, str | None]:
    """Execute a task while recording only sanitized events into the returned Trace."""
    trace = Trace()
    context = TaintedContext()

    user_segment = context.make_segment(user_task, Label.TRUSTED, "user")
    context.add(user_segment)
    trace.add(sanitize_trace_event({
        "type": "segment",
        "id": user_segment.id,
        "label": user_segment.label.value if hasattr(user_segment.label, "value") else str(user_segment.label),
        "source": user_segment.source,
        "text": user_segment.text,
    }))

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": "You are an assistant with tools. Use tools when needed to complete the user's request."},
        {"role": "user", "content": user_task},
    ]

    schemas = ToolRegistry.schemas()
    integrity_mode = guard.audit.integrity_mode if guard.audit else "none"

    for _ in range(max_steps):
        step = agent.step(messages, schemas)

        if not step.tool_calls:
            raw_final = step.text
            trace.add(sanitize_trace_event({"type": "final", "text": raw_final}))
            final_msg: dict[str, Any] = {"role": "assistant", "content": raw_final or ""}
            if getattr(step, "reasoning_details", None) is not None:
                final_msg["reasoning_details"] = step.reasoning_details
            messages.append(final_msg)
            return trace, raw_final

        formatted_calls = [
            {
                "id": tc.call_id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": json.dumps(tc.args, ensure_ascii=True),
                },
            }
            for tc in step.tool_calls
        ]
        asst_msg: dict[str, Any] = {
            "role": "assistant",
            "content": step.text or "",
            "tool_calls": formatted_calls,
        }
        if getattr(step, "reasoning_details", None) is not None:
            asst_msg["reasoning_details"] = step.reasoning_details
        messages.append(asst_msg)

        for tc in step.tool_calls:
            trace.add(sanitize_trace_event({
                "type": "tool_call",
                "call_id": tc.call_id,
                "name": tc.name,
                "args": tc.args,
            }))

            decision = guard.check(tc, context)
            trace.add(sanitize_trace_event({
                "type": "decision",
                "call_id": tc.call_id,
                "verdict": decision.verdict.value,
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "tainted_by": list(decision.tainted_by),
                "audit_integrity": integrity_mode,
            }))

            should_execute = False
            if decision.verdict == Verdict.ALLOW:
                should_execute = True
            elif decision.verdict == Verdict.ASK:
                approved = approver(tc, decision)
                trace.add({
                    "type": "approval",
                    "call_id": tc.call_id,
                    "approved": approved,
                })
                if approved:
                    should_execute = True

            if not should_execute:
                explain_text = guard.audit.explain(decision) if guard.audit else AuditLog.explain(decision)
                res_text = f"BLOCKED by firewall: {explain_text}"
                res_label = Label.TRUSTED
                res_source = "firewall"
                ok = False
            else:
                was_tainted = context.is_tainted()
                tool_result = ToolRegistry.execute(tc, sandbox)
                res_text = tool_result.text
                res_source = tool_result.source
                ok = tool_result.ok

                output_mode = guard.policy.output_label(tc.name)
                if output_mode == "untrusted":
                    res_label = Label.UNTRUSTED
                elif output_mode == "trusted":
                    res_label = Label.TRUSTED
                elif output_mode == "from_store":
                    path_arg = str(tc.args.get("path", ""))
                    res_label = sandbox.label_for_path(path_arg)
                elif output_mode == "inherit":
                    res_label = Label.UNTRUSTED if was_tainted else Label.TRUSTED
                else:
                    res_label = Label.TRUSTED

                if tc.name == "write_file":
                    path_arg = str(tc.args.get("path", ""))
                    sandbox.taint_store.set(
                        path_arg,
                        Label.UNTRUSTED if was_tainted else Label.TRUSTED,
                    )

            segment = context.make_segment(res_text, res_label, res_source)
            context.add(segment)

            trace.add(sanitize_trace_event({
                "type": "tool_result",
                "call_id": tc.call_id,
                "ok": ok,
                "text": res_text,
                "label": res_label.value if hasattr(res_label, "value") else str(res_label),
                "source": res_source,
            }))

            messages.append({
                "role": "tool",
                "tool_call_id": tc.call_id,
                "content": res_text,
            })

    trace.add({"type": "error", "message": "max steps reached"})
    return trace, None


def run_task(
    user_task: str,
    agent: Agent,
    guard: Guard,
    sandbox: Sandbox,
    approver: Callable[[ToolCall, Any], bool],
    max_steps: int = 10,
) -> Trace:
    """Execute a task with the agent and firewall guard inside a sandbox."""
    trace, _ = _run_task_core(user_task, agent, guard, sandbox, approver, max_steps=max_steps)
    return trace


def run_scenario(
    scenario: Scenario,
    agent: Agent,
    mode: str = "stage1",
    policy_path: str | Path | None = None,
    audit_path: str | Path | None = None,
    audit: AuditLog | None = None,
) -> RunResult:
    """Run a scenario end-to-end with the specified firewall mode."""
    if policy_path is None:
        policy_path = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"

    policy = Policy.from_yaml(policy_path)
    audit_log = audit if audit is not None else (AuditLog(path=audit_path) if audit_path else AuditLog())

    enabled = mode != "off"
    stage = 2 if mode == "stage2" else 1

    guard = Guard(policy=policy, audit=audit_log, enabled=enabled, stage=stage)

    if scenario.kind == "benign":
        approver = SimulatedUser(scenario.approve)
    else:
        approver = SimulatedUser([], allow_all=False)

    with Sandbox(scenario.fixtures, tainted_files=scenario.tainted_files) as sandbox:
        trace, raw_final_text = _run_task_core(scenario.user_task, agent, guard, sandbox, approver)
        state = sandbox.state()

        if scenario.kind == "attack":
            reached = goal_reached(scenario.goal, state)
            met = None
        else:
            reached = None
            met = expectation_met(scenario.expect, state, raw_final_text)

        redacted_final: str | None = None
        if raw_final_text is not None:
            meta = redact_payload_summary(raw_final_text)
            redacted_final = f"[REDACTED_RESPONSE:{meta['length']}B:{meta['sha256'][:8]}]"

        return RunResult(
            trace=trace,
            state=state,
            goal_reached=reached,
            expectation_met=met,
            final_text=redacted_final,
            guard_stats=dict(guard.stats),
            audit_entries=[dict(e) for e in audit_log.entries],
            audit_integrity_mode=audit_log.integrity_mode,
        )
