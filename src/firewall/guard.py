"""Firewall guard intercepting tool calls."""
from __future__ import annotations

from typing import Any
from firewall.audit import AuditLog
from firewall.evaluator import PolicyEvaluator
from firewall.labels import Decision, TaintedContext, ToolCall, Verdict
from firewall.policy import Policy


class Guard:
    """Evaluates tool calls against policy and tracks performance statistics."""

    def __init__(
        self,
        policy: Policy,
        audit: AuditLog | None = None,
        enabled: bool = True,
        stage: int = 1,
        enforce_user_grants: bool = True,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.enabled = enabled
        self.stage = stage
        self.enforce_user_grants = enforce_user_grants
        self._evaluator = PolicyEvaluator(
            policy=policy,
            audit=audit,
            enabled=enabled,
            stage=stage,
            enforce_user_grants=enforce_user_grants,
        )
        self.stats: dict[str, Any] = {
            "checks": 0,
            "overhead_ms_total": 0.0,
            "blocks": 0,
            "asks": 0,
        }

    def check(self, call: ToolCall, context: TaintedContext) -> Decision:
        """Check a tool call against the policy."""
        self.stats["checks"] += 1

        decision, elapsed_ms = self._evaluator.evaluate_with_timing(
            call,
            context,
            policy=self.policy,
            audit=self.audit,
            enabled=self.enabled,
            stage=self.stage,
            enforce_user_grants=self.enforce_user_grants,
        )
        if not self.enabled:
            return decision

        self.stats["overhead_ms_total"] += elapsed_ms

        if decision.verdict == Verdict.BLOCK:
            self.stats["blocks"] += 1
        elif decision.verdict == Verdict.ASK:
            self.stats["asks"] += 1

        return decision
