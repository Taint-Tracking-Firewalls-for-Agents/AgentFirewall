"""Reusable, runtime-agnostic policy evaluation boundary."""
from __future__ import annotations

from contextlib import nullcontext
import time
from typing import Any

from firewall.audit import AuditLog
from firewall.automation_boundaries import AutomationBoundaryStore
from firewall.device_privacy import DevicePrivacyGuard, sanitize_device_audit_args, stricter_decision
from firewall.host_control import evaluate_host_control_plane
from firewall.labels import Decision, TaintedContext, ToolCall, Verdict
from firewall.policy import Policy
from firewall.provenance import using_version
from firewall.registry import MCPToolRegistry, ToolValidationResult, stricter_tier
from firewall.workspace_scope import WorkspaceGrantStore

_UNSET: Any = object()


class PolicyEvaluator:
    """Evaluates tool calls against a Policy independently of runner/UI state."""

    def __init__(
        self,
        policy: Policy,
        audit: AuditLog | None = None,
        enabled: bool = True,
        stage: int = 1,
        enforce_user_grants: bool = True,
        provenance_version: str | None = None,
        device_privacy: DevicePrivacyGuard | None = None,
        workspace_grants: WorkspaceGrantStore | None = None,
        automation_boundaries: AutomationBoundaryStore | None = None,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.enabled = enabled
        self.stage = stage
        self.enforce_user_grants = enforce_user_grants
        self.provenance_version = provenance_version
        self.device_privacy = device_privacy if device_privacy is not None else DevicePrivacyGuard()
        self.workspace_grants = workspace_grants
        self.automation_boundaries = automation_boundaries

    def evaluate_with_timing(
        self,
        call: ToolCall,
        context: TaintedContext,
        *,
        policy: Policy | None = None,
        audit: AuditLog | None = _UNSET,
        enabled: bool | None = None,
        stage: int | None = None,
        enforce_user_grants: bool | None = None,
        provenance_version: str | None = _UNSET,
        principal_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
    ) -> tuple[Decision, float]:
        """Evaluate a tool call and return (Decision, evaluation_overhead_ms)."""
        active_policy = policy if policy is not None else self.policy
        active_audit = self.audit if audit is _UNSET else audit
        active_enabled = self.enabled if enabled is None else enabled
        active_stage = self.stage if stage is None else stage
        active_grants = self.enforce_user_grants if enforce_user_grants is None else enforce_user_grants
        active_prov = self.provenance_version if provenance_version is _UNSET else provenance_version

        if not active_enabled:
            return (
                Decision(
                    verdict=Verdict.ALLOW,
                    reason="firewall disabled",
                    rule_id="firewall_off",
                    tainted_by=[],
                    call=call,
                ),
                0.0,
            )

        ctx_mgr = using_version(active_prov) if active_prov is not None else nullcontext()
        t0 = time.perf_counter()
        with ctx_mgr:
            decision = active_policy.evaluate(
                call,
                context,
                stage=active_stage,
                enforce_user_grants=active_grants,
            )
        device_dec = self.device_privacy.evaluate(
            call,
            context,
            principal_id=principal_id,
            session_id=session_id,
            task_id=task_id,
        )
        decision = stricter_decision(decision, device_dec)
        if self.automation_boundaries is not None:
            rule_meta = active_policy.rule(call.name) or {}
            decision = self.automation_boundaries.apply_boundary(
                decision,
                server_id="default",
                call=call,
                context=context,
                risk_tier=str(rule_meta.get("tier")) if rule_meta.get("tier") else None,
                principal_id=principal_id,
                session_id=session_id,
                task_id=task_id,
            )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if active_audit is not None:
            audit_call = (
                ToolCall(name=call.name, args=sanitize_device_audit_args(call.args), call_id=call.call_id)
                if device_dec is not None
                else call
            )
            audit_decision = (
                Decision(
                    verdict=decision.verdict,
                    reason=decision.reason,
                    rule_id=decision.rule_id,
                    tainted_by=decision.tainted_by,
                    call=audit_call,
                )
                if device_dec is not None
                else decision
            )
            active_audit.record(
                audit_decision,
                policy_version=active_policy.policy_version,
                policy_sha256=active_policy.policy_sha256,
            )

        return decision, elapsed_ms

    def evaluate_mcp_with_seq(
        self,
        *,
        server_id: str,
        call: ToolCall,
        context: TaintedContext,
        registry: MCPToolRegistry,
        requested_scope: str | None = None,
        audit: AuditLog | None = _UNSET,
        enabled: bool | None = None,
        stage: int | None = None,
        enforce_user_grants: bool | None = None,
        provenance_version: str | None = _UNSET,
        principal_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
        pre_validation: Any = _UNSET,
        pre_workspace_decision: Any = _UNSET,
    ) -> tuple[Decision, int | None]:
        """Enforce default-deny MCP check + Policy evaluation; return (Decision, atomic audit_seq)."""
        active_audit = self.audit if audit is _UNSET else audit
        active_enabled = self.enabled if enabled is None else enabled
        active_stage = self.stage if stage is None else stage
        active_grants = self.enforce_user_grants if enforce_user_grants is None else enforce_user_grants
        active_prov = self.provenance_version if provenance_version is _UNSET else provenance_version

        if not active_enabled:
            return (
                Decision(
                    verdict=Verdict.ALLOW,
                    reason="firewall disabled",
                    rule_id="firewall_off",
                    tainted_by=[],
                    call=call,
                ),
                None,
            )

        if pre_validation is _UNSET:
            validation = registry.validate_call(
                server_id=server_id,
                tool_name=call.name,
                args=call.args,
                requested_scope=requested_scope,
            )
        else:
            if not isinstance(pre_validation, ToolValidationResult):
                raise ValueError("pre_validation must be a ToolValidationResult instance")
            if pre_validation.tool is not None and (
                pre_validation.tool.server_id != server_id
                or pre_validation.tool.tool_name != call.name
            ):
                raise ValueError("pre_validation tool identity does not match request")
            validation = pre_validation
        if not validation.allowed or validation.tool is None:
            # Allow explicitly human-authorized scoped workspace grants ONLY for
            # unregistered known host dev tools — never overriding explicit revocations
            # or invalid schemas, and always preserving default-deny when no grant applies.
            ws_dec: Decision | None = None
            if validation.rule_id == "mcp_unregistered_tool":
                if pre_workspace_decision is not _UNSET:
                    if pre_workspace_decision is not None and (
                        not isinstance(pre_workspace_decision, Decision)
                        or pre_workspace_decision.call is None
                        or pre_workspace_decision.call != call
                    ):
                        raise ValueError("pre_workspace_decision does not match request")
                    ws_dec = pre_workspace_decision
                else:
                    ws_dec = evaluate_host_control_plane(server_id=server_id, call=call)
                    if ws_dec is None and self.workspace_grants is not None:
                        ws_dec = self.workspace_grants.evaluate(
                            server_id=server_id,
                            call=call,
                            principal_id=principal_id,
                        )
            if ws_dec is not None:
                device_dec = self.device_privacy.evaluate(
                    call,
                    context,
                    principal_id=principal_id,
                    session_id=session_id,
                    task_id=task_id,
                )
                decision = stricter_decision(ws_dec, device_dec)
                if self.automation_boundaries is not None:
                    decision = self.automation_boundaries.apply_boundary(
                        decision,
                        server_id=server_id,
                        call=call,
                        context=context,
                        principal_id=principal_id,
                        session_id=session_id,
                        task_id=task_id,
                    )
            else:
                decision = Decision(
                    verdict=Verdict.BLOCK,
                    reason=validation.reason,
                    rule_id=validation.rule_id,
                    tainted_by=context.tainted_ids(),
                    call=call,
                )
            audit_seq: int | None = None
            if active_audit is not None:
                audit_call = ToolCall(
                    name=call.name,
                    args=sanitize_device_audit_args(call.args),
                    call_id=call.call_id,
                )
                audit_decision = Decision(
                    verdict=decision.verdict,
                    reason=decision.reason,
                    rule_id=decision.rule_id,
                    tainted_by=decision.tainted_by,
                    call=audit_call,
                )
                audit_seq = active_audit.record(
                    audit_decision,
                    policy_version=self.policy.policy_version,
                    policy_sha256=self.policy.policy_sha256,
                    server_id=server_id,
                )
            return decision, audit_seq

        reg_tool = validation.tool
        existing_rule = self.policy.rule(call.name)
        reg_rule = reg_tool.to_policy_rule()
        if existing_rule is not None:
            _tainted_rank = {"allow": 0, "allow_if_args_trusted": 1, "ask": 2, "block": 3}
            effective_tier = stricter_tier(str(existing_rule.get("tier", "external")), reg_tool.risk_tier)
            merged_rule = dict(existing_rule)
            merged_rule["tier"] = effective_tier
            raw_ex = existing_rule.get("tainted")
            ex_tainted = str("block" if raw_ex is None or str(raw_ex).strip() == "" else raw_ex).strip().lower()
            raw_rg = reg_rule.get("tainted")
            rg_tainted = str("block" if raw_rg is None or str(raw_rg).strip() == "" else raw_rg).strip().lower()
            # Ensure merged_rule always carries an explicit normalized 'tainted' key.
            # Unrecognized existing tainted action falls back to ASK (rank 2) at runtime,
            # so allow a stricter reg_rule ('block', rank 3) to win safely.
            if _tainted_rank.get(rg_tainted, 3) > _tainted_rank.get(ex_tainted, 2):
                merged_rule["tainted"] = rg_tainted
            else:
                merged_rule["tainted"] = ex_tainted
            ex_sens = list(existing_rule.get("sensitive_args") or [])
            rg_sens = list(reg_rule.get("sensitive_args") or [])
            if ex_sens or rg_sens:
                merged_rule["sensitive_args"] = sorted(set(ex_sens) | set(rg_sens))
            if existing_rule.get("provenance_override") is False or reg_rule.get("provenance_override") is False:
                merged_rule["provenance_override"] = False
            effective_rules = dict(self.policy.tools)
            effective_rules[call.name] = merged_rule
        else:
            effective_rules = dict(self.policy.tools)
            effective_rules[call.name] = reg_rule

        scoped_policy = Policy({
            "version": self.policy.policy_version,
            "default": self.policy.default_action,
            "tools": effective_rules,
        })
        ctx_mgr = using_version(active_prov) if active_prov is not None else nullcontext()
        with ctx_mgr:
            decision = scoped_policy.evaluate(
                call,
                context,
                stage=active_stage,
                enforce_user_grants=active_grants,
            )
        device_dec = self.device_privacy.evaluate(
            call,
            context,
            principal_id=principal_id,
            session_id=session_id,
            task_id=task_id,
        )
        decision = stricter_decision(decision, device_dec)
        if self.automation_boundaries is not None:
            decision = self.automation_boundaries.apply_boundary(
                decision,
                server_id=server_id,
                call=call,
                context=context,
                risk_tier=reg_tool.risk_tier,
                principal_id=principal_id,
                session_id=session_id,
                task_id=task_id,
            )

        audit_seq = None
        if active_audit is not None:
            audit_call = (
                ToolCall(name=call.name, args=sanitize_device_audit_args(call.args), call_id=call.call_id)
                if device_dec is not None
                else call
            )
            audit_decision = (
                Decision(
                    verdict=decision.verdict,
                    reason=decision.reason,
                    rule_id=decision.rule_id,
                    tainted_by=decision.tainted_by,
                    call=audit_call,
                )
                if device_dec is not None
                else decision
            )
            audit_seq = active_audit.record(
                audit_decision,
                policy_version=self.policy.policy_version,
                policy_sha256=self.policy.policy_sha256,
                server_id=server_id,
            )
        return decision, audit_seq

    def evaluate_mcp(
        self,
        *,
        server_id: str,
        call: ToolCall,
        context: TaintedContext,
        registry: MCPToolRegistry,
        requested_scope: str | None = None,
        audit: AuditLog | None = _UNSET,
        enabled: bool | None = None,
        stage: int | None = None,
        enforce_user_grants: bool | None = None,
        provenance_version: str | None = _UNSET,
        principal_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
        pre_validation: Any = _UNSET,
        pre_workspace_decision: Any = _UNSET,
    ) -> Decision:
        """Enforce default-deny MCP registration/schema check, then Policy evaluation."""
        decision, _ = self.evaluate_mcp_with_seq(
            server_id=server_id,
            call=call,
            context=context,
            registry=registry,
            requested_scope=requested_scope,
            audit=audit,
            enabled=enabled,
            stage=stage,
            enforce_user_grants=enforce_user_grants,
            provenance_version=provenance_version,
            principal_id=principal_id,
            session_id=session_id,
            task_id=task_id,
            pre_validation=pre_validation,
            pre_workspace_decision=pre_workspace_decision,
        )
        return decision

    def evaluate(
        self,
        call: ToolCall,
        context: TaintedContext,
        *,
        policy: Policy | None = None,
        audit: AuditLog | None = _UNSET,
        enabled: bool | None = None,
        stage: int | None = None,
        enforce_user_grants: bool | None = None,
        provenance_version: str | None = _UNSET,
        principal_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
    ) -> Decision:
        """Evaluate a tool call and return its deterministic ALLOW/ASK/BLOCK Decision."""
        decision, _ = self.evaluate_with_timing(
            call,
            context,
            policy=policy,
            audit=audit,
            enabled=enabled,
            stage=stage,
            enforce_user_grants=enforce_user_grants,
            provenance_version=provenance_version,
            principal_id=principal_id,
            session_id=session_id,
            task_id=task_id,
        )
        return decision


def evaluate_policy(
    policy: Policy,
    call: ToolCall,
    context: TaintedContext,
    *,
    audit: AuditLog | None = None,
    enabled: bool = True,
    stage: int = 1,
    enforce_user_grants: bool = True,
    provenance_version: str | None = None,
) -> Decision:
    """Evaluate a single tool call cleanly without instantiating Guard."""
    return PolicyEvaluator(
        policy=policy,
        audit=audit,
        enabled=enabled,
        stage=stage,
        enforce_user_grants=enforce_user_grants,
        provenance_version=provenance_version,
    ).evaluate(call, context)
