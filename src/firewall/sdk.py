"""Python SDK (@guard / GuardedToolkit) enforcing AgentFirewall across local and remote engines."""
from __future__ import annotations

from contextlib import contextmanager
import contextvars
from functools import wraps
import inspect
from typing import Any, Callable, TypeVar

from firewall.audit import AuditLog
from firewall.evaluator import PolicyEvaluator
from firewall.labels import Decision, Label, TaintedContext, ToolCall, Verdict
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.client import ProxyClient

F = TypeVar("F", bound=Callable[..., Any])

_CURRENT_TOOLKIT: contextvars.ContextVar["GuardedToolkit | None"] = contextvars.ContextVar(
    "agentfirewall_current_toolkit",
    default=None,
)


class FirewallSDKError(PermissionError):
    """Base error raised when a guarded tool call cannot proceed."""

    def __init__(
        self,
        decision: Decision,
        *,
        policy_version: str = "",
        policy_sha256: str = "",
    ) -> None:
        self.decision = decision
        self.policy_version = policy_version
        self.policy_sha256 = policy_sha256
        super().__init__(f"{decision.verdict.value} ({decision.rule_id}): {decision.reason}")


class BlockedToolError(FirewallSDKError):
    """Raised when policy or engine availability blocks a tool execution."""


class ApprovalRequiredError(FirewallSDKError):
    """Raised when a tool call requires human ASK approval that was not granted."""


def current_toolkit() -> "GuardedToolkit | None":
    """Return the active context-local GuardedToolkit if bound."""
    return _CURRENT_TOOLKIT.get()


class GuardedToolkit:
    """Session-scoped tool guard for Python agents supporting local and remote enforcement."""

    def __init__(
        self,
        *,
        policy: Policy | None = None,
        audit: AuditLog | None = None,
        registry: MCPToolRegistry | None = None,
        proxy_client: ProxyClient | None = None,
        remote_session_id: str | None = None,
        server_id: str = "python-sdk",
        stage: int = 2,
        enforce_user_grants: bool = True,
        approval_callback: Callable[[Decision, dict[str, Any]], bool] | None = None,
    ) -> None:
        if proxy_client is None and policy is None:
            raise ValueError("Provide either policy (local mode) or proxy_client (remote fail-closed mode)")

        self.policy = policy
        self.audit = audit if audit is not None else AuditLog()
        self.registry = registry
        self.proxy_client = proxy_client
        self.remote_session_id = remote_session_id
        self.server_id = server_id
        self.stage = stage
        self.enforce_user_grants = enforce_user_grants
        self.approval_callback = approval_callback
        self.context = TaintedContext()
        self.history: list[Decision] = []
        self._evaluator = (
            PolicyEvaluator(
                policy=policy,
                audit=self.audit,
                enabled=True,
                stage=stage,
                enforce_user_grants=enforce_user_grants,
            )
            if policy is not None
            else None
        )
        self._call_counter = 0
        self._output_labels: dict[str, str] = {}

    @contextmanager
    def activate(self):
        """Bind this toolkit to the current execution context cleanly."""
        token = _CURRENT_TOOLKIT.set(self)
        try:
            yield self
        finally:
            _CURRENT_TOOLKIT.reset(token)

    def add_user_prompt(self, text: str, source: str = "user") -> None:
        """Record trusted user prompt provenance in session context."""
        self.context.add(self.context.make_segment(text, Label.TRUSTED, source))

    def add_untrusted_input(self, text: str, source: str = "external") -> None:
        """Record untrusted input provenance (e.g., email/RAG/web) in session context."""
        self.context.add(self.context.make_segment(text, Label.UNTRUSTED, source))

    def _serialize_segments(self) -> list[dict[str, str]]:
        return [
            {
                "text": seg.text,
                "label": "trusted" if seg.label == Label.TRUSTED else "untrusted",
                "source": seg.source,
            }
            for seg in self.context.segments
        ]

    def _next_call_id(self) -> str:
        self._call_counter += 1
        return f"sdk_{self._call_counter}"

    def _resolve_output_label(self, tool_name: str, server_id: str, override: str | None) -> Label:
        if override is not None:
            return Label.TRUSTED if override == "trusted" else Label.UNTRUSTED
        if self.registry is not None:
            reg = self.registry.get(server_id, tool_name)
            if reg is not None:
                return Label.TRUSTED if reg.output_label == "trusted" else Label.UNTRUSTED
        if self.policy is not None:
            rule = self.policy.rule(tool_name)
            if rule is not None and rule.get("output_label") == "trusted":
                return Label.TRUSTED
        if self._output_labels.get(tool_name) == "trusted":
            return Label.TRUSTED
        return Label.UNTRUSTED

    def evaluate_and_run(
        self,
        func: Callable[..., Any],
        tool_name: str,
        bound_args: dict[str, Any],
        *,
        server_id: str | None = None,
        output_label: str | None = None,
        requested_scope: str | None = None,
    ) -> Any:
        """Evaluate tool call through ProxyClient or PolicyEvaluator before invoking func."""
        active_server = server_id or self.server_id
        call = ToolCall(call_id=self._next_call_id(), name=tool_name, args=bound_args)

        if self.proxy_client is not None:
            remote = self.proxy_client.evaluate(
                server_id=active_server,
                call=call,
                segments=None if self.remote_session_id is not None else self._serialize_segments(),
                session_id=self.remote_session_id,
                requested_scope=requested_scope,
                stage=self.stage,
                raise_on_unavailable=False,
            )
            dec = remote.decision
            pol_ver = remote.policy_version
            pol_sha = remote.policy_sha256
        elif self._evaluator is not None and self.policy is not None:
            if self.registry is not None:
                dec = self._evaluator.evaluate_mcp(
                    server_id=active_server,
                    call=call,
                    context=self.context,
                    registry=self.registry,
                    requested_scope=requested_scope,
                    stage=self.stage,
                )
            else:
                dec = self._evaluator.evaluate(call, self.context, stage=self.stage)
            pol_ver = self.policy.policy_version
            pol_sha = self.policy.policy_sha256
        else:
            raise RuntimeError("No policy evaluator or proxy client configured")

        self.history.append(dec)

        if dec.verdict == Verdict.BLOCK:
            raise BlockedToolError(dec, policy_version=pol_ver, policy_sha256=pol_sha)

        if dec.verdict == Verdict.ASK:
            approved = bool(self.approval_callback and self.approval_callback(dec, dict(bound_args)))
            if not approved:
                raise ApprovalRequiredError(dec, policy_version=pol_ver, policy_sha256=pol_sha)

        result = func(**bound_args)

        out_label = self._resolve_output_label(tool_name, active_server, output_label)
        self.context.add(
            self.context.make_segment(
                str(result) if result is not None else "",
                out_label,
                f"sdk:{active_server}:{tool_name}",
            )
        )
        return result

    def guard(
        self,
        tool_name: str | None = None,
        *,
        server_id: str | None = None,
        output_label: str | None = None,
        requested_scope: str | None = None,
    ) -> Callable[[F], F]:
        """Decorator wrapping a Python tool function with deterministic firewall checks."""
        if output_label is not None:
            self._output_labels[tool_name or ""] = output_label

        def decorator(func: F) -> F:
            resolved_name = tool_name or func.__name__
            if output_label is not None:
                self._output_labels[resolved_name] = output_label
            sig = inspect.signature(func)

            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                return self.evaluate_and_run(
                    func,
                    resolved_name,
                    dict(bound.arguments),
                    server_id=server_id,
                    output_label=output_label,
                    requested_scope=requested_scope,
                )

            return wrapper  # type: ignore[return-value]

        return decorator


def guard_tool(
    func: F | None = None,
    *,
    toolkit: GuardedToolkit | None = None,
    tool_name: str | None = None,
    server_id: str | None = None,
    output_label: str | None = None,
    requested_scope: str | None = None,
) -> Any:
    """Standalone decorator binding to explicit toolkit or active contextvar GuardedToolkit."""

    def decorator(target: F) -> F:
        resolved_name = tool_name or target.__name__
        sig = inspect.signature(target)

        @wraps(target)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            active = toolkit if toolkit is not None else current_toolkit()
            if active is None:
                raise RuntimeError(
                    "No active GuardedToolkit bound; pass toolkit=... or enter with toolkit.activate()"
                )
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            return active.evaluate_and_run(
                target,
                resolved_name,
                dict(bound.arguments),
                server_id=server_id,
                output_label=output_label,
                requested_scope=requested_scope,
            )

        return wrapper  # type: ignore[return-value]

    if func is not None:
        return decorator(func)
    return decorator
