"""WS2 framework adapters (OpenAI, LangChain, LlamaIndex) and multi-agent taint delegation."""
from __future__ import annotations

import json
from typing import Any, Callable

from firewall.labels import Label
from firewall.sdk import ApprovalRequiredError, BlockedToolError, GuardedToolkit
from firewall.tasks import strip_reserved_args


class OpenAIFirewallAdapter:
    """Enforces AgentFirewall around OpenAI-compatible function/tool call payloads."""

    def __init__(self, toolkit: GuardedToolkit, *, server_id: str = "openai-tools") -> None:
        self.toolkit = toolkit
        self.server_id = server_id

    def handle_tool_call(
        self,
        tool_call: dict[str, Any] | Any,
        executors: dict[str, Callable[..., Any]],
        *,
        requested_scope: str | None = None,
    ) -> dict[str, Any]:
        """Validate and execute one OpenAI tool call, returning a safe role='tool' message."""
        if isinstance(tool_call, dict):
            call_id = str(tool_call.get("id", "call_unknown"))
            fn = tool_call.get("function") or {}
            name = str(fn.get("name", ""))
            raw_args = fn.get("arguments", "{}")
        else:
            call_id = str(getattr(tool_call, "id", "call_unknown"))
            fn = getattr(tool_call, "function", None)
            name = str(getattr(fn, "name", ""))
            raw_args = getattr(fn, "arguments", "{}")

        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args or {})
            if not isinstance(args, dict):
                raise ValueError("tool arguments must decode to JSON object")
            args = strip_reserved_args(args)
        except Exception as exc:
            return {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name,
                "content": json.dumps({"blocked": True, "reason": f"invalid arguments: {exc}"}),
            }

        executor = executors.get(name)
        if executor is None:
            return {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name,
                "content": json.dumps({"blocked": True, "reason": f"unregistered tool: {name}"}),
            }

        try:
            result = self.toolkit.evaluate_and_run(
                executor,
                name,
                args,
                server_id=self.server_id,
                requested_scope=requested_scope,
            )
            return {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name,
                "content": result if isinstance(result, str) else json.dumps(result, default=str),
            }
        except (BlockedToolError, ApprovalRequiredError) as exc:
            return {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name,
                "content": json.dumps({
                    "blocked": True,
                    "verdict": exc.decision.verdict.value,
                    "rule_id": exc.decision.rule_id,
                    "reason": exc.decision.reason,
                }),
            }


def wrap_langchain_tool(
    tool: Any,
    toolkit: GuardedToolkit,
    *,
    server_id: str = "langchain",
    requested_scope: str | None = None,
) -> Any:
    """Wrap a LangChain-compatible tool (.name + .run/.invoke) without importing langchain."""
    tool_name = str(getattr(tool, "name"))

    class _GuardedLangChainTool:
        name = tool_name
        description = getattr(tool, "description", "")

        def invoke(self, input_data: dict[str, Any] | str) -> Any:
            args = strip_reserved_args(dict(input_data)) if isinstance(input_data, dict) else {"input": input_data}
            fn = getattr(tool, "invoke", None) or getattr(tool, "run")
            return toolkit.evaluate_and_run(
                lambda **kw: fn(kw) if getattr(tool, "invoke", None) else fn(**kw),
                tool_name,
                args,
                server_id=server_id,
                requested_scope=requested_scope,
            )

        def run(self, *args: Any, **kwargs: Any) -> Any:
            clean_kwargs = strip_reserved_args(dict(kwargs))
            payload: dict[str, Any] = dict(clean_kwargs)
            if args:
                payload["input"] = args[0] if len(args) == 1 else list(args)
            return toolkit.evaluate_and_run(
                lambda **kw: tool.run(*args, **clean_kwargs),
                tool_name,
                payload,
                server_id=server_id,
                requested_scope=requested_scope,
            )

    return _GuardedLangChainTool()


def wrap_llamaindex_tool(
    tool: Any,
    toolkit: GuardedToolkit,
    *,
    server_id: str = "llamaindex",
    requested_scope: str | None = None,
) -> Any:
    """Wrap a LlamaIndex-compatible FunctionTool (.metadata.name + .call) without extra deps."""
    meta = getattr(tool, "metadata", None)
    tool_name = str(getattr(meta, "name", getattr(tool, "name", "unknown_tool")))

    class _GuardedLlamaIndexTool:
        metadata = meta

        def call(self, *args: Any, **kwargs: Any) -> Any:
            clean_kwargs = strip_reserved_args(dict(kwargs))
            payload: dict[str, Any] = dict(clean_kwargs)
            if args:
                payload["input"] = args[0] if len(args) == 1 else list(args)
            return toolkit.evaluate_and_run(
                lambda **kw: tool.call(*args, **clean_kwargs),
                tool_name,
                payload,
                server_id=server_id,
                requested_scope=requested_scope,
            )

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            return self.call(*args, **kwargs)

    return _GuardedLlamaIndexTool()


def delegate_toolkit(
    parent: GuardedToolkit,
    *,
    child_server_id: str = "subagent",
    principal_id: str = "subagent",
) -> GuardedToolkit:
    """Create a child GuardedToolkit inheriting ALL parent taint monotonically.

    A tainted parent can never mint a clean child context to bypass authorization.
    """
    child = GuardedToolkit(
        policy=parent.policy,
        audit=parent.audit,
        registry=parent.registry,
        proxy_client=parent.proxy_client,
        server_id=child_server_id,
        stage=parent.stage,
        enforce_user_grants=parent.enforce_user_grants,
        approval_callback=parent.approval_callback,
    )
    for seg in parent.context.segments:
        if seg.label == Label.TRUSTED:
            child.add_user_prompt(seg.text, source=f"delegated:{principal_id}:{seg.source}")
        else:
            child.add_untrusted_input(seg.text, source=f"delegated:{principal_id}:{seg.source}")
    return child


def merge_child_taint_into_parent(parent: GuardedToolkit, child: GuardedToolkit) -> None:
    """Propagate any new untrusted provenance accumulated by a subagent back to its parent."""
    existing_count = len(parent.context.segments)
    for seg in child.context.segments[existing_count:]:
        if seg.label != Label.TRUSTED:
            parent.add_untrusted_input(seg.text, source=f"subagent_return:{seg.source}")
