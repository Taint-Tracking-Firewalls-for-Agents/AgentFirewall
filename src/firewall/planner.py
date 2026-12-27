"""P9.1: Advisory-only planner supporting optional gateway-guarded LLM with deterministic fallback."""
from __future__ import annotations

import json
import os
from typing import Any

from agent.config import get_config_value, is_placeholder_secret
from firewall.tasks import PlannedStep, plan_from_goal
from proxy.egress import ModelGatewayGuard


def plan_goal_advisory(
    goal: str,
    *,
    registered_tools: list[Any],
    allowed_tools: set[str] | frozenset[str],
    max_steps: int = 8,
    use_llm: bool | None = None,
) -> tuple[list[PlannedStep], str]:
    """Produce advisory-only PlannedSteps. Returns (steps, planner_mode).

    The planner can NEVER register tools, grant permissions, or bypass policy evaluation.
    Falls back cleanly to the deterministic keyword planner when LLM credentials are absent.
    """
    api_key = (get_config_value("LLM_API_KEY") or "").strip()
    base_url = (get_config_value("LLM_BASE_URL") or "https://openrouter.ai/api/v1").strip()
    model = (get_config_value("LLM_MODEL") or "nvidia/nemotron-3.5-super-vl:free").strip()
    llm_enabled = (
        bool(use_llm)
        if use_llm is not None
        else os.environ.get("AGENTFIREWALL_LLM_PLANNER", "").strip() in ("1", "true", "TRUE", "yes")
    )

    if not llm_enabled or not api_key or is_placeholder_secret(api_key):
        return (
            plan_from_goal(
                goal,
                registered_tools=registered_tools,
                allowed_tools=allowed_tools,
                max_steps=max_steps,
            ),
            "deterministic_fallback",
        )

    allowed_reg = {t.tool_name: t for t in registered_tools if t.tool_name in allowed_tools}
    if not allowed_reg:
        return [], "deterministic_fallback"

    messages = [
        {
            "role": "system",
            "content": (
                "Return ONLY a JSON array of tool steps using ONLY these allowed tools: "
                f"{sorted(allowed_reg.keys())}. Each item: {{\"tool_name\": str, \"args\": dict}}."
            ),
        },
        {"role": "user", "content": goal.strip()[:400]},
    ]
    guard = ModelGatewayGuard(known_secrets=(api_key,))
    eg = guard.inspect_llm_request(endpoint_url=f"{base_url.rstrip('/')}/chat/completions", messages=messages)
    if not eg.allowed:
        return (
            plan_from_goal(
                goal,
                registered_tools=registered_tools,
                allowed_tools=allowed_tools,
                max_steps=max_steps,
            ),
            f"deterministic_fallback:gateway_blocked:{eg.rule_id}",
        )

    try:
        from openai import OpenAI

        client = OpenAI(base_url=base_url, api_key=api_key, timeout=10.0)
        resp = client.chat.completions.create(model=model, messages=messages)  # type: ignore[arg-type]
        raw = resp.choices[0].message.content or "[]"
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            raise ValueError("planner output must be a JSON list")
        steps: list[PlannedStep] = []
        for item in parsed[: max(1, int(max_steps))]:
            if not isinstance(item, dict):
                continue
            tname = str(item.get("tool_name", ""))
            reg = allowed_reg.get(tname)
            if reg is None:
                # Strictly drop any hallucinated/unregistered/unauthorized tool proposal.
                continue
            args = item.get("args") if isinstance(item.get("args"), dict) else {}
            steps.append(
                PlannedStep(
                    step_id=f"s{len(steps) + 1}",
                    server_id=reg.server_id,
                    tool_name=reg.tool_name,
                    args=args,
                    risk_tier=reg.risk_tier,
                )
            )
        return steps, "llm_advisory"
    except Exception:
        return (
            plan_from_goal(
                goal,
                registered_tools=registered_tools,
                allowed_tools=allowed_tools,
                max_steps=max_steps,
            ),
            "deterministic_fallback:llm_error",
        )
