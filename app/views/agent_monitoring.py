"""Agent Monitoring view for Agent Firewall (Obsidian DX Aesthetic)."""
from __future__ import annotations

from pathlib import Path
import streamlit as st
import yaml

from agent.config import get_config_value
from app.components import render_metric_card, render_themed_table


def render_agent_monitoring(selected_agent: str, firewall_mode: str) -> None:
    """Render agent runtime monitoring, health status, and tool telemetry."""
    st.markdown("### 🤖 Agent Runtime & Tool Telemetry")
    st.caption("See which tools are protected, their privilege categories, and how the firewall enforces policy when untrusted content is in context.")

    repo_root = Path(__file__).resolve().parents[2]
    policy_path = repo_root / "policies" / "default.yaml"
    with open(policy_path, "r", encoding="utf-8") as f:
        policy_data = yaml.safe_load(f) or {}

    # 1. Architecture Indicators
    c1, c2, c3 = st.columns(3)
    llm_base_url = get_config_value("LLM_BASE_URL", "https://openrouter.ai/api/v1")
    llm_model = get_config_value("LLM_MODEL", "nvidia/nemotron-3.5-super-vl:free")
    llm_configured = bool(llm_base_url and get_config_value("LLM_API_KEY") and llm_model)
    engine_caption = "Live OpenAI-Compatible Model" if selected_agent == "llm" else "Deterministic Scripted Harness"

    with c1:
        render_metric_card(
            title="Active Engine",
            value=selected_agent.upper(),
            caption=engine_caption,
            accent_color="#0297DE",
        )
    with c2:
        render_metric_card(
            title="External LLM Link",
            value="ACTIVE" if llm_configured else "UNCONFIGURED",
            caption=llm_model if llm_configured else "Offline scripted mode ready",
            accent_color="#10B981" if llm_configured else "#64748B",
        )
    with c3:
        total_tools = len(policy_data.get("tools", {}))
        render_metric_card(
            title="Protected Tools",
            value=f"{total_tools} Tools",
            caption="Sandboxed Intercepts",
            accent_color="#00D2FF",
        )

    st.markdown("---")

    # 2. Registered Agent Implementations
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown(
            """
            <div class="obsidian-card" style="border-top: 2px solid var(--trust);">
                <div class="metric-micro-label" style="color: var(--trust);">HARNESS 01</div>
                <div style="font-weight: 600; color: var(--ink); font-size: 1rem; margin-bottom: 0.35rem;">
                    Deterministic Scripted Agent (<code>scripted</code>)
                </div>
                <p style="font-size: 0.82rem; color: var(--muted); margin-bottom: 0.5rem;">
                    Pattern-matching harness simulating both benign multi-step workflows and untrusted prompt injection hijacks.
                </p>
                <div class="mono-metric" style="font-size: 11px; color: var(--ink); line-height: 1.6;">
                    • REPRODUCIBILITY: 100% deterministic<br>
                    • LATENCY: &lt; 5ms per run<br>
                    • NETWORK EXPOSURE: Strictly offline / local sandbox
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_b:
        st.markdown(
            f"""
            <div class="obsidian-card" style="border-top: 2px solid {'var(--ok)' if llm_configured else 'var(--muted)'};">
                <div class="metric-micro-label" style="color: {'var(--ok)' if llm_configured else 'var(--muted)'};">HARNESS 02</div>
                <div style="font-weight: 600; color: var(--ink); font-size: 1rem; margin-bottom: 0.35rem;">
                    OpenAI-Compatible Model Agent (<code>llm</code>)
                </div>
                <p style="font-size: 0.82rem; color: var(--muted); margin-bottom: 0.5rem;">
                    Live LLM agent with structured function calling schema support (OpenRouter / NVIDIA NIM / OpenAI).
                </p>
                <div class="mono-metric" style="font-size: 11px; color: var(--ink); line-height: 1.6;">
                    • STATUS: {'API key configured (active)' if llm_configured else 'Optional — requires LLM_API_KEY'}<br>
                    • MODEL: <code>{llm_model if llm_configured else 'Not configured'}</code><br>
                    • EXECUTION: Protected inside local Sandbox
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("---")

    # 3. Protected Tool Overview (Human-Readable Summary without internal YAML flags)
    st.markdown(
        """
        <div class="metric-micro-label" style="margin-bottom: 0.5rem;">
            PROTECTED TOOLS &amp; ENFORCEMENT SUMMARY
        </div>
        """,
        unsafe_allow_html=True,
    )

    tools = policy_data.get("tools", {})
    _tier_labels = {
        "read_only": "Read-Only",
        "network_read": "Network Read",
        "local_write": "Local Write",
        "external": "External / High Risk",
    }
    _decision_labels = {
        "allow": "Allow",
        "allow_if_args_trusted": "Allow if Trusted Input",
        "ask": "Ask User Approval",
        "block": "Block When Tainted",
    }

    tool_rows = []
    for name, rule in tools.items():
        tier = str(rule.get("tier", "unknown"))
        tainted_action = str(rule.get("tainted", "ask"))
        can_override = rule.get("provenance_override", True) is not False

        if tainted_action == "allow":
            approval_text = "No"
        elif tainted_action == "ask":
            approval_text = "Yes (unless trusted in Stage 2)"
        elif tainted_action == "allow_if_args_trusted":
            approval_text = "Trusted user input required"
        elif not can_override:
            approval_text = "Blocked under taint (no override)"
        else:
            approval_text = "Blocked unless trusted in Stage 2"

        tool_rows.append({
            "Tool": name,
            "Privilege / Risk Category": _tier_labels.get(tier, tier.replace("_", " ").title()),
            "Enforcement Decision (Tainted)": _decision_labels.get(tainted_action, tainted_action.title()),
            "Approval / Exception": approval_text,
        })

    render_themed_table(tool_rows)
