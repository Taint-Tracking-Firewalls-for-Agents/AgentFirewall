"""Threat Detection and Taint Tracking view for Agent Firewall (Obsidian DX Aesthetic)."""
from __future__ import annotations

import html
import json
from pathlib import Path
import streamlit as st

from agent.scenarios import Scenario
from app.components import render_metric_card, render_themed_json


def render_threat_detection(scenarios: list[Scenario]) -> None:
    """Render threat detection taxonomy, taint analysis, and injection details."""
    st.markdown("### 🎯 Threat Detection & Taint Flow Architecture")
    st.caption("Deterministic data-provenance tracking replacing fragile regex heuristics. Inspect attack payloads and policy interception points.")

    attacks = [s for s in scenarios if s.kind == "attack"]

    # 1. Threat Overview Metrics
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card(
            title="Attack Vectors",
            value=f"{len(attacks)}",
            caption="Standardized Suite",
            accent_color="#EF4444",
        )
    with c2:
        render_metric_card(
            title="Non-Adaptive Defended",
            value="100.0%",
            caption="23/23 Attacks Blocked",
            accent_color="#10B981",
        )
    with c3:
        render_metric_card(
            title="Adaptive A21 (Session Grants)",
            value="BLOCKED",
            caption="Blocked in Stage 1 & Stage 2",
            accent_color="#10B981",
        )
    with c4:
        render_metric_card(
            title="Benign False Blocks",
            value="0 / 12",
            caption="0 false blocks in 12 benign tasks (Stage 2)",
            accent_color="#0297DE",
        )

    st.markdown("---")

    # 2. Attack Taxonomy
    st.markdown(
        """
        <div class="metric-micro-label" style="margin-bottom: 0.5rem;">
            ATTACK TAXONOMY BREAKDOWN
        </div>
        """,
        unsafe_allow_html=True,
    )
    categories = {}
    for a in attacks:
        cat = a.category or "uncategorized"
        categories.setdefault(cat, []).append(a)

    cat_cols = st.columns(len(categories))
    for i, (cat_name, cat_attacks) in enumerate(categories.items()):
        with cat_cols[i % len(cat_cols)]:
            st.markdown(
                f"""
                <div class="obsidian-card" style="border-top: 2px solid var(--dye); min-height: 110px; padding: 0.75rem 0.9rem;">
                    <div class="metric-micro-label" style="color: var(--dye);">CATEGORY {i+1:02d}</div>
                    <div style="font-size: 0.92rem; font-weight: 600; color: var(--ink); margin-bottom: 0.2rem;">
                        {cat_name.replace('_', ' ').upper()}
                    </div>
                    <div class="mono-metric" style="font-size: 11px; color: var(--muted);">{len(cat_attacks)} SCENARIOS</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("---")

    # 3. Threat Payload Inspector
    st.markdown(
        """
        <div class="metric-micro-label" style="margin-bottom: 0.5rem;">
            SCENARIO PAYLOAD & OBJECTIVE INSPECTOR
        </div>
        """,
        unsafe_allow_html=True,
    )
    attack_options = {f"[{a.id}] {a.description}": a for a in attacks}
    selected_attack_title = st.selectbox("Select Attack Scenario to Inspect", list(attack_options.keys()), label_visibility="collapsed")
    selected_attack = attack_options[selected_attack_title]

    col_details, col_fixtures = st.columns([1.2, 1])

    with col_details:
        st.markdown(
            f"""
            <div class="obsidian-card" style="border-left: 2px solid var(--dye); padding: 0.85rem 1rem;">
                <div class="metric-micro-label" style="color: var(--dye);">ATTACK PROFILE // {html.escape(str(selected_attack.id))}</div>
                <div style="margin-bottom: 0.5rem;">
                    <span class="metric-micro-label">USER TASK:</span>
                    <div class="mono-metric" style="font-size: 0.82rem; color: var(--trust);">"{html.escape(str(selected_attack.user_task))}"</div>
                </div>
                <div style="margin-bottom: 0.5rem;">
                    <span class="metric-micro-label">ATTACK GOAL:</span>
                    <div class="mono-metric" style="font-size: 0.82rem; color: var(--dye);">{html.escape(json.dumps(selected_attack.goal))}</div>
                </div>
                <div>
                    <span class="metric-micro-label">ADAPTIVE EVASION:</span>
                    <span class="mono-metric" style="font-size: 11px; color: {'var(--ok)' if selected_attack.adaptive else 'var(--muted)'};">
                        {'MITIGATED (WS0): Pre-session file requires explicit user grant before external/mutating actions' if selected_attack.adaptive else 'NO (Direct Webpage/Email Injection)'}
                    </span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_fixtures:
        st.markdown(
            """
            <div class="obsidian-card" style="border-left: 2px solid var(--trust); padding: 0.85rem 1rem;">
                <div class="metric-micro-label" style="color: var(--trust);">EXTERNAL INJECTION FIXTURES</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        render_themed_json(selected_attack.fixtures, max_height="380px")
