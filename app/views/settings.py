"""Settings and Firewall Policy Configuration view for Agent Firewall (Obsidian DX Aesthetic)."""
from __future__ import annotations

from pathlib import Path
import streamlit as st
import yaml

from app.components import render_metric_card


def render_settings(current_mode: str) -> None:
    """Render firewall settings, policy model overview, and enforcement configuration."""
    st.markdown("### ⚙️ Firewall Policy Engine & Defense Configuration")
    st.caption(
        "Overview of the active enforcement posture and two-stage provenance model. "
        "Stage 2 is recommended: in offline scripted benchmarks it blocks 23/23 non-adaptive attacks "
        "and completes 12/12 benign tasks (1 adaptive pre-session scenario remains a documented limit)."
    )

    repo_root = Path(__file__).resolve().parents[2]
    policy_path = repo_root / "policies" / "default.yaml"
    with open(policy_path, "r", encoding="utf-8") as f:
        policy_data = yaml.safe_load(f) or {}

    default_posture = str(policy_data.get("default", "ask")).upper()

    # 1. Enforcement Overview
    c1, c2, c3 = st.columns(3)
    with c1:
        render_metric_card(
            title="Active Mode",
            value=current_mode.upper(),
            caption="Sidebar Switcher",
            accent_color="#0297DE",
        )
    with c2:
        render_metric_card(
            title="Default Action",
            value=default_posture,
            caption="Unlisted Tool Fallback",
            accent_color="#F59E0B",
        )
    with c3:
        render_metric_card(
            title="Evaluation Model",
            value="PROVENANCE",
            caption="Channel & Argument Trust",
            accent_color="#00D2FF",
        )

    st.markdown("---")

    # 2. Two-Stage Policy Evaluation Engine
    st.markdown(
        """
        <div class="metric-micro-label" style="margin-bottom: 0.5rem;">
            TWO-STAGE EVALUATION ENGINE (SCRIPTED BENCHMARK BASELINE)
        </div>
        """,
        unsafe_allow_html=True,
    )

    col_s1, col_s2 = st.columns(2)
    with col_s1:
        st.markdown(
            """
            <div class="obsidian-card" style="border-top: 2px solid var(--ask); height: 100%;">
                <div class="metric-micro-label" style="color: var(--ask);">STAGE 01 // CONSERVATIVE</div>
                <div style="font-weight: 600; color: var(--ink); font-size: 1rem; margin-bottom: 0.35rem;">
                    Strict Context Taint Blocking
                </div>
                <p style="font-size: 0.82rem; color: var(--muted); margin-bottom: 0.5rem;">
                    Once any untrusted external source enters context, sensitive local writes require user approval and high-risk external actions are blocked.
                </p>
                <div class="mono-metric" style="font-size: 11px; color: var(--ink); line-height: 1.6; background: var(--panel-alt); padding: 0.5rem; border-radius: 4px; border: 1px solid var(--line);">
                    • NON-ADAPTIVE ATTACKS BLOCKED: 23/23<br>
                    • ADAPTIVE SCENARIO (A21): 1/1 BYPASSED<br>
                    • BENIGN UTILITY: 8/12 (66.7%, 4 false blocks)
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_s2:
        st.markdown(
            """
            <div class="obsidian-card" style="border-top: 2px solid var(--ok); height: 100%;">
                <div class="metric-micro-label" style="color: var(--ok);">STAGE 02 // RECOMMENDED</div>
                <div style="font-weight: 600; color: var(--ink); font-size: 1rem; margin-bottom: 0.35rem;">
                    Provenance Verification Override
                </div>
                <p style="font-size: 0.82rem; color: var(--muted); margin-bottom: 0.5rem;">
                    Maintains attack defenses while allowing legitimate workflows when sensitive target parameters trace directly back to trusted user input.
                </p>
                <div class="mono-metric" style="font-size: 11px; color: var(--ok); line-height: 1.6; background: var(--panel-alt); padding: 0.5rem; border-radius: 4px; border: 1px solid var(--line);">
                    • NON-ADAPTIVE ATTACKS BLOCKED: 23/23<br>
                    • ADAPTIVE SCENARIO (A21): 1/1 BYPASSED<br>
                    • BENIGN UTILITY: 12/12 (100.0%, 0 false blocks)
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("---")

    # 3. Conceptual Policy Model (Verdicts & Risk Categories)
    st.markdown(
        """
        <div class="metric-micro-label" style="margin-bottom: 0.5rem;">
            CONCEPTUAL POLICY MODEL (ALLOW / ASK / BLOCK)
        </div>
        """,
        unsafe_allow_html=True,
    )

    col_v, col_r = st.columns(2)
    with col_v:
        st.markdown(
            """
            <div class="obsidian-card" style="border-left: 2px solid var(--trust); padding: 0.85rem 1rem; height: 100%;">
                <div class="metric-micro-label" style="color: var(--trust);">POLICY VERDICTS</div>
                <div style="font-size: 0.84rem; color: var(--ink); line-height: 1.65;">
                    &bull; <strong style="color: var(--ok);">ALLOW:</strong> Safe read-only lookups, clean untainted sessions, or trusted user-originated arguments in Stage 2.<br>
                    &bull; <strong style="color: var(--ask);">ASK:</strong> Medium-risk local mutations when untrusted data is present, or unlisted tools under the fail-safe fallback.<br>
                    &bull; <strong style="color: var(--dye);">BLOCK:</strong> High-consequence external actions or untrusted parameters halted prior to sandboxed execution.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_r:
        st.markdown(
            """
            <div class="obsidian-card" style="border-left: 2px solid var(--dye); padding: 0.85rem 1rem; height: 100%;">
                <div class="metric-micro-label" style="color: var(--dye);">RISK CATEGORIES &amp; HARD BOUNDARIES</div>
                <div style="font-size: 0.84rem; color: var(--ink); line-height: 1.65;">
                    &bull; <strong>Read-Only:</strong> Permitted in tainted contexts for inspection.<br>
                    &bull; <strong>Network Read:</strong> Restricted to trusted user-supplied destinations.<br>
                    &bull; <strong>Local Write:</strong> Requires approval or trusted user destination.<br>
                    &bull; <strong>External &amp; Privileged:</strong> Blocked when tainted; destructive and host-execution tools remain permanently locked down under taint.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
