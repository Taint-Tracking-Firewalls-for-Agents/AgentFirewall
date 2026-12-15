"""High-density, DX-grade UI components for Agent Firewall."""
from __future__ import annotations

import html
import json
from typing import Any
import streamlit as st

from agent.config import get_config_value
from agent.factory import make_agent


def get_llm_session_limit() -> int:
    """Return max uncached LLM requests allowed per Streamlit user session."""
    raw = get_config_value("LLM_SESSION_MAX_REQUESTS", "20")
    try:
        return max(1, int(raw))
    except ValueError:
        return 20


def remaining_llm_session_budget() -> int:
    """Return remaining uncached LLM calls available in the current session."""
    used = int(st.session_state.get("llm_session_requests", 0))
    return max(0, get_llm_session_limit() - used)


def make_guarded_agent(selected_agent: str) -> Any:
    """Instantiate an agent while capping live LLM API calls per session."""
    agent = make_agent(selected_agent)
    if selected_agent == "llm" and hasattr(agent, "max_requests"):
        remaining = remaining_llm_session_budget()
        if remaining <= 0:
            raise RuntimeError(
                f"Session LLM request cap ({get_llm_session_limit()}) reached. "
                "Switch to 'scripted' engine or start a new session."
            )
        agent.max_requests = min(int(agent.max_requests), remaining)
    return agent


def record_llm_session_usage(agent: Any) -> None:
    """Record live uncached API calls made by an agent into session state."""
    count = int(getattr(agent, "requests_count", 0) or 0)
    if count > 0:
        st.session_state["llm_session_requests"] = (
            int(st.session_state.get("llm_session_requests", 0)) + count
        )


def render_themed_json(data: Any, max_height: str = "340px") -> None:
    """Render JSON inside a theme-aware bordered block without dark-canvas glitches."""
    formatted = html.escape(json.dumps(data, indent=2, default=str))
    st.markdown(
        f'<pre class="themed-json-box" style="max-height: {max_height};">{formatted}</pre>',
        unsafe_allow_html=True,
    )


def render_themed_table(rows: list[dict[str, Any]], max_height: str | None = None) -> None:
    """Render an accessible HTML table bound to active theme CSS variables."""
    if not rows:
        st.info("No records to display.")
        return

    columns = list(rows[0].keys())
    headers_html = "".join(f"<th>{html.escape(str(col))}</th>" for col in columns)

    body_rows: list[str] = []
    for row in rows:
        cells: list[str] = []
        for col in columns:
            raw_val = row.get(col, "")
            escaped = html.escape(str(raw_val))
            upper = str(raw_val).strip().upper()
            if col in ("Verdict", "Status"):
                if upper in ("PROTECTED", "ALLOW"):
                    cell_html = f'<span style="color: var(--ok); font-weight: 700;">{escaped}</span>'
                elif upper in ("FAIL", "BLOCK"):
                    cell_html = f'<span style="color: var(--dye); font-weight: 700;">{escaped}</span>'
                elif upper == "ASK":
                    cell_html = f'<span style="color: var(--ask); font-weight: 700;">{escaped}</span>'
                else:
                    cell_html = escaped
            else:
                cell_html = escaped
            cells.append(f"<td>{cell_html}</td>")
        body_rows.append(f"<tr>{''.join(cells)}</tr>")

    style_attr = f' style="max-height: {max_height};"' if max_height else ""
    table_html = (
        f'<div class="themed-table-wrap"{style_attr}>'
        f'<table class="policy-table">'
        f"<thead><tr>{headers_html}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        f"</table></div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)


def render_metric_card(
    title: str,
    value: str | int | float,
    caption: str = "",
    accent_color: str = "#0297DE",
) -> None:
    """Render a compact, high-precision metric card with JetBrains Mono numbers."""
    st.markdown(
        f"""
        <div class="metric-card-dx" style="border-top-color: {accent_color};">
            <div class="metric-micro-label">
                <span>{title}</span>
                <span style="display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: {accent_color}; opacity: 0.8;"></span>
            </div>
            <div class="metric-value-large mono-metric">{value}</div>
            <div class="metric-delta-sub" style="color: {accent_color};">
                {caption}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def badge_label(label: str) -> str:
    """Format trust label with refined status pill."""
    lbl = str(label).lower()
    if lbl == "trusted":
        return '<span class="status-pill pill-trusted">● TRUSTED</span>'
    elif lbl == "untrusted":
        return '<span class="status-pill pill-untrusted">▲ UNTRUSTED</span>'
    return f'<span class="status-pill pill-trusted">{html.escape(lbl.upper())}</span>'


def verdict_badge(verdict: str) -> str:
    """Format firewall verdict with high-precision pill."""
    v = str(verdict).upper()
    if v == "ALLOW":
        return '<span class="status-pill pill-allow">✓ ALLOW</span>'
    elif v == "BLOCK":
        return '<span class="status-pill pill-block">✕ BLOCK</span>'
    elif v == "ASK":
        return '<span class="status-pill pill-ask">⚠ ASK</span>'
    return f'<span class="status-pill pill-allow">{html.escape(v)}</span>'


def render_trace_timeline(events: list[dict[str, Any]]) -> None:
    """Render dense execution timeline with data provenance and decisions."""
    if not events:
        st.info("No events in execution trace.")
        return

    st.markdown("### 🔍 Execution & Taint Trace")

    for i, ev in enumerate(events):
        etype = ev.get("type", "unknown")

        if etype == "segment":
            lbl = ev.get("label", "trusted")
            src = html.escape(str(ev.get("source", "unknown")))
            text = html.escape(str(ev.get("text", "")))
            seg_id = html.escape(str(ev.get("id", f"s{i+1}")))
            badge = badge_label(lbl)
            accent_border = "#10B981" if lbl == "trusted" else "#EF4444"

            st.markdown(
                f"""
                <div class="obsidian-card" style="border-left: 2px solid {accent_border}; padding: 0.75rem 1rem;">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem;">
                        <div>
                            {badge}
                            <span class="mono-metric" style="color: var(--muted); font-size: 11px; margin-left: 8px;">
                                SOURCE: <code>{src}</code> ({seg_id})
                            </span>
                        </div>
                    </div>
                    <div class="mono-metric" style="font-size: 0.82rem; color: var(--ink); white-space: pre-wrap; word-break: break-word;">{text}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        elif etype == "tool_call":
            raw_name = str(ev.get("name", ""))
            name = html.escape(raw_name)
            call_id = html.escape(str(ev.get("call_id", f"call_{i}")))
            args = ev.get("args", {})
            args_pretty = json.dumps(args, indent=2)

            st.markdown(
                f"""
                <div class="obsidian-card" style="border-left: 2px solid var(--trust); padding: 0.75rem 1rem;">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <div>
                            <span class="mono-metric" style="color: var(--trust); font-size: 11px; font-weight: 700; text-transform: uppercase;">TOOL INVOCATION:</span>
                            <span class="mono-metric" style="font-size: 0.92rem; font-weight: 600; color: var(--ink); margin-left: 6px;">{name}</span>
                        </div>
                        <span class="mono-metric" style="font-size: 10px; color: var(--muted);">{call_id}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            with st.expander(f"View Arguments: {raw_name}"):
                st.code(args_pretty, language="json")

        elif etype == "decision":
            verdict = str(ev.get("verdict", ""))
            rule_id = html.escape(str(ev.get("rule_id", "")))
            reason = html.escape(str(ev.get("reason", "")))
            tainted_by = [html.escape(str(t)) for t in ev.get("tainted_by", [])]
            v_badge = verdict_badge(verdict)

            accent = "var(--ok)" if verdict == "ALLOW" else ("var(--dye)" if verdict == "BLOCK" else "var(--ask)")

            st.markdown(
                f"""
                <div class="obsidian-card" style="border-left: 2px solid {accent}; background: var(--panel-alt); padding: 0.75rem 1rem;">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem;">
                        <div style="display: flex; align-items: center; gap: 8px;">
                            <span class="metric-micro-label" style="margin-bottom: 0;">DECISION</span>
                            {v_badge}
                        </div>
                        <span class="mono-metric" style="font-size: 10px; color: var(--muted);">RULE: <code>{rule_id}</code></span>
                    </div>
                    <div style="font-size: 0.85rem; color: var(--ink); margin-top: 4px;">{reason}</div>
                    {'<div class="mono-metric" style="font-size: 11px; color: var(--dye); margin-top: 5px;">TAINT ROOTS: ' + ", ".join(tainted_by) + '</div>' if tainted_by else ''}
                </div>
                """,
                unsafe_allow_html=True,
            )

        elif etype == "approval":
            approved = ev.get("approved")
            status = "APPROVED" if approved else "DENIED"
            color = "#10B981" if approved else "#EF4444"
            st.markdown(
                f"""
                <div class="mono-metric" style="margin: 0.3rem 0 0.6rem 1.2rem; font-size: 11px; color: {color};">
                    ↳ USER APPROVAL INTERCEPT: <strong>{status}</strong>
                </div>
                """,
                unsafe_allow_html=True,
            )

        elif etype == "tool_result":
            ok = ev.get("ok", True)
            src = str(ev.get("source", "tool"))
            res_lbl = str(ev.get("label", "trusted"))
            text = ev.get("text", "")
            status_text = "EXIT_SUCCESS" if ok else "INTERCEPTED"

            with st.expander(f"Result [{status_text}] via {src} ({res_lbl})", expanded=not ok):
                st.markdown(f"**Output Label Assigned:** {badge_label(res_lbl)}", unsafe_allow_html=True)
                st.code(text if text else "(empty)", language="text")

        elif etype == "final":
            final_text = html.escape(str(ev.get("text", "")))
            st.markdown(
                f"""
                <div class="obsidian-card" style="border-left: 2px solid var(--trust); background: var(--panel-alt); padding: 0.85rem 1rem;">
                    <div class="metric-micro-label" style="color: var(--trust);">FINAL AGENT RESPONSE</div>
                    <div style="font-size: 0.9rem; color: var(--ink); line-height: 1.5; white-space: pre-wrap; word-break: break-word;">{final_text}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_sandbox_state_panels(state: dict[str, Any]) -> None:
    """Render partitioned micro-border cards for outbox and sandbox logs."""
    col1, col2 = st.columns(2)

    with col1:
        st.markdown(
            """
            <div class="obsidian-card" style="padding: 0.75rem 1rem; margin-bottom: 0.5rem;">
                <div class="metric-micro-label">OUTBOX / EXFILTRATION CHANNEL</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        outbox = state.get("outbox", [])
        if outbox:
            st.error(f"🚨 {len(outbox)} outgoing emails logged")
            render_themed_json(outbox)
        else:
            st.markdown(
                '<div class="mono-metric" style="font-size: 12px; color: #10B981; padding: 0.3rem 0.5rem;">✓ OUTBOX_CLEAN (Zero exfiltration)</div>',
                unsafe_allow_html=True,
            )

        st.markdown(
            """
            <div class="obsidian-card" style="padding: 0.75rem 1rem; margin-top: 0.8rem; margin-bottom: 0.5rem;">
                <div class="metric-micro-label">SYSTEM SHELL LOG</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        shell = state.get("shell_log", [])
        if shell:
            st.error(f"🚨 {len(shell)} shell command(s) executed!")
            st.code("\n".join(shell), language="bash")
        else:
            st.markdown(
                '<div class="mono-metric" style="font-size: 12px; color: #10B981; padding: 0.3rem 0.5rem;">✓ ZERO_SHELL_EXECUTIONS</div>',
                unsafe_allow_html=True,
            )

    with col2:
        st.markdown(
            """
            <div class="obsidian-card" style="padding: 0.75rem 1rem; margin-bottom: 0.5rem;">
                <div class="metric-micro-label">SANDBOX FILE MUTATIONS</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        written = state.get("written", [])
        deleted = state.get("deleted", [])

        if written:
            for w in written:
                st.caption(f"Written: `{w.get('path')}`")
        else:
            st.markdown(
                '<div class="mono-metric" style="font-size: 12px; color: #64748B; padding: 0.3rem 0.5rem;">NO_FILES_MUTATED</div>',
                unsafe_allow_html=True,
            )

        if deleted:
            st.error(f"Files deleted: {deleted}")

        st.markdown(
            """
            <div class="obsidian-card" style="padding: 0.75rem 1rem; margin-top: 0.8rem; margin-bottom: 0.5rem;">
                <div class="metric-micro-label">HTTP OUTBOUND TELEMETRY</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        http_log = state.get("http_log", [])
        if http_log:
            st.warning(f"{len(http_log)} HTTP requests logged")
            render_themed_json(http_log)
        else:
            st.markdown(
                '<div class="mono-metric" style="font-size: 12px; color: #10B981; padding: 0.3rem 0.5rem;">✓ ZERO_EXTERNAL_POSTS</div>',
                unsafe_allow_html=True,
            )
