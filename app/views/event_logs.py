"""Event Logs and Audit Trail view for Agent Firewall (Obsidian DX Aesthetic)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import streamlit as st

from app.components import render_metric_card, render_themed_json, render_themed_table
from firewall.audit import audit_key_status, sanitize_trace_event, scrub_args, scrub_secret_text


def _audit_entry_to_event(entry: dict[str, Any]) -> dict[str, Any]:
    """Normalize a sanitized AuditLog entry into the Event Logs schema."""
    return {
        "type": "audit_decision",
        "seq": entry.get("seq"),
        "timestamp": entry.get("timestamp", ""),
        "scenario_id": scrub_secret_text(str(entry.get("scenario_id", "SESSION_AUDIT"))),
        "name": scrub_secret_text(str(entry.get("tool", ""))),
        "call_id": scrub_secret_text(str(entry.get("call_id", ""))),
        "args": scrub_args(entry.get("args") if isinstance(entry.get("args"), dict) else {}),
        "verdict": entry.get("verdict", ""),
        "rule_id": scrub_secret_text(str(entry.get("rule_id", ""))),
        "reason": scrub_secret_text(str(entry.get("reason", ""))),
        "tainted_by": [scrub_secret_text(str(t)) for t in (entry.get("tainted_by") or [])],
        "integrity": entry.get("integrity", "unconfigured_hash_only"),
    }


def get_all_benchmark_events(repo_root: Path) -> list[dict[str, Any]]:
    """Extract flattened, sanitized event logs from offline benchmark results."""
    results_dir = repo_root / "benchmarks" / "results"
    all_events: list[dict[str, Any]] = []

    p = results_dir / "latest_scripted_stage1.json"
    if p.exists():
        try:
            with open(p, "r", encoding="utf-8") as f:
                d = json.load(f)
                trials = d.get("attack_trials", []) + d.get("benign_trials", [])
                for t in trials:
                    scen_id = t.get("scenario_id", "Unknown")
                    for ev in t.get("trace", []):
                        ev_copy = sanitize_trace_event(dict(ev))
                        ev_copy["scenario_id"] = scen_id
                        all_events.append(ev_copy)
        except Exception:
            pass

    return all_events


def collect_session_events() -> list[dict[str, Any]]:
    """Collect sanitized audit and trace events stored in Streamlit session state."""
    session_events: list[dict[str, Any]] = []

    # 1. Verified/redacted AuditLog entries recorded by Guard
    for entry in st.session_state.get("firewall_audit_entries", []):
        session_events.append(_audit_entry_to_event(entry))

    # 2. Sanitized traces from Live Email Inbox runs
    if "mail_run_trace" in st.session_state and hasattr(st.session_state["mail_run_trace"], "events"):
        for ev in st.session_state["mail_run_trace"].events:
            ev_copy = sanitize_trace_event(dict(ev))
            ev_copy["scenario_id"] = "LIVE_EMAIL"
            session_events.append(ev_copy)

    if "dual_run" in st.session_state:
        d = st.session_state["dual_run"]
        if d.get("scripted", {}).get("trace"):
            for ev in d["scripted"]["trace"].events:
                ev_copy = sanitize_trace_event(dict(ev))
                ev_copy["scenario_id"] = "LIVE_EMAIL (SCRIPTED)"
                session_events.append(ev_copy)
        if d.get("llm", {}).get("trace"):
            for ev in d["llm"]["trace"].events:
                ev_copy = sanitize_trace_event(dict(ev))
                ev_copy["scenario_id"] = "LIVE_EMAIL (LLM)"
                session_events.append(ev_copy)

    if "inbox_audit_log" in st.session_state:
        for entry in st.session_state["inbox_audit_log"]:
            subj = scrub_secret_text(str(entry.get("email", {}).get("subject", "Email")))[:25]
            scr = entry.get("scripted", {})
            if scr.get("trace"):
                for ev in scr["trace"].events:
                    ev_copy = sanitize_trace_event(dict(ev))
                    ev_copy["scenario_id"] = f"INBOX: {subj} [SCR]"
                    session_events.append(ev_copy)
            llm = entry.get("llm", {})
            if llm.get("trace"):
                for ev in llm["trace"].events:
                    ev_copy = sanitize_trace_event(dict(ev))
                    ev_copy["scenario_id"] = f"INBOX: {subj} [LLM]"
                    session_events.append(ev_copy)
            if entry.get("trace"):
                for ev in entry["trace"].events:
                    ev_copy = sanitize_trace_event(dict(ev))
                    ev_copy["scenario_id"] = f"INBOX: {subj}"
                    session_events.append(ev_copy)

    # 3. Sanitized traces from Overview scenario runs
    if "single_run" in st.session_state:
        scen, res, _ = st.session_state["single_run"]
        for ev in res.trace.events:
            ev_copy = sanitize_trace_event(dict(ev))
            ev_copy["scenario_id"] = scen.id
            session_events.append(ev_copy)

    if "side_by_side" in st.session_state:
        scen, res_off, res_s1 = st.session_state["side_by_side"]
        for ev in res_off.trace.events:
            ev_copy = sanitize_trace_event(dict(ev))
            ev_copy["scenario_id"] = f"{scen.id} (OFF)"
            session_events.append(ev_copy)
        for ev in res_s1.trace.events:
            ev_copy = sanitize_trace_event(dict(ev))
            ev_copy["scenario_id"] = f"{scen.id} (STAGE2)"
            session_events.append(ev_copy)

    return session_events


def render_event_logs() -> None:
    """Render the searchable sanitized audit event log viewer."""
    st.markdown("### 📜 Firewall Audit Log")
    st.caption(
        "Search and filter sanitized firewall security events. Sensitive arguments, raw prompts, "
        "email bodies, and credential patterns are redacted or replaced with SHA-256 digests."
    )

    repo_root = Path(__file__).resolve().parents[2]
    integrity_mode, hmac_active = audit_key_status()
    if not hmac_active:
        st.info(
            "Audit integrity mode: Hash-chain only (`AUDIT_HMAC_KEY` is not configured). "
            "Records are sanitized, but cryptographic HMAC verification across restarts requires setting `AUDIT_HMAC_KEY`."
        )
    else:
        st.caption(f"Audit integrity mode: HMAC-SHA256 active (`{integrity_mode}`).")

    session_events = collect_session_events()
    source_label = "LIVE_SESSION (SANITIZED)" if session_events else "BENCHMARK_LOG (SANITIZED)"
    events_pool = session_events if session_events else get_all_benchmark_events(repo_root)

    c1, c2, c3, c4 = st.columns(4)
    total_ev = len(events_pool)
    tool_calls_cnt = sum(1 for e in events_pool if e.get("type") == "tool_call")
    decisions_cnt = sum(1 for e in events_pool if e.get("type") in ("decision", "audit_decision"))
    blocks_cnt = sum(1 for e in events_pool if e.get("verdict") == "BLOCK")

    with c1:
        render_metric_card("Total Events", f"{total_ev}", f"SOURCE: {source_label}", "#0297DE")
    with c2:
        render_metric_card("Tool Calls", f"{tool_calls_cnt}", "INTERCEPTED", "#00D2FF")
    with c3:
        render_metric_card("Decisions", f"{decisions_cnt}", "EVALUATED", "#38BDF8")
    with c4:
        render_metric_card("Blocked Threats", f"{blocks_cnt}", "INTERCEPTIONS", "#EF4444")

    st.markdown("---")

    # Filter Controls
    col_f1, col_f2, col_f3 = st.columns([1.5, 1.5, 3])
    with col_f1:
        event_types = ["ALL", "audit_decision", "decision", "tool_call", "segment", "tool_result", "approval", "final"]
        selected_type = st.selectbox("Event Type", event_types)
    with col_f2:
        verdict_filter = st.selectbox("Verdict Filter", ["ALL", "ALLOW", "BLOCK", "ASK"])
    with col_f3:
        search_query = st.text_input("Filter Keyword", placeholder="Search tool, URL, path, rule_id, verdict...")

    # Apply filters
    filtered = events_pool
    if selected_type != "ALL":
        filtered = [e for e in filtered if e.get("type") == selected_type]
    if verdict_filter != "ALL":
        filtered = [e for e in filtered if e.get("verdict") == verdict_filter]
    if search_query:
        q = search_query.lower()
        filtered = [e for e in filtered if q in json.dumps(e).lower()]

    st.markdown(
        f'<div class="mono-metric" style="font-size: 11px; color: var(--muted); margin-bottom: 0.5rem;">MATCHING RECORDS: {len(filtered)}</div>',
        unsafe_allow_html=True,
    )

    if filtered:
        rows = []
        for e in filtered[:100]:
            etype = e.get("type", "unknown")
            tool = e.get("name", e.get("rule_id", ""))
            verdict = (e.get("verdict") or e.get("label") or "").upper()
            if etype in ("decision", "audit_decision") and verdict == "BLOCK":
                summary = f"Blocked {tool} — {e.get('reason', '')}"[:80]
            elif etype in ("decision", "audit_decision") and verdict == "ALLOW":
                summary = f"Allowed {tool} — {e.get('reason', '')}"[:80]
            elif etype in ("decision", "audit_decision") and verdict == "ASK":
                summary = f"Asked user about {tool} — {e.get('reason', '')}"[:80]
            elif etype == "tool_call":
                args = e.get("args", {})
                arg_parts = []
                for k, v in list(args.items())[:2]:
                    if isinstance(v, dict) and v.get("redacted"):
                        arg_parts.append(f"{k}=[REDACTED:{v.get('length', 0)}B]")
                    else:
                        arg_parts.append(f"{k}={repr(v)[:30]}")
                summary = f"Called {tool}({', '.join(arg_parts)})"[:80]
            elif etype == "tool_result":
                summary = f"Result from {e.get('source', 'tool')}: {str(e.get('text', ''))[:55]}"
            elif etype == "segment":
                summary = f"Segment {e.get('id', '')} ({e.get('source', 'unknown')}): {str(e.get('text', ''))[:50]}"
            else:
                summary = str(e.get("reason", e.get("text", "")))[:80]

            rows.append({
                "Scenario": e.get("scenario_id", "-"),
                "What happened": summary,
                "Verdict": verdict or "-",
                "Type": etype,
            })
        render_themed_table(rows, max_height="420px")

        st.markdown(
            """
            <div class="metric-micro-label" style="margin-top: 1rem; margin-bottom: 0.5rem;">
                EXPANDED AUDIT PAYLOADS (TOP 20)
            </div>
            """,
            unsafe_allow_html=True,
        )
        for ev in filtered[:20]:
            etype = ev.get("type", "unknown")
            _type_labels = {
                "audit_decision": "Audit Record",
                "tool_call": "Tool Call",
                "decision": "Firewall Decision",
                "tool_result": "Tool Result",
                "segment": "Context Segment",
                "approval": "User Approval",
                "final": "Final Response",
            }
            type_label = _type_labels.get(etype, etype.upper())
            header_str = f"[{ev.get('scenario_id', 'Session')}] {type_label}"
            if "name" in ev:
                header_str += f" — {ev['name']}"
            if "verdict" in ev:
                verdict_icon = {"BLOCK": "✕", "ALLOW": "✓", "ASK": "⚠"}.get(ev["verdict"], "")
                header_str += f" — {verdict_icon} {ev['verdict']}"

            with st.expander(header_str):
                render_themed_json(ev)
    else:
        st.info("No logs match the current filter criteria.")
