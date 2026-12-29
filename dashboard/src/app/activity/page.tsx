"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, Search } from "lucide-react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { EventInspectorDrawer } from "@/components/EventInspectorDrawer";
import { TaskStateBadge, VerdictBadge } from "@/components/StatusBadges";
import type { AuditEvent } from "@/lib/types";
import { formatAuditEventLabel, formatAuditTimestamp, getAuditTaintRoots } from "@/lib/format";

export default function ActivityPage() {
  const { overview } = useCommandCenter();
  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<"ALL" | "ALLOW" | "ASK" | "BLOCK">("ALL");
  const [inspected, setInspected] = useState<AuditEvent | null>(null);

  const events = overview?.auditEvents ?? [];
  const tasks = overview?.tasks ?? [];

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      const v = String(ev.verdict || "").toUpperCase();
      if (verdictFilter !== "ALL" && v !== verdictFilter) return false;
      if (!q) return true;
      const hay = [
        formatAuditEventLabel(ev),
        ev.principal_id,
        ev.server_id,
        ev.rule_id,
        ev.reason,
        ev.outcome,
        ...getAuditTaintRoots(ev),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [events, query, verdictFilter]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="font-display text-3xl font-bold tracking-tight">Activity</h1>
          <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
            Searchable decision log and live task overview. Click any row to inspect taint roots, rule ID, and outcome.
          </p>
        </div>
        <Link href="/tasks" className="afw-btn-secondary px-3 py-1.5 text-[12px] inline-flex items-center gap-1.5">
          Submit or manage tasks <ArrowRight className="w-3.5 h-3.5" />
        </Link>
      </div>

      {/* Filter Bar */}
      <div className="afw-panel p-3.5 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2" style={{ color: "var(--muted)" }} />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by tool, agent, rule, reason, or taint root..."
            aria-label="Filter activity log"
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border text-[12px]"
            style={{
              backgroundColor: "var(--panel-alt)",
              borderColor: "var(--line-strong)",
              color: "var(--ink)",
            }}
          />
        </div>
        <div className="flex items-center gap-1.5 text-[11px]" role="group" aria-label="Filter by verdict">
          {(["ALL", "ALLOW", "ASK", "BLOCK"] as const).map((v) => {
            const active = verdictFilter === v;
            return (
              <button
                key={v}
                type="button"
                aria-pressed={active}
                onClick={() => setVerdictFilter(v)}
                className="px-2.5 py-1.5 rounded-lg border font-semibold cursor-pointer transition-colors"
                style={{
                  backgroundColor: active ? "var(--brand-cta-bg)" : "var(--panel-alt)",
                  color: active ? "var(--brand-cta-ink)" : "var(--muted)",
                  borderColor: active ? "var(--brand-cta-border)" : "var(--line)",
                }}
              >
                {v}
              </button>
            );
          })}
        </div>
      </div>

      {/* Decision Log Table */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Policy Decisions ({filtered.length})
          </h2>
          {events.length > 0 && (
            <span className="text-[11px] font-mono" style={{ color: "var(--muted)" }}>
              Audit chain: {overview?.health?.audit_integrity ?? "unverified"}
            </span>
          )}
        </div>

        {filtered.length === 0 ? (
          <div className="afw-panel-alt p-5 text-[12px]" style={{ color: "var(--muted)" }}>
            {events.length === 0
              ? "No audit events recorded yet. Connect a running engine with AGENTFIREWALL_ADMIN_TOKEN configured, or switch to Preview."
              : "No decisions match your current search or verdict filter."}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table aria-label="Policy decisions" className="w-full text-left text-[12px] border-collapse">
              <thead>
                <tr className="border-b text-[11px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Tool / Event</th>
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 pr-3">Reason</th>
                  <th className="py-2">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev, idx) => (
                  <tr
                    key={ev.seq ?? idx}
                    onClick={() => setInspected(ev)}
                    tabIndex={0}
                    aria-label={`Inspect ${formatAuditEventLabel(ev)} (${String(ev.verdict || "UNKNOWN")}) by ${ev.principal_id || "unknown"}`}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setInspected(ev);
                      }
                    }}
                    className="border-b last:border-b-0 cursor-pointer hover:bg-[var(--panel-alt)] transition-colors"
                    style={{ borderColor: "var(--line)" }}
                  >
                    <td className="py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap" style={{ color: "var(--muted)" }} title={ev.timestamp || undefined}>
                      {formatAuditTimestamp(ev.timestamp, `#${ev.seq ?? idx}`)}
                    </td>
                    <td className="py-2.5 pr-3 font-semibold whitespace-nowrap">{formatAuditEventLabel(ev)}</td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">{ev.principal_id || "—"}</td>
                    <td className="py-2.5 pr-3">
                      <VerdictBadge verdict={String(ev.verdict || "UNKNOWN")} />
                    </td>
                    <td className="py-2.5 pr-3 max-w-[340px] truncate" style={{ color: "var(--muted)" }}>
                      {ev.reason || ev.rule_id || "—"}
                    </td>
                    <td className="py-2.5 font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                      {ev.outcome || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Active Tasks Summary */}
      {tasks.length > 0 && (
        <section className="afw-panel p-4 lg:p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Observed Tasks
            </h2>
            <Link href="/tasks" className="text-[12px] hover:underline" style={{ color: "var(--sec-trust)" }}>
              Manage tasks →
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table aria-label="Observed tasks" className="w-full text-left text-[12px] border-collapse">
              <thead>
                <tr className="border-b text-[11px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Task</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2">Latest Action</th>
                </tr>
              </thead>
              <tbody>
                {tasks.slice(0, 6).map((task) => (
                  <tr key={task.task_id} className="border-b last:border-b-0" style={{ borderColor: "var(--line)" }}>
                    <td className="py-2.5 pr-3 font-medium whitespace-nowrap">{task.agent_id}</td>
                    <td className="py-2.5 pr-3">{task.title}</td>
                    <td className="py-2.5 pr-3"><TaskStateBadge status={task.status} /></td>
                    <td className="py-2.5" style={{ color: "var(--muted)" }}>{task.latest_action}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <EventInspectorDrawer event={inspected} onClose={() => setInspected(null)} />
    </div>
  );
}
