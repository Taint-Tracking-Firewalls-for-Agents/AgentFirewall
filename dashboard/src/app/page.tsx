"use client";

import React, { useState } from "react";
import Link from "next/link";
import { ArrowRight, CheckCircle2, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { ProvenanceGraph } from "@/components/ProvenanceGraph";
import { EventInspectorDrawer } from "@/components/EventInspectorDrawer";
import {
  CoverageBadge,
  HealthPill,
  TaskStateBadge,
  VerdictBadge,
} from "@/components/StatusBadges";
import type { AuditEvent } from "@/lib/types";
import { formatAuditEventLabel, formatAuditTimestamp } from "@/lib/format";

export default function CommandCenterPage() {
  const { overview, loading, refreshError, approveAction, revokeAction } = useCommandCenter();
  const [inspectedEvent, setInspectedEvent] = useState<AuditEvent | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const isPreview = overview?.source === "preview";
  const isLive = overview?.source === "live" && overview.engineReachable;
  const allow = overview?.enforcementTotals.allow ?? 0;
  const ask = overview?.enforcementTotals.ask ?? 0;
  const block = overview?.enforcementTotals.block ?? 0;
  const totalDecisions = allow + ask + block;
  const coveragePct = totalDecisions > 0 ? Math.round(((allow + block) / totalDecisions) * 100) : 0;

  const pendingApprovals = overview?.approvals.filter((a) => a.status === "PENDING") ?? [];
  const runningTasks = overview?.tasks.filter((t) => t.status === "RUNNING").length ?? 0;
  const completedTasks = overview?.tasks.filter((t) => t.status === "COMPLETED").length ?? 0;

  const canMutate = isLive && Boolean(overview?.operator.authenticated);

  async function handleQuickApprove(nonce: string) {
    setActionMsg(null);
    const res = await approveAction(nonce);
    setActionMsg(res.ok ? `Approved ${nonce}` : `Error: ${res.error}`);
  }

  async function handleQuickRevoke(nonce: string) {
    setActionMsg(null);
    const res = await revokeAction(nonce);
    setActionMsg(res.ok ? `Revoked ${nonce}` : `Error: ${res.error}`);
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
        <div>
          <h1 className="font-display text-3xl lg:text-4xl font-bold tracking-tight uppercase">
            Command Center
          </h1>
          <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
            Know what influenced your AI. Control what it can do.
          </p>
        </div>
        {overview?.coverage && (
          <div className="self-start sm:self-auto">
            <CoverageBadge status={overview.coverage.status} />
          </div>
        )}
      </div>

      {/* Offline / First-Run Onboarding */}
      {(refreshError || (overview?.source === "offline" && overview.error)) && (
        <div
          role="alert"
          className="afw-panel p-4 text-[12px] flex flex-col md:flex-row md:items-center justify-between gap-4"
          style={{
            borderColor: "color-mix(in srgb, var(--sec-block) 45%, transparent)",
            backgroundColor: "var(--sec-block-soft)",
          }}
        >
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-block)" }} />
            <div>
              <div className="font-semibold text-[13px]">Security Engine unavailable</div>
              <div className="mt-0.5" style={{ color: "var(--muted)" }}>
                {refreshError || overview?.error} Protected routes fail closed.
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0 text-[11px]">
            <code className="px-2.5 py-1 rounded-md border font-mono" style={{ backgroundColor: "var(--panel)", borderColor: "var(--line)" }}>
              agentfirewall engine --production
            </code>
          </div>
        </div>
      )}

      {actionMsg && (
        <div
          role={actionMsg.startsWith("Error:") ? "alert" : "status"}
          aria-live={actionMsg.startsWith("Error:") ? "assertive" : "polite"}
          className="afw-panel-alt px-3.5 py-2 text-[12px]"
        >
          {actionMsg}
        </div>
      )}

      {/* 4 KPI Cards — matching uploaded Dark/Light Command Center references */}
      <section aria-label="Key metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="afw-panel p-4 lg:p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Active Agents
          </div>
          <div className="text-3xl font-bold tracking-tight mt-2 leading-none">
            {loading && !overview ? "—" : overview?.inventory.length ?? 0}
          </div>
          <div className="text-[12px] mt-2" style={{ color: "var(--muted)" }}>
            {overview?.tools.length ?? 0} registered tools
            {overview?.inventory.length
              ? ` • ${overview.inventory.filter((a) => a.coverage === "PROTECTED").length}/${overview.inventory.length} protected`
              : ""}
          </div>
        </div>

        <div className="afw-panel p-4 lg:p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Observed Tasks
          </div>
          <div className="text-3xl font-bold tracking-tight mt-2 leading-none">
            {loading && !overview ? "—" : overview?.tasks.length ?? 0}
          </div>
          <div className="text-[12px] mt-2" style={{ color: "var(--muted)" }}>
            {runningTasks} running • {completedTasks} completed
          </div>
        </div>

        <div className="afw-panel p-4 lg:p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Pending Approvals
          </div>
          <div
            className="text-3xl font-bold tracking-tight mt-2 leading-none"
            style={{ color: pendingApprovals.length > 0 ? "var(--sec-ask)" : "var(--ink)" }}
          >
            {loading && !overview ? "—" : pendingApprovals.length}
          </div>
          <div className="text-[12px] mt-2" style={{ color: "var(--muted)" }}>
            {overview?.operator.authenticated
              ? `Operator: ${overview.operator.operatorId}`
              : "Operator review required"}
          </div>
        </div>

        <div className="afw-panel p-4 lg:p-5">
          <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Protection Coverage
          </div>
          <div className="text-3xl font-bold tracking-tight mt-2 leading-none">
            {totalDecisions > 0 ? `${coveragePct}%` : "—"}
          </div>
          <div
            className="h-2 w-full rounded-full overflow-hidden mt-3"
            style={{ backgroundColor: "var(--panel-alt)", border: "1px solid var(--line)" }}
          >
            {totalDecisions > 0 && (
              <div
                style={{
                  width: `${coveragePct}%`,
                  height: "100%",
                  backgroundColor: "var(--brand-accent)",
                }}
              />
            )}
          </div>
          <div className="text-[11px] mt-2 font-mono" style={{ color: "var(--muted)" }}>
            {allow} ALLOW • {ask} ASK • {block} BLOCK
          </div>
        </div>
      </section>

      {/* Main Split: Provenance Trace + Activity Table (left 8) | Decision Feed + System Health (right 4) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div className="xl:col-span-8 space-y-4">
          {/* Provenance Execution Trace */}
          <section className="afw-panel p-4 lg:p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-[13px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
                Provenance Execution Trace {isPreview ? "(Preview Fixture)" : ""}
              </h2>
              <Link
                href="/provenance"
                className="text-[12px] inline-flex items-center gap-1 hover:underline"
                style={{ color: "var(--sec-trust)" }}
              >
                Full trace <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
            <ProvenanceGraph nodes={overview?.provenanceNodes ?? []} compact />
          </section>

          {/* Agent Activity & Live Tasks */}
          <section className="afw-panel p-4 lg:p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-[13px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
                Agent Activity &amp; Live Tasks
              </h2>
              <Link
                href="/activity"
                className="text-[12px] inline-flex items-center gap-1 hover:underline"
                style={{ color: "var(--sec-trust)" }}
              >
                View all <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            {overview && overview.tasks.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[12px] border-collapse">
                  <thead>
                    <tr className="border-b text-[11px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                      <th className="py-2 pr-3">Agent</th>
                      <th className="py-2 pr-3">Task / Action</th>
                      <th className="py-2 pr-3">State</th>
                      <th className="py-2">Latest Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.tasks.slice(0, 5).map((task) => (
                      <tr key={task.task_id} className="border-b last:border-b-0" style={{ borderColor: "var(--line)" }}>
                        <td className="py-2.5 pr-3 font-semibold whitespace-nowrap">{task.agent_id}</td>
                        <td className="py-2.5 pr-3">
                          <div>{task.title}</div>
                          <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                            {task.stage}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <TaskStateBadge status={task.status} />
                        </td>
                        <td className="py-2.5" style={{ color: "var(--muted)" }}>
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="truncate max-w-[230px]">{task.latest_action}</span>
                            {task.latest_verdict && <VerdictBadge verdict={task.latest_verdict} />}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="afw-panel-alt p-4 text-[12px] space-y-2" style={{ color: "var(--muted)" }}>
                <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--ink)" }}>
                  <Terminal className="w-4 h-4" style={{ color: "var(--brand-accent)" }} />
                  Quick Start Checklist
                </div>
                <ol className="list-decimal list-inside space-y-1">
                  <li>Initialize local storage &amp; secrets: <code>agentfirewall init</code></li>
                  <li>Start the Security Engine: <code>agentfirewall engine --production</code></li>
                  <li>Wrap stdio MCP configs: <code>agentfirewall wrap --dry-run</code></li>
                  <li>Verify coverage: <code>agentfirewall status</code></li>
                </ol>
              </div>
            )}
          </section>
        </div>

        {/* Right Rail: Decision Feed + System Health */}
        <div className="xl:col-span-4 space-y-4">
          <section className="afw-panel p-4 lg:p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-[13px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
                Decision Feed
              </h2>
              <Link href="/activity" className="text-[12px] hover:underline" style={{ color: "var(--sec-trust)" }}>
                Inspect →
              </Link>
            </div>

            {overview && overview.auditEvents.length > 0 ? (
              <div className="divide-y" style={{ borderColor: "var(--line)" }}>
                {overview.auditEvents.slice(0, 6).map((ev, idx) => (
                  <button
                    key={ev.seq ?? idx}
                    type="button"
                    onClick={() => setInspectedEvent(ev)}
                    className="w-full text-left py-3 first:pt-1 last:pb-1 space-y-1 cursor-pointer hover:opacity-85 transition-opacity border-b last:border-b-0"
                    style={{ borderColor: "var(--line)" }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-semibold truncate">
                        <span className="font-mono text-[11px] mr-1.5" style={{ color: "var(--muted)" }} title={ev.timestamp || undefined}>
                          {formatAuditTimestamp(ev.timestamp, `#${ev.seq ?? idx}`)}
                        </span>
                        • {formatAuditEventLabel(ev)}
                      </span>
                      <VerdictBadge verdict={String(ev.verdict || "UNKNOWN")} />
                    </div>
                    <div className="text-[11px] line-clamp-2" style={{ color: "var(--muted)" }}>
                      {ev.reason || ev.rule_id || "Recorded by Security Engine"}
                    </div>
                  </button>
                ))}
              </div>
            ) : (
              <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
                {overview?.engineReachable && overview?.adminConfigured
                  ? "No audit events recorded in this session yet."
                  : (
                    <>Connect an engine with <code>AGENTFIREWALL_ADMIN_TOKEN</code> configured on the BFF.</>
                  )}
              </div>
            )}

            {pendingApprovals.length > 0 && (
              <div className="pt-3 border-t space-y-2" style={{ borderColor: "var(--line)" }}>
                <div className="text-[11px] uppercase tracking-wider font-semibold" style={{ color: "var(--sec-ask)" }}>
                  Awaiting Operator ({pendingApprovals.length})
                </div>
                {pendingApprovals.slice(0, 2).map((ap) => (
                  <div key={ap.nonce} className="afw-panel-alt p-2.5 text-[11px] flex items-center justify-between gap-2">
                    <div className="truncate">
                      <div className="font-semibold">{ap.tool_name}</div>
                      <div style={{ color: "var(--muted)" }}>{ap.principal_id}</div>
                    </div>
                    {canMutate ? (
                      <div className="flex gap-1.5 shrink-0">
                        <button
                          type="button"
                          aria-label={`Approve ${ap.tool_name} for ${ap.principal_id}`}
                          onClick={() => void handleQuickApprove(ap.nonce)}
                          className="px-2 py-0.5 rounded-md border font-semibold cursor-pointer"
                          style={{ borderColor: "var(--sec-allow)", color: "var(--sec-allow)" }}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          aria-label={`Deny ${ap.tool_name} for ${ap.principal_id}`}
                          onClick={() => void handleQuickRevoke(ap.nonce)}
                          className="px-2 py-0.5 rounded-md border font-semibold cursor-pointer"
                          style={{ borderColor: "var(--sec-block)", color: "var(--sec-block)" }}
                        >
                          Deny
                        </button>
                      </div>
                    ) : (
                      <Link href="/approvals" className="underline shrink-0" style={{ color: "var(--sec-trust)" }}>
                        {isPreview ? "Preview" : "Sign in →"}
                      </Link>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="afw-panel p-4 lg:p-5 space-y-3">
            <h2 className="text-[13px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
              System Health
            </h2>
            <div className="space-y-3 text-[12px]">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2" style={{ color: "var(--muted)" }}>
                  {isLive ? (
                    <ShieldCheck className="w-4 h-4" style={{ color: "var(--sec-allow)" }} />
                  ) : (
                    <ShieldAlert className="w-4 h-4" style={{ color: isPreview ? "var(--sec-ask)" : "var(--sec-block)" }} />
                  )}
                  Engine Connection
                </span>
                <HealthPill
                  state={isLive ? "online" : isPreview ? "preview" : "offline"}
                  label={isLive ? "Connected" : isPreview ? "Preview" : "Offline"}
                />
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2" style={{ color: "var(--muted)" }}>
                  <CheckCircle2
                    className="w-4 h-4"
                    style={{ color: (overview?.tools.length ?? 0) > 0 ? "var(--sec-allow)" : "var(--sec-unverified)" }}
                  />
                  MCP Tools Registered
                </span>
                <span className="font-semibold font-mono">{overview?.tools.length ?? 0}</span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span style={{ color: "var(--muted)" }}>Audit Integrity</span>
                <span
                  className="font-mono font-semibold text-[11px] uppercase"
                  style={{
                    color: overview?.health?.audit_integrity === "hmac-sha256" ? "var(--sec-allow)" : "var(--sec-ask)",
                  }}
                >
                  {overview?.health?.audit_integrity === "hmac-sha256"
                    ? "HMAC-SHA256 VERIFIED"
                    : overview?.health?.audit_integrity ?? "unverified"}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span style={{ color: "var(--muted)" }}>Authoritative Sessions</span>
                <span className="font-semibold">
                  {overview?.health?.authoritative_sessions ? "Enabled" : "Unavailable"}
                </span>
              </div>
            </div>
          </section>
        </div>
      </div>

      <EventInspectorDrawer event={inspectedEvent} onClose={() => setInspectedEvent(null)} />
    </div>
  );
}
