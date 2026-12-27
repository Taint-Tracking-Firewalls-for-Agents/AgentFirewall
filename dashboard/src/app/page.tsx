"use client";

import React, { useState } from "react";
import Link from "next/link";
import { ArrowRight, CheckCircle2, ShieldAlert, ShieldCheck } from "lucide-react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { SecurityBadge } from "@/components/SecurityBadge";
import { CoverageBar } from "@/components/CoverageBar";
import { ProvenanceGraph } from "@/components/ProvenanceGraph";
import {
  formatAuditEventLabel,
  formatAuditTimestamp,
  getAuditTaintRoots,
} from "@/lib/format";

export default function CommandCenterPage() {
  const { overview, loading, refreshError, approveAction, revokeAction } = useCommandCenter();
  const [selectedEventSeq, setSelectedEventSeq] = useState<number | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const isPreview = overview?.source === "preview";
  const isLive = overview?.source === "live" && overview.engineReachable;
  const allow = overview?.enforcementTotals.allow ?? 0;
  const ask = overview?.enforcementTotals.ask ?? 0;
  const block = overview?.enforcementTotals.block ?? 0;
  const totalDecisions = allow + ask + block;
  const enforcedPct = totalDecisions > 0 ? Math.round(((allow + block) / totalDecisions) * 100) : 0;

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

  const activeCounts = overview?.coverage.counts ?? {
    PROTECTED: 0,
    "PARTIALLY PROTECTED": 0,
    UNPROTECTED: 0,
    UNVERIFIED: 1,
  };

  const selectedEvent =
    overview?.auditEvents.find((e) => e.seq === selectedEventSeq) ?? null;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
        <div>
          <h1 className="font-display font-black text-4xl lg:text-5xl leading-none uppercase tracking-wide">
            Command Center
          </h1>
          <p className="text-[12px] mt-1.5" style={{ color: "var(--muted)" }}>
            Know what influenced your AI. Control what it can do.
          </p>
        </div>
        {overview?.coverage && <SecurityBadge label={overview.coverage.status} />}
      </div>

      {/* Offline / error notice */}
      {(refreshError || (overview?.source === "offline" && overview.error)) && (
        <div
          role="alert"
          className="afw-panel p-3.5 text-[12px] flex items-start gap-2.5"
          style={{ borderColor: "var(--sec-block)", backgroundColor: "var(--sec-block-soft)" }}
        >
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-block)" }} />
          <div>
            <div className="font-semibold">Security Engine unavailable</div>
            <div style={{ color: "var(--muted)" }}>
              {refreshError || overview?.error} Protected routes fail closed. Switch to{" "}
              <strong>Preview</strong> in the top bar to explore illustrative fixtures.
            </div>
          </div>
        </div>
      )}

      {actionMsg && (
        <div className="afw-panel-alt px-3 py-2 text-[11px]">{actionMsg}</div>
      )}

      {/* KPI Row */}
      <section aria-label="Key metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="afw-panel p-4">
          <div className="text-[10px] uppercase tracking-widest" style={{ color: "var(--muted)" }}>
            Active Agents
          </div>
          <div className="font-display font-black text-4xl mt-1 leading-none">
            {loading && !overview ? "—" : overview?.inventory.length ?? 0}
          </div>
          <div className="text-[11px] mt-2" style={{ color: "var(--muted)" }}>
            {overview?.tools.length ?? 0} registered MCP tools
          </div>
        </div>

        <div className="afw-panel p-4">
          <div className="text-[10px] uppercase tracking-widest" style={{ color: "var(--muted)" }}>
            Observed Tasks
          </div>
          <div className="font-display font-black text-4xl mt-1 leading-none">
            {loading && !overview ? "—" : overview?.tasks.length ?? 0}
          </div>
          <div className="text-[11px] mt-2" style={{ color: "var(--muted)" }}>
            {runningTasks} running · {completedTasks} completed
          </div>
        </div>

        <div className="afw-panel p-4">
          <div className="text-[10px] uppercase tracking-widest" style={{ color: "var(--muted)" }}>
            Pending Approvals
          </div>
          <div
            className="font-display font-black text-4xl mt-1 leading-none"
            style={{ color: pendingApprovals.length > 0 ? "var(--sec-ask)" : "var(--ink)" }}
          >
            {loading && !overview ? "—" : pendingApprovals.length}
          </div>
          <div className="text-[11px] mt-2" style={{ color: "var(--muted)" }}>
            {overview?.operator.authenticated
              ? `Operator: ${overview.operator.operatorId}`
              : "Operator sign-in required"}
          </div>
        </div>

        <div className="afw-panel p-4">
          <div className="text-[10px] uppercase tracking-widest" style={{ color: "var(--muted)" }}>
            Enforcement Activity
          </div>
          <div className="font-display font-black text-4xl mt-1 leading-none">
            {totalDecisions > 0 ? `${enforcedPct}%` : "—"}
          </div>
          <div
            className="h-2 w-full rounded overflow-hidden flex mt-2 border"
            style={{ borderColor: "var(--line)", backgroundColor: "var(--panel-alt)" }}
          >
            {totalDecisions > 0 && (
              <>
                <div style={{ width: `${(allow / totalDecisions) * 100}%`, backgroundColor: "var(--sec-allow)" }} />
                <div style={{ width: `${(ask / totalDecisions) * 100}%`, backgroundColor: "var(--sec-ask)" }} />
                <div style={{ width: `${(block / totalDecisions) * 100}%`, backgroundColor: "var(--sec-block)" }} />
              </>
            )}
          </div>
          <div className="flex items-center gap-2.5 text-[10px] mt-1.5 font-semibold">
            <span style={{ color: "var(--sec-allow)" }}>ALLOW {allow}</span>
            <span style={{ color: "var(--sec-ask)" }}>ASK {ask}</span>
            <span style={{ color: "var(--sec-block)" }}>BLOCK {block}</span>
          </div>
        </div>
      </section>

      {/* Main 65 / 35 Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left column */}
        <div className="xl:col-span-8 space-y-4">
          {/* Task & Agent Activity Centerpiece */}
          <section className="afw-panel p-4 lg:p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-display font-bold text-xl uppercase tracking-wide">
                Agent Activity &amp; Live Tasks
              </h2>
              <Link
                href="/tasks"
                className="text-[11px] flex items-center gap-1 hover:underline"
                style={{ color: "var(--sec-trust)" }}
              >
                All tasks <ArrowRight className="w-3 h-3" />
              </Link>
            </div>

            {overview && overview.tasks.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11px] border-collapse">
                  <thead>
                    <tr className="border-b text-[10px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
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
                          <div className="text-[10px]" style={{ color: "var(--muted)" }}>
                            {task.stage}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <SecurityBadge label={task.status} />
                        </td>
                        <td className="py-2.5">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="truncate max-w-[200px]" style={{ color: "var(--muted)" }}>
                              {task.latest_action}
                            </span>
                            {task.latest_verdict && <SecurityBadge label={task.latest_verdict} />}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
                No live agent tasks observed yet. Start the engine and route MCP calls through{" "}
                <code>agentfirewall wrap</code>, or switch to <strong>Preview</strong> to view illustrative fixtures.
              </div>
            )}

            {/* Embedded Provenance Execution Trace */}
            <div className="pt-2 border-t" style={{ borderColor: "var(--line)" }}>
              <div className="flex items-center justify-between mb-2">
                <div className="text-[10px] uppercase tracking-widest font-semibold" style={{ color: "var(--muted)" }}>
                  Provenance Execution Trace {isPreview ? "(Preview Fixture)" : ""}
                </div>
                <Link
                  href="/provenance"
                  className="text-[10px] hover:underline"
                  style={{ color: "var(--sec-trust)" }}
                >
                  Open full graph →
                </Link>
              </div>
              <ProvenanceGraph nodes={overview?.provenanceNodes ?? []} compact />
            </div>
          </section>

          {/* Protection Coverage */}
          <section className="afw-panel p-4 lg:p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-display font-bold text-xl uppercase tracking-wide">
                Protection Coverage
              </h2>
              <SecurityBadge label={overview?.coverage.status ?? "UNVERIFIED"} />
            </div>
            <CoverageBar
              counts={activeCounts}
              reasons={overview?.coverage.reasons ?? []}
            />
          </section>
        </div>

        {/* Right column */}
        <div className="xl:col-span-4 space-y-4">
          {/* Decision Feed */}
          <section className="afw-panel p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-display font-bold text-xl uppercase tracking-wide">
                Decision Feed
              </h2>
              <Link
                href="/security"
                className="text-[11px] hover:underline"
                style={{ color: "var(--sec-trust)" }}
              >
                History →
              </Link>
            </div>

            {overview && overview.auditEvents.length > 0 ? (
              <div className="space-y-2">
                {overview.auditEvents.slice(0, 6).map((ev, idx) => {
                  const seq = ev.seq ?? idx;
                  const verdict = String(ev.verdict || "UNVERIFIED");
                  const expanded = selectedEventSeq === seq;
                  return (
                    <div
                      key={seq}
                      className="afw-panel-alt p-2.5 text-[11px] space-y-1.5"
                    >
                      <button
                        type="button"
                        onClick={() => setSelectedEventSeq(expanded ? null : seq)}
                        className="w-full text-left flex items-center justify-between gap-2 cursor-pointer"
                      >
                        <span className="truncate font-semibold">
                          <span
                            className="text-[10px] mr-1.5"
                            style={{ color: "var(--muted)" }}
                            title={ev.timestamp || undefined}
                          >
                            {formatAuditTimestamp(ev.timestamp, `#${seq}`)}
                          </span>
                          {formatAuditEventLabel(ev)}
                        </span>
                        <SecurityBadge label={verdict} />
                      </button>
                      <div className="text-[10px]" style={{ color: "var(--muted)" }}>
                        {ev.reason || ev.rule_id || "Recorded by engine"}
                      </div>
                      {expanded && (
                        <div className="pt-1.5 mt-1 border-t text-[10px] space-y-0.5" style={{ borderColor: "var(--line)" }}>
                          <div>Agent: {ev.principal_id || "unknown"}</div>
                          <div>Server: {ev.server_id || "unknown"}</div>
                          <div>Rule: {ev.rule_id || "none"}</div>
                          <div>Outcome: {ev.outcome || "not reported"}</div>
                          {getAuditTaintRoots(ev).length > 0 && (
                            <div>Taint roots: {getAuditTaintRoots(ev).join(", ")}</div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="afw-panel-alt p-4 text-[11px]" style={{ color: "var(--muted)" }}>
                {overview?.engineReachable && overview?.adminConfigured
                  ? "No audit events recorded in the current engine session yet."
                  : (
                    <>No audit events available. Connect an engine with <code>AGENTFIREWALL_ADMIN_TOKEN</code> configured on the BFF.</>
                  )}
              </div>
            )}

            {/* Quick approval row when real pending items exist */}
            {pendingApprovals.length > 0 && (
              <div className="pt-2 border-t space-y-2" style={{ borderColor: "var(--line)" }}>
                <div className="text-[10px] uppercase tracking-wider font-semibold" style={{ color: "var(--sec-ask)" }}>
                  Awaiting Operator ({pendingApprovals.length})
                </div>
                {pendingApprovals.slice(0, 2).map((ap) => (
                  <div key={ap.nonce} className="afw-panel-alt p-2.5 text-[10px] flex items-center justify-between gap-2">
                    <div className="truncate">
                      <div className="font-semibold">{ap.tool_name}</div>
                      <div style={{ color: "var(--muted)" }}>{ap.principal_id}</div>
                    </div>
                    {canMutate ? (
                      <div className="flex gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleQuickApprove(ap.nonce)}
                          className="px-2 py-0.5 rounded border font-semibold cursor-pointer"
                          style={{ borderColor: "var(--sec-allow)", color: "var(--sec-allow)" }}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleQuickRevoke(ap.nonce)}
                          className="px-2 py-0.5 rounded border font-semibold cursor-pointer"
                          style={{ borderColor: "var(--sec-block)", color: "var(--sec-block)" }}
                        >
                          Deny
                        </button>
                      </div>
                    ) : (
                      <Link href="/approvals" className="underline shrink-0" style={{ color: "var(--sec-trust)" }}>
                        {isPreview ? "Preview only" : "Sign in →"}
                      </Link>
                    )}
                  </div>
                ))}
              </div>
            )}
            {selectedEvent && (
              <div className="sr-only">Selected event {selectedEvent.seq}</div>
            )}
          </section>

          {/* System Health */}
          <section className="afw-panel p-4 space-y-3">
            <h2 className="font-display font-bold text-xl uppercase tracking-wide">
              System Health
            </h2>
            <div className="space-y-2.5 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2">
                  {isLive ? (
                    <ShieldCheck className="w-3.5 h-3.5" style={{ color: "var(--sec-allow)" }} />
                  ) : (
                    <ShieldAlert className="w-3.5 h-3.5" style={{ color: isPreview ? "var(--sec-ask)" : "var(--sec-block)" }} />
                  )}
                  Engine Connection
                </span>
                <SecurityBadge label={isLive ? "ALLOW" : isPreview ? "UNVERIFIED" : "UNPROTECTED"} />
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2">
                  <CheckCircle2
                    className="w-3.5 h-3.5"
                    style={{
                      color: (overview?.tools.length ?? 0) > 0 ? "var(--sec-allow)" : "var(--sec-unverified)",
                    }}
                  />
                  MCP Tools Registered
                </span>
                <span className="font-semibold">{overview?.tools.length ?? 0}</span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span>Audit Integrity</span>
                <span
                  className="font-semibold text-[10px] uppercase"
                  style={{
                    color:
                      overview?.health?.audit_integrity === "hmac-sha256"
                        ? "var(--sec-allow)"
                        : "var(--sec-ask)",
                  }}
                >
                  {overview?.health?.audit_integrity ?? "unknown"}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span>Authoritative Sessions</span>
                <span className="font-semibold">
                  {overview?.health?.authoritative_sessions ? "Enabled" : "Unavailable"}
                </span>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
