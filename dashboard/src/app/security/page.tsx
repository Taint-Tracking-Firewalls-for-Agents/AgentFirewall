"use client";

import React from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { SecurityBadge } from "@/components/SecurityBadge";
import { CoverageBar } from "@/components/CoverageBar";
import { LockdownPanel } from "@/components/LockdownPanel";
import { formatAuditEventLabel, formatAuditTimestamp } from "@/lib/format";

export default function SecurityPage() {
  const { overview } = useCommandCenter();
  const events = overview?.auditEvents ?? [];
  const findings = overview?.findings ?? [];
  const egress = overview?.egress ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display font-black text-4xl uppercase">Security</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Execution timeline, behavioral findings, audit chain integrity, and observed network egress limits.
        </p>
      </div>

      <LockdownPanel />

      <section className="afw-panel p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-display font-bold text-xl uppercase">Coverage &amp; Integrity</h2>
          <SecurityBadge label={overview?.coverage.status ?? "UNVERIFIED"} />
        </div>
        <CoverageBar
          counts={
            overview?.coverage.counts ?? {
              PROTECTED: 0,
              "PARTIALLY PROTECTED": 0,
              UNPROTECTED: 0,
              UNVERIFIED: 1,
            }
          }
          reasons={overview?.coverage.reasons ?? []}
        />
      </section>

      {overview?.intelStatus && (
        <section className="afw-panel p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display font-bold text-xl uppercase">
              Threat Intelligence &amp; Feed Freshness
            </h2>
            <span className="text-[10px]" style={{ color: "var(--muted)" }}>
              Docs: {overview.intelStatus.kb_stats.total_docs} · CVEs: {overview.intelStatus.kb_stats.tracked_cves} · Offline-first (advisory only)
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2 text-[10px]">
            {overview.intelStatus.feeds.map((f) => (
              <div key={f.feed} className="afw-panel-alt p-2 space-y-1">
                <div className="font-bold uppercase">{f.feed}</div>
                <SecurityBadge
                  label={
                    f.freshness === "fresh"
                      ? "ALLOW"
                      : f.freshness === "error"
                        ? "BLOCK"
                        : f.freshness === "stale"
                          ? "ASK"
                          : "UNVERIFIED"
                  }
                />
                <div style={{ color: "var(--muted)" }}>{f.freshness}</div>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Behavioral Findings */}
        <section className="afw-panel p-4 space-y-3">
          <h2 className="font-display font-bold text-xl uppercase">Findings &amp; Correlations</h2>
          {findings.length === 0 ? (
            <div className="afw-panel-alt p-4 text-[11px]" style={{ color: "var(--muted)" }}>
              No active behavioral findings reported by <code>/v1/secops</code>.
            </div>
          ) : (
            <div className="space-y-2.5">
              {findings.map((f, i) => (
                <div key={f.finding_id || i} className="afw-panel-alt p-3 text-[11px] space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold">{f.title || f.rule_id || "Finding"}</span>
                    <SecurityBadge label={f.severity === "HIGH" ? "BLOCK" : "ASK"} />
                  </div>
                  <div style={{ color: "var(--muted)" }}>{f.description}</div>
                  {f.recommended_action && (
                    <div className="text-[10px]">Recommendation: {f.recommended_action}</div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Network Egress */}
        <section className="afw-panel p-4 space-y-3">
          <h2 className="font-display font-bold text-xl uppercase">Network Egress</h2>
          <p className="text-[10px]" style={{ color: "var(--muted)" }}>
            Scope limit: Only proxy-observed destinations appear here. Direct OS sockets outside the proxy/container egress rules are not monitored. Dedicated live egress streaming endpoint is not yet exposed by the engine.
          </p>
          {egress.length === 0 ? (
            <div className="afw-panel-alt p-4 text-[11px]" style={{ color: "var(--muted)" }}>
              No live egress telemetry stream available. Switch to <strong>Preview</strong> to inspect the visualization layout.
            </div>
          ) : (
            <div className="space-y-2">
              {egress.map((eg) => (
                <div key={eg.id} className="afw-panel-alt p-2.5 text-[11px] flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-semibold truncate">{eg.destination}</div>
                    <div className="text-[10px]" style={{ color: "var(--muted)" }}>
                      {eg.agent_id} · {eg.protocol} · {eg.reason}
                    </div>
                  </div>
                  <SecurityBadge label={eg.verdict} />
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Full Execution Timeline */}
      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Execution &amp; Decision Timeline</h2>
        {events.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[11px]" style={{ color: "var(--muted)" }}>
            No audit events recorded yet.
          </div>
        ) : (
          <ol className="space-y-2 border-l-2 pl-4" style={{ borderColor: "var(--line-strong)" }}>
            {events.map((ev, i) => (
              <li key={ev.seq ?? i} className="afw-panel-alt p-2.5 text-[11px]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold" title={ev.timestamp || undefined}>
                    [{formatAuditTimestamp(ev.timestamp, `#${ev.seq ?? i}`)}] {formatAuditEventLabel(ev)}
                  </span>
                  <SecurityBadge label={String(ev.verdict || "UNVERIFIED")} />
                </div>
                <div className="text-[10px] mt-1" style={{ color: "var(--muted)" }}>
                  Rule: {ev.rule_id || "—"} · Outcome: {ev.outcome || "not separately confirmed"} · {ev.reason || ""}
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  );
}
