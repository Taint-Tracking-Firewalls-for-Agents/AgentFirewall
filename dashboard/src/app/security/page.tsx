"use client";

import React from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { CoverageBar } from "@/components/CoverageBar";
import { LockdownPanel } from "@/components/LockdownPanel";
import {
  CoverageBadge,
  HealthPill,
  SeverityBadge,
  VerdictBadge,
} from "@/components/StatusBadges";
import { formatAuditEventLabel, formatAuditTimestamp } from "@/lib/format";

export default function SecurityPage() {
  const { overview } = useCommandCenter();
  const events = overview?.auditEvents ?? [];
  const findings = overview?.findings ?? [];
  const egress = overview?.egress ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Security</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Emergency lockdown, coverage integrity, behavioral findings, threat-intelligence freshness, and proxy-observed egress.
        </p>
      </div>

      <LockdownPanel />

      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Coverage &amp; Integrity
          </h2>
          <CoverageBadge status={overview?.coverage.status ?? "UNVERIFIED"} />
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
        <section className="afw-panel p-4 lg:p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Threat Intelligence &amp; Feed Freshness (Advisory Only)
            </h2>
            <span className="text-[11px] font-mono" style={{ color: "var(--muted)" }}>
              Docs: {overview.intelStatus.kb_stats.total_docs} · CVEs: {overview.intelStatus.kb_stats.tracked_cves} ·{" "}
              {overview.intelStatus.kb_stats.is_neural
                ? `Neural ONNX (${overview.intelStatus.kb_stats.model_name ?? "local"}, ${overview.intelStatus.kb_stats.dim ?? "?"}d) + FTS5 RRF`
                : `Local projected (${overview.intelStatus.kb_stats.dim ?? "?"}d) + FTS5 RRF`}
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px]">
            {overview.intelStatus.feeds.map((f) => (
              <div key={f.feed} className="afw-panel-alt p-2.5 space-y-1.5">
                <div className="font-bold uppercase text-[10px]">{f.feed}</div>
                <HealthPill
                  state={
                    f.freshness === "fresh"
                      ? "online"
                      : f.freshness === "error"
                        ? "offline"
                        : "warn"
                  }
                  label={f.freshness}
                />
              </div>
            ))}
          </div>
          <p className="text-[11px]" style={{ color: "var(--muted)" }}>
            Refresh manually with opt-in CLI <code>agentfirewall intel-sync --dry-run</code>. Threat intel never overrides deterministic ALLOW/ASK/BLOCK.
          </p>
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Behavioral Findings */}
        <section className="afw-panel p-4 lg:p-5 space-y-3">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Findings &amp; Correlations
          </h2>
          {findings.length === 0 ? (
            <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
              No active behavioral findings reported by <code>/v1/secops</code>.
            </div>
          ) : (
            <div className="space-y-2.5">
              {findings.map((f, i) => (
                <div key={f.finding_id || i} className="afw-panel-alt p-3.5 text-[12px] space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">{f.title || f.rule_id || "Finding"}</span>
                    <SeverityBadge severity={f.severity || "MEDIUM"} />
                  </div>
                  <div style={{ color: "var(--muted)" }}>{f.description}</div>
                  {f.recommended_action && (
                    <div className="text-[11px]">Recommendation: {f.recommended_action}</div>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Network Egress (aligned honestly across /security and /settings) */}
        <section className="afw-panel p-4 lg:p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Network Egress (proxy_observed_only)
            </h2>
            <HealthPill state={overview?.capabilityStatus.liveNetworkEgressStream ? "online" : "warn"} label="Proxy-only" />
          </div>
          <p className="text-[11px]" style={{ color: "var(--muted)" }}>
            Backed by <code>GET /v1/egress</code> (<code>proxy_observed_only</code>). Only destinations passing through the proxy appear here; direct OS sockets outside proxy/container egress rules are not monitored.
          </p>
          {egress.length === 0 ? (
            <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
              No proxy-observed egress events yet. Switch to <strong>Preview</strong> to inspect the layout.
            </div>
          ) : (
            <div className="space-y-2">
              {egress.map((eg) => (
                <div key={eg.id} className="afw-panel-alt p-3 text-[12px] flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-mono text-[11px] font-semibold truncate">{eg.destination}</div>
                    <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                      {eg.agent_id} · {eg.protocol} · {eg.reason}
                    </div>
                  </div>
                  <VerdictBadge verdict={eg.verdict} />
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Execution & Decision Timeline */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          Execution &amp; Decision Timeline
        </h2>
        {events.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            No audit events recorded yet.
          </div>
        ) : (
          <ol className="space-y-2 border-l-2 pl-4" style={{ borderColor: "var(--line-strong)" }}>
            {events.slice(0, 20).map((ev, i) => (
              <li key={ev.seq ?? i} className="afw-panel-alt p-3 text-[12px]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold" title={ev.timestamp || undefined}>
                    <span className="font-mono text-[11px] mr-2" style={{ color: "var(--muted)" }}>
                      {formatAuditTimestamp(ev.timestamp, `#${ev.seq ?? i}`)}
                    </span>
                    {formatAuditEventLabel(ev)}
                  </span>
                  <VerdictBadge verdict={String(ev.verdict || "UNKNOWN")} />
                </div>
                <div className="text-[11px] mt-1" style={{ color: "var(--muted)" }}>
                  Rule: <code>{ev.rule_id || "—"}</code> · Outcome: {ev.outcome || "not separately confirmed"} · {ev.reason || ""}
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  );
}
