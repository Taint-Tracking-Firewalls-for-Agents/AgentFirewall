"use client";

import React from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { TrustBadge, VerdictBadge } from "@/components/StatusBadges";
import type { RegisteredTool } from "@/lib/types";

function renderEngineVerdict(tool: RegisteredTool): { verdict: string; source: string } {
  if (tool.default_tainted_verdict) {
    return {
      verdict: String(tool.default_tainted_verdict).toUpperCase(),
      source: "engine-resolved",
    };
  }
  return {
    verdict: "UNVERIFIED",
    source: "pending engine upgrade",
  };
}

export default function PoliciesPage() {
  const { overview } = useCommandCenter();
  const tools = overview?.tools ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Policies</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Read-only inspection of active YAML policy metadata and engine-resolved MCP tool verdicts. The UI never independently authorizes tool calls or guesses policy decisions.
        </p>
      </div>

      <section className="afw-panel p-4 lg:p-5 grid grid-cols-1 md:grid-cols-3 gap-4 text-[12px]">
        <div>
          <div className="text-[11px] uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
            Policy Version
          </div>
          <div className="font-bold text-xl mt-1">{overview?.health?.policy_version ?? "unavailable"}</div>
        </div>
        <div className="md:col-span-2">
          <div className="text-[11px] uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
            Policy SHA-256 Fingerprint
          </div>
          <div className="font-mono text-[12px] break-all mt-1.5" style={{ color: "var(--muted)" }}>
            {overview?.health?.policy_sha256 ?? "unavailable"}
          </div>
        </div>
      </section>

      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          Registered Tool Matrix ({tools.length})
        </h2>
        {tools.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            Zero registered MCP tools reported by <code>GET /v1/tools</code>.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px] border-collapse">
              <thead>
                <tr className="border-b text-[11px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <th className="py-2 pr-3">Server</th>
                  <th className="py-2 pr-3">Tool</th>
                  <th className="py-2 pr-3">Risk Tier</th>
                  <th className="py-2 pr-3">Output Label</th>
                  <th className="py-2 pr-3">Tainted Rule Action</th>
                  <th className="py-2">Resolved Tainted Verdict</th>
                </tr>
              </thead>
              <tbody>
                {tools.map((tool) => {
                  const { verdict, source } = renderEngineVerdict(tool);
                  return (
                    <tr
                      key={`${tool.server_id}:${tool.tool_name}`}
                      className="border-b last:border-b-0"
                      style={{ borderColor: "var(--line)" }}
                    >
                      <td className="py-2.5 pr-3 font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                        {tool.server_id}
                      </td>
                      <td className="py-2.5 pr-3 font-semibold">{tool.tool_name}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">{tool.risk_tier}</td>
                      <td className="py-2.5 pr-3">
                        <TrustBadge label={tool.output_label} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                        {tool.tainted_action ?? "—"}
                      </td>
                      <td className="py-2.5">
                        <div className="flex items-center gap-2">
                          <VerdictBadge verdict={verdict} />
                          <span className="text-[10px]" style={{ color: "var(--muted)" }} title={`Source: ${source}`}>
                            {tool.provenance_override === false ? "no override" : ""}
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
