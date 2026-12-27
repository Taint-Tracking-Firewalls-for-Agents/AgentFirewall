"use client";

import React from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { SecurityBadge } from "@/components/SecurityBadge";

export default function PoliciesPage() {
  const { overview } = useCommandCenter();
  const tools = overview?.tools ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display font-black text-4xl uppercase">Policies</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Read-only inspection of active policy metadata and registered MCP tool tiers. The UI never independently authorizes tool calls or weakens deterministic enforcement.
        </p>
      </div>

      <section className="afw-panel p-4 grid grid-cols-1 md:grid-cols-3 gap-4 text-[11px]">
        <div>
          <div className="text-[10px] uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Policy Version
          </div>
          <div className="font-bold text-lg mt-0.5">{overview?.health?.policy_version ?? "unavailable"}</div>
        </div>
        <div className="md:col-span-2">
          <div className="text-[10px] uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Policy SHA-256 Fingerprint
          </div>
          <div className="font-mono text-[11px] break-all mt-1">
            {overview?.health?.policy_sha256 ?? "unavailable"}
          </div>
        </div>
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Registered Tool Matrix</h2>
        {tools.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            Zero registered MCP tools reported by <code>GET /v1/tools</code>.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px] border-collapse">
              <thead>
                <tr className="border-b text-[10px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <th className="py-2 pr-3">Server</th>
                  <th className="py-2 pr-3">Tool</th>
                  <th className="py-2 pr-3">Risk Tier</th>
                  <th className="py-2 pr-3">Output Label</th>
                  <th className="py-2">Default Tainted Verdict</th>
                </tr>
              </thead>
              <tbody>
                {tools.map((tool) => (
                  <tr key={`${tool.server_id}:${tool.tool_name}`} className="border-b last:border-b-0" style={{ borderColor: "var(--line)" }}>
                    <td className="py-2.5 pr-3">{tool.server_id}</td>
                    <td className="py-2.5 pr-3 font-semibold">{tool.tool_name}</td>
                    <td className="py-2.5 pr-3">{tool.risk_tier}</td>
                    <td className="py-2.5 pr-3">
                      <SecurityBadge label={tool.output_label} />
                    </td>
                    <td className="py-2.5">
                      <SecurityBadge
                        label={
                          tool.risk_tier === "external"
                            ? "BLOCK"
                            : tool.risk_tier === "local_write"
                              ? "ASK"
                              : "ALLOW"
                        }
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
