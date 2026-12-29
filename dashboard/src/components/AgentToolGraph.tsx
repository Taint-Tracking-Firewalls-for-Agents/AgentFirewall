"use client";

import React, { useState } from "react";
import type { AgentInventoryItem, RegisteredTool } from "@/lib/types";
import { CoverageBadge, VerdictBadge } from "./StatusBadges";

function resolvedVerdict(tool: RegisteredTool): string {
  if (tool.default_tainted_verdict) return String(tool.default_tainted_verdict).toUpperCase();
  if (tool.tainted_action === "block") return "BLOCK";
  if (tool.tainted_action === "ask") return "ASK";
  if (tool.risk_tier === "external") return "BLOCK";
  if (tool.risk_tier === "local_write" || tool.risk_tier === "network_read") return "ASK";
  return "ALLOW";
}

export function AgentToolGraph({
  agents,
  tools,
}: {
  agents: AgentInventoryItem[];
  tools: RegisteredTool[];
}) {
  const [selectedTool, setSelectedTool] = useState<RegisteredTool | null>(tools[0] ?? null);

  if (agents.length === 0 && tools.length === 0) {
    return (
      <div className="afw-panel-alt p-5 text-[12px]" style={{ color: "var(--muted)" }}>
        No agents or registered MCP tools available yet. Register tools in the Security Engine or switch to{" "}
        <strong>Preview</strong> to inspect the relationship graph.
      </div>
    );
  }

  const shownAgents = agents.slice(0, 6);
  const shownTools = tools.slice(0, 8);
  const agentRowGap = 58;
  const toolRowGap = 48;
  const height = Math.max(
    240,
    Math.max(shownAgents.length * agentRowGap, shownTools.length * toolRowGap) + 40
  );

  // Only connect agents whose traffic is actually proxied/observed (never connect UNVERIFIED/unproxied agents to MCP tools!)
  const hasUnproxied = shownAgents.some((a) => (a.coverage || "UNVERIFIED").toUpperCase() === "UNVERIFIED");

  return (
    <div className="space-y-3">
      <div className="afw-panel-alt overflow-x-auto p-3">
        <svg
          viewBox={`0 0 700 ${height}`}
          className="w-full h-auto block"
          style={{ maxHeight: 420 }}
          role="img"
          aria-label="Agent to registered MCP tool access relationship graph"
        >
          {/* Verified proxy connections only */}
          {shownAgents.map((ag, ai) => {
            const cov = (ag.coverage || "UNVERIFIED").toUpperCase();
            if (cov === "UNVERIFIED") return null;
            const ay = 36 + ai * agentRowGap;
            return shownTools.map((tool, ti) => {
              const ty = 35 + ti * toolRowGap;
              const verdict = resolvedVerdict(tool);
              const highlighted =
                selectedTool?.tool_name === tool.tool_name &&
                selectedTool?.server_id === tool.server_id;
              return (
                <path
                  key={`${ag.principal_id}-${tool.server_id}-${tool.tool_name}`}
                  d={`M 206 ${ay} C 310 ${ay}, 320 ${ty}, 430 ${ty}`}
                  fill="none"
                  stroke={
                    highlighted
                      ? verdict === "BLOCK"
                        ? "var(--sec-block)"
                        : verdict === "ASK"
                          ? "var(--sec-ask)"
                          : "var(--sec-allow)"
                      : "var(--line-strong)"
                  }
                  strokeOpacity={highlighted ? 0.95 : 0.45}
                  strokeWidth={highlighted ? 2 : 1}
                  strokeDasharray={cov === "PARTIALLY PROTECTED" ? "4 4" : undefined}
                />
              );
            });
          })}

          {/* Left: Agents */}
          {shownAgents.map((ag, idx) => {
            const cov = (ag.coverage || "UNVERIFIED").toUpperCase();
            const isUnverified = cov === "UNVERIFIED";
            return (
              <g key={ag.principal_id} transform={`translate(16, ${16 + idx * agentRowGap})`}>
                <rect
                  width="190"
                  height="42"
                  rx="8"
                  fill="var(--panel)"
                  stroke={isUnverified ? "var(--sec-unverified)" : "var(--line-strong)"}
                  strokeDasharray={isUnverified ? "4 3" : undefined}
                  strokeWidth="1.2"
                />
                <circle
                  cx="15"
                  cy="21"
                  r="4"
                  fill={
                    cov === "PROTECTED"
                      ? "var(--sec-allow)"
                      : isUnverified
                        ? "var(--sec-unverified)"
                        : "var(--sec-ask)"
                  }
                />
                <text x="27" y="19" fontSize="11" fontWeight="600" fill="var(--ink)">
                  {ag.principal_id.slice(0, 21)}
                </text>
                <text x="27" y="33" fontSize="9" fill="var(--muted)">
                  {isUnverified ? "UNPROXIED · NO MCP LINK" : cov}
                </text>
              </g>
            );
          })}

          {/* Right: Registered Tools */}
          {shownTools.map((tool, idx) => {
            const active =
              selectedTool?.tool_name === tool.tool_name &&
              selectedTool?.server_id === tool.server_id;
            const verdict = resolvedVerdict(tool);
            const color =
              verdict === "BLOCK"
                ? "var(--sec-block)"
                : verdict === "ASK"
                  ? "var(--sec-ask)"
                  : "var(--sec-allow)";
            return (
              <g
                key={`${tool.server_id}:${tool.tool_name}`}
                transform={`translate(430, ${16 + idx * toolRowGap})`}
                onClick={() => setSelectedTool(tool)}
                role="button"
                tabIndex={0}
                onKeyDown={(ev) => {
                  if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    setSelectedTool(tool);
                  }
                }}
                style={{ cursor: "pointer" }}
              >
                <rect
                  width="254"
                  height="38"
                  rx="8"
                  fill="var(--panel)"
                  stroke={active ? color : "var(--line-strong)"}
                  strokeWidth={active ? 2 : 1.1}
                />
                <rect width="5" height="38" rx="2" fill={color} />
                <text x="15" y="17" fontSize="10.5" fontWeight="600" fill="var(--ink)">
                  {`${tool.server_id} / ${tool.tool_name}`.slice(0, 29)}
                </text>
                <text x="15" y="30" fontSize="8.8" fill="var(--muted)">
                  {`tier: ${tool.risk_tier} · output: ${tool.output_label}`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {hasUnproxied && (
        <div className="text-[11px]" style={{ color: "var(--muted)" }}>
          Dashed, disconnected agent nodes represent unproxied direct SDK callers with no observed MCP proxy path.
        </div>
      )}

      {selectedTool && (
        <div className="afw-panel-alt px-3.5 py-2.5 text-[12px] flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-semibold">
              {selectedTool.server_id}/{selectedTool.tool_name}
            </span>{" "}
            <span className="text-[11px]" style={{ color: "var(--muted)" }}>
              · risk tier: {selectedTool.risk_tier} · output label: {selectedTool.output_label}
              {selectedTool.tainted_action ? ` · action: ${selectedTool.tainted_action}` : ""}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <CoverageBadge status="PROTECTED" />
            <VerdictBadge verdict={resolvedVerdict(selectedTool)} />
          </div>
        </div>
      )}
    </div>
  );
}
