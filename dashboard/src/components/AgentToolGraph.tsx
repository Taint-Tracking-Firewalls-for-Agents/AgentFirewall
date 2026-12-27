"use client";

import React, { useState } from "react";
import type { AgentInventoryItem, RegisteredTool } from "@/lib/types";
import { SecurityBadge } from "./SecurityBadge";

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
  const height = Math.max(240, Math.max(shownAgents.length, shownTools.length) * 56 + 40);

  return (
    <div className="space-y-3">
      <div className="afw-panel-alt overflow-auto p-3">
        <svg
          width="680"
          height={height}
          viewBox={`0 0 680 ${height}`}
          role="img"
          aria-label="Agent to registered MCP tool access relationship graph"
        >
          {/* Connection lines */}
          {shownAgents.map((ag, ai) =>
            shownTools.map((tool, ti) => {
              const ay = 36 + ai * 56;
              const ty = 36 + ti * 48;
              const highlighted = selectedTool?.tool_name === tool.tool_name && selectedTool?.server_id === tool.server_id;
              return (
                <line
                  key={`${ag.principal_id}-${tool.server_id}-${tool.tool_name}`}
                  x1={196}
                  y1={ay}
                  x2={420}
                  y2={ty}
                  stroke={
                    highlighted
                      ? tool.risk_tier === "external"
                        ? "var(--sec-block)"
                        : tool.risk_tier === "local_write"
                          ? "var(--sec-ask)"
                          : "var(--sec-allow)"
                      : "var(--line)"
                  }
                  strokeWidth={highlighted ? 2 : 1}
                  strokeDasharray={ag.coverage === "UNVERIFIED" ? "4 4" : undefined}
                />
              );
            })
          )}

          {/* Left: Agents */}
          {shownAgents.map((ag, idx) => (
            <g key={ag.principal_id} transform={`translate(16, ${16 + idx * 56})`}>
              <rect
                width="180"
                height="40"
                rx="6"
                fill="var(--panel)"
                stroke="var(--line-strong)"
                strokeWidth="1"
              />
              <circle
                cx="14"
                cy="20"
                r="4"
                fill={
                  ag.coverage === "PROTECTED"
                    ? "var(--sec-allow)"
                    : ag.coverage === "UNVERIFIED"
                      ? "var(--sec-unverified)"
                      : "var(--sec-ask)"
                }
              />
              <text x="26" y="19" fontSize="10" fontWeight="700" fill="var(--ink)">
                {ag.principal_id.slice(0, 20)}
              </text>
              <text x="26" y="32" fontSize="8.5" fill="var(--muted)">
                {ag.coverage || "UNVERIFIED"}
              </text>
            </g>
          ))}

          {/* Right: Registered Tools */}
          {shownTools.map((tool, idx) => {
            const active =
              selectedTool?.tool_name === tool.tool_name &&
              selectedTool?.server_id === tool.server_id;
            const color =
              tool.risk_tier === "external"
                ? "var(--sec-block)"
                : tool.risk_tier === "local_write"
                  ? "var(--sec-ask)"
                  : "var(--sec-allow)";
            return (
              <g
                key={`${tool.server_id}:${tool.tool_name}`}
                transform={`translate(420, ${16 + idx * 48})`}
                onClick={() => setSelectedTool(tool)}
                style={{ cursor: "pointer" }}
              >
                <rect
                  width="244"
                  height="38"
                  rx="6"
                  fill="var(--panel)"
                  stroke={active ? color : "var(--line-strong)"}
                  strokeWidth={active ? 2 : 1}
                />
                <rect width="5" height="38" rx="2" fill={color} />
                <text x="14" y="17" fontSize="10" fontWeight="700" fill="var(--ink)">
                  {`${tool.server_id} / ${tool.tool_name}`.slice(0, 28)}
                </text>
                <text x="14" y="30" fontSize="8.5" fill="var(--muted)">
                  {`tier: ${tool.risk_tier} · output: ${tool.output_label}`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selectedTool && (
        <div className="afw-panel-alt p-3 text-[11px] flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-bold">{selectedTool.server_id}/{selectedTool.tool_name}</span>{" "}
            <span style={{ color: "var(--muted)" }}>
              · risk tier: {selectedTool.risk_tier} · output label: {selectedTool.output_label}
            </span>
          </div>
          <SecurityBadge
            label={
              selectedTool.risk_tier === "external"
                ? "BLOCK"
                : selectedTool.risk_tier === "local_write"
                  ? "ASK"
                  : "ALLOW"
            }
          />
        </div>
      )}
    </div>
  );
}
