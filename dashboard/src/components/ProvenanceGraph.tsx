"use client";

import React, { useMemo, useState } from "react";
import { RotateCcw, ZoomIn, ZoomOut } from "lucide-react";
import type { ProvenanceNode } from "@/lib/types";
import { TrustBadge, VerdictBadge } from "./StatusBadges";

function nodeColors(node: ProvenanceNode): {
  stroke: string;
  soft: string;
  pillText: string;
} {
  const lbl = (node.label || "").toUpperCase();
  if (lbl.includes("[BLOCK]")) {
    return {
      stroke: "var(--sec-block)",
      soft: "var(--sec-block-soft)",
      pillText: "BLOCKED",
    };
  }
  if (lbl.includes("[ALLOW]")) {
    return {
      stroke: "var(--sec-allow)",
      soft: "var(--sec-allow-soft)",
      pillText: "ALLOWED",
    };
  }
  const t = node.trust_label.toLowerCase();
  if (t === "trusted") {
    return {
      stroke: "var(--sec-trust)",
      soft: "var(--sec-trust-soft)",
      pillText: "TRUSTED",
    };
  }
  if (t === "untrusted") {
    return {
      stroke: "var(--sec-ask)",
      soft: "var(--sec-ask-soft)",
      pillText: "UNTRUSTED",
    };
  }
  if (t === "tainted") {
    return {
      stroke: "var(--sec-taint)",
      soft: "var(--sec-taint-soft)",
      pillText: "TAINTED",
    };
  }
  return {
    stroke: "var(--sec-unverified)",
    soft: "var(--sec-unverified-soft)",
    pillText: "UNKNOWN",
  };
}

function truncateLabel(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  const slice = text.slice(0, maxLen - 1);
  const lastSpace = slice.lastIndexOf(" ");
  return `${(lastSpace > 10 ? slice.slice(0, lastSpace) : slice).trimEnd()}…`;
}

export function ProvenanceGraph({
  nodes,
  compact = false,
}: {
  nodes: ProvenanceNode[];
  compact?: boolean;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(nodes[1]?.node_id ?? nodes[0]?.node_id ?? null);
  const [zoom, setZoom] = useState(1);

  const layout = useMemo(() => {
    const nodeW = 186;
    const nodeH = 82;
    const colGap = 224;
    const rowGap = 104;
    const padX = 16;
    const padY = 18;
    const depths = new Map<string, number>();

    const getDepth = (node: ProvenanceNode, visiting = new Set<string>()): number => {
      if (depths.has(node.node_id)) return depths.get(node.node_id)!;
      if (visiting.has(node.node_id)) return 0;
      visiting.add(node.node_id);
      const parents = node.parent_ids
        .map((pid) => nodes.find((n) => n.node_id === pid))
        .filter((n): n is ProvenanceNode => Boolean(n));
      const d = parents.length ? Math.max(...parents.map((p) => getDepth(p, visiting) + 1)) : 0;
      depths.set(node.node_id, d);
      return d;
    };

    const byCol = new Map<number, ProvenanceNode[]>();
    for (const n of nodes) {
      const d = getDepth(n);
      const arr = byCol.get(d) ?? [];
      arr.push(n);
      byCol.set(d, arr);
    }

    const pos = new Map<string, { x: number; y: number }>();
    let maxCol = 0;
    let maxRows = 1;
    for (const [col, list] of byCol.entries()) {
      maxCol = Math.max(maxCol, col);
      maxRows = Math.max(maxRows, list.length);
      list.forEach((n, idx) => {
        pos.set(n.node_id, {
          x: padX + col * colGap,
          y: padY + idx * rowGap,
        });
      });
    }

    const edges: Array<{ from: string; to: string; stroke: string }> = [];
    for (const n of nodes) {
      const colors = nodeColors(n);
      for (const pid of n.parent_ids) {
        if (pos.has(pid) && pos.has(n.node_id)) {
          edges.push({ from: pid, to: n.node_id, stroke: colors.stroke });
        }
      }
    }

    return {
      pos,
      edges,
      nodeW,
      nodeH,
      width: padX * 2 + maxCol * colGap + nodeW,
      height: padY * 2 + (maxRows - 1) * rowGap + nodeH,
    };
  }, [nodes]);

  const selected = nodes.find((n) => n.node_id === selectedId) ?? nodes[0] ?? null;

  if (nodes.length === 0) {
    return (
      <div className="afw-panel-alt p-5 text-[12px]" style={{ color: "var(--muted)" }}>
        No provenance nodes available for the current view. Select a recent session on the{" "}
        <strong>Provenance</strong> page or switch to <strong>Preview</strong> to inspect an example trace.
      </div>
    );
  }

  const isDecisionBlock = (selected?.label || "").toUpperCase().includes("[BLOCK]");
  const isDecisionAllow = (selected?.label || "").toUpperCase().includes("[ALLOW]");

  return (
    <div className="space-y-3">
      {/* Responsive fitted SVG container — never clips the rightmost node */}
      <div className="afw-panel-alt p-3 overflow-x-auto relative">
        <div
          className="mx-auto transition-transform origin-top-left"
          style={{ width: zoom === 1 ? "100%" : `${Math.round(zoom * 100)}%` }}
        >
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="w-full h-auto block"
            style={{ maxHeight: compact ? 250 : 400 }}
            role="img"
            aria-label="Interactive provenance and taint propagation graph"
          >
            <defs>
              <marker id="afw-arrow-muted" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,1 L7,4 L0,7 Z" fill="var(--muted)" />
              </marker>
            </defs>

            {layout.edges.map((e, i) => {
              const p1 = layout.pos.get(e.from)!;
              const p2 = layout.pos.get(e.to)!;
              const x1 = p1.x + layout.nodeW;
              const y1 = p1.y + layout.nodeH / 2;
              const x2 = p2.x - 4;
              const y2 = p2.y + layout.nodeH / 2;
              const midX = (x1 + x2) / 2;
              const d = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
              return (
                <path
                  key={`${e.from}-${e.to}-${i}`}
                  d={d}
                  fill="none"
                  stroke="var(--muted)"
                  strokeOpacity={0.65}
                  strokeWidth={1.6}
                  markerEnd="url(#afw-arrow-muted)"
                />
              );
            })}

            {nodes.map((n) => {
              const p = layout.pos.get(n.node_id)!;
              const active = selected?.node_id === n.node_id;
              const colors = nodeColors(n);
              const title = (n.label || n.node_id).replace(/\s*\[(BLOCK|ALLOW)\]\s*/i, "");
              const sub = truncateLabel(n.detail || n.source_uri, 27);

              return (
                <g
                  key={n.node_id}
                  transform={`translate(${p.x}, ${p.y})`}
                  onClick={() => setSelectedId(n.node_id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                      ev.preventDefault();
                      setSelectedId(n.node_id);
                    }
                  }}
                  style={{ cursor: "pointer" }}
                >
                  <rect
                    width={layout.nodeW}
                    height={layout.nodeH}
                    rx="10"
                    fill={active ? colors.soft : "var(--panel)"}
                    stroke={colors.stroke}
                    strokeWidth={active ? 2.4 : 1.5}
                  />
                  <text
                    x="14"
                    y="26"
                    fontSize="12"
                    fontWeight="700"
                    fill="var(--ink)"
                  >
                    {title.slice(0, 22)}
                  </text>
                  <rect
                    x="14"
                    y="35"
                    width={Math.min(108, colors.pillText.length * 7.2 + 16)}
                    height="19"
                    rx="5"
                    fill={colors.soft}
                    stroke={colors.stroke}
                    strokeWidth="0.9"
                  />
                  <text
                    x="22"
                    y="48"
                    fontSize="9.2"
                    fontWeight="700"
                    fill={colors.stroke}
                  >
                    {colors.pillText}
                  </text>
                  <text x="14" y="70" fontSize="9.5" fill="var(--muted)">
                    {sub}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Zoom Controls */}
        <div className="flex items-center justify-between mt-2 pt-2 border-t text-[11px]" style={{ borderColor: "var(--line)" }}>
          <div className="flex flex-wrap items-center gap-3" style={{ color: "var(--muted)" }}>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: "var(--sec-trust)" }} />
              Trusted
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: "var(--sec-ask)" }} />
              Untrusted
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: "var(--sec-taint)" }} />
              Tainted
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: "var(--sec-block)" }} />
              Blocked
            </span>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              aria-label="Zoom out graph"
              onClick={() => setZoom((z) => Math.max(0.85, Number((z - 0.15).toFixed(2))))}
              className="afw-btn-secondary p-1 cursor-pointer"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              aria-label="Reset graph zoom"
              onClick={() => setZoom(1)}
              className="afw-btn-secondary p-1 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              aria-label="Zoom in graph"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
              className="afw-btn-secondary p-1 cursor-pointer"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Selected Node Detail Bar */}
      {selected && (
        <div className="afw-panel-alt px-3.5 py-2.5 text-[12px] flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span style={{ color: "var(--muted)" }}>Selected:</span>
            <span className="font-semibold">{selected.label || selected.node_id}</span>
            {isDecisionBlock ? (
              <VerdictBadge verdict="BLOCK" />
            ) : isDecisionAllow ? (
              <VerdictBadge verdict="ALLOW" />
            ) : (
              <TrustBadge label={selected.trust_label} />
            )}
            <span className="text-[11px] truncate" style={{ color: "var(--muted)" }}>
              • {selected.source_uri}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono" style={{ color: "var(--muted)" }}>
            {selected.content_sha256 && <span>SHA-256: {selected.content_sha256.slice(0, 12)}…</span>}
            <span>Parents: {selected.parent_ids.length ? selected.parent_ids.join(", ") : "root"}</span>
          </div>
        </div>
      )}
    </div>
  );
}
