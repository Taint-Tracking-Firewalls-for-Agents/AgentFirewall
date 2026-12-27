"use client";

import React, { useMemo, useState } from "react";
import { ZoomIn, ZoomOut, RotateCcw } from "lucide-react";
import type { ProvenanceNode } from "@/lib/types";
import { SecurityBadge } from "./SecurityBadge";

function trustColor(trust: string): string {
  const t = trust.toLowerCase();
  if (t === "trusted") return "var(--sec-trust)";
  if (t === "untrusted" || t === "tainted") return "var(--sec-block)";
  return "var(--sec-unverified)";
}

export function ProvenanceGraph({
  nodes,
  compact = false,
}: {
  nodes: ProvenanceNode[];
  compact?: boolean;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(nodes[0]?.node_id ?? null);
  const [zoom, setZoom] = useState(1);

  const layout = useMemo(() => {
    const pos = new Map<string, { x: number; y: number }>();
    const colGap = 232;
    const rowGap = 92;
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

    let maxCol = 0;
    let maxRows = 1;
    for (const [col, list] of byCol.entries()) {
      maxCol = Math.max(maxCol, col);
      maxRows = Math.max(maxRows, list.length);
      list.forEach((n, idx) => {
        pos.set(n.node_id, { x: 24 + col * colGap, y: 24 + idx * rowGap });
      });
    }

    const edges: Array<{ from: string; to: string; color: string }> = [];
    for (const n of nodes) {
      for (const pid of n.parent_ids) {
        if (pos.has(pid) && pos.has(n.node_id)) {
          edges.push({ from: pid, to: n.node_id, color: trustColor(n.trust_label) });
        }
      }
    }

    return {
      pos,
      edges,
      width: Math.max(640, (maxCol + 1) * colGap + 24),
      height: Math.max(compact ? 170 : 240, maxRows * rowGap + 40),
    };
  }, [nodes, compact]);

  const selected = nodes.find((n) => n.node_id === selectedId) ?? nodes[0] ?? null;

  if (nodes.length === 0) {
    return (
      <div className="afw-panel-alt p-5 text-[12px]" style={{ color: "var(--muted)" }}>
        No provenance nodes available for the current view. Query a live session ID on the{" "}
        <strong>Provenance</strong> page or switch to <strong>Preview</strong> to inspect the interactive graph structure.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-3">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: "var(--sec-trust)" }} />
            Trusted
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: "var(--sec-block)" }} />
            Untrusted / Tainted
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: "var(--sec-unverified)" }} />
            Unknown
          </span>
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            aria-label="Zoom out graph"
            onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.1).toFixed(2))))}
            className="p-1 rounded border cursor-pointer"
            style={{ borderColor: "var(--line)", backgroundColor: "var(--panel)" }}
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label="Reset graph zoom"
            onClick={() => setZoom(1)}
            className="p-1 rounded border cursor-pointer"
            style={{ borderColor: "var(--line)", backgroundColor: "var(--panel)" }}
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label="Zoom in graph"
            onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.1).toFixed(2))))}
            className="p-1 rounded border cursor-pointer"
            style={{ borderColor: "var(--line)", backgroundColor: "var(--panel)" }}
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <div
        className="afw-panel-alt overflow-auto p-2"
        style={{ maxHeight: compact ? 220 : 380 }}
      >
        <svg
          width={layout.width * zoom}
          height={layout.height * zoom}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          role="img"
          aria-label="Interactive provenance and taint propagation graph"
        >
          <defs>
            <marker id="afw-arrow-trust" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,0 L8,4 L0,8 Z" fill="var(--sec-trust)" />
            </marker>
            <marker id="afw-arrow-block" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,0 L8,4 L0,8 Z" fill="var(--sec-block)" />
            </marker>
          </defs>

          {layout.edges.map((e, i) => {
            const p1 = layout.pos.get(e.from)!;
            const p2 = layout.pos.get(e.to)!;
            const isTaint = e.color === "var(--sec-block)";
            return (
              <line
                key={`${e.from}-${e.to}-${i}`}
                x1={p1.x + 196}
                y1={p1.y + 28}
                x2={p2.x - 4}
                y2={p2.y + 28}
                stroke={e.color}
                strokeWidth={2}
                markerEnd={isTaint ? "url(#afw-arrow-block)" : "url(#afw-arrow-trust)"}
              />
            );
          })}

          {nodes.map((n) => {
            const p = layout.pos.get(n.node_id)!;
            const active = selected?.node_id === n.node_id;
            const stroke = trustColor(n.trust_label);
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
                  width="196"
                  height="56"
                  rx="6"
                  fill="var(--panel)"
                  stroke={active ? stroke : "var(--line-strong)"}
                  strokeWidth={active ? 2.5 : 1}
                />
                <rect width="5" height="56" rx="2" fill={stroke} />
                <text
                  x="14"
                  y="22"
                  fontSize="10.5"
                  fontWeight="700"
                  fill="var(--ink)"
                >
                  {(n.label || n.node_id).slice(0, 24)}
                </text>
                <text
                  x="14"
                  y="40"
                  fontSize="9"
                  fill="var(--muted)"
                >
                  {`${n.kind.toUpperCase()} · ${n.trust_label.toUpperCase()}`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selected && (
        <div className="afw-panel-alt p-3.5 text-[11px] flex flex-col sm:flex-row sm:items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-bold text-[12px]">{selected.label || selected.node_id}</span>
              <SecurityBadge label={selected.trust_label} />
              <span style={{ color: "var(--muted)" }}>({selected.kind})</span>
            </div>
            <div style={{ color: "var(--muted)" }}>Source: {selected.source_uri}</div>
            {selected.detail && <div>{selected.detail}</div>}
          </div>
          <div className="text-[10px] shrink-0 space-y-1" style={{ color: "var(--muted)" }}>
            <div>Node ID: {selected.node_id}</div>
            <div>Parents: {selected.parent_ids.length ? selected.parent_ids.join(", ") : "root"}</div>
            {selected.content_sha256 && <div>SHA-256: {selected.content_sha256.slice(0, 14)}</div>}
            {selected.declassified_by && <div>Declassified by: {selected.declassified_by}</div>}
          </div>
        </div>
      )}
    </div>
  );
}
