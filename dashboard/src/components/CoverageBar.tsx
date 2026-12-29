"use client";

import React from "react";
import type { CoverageState } from "@/lib/types";

const ORDER: Array<{ state: CoverageState; color: string; hint: string }> = [
  { state: "PROTECTED", color: "var(--sec-allow)", hint: "Authoritative engine + HMAC audit + wrapped path" },
  { state: "PARTIALLY PROTECTED", color: "var(--sec-ask)", hint: "Engine active, but gaps or warnings remain" },
  { state: "UNPROTECTED", color: "var(--sec-block)", hint: "Engine unreachable or unproxied high-risk route" },
  { state: "UNVERIFIED", color: "var(--sec-unverified)", hint: "No telemetry or direct SDK call not observed" },
];

export function CoverageBar({
  counts,
  reasons,
}: {
  counts: Record<CoverageState, number>;
  reasons: string[];
}) {
  const total = Math.max(
    1,
    ORDER.reduce((sum, item) => sum + (counts[item.state] || 0), 0)
  );

  return (
    <div className="space-y-3">
      <div
        className="h-2.5 w-full rounded-full overflow-hidden flex"
        style={{ backgroundColor: "var(--panel-alt)", border: "1px solid var(--line)" }}
        role="img"
        aria-label="Protection coverage distribution bar"
      >
        {ORDER.map((item) => {
          const val = counts[item.state] || 0;
          if (!val) return null;
          return (
            <div
              key={item.state}
              title={`${item.state}: ${val} — ${item.hint}`}
              style={{
                width: `${(val / total) * 100}%`,
                backgroundColor: item.color,
              }}
            />
          );
        })}
      </div>

      <div className="flex flex-wrap gap-2">
        {ORDER.map((item) => (
          <div
            key={item.state}
            title={item.hint}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-medium"
            style={{
              borderColor: "var(--line)",
              backgroundColor: "var(--panel-alt)",
            }}
          >
            <span
              className="w-2 h-2 rounded-full inline-block"
              style={{ backgroundColor: item.color }}
            />
            <span style={{ color: "var(--muted)" }}>{item.state}:</span>
            <span className="font-semibold">{counts[item.state] || 0}</span>
          </div>
        ))}
      </div>

      {reasons.length > 0 && (
        <ul className="space-y-1 text-[11px]" style={{ color: "var(--muted)" }}>
          {reasons.map((r, i) => (
            <li key={i}>• {r}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
