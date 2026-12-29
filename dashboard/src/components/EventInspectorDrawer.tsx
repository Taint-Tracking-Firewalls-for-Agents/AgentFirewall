"use client";

import React, { useEffect, useRef } from "react";
import { X } from "lucide-react";
import type { AuditEvent } from "@/lib/types";
import { formatAuditEventLabel, formatAuditTimestamp, getAuditTaintRoots } from "@/lib/format";
import { VerdictBadge } from "./StatusBadges";

export function EventInspectorDrawer({
  event,
  onClose,
}: {
  event: AuditEvent | null;
  onClose: () => void;
}) {
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!event) {
      if (lastFocusedRef.current) {
        lastFocusedRef.current.focus();
        lastFocusedRef.current = null;
      }
      return;
    }
    if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
      lastFocusedRef.current = document.activeElement;
    }
    closeBtnRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [event, onClose]);

  if (!event) return null;
  const taintRoots = getAuditTaintRoots(event);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/45 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-label="Audit Event Inspector"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="w-full max-w-md h-full overflow-y-auto p-5 flex flex-col gap-4 border-l shadow-2xl"
        style={{ backgroundColor: "var(--panel)", borderColor: "var(--line-strong)" }}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="text-[11px] font-mono uppercase tracking-wider" style={{ color: "var(--muted)" }}>
              Event #{event.seq ?? "—"}
            </div>
            <h2 className="text-lg font-bold tracking-tight mt-0.5 truncate">
              {formatAuditEventLabel(event)}
            </h2>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="afw-btn-secondary p-1.5 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <VerdictBadge verdict={String(event.verdict || "UNKNOWN")} />
          {event.event_type && (
            <span className="text-[11px] font-mono px-2 py-0.5 rounded-md border" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
              {event.event_type}
            </span>
          )}
        </div>

        <div className="afw-panel-alt p-3.5 text-[12px] leading-relaxed">
          <div className="text-[10px] uppercase tracking-wider font-semibold mb-1" style={{ color: "var(--muted)" }}>
            Decision Reason
          </div>
          <div>{event.reason || "Evaluated deterministically by Security Engine."}</div>
        </div>

        <dl className="divide-y text-[12px]" style={{ borderColor: "var(--line)" }}>
          {[
            { k: "Timestamp", v: formatAuditTimestamp(event.timestamp, "—"), raw: event.timestamp },
            { k: "Agent / Principal", v: event.principal_id || "unknown" },
            { k: "Server", v: event.server_id || "unknown" },
            { k: "Rule ID", v: event.rule_id || "none" },
            { k: "Session ID", v: event.session_id || "—" },
            { k: "Outcome", v: event.outcome || "not separately confirmed" },
          ].map((row) => (
            <div key={row.k} className="py-2.5 flex items-start justify-between gap-4 border-b last:border-b-0" style={{ borderColor: "var(--line)" }}>
              <dt className="shrink-0" style={{ color: "var(--muted)" }}>{row.k}</dt>
              <dd className="font-mono text-[11px] text-right break-all" title={row.raw || undefined}>
                {row.v}
              </dd>
            </div>
          ))}
        </dl>

        <div className="space-y-2">
          <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Taint Roots
          </div>
          {taintRoots.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {taintRoots.map((root) => (
                <span
                  key={root}
                  className="font-mono text-[11px] px-2 py-0.5 rounded-md border"
                  style={{ borderColor: "var(--sec-taint)", color: "var(--sec-taint)", backgroundColor: "var(--sec-taint-soft)" }}
                >
                  {root}
                </span>
              ))}
            </div>
          ) : (
            <div className="text-[12px]" style={{ color: "var(--muted)" }}>
              Clean context — no untrusted taint roots attached.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
