"use client";

import React from "react";

/**
 * Distinct semantic badges so ALLOW / ASK / BLOCK verdicts are never overloaded
 * for health, coverage, severity, API availability, or feed freshness.
 */

function pillStyle(fg: string, bg: string, border: string): React.CSSProperties {
  return { color: fg, backgroundColor: bg, borderColor: border };
}

export function VerdictBadge({
  verdict,
  className = "",
}: {
  verdict: string;
  className?: string;
}) {
  const v = verdict.toUpperCase();
  const style =
    v === "ALLOW"
      ? pillStyle("var(--sec-allow)", "var(--sec-allow-soft)", "var(--sec-allow)")
      : v === "ASK"
        ? pillStyle("var(--sec-ask)", "var(--sec-ask-soft)", "var(--sec-ask)")
        : v === "BLOCK"
          ? pillStyle("var(--sec-block)", "var(--sec-block-soft)", "var(--sec-block)")
          : pillStyle("var(--sec-unverified)", "var(--sec-unverified-soft)", "var(--line-strong)");

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-bold uppercase tracking-wider border whitespace-nowrap ${className}`}
      style={style}
    >
      {v}
    </span>
  );
}

export function TrustBadge({ label }: { label: string }) {
  const t = label.toLowerCase();
  const style =
    t === "trusted"
      ? pillStyle("var(--sec-trust)", "var(--sec-trust-soft)", "var(--sec-trust)")
      : t === "untrusted"
        ? pillStyle("var(--sec-ask)", "var(--sec-ask-soft)", "var(--sec-ask)")
        : t === "tainted"
          ? pillStyle("var(--sec-taint)", "var(--sec-taint-soft)", "var(--sec-taint)")
          : t === "inherit" || t === "from_store"
            ? pillStyle("var(--sec-unverified)", "var(--sec-unverified-soft)", "var(--line-strong)")
            : pillStyle("var(--sec-unverified)", "var(--sec-unverified-soft)", "var(--line-strong)");

  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wide border whitespace-nowrap"
      style={style}
    >
      {label.replaceAll("_", " ")}
    </span>
  );
}

export function HealthPill({
  state,
  label,
}: {
  state: "online" | "preview" | "offline" | "warn" | "locked";
  label: string;
}) {
  const map = {
    online: { dot: "var(--sec-allow)", fg: "var(--sec-allow)", bg: "var(--sec-allow-soft)", br: "color-mix(in srgb, var(--sec-allow) 40%, transparent)" },
    preview: { dot: "var(--sec-ask)", fg: "var(--sec-ask)", bg: "var(--sec-ask-soft)", br: "color-mix(in srgb, var(--sec-ask) 40%, transparent)" },
    warn: { dot: "var(--sec-ask)", fg: "var(--sec-ask)", bg: "var(--sec-ask-soft)", br: "color-mix(in srgb, var(--sec-ask) 40%, transparent)" },
    offline: { dot: "var(--sec-block)", fg: "var(--sec-block)", bg: "var(--sec-block-soft)", br: "color-mix(in srgb, var(--sec-block) 40%, transparent)" },
    locked: { dot: "var(--sec-trust)", fg: "var(--sec-trust)", bg: "var(--sec-trust-soft)", br: "color-mix(in srgb, var(--sec-trust) 35%, transparent)" },
  }[state];

  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border whitespace-nowrap"
      style={{ color: map.fg, backgroundColor: map.bg, borderColor: map.br }}
    >
      <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: map.dot }} />
      {label}
    </span>
  );
}

export function CoverageBadge({ status }: { status: string }) {
  const s = status.toUpperCase();
  const style =
    s === "PROTECTED"
      ? pillStyle("var(--sec-allow)", "var(--sec-allow-soft)", "color-mix(in srgb, var(--sec-allow) 45%, transparent)")
      : s === "PARTIALLY PROTECTED"
        ? pillStyle("var(--sec-ask)", "var(--sec-ask-soft)", "color-mix(in srgb, var(--sec-ask) 45%, transparent)")
        : s === "UNPROTECTED"
          ? pillStyle("var(--sec-block)", "var(--sec-block-soft)", "color-mix(in srgb, var(--sec-block) 45%, transparent)")
          : pillStyle("var(--sec-unverified)", "var(--sec-unverified-soft)", "var(--line-strong)");

  return (
    <span
      className="inline-flex items-center px-2.5 py-0.5 rounded-md text-[10px] font-bold uppercase tracking-wider border whitespace-nowrap"
      style={style}
    >
      {s}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toUpperCase();
  const style =
    s === "CRITICAL" || s === "HIGH"
      ? pillStyle("var(--sec-block)", "var(--sec-block-soft)", "color-mix(in srgb, var(--sec-block) 45%, transparent)")
      : s === "MEDIUM"
        ? pillStyle("var(--sec-ask)", "var(--sec-ask-soft)", "color-mix(in srgb, var(--sec-ask) 45%, transparent)")
        : pillStyle("var(--sec-trust)", "var(--sec-trust-soft)", "color-mix(in srgb, var(--sec-trust) 35%, transparent)");

  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wide border whitespace-nowrap"
      style={style}
    >
      {s}
    </span>
  );
}

export function TaskStateBadge({ status }: { status: string }) {
  const s = status.toUpperCase();
  const style =
    s === "COMPLETED"
      ? pillStyle("var(--sec-allow)", "var(--sec-allow-soft)", "color-mix(in srgb, var(--sec-allow) 40%, transparent)")
      : s === "RUNNING"
        ? pillStyle("var(--sec-trust)", "var(--sec-trust-soft)", "color-mix(in srgb, var(--sec-trust) 40%, transparent)")
        : s === "AWAITING_ASK" || s === "WAITING_APPROVAL"
          ? pillStyle("var(--sec-ask)", "var(--sec-ask-soft)", "color-mix(in srgb, var(--sec-ask) 45%, transparent)")
          : s === "BLOCKED" || s === "FAILED"
            ? pillStyle("var(--sec-block)", "var(--sec-block-soft)", "color-mix(in srgb, var(--sec-block) 45%, transparent)")
            : pillStyle("var(--sec-unverified)", "var(--sec-unverified-soft)", "var(--line-strong)");

  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wide border whitespace-nowrap"
      style={style}
    >
      {s.replaceAll("_", " ")}
    </span>
  );
}
