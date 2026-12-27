"use client";

import React from "react";

type Variant =
  | "ALLOW"
  | "ASK"
  | "BLOCK"
  | "PROTECTED"
  | "PARTIALLY PROTECTED"
  | "UNPROTECTED"
  | "UNVERIFIED"
  | "TRUSTED"
  | "UNTRUSTED"
  | "TAINTED"
  | "RUNNING"
  | "COMPLETED"
  | "AWAITING_ASK"
  | "BLOCKED"
  | "PENDING"
  | "APPROVED"
  | "REVOKED"
  | "CONSUMED";

function palette(variant: string): { fg: string; bg: string; border: string } {
  switch (variant.toUpperCase()) {
    case "ALLOW":
    case "PROTECTED":
    case "APPROVED":
    case "COMPLETED":
    case "CONSUMED":
      return { fg: "var(--sec-allow)", bg: "var(--sec-allow-soft)", border: "var(--sec-allow)" };
    case "ASK":
    case "AWAITING_ASK":
    case "PENDING":
    case "PARTIALLY PROTECTED":
      return { fg: "var(--sec-ask)", bg: "var(--sec-ask-soft)", border: "var(--sec-ask)" };
    case "BLOCK":
    case "BLOCKED":
    case "UNPROTECTED":
    case "REVOKED":
    case "UNTRUSTED":
    case "TAINTED":
      return { fg: "var(--sec-block)", bg: "var(--sec-block-soft)", border: "var(--sec-block)" };
    case "TRUSTED":
    case "RUNNING":
      return { fg: "var(--sec-trust)", bg: "var(--sec-trust-soft)", border: "var(--sec-trust)" };
    default:
      return {
        fg: "var(--sec-unverified)",
        bg: "var(--sec-unverified-soft)",
        border: "var(--sec-unverified)",
      };
  }
}

export function SecurityBadge({ label, className = "" }: { label: Variant | string; className?: string }) {
  const colors = palette(label);
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider border whitespace-nowrap ${className}`}
      style={{
        color: colors.fg,
        backgroundColor: colors.bg,
        borderColor: colors.border,
      }}
    >
      {label.replaceAll("_", " ")}
    </span>
  );
}
