import type { AuditEvent } from "./types";

const BARE_TIME_RE = /^\d{2}:\d{2}:\d{2}$/;

/**
 * Format an audit timestamp for compact UI display without corrupting ISO-8601
 * strings or timezone offsets. Underlying audit event data is never mutated.
 */
export function formatAuditTimestamp(raw?: string, fallback = "—"): string {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (!trimmed) return fallback;
  if (BARE_TIME_RE.test(trimmed)) return trimmed;

  // Require an ISO-like date prefix before parsing to avoid guessing arbitrary strings.
  if (/^\d{4}-\d{2}-\d{2}T/.test(trimmed)) {
    const dt = new Date(trimmed);
    if (!Number.isNaN(dt.getTime())) {
      const hh = String(dt.getUTCHours()).padStart(2, "0");
      const mm = String(dt.getUTCMinutes()).padStart(2, "0");
      const ss = String(dt.getUTCSeconds()).padStart(2, "0");
      return `${hh}:${mm}:${ss} UTC`;
    }
  }
  return trimmed;
}

/**
 * Derive a meaningful event label strictly from fields present on the event.
 * Real engine audit rows emit `tool` (and `rule_id`), while preview fixtures emit `tool_name`.
 */
export function formatAuditEventLabel(
  ev: Pick<AuditEvent, "tool" | "tool_name" | "event_type" | "rule_id">
): string {
  for (const candidate of [ev.tool_name, ev.tool, ev.event_type, ev.rule_id]) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  return "event";
}

export function getAuditTaintRoots(
  ev: Pick<AuditEvent, "taint_roots" | "tainted_by">
): string[] {
  if (Array.isArray(ev.taint_roots) && ev.taint_roots.length > 0) return ev.taint_roots;
  if (Array.isArray(ev.tainted_by) && ev.tainted_by.length > 0) return ev.tainted_by;
  return [];
}
