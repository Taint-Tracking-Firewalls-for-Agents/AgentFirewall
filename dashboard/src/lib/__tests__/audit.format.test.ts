import { describe, expect, it } from "vitest";
import {
  formatAuditEventLabel,
  formatAuditTimestamp,
  getAuditTaintRoots,
} from "../format";

describe("formatAuditTimestamp", () => {
  it("formats ISO-8601 UTC timestamps with microseconds without slicing timezone offsets", () => {
    expect(formatAuditTimestamp("2026-12-27T02:20:12.981186+00:00", "#1")).toBe("02:20:12 UTC");
    expect(formatAuditTimestamp("2026-12-27T02:20:12Z", "#1")).toBe("02:20:12 UTC");
  });

  it("normalizes non-UTC ISO-8601 offsets accurately to UTC", () => {
    expect(formatAuditTimestamp("2026-12-26T21:20:12-05:00", "#1")).toBe("02:20:12 UTC");
  });

  it("preserves bare HH:MM:SS preview strings and falls back when empty", () => {
    expect(formatAuditTimestamp("11:34:12", "#1")).toBe("11:34:12");
    expect(formatAuditTimestamp("", "#42")).toBe("#42");
    expect(formatAuditTimestamp(undefined, "#42")).toBe("#42");
  });

  it("preserves unrecognized non-ISO strings verbatim", () => {
    expect(formatAuditTimestamp("custom-clock", "#1")).toBe("custom-clock");
  });
});

describe("formatAuditEventLabel", () => {
  it("prefers tool_name, then real engine tool field, then event_type, then rule_id", () => {
    expect(formatAuditEventLabel({ tool_name: "send_email", tool: "other" })).toBe("send_email");
    expect(formatAuditEventLabel({ tool: "read_file", rule_id: "workspace_read_allow" })).toBe("read_file");
    expect(formatAuditEventLabel({ tool: "run_command", rule_id: "workspace_command_not_granted_ask" })).toBe("run_command");
    expect(formatAuditEventLabel({ event_type: "lockdown_engaged", rule_id: "lockdown" })).toBe("lockdown_engaged");
    expect(formatAuditEventLabel({ rule_id: "workspace_dangerous_command_blocked" })).toBe("workspace_dangerous_command_blocked");
    expect(formatAuditEventLabel({})).toBe("event");
  });
});

describe("getAuditTaintRoots", () => {
  it("supports both preview taint_roots and real engine tainted_by", () => {
    expect(getAuditTaintRoots({ taint_roots: ["s1"] })).toEqual(["s1"]);
    expect(getAuditTaintRoots({ tainted_by: ["s2", "s3"] })).toEqual(["s2", "s3"]);
    expect(getAuditTaintRoots({})).toEqual([]);
  });
});
