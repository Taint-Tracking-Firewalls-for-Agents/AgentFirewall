"use client";

import React, { useEffect, useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { SecurityBadge } from "@/components/SecurityBadge";

interface SafeUiPrefs {
  desktopAlerts: boolean;
  compactApprovals: boolean;
  showAdvisoryIntel: boolean;
}

interface AutomationBoundaryStatus {
  config: {
    mode: "assistive" | "supervised" | "bounded";
    workspace_access: string;
    shell_execution: string;
    mcp_tools: string;
    sensitive_operations: string;
    destructive_actions: string;
    max_duration_seconds: number;
    max_scope_steps: number;
    effective_device_privacy: Record<string, string>;
  };
  expired: boolean;
  remaining_seconds: number | null;
  steps_used: number;
  presets: Record<string, { mode: string; summary: string }>;
}

const DEFAULT_PREFS: SafeUiPrefs = {
  desktopAlerts: true,
  compactApprovals: false,
  showAdvisoryIntel: true,
};

export default function SettingsPage() {
  const { theme, setTheme, dataMode, setDataMode, overview } = useCommandCenter();
  const [prefs, setPrefs] = useState<SafeUiPrefs>(DEFAULT_PREFS);
  const [boundary, setBoundary] = useState<AutomationBoundaryStatus | null>(null);
  const [boundaryMsg, setBoundaryMsg] = useState<string>("");
  const [boundaryBusy, setBoundaryBusy] = useState(false);

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem("afw_ui_prefs");
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<SafeUiPrefs>;
        setPrefs({
          desktopAlerts: Boolean(parsed.desktopAlerts ?? DEFAULT_PREFS.desktopAlerts),
          compactApprovals: Boolean(parsed.compactApprovals ?? DEFAULT_PREFS.compactApprovals),
          showAdvisoryIntel: Boolean(parsed.showAdvisoryIntel ?? DEFAULT_PREFS.showAdvisoryIntel),
        });
      }
    } catch {
      // Ignore malformed local preferences cleanly
    }
  }, []);

  useEffect(() => {
    if (dataMode !== "live") {
      setBoundary(null);
      return;
    }
    let active = true;
    fetch("/api/automation-boundaries")
      .then(async (r) => (r.ok ? ((await r.json()) as AutomationBoundaryStatus) : null))
      .then((d) => {
        if (active && d) setBoundary(d);
      })
      .catch(() => {
        // Leave null when engine unreachable
      });
    return () => {
      active = false;
    };
  }, [dataMode]);

  async function selectAutomationMode(mode: "assistive" | "supervised" | "bounded") {
    setBoundaryBusy(true);
    setBoundaryMsg("");
    try {
      const res = await fetch("/api/automation-boundaries", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          "X-AFW-CSRF": "1",
        },
        body: JSON.stringify({ mode, with_expiry: mode === "bounded" }),
      });
      const data = await res.json();
      if (!res.ok) {
        setBoundaryMsg(data?.error || "Unable to update automation mode.");
      } else {
        setBoundary(data as AutomationBoundaryStatus);
        setBoundaryMsg(`Active automation mode set to ${mode}.`);
      }
    } catch {
      setBoundaryMsg("Network error contacting Security Engine BFF.");
    } finally {
      setBoundaryBusy(false);
    }
  }

  function updatePref<K extends keyof SafeUiPrefs>(key: K, value: SafeUiPrefs[K]) {
    setPrefs((prev) => {
      const next = { ...prev, [key]: value };
      try {
        window.localStorage.setItem("afw_ui_prefs", JSON.stringify(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }

  const caps = overview?.capabilityStatus;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display font-black text-4xl uppercase">Settings</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Theme preferences, local BFF connection status, and honest backend capability matrix.
        </p>
      </div>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Appearance</h2>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setTheme("light")}
            className="px-4 py-2 rounded border text-[12px] font-semibold cursor-pointer"
            style={{
              backgroundColor: theme === "light" ? "var(--ink)" : "var(--panel-alt)",
              color: theme === "light" ? "var(--panel)" : "var(--ink)",
              borderColor: "var(--line-strong)",
            }}
          >
            Light — Mint &amp; Navy
          </button>
          <button
            type="button"
            onClick={() => setTheme("dark")}
            className="px-4 py-2 rounded border text-[12px] font-semibold cursor-pointer"
            style={{
              backgroundColor: theme === "dark" ? "var(--brand-accent)" : "var(--panel-alt)",
              color: theme === "dark" ? "#0A0A0F" : "var(--ink)",
              borderColor: "var(--line-strong)",
            }}
          >
            Dark — Ink &amp; Lime
          </button>
        </div>
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Data Source</h2>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setDataMode("live")}
            className="px-4 py-2 rounded border text-[12px] font-semibold cursor-pointer"
            style={{
              backgroundColor: dataMode === "live" ? "var(--ink)" : "var(--panel-alt)",
              color: dataMode === "live" ? "var(--panel)" : "var(--ink)",
              borderColor: "var(--line-strong)",
            }}
          >
            Live Security Engine (BFF)
          </button>
          <button
            type="button"
            onClick={() => setDataMode("preview")}
            className="px-4 py-2 rounded border text-[12px] font-semibold cursor-pointer"
            style={{
              backgroundColor: dataMode === "preview" ? "var(--sec-ask)" : "var(--panel-alt)",
              color: dataMode === "preview" ? "#0A0A0F" : "var(--ink)",
              borderColor: "var(--line-strong)",
            }}
          >
            Illustrative Preview Fixtures
          </button>
        </div>
        <div className="text-[11px]" style={{ color: "var(--muted)" }}>
          All engine bearer tokens stay strictly inside the Next.js server-side BFF (`dashboard/.env.local`). Zero credentials are exposed to browser JavaScript or <code>localStorage</code>.
        </div>
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Safe UI Preferences</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[11px]">
          {[
            { key: "desktopAlerts" as const, label: "Approval notifications", desc: "Highlight pending ASK decisions in the UI" },
            { key: "compactApprovals" as const, label: "Compact approval layout", desc: "Denser approval cards for triage" },
            { key: "showAdvisoryIntel" as const, label: "Show advisory threat intel", desc: "Read-only context (never overrides BLOCK)" },
          ].map((item) => (
            <label key={item.key} className="afw-panel-alt p-2.5 flex items-start gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={prefs[item.key]}
                onChange={(e) => updatePref(item.key, e.target.checked)}
                className="mt-0.5"
              />
              <div>
                <div className="font-semibold">{item.label}</div>
                <div className="text-[10px]" style={{ color: "var(--muted)" }}>{item.desc}</div>
              </div>
            </label>
          ))}
        </div>
        <div className="text-[10px]" style={{ color: "var(--muted)" }}>
          Stored locally in browser preferences only. Never contains credentials or alters policy enforcement.
        </div>
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Personal Automation Boundaries</h2>
        <p className="text-[11px]" style={{ color: "var(--muted)" }}>
          Control how much autonomy agents receive. Changing modes never weakens privacy BLOCK defaults (clipboard, keylogging, input monitoring, credentials, or exfiltration) or allows destructive actions automatically.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[11px]">
          {(
            [
              {
                id: "assistive" as const,
                title: "Assistive",
                desc: "Reads flow quietly; edits, shell commands, MCP writes, and consequential actions ask first.",
              },
              {
                id: "supervised" as const,
                title: "Supervised (Default)",
                desc: "Routine authorized edits, searches, and allowlisted tests proceed automatically; sensitive actions ask.",
              },
              {
                id: "bounded" as const,
                title: "Bounded Automation",
                desc: "Broader multi-step workflows run inside explicit duration, server, and step limits.",
              },
            ]
          ).map((item) => {
            const active = boundary?.config.mode === item.id;
            return (
              <button
                key={item.id}
                type="button"
                disabled={boundaryBusy || dataMode !== "live"}
                onClick={() => selectAutomationMode(item.id)}
                className="afw-panel-alt p-3 text-left rounded border cursor-pointer disabled:opacity-60"
                style={{
                  borderColor: active ? "var(--brand-accent)" : "var(--line-strong)",
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">{item.title}</span>
                  {active && <SecurityBadge label="ALLOW" />}
                </div>
                <div className="text-[10px] mt-1" style={{ color: "var(--muted)" }}>{item.desc}</div>
              </button>
            );
          })}
        </div>
        {boundary && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[10px]" style={{ color: "var(--muted)" }}>
            <div className="afw-panel-alt p-2">
              <strong className="block" style={{ color: "var(--ink)" }}>Workspace</strong>
              {boundary.config.workspace_access}
            </div>
            <div className="afw-panel-alt p-2">
              <strong className="block" style={{ color: "var(--ink)" }}>Shell</strong>
              {boundary.config.shell_execution}
            </div>
            <div className="afw-panel-alt p-2">
              <strong className="block" style={{ color: "var(--ink)" }}>Steps Used</strong>
              {boundary.steps_used} / {boundary.config.max_scope_steps}
            </div>
            <div className="afw-panel-alt p-2">
              <strong className="block" style={{ color: "var(--ink)" }}>Destructive</strong>
              {boundary.config.destructive_actions.toUpperCase()}
            </div>
          </div>
        )}
        {boundaryMsg && (
          <div className="text-[11px]" style={{ color: "var(--ink)" }}>{boundaryMsg}</div>
        )}
      </section>

      <section className="afw-panel p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="font-display font-bold text-xl uppercase">Device Privacy Guard</h2>
          <SecurityBadge label={boundary ? "PROTECTED" : "UNVERIFIED"} />
        </div>
        <p className="text-[11px]" style={{ color: "var(--muted)" }}>
          Effective verdicts enforced for sensitive device capabilities. Hard BLOCK defaults (clipboard, keylogging, input monitoring, credentials, exfiltration) cannot be weakened by automation modes.
        </p>
        {boundary?.config.effective_device_privacy &&
        Object.keys(boundary.config.effective_device_privacy).length > 0 ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-[11px]">
            {Object.entries(boundary.config.effective_device_privacy)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([cap, verdict]) => (
                <div
                  key={cap}
                  className="afw-panel-alt px-3 py-2 flex items-center justify-between gap-2"
                >
                  <span className="font-mono text-[10px] truncate">{cap}</span>
                  <SecurityBadge label={verdict.toUpperCase()} />
                </div>
              ))}
          </div>
        ) : (
          <div className="afw-panel-alt p-3 text-[11px]" style={{ color: "var(--muted)" }}>
            Connect to a live Security Engine to inspect active Device Privacy Guard verdicts.
          </div>
        )}
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Protected Security Core (Read-Only)</h2>
        <div className="text-[11px]" style={{ color: "var(--muted)" }}>
          Core enforcement invariants cannot be disabled from the dashboard UI:
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
          {[
            "Deterministic ALLOW / ASK / BLOCK enforcement",
            "HMAC-authenticated SQLite audit chain",
            "Operator authentication & anti-self-approval",
            "Fail-closed MCP proxy boundary (proxy-stdio)",
          ].map((rule) => (
            <div key={rule} className="afw-panel-alt p-2.5 flex items-center justify-between gap-2">
              <span className="font-semibold">{rule}</span>
              <SecurityBadge label="LOCKED" />
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[10px]" style={{ color: "var(--muted)" }}>
          <div className="afw-panel-alt p-2">
            <strong className="block" style={{ color: "var(--ink)" }}>Authoritative</strong>
            Wrapped MCP calls via <code>proxy-stdio</code>.
          </div>
          <div className="afw-panel-alt p-2">
            <strong className="block" style={{ color: "var(--ink)" }}>Best-Effort</strong>
            Native host hooks (subject to host timeouts/enablement).
          </div>
          <div className="afw-panel-alt p-2">
            <strong className="block" style={{ color: "var(--ink)" }}>Not Supported</strong>
            Direct unproxied OS apps or kernel-level capture.
          </div>
        </div>
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Backend Capability Status</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
          {[
            { label: "Health & Policy Metadata (/health)", ok: caps?.liveHealth, note: "Live API" },
            { label: "Registered MCP Tools (/v1/tools)", ok: caps?.liveTools, note: "Live API" },
            { label: "Sanitized Audit Feed (/v1/audit)", ok: caps?.liveAudit, note: "Requires admin token" },
            { label: "Approval Queue & Mutations (/v1/approvals)", ok: caps?.liveApprovals, note: "Requires operator login" },
            { label: "SecOps Inventory & Containment (/v1/secops)", ok: caps?.liveSecops, note: "Requires admin token" },
            { label: "Provenance Graph API (/v1/provenance/{sid})", ok: caps?.liveProvenanceApi, note: "On-demand session lookup" },
            { label: "Autonomous Task Orchestration (/v1/tasks)", ok: caps?.liveTaskOrchestration, note: "Governed multi-step execution API" },
            { label: "Network Egress Observations (/v1/egress)", ok: caps?.liveNetworkEgressStream, note: "Live proxy egress feed" },
          ].map((item) => (
            <div key={item.label} className="afw-panel-alt p-2.5 flex items-center justify-between gap-2">
              <div>
                <div className="font-semibold">{item.label}</div>
                <div className="text-[10px]" style={{ color: "var(--muted)" }}>{item.note}</div>
              </div>
              <SecurityBadge label={item.ok ? "ALLOW" : "UNVERIFIED"} />
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
