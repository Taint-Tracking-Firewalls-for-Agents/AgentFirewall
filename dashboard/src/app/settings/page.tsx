"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ChevronDown, PlayCircle } from "lucide-react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { triggerIntroReplay } from "@/components/IntroOverlay";
import { HealthPill } from "@/components/StatusBadges";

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
  const [showAdvanced, setShowAdvanced] = useState(false);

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
      // ignore malformed preferences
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
      .catch(() => undefined);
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
        // ignore storage errors
      }
      return next;
    });
  }

  const caps = overview?.capabilityStatus;

  return (
    <div className="space-y-5 max-w-5xl">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Settings</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Appearance, data source, personal automation boundaries, and optional diagnostics.
        </p>
      </div>

      {/* Appearance — strictly Light / Dark */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Appearance
          </h2>
          <button
            type="button"
            onClick={triggerIntroReplay}
            className="afw-btn-secondary px-3 py-1.5 text-[12px] inline-flex items-center gap-1.5 cursor-pointer"
          >
            <PlayCircle className="w-3.5 h-3.5" />
            Replay Intro
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setTheme("light")}
            className={theme === "light" ? "afw-btn-primary px-4 py-2 text-[12px] cursor-pointer" : "afw-btn-secondary px-4 py-2 text-[12px] cursor-pointer"}
          >
            Light
          </button>
          <button
            type="button"
            onClick={() => setTheme("dark")}
            className={theme === "dark" ? "afw-btn-primary px-4 py-2 text-[12px] cursor-pointer" : "afw-btn-secondary px-4 py-2 text-[12px] cursor-pointer"}
          >
            Dark
          </button>
        </div>
      </section>

      {/* Data Source */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          Data Source
        </h2>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setDataMode("live")}
            className={dataMode === "live" ? "afw-btn-primary px-4 py-2 text-[12px] cursor-pointer" : "afw-btn-secondary px-4 py-2 text-[12px] cursor-pointer"}
          >
            Live Security Engine (BFF)
          </button>
          <button
            type="button"
            onClick={() => setDataMode("preview")}
            className={dataMode === "preview" ? "afw-btn-primary px-4 py-2 text-[12px] cursor-pointer" : "afw-btn-secondary px-4 py-2 text-[12px] cursor-pointer"}
          >
            Illustrative Preview Fixtures
          </button>
        </div>
        <div className="text-[12px]" style={{ color: "var(--muted)" }}>
          Engine bearer tokens stay strictly inside the Next.js server-side BFF (<code>dashboard/.env.local</code>). Zero credentials are exposed to browser JavaScript or <code>localStorage</code>.
        </div>
      </section>

      {/* Personal Automation Boundaries */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Personal Automation Boundaries
          </h2>
          <Link href="/privacy" className="text-[12px] hover:underline" style={{ color: "var(--sec-trust)" }}>
            Manage Device Privacy Grants →
          </Link>
        </div>
        <p className="text-[12px]" style={{ color: "var(--muted)" }}>
          Changing modes never weakens privacy BLOCK defaults (clipboard, keylogging, input monitoring, credentials, or exfiltration) or allows destructive actions automatically.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[12px]">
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
                onClick={() => void selectAutomationMode(item.id)}
                className="afw-panel-alt p-3.5 text-left rounded-lg border cursor-pointer disabled:opacity-60 space-y-1"
                style={{
                  borderColor: active ? "var(--brand-accent)" : "var(--line-strong)",
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">{item.title}</span>
                  {active && <HealthPill state="online" label="Active" />}
                </div>
                <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                  {item.desc}
                </div>
              </button>
            );
          })}
        </div>
        {boundary && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px]" style={{ color: "var(--muted)" }}>
            <div className="afw-panel-alt p-2.5">
              <strong className="block" style={{ color: "var(--ink)" }}>Workspace</strong>
              {boundary.config.workspace_access}
            </div>
            <div className="afw-panel-alt p-2.5">
              <strong className="block" style={{ color: "var(--ink)" }}>Shell</strong>
              {boundary.config.shell_execution}
            </div>
            <div className="afw-panel-alt p-2.5">
              <strong className="block" style={{ color: "var(--ink)" }}>Steps Used</strong>
              {boundary.steps_used} / {boundary.config.max_scope_steps}
            </div>
            <div className="afw-panel-alt p-2.5">
              <strong className="block" style={{ color: "var(--ink)" }}>Destructive</strong>
              {boundary.config.destructive_actions.toUpperCase()}
            </div>
          </div>
        )}
        {boundaryMsg && <div role="status" className="text-[12px]">{boundaryMsg}</div>}
      </section>

      {/* Safe UI Preferences */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          Notifications &amp; Display
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[12px]">
          {[
            { key: "desktopAlerts" as const, label: "Approval notifications", desc: "Highlight pending ASK decisions in the UI" },
            { key: "compactApprovals" as const, label: "Compact approval layout", desc: "Denser approval cards for triage" },
            { key: "showAdvisoryIntel" as const, label: "Show advisory threat intel", desc: "Read-only context (never overrides BLOCK)" },
          ].map((item) => (
            <label key={item.key} className="afw-panel-alt p-3 flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={prefs[item.key]}
                onChange={(e) => updatePref(item.key, e.target.checked)}
                className="mt-1"
              />
              <div>
                <div className="font-semibold">{item.label}</div>
                <div className="text-[11px]" style={{ color: "var(--muted)" }}>{item.desc}</div>
              </div>
            </label>
          ))}
        </div>
      </section>

      {/* Collapsible Advanced Diagnostics */}
      <section className="afw-panel overflow-hidden">
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="w-full px-5 py-3.5 flex items-center justify-between text-left cursor-pointer"
        >
          <span className="text-[13px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Advanced Diagnostics &amp; Protected Core
          </span>
          <ChevronDown className={`w-4 h-4 transition-transform ${showAdvanced ? "rotate-180" : ""}`} />
        </button>

        {showAdvanced && (
          <div className="px-5 pb-5 space-y-4 border-t pt-4" style={{ borderColor: "var(--line)" }}>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[12px]">
              {[
                "Deterministic ALLOW / ASK / BLOCK enforcement",
                "HMAC-authenticated SQLite audit chain",
                "Operator authentication & anti-self-approval",
                "Fail-closed MCP proxy boundary (proxy-stdio)",
              ].map((rule) => (
                <div key={rule} className="afw-panel-alt p-2.5 flex items-center justify-between gap-2">
                  <span className="font-medium">{rule}</span>
                  <HealthPill state="locked" label="Locked" />
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[12px]">
              {[
                { label: "Health & Policy Metadata (/health)", ok: caps?.liveHealth, note: "Live API" },
                { label: "Registered MCP Tools (/v1/tools)", ok: caps?.liveTools, note: "Live API" },
                { label: "Sanitized Audit Feed (/v1/audit)", ok: caps?.liveAudit, note: "Requires admin token" },
                { label: "Approval Queue & Mutations (/v1/approvals)", ok: caps?.liveApprovals, note: "Requires operator login" },
                { label: "SecOps Inventory & Containment (/v1/secops)", ok: caps?.liveSecops, note: "Requires admin token" },
                { label: "Provenance Graph API (/v1/provenance/{sid})", ok: caps?.liveProvenanceApi, note: "On-demand session lookup" },
                { label: "Governed Tasks (/v1/tasks)", ok: caps?.liveTaskOrchestration, note: "Live API" },
                { label: "Network Egress (/v1/egress)", ok: caps?.liveNetworkEgressStream, note: "proxy_observed_only" },
              ].map((item) => (
                <div key={item.label} className="afw-panel-alt p-2.5 flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium text-[11px]">{item.label}</div>
                    <div className="text-[10px]" style={{ color: "var(--muted)" }}>{item.note}</div>
                  </div>
                  <HealthPill state={item.ok ? "online" : "warn"} label={item.ok ? "Active" : "Unavailable"} />
                </div>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
