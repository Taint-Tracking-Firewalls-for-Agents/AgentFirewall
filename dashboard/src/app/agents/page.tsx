"use client";

import React, { useEffect, useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { AgentToolGraph } from "@/components/AgentToolGraph";
import { CoverageBadge, HealthPill, VerdictBadge } from "@/components/StatusBadges";

interface ConsumerAIProvider {
  id: string;
  name: string;
  origins: string[];
  tier_support: string;
  limitations: string;
  enabled: boolean;
  extension_connected: boolean;
  compatible: boolean | null;
  last_seen: string | null;
  blocks: number;
  asks: number;
  attachments_checked: number;
  protection_state: "protected" | "paused" | "check_ui" | "extension_ready";
}

interface ConsumerAIEvent {
  event_id: string;
  timestamp: string;
  provider_id: string;
  surface: string;
  verdict: string;
  action: string;
  summary: string;
}

interface ConsumerAIStatus {
  extension_connected: boolean;
  raw_prompts_stored: boolean;
  providers: ConsumerAIProvider[];
  recent_events: ConsumerAIEvent[];
  totals: {
    providers_supported: number;
    blocks: number;
    asks: number;
    events_buffered: number;
  };
}

const DEFAULT_CONSUMER_PROVIDERS: ConsumerAIProvider[] = [
  {
    id: "chatgpt",
    name: "ChatGPT",
    origins: ["https://chatgpt.com", "https://chat.openai.com"],
    tier_support: "Free & paid consumer accounts (no API key required)",
    limitations: "Browser web UI only; native apps & backend inference outside boundary.",
    enabled: true,
    extension_connected: false,
    compatible: null,
    last_seen: null,
    blocks: 0,
    asks: 0,
    attachments_checked: 0,
    protection_state: "extension_ready",
  },
  {
    id: "claude",
    name: "Claude",
    origins: ["https://claude.ai"],
    tier_support: "Free & paid consumer accounts (no Claude Code or API key required)",
    limitations: "Browser web UI only; sign-in required to inspect live composer.",
    enabled: true,
    extension_connected: false,
    compatible: null,
    last_seen: null,
    blocks: 0,
    asks: 0,
    attachments_checked: 0,
    protection_state: "extension_ready",
  },
  {
    id: "gemini",
    name: "Google Gemini",
    origins: ["https://gemini.google.com"],
    tier_support: "Free & paid consumer accounts (no API key required)",
    limitations: "Browser web UI only; native mobile apps & backend inference outside boundary.",
    enabled: true,
    extension_connected: false,
    compatible: null,
    last_seen: null,
    blocks: 0,
    asks: 0,
    attachments_checked: 0,
    protection_state: "extension_ready",
  },
  {
    id: "copilot",
    name: "Microsoft Copilot",
    origins: ["https://copilot.microsoft.com", "https://copilot.com"],
    tier_support: "Consumer Microsoft Copilot web UI (no paid API key required)",
    limitations: "Consumer web UI only; enterprise Microsoft 365 Copilot & GitHub Copilot IDE are separate.",
    enabled: true,
    extension_connected: false,
    compatible: null,
    last_seen: null,
    blocks: 0,
    asks: 0,
    attachments_checked: 0,
    protection_state: "extension_ready",
  },
];

const HOST_INTEGRATIONS = [
  {
    name: "Antigravity IDE",
    mode: "MCP Wrapper + Host Hooks",
    status: "Supported (verified)",
    state: "online" as const,
    note: "Supports proxy-stdio wrapping plus pre-tool hooks with backup & rollback.",
  },
  {
    name: "Cursor",
    mode: "MCP Wrapper + Hook Helper",
    status: "Optional Helper",
    state: "warn" as const,
    note: "Optional developer integration. Not required for consumer AI web protection.",
  },
  {
    name: "Claude Code",
    mode: "MCP Wrapper + Hook Helper",
    status: "Optional Helper",
    state: "warn" as const,
    note: "Optional developer integration; no Claude Code subscription is required for AgentFirewall.",
  },
];

function providerPill(state: ConsumerAIProvider["protection_state"]): {
  label: string;
  health: "online" | "warn" | "offline";
} {
  switch (state) {
    case "protected":
      return { label: "Protected (Live)", health: "online" };
    case "paused":
      return { label: "Paused", health: "warn" };
    case "check_ui":
      return { label: "Check UI", health: "warn" };
    default:
      return { label: "Local Extension Ready", health: "warn" };
  }
}

export default function AgentsPage() {
  const { dataMode, overview, applyContainment } = useCommandCenter();
  const [msg, setMsg] = useState<string | null>(null);
  const [consumerStatus, setConsumerStatus] = useState<ConsumerAIStatus | null>(null);
  const agents = overview?.inventory ?? [];
  const tools = overview?.tools ?? [];
  const canContain =
    overview?.source === "live" &&
    overview.engineReachable &&
    overview.operator.authenticated;

  useEffect(() => {
    if (dataMode !== "live" || overview?.source !== "live" || !overview.engineReachable) {
      setConsumerStatus(null);
      return;
    }
    let cancelled = false;
    fetch("/api/consumer-ai?limit=15", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: ConsumerAIStatus | null) => {
        if (!cancelled && data && Array.isArray(data.providers)) {
          setConsumerStatus(data);
        }
      })
      .catch(() => {
        if (!cancelled) setConsumerStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [dataMode, overview?.source, overview?.engineReachable]);

  const providers = consumerStatus?.providers ?? DEFAULT_CONSUMER_PROVIDERS;
  const recentConsumerEvents = consumerStatus?.recent_events ?? [];

  async function handleSuspend(sessionId: string) {
    setMsg(null);
    const res = await applyContainment({
      action_type: "suspend_session",
      target: sessionId,
      reason: "Operator-initiated suspension via Command Center",
    });
    setMsg(res.ok ? `Suspended ${sessionId}` : `Error: ${res.error}`);
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Agents</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Consumer AI web protection (free &amp; paid accounts, no API keys required), agent inventory, MCP access graph, and optional developer integrations.
        </p>
      </div>

      {msg && (
        <div role="status" className="afw-panel-alt p-3 text-[12px]">
          {msg}
        </div>
      )}

      {/* Consumer AI Web Protection */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Consumer AI Web Protection (MV3 Extension)
            </h2>
            <p className="text-[12px] mt-0.5" style={{ color: "var(--muted)" }}>
              Single shared local-first scanner across ChatGPT, Claude, Google Gemini, and Microsoft Copilot web UIs.
              {consumerStatus?.extension_connected
                ? " Receiving sanitized metadata-only heartbeats from your local extension."
                : " No live extension heartbeat received by this engine yet (extension protects locally even when engine sync is off)."}
            </p>
          </div>
          <HealthPill
            state={consumerStatus?.extension_connected ? "online" : "warn"}
            label={consumerStatus?.extension_connected ? "Extension Synced" : "Local-Only / Disconnected"}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
          {providers.map((p) => {
            const pill = providerPill(p.protection_state);
            return (
              <div key={p.id} className="afw-panel-alt p-4 space-y-2.5 text-[12px]">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-bold text-[14px] whitespace-nowrap">{p.name}</span>
                  <span className="shrink-0">
                    <HealthPill state={pill.health} label={pill.label} />
                  </span>
                </div>
                <div className="flex flex-wrap gap-x-2 gap-y-1 font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                  {p.origins.map((origin) => (
                    <span key={origin} className="whitespace-nowrap">{origin}</span>
                  ))}
                </div>
                <div className="text-[11.5px]" style={{ color: "var(--muted)" }}>
                  {p.tier_support}
                </div>
                <div className="flex items-center justify-between text-[11px] pt-2 border-t" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <span className="tabular-nums">{p.blocks} blocked · {p.asks} reviews</span>
                  <span>{p.last_seen ? "Synced" : "No sync yet"}</span>
                </div>
                <p className="text-[11px] leading-relaxed" style={{ color: "var(--muted)" }}>
                  {p.limitations}
                </p>
              </div>
            );
          })}
        </div>

        {recentConsumerEvents.length > 0 && (
          <div className="space-y-1.5 pt-2">
            <div className="text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Recent Sanitized Consumer AI Events (No Raw Prompts Stored)
            </div>
            <div className="space-y-1">
              {recentConsumerEvents.slice(0, 6).map((evt) => (
                <div
                  key={evt.event_id}
                  className="afw-panel-alt px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px]"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <VerdictBadge verdict={evt.verdict} />
                    <span className="font-mono uppercase text-[10.5px]" style={{ color: "var(--muted)" }}>
                      {evt.provider_id}
                    </span>
                    <span className="truncate">{evt.summary || evt.action}</span>
                  </div>
                  <span className="text-[10.5px]" style={{ color: "var(--muted)" }}>
                    {evt.surface} · {evt.action}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Optional Host Integration Matrix */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {HOST_INTEGRATIONS.map((intg) => (
          <div key={intg.name} className="afw-panel p-4 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="font-bold text-[14px]">{intg.name}</div>
              <HealthPill state={intg.state} label={intg.status} />
            </div>
            <div className="text-[11px] font-mono" style={{ color: "var(--muted)" }}>
              {intg.mode}
            </div>
            <p className="text-[12px]" style={{ color: "var(--muted)" }}>
              {intg.note}
            </p>
          </div>
        ))}
      </section>

      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          Agent ↔ Registered Tool Graph
        </h2>
        <AgentToolGraph agents={agents} tools={tools} />
      </section>

      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          Observed Agent Inventory ({agents.length})
        </h2>
        {agents.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            No agent sessions reported yet by <code>/v1/secops</code>.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {agents.map((ag) => (
              <div key={ag.principal_id} className="afw-panel-alt p-4 text-[12px] space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-[13px]">{ag.principal_id}</span>
                  <CoverageBadge status={ag.coverage || "UNVERIFIED"} />
                </div>
                {ag.task_summary && <div>{ag.task_summary}</div>}
                {ag.coverage_reason && (
                  <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                    {ag.coverage_reason}
                  </div>
                )}
                <div className="flex items-center justify-between text-[11px] pt-1" style={{ color: "var(--muted)" }}>
                  <span>
                    Last tool: <code>{ag.last_tool || "—"}</code>
                    {ag.tool_calls !== undefined ? ` · ${ag.tool_calls} calls` : ""}
                  </span>
                  {ag.session_id && canContain && (
                    <button
                      type="button"
                      onClick={() => void handleSuspend(ag.session_id!)}
                      className="px-2.5 py-1 rounded-md border font-semibold cursor-pointer"
                      style={{
                        borderColor: "var(--sec-block)",
                        color: "var(--sec-block)",
                        backgroundColor: "var(--sec-block-soft)",
                      }}
                    >
                      Suspend session
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
