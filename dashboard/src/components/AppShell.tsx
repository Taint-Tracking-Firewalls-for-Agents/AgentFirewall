"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  CheckCircle2,
  FileText,
  GitBranch,
  LayoutDashboard,
  Menu,
  Moon,
  Plus,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { useCommandCenter } from "./CommandCenterProvider";

const NAV_ITEMS = [
  { href: "/", label: "Command Center", icon: LayoutDashboard },
  { href: "/tasks", label: "Tasks", icon: Activity },
  { href: "/agents", label: "Agents", icon: Bot },
  { href: "/provenance", label: "Provenance", icon: GitBranch },
  { href: "/approvals", label: "Approvals", icon: CheckCircle2 },
  { href: "/policies", label: "Policies", icon: FileText },
  { href: "/security", label: "Security", icon: ShieldAlert },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { theme, toggleTheme, dataMode, setDataMode, overview, loading, refresh } =
    useCommandCenter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [connectOpen, setConnectOpen] = useState(false);

  const pendingApprovals =
    overview?.approvals.filter((a) => a.status === "PENDING").length ?? 0;

  const isLive = overview?.source === "live" && overview.engineReachable;
  const isPreview = overview?.source === "preview";

  const statusLabel = isPreview
    ? "Preview Fixtures"
    : isLive
      ? "Guard active"
      : "Engine offline";
  const statusColor = isPreview
    ? "var(--sec-ask)"
    : isLive
      ? "var(--sec-allow)"
      : "var(--sec-block)";

  return (
    <div className="min-h-screen flex">
      {/* Mobile overlay */}
      {mobileOpen && (
        <button
          type="button"
          aria-label="Close navigation"
          className="fixed inset-0 bg-black/50 z-30 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Left Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen w-[232px] shrink-0 flex flex-col justify-between transition-transform lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
        style={{
          backgroundColor: "var(--sidebar-bg)",
          color: "var(--sidebar-ink)",
          borderRight: "1px solid var(--sidebar-line)",
        }}
      >
        <div className="p-4 overflow-y-auto">
          <div className="flex items-center justify-between mb-6">
            <Link href="/" className="flex items-center gap-2.5">
              <div
                className="w-8 h-8 rounded flex items-center justify-center border"
                style={{
                  borderColor: "var(--sidebar-line)",
                  backgroundColor: "rgba(255,255,255,0.06)",
                }}
              >
                <Shield className="w-4 h-4" style={{ color: "var(--brand-accent)" }} />
              </div>
              <div>
                <div className="font-display font-extrabold text-xl leading-none tracking-wide">
                  AGENT{" "}
                  <span style={{ color: "var(--brand-accent)" }}>FIREWALL</span>
                </div>
                <div
                  className="text-[10px] tracking-widest mt-0.5 uppercase"
                  style={{ color: "var(--sidebar-muted)" }}
                >
                  Command Center
                </div>
              </div>
            </Link>
            <button
              type="button"
              className="lg:hidden p-1"
              aria-label="Close menu"
              onClick={() => setMobileOpen(false)}
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav aria-label="Main navigation" className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const active =
                item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={() => setMobileOpen(false)}
                  className="flex items-center justify-between px-3 py-2 rounded text-[12px] font-medium transition-colors"
                  style={{
                    backgroundColor: active ? "var(--sidebar-active-bg)" : "transparent",
                    color: active ? "var(--sidebar-active-ink)" : "var(--sidebar-muted)",
                    border: active
                      ? "1px solid var(--sidebar-line)"
                      : "1px solid transparent",
                  }}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className="w-3.5 h-3.5"
                      style={{
                        color: active ? "var(--sec-allow)" : "currentColor",
                      }}
                    />
                    {item.label}
                  </span>
                  {item.href === "/approvals" && pendingApprovals > 0 && (
                    <span
                      className="text-[10px] font-bold px-1.5 py-0.5 rounded"
                      style={{
                        backgroundColor: "var(--sec-ask)",
                        color: "#0A0A0F",
                      }}
                    >
                      {pendingApprovals}
                    </span>
                  )}
                </Link>
              );
            })}
          </nav>
        </div>

        {/* Bottom Guard Telemetry */}
        <div className="p-4 border-t" style={{ borderColor: "var(--sidebar-line)" }}>
          <div
            className="rounded p-3 border text-[11px]"
            style={{
              borderColor: "var(--sidebar-line)",
              backgroundColor: "rgba(255,255,255,0.04)",
            }}
          >
            <div
              className="text-[9px] uppercase tracking-widest mb-1"
              style={{ color: "var(--sidebar-muted)" }}
            >
              Guard Telemetry
            </div>
            <div className="flex items-center gap-1.5 font-semibold">
              <span
                className="w-2 h-2 rounded-full inline-block"
                style={{ backgroundColor: statusColor }}
              />
              {isPreview ? "PREVIEW // FIXTURES" : isLive ? "ACTIVE // ENGINE" : "OFFLINE"}
            </div>
            <div
              className="text-[10px] mt-1 truncate"
              style={{ color: "var(--sidebar-muted)" }}
            >
              Policy: {overview?.health?.policy_version ?? "unavailable"}
            </div>
            <div
              className="text-[10px] truncate"
              style={{ color: "var(--sidebar-muted)" }}
            >
              Audit: {overview?.health?.audit_integrity ?? "unverified"}
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Utility Bar */}
        <header
          className="sticky top-0 z-20 px-4 lg:px-7 py-3 flex flex-wrap items-center justify-between gap-3 border-b"
          style={{
            backgroundColor: "color-mix(in srgb, var(--bg) 92%, transparent)",
            backdropFilter: "blur(6px)",
            borderColor: "var(--line)",
          }}
        >
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="lg:hidden p-1.5 rounded border"
              style={{ borderColor: "var(--line)", backgroundColor: "var(--panel)" }}
              aria-label="Open navigation"
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="w-4 h-4" />
            </button>
            <div
              className="text-[11px] flex items-center gap-2 px-2.5 py-1 rounded border"
              style={{
                borderColor: statusColor,
                backgroundColor: "var(--panel)",
              }}
            >
              <span
                className="w-2 h-2 rounded-full inline-block"
                style={{ backgroundColor: statusColor }}
              />
              <span className="font-semibold">{statusLabel}</span>
            </div>
            <div
              className="hidden sm:flex items-center rounded border overflow-hidden text-[11px]"
              style={{ borderColor: "var(--line)", backgroundColor: "var(--panel)" }}
            >
              <button
                type="button"
                onClick={() => setDataMode("live")}
                className="px-2.5 py-1 font-medium cursor-pointer"
                style={{
                  backgroundColor: dataMode === "live" ? "var(--ink)" : "transparent",
                  color: dataMode === "live" ? "var(--panel)" : "var(--muted)",
                }}
              >
                Live
              </button>
              <button
                type="button"
                onClick={() => setDataMode("preview")}
                className="px-2.5 py-1 font-medium cursor-pointer"
                style={{
                  backgroundColor: dataMode === "preview" ? "var(--sec-ask)" : "transparent",
                  color: dataMode === "preview" ? "#0A0A0F" : "var(--muted)",
                }}
              >
                Preview
              </button>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void refresh()}
              disabled={loading}
              className="px-2.5 py-1.5 rounded border text-[11px] flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              style={{
                backgroundColor: "var(--panel)",
                borderColor: "var(--line)",
              }}
              aria-label="Refresh telemetry"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              className="px-2.5 py-1.5 rounded border text-[11px] flex items-center gap-1.5 cursor-pointer"
              style={{
                backgroundColor: "var(--panel)",
                borderColor: "var(--line)",
              }}
              aria-label="Toggle light and dark theme"
            >
              {theme === "light" ? (
                <>
                  <Moon className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">Ink &amp; Lime</span>
                </>
              ) : (
                <>
                  <Sun className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">Mint &amp; Navy</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => setConnectOpen(true)}
              className="px-3 py-1.5 rounded text-[11px] font-semibold flex items-center gap-1.5 cursor-pointer"
              style={{
                backgroundColor: "var(--ink)",
                color: "var(--panel)",
                border: "1px solid var(--ink)",
              }}
            >
              <Plus className="w-3.5 h-3.5" />
              Connect Agent
            </button>
          </div>
        </header>

        {/* Preview mode honest banner */}
        {isPreview && (
          <div
            role="status"
            className="px-4 lg:px-7 py-2 text-[11px] border-b flex items-center justify-between gap-2"
            style={{
              backgroundColor: "var(--sec-ask-soft)",
              borderColor: "var(--sec-ask)",
              color: "var(--ink)",
            }}
          >
            <span>
              <strong>PREVIEW FIXTURES ACTIVE:</strong> Displaying illustrative sample data. Not live enforcement telemetry. State-changing actions are disabled.
            </span>
            <button
              type="button"
              onClick={() => setDataMode("live")}
              className="underline font-semibold shrink-0 cursor-pointer"
            >
              Switch to Live
            </button>
          </div>
        )}

        <main className="flex-1 p-4 lg:p-7 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>

      {/* Connect Agent Modal (uses real P2 CLI workflow) */}
      {connectOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Connect an AI Agent"
        >
          <div className="afw-panel max-w-lg w-full p-5">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4" style={{ color: "var(--sec-trust)" }} />
                <h2 className="font-display font-bold text-2xl uppercase">
                  Connect an AI Agent
                </h2>
              </div>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setConnectOpen(false)}
                className="p-1 rounded border cursor-pointer"
                style={{ borderColor: "var(--line)" }}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-[12px] mb-4" style={{ color: "var(--muted)" }}>
              Installing AgentFirewall does not automatically protect agents. Route supported stdio MCP servers through the local proxy using the verified CLI:
            </p>
            <div className="space-y-3 text-[11px]">
              <div className="afw-panel-alt p-3">
                <div className="font-semibold mb-1">1. Initialize local secrets &amp; storage</div>
                <code>agentfirewall init</code>
              </div>
              <div className="afw-panel-alt p-3">
                <div className="font-semibold mb-1">2. Start the Security Engine</div>
                <code>agentfirewall engine --production</code>
              </div>
              <div className="afw-panel-alt p-3">
                <div className="font-semibold mb-1">3. Preview and wrap stdio MCP configs</div>
                <code>agentfirewall wrap --dry-run</code>
                <br />
                <code>agentfirewall wrap --config .mcp.json --yes</code>
              </div>
              <div className="afw-panel-alt p-3">
                <div className="font-semibold mb-1">4. Verify actual proxy coverage</div>
                <code>agentfirewall status</code>
              </div>
            </div>
            <p className="text-[10px] mt-4" style={{ color: "var(--muted)" }}>
              Remote HTTP/SSE MCP servers and unwrapped direct SDK calls are not automatically intercepted.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
