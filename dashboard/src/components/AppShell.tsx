"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  FileText,
  GitBranch,
  LayoutDashboard,
  Lock,
  Menu,
  Moon,
  Plus,
  RefreshCw,
  Settings,
  ShieldAlert,
  Sun,
  Terminal,
  User,
  X,
} from "lucide-react";
import { useCommandCenter } from "./CommandCenterProvider";
import { IntroOverlay } from "./IntroOverlay";
import { CoverageBadge, HealthPill } from "./StatusBadges";

const NAV_ITEMS = [
  { href: "/", label: "Command Center", icon: LayoutDashboard },
  { href: "/activity", label: "Activity", icon: Activity },
  { href: "/agents", label: "Agents", icon: Bot },
  { href: "/policies", label: "Policies", icon: FileText },
  { href: "/approvals", label: "Approvals", icon: CheckCircle2 },
  { href: "/provenance", label: "Provenance", icon: GitBranch },
  { href: "/privacy", label: "Privacy", icon: Lock },
  { href: "/security", label: "Security", icon: ShieldAlert },
  { href: "/settings", label: "Settings", icon: Settings },
];

const CONNECT_STEPS = [
  {
    id: "init",
    title: "1. Initialize local secrets & storage",
    cmd: "agentfirewall init",
  },
  {
    id: "engine",
    title: "2. Start the Security Engine",
    cmd: "agentfirewall engine --production",
  },
  {
    id: "wrap",
    title: "3. Preview and wrap stdio MCP configs",
    cmd: "agentfirewall wrap --dry-run\nagentfirewall wrap --config .mcp.json --yes",
  },
  {
    id: "status",
    title: "4. Verify actual proxy coverage",
    cmd: "agentfirewall status",
  },
];

function pageBreadcrumb(pathname: string): string {
  if (pathname === "/") return "Overview";
  if (pathname.startsWith("/tasks")) return "Tasks";
  const found = NAV_ITEMS.find((i) => i.href !== "/" && pathname.startsWith(i.href));
  return found ? found.label : "Workspace";
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const {
    theme,
    setTheme,
    dataMode,
    setDataMode,
    overview,
    loading,
    lastSyncedAt,
    refresh,
  } = useCommandCenter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [connectOpen, setConnectOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [copyStatus, setCopyStatus] = useState<string>("");
  const connectCloseRef = useRef<HTMLButtonElement | null>(null);
  const connectTriggerRef = useRef<HTMLButtonElement | null>(null);
  const connectDialogRef = useRef<HTMLDivElement | null>(null);
  const mobileCloseRef = useRef<HTMLButtonElement | null>(null);
  const mobileTriggerRef = useRef<HTMLButtonElement | null>(null);
  const prevConnectOpen = useRef(false);
  const prevMobileOpen = useRef(false);

  const pendingApprovals =
    overview?.approvals.filter((a) => a.status === "PENDING").length ?? 0;

  const isLive = overview?.source === "live" && overview.engineReachable;
  const isPreview = overview?.source === "preview";

  const pillState = isPreview ? "preview" : isLive ? "online" : "offline";
  const pillLabel = isPreview
    ? "Preview Fixtures"
    : isLive
      ? "Engine Connected"
      : "Engine Offline";

  const syncText = lastSyncedAt
    ? `Synced ${lastSyncedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
    : "Not synced";

  useEffect(() => {
    if (connectOpen) {
      connectCloseRef.current?.focus();
    } else if (prevConnectOpen.current) {
      connectTriggerRef.current?.focus();
    }
    prevConnectOpen.current = connectOpen;
  }, [connectOpen]);

  useEffect(() => {
    if (mobileOpen) {
      mobileCloseRef.current?.focus();
    } else if (prevMobileOpen.current) {
      mobileTriggerRef.current?.focus();
    }
    prevMobileOpen.current = mobileOpen;
  }, [mobileOpen]);

  useEffect(() => {
    if (!connectOpen && !mobileOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (connectOpen) setConnectOpen(false);
        else if (mobileOpen) setMobileOpen(false);
        return;
      }
      if (connectOpen && e.key === "Tab" && connectDialogRef.current) {
        const focusable = Array.from(
          connectDialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
          )
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [connectOpen, mobileOpen]);

  async function copyCommand(id: string, text: string, title?: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setCopyStatus(title ? `Copied command for ${title}.` : "Command copied to clipboard.");
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
    } catch {
      setCopyStatus("Clipboard unavailable; copy the command text manually.");
    }
  }

  return (
    <div className="min-h-screen flex">
      <IntroOverlay />

      {mobileOpen && (
        <button
          type="button"
          aria-label="Close navigation"
          className="fixed inset-0 bg-black/55 z-30 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Left Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen w-[236px] shrink-0 flex flex-col justify-between transition-transform duration-150 lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
        style={{
          backgroundColor: "var(--sidebar-bg)",
          color: "var(--sidebar-ink)",
          borderRight: "1px solid var(--sidebar-line)",
        }}
      >
        <div className="p-4 overflow-y-auto">
          <div className="flex items-center justify-between mb-6 px-1">
            <Link href="/" className="flex items-center gap-2.5 min-w-0">
              <img
                src="/brand/logo-64.png"
                alt="AgentFirewall"
                width={30}
                height={30}
                className="rounded shrink-0 object-contain"
              />
              <div className="min-w-0">
                <div className="font-bold text-[14px] leading-none tracking-tight text-white">
                  AGENT FIREWALL
                </div>
                <div
                  className="text-[10px] mt-1 tracking-wider uppercase"
                  style={{ color: "var(--sidebar-muted)" }}
                >
                  Command Center
                </div>
              </div>
            </Link>
            <button
              ref={mobileCloseRef}
              type="button"
              className="lg:hidden p-1 text-slate-300"
              aria-label="Close menu"
              onClick={() => setMobileOpen(false)}
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav aria-label="Main navigation" className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const active =
                item.href === "/"
                  ? pathname === "/"
                  : item.href === "/activity"
                    ? pathname.startsWith("/activity") || pathname.startsWith("/tasks")
                    : pathname.startsWith(item.href);
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  onClick={() => setMobileOpen(false)}
                  className="relative flex items-center justify-between px-3 py-2 rounded-lg text-[13px] font-medium transition-colors"
                  style={{
                    backgroundColor: active ? "var(--sidebar-active-bg)" : "transparent",
                    color: active ? "var(--sidebar-active-ink)" : "var(--sidebar-muted)",
                  }}
                >
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-full"
                      style={{ backgroundColor: "var(--sidebar-active-accent)" }}
                    />
                  )}
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className="w-4 h-4 shrink-0"
                      style={{
                        color: active ? "var(--sidebar-active-accent)" : "currentColor",
                      }}
                    />
                    {item.label}
                  </span>
                  {item.href === "/approvals" && pendingApprovals > 0 && (
                    <span
                      className="text-[10px] font-bold px-1.5 py-0.5 rounded-md min-w-[20px] text-center"
                      style={{
                        backgroundColor: "#d97706",
                        color: "#090d14",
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

        {/* Bottom Engine Footer */}
        <div className="p-4 border-t" style={{ borderColor: "var(--sidebar-line)" }}>
          <div className="flex items-center gap-2 text-[11px]" style={{ color: "var(--sidebar-muted)" }}>
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{
                backgroundColor: isPreview
                  ? "#fbbf24"
                  : isLive
                    ? "#10b981"
                    : "#fb7185",
              }}
            />
            <span className="truncate font-mono text-[10px]">
              {isPreview ? "Preview • Fixtures" : isLive ? "Local Engine • Active" : "Local Engine • Offline"}
            </span>
          </div>
          <div className="text-[10px] mt-1.5 font-mono space-y-0.5" style={{ color: "rgba(148,163,184,0.78)" }}>
            <div className="truncate">Policy: {overview?.health?.policy_version ?? "unavailable"}</div>
            <div className="truncate">Audit: {overview?.health?.audit_integrity ?? "unverified"}</div>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Utility Bar */}
        <header
          className="sticky top-0 z-20 px-4 lg:px-7 py-3 flex flex-wrap items-center justify-between gap-3 border-b"
          style={{
            backgroundColor: "color-mix(in srgb, var(--panel) 94%, transparent)",
            backdropFilter: "blur(8px)",
            borderColor: "var(--line)",
          }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              ref={mobileTriggerRef}
              type="button"
              className="lg:hidden p-1.5 rounded-lg border cursor-pointer"
              style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel)" }}
              aria-label="Open navigation"
              aria-expanded={mobileOpen}
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="hidden md:flex items-center gap-1.5 text-[12px] shrink-0">
              <span style={{ color: "var(--muted)" }}>Command Center</span>
              <span style={{ color: "var(--muted)" }}>/</span>
              <span className="font-semibold">{pageBreadcrumb(pathname)}</span>
            </div>

            <HealthPill state={pillState} label={pillLabel} />

            {overview?.coverage && (
              <div className="hidden xl:block">
                <CoverageBadge status={overview.coverage.status} />
              </div>
            )}
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <span className="hidden xl:inline text-[11px]" style={{ color: "var(--muted)" }}>
              {syncText}
            </span>

            {/* Data mode toggle */}
            <div
              className="hidden sm:flex items-center rounded-lg border p-0.5 text-[11px]"
              style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel-alt)" }}
              role="group"
              aria-label="Data source"
            >
              <button
                type="button"
                aria-pressed={dataMode === "live"}
                onClick={() => setDataMode("live")}
                className="px-2.5 py-1 rounded-md font-medium cursor-pointer transition-colors"
                style={{
                  backgroundColor: dataMode === "live" ? "var(--panel)" : "transparent",
                  color: dataMode === "live" ? "var(--ink)" : "var(--muted)",
                }}
              >
                Live
              </button>
              <button
                type="button"
                aria-pressed={dataMode === "preview"}
                onClick={() => setDataMode("preview")}
                className="px-2.5 py-1 rounded-md font-medium cursor-pointer transition-colors"
                style={{
                  backgroundColor: dataMode === "preview" ? "var(--sec-ask-soft)" : "transparent",
                  color: dataMode === "preview" ? "var(--sec-ask)" : "var(--muted)",
                }}
              >
                Preview
              </button>
            </div>

            {/* Strictly Light / Dark theme toggle */}
            <div
              className="flex items-center rounded-lg border p-0.5 text-[11px]"
              style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel-alt)" }}
              role="group"
              aria-label="Theme switcher"
            >
              <button
                type="button"
                onClick={() => setTheme("light")}
                aria-pressed={theme === "light"}
                className="px-2 py-1 rounded-md font-medium flex items-center gap-1 cursor-pointer transition-colors"
                style={{
                  backgroundColor: theme === "light" ? "var(--panel)" : "transparent",
                  color: theme === "light" ? "var(--ink)" : "var(--muted)",
                }}
              >
                <Sun className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Light</span>
              </button>
              <button
                type="button"
                onClick={() => setTheme("dark")}
                aria-pressed={theme === "dark"}
                className="px-2 py-1 rounded-md font-medium flex items-center gap-1 cursor-pointer transition-colors"
                style={{
                  backgroundColor: theme === "dark" ? "var(--panel)" : "transparent",
                  color: theme === "dark" ? "var(--ink)" : "var(--muted)",
                }}
              >
                <Moon className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Dark</span>
              </button>
            </div>

            <button
              type="button"
              onClick={() => void refresh()}
              disabled={loading}
              className="afw-btn-secondary px-2.5 py-1.5 text-[11px] flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              aria-label="Refresh telemetry"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>

            <button
              ref={connectTriggerRef}
              type="button"
              onClick={() => setConnectOpen(true)}
              className="afw-btn-primary px-3 py-1.5 text-[12px] flex items-center gap-1.5 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Connect Agent
            </button>

            <Link
              href="/approvals"
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-medium"
              style={{ borderColor: "var(--line)", backgroundColor: "var(--panel-alt)", color: "var(--ink)" }}
              title={
                overview?.operator.authenticated
                  ? `Signed in as ${overview.operator.operatorId}`
                  : "Operator sign-in"
              }
            >
              <User className="w-3.5 h-3.5" style={{ color: "var(--muted)" }} />
              <span>{overview?.operator.authenticated ? overview.operator.operatorId : "Sign in"}</span>
            </Link>
          </div>
        </header>

        {/* Honest Preview Banner */}
        {isPreview && (
          <div
            role="status"
            className="px-4 lg:px-7 py-2 text-[12px] border-b flex flex-wrap items-center justify-between gap-2"
            style={{
              backgroundColor: "var(--sec-ask-soft)",
              borderColor: "color-mix(in srgb, var(--sec-ask) 45%, transparent)",
              color: "var(--ink)",
            }}
          >
            <span>
              <strong>Preview Fixtures Active:</strong> Illustrative sample data only. Not live enforcement telemetry. State-changing actions are disabled.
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

        <main id="main-content" tabIndex={-1} className="afw-rise flex-1 p-4 lg:p-7 max-w-[1440px] w-full mx-auto focus:outline-none">
          {children}
        </main>

        <footer
          className="px-4 lg:px-7 py-5 border-t text-center text-[12px] space-y-1"
          style={{ borderColor: "var(--line)", color: "var(--muted)" }}
        >
          <div className="font-semibold tracking-tight" style={{ color: "var(--ink)" }}>
            Perfect security doesn&apos;t exist. Responsibility does.
          </div>
          <div className="text-[11px] tracking-wide">
            Stay curious. Stay cautious. Stay secure.
          </div>
        </footer>
      </div>

      {/* Connect Agent Modal */}
      {connectOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/60 backdrop-blur-[2px] flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="connect-agent-title"
          aria-describedby="connect-agent-desc"
          onClick={(e) => {
            if (e.target === e.currentTarget) setConnectOpen(false);
          }}
        >
          <div ref={connectDialogRef} className="afw-panel max-w-lg w-full p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4" style={{ color: "var(--brand-accent)" }} />
                <h2 id="connect-agent-title" className="text-lg font-bold tracking-tight">Connect an AI Agent</h2>
              </div>
              <button
                ref={connectCloseRef}
                type="button"
                aria-label="Close modal"
                onClick={() => setConnectOpen(false)}
                className="p-1.5 rounded-lg border cursor-pointer"
                style={{ borderColor: "var(--line-strong)" }}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p id="connect-agent-desc" className="text-[12px] leading-relaxed" style={{ color: "var(--muted)" }}>
              Installing AgentFirewall does not automatically protect agents. Route supported stdio MCP servers through the local proxy using the CLI (press <kbd className="font-mono px-1 rounded border" style={{ borderColor: "var(--line)" }}>Esc</kbd> to close):
            </p>
            <div className="space-y-2.5 text-[11px]">
              {CONNECT_STEPS.map((step) => (
                <div key={step.id} className="afw-panel-alt p-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-semibold mb-1 text-[12px]">{step.title}</div>
                    <pre className="font-mono text-[11px] whitespace-pre-wrap break-all" style={{ color: "var(--muted)" }}>
                      {step.cmd}
                    </pre>
                  </div>
                  <button
                    type="button"
                    onClick={() => void copyCommand(step.id, step.cmd, step.title)}
                    aria-label={`Copy command for ${step.title}`}
                    className="afw-btn-secondary px-2 py-1 text-[10px] flex items-center gap-1 shrink-0 cursor-pointer"
                  >
                    {copiedId === step.id ? (
                      <>
                        <Check className="w-3 h-3" style={{ color: "var(--sec-allow)" }} />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              ))}
            </div>
            <p className="text-[11px]" style={{ color: "var(--muted)" }}>
              Remote HTTP/SSE MCP servers and unwrapped direct SDK calls are not automatically intercepted.
            </p>
            <div role="status" aria-live="polite" className="sr-only">
              {copyStatus}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
