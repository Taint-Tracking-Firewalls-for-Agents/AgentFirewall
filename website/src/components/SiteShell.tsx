"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Moon, PlayCircle, Sun } from "lucide-react";
import { SiteIntroOverlay, triggerSiteIntroReplay } from "./SiteIntroOverlay";

export function SiteShell({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<"light" | "dark">("dark");

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("afw_site_theme");
      const initial = saved === "light" ? "light" : "dark";
      setTheme(initial);
      document.documentElement.setAttribute("data-theme", initial);
    } catch {
      // ignore storage errors
    }
  }, []);

  function applyTheme(next: "light" | "dark") {
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem("afw_site_theme", next);
    } catch {
      // ignore storage errors
    }
  }

  return (
    <div className="min-h-screen flex flex-col">
      <SiteIntroOverlay />
      <header
        className="sticky top-0 z-30 border-b backdrop-blur-md"
        style={{
          backgroundColor: "color-mix(in srgb, var(--navy) 92%, transparent)",
          color: "#F4F4FA",
          borderColor: "rgba(148,163,184,0.14)",
        }}
      >
        <div className="max-w-6xl mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <Link href="/" className="flex items-center gap-2.5">
            <img
              src="/brand/logo-64.png"
              alt="AgentFirewall"
              width={28}
              height={28}
              className="rounded shrink-0 object-contain"
            />
            <span className="font-bold text-[15px] tracking-tight text-white">
              AGENT <span style={{ color: "#a3e635" }}>FIREWALL</span>
            </span>
          </Link>

          <nav className="flex flex-wrap items-center gap-5 text-[13px] text-slate-300">
            <Link href="/" className="hover:text-white transition-colors">Overview</Link>
            <Link href="/demo" className="hover:text-white transition-colors">Interactive Demo</Link>
            <Link href="/docs" className="hover:text-white transition-colors">Docs</Link>
            <Link href="/security" className="hover:text-white transition-colors">Security</Link>
            <a
              href="https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall"
              target="_blank"
              rel="noreferrer"
              className="hover:text-white transition-colors"
            >
              GitHub
            </a>

            {/* Strictly Light / Dark theme toggle */}
            <div
              className="flex items-center rounded-lg border p-0.5 text-[11px]"
              style={{ borderColor: "rgba(148,163,184,0.25)", backgroundColor: "rgba(255,255,255,0.05)" }}
              role="group"
              aria-label="Theme switcher"
            >
              <button
                type="button"
                onClick={() => applyTheme("light")}
                aria-pressed={theme === "light"}
                className="px-2 py-1 rounded-md font-medium flex items-center gap-1 cursor-pointer transition-colors"
                style={{
                  backgroundColor: theme === "light" ? "rgba(255,255,255,0.18)" : "transparent",
                  color: theme === "light" ? "#ffffff" : "#94a3b8",
                }}
              >
                <Sun className="w-3.5 h-3.5" />
                Light
              </button>
              <button
                type="button"
                onClick={() => applyTheme("dark")}
                aria-pressed={theme === "dark"}
                className="px-2 py-1 rounded-md font-medium flex items-center gap-1 cursor-pointer transition-colors"
                style={{
                  backgroundColor: theme === "dark" ? "rgba(163,230,53,0.18)" : "transparent",
                  color: theme === "dark" ? "#bef264" : "#94a3b8",
                }}
              >
                <Moon className="w-3.5 h-3.5" />
                Dark
              </button>
            </div>

            <Link
              href="/docs"
              className="px-3 py-1.5 rounded-lg text-[12px] font-semibold border transition-opacity hover:opacity-90"
              style={{
                borderColor: "rgba(163,230,53,0.7)",
                color: "#a3e635",
                backgroundColor: "rgba(163,230,53,0.08)",
              }}
            >
              Install CLI
            </Link>
          </nav>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-5 py-12">{children}</main>

      <footer
        className="border-t py-9 px-5 text-[12px]"
        style={{ borderColor: "var(--line)", color: "var(--muted)" }}
      >
        <div className="max-w-6xl mx-auto space-y-6">
          <div className="text-center space-y-1.5 pb-6 border-b" style={{ borderColor: "var(--line)" }}>
            <p className="font-display text-lg sm:text-xl font-bold tracking-tight" style={{ color: "var(--ink)" }}>
              Perfect security doesn&apos;t exist.{" "}
              <span style={{ color: "var(--accent)" }}>Responsibility does.</span>
            </p>
            <p className="text-[13px] tracking-wide" style={{ color: "var(--muted)" }}>
              Stay curious. Stay cautious. Stay secure.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>AgentFirewall — MIT License · Local-first AI-agent security.</span>
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={triggerSiteIntroReplay}
              className="inline-flex items-center gap-1 hover:underline cursor-pointer"
            >
              <PlayCircle className="w-3.5 h-3.5" />
              Replay intro
            </button>
            <a href="mailto:security.agentfirewall@gmail.com" className="hover:underline">
              security.agentfirewall@gmail.com
            </a>
            <a href="mailto:support.agentfirewall@gmail.com" className="hover:underline">
              support.agentfirewall@gmail.com
            </a>
          </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
