"use client";

import React, { useState } from "react";
import Link from "next/link";
import { Moon, Shield, Sun } from "lucide-react";

export function SiteShell({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<"light" | "dark">("light");

  function toggleTheme() {
    const next = theme === "light" ? "dark" : "light";
    setTheme(next);
    document.documentElement.setAttribute("data-theme", next);
  }

  return (
    <div className="min-h-screen flex flex-col">
      <header
        className="sticky top-0 z-30 border-b"
        style={{ backgroundColor: "var(--navy)", color: "#F4F4FA", borderColor: "rgba(255,255,255,0.12)" }}
      >
        <div className="max-w-6xl mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <Link href="/" className="flex items-center gap-2">
            <Shield className="w-5 h-5" style={{ color: "var(--accent)" }} />
            <span className="font-display font-black text-2xl tracking-wide">
              AGENT <span style={{ color: "var(--accent)" }}>FIREWALL</span>
            </span>
          </Link>

          <nav className="flex flex-wrap items-center gap-4 text-[11px]">
            <Link href="/" className="hover:underline">Overview</Link>
            <Link href="/demo" className="hover:underline">Synthetic Demo</Link>
            <Link href="/docs" className="hover:underline">Docs</Link>
            <Link href="/security" className="hover:underline">Security</Link>
            <a
              href="https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall"
              target="_blank"
              rel="noreferrer"
              className="hover:underline"
            >
              GitHub
            </a>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle light and dark theme"
              className="px-2.5 py-1 rounded border flex items-center gap-1.5 cursor-pointer"
              style={{ borderColor: "rgba(255,255,255,0.24)" }}
            >
              {theme === "light" ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
              {theme === "light" ? "Ink & Lime" : "Mint & Navy"}
            </button>
          </nav>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-5 py-10">{children}</main>

      <footer
        className="border-t py-6 px-5 text-[11px]"
        style={{ borderColor: "var(--line)", color: "var(--muted)" }}
      >
        <div className="max-w-6xl mx-auto flex flex-wrap items-center justify-between gap-2">
          <span>AgentFirewall — MIT License · Local-first AI-agent security.</span>
          <span>Public site &amp; synthetic demo are isolated from local engines and private data.</span>
        </div>
      </footer>
    </div>
  );
}
