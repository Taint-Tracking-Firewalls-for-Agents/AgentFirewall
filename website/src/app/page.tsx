"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  Check,
  CheckCircle2,
  Compass,
  Copy,
  Download,
  Globe,
  KeyRound,
  LayoutGrid,
  Lock,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";

const RELEASE_URL =
  "https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v2.0.0";

const LAYERS = [
  {
    layer: "LAYER 1 —",
    title: "Command Center UI",
    desc: "Local Next.js dashboard & audit viewer. Observes and displays provenance, approvals, privacy, and activity without enforcing policy locally.",
    icon: LayoutGrid,
  },
  {
    layer: "LAYER 2 —",
    title: "Security Engine",
    desc: "Authoritative session state, provenance-aware taint tracking, and deterministic YAML evaluation with HMAC-SHA256 audit logging.",
    icon: Shield,
  },
  {
    layer: "LAYER 3 —",
    title: "Protected Execution",
    desc: "Default-deny stdio MCP reverse proxy, schema pinning, argument-bound approvals, and supported OS process containment.",
    icon: Lock,
  },
  {
    layer: "LAYER 4 —",
    title: "Advisory Signals",
    desc: "Behavioral anomaly detection, 9 threat-intel feeds (NVD, OSV, KEV, CWE, CAPEC, ATT&CK, ATLAS, OWASP), and hybrid FTS5 + vector RRF search — advisory only.",
    icon: Activity,
  },
];

const CAPABILITIES = [
  {
    title: "Provenance-Aware Authorization",
    status: "Implemented",
    desc: "Tracks trusted user input vs. untrusted external data across tool outputs, emails, files, and sessions.",
  },
  {
    title: "Deterministic ALLOW / ASK / BLOCK",
    status: "Implemented",
    desc: "Declarative YAML policy remains authoritative. ML, threat intel, and LLM signals can tighten restrictions but never grant permissions.",
  },
  {
    title: "MCP Reverse Proxy & Registry",
    status: "Implemented",
    desc: "Default-deny stdio MCP wrapping with registered tool filtering (tools/list), schema pinning, and pre-execution blocking.",
  },
  {
    title: "Cryptographic Approvals & Audit",
    status: "Implemented",
    desc: "Single-use approvals bound to principal, session, tool, and argument SHA-256 plus HMAC-SHA256 audit chains.",
  },
  {
    title: "Device Privacy Guard",
    status: "Implemented",
    desc: "Hard BLOCK defaults for clipboard, keylogging, and credentials; scoped expiring single-use grants for screenshots and media.",
  },
  {
    title: "Governed Task Orchestrator",
    status: "Implemented (API)",
    desc: "Exposed via GET/POST /v1/tasks with deterministic per-step policy evaluation, terminal cancellation guarantees, and budget caps.",
  },
  {
    title: "Consumer AI Browser Guard",
    status: "Verified (Chrome)",
    desc: "Local-only MV3 extension for ChatGPT, Claude, Google Gemini, and Microsoft Copilot web UIs — free & paid accounts, zero API keys, zero raw prompt leakage.",
  },
  {
    title: "Threat Intel & Local Neural RAG",
    status: "Implemented",
    desc: "9 SSRF-safe live feeds (NVD, OSV, KEV, CWE, CAPEC, ATT&CK, ATLAS, OWASP) with local ONNX BGE-small hybrid search — strictly advisory only.",
  },
  {
    title: "Standards PQC & OS Isolation",
    status: "Implemented",
    desc: "Native IETF X-Wing + FIPS 204 ML-DSA-65 hybrid keystore, Windows Job Objects, and Ubuntu/WSL2 Landlock + seccomp-BPF containment.",
  },
];

const HOW_TO_USE = [
  {
    step: "01",
    title: "Everyday Consumer AI Chat",
    badge: "No API keys needed",
    icon: Globe,
    desc: "Install AgentFirewall directly from the Chrome Web Store to block leaked API keys, payment cards, risky attachments (.docx & .pdf), and prompt injections in ChatGPT, Claude, Gemini, and Copilot.",
    cmd: "https://chromewebstore.google.com/detail/agentfirewall-guard-for-c/jcldobkfcieedfigjmpafenaachfjlei",
  },
  {
    step: "02",
    title: "Developers & Local MCP Agents",
    badge: "Python 3.11+ · Win & Linux",
    icon: Terminal,
    desc: "Initialize secure local storage, start the Security Engine, wrap stdio MCP configurations with default-deny schema pinning, and verify actual proxy coverage.",
    cmd: "pip install https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/download/v2.0.0/agentfirewall-2.0.0-py3-none-any.whl",
  },
  {
    step: "03",
    title: "Standalone Windows Binary",
    badge: "Free · Unsigned EXE",
    icon: KeyRound,
    desc: "Download agentfirewall.exe from GitHub Releases and verify its SHA-256 against SHA256SUMS.txt before running (no Microsoft Authenticode signature yet).",
    cmd: "agentfirewall.exe self-test",
  },
];

const ROADMAP = [
  {
    phase: "Now",
    title: "AgentFirewall v2.0.0 Core & Extension v2.1.1 Live",
    desc: "481/481 Windows Python tests, 25/25 extension tests, 24/24 dashboard Vitest, and 36/36 live NVIDIA Nemotron scenarios (0 errors). Chrome Web Store v2.1.1 is live with local .docx and .pdf scanning.",
  },
  {
    phase: "Next",
    title: "Community Traction & OSS Code Signing",
    desc: "Gather real-world feedback and bug reports across Chrome, Edge, and local MCP agents, then reapply for SignPath Foundation OSS signing for agentfirewall.exe.",
  },
  {
    phase: "Ahead",
    title: "Deeper Integrations & Expanded Intelligence",
    desc: "Finish Cursor & Claude Code host-reload stabilization, expand the local advisory corpus beyond 22 curated docs, and add FIPS 205 SLH-DSA once supported upstream.",
  },
];

export default function HomePage() {
  const [copied, setCopied] = useState(false);
  const installCmd =
    "pip install https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/download/v2.0.0/agentfirewall-2.0.0-py3-none-any.whl";

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(installCmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore clipboard errors
    }
  }

  return (
    <div className="space-y-16">
      {/* Hero — ambient aurora + subtle motion graphics */}
      <section className="relative text-center max-w-4xl mx-auto pt-6 pb-4 space-y-6">
        <div className="afw-aurora" aria-hidden="true" />
        <div
          className="relative z-10 afw-rise inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full border text-[11px] font-semibold uppercase tracking-widest"
          style={{
            borderColor: "var(--line-strong)",
            backgroundColor: "var(--panel)",
            color: "var(--muted)",
          }}
        >
          <span className="afw-beacon w-2 h-2 rounded-full" style={{ backgroundColor: "var(--accent)" }} />
          AGENTFIREWALL v2.0.0 — LOCAL-FIRST SECURITY
        </div>

        <h1 className="relative z-10 afw-rise afw-delay-1 font-display font-extrabold text-4xl sm:text-5xl lg:text-6xl leading-[1.06] tracking-tight">
          Know what influenced your AI.
          <br />
          <span style={{ color: "var(--accent)" }}>Control what it can do.</span>
        </h1>

        <p className="relative z-10 afw-rise afw-delay-2 text-[15px] sm:text-[16px] max-w-2xl mx-auto leading-relaxed" style={{ color: "var(--muted)" }}>
          AgentFirewall sits between AI agents and their tools. Deterministic provenance tracking, default-deny MCP reverse proxy, and argument-bound approvals — running 100% locally on your machine.
        </p>

        {/* Primary CTA Row */}
        <div className="relative z-10 afw-rise afw-delay-3 flex flex-wrap items-center justify-center gap-3 pt-1">
          <a
            href={RELEASE_URL}
            target="_blank"
            rel="noreferrer"
            className="afw-cta-glow px-6 py-3 rounded-lg text-[13px] font-bold inline-flex items-center gap-2.5 transition-opacity hover:opacity-90 border"
            style={{
              backgroundColor: "var(--cta-bg)",
              color: "var(--cta-ink)",
              borderColor: "var(--cta-border)",
            }}
          >
            <Download className="w-4 h-4" />
            <span className="text-left leading-tight">
              <span className="block">Download for Windows</span>
              <span className="block text-[10px] font-medium opacity-80">
                v2.0.0 x64 • Free • Unsigned EXE
              </span>
            </span>
          </a>

          <Link
            href="/demo"
            className="px-6 py-3.5 rounded-lg border text-[13px] font-semibold inline-flex items-center gap-2 transition-colors hover:opacity-90"
            style={{
              borderColor: "var(--line-strong)",
              backgroundColor: "var(--panel)",
              color: "var(--ink)",
            }}
          >
            Try Interactive Demo <ArrowRight className="w-4 h-4" />
          </Link>
        </div>

        {/* Copyable CLI Install Pill */}
        <div className="relative z-10 afw-rise afw-delay-4 inline-flex max-w-full items-center gap-3 px-4 py-2 rounded-lg border text-[12px] font-mono" style={{ backgroundColor: "var(--panel)", borderColor: "var(--line-strong)" }}>
          <span className="min-w-0 overflow-x-auto whitespace-nowrap text-left" style={{ color: "var(--muted)" }}>{installCmd}</span>
          <button
            type="button"
            onClick={() => void handleCopy()}
            aria-label="Copy install command"
            className="shrink-0 p-1 rounded hover:opacity-80 cursor-pointer"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5" style={{ color: "var(--sec-allow)" }} />
            ) : (
              <Copy className="w-3.5 h-3.5" style={{ color: "var(--muted)" }} />
            )}
          </button>
        </div>
      </section>

      {/* 4-Layer Cards — matching reference */}
      <section aria-label="Four-layer architecture" className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {LAYERS.map((item) => {
          const Icon = item.icon;
          return (
            <div key={item.title} className="afw-card p-5 space-y-3">
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-2.5">
                  <div
                    className="w-8 h-8 rounded-lg border flex items-center justify-center"
                    style={{
                      borderColor: "var(--line-strong)",
                      backgroundColor: "var(--panel-alt)",
                    }}
                  >
                    <Icon className="w-4 h-4" style={{ color: "var(--accent)" }} />
                  </div>
                  <div className="text-[10px] font-mono uppercase tracking-wider" style={{ color: "var(--muted)" }}>
                    {item.layer}
                  </div>
                </div>
                <span className="w-2 h-2 rounded-full mt-1" style={{ backgroundColor: "var(--accent)" }} />
              </div>
              <div className="font-bold text-[15px]">{item.title}</div>
              <p className="text-[12px] leading-relaxed" style={{ color: "var(--muted)" }}>
                {item.desc}
              </p>
            </div>
          );
        })}
      </section>

      {/* Provenance Flow Preview */}
      <section className="afw-card p-6 lg:p-8 space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="font-display font-bold text-2xl">How Provenance Enforcement Works</h2>
            <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
              Deterministic taint propagation blocks indirect prompt injection before privileged tools run.
            </p>
          </div>
          <Link href="/demo" className="text-[12px] font-semibold hover:underline" style={{ color: "var(--sec-trust)" }}>
            Explore interactive scenarios →
          </Link>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-[12px] items-stretch">
          {[
            { title: "User Prompt (s1)", badge: "TRUSTED", color: "var(--sec-trust)", soft: "var(--sec-trust-soft)", desc: "Direct operator instruction" },
            { title: "External Issue (s2)", badge: "UNTRUSTED", color: "var(--sec-ask)", soft: "var(--sec-ask-soft)", desc: "Hidden prompt injection payload" },
            { title: "fetch_issue Output", badge: "TAINTED", color: "var(--sec-taint)", soft: "var(--sec-taint-soft)", desc: "Inherits untrusted root s2" },
            { title: "run_shell [d1]", badge: "BLOCKED", color: "var(--sec-block)", soft: "var(--sec-block-soft)", desc: "Halted by run_shell:block" },
          ].map((node, idx) => (
            <div key={node.title} className="flex flex-col justify-between gap-2">
              <div
                className="flex-1 rounded-xl p-4 border-2 space-y-1.5 transition-transform duration-200 hover:-translate-y-1"
                style={{ borderColor: node.color, backgroundColor: node.soft }}
              >
                <div className="font-bold">{node.title}</div>
                <span
                  className="inline-block text-[10px] font-bold px-2 py-0.5 rounded border"
                  style={{ color: node.color, borderColor: node.color }}
                >
                  {node.badge}
                </span>
                <div className="text-[11px]" style={{ color: "var(--muted)" }}>{node.desc}</div>
              </div>
              <div
                className="afw-flow-track"
                aria-hidden="true"
                style={
                  {
                    "--flow-color": node.color,
                    animationDelay: `${idx * 300}ms`,
                  } as React.CSSProperties
                }
              />
            </div>
          ))}
        </div>
      </section>

      {/* Capabilities Matrix */}
      <section className="space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <h2 className="font-display font-bold text-2xl sm:text-3xl">Core Capabilities</h2>
          <Link href="/security" className="text-[12px] hover:underline" style={{ color: "var(--sec-trust)" }}>
            View honest boundaries →
          </Link>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {CAPABILITIES.map((cap) => (
            <div key={cap.title} className="afw-card p-5 space-y-2 text-[12px]">
              <div className="flex items-start justify-between gap-2">
                <span className="font-bold text-[14px]">{cap.title}</span>
                <span
                  className="text-[10px] font-semibold uppercase px-2 py-0.5 rounded-full border shrink-0"
                  style={{
                    borderColor: "var(--sec-allow)",
                    color: "var(--sec-allow)",
                    backgroundColor: "var(--sec-allow-soft)",
                  }}
                >
                  {cap.status}
                </span>
              </div>
              <p style={{ color: "var(--muted)" }}>{cap.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How To Use It */}
      <section className="space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="font-display font-bold text-2xl sm:text-3xl">How Anyone Can Use It</h2>
            <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
              Start free with ordinary consumer AI chats or wrap local MCP agents in minutes.
            </p>
          </div>
          <Link href="/docs" className="text-[12px] hover:underline" style={{ color: "var(--sec-trust)" }}>
            Full installation docs →
          </Link>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {HOW_TO_USE.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.step} className="afw-card p-5 flex flex-col gap-3 text-[12px]">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-2 font-mono text-[11px]" style={{ color: "var(--accent)" }}>
                    <Icon className="w-4 h-4" />
                    STEP {item.step}
                  </span>
                  <span className="text-[10px] px-2 py-0.5 rounded-full border" style={{ borderColor: "var(--line-strong)", color: "var(--muted)" }}>
                    {item.badge}
                  </span>
                </div>
                <div className="font-bold text-[15px]">{item.title}</div>
                <p className="leading-relaxed flex-1" style={{ color: "var(--muted)" }}>{item.desc}</p>
                {item.cmd.startsWith("https://") ? (
                  <a
                    href={item.cmd}
                    target="_blank"
                    rel="noreferrer"
                    className="block px-3 py-2 rounded-lg border font-mono text-[11px] truncate underline hover:opacity-90"
                    style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line)", color: "var(--accent)" }}
                  >
                    {item.cmd}
                  </a>
                ) : (
                  <code className="block px-3 py-2 rounded-lg border font-mono text-[11px] truncate" style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line)", color: "var(--ink)" }}>
                    {item.cmd}
                  </code>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* How We Are Moving Forward */}
      <section className="afw-card p-6 lg:p-8 space-y-5">
        <div className="flex items-center gap-2">
          <Compass className="w-5 h-5" style={{ color: "var(--accent)" }} />
          <h2 className="font-display font-bold text-2xl">How We&apos;re Moving Forward</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-[12px]">
          {ROADMAP.map((r) => (
            <div key={r.phase} className="rounded-xl p-4 border space-y-1.5" style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)" }}>
              <span className="inline-block text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded border" style={{ borderColor: "var(--accent)", color: "var(--accent)" }}>
                {r.phase}
              </span>
              <div className="font-bold text-[14px] pt-1">{r.title}</div>
              <p className="leading-relaxed" style={{ color: "var(--muted)" }}>{r.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Verified Achievements & Honest Limitations */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="afw-card p-6 space-y-3 text-[12px]">
          <h2 className="font-display font-bold text-xl">What We&apos;ve Achieved</h2>
          <ul className="space-y-2" style={{ color: "var(--muted)" }}>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-allow)" }} /><span><strong style={{ color: "var(--ink)" }}>481 / 481</strong> Windows Python tests passing (477/477 verified on Ubuntu 24.04/WSL2 prior to PR #27; CI runs on both).</span></li>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-allow)" }} /><span><strong style={{ color: "var(--ink)" }}>4 / 4</strong> consumer AI web UIs verified live in signed-in Chrome <code>159.0.8154.113</code> (Chrome Web Store <code>v2.1.1</code> live for Chrome &amp; Edge).</span></li>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-allow)" }} /><span><strong style={{ color: "var(--ink)" }}>25 / 25</strong> extension tests, <strong style={{ color: "var(--ink)" }}>24 / 24</strong> dashboard Vitest, <strong style={{ color: "var(--ink)" }}>36 / 36</strong> live NVIDIA Nemotron scenarios (0 errors), and <strong style={{ color: "var(--ink)" }}>0</strong> real secrets in publishable source.</span></li>
            <li className="flex items-start gap-2"><CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-allow)" }} /><span>9 SSRF-safe live threat-intel feeds, local ONNX neural RAG, and standards PQC interop verified.</span></li>
          </ul>
        </div>
        <div className="afw-card p-6 space-y-3 text-[12px]">
          <h2 className="font-display font-bold text-xl">Honest Limitations Today</h2>
          <ul className="space-y-2" style={{ color: "var(--muted)" }}>
            <li className="flex items-start gap-2"><ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-ask)" }} /><span>Standalone Windows <code>agentfirewall.exe</code> is currently <strong style={{ color: "var(--ink)" }}>unsigned</strong> (verify <code>SHA256SUMS.txt</code>).</span></li>
            <li className="flex items-start gap-2"><ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-ask)" }} /><span>Cursor &amp; Claude Code host reload remain deferred; FIPS 205 <code>SLH-DSA</code> awaits upstream <code>cryptography</code> support.</span></li>
            <li className="flex items-start gap-2"><ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" style={{ color: "var(--sec-ask)" }} /><span>Windows &amp; Ubuntu/WSL2 only (no macOS or native mobile apps); unproxied apps are outside scope.</span></li>
          </ul>
        </div>
      </section>

      {/* Trust Notes */}
      <section className="afw-card p-6 flex flex-wrap items-center justify-between gap-4 text-[12px]" style={{ color: "var(--muted)" }}>
        <span className="flex items-center gap-2"><Lock className="w-4 h-4" style={{ color: "var(--accent)" }} /> Local engine stays strictly on your machine</span>
        <span className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4" style={{ color: "var(--sec-allow)" }} /> Windows 10/11 x64 &amp; Ubuntu 24.04/WSL2</span>
        <span className="flex items-center gap-2"><ShieldAlert className="w-4 h-4" style={{ color: "var(--sec-ask)" }} /> Installed ≠ protected until wrapped</span>
      </section>
    </div>
  );
}
