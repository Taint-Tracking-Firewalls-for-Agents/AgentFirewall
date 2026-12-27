import Link from "next/link";
import { ArrowRight, CheckCircle2, Lock, ShieldAlert, Terminal } from "lucide-react";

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
    desc: "Default-deny stdio MCP wrapping with registered tool filtering (tools/list) and pre-execution blocking.",
  },
  {
    title: "Cryptographic Approvals & Audit",
    status: "Implemented",
    desc: "Single-use approvals bound to principal, session, task, tool, and argument SHA-256 plus HMAC-SHA256 audit chains.",
  },
  {
    title: "Signed Releases & Rollback",
    status: "Implemented (P5)",
    desc: "Public-key Ed25519 manifest verification design, SHA-256 package checks, backup-first upgrades, and safe rollback.",
  },
  {
    title: "Autonomous Task Orchestrator",
    status: "Planned",
    desc: "Dedicated multi-agent task scheduling backend is planned; current Command Center displays observed audit activity.",
  },
];

export default function HomePage() {
  return (
    <div className="space-y-12">
      {/* Hero */}
      <section className="afw-card p-8 lg:p-12 space-y-6">
        <div
          className="inline-flex items-center gap-2 px-2.5 py-1 rounded border text-[10px] font-bold uppercase tracking-widest"
          style={{ borderColor: "var(--sec-allow)", color: "var(--sec-allow)", backgroundColor: "var(--sec-allow-soft)" }}
        >
          Local-First AI-Agent Security
        </div>
        <h1 className="font-display font-black text-5xl lg:text-7xl leading-none uppercase">
          Know what influenced your AI.
          <br />
          <span style={{ color: "var(--accent)" }}>Control what it can do.</span>
        </h1>
        <p className="text-[13px] max-w-2xl leading-relaxed" style={{ color: "var(--muted)" }}>
          AgentFirewall sits between AI agents and their tools. Instead of guessing whether text looks malicious, it tracks data provenance and enforces deterministic <strong>ALLOW</strong>, <strong>ASK</strong>, or <strong>BLOCK</strong> policies before privileged actions execute.
        </p>
        <div className="flex flex-wrap gap-3">
          <Link
            href="/demo"
            className="px-4 py-2.5 rounded text-[12px] font-bold flex items-center gap-2"
            style={{ backgroundColor: "var(--ink)", color: "var(--panel)" }}
          >
            Launch Synthetic Demo <ArrowRight className="w-4 h-4" />
          </Link>
          <Link
            href="/docs"
            className="px-4 py-2.5 rounded border text-[12px] font-semibold"
            style={{ borderColor: "var(--line)", backgroundColor: "var(--panel-alt)" }}
          >
            Read Installation Docs
          </Link>
        </div>
      </section>

      {/* 4-Layer Architecture */}
      <section className="space-y-4">
        <h2 className="font-display font-bold text-3xl uppercase">Four-Layer Architecture</h2>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-[11px]">
          {[
            { layer: "Layer 1", title: "Command Center UI", desc: "Local Next.js BFF + Streamlit cockpit. Observation and approvals only — never enforces policy." },
            { layer: "Layer 2", title: "Security Engine", desc: "Authoritative sessions, taint tracking, deterministic YAML evaluator, and HMAC-SHA256 audit log." },
            { layer: "Layer 3", title: "Protected Execution", desc: "Default-deny MCPReverseProxy, stdio wrapper, SSRF egress checks, and optional Linux container isolation." },
            { layer: "Layer 4", title: "Advisory Signals", desc: "Behavioral detection, threat intel (OSV/NVD/KEV), and read-only copilot. Advisory only." },
          ].map((item) => (
            <div key={item.layer} className="afw-card p-4 space-y-1.5">
              <div className="text-[10px] font-bold uppercase tracking-widest" style={{ color: "var(--sec-trust)" }}>
                {item.layer}
              </div>
              <div className="font-bold text-[12px]">{item.title}</div>
              <div style={{ color: "var(--muted)" }}>{item.desc}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Capabilities */}
      <section className="space-y-4">
        <h2 className="font-display font-bold text-3xl uppercase">Core Capabilities</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {CAPABILITIES.map((cap) => (
            <div key={cap.title} className="afw-card p-4 space-y-2 text-[11px]">
              <div className="flex items-start justify-between gap-2">
                <span className="font-bold text-[12px]">{cap.title}</span>
                <span
                  className="text-[9px] font-bold uppercase px-1.5 py-0.5 rounded border shrink-0"
                  style={{
                    borderColor: cap.status === "Planned" ? "var(--sec-ask)" : "var(--sec-allow)",
                    color: cap.status === "Planned" ? "var(--sec-ask)" : "var(--sec-allow)",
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

      {/* Quick Install */}
      <section className="afw-card p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Terminal className="w-5 h-5" style={{ color: "var(--sec-trust)" }} />
          <h2 className="font-display font-bold text-3xl uppercase">Local-First Quick Start</h2>
        </div>
        <pre className="afw-alt p-4 overflow-x-auto text-[11px] leading-relaxed">
{`pip install -e .
agentfirewall init
agentfirewall engine --production
agentfirewall wrap --dry-run
agentfirewall wrap --config .mcp.json --yes
agentfirewall status`}
        </pre>
        <div className="flex flex-wrap gap-4 text-[11px]" style={{ color: "var(--muted)" }}>
          <span className="flex items-center gap-1.5"><Lock className="w-3.5 h-3.5" /> Local engine stays on your machine</span>
          <span className="flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" /> Secrets never enter client configs</span>
          <span className="flex items-center gap-1.5"><ShieldAlert className="w-3.5 h-3.5" /> Installed ≠ protected until wrapped</span>
        </div>
      </section>
    </div>
  );
}
