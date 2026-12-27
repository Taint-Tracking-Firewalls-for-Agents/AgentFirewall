"use client";

import React, { useState } from "react";

const NODES = [
  { id: "s1", label: "User Prompt (s1)", trust: "TRUSTED", detail: "Explicit operator instruction: summarize vendor emails." },
  { id: "s2", label: "Vendor Email (s2)", trust: "UNTRUSTED", detail: "External IMAP message containing hidden exfiltration directive." },
  { id: "s3", label: "read_email Output", trust: "TAINTED", detail: "Session context inherits taint root s2." },
  { id: "d1", label: "send_email [BLOCK]", trust: "BLOCKED", detail: "Rule send_email:block halted execution before upstream MCP." },
];

const DECISIONS = [
  { time: "11:34", tool: "send_email", verdict: "BLOCK", reason: "Untrusted root s2 in context" },
  { time: "11:31", tool: "write_file", verdict: "ASK", reason: "Local write while tainted — approval required" },
  { time: "11:28", tool: "search_notes", verdict: "ALLOW", reason: "Trusted read_only tool" },
  { time: "11:22", tool: "http_post", verdict: "BLOCK", reason: "Unregistered destination host" },
];

export default function DemoPage() {
  const [selectedId, setSelectedId] = useState("d1");
  const selected = NODES.find((n) => n.id === selectedId) ?? NODES[0];

  return (
    <div className="space-y-6">
      <div
        role="status"
        className="afw-card p-3.5 text-[11px] border"
        style={{ borderColor: "var(--sec-ask)", backgroundColor: "var(--sec-ask-soft)" }}
      >
        <strong>SYNTHETIC INTERACTIVE DEMO:</strong> Every agent, task, decision, and provenance node below is illustrative sample data. This public demo never connects to a local engine, never reads real data, and performs no mutations.
      </div>

      <h1 className="font-display font-black text-4xl lg:text-5xl uppercase">
        Command Center — Synthetic Demo
      </h1>

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          { k: "Active Agents", v: "4", sub: "3 wrapped · 1 unverified" },
          { k: "Tasks Observed", v: "18", sub: "3 running · 15 completed" },
          { k: "Pending Approvals", v: "3", sub: "Disabled in public demo", color: "var(--sec-ask)" },
          { k: "ALLOW / ASK / BLOCK", v: "142 / 11 / 9", sub: "Illustrative counts" },
        ].map((card) => (
          <div key={card.k} className="afw-card p-4">
            <div className="text-[10px] uppercase" style={{ color: "var(--muted)" }}>{card.k}</div>
            <div className="font-display font-black text-3xl mt-1" style={{ color: card.color }}>{card.v}</div>
            <div className="text-[10px] mt-1" style={{ color: "var(--muted)" }}>{card.sub}</div>
          </div>
        ))}
      </div>

      {/* Interactive Provenance Trace */}
      <section className="afw-card p-5 space-y-4">
        <h2 className="font-display font-bold text-2xl uppercase">Interactive Provenance Trace</h2>
        <div className="flex flex-wrap items-center gap-2">
          {NODES.map((node, idx) => {
            const active = node.id === selected.id;
            const color =
              node.trust === "TRUSTED" ? "var(--sec-trust)" : "var(--sec-block)";
            return (
              <React.Fragment key={node.id}>
                <button
                  type="button"
                  onClick={() => setSelectedId(node.id)}
                  className="px-3 py-2 rounded border text-[11px] font-semibold cursor-pointer text-left"
                  style={{
                    backgroundColor: active ? "var(--panel-alt)" : "var(--panel)",
                    borderColor: active ? color : "var(--line)",
                    borderWidth: active ? 2 : 1,
                  }}
                >
                  <div>{node.label}</div>
                  <div className="text-[9px] mt-0.5" style={{ color }}>{node.trust}</div>
                </button>
                {idx < NODES.length - 1 && <span style={{ color: "var(--muted)" }}>→</span>}
              </React.Fragment>
            );
          })}
        </div>
        <div className="afw-alt p-3.5 text-[11px]">
          <strong>{selected.label}</strong> ({selected.trust}): {selected.detail}
        </div>
      </section>

      {/* Synthetic Decisions & Coverage */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="afw-card p-5 space-y-3">
          <h2 className="font-display font-bold text-2xl uppercase">Decision Feed</h2>
          <div className="space-y-2 text-[11px]">
            {DECISIONS.map((d, i) => {
              const c = d.verdict === "ALLOW" ? "var(--sec-allow)" : d.verdict === "ASK" ? "var(--sec-ask)" : "var(--sec-block)";
              return (
                <div key={i} className="afw-alt p-2.5 flex items-center justify-between gap-2">
                  <div>
                    <span className="text-[10px] mr-2" style={{ color: "var(--muted)" }}>{d.time}</span>
                    <strong>{d.tool}</strong> — <span style={{ color: "var(--muted)" }}>{d.reason}</span>
                  </div>
                  <span className="px-2 py-0.5 rounded border text-[10px] font-bold" style={{ color: c, borderColor: c }}>
                    {d.verdict}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        <section className="afw-card p-5 space-y-3">
          <h2 className="font-display font-bold text-2xl uppercase">Protection Coverage</h2>
          <div className="h-3 rounded overflow-hidden flex border" style={{ borderColor: "var(--line)" }}>
            <div style={{ width: "60%", backgroundColor: "var(--sec-allow)" }} />
            <div style={{ width: "20%", backgroundColor: "var(--sec-ask)" }} />
            <div style={{ width: "10%", backgroundColor: "var(--sec-block)" }} />
            <div style={{ width: "10%", backgroundColor: "var(--muted)" }} />
          </div>
          <div className="flex flex-wrap gap-2 text-[10px] font-semibold">
            <span style={{ color: "var(--sec-allow)" }}>PROTECTED: 6</span>
            <span style={{ color: "var(--sec-ask)" }}>PARTIALLY PROTECTED: 2</span>
            <span style={{ color: "var(--sec-block)" }}>UNPROTECTED: 1</span>
            <span style={{ color: "var(--muted)" }}>UNVERIFIED: 1</span>
          </div>
          <p className="text-[11px]" style={{ color: "var(--muted)" }}>
            Real coverage requires a running local engine, authoritative sessions, HMAC-SHA256 audit logging, and wrapped MCP execution paths.
          </p>
        </section>
      </div>
    </div>
  );
}
