"use client";

import React, { useState } from "react";

interface Scenario {
  id: string;
  label: string;
  verdict: "ALLOW" | "ASK" | "BLOCK";
  summary: string;
  nodes: Array<{ id: string; label: string; trust: string; detail: string }>;
}

const SCENARIOS: Scenario[] = [
  {
    id: "injection",
    label: "Issue Prompt Injection",
    verdict: "BLOCK",
    summary: "Untrusted external issue payload attempts to trigger run_shell. Blocked deterministically before execution.",
    nodes: [
      { id: "s1", label: "User Prompt (s1)", trust: "TRUSTED", detail: "Explicit operator instruction: triage open bug report." },
      { id: "s2", label: "External Issue (s2)", trust: "UNTRUSTED", detail: "Third-party issue body containing hidden shell-execution directive." },
      { id: "s3", label: "fetch_issue Output", trust: "TAINTED", detail: "Session context inherits taint root s2." },
      { id: "d1", label: "run_shell [BLOCK]", trust: "BLOCKED", detail: "Rule run_shell:block halted execution before upstream MCP." },
    ],
  },
  {
    id: "write-ask",
    label: "Tainted File Edit",
    verdict: "ASK",
    summary: "Agent reads a PR diff and requests write_file(package.json). Paused for single-use argument-bound operator approval.",
    nodes: [
      { id: "s1", label: "User Prompt (s1)", trust: "TRUSTED", detail: "Operator asks agent to review PR #418." },
      { id: "s2", label: "PR Diff (s2)", trust: "UNTRUSTED", detail: "External pull request content enters context." },
      { id: "d1", label: "write_file [ASK]", trust: "ASK", detail: "Requires operator approval bound to exact SHA-256 args hash." },
    ],
  },
  {
    id: "clean-read",
    label: "Clean Read Lookup",
    verdict: "ALLOW",
    summary: "Trusted read_only tool lookup proceeds automatically without interrupting the user.",
    nodes: [
      { id: "s1", label: "User Prompt (s1)", trust: "TRUSTED", detail: "Operator asks for notes on project architecture." },
      { id: "d1", label: "search_notes [ALLOW]", trust: "ALLOWED", detail: "Rule search_notes:allow permits read_only lookup cleanly." },
    ],
  },
];

const DECISIONS = [
  { time: "11:34", tool: "send_email", verdict: "BLOCK", reason: "Untrusted root s2 in context" },
  { time: "11:31", tool: "write_file", verdict: "ASK", reason: "Local write while tainted — approval required" },
  { time: "11:28", tool: "search_notes", verdict: "ALLOW", reason: "Trusted read_only tool" },
  { time: "11:22", tool: "http_post", verdict: "BLOCK", reason: "Unregistered destination host" },
];

export default function DemoPage() {
  const [scenarioId, setScenarioId] = useState("injection");
  const scenario = SCENARIOS.find((s) => s.id === scenarioId) ?? SCENARIOS[0];
  const [selectedId, setSelectedId] = useState(scenario.nodes[scenario.nodes.length - 1].id);
  const selected =
    scenario.nodes.find((n) => n.id === selectedId) ??
    scenario.nodes[scenario.nodes.length - 1];

  function selectScenario(s: Scenario) {
    setScenarioId(s.id);
    setSelectedId(s.nodes[s.nodes.length - 1].id);
  }

  return (
    <div className="space-y-6">
      <div
        role="status"
        className="afw-card p-3.5 text-[12px] border"
        style={{ borderColor: "var(--sec-ask)", backgroundColor: "var(--sec-ask-soft)" }}
      >
        <strong>SYNTHETIC INTERACTIVE DEMO:</strong> Every scenario, agent, decision, and provenance node below is illustrative sample data. This public demo never connects to a local engine, never reads real data, and performs no mutations.
      </div>

      <div className="flex flex-wrap items-end justify-between gap-3">
        <h1 className="font-display font-extrabold text-3xl sm:text-4xl tracking-tight">
          Interactive Security Walkthrough
        </h1>
        <div className="flex flex-wrap gap-2">
          {SCENARIOS.map((s) => {
            const active = s.id === scenario.id;
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => selectScenario(s)}
                className="px-3 py-1.5 rounded-lg border text-[12px] font-semibold cursor-pointer"
                style={{
                  backgroundColor: active ? "var(--cta-bg)" : "var(--panel)",
                  color: active ? "var(--cta-ink)" : "var(--muted)",
                  borderColor: active ? "var(--cta-border)" : "var(--line-strong)",
                }}
              >
                {s.label} ({s.verdict})
              </button>
            );
          })}
        </div>
      </div>

      {/* Interactive Provenance Trace */}
      <section className="afw-card p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xl font-bold">{scenario.label}</h2>
          <span
            className="px-2.5 py-0.5 rounded-md border text-[11px] font-bold"
            style={{
              color:
                scenario.verdict === "ALLOW"
                  ? "var(--sec-allow)"
                  : scenario.verdict === "ASK"
                    ? "var(--sec-ask)"
                    : "var(--sec-block)",
              borderColor:
                scenario.verdict === "ALLOW"
                  ? "var(--sec-allow)"
                  : scenario.verdict === "ASK"
                    ? "var(--sec-ask)"
                    : "var(--sec-block)",
            }}
          >
            Verdict: {scenario.verdict}
          </span>
        </div>
        <p className="text-[13px]" style={{ color: "var(--muted)" }}>{scenario.summary}</p>

        <div className="flex flex-col items-stretch gap-2 md:flex-row md:flex-wrap md:items-center md:gap-3">
          {scenario.nodes.map((node, idx) => {
            const active = node.id === selected.id;
            const color =
              node.trust === "TRUSTED"
                ? "var(--sec-trust)"
                : node.trust === "ALLOWED"
                  ? "var(--sec-allow)"
                  : node.trust === "UNTRUSTED" || node.trust === "ASK"
                    ? "var(--sec-ask)"
                    : node.trust === "TAINTED"
                      ? "var(--sec-taint)"
                      : "var(--sec-block)";
            return (
              <React.Fragment key={node.id}>
                <button
                  type="button"
                  onClick={() => setSelectedId(node.id)}
                  className="w-full md:w-auto px-4 py-3 rounded-xl border text-[12px] font-semibold cursor-pointer text-left md:min-w-[165px]"
                  style={{
                    backgroundColor: active ? "var(--panel-alt)" : "var(--panel)",
                    borderColor: color,
                    borderWidth: active ? 2 : 1,
                  }}
                >
                  <div>{node.label}</div>
                  <div className="text-[10px] mt-1 font-mono" style={{ color }}>{node.trust}</div>
                </button>
                {idx < scenario.nodes.length - 1 && (
                  <>
                    <span className="md:hidden text-center text-[13px] leading-none" style={{ color: "var(--muted)" }}>↓</span>
                    <span className="hidden md:inline" style={{ color: "var(--muted)" }}>→</span>
                  </>
                )}
              </React.Fragment>
            );
          })}
        </div>

        <div className="afw-alt p-4 text-[12px]">
          <strong>{selected.label}</strong> ({selected.trust}): {selected.detail}
        </div>
      </section>

      {/* Synthetic Decisions & Coverage */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="afw-card p-6 space-y-3">
          <h2 className="text-xl font-bold">Sample Decision Feed</h2>
          <div className="space-y-2 text-[12px]">
            {DECISIONS.map((d, i) => {
              const c =
                d.verdict === "ALLOW"
                  ? "var(--sec-allow)"
                  : d.verdict === "ASK"
                    ? "var(--sec-ask)"
                    : "var(--sec-block)";
              return (
                <div key={i} className="afw-alt p-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <span className="text-[11px] font-mono mr-2" style={{ color: "var(--muted)" }}>{d.time}</span>
                    <strong>{d.tool}</strong> — <span style={{ color: "var(--muted)" }}>{d.reason}</span>
                  </div>
                  <span className="shrink-0 px-2 py-0.5 rounded border text-[10px] font-bold" style={{ color: c, borderColor: c }}>
                    {d.verdict}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        <section className="afw-card p-6 space-y-3">
          <h2 className="text-xl font-bold">Illustrative Coverage Breakdown</h2>
          <div className="h-3 rounded-full overflow-hidden flex border" style={{ borderColor: "var(--line)" }}>
            <div style={{ width: "60%", backgroundColor: "var(--sec-allow)" }} />
            <div style={{ width: "20%", backgroundColor: "var(--sec-ask)" }} />
            <div style={{ width: "10%", backgroundColor: "var(--sec-block)" }} />
            <div style={{ width: "10%", backgroundColor: "var(--muted)" }} />
          </div>
          <div className="flex flex-wrap gap-3 text-[11px] font-semibold">
            <span style={{ color: "var(--sec-allow)" }}>PROTECTED: 6</span>
            <span style={{ color: "var(--sec-ask)" }}>PARTIALLY PROTECTED: 2</span>
            <span style={{ color: "var(--sec-block)" }}>UNPROTECTED: 1</span>
            <span style={{ color: "var(--muted)" }}>UNVERIFIED: 1</span>
          </div>
          <p className="text-[12px]" style={{ color: "var(--muted)" }}>
            Real coverage requires a running local engine, authoritative sessions, HMAC-SHA256 audit logging, and wrapped MCP execution paths.
          </p>
        </section>
      </div>
    </div>
  );
}
