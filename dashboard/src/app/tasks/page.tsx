"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { TaskStateBadge, VerdictBadge } from "@/components/StatusBadges";

export default function TasksPage() {
  const { overview, refresh } = useCommandCenter();
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [goal, setGoal] = useState("");
  const [selectedTools, setSelectedTools] = useState<string[]>([]);
  const [submitMsg, setSubmitMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isLive = overview?.source === "live" && overview.engineReachable;
  const tasks = overview?.tasks ?? [];
  const selected = tasks.find((t) => t.task_id === selectedTaskId) ?? tasks[0] ?? null;

  const availableTools = useMemo(() => {
    const names = Array.from(new Set((overview?.tools ?? []).map((t) => t.tool_name)));
    return names.length > 0 ? names : ["search_notes", "read_email", "write_file"];
  }, [overview]);

  function toggleTool(toolName: string) {
    setSelectedTools((prev) =>
      prev.includes(toolName) ? prev.filter((t) => t !== toolName) : [...prev, toolName]
    );
  }

  async function handleSubmitTask(e: React.FormEvent) {
    e.preventDefault();
    if (!isLive) return;
    setSubmitting(true);
    setSubmitMsg(null);
    try {
      const allowed_tools = selectedTools.length > 0 ? selectedTools : availableTools.slice(0, 3);
      const res = await fetch("/api/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-AFW-CSRF": "1" },
        body: JSON.stringify({
          title: title.trim() || goal.trim().slice(0, 60),
          goal: goal.trim(),
          allowed_tools,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setSubmitMsg(`Error: ${data.error || `HTTP ${res.status}`}`);
      } else {
        setSubmitMsg(`Task ${data.task_id} -> ${data.status}`);
        setTitle("");
        setGoal("");
        setSelectedTaskId(data.task_id);
        await refresh();
      }
    } catch {
      setSubmitMsg("Network error submitting task");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCancel(taskId: string) {
    const res = await fetch(`/api/tasks/${encodeURIComponent(taskId)}/cancel`, {
      method: "POST",
      headers: { "X-AFW-CSRF": "1" },
    });
    const data = await res.json().catch(() => ({}));
    setSubmitMsg(res.ok ? `Cancelled ${taskId}` : `Error: ${data.error || res.status}`);
    await refresh();
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Governed Tasks</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Submit a natural-language task goal. Every planned step passes through deterministic policy, taint, budget, lockdown, and approval checks.
        </p>
      </div>

      {/* Submit Task Form */}
      <form onSubmit={handleSubmitTask} className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="text-[12px] uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
          Submit Governed Task
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Task title (optional)"
            disabled={!isLive}
            className="px-3 py-2 rounded-lg border text-[12px] disabled:opacity-50"
            style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
          />
          <input
            type="text"
            value={goal}
            onChange={(e) => setGoal(e.target.value)}
            placeholder="Goal (e.g. search notes and write summary)"
            aria-label="Task goal"
            disabled={!isLive}
            className="px-3 py-2 rounded-lg border text-[12px] disabled:opacity-50"
            style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
          />
        </div>

        {/* Selectable tool checkboxes instead of raw comma-separated string */}
        <div className="space-y-1.5">
          <div className="text-[11px]" style={{ color: "var(--muted)" }}>
            Allowed tools for this task (select registered MCP tools):
          </div>
          <div className="flex flex-wrap gap-2">
            {availableTools.map((toolName) => {
              const checked = selectedTools.includes(toolName);
              return (
                <label
                  key={toolName}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-mono cursor-pointer select-none"
                  style={{
                    borderColor: checked ? "var(--brand-accent)" : "var(--line-strong)",
                    backgroundColor: checked ? "var(--brand-accent-soft)" : "var(--panel-alt)",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={!isLive}
                    onChange={() => toggleTool(toolName)}
                  />
                  {toolName}
                </label>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px]" style={{ color: isLive ? "var(--muted)" : "var(--sec-ask)" }}>
            {isLive
              ? "Every step will be evaluated deterministically by the Security Engine."
              : "Task submission is disabled while offline or in Preview mode."}
          </span>
          <button
            type="submit"
            disabled={!isLive || submitting || !goal.trim()}
            className="afw-btn-primary px-4 py-2 text-[12px] cursor-pointer disabled:opacity-50"
          >
            {submitting ? "Submitting..." : "Run Governed Task"}
          </button>
        </div>

        {submitMsg && <div role="status" className="text-[12px]">{submitMsg}</div>}
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <div className="lg:col-span-7 afw-panel p-4 space-y-2">
          {tasks.length === 0 ? (
            <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
              No task events recorded. Submit a task above or toggle <strong>Preview</strong>.
            </div>
          ) : (
            tasks.map((t) => (
              <button
                key={t.task_id}
                type="button"
                onClick={() => setSelectedTaskId(t.task_id)}
                className="w-full text-left afw-panel-alt p-3.5 flex items-start justify-between gap-3 cursor-pointer"
                style={{
                  borderColor: selected?.task_id === t.task_id ? "var(--sec-trust)" : "var(--line)",
                }}
              >
                <div>
                  <div className="text-[13px] font-semibold">{t.title}</div>
                  <div className="text-[11px] mt-0.5" style={{ color: "var(--muted)" }}>
                    Agent: {t.agent_id} · Stage: {t.stage} · {t.updated_at}
                  </div>
                </div>
                <TaskStateBadge status={t.status} />
              </button>
            ))
          )}
        </div>

        <div className="lg:col-span-5 afw-panel p-4 lg:p-5 space-y-3">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Execution Details
          </h2>
          {selected ? (
            <div className="space-y-3 text-[12px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-[14px]">{selected.title}</span>
                <TaskStateBadge status={selected.status} />
              </div>
              <div style={{ color: "var(--muted)" }}>Agent: <strong>{selected.agent_id}</strong></div>
              <div className="flex flex-wrap items-center gap-2">
                <span>Latest Action: {selected.latest_action}</span>
                {selected.latest_verdict && <VerdictBadge verdict={selected.latest_verdict} />}
              </div>
              <div>Outcome: {selected.outcome || "Not separately confirmed"}</div>
              {(selected.status === "AWAITING_ASK" || (selected.status as string) === "WAITING_APPROVAL") && (
                <Link
                  href="/approvals"
                  className="inline-block underline text-[12px] font-semibold"
                  style={{ color: "var(--sec-ask)" }}
                >
                  Review pending approval →
                </Link>
              )}
              {isLive && (selected.status === "RUNNING" || selected.status === "AWAITING_ASK") && (
                <div>
                  <button
                    type="button"
                    onClick={() => void handleCancel(selected.task_id)}
                    className="px-3 py-1 rounded-md border text-[11px] font-semibold cursor-pointer"
                    style={{
                      borderColor: "var(--sec-block)",
                      color: "var(--sec-block)",
                      backgroundColor: "var(--sec-block-soft)",
                    }}
                  >
                    Cancel Task
                  </button>
                </div>
              )}
              <div>
                <div className="text-[11px] uppercase tracking-wider mb-1.5" style={{ color: "var(--muted)" }}>
                  Provenance Lineage
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selected.provenance_chain.length > 0 ? (
                    selected.provenance_chain.map((step, i) => (
                      <span key={i} className="afw-panel-alt px-2 py-0.5 font-mono text-[11px]">
                        {step}
                      </span>
                    ))
                  ) : (
                    <span className="text-[11px]" style={{ color: "var(--muted)" }}>
                      No taint roots reported
                    </span>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="text-[12px]" style={{ color: "var(--muted)" }}>
              Select a task to inspect its stage and evidence.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
