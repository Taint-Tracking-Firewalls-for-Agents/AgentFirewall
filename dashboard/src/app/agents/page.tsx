"use client";

import React, { useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { SecurityBadge } from "@/components/SecurityBadge";
import { AgentToolGraph } from "@/components/AgentToolGraph";

export default function AgentsPage() {
  const { overview, applyContainment } = useCommandCenter();
  const [msg, setMsg] = useState<string | null>(null);
  const agents = overview?.inventory ?? [];
  const tools = overview?.tools ?? [];
  const canContain =
    overview?.source === "live" &&
    overview.engineReachable &&
    overview.operator.authenticated;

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
        <h1 className="font-display font-black text-4xl uppercase">Agents</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Agent inventory, tool access relationships, coverage states, and operator-gated containment.
        </p>
      </div>

      {msg && <div className="afw-panel-alt p-3 text-[11px]">{msg}</div>}

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">
          Agent ↔ Registered Tool Graph
        </h2>
        <AgentToolGraph agents={agents} tools={tools} />
      </section>

      <section className="afw-panel p-4 space-y-3">
        <h2 className="font-display font-bold text-xl uppercase">Inventory</h2>
        {agents.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            No agent sessions reported yet by <code>/v1/secops</code>.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {agents.map((ag) => (
              <div key={ag.principal_id} className="afw-panel-alt p-3.5 text-[11px] space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-[12px]">{ag.principal_id}</span>
                  <SecurityBadge label={ag.coverage || "UNVERIFIED"} />
                </div>
                {ag.task_summary && <div>{ag.task_summary}</div>}
                {ag.coverage_reason && (
                  <div className="text-[10px]" style={{ color: "var(--muted)" }}>
                    {ag.coverage_reason}
                  </div>
                )}
                <div className="flex items-center justify-between text-[10px]" style={{ color: "var(--muted)" }}>
                  <span>Last tool: {ag.last_tool || "—"}</span>
                  {ag.session_id && canContain && (
                    <button
                      type="button"
                      onClick={() => void handleSuspend(ag.session_id!)}
                      className="px-2 py-0.5 rounded border font-semibold cursor-pointer"
                      style={{ borderColor: "var(--sec-block)", color: "var(--sec-block)" }}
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
