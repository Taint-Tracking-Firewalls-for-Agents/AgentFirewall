"use client";

import React, { useMemo, useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { ProvenanceGraph } from "@/components/ProvenanceGraph";
import type { ProvenanceNode } from "@/lib/types";

export default function ProvenancePage() {
  const { overview } = useCommandCenter();
  const [sessionId, setSessionId] = useState("");
  const [liveNodes, setLiveNodes] = useState<ProvenanceNode[] | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Build deduplicated list of recent sessions from inventory + audit events
  const recentSessions = useMemo(() => {
    const map = new Map<string, string>();
    for (const ag of overview?.inventory ?? []) {
      if (ag.session_id) {
        map.set(ag.session_id, `${ag.session_id} (${ag.principal_id})`);
      }
    }
    for (const ev of overview?.auditEvents ?? []) {
      if (ev.session_id && !map.has(ev.session_id)) {
        map.set(ev.session_id, `${ev.session_id} (${ev.principal_id || "agent"})`);
      }
    }
    return Array.from(map.entries()).map(([id, label]) => ({ id, label }));
  }, [overview]);

  async function fetchSession(targetId: string) {
    if (!targetId.trim()) return;
    setLoading(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/provenance/${encodeURIComponent(targetId.trim())}`, {
        cache: "no-store",
      });
      const data = await res.json();
      if (!res.ok) {
        setLiveNodes(null);
        setStatusMsg(data.error || `HTTP ${res.status}`);
      } else {
        setLiveNodes(Array.isArray(data.nodes) ? data.nodes : []);
        setStatusMsg(
          data.verified
            ? `Integrity verified (${data.integrity_message || "ok"})`
            : `Enabled: ${Boolean(data.enabled)} — ${data.integrity_message || "not verified"}`
        );
      }
    } catch {
      setStatusMsg("Failed to query provenance endpoint");
    } finally {
      setLoading(false);
    }
  }

  async function handleLookup(e: React.FormEvent) {
    e.preventDefault();
    await fetchSession(sessionId);
  }

  const displayedNodes = liveNodes ?? overview?.provenanceNodes ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Provenance</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Interactive lineage and taint propagation explorer backed by{" "}
          <code className="font-mono">GET /v1/provenance/&#123;session_id&#125;</code>.
        </p>
      </div>

      <form onSubmit={handleLookup} className="afw-panel p-4 flex flex-wrap items-center gap-3">
        {recentSessions.length > 0 && (
          <select
            aria-label="Recent sessions"
            value={recentSessions.some((s) => s.id === sessionId) ? sessionId : ""}
            onChange={(e) => {
              const val = e.target.value;
              setSessionId(val);
              if (val && overview?.source === "live") {
                void fetchSession(val);
              }
            }}
            className="px-3 py-2 rounded-lg border text-[12px] min-w-[220px]"
            style={{
              backgroundColor: "var(--panel-alt)",
              borderColor: "var(--line-strong)",
              color: "var(--ink)",
            }}
          >
            <option value="">Choose recent session...</option>
            {recentSessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </select>
        )}

        <input
          type="text"
          value={sessionId}
          onChange={(e) => setSessionId(e.target.value)}
          placeholder="Or enter a live session_id..."
          aria-label="Live session ID"
          className="flex-1 min-w-[220px] px-3 py-2 rounded-lg border text-[12px]"
          style={{
            backgroundColor: "var(--panel-alt)",
            borderColor: "var(--line-strong)",
            color: "var(--ink)",
          }}
        />
        <button
          type="submit"
          disabled={loading || !sessionId.trim()}
          className="afw-btn-primary px-4 py-2 text-[12px] cursor-pointer disabled:opacity-50"
        >
          {loading ? "Loading..." : "Load Session Lineage"}
        </button>
      </form>

      {statusMsg && (
        <div role="status" className="afw-panel-alt px-3.5 py-2 text-[12px]">
          {statusMsg}
        </div>
      )}

      <section className="afw-panel p-4 lg:p-5">
        <ProvenanceGraph nodes={displayedNodes} />
      </section>
    </div>
  );
}
