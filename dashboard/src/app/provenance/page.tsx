"use client";

import React, { useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { ProvenanceGraph } from "@/components/ProvenanceGraph";
import type { ProvenanceNode } from "@/lib/types";

export default function ProvenancePage() {
  const { overview } = useCommandCenter();
  const [sessionId, setSessionId] = useState("");
  const [liveNodes, setLiveNodes] = useState<ProvenanceNode[] | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleLookup(e: React.FormEvent) {
    e.preventDefault();
    if (!sessionId.trim()) return;
    setLoading(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/provenance/${encodeURIComponent(sessionId.trim())}`, {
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

  const displayedNodes = liveNodes ?? overview?.provenanceNodes ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display font-black text-4xl uppercase">Provenance</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Interactive lineage and taint propagation explorer backed by <code>GET /v1/provenance/&#123;session_id&#125;</code>.
        </p>
      </div>

      <form onSubmit={handleLookup} className="afw-panel p-4 flex flex-wrap items-center gap-2">
        <input
          type="text"
          value={sessionId}
          onChange={(e) => setSessionId(e.target.value)}
          placeholder="Enter live session_id..."
          aria-label="Live session ID"
          className="flex-1 min-w-[220px] px-3 py-1.5 rounded border text-[12px]"
          style={{
            backgroundColor: "var(--panel-alt)",
            borderColor: "var(--line-strong)",
            color: "var(--ink)",
          }}
        />
        <button
          type="submit"
          disabled={loading}
          className="px-3.5 py-1.5 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-50"
          style={{ backgroundColor: "var(--ink)", color: "var(--panel)" }}
        >
          {loading ? "Loading..." : "Load Session Lineage"}
        </button>
      </form>

      {statusMsg && <div className="afw-panel-alt px-3 py-2 text-[11px]">{statusMsg}</div>}

      <section className="afw-panel p-4">
        <ProvenanceGraph nodes={displayedNodes} />
      </section>
    </div>
  );
}
