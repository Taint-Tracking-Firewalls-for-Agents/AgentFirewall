"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { HealthPill } from "@/components/StatusBadges";

interface LockdownHistoryEntry {
  phase: string;
  actor: string;
  reason: string;
  at: string;
  incident_id?: string;
}

interface LockdownStatus {
  engaged: boolean;
  phase: string;
  incident_id?: string | null;
  engaged_by?: string | null;
  reason?: string | null;
  history?: LockdownHistoryEntry[];
  verified_checks?: Record<string, boolean>;
}

export function LockdownPanel() {
  const { dataMode } = useCommandCenter();
  const [status, setStatus] = useState<LockdownStatus | null>(null);
  const [checks, setChecks] = useState<Record<string, boolean> | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    if (dataMode === "preview") {
      setStatus({ engaged: false, phase: "NORMAL", history: [] });
      return;
    }
    try {
      const res = await fetch("/api/lockdown", { cache: "no-store" });
      if (!res.ok) {
        setMessage("Unable to fetch live lockdown status from engine.");
        return;
      }
      const data = (await res.json()) as LockdownStatus;
      setStatus(data);
      if (data.verified_checks) setChecks(data.verified_checks);
      setMessage(null);
    } catch {
      setMessage("Security Engine unreachable — protected actions fail closed.");
    }
  }, [dataMode]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleAction = async (action: "engage" | "recover", phase = "LOCKDOWN") => {
    if (dataMode === "preview") {
      setMessage("Preview mode is read-only; switch to Live mode to control lockdown.");
      return;
    }
    const promptText =
      action === "engage"
        ? `Engage emergency ${phase} now? Pending approvals and non-read-only operations will be halted.`
        : `Request server-verified recovery for incident ${status?.incident_id || "(current)"}? Revoked credentials will remain revoked.`;
    if (typeof window !== "undefined" && !window.confirm(promptText)) return;

    setBusy(true);
    setMessage(null);
    try {
      const res = await fetch("/api/lockdown", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-AFW-CSRF": "1" },
        body: JSON.stringify(
          action === "engage"
            ? { action: "engage", phase, reason: "dashboard_operator_lockdown" }
            : { action: "recover", incident_id: status?.incident_id || undefined, reason: "dashboard_operator_recovery" }
        ),
      });
      const data = (await res.json()) as LockdownStatus & { error?: string; code?: string };
      if (data.verified_checks) setChecks(data.verified_checks);
      if (!res.ok) {
        setMessage(data.error || `Request rejected (${res.status})`);
      } else {
        setStatus(data);
        setMessage(action === "engage" ? `Lockdown state updated to ${data.phase}.` : "Server-verified recovery completed.");
      }
    } catch {
      setMessage("Network error contacting BFF /api/lockdown.");
    } finally {
      setBusy(false);
    }
  };

  const phase = status?.phase || "UNVERIFIED";
  const pillState = status?.engaged
    ? "offline"
    : phase === "RECOVERED" || phase === "NORMAL"
      ? "online"
      : "warn";

  return (
    <section
      className="afw-panel p-4 lg:p-5 space-y-3"
      aria-labelledby="lockdown-panel-heading"
      aria-busy={busy}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="lockdown-panel-heading" className="text-lg font-bold tracking-tight">
            Emergency Lockdown &amp; Recovery
          </h2>
          <p className="text-[12px]" style={{ color: "var(--muted)" }}>
            Authoritative backend state machine. Recovery verifies audit, policy, registry, and state integrity server-side.
          </p>
        </div>
        <HealthPill state={pillState} label={phase} />
      </div>

      {status?.engaged && (
        <div className="afw-panel-alt p-3 text-[12px] space-y-1">
          <div>
            <strong>Incident ID:</strong> <code>{status.incident_id || "—"}</code> · <strong>By:</strong> {status.engaged_by || "system"}
          </div>
          <div>
            <strong>Reason:</strong> {status.reason || "—"}
          </div>
        </div>
      )}

      {message && (
        <div className="afw-panel-alt p-2.5 text-[12px]" role="status" aria-live="polite">
          {message}
        </div>
      )}

      {checks && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
          {Object.entries(checks).map(([k, ok]) => (
            <div key={k} className="afw-panel-alt p-2 flex items-center justify-between gap-2">
              <span className="truncate font-mono">{k}</span>
              <HealthPill state={ok ? "online" : "offline"} label={ok ? "PASS" : "FAIL"} />
            </div>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleAction("engage", "SUSPECTED")}
          className="afw-btn-secondary px-3 py-1.5 text-[12px] cursor-pointer disabled:opacity-50"
        >
          Flag Suspected
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleAction("engage", "LOCKDOWN")}
          className="px-3 py-1.5 rounded-lg text-[12px] font-semibold border cursor-pointer disabled:opacity-50"
          style={{
            borderColor: "var(--sec-block)",
            color: "var(--sec-block)",
            backgroundColor: "var(--sec-block-soft)",
          }}
        >
          Engage Lockdown
        </button>
        <button
          type="button"
          disabled={busy || !status?.engaged}
          onClick={() => void handleAction("recover")}
          className="afw-btn-secondary px-3 py-1.5 text-[12px] cursor-pointer disabled:opacity-50"
        >
          Run Verified Recovery
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void refresh()}
          className="afw-btn-secondary px-3 py-1.5 text-[12px] cursor-pointer disabled:opacity-50"
        >
          Refresh
        </button>
      </div>

      {status?.history && status.history.length > 0 && (
        <div className="space-y-1.5 pt-1">
          <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--muted)" }}>
            Recent Transitions
          </div>
          <div className="space-y-1 text-[11px]">
            {status.history.slice(-5).reverse().map((h, idx) => (
              <div key={`${h.at}-${idx}`} className="afw-panel-alt px-3 py-1.5 flex flex-wrap justify-between gap-2">
                <span>
                  <strong>{h.phase}</strong> ({h.actor}) — {h.reason}
                  {h.incident_id ? ` [${h.incident_id}]` : ""}
                </span>
                <span className="font-mono" style={{ color: "var(--muted)" }}>{h.at}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
