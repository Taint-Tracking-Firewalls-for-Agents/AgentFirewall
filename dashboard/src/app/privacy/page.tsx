"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Lock, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { CoverageBadge, HealthPill, VerdictBadge } from "@/components/StatusBadges";

interface PrivacyGrant {
  grant_id: string;
  principal_id: string;
  session_id: string;
  capability: string;
  purpose: string;
  resource: string;
  issued_by: string;
  expires_at: string;
  uses_remaining?: number;
  revoked?: boolean;
  expired?: boolean;
}

interface DevicePrivacyStatus {
  defaults: Record<string, string>;
  block_default_capabilities: string[];
  effective_verdicts: Record<string, string>;
  active_grants: PrivacyGrant[];
  enforcement_matrix: Array<{
    capability: string;
    classification?: string;
    enforcement_point?: string;
    notes?: string;
  }>;
}

export default function PrivacyPage() {
  const { dataMode, overview } = useCommandCenter();
  const [status, setStatus] = useState<DevicePrivacyStatus | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Scoped grant creation form (only ASK-default capabilities are allowed by engine)
  const [principalId, setPrincipalId] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [capability, setCapability] = useState("screenshot");
  const [purpose, setPurpose] = useState("");
  const [resource, setResource] = useState("*");
  const [ttlSeconds, setTtlSeconds] = useState(60);

  const isLive = dataMode === "live" && overview?.source === "live" && overview.engineReachable;
  const isAuthed = Boolean(overview?.operator.authenticated);
  const canMutate = isLive && isAuthed;

  const load = useCallback(async () => {
    if (dataMode !== "live") {
      setStatus(null);
      return;
    }
    try {
      const res = await fetch("/api/device-privacy", { cache: "no-store" });
      if (res.ok) {
        setStatus((await res.json()) as DevicePrivacyStatus);
      }
    } catch {
      // Leave null when unreachable
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const blockSet = new Set(status?.block_default_capabilities ?? []);
  const askCapabilities = Object.entries(status?.effective_verdicts ?? {})
    .filter(([cap, v]) => !blockSet.has(cap) && v.toUpperCase() === "ASK")
    .map(([cap]) => cap);

  async function handleGrant(e: React.FormEvent) {
    e.preventDefault();
    if (!canMutate) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await fetch("/api/device-privacy", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-AFW-CSRF": "1" },
        body: JSON.stringify({
          principal_id: principalId.trim(),
          session_id: sessionId.trim(),
          capability,
          purpose: purpose.trim(),
          resource: resource.trim() || "*",
          ttl_seconds: ttlSeconds,
          max_uses: 1,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setMsg(`Error: ${data.error || `HTTP ${res.status}`}`);
      } else {
        setMsg(`Issued single-use expiring grant ${data.grant?.grant_id ?? ""} for ${capability}.`);
        setPurpose("");
        await load();
      }
    } catch {
      setMsg("Network error creating grant.");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(grantId: string) {
    if (!canMutate) return;
    setBusy(true);
    setMsg(null);
    try {
      const res = await fetch(`/api/device-privacy/${encodeURIComponent(grantId)}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-AFW-CSRF": "1" },
        body: "{}",
      });
      const data = await res.json().catch(() => ({}));
      setMsg(res.ok ? `Revoked grant ${grantId}.` : `Error: ${data.error || res.status}`);
      await load();
    } catch {
      setMsg("Network error revoking grant.");
    } finally {
      setBusy(false);
    }
  }

  const effectiveEntries = Object.entries(status?.effective_verdicts ?? {}).sort(([a], [b]) =>
    a.localeCompare(b)
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="font-display text-3xl font-bold tracking-tight">Device Privacy Guard</h1>
          <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
            Sensitive device capabilities, hard BLOCK invariants, and scoped expiring single-use grants.
          </p>
        </div>
        <CoverageBadge status={status ? "PROTECTED" : "UNVERIFIED"} />
      </div>

      {msg && (
        <div
          role={msg.startsWith("Error:") || msg.startsWith("Network error") ? "alert" : "status"}
          aria-live={msg.startsWith("Error:") || msg.startsWith("Network error") ? "assertive" : "polite"}
          className="afw-panel-alt px-3.5 py-2.5 text-[12px]"
        >
          {msg}
        </div>
      )}

      {/* Effective Verdicts Grid */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4" style={{ color: "var(--brand-accent)" }} />
            <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Effective Capability Verdicts
            </h2>
          </div>
          <span className="text-[11px]" style={{ color: "var(--muted)" }}>
            Hard BLOCK defaults cannot be weakened by automation modes or grants.
          </span>
        </div>

        {effectiveEntries.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px] space-y-2" style={{ color: "var(--muted)" }}>
            <p>
              Connect a live Security Engine to inspect live Device Privacy Guard verdicts and manage expiring grants.
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              <HealthPill state="offline" label="Clipboard read: BLOCK (default)" />
              <HealthPill state="offline" label="Keylogging / input: BLOCK (default)" />
              <HealthPill state="offline" label="Credentials / exfil: BLOCK (default)" />
              <HealthPill state="warn" label="Screenshots / recording: ASK (default)" />
              <HealthPill state="warn" label="Camera / mic: ASK (default)" />
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {effectiveEntries.map(([cap, verdict]) => (
              <div
                key={cap}
                className="afw-panel-alt px-3.5 py-2.5 flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="font-mono text-[11px] font-semibold truncate">{cap}</div>
                  <div className="text-[10px]" style={{ color: "var(--muted)" }}>
                    {blockSet.has(cap) ? "Locked BLOCK invariant" : "Scoped grant eligible"}
                  </div>
                </div>
                <VerdictBadge verdict={verdict} />
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Active Grants + Issue Form */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <section className="xl:col-span-7 afw-panel p-4 lg:p-5 space-y-3">
          <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
            Active Scoped Grants ({status?.active_grants?.length ?? 0})
          </h2>
          {!status || status.active_grants.length === 0 ? (
            <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
              No active device privacy grants. All ASK-tier device actions require operator approval.
            </div>
          ) : (
            <div className="space-y-2.5">
              {status.active_grants.map((g) => (
                <div key={g.grant_id} className="afw-panel-alt p-3.5 text-[12px] flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono font-semibold">{g.capability}</span>
                      <span className="text-[11px]" style={{ color: "var(--muted)" }}>→ {g.principal_id}</span>
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                      Session: <code>{g.session_id}</code> · Resource: <code>{g.resource}</code> · Purpose: {g.purpose}
                    </div>
                    <div className="text-[10px] font-mono" style={{ color: "var(--muted)" }}>
                      Expires: {g.expires_at} · Issued by: {g.issued_by}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!canMutate || busy}
                    onClick={() => void handleRevoke(g.grant_id)}
                    className="afw-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                    style={{ color: "var(--sec-block)", borderColor: "color-mix(in srgb, var(--sec-block) 45%, transparent)" }}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Revoke
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="xl:col-span-5 afw-panel p-4 lg:p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Plus className="w-4 h-4" style={{ color: "var(--brand-accent)" }} />
            <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
              Issue Single-Use Grant
            </h2>
          </div>

          {!isAuthed && (
            <div className="afw-panel-alt p-3 text-[12px]" style={{ color: "var(--muted)" }}>
              Operator sign-in is required before issuing or revoking grants.{" "}
              <Link href="/approvals" className="underline font-semibold" style={{ color: "var(--sec-trust)" }}>
                Sign in on Approvals →
              </Link>
            </div>
          )}

          <form onSubmit={handleGrant} className="space-y-2.5 text-[12px]">
            <div>
              <label htmlFor="dp-capability" className="block text-[11px] mb-1" style={{ color: "var(--muted)" }}>Capability (ASK-tier only)</label>
              <select
                id="dp-capability"
                value={capability}
                onChange={(e) => setCapability(e.target.value)}
                disabled={!canMutate}
                className="w-full px-3 py-1.5 rounded-lg border text-[12px] disabled:opacity-50"
                style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
              >
                {(askCapabilities.length > 0 ? askCapabilities : ["screenshot", "screen_recording", "camera", "microphone"]).map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="dp-principal" className="block text-[11px] mb-1" style={{ color: "var(--muted)" }}>Principal ID</label>
                <input
                  id="dp-principal"
                  type="text"
                  placeholder="agent-a"
                  value={principalId}
                  onChange={(e) => setPrincipalId(e.target.value)}
                  disabled={!canMutate}
                  className="w-full px-3 py-1.5 rounded-lg border text-[12px] disabled:opacity-50"
                  style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
                />
              </div>
              <div>
                <label htmlFor="dp-session" className="block text-[11px] mb-1" style={{ color: "var(--muted)" }}>Session ID</label>
                <input
                  id="dp-session"
                  type="text"
                  placeholder="session-1"
                  value={sessionId}
                  onChange={(e) => setSessionId(e.target.value)}
                  disabled={!canMutate}
                  className="w-full px-3 py-1.5 rounded-lg border text-[12px] disabled:opacity-50"
                  style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
                />
              </div>
            </div>
            <div>
              <label htmlFor="dp-purpose" className="block text-[11px] mb-1" style={{ color: "var(--muted)" }}>Purpose</label>
              <input
                id="dp-purpose"
                type="text"
                placeholder="e.g. capture UI regression screenshot"
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                disabled={!canMutate}
                className="w-full px-3 py-1.5 rounded-lg border text-[12px] disabled:opacity-50"
                style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="dp-resource" className="block text-[11px] mb-1" style={{ color: "var(--muted)" }}>Resource scope</label>
                <input
                  id="dp-resource"
                  type="text"
                  placeholder="*"
                  value={resource}
                  onChange={(e) => setResource(e.target.value)}
                  disabled={!canMutate}
                  className="w-full px-3 py-1.5 rounded-lg border text-[12px] disabled:opacity-50"
                  style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
                />
              </div>
              <div>
                <label htmlFor="dp-ttl" className="block text-[11px] mb-1" style={{ color: "var(--muted)" }}>Expiry (seconds)</label>
                <input
                  id="dp-ttl"
                  type="number"
                  min={15}
                  max={3600}
                  value={ttlSeconds}
                  onChange={(e) => setTtlSeconds(Number(e.target.value) || 60)}
                  disabled={!canMutate}
                  className="w-full px-3 py-1.5 rounded-lg border text-[12px] disabled:opacity-50"
                  style={{ backgroundColor: "var(--panel-alt)", borderColor: "var(--line-strong)", color: "var(--ink)" }}
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={!canMutate || busy || !principalId.trim() || !sessionId.trim() || !purpose.trim()}
              className="afw-btn-primary w-full py-2 text-[12px] cursor-pointer disabled:opacity-50"
            >
              Issue Single-Use Grant ({ttlSeconds}s TTL)
            </button>
          </form>
        </section>
      </div>

      {/* Honest Enforcement Limits */}
      <section className="afw-panel p-4 lg:p-5 space-y-2 text-[12px]">
        <div className="flex items-center gap-2 font-semibold">
          <ShieldCheck className="w-4 h-4" style={{ color: "var(--sec-allow)" }} />
          <span>Honest Platform Boundary</span>
        </div>
        <p style={{ color: "var(--muted)" }}>
          AgentFirewall enforces Device Privacy Guard at the MCP proxy, wrapped subprocess isolation (Windows Job Objects / Low Integrity where available; Linux/WSL2 Landlock + seccomp-BPF), and host hooks. It does <strong>not</strong> claim universal kernel-level control over arbitrary unproxied desktop applications or consumer web/mobile chat apps. macOS is currently unsupported.
        </p>
      </section>
    </div>
  );
}
