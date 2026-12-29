"use client";

import React, { useState } from "react";
import { ShieldQuestion } from "lucide-react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { HealthPill, TaskStateBadge } from "@/components/StatusBadges";

export default function ApprovalsPage() {
  const { overview, loginOperator, logoutOperator, approveAction, revokeAction } =
    useCommandCenter();
  const [operatorId, setOperatorId] = useState("");
  const [authMsg, setAuthMsg] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const isLive = overview?.source === "live" && overview.engineReachable;
  const isAuthed = Boolean(overview?.operator.authenticated);
  const canMutate = isLive && isAuthed;
  const approvals = overview?.approvals ?? [];
  const pending = approvals.filter((a) => a.status === "PENDING");

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthMsg(null);
    const res = await loginOperator(operatorId.trim());
    if (res.ok) {
      setOperatorId("");
      setAuthMsg("Operator session active (HttpOnly cookie stored server-side).");
    } else {
      setAuthMsg(res.error || "Sign-in failed");
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight">Approvals</h1>
        <p className="text-[13px] mt-1" style={{ color: "var(--muted)" }}>
          Pending ASK decisions bound to principal, tool, exact arguments SHA-256, policy version, and expiration. Approving grants a single one-time retry of that exact request.
        </p>
      </div>

      {/* Operator Session Panel */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-[12px] uppercase tracking-wider font-semibold" style={{ color: "var(--muted)" }}>
              Operator Session
            </div>
            <div className="text-[12px] mt-0.5" style={{ color: "var(--muted)" }}>
              {isAuthed
                ? `Signed in as ${overview?.operator.operatorId}`
                : "Sign in with an individual operator_id (generic 'admin' is rejected by the engine)."}
            </div>
          </div>
          {isAuthed ? (
            <div className="flex items-center gap-2">
              <HealthPill state="online" label={`Operator: ${overview?.operator.operatorId}`} />
              <button
                type="button"
                onClick={() => void logoutOperator()}
                className="afw-btn-secondary px-3 py-1.5 text-[12px] cursor-pointer"
              >
                Sign out
              </button>
            </div>
          ) : (
            <HealthPill state="warn" label="Sign-in required" />
          )}
        </div>

        {!isAuthed && (
          <form onSubmit={handleLogin} className="flex flex-wrap gap-2">
            <input
              type="text"
              value={operatorId}
              onChange={(e) => setOperatorId(e.target.value)}
              placeholder="e.g. operator-01"
              aria-label="Operator ID"
              disabled={!isLive}
              className="flex-1 min-w-[200px] px-3 py-2 rounded-lg border text-[12px] disabled:opacity-50"
              style={{
                backgroundColor: "var(--panel-alt)",
                borderColor: "var(--line-strong)",
                color: "var(--ink)",
              }}
            />
            <button
              type="submit"
              disabled={!isLive || !operatorId.trim()}
              className="afw-btn-primary px-4 py-2 text-[12px] cursor-pointer disabled:opacity-50"
            >
              Sign in as Operator
            </button>
          </form>
        )}

        {!isLive && (
          <div className="text-[11px]" style={{ color: "var(--sec-ask)" }}>
            Mutations are disabled while offline or in Preview mode.
          </div>
        )}
        {authMsg && <div role="status" aria-live="polite" className="text-[12px]">{authMsg}</div>}
      </section>

      {/* Plain-English pending ASK cards */}
      {pending.length > 0 && (
        <section className="space-y-3">
          <div className="flex items-center gap-2 text-[13px] font-semibold uppercase tracking-wide" style={{ color: "var(--sec-ask)" }}>
            <ShieldQuestion className="w-4 h-4" />
            Why are these asking? ({pending.length})
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {pending.map((ap) => (
              <div key={ap.nonce} className="afw-panel p-4 space-y-2.5 text-[12px]">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-bold text-[14px]">
                      {ap.server_id}/{ap.tool_name}
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--muted)" }}>
                      Requested by <strong>{ap.principal_id}</strong>
                    </div>
                  </div>
                  <TaskStateBadge status="AWAITING_ASK" />
                </div>
                <p style={{ color: "var(--muted)" }}>
                  Policy requires human review for this tool while context is tainted or outside standing workspace grants.{" "}
                  <strong>Approve Once</strong> allows one exact retry matching SHA-256{" "}
                  <code className="font-mono text-[11px]">{ap.args_sha256.slice(0, 12)}</code> before expiration.
                </p>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px]">
                  <span className="font-mono" style={{ color: "var(--muted)" }}>
                    Expires: {ap.expires_at}
                  </span>
                  {canMutate ? (
                    <div className="flex gap-2">
                      <button
                        type="button"
                        aria-label={`Approve once ${ap.server_id}/${ap.tool_name} for ${ap.principal_id}`}
                        onClick={async () => {
                          const r = await approveAction(ap.nonce);
                          setActionMsg(r.ok ? `Approved ${ap.nonce}` : `Error: ${r.error}`);
                        }}
                        className="px-2.5 py-1 rounded-md border font-semibold cursor-pointer"
                        style={{ borderColor: "var(--sec-allow)", color: "var(--sec-allow)", backgroundColor: "var(--sec-allow-soft)" }}
                      >
                        Approve Once
                      </button>
                      <button
                        type="button"
                        aria-label={`Deny and revoke ${ap.server_id}/${ap.tool_name} for ${ap.principal_id}`}
                        onClick={async () => {
                          const r = await revokeAction(ap.nonce);
                          setActionMsg(r.ok ? `Revoked ${ap.nonce}` : `Error: ${r.error}`);
                        }}
                        className="px-2.5 py-1 rounded-md border font-semibold cursor-pointer"
                        style={{ borderColor: "var(--sec-block)", color: "var(--sec-block)", backgroundColor: "var(--sec-block-soft)" }}
                      >
                        Deny / Revoke
                      </button>
                    </div>
                  ) : (
                    <span style={{ color: "var(--muted)" }}>
                      {isLive ? "Sign in to decide" : "Read-only"}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {actionMsg && (
        <div
          role={actionMsg.startsWith("Error:") ? "alert" : "status"}
          aria-live={actionMsg.startsWith("Error:") ? "assertive" : "polite"}
          className="afw-panel-alt p-3 text-[12px]"
        >
          {actionMsg}
        </div>
      )}

      {/* Full Approval History Table */}
      <section className="afw-panel p-4 lg:p-5 space-y-3">
        <h2 className="text-[14px] font-semibold uppercase tracking-wide" style={{ color: "var(--muted)" }}>
          All Approval Tokens ({approvals.length})
        </h2>
        {approvals.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            No approval tokens present.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px] border-collapse">
              <thead>
                <tr className="border-b text-[11px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <th className="py-2 pr-3">Tool</th>
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Args Hash</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Expires</th>
                  <th className="py-2">Approver</th>
                </tr>
              </thead>
              <tbody>
                {approvals.map((ap) => (
                  <tr key={ap.nonce} className="border-b last:border-b-0" style={{ borderColor: "var(--line)" }}>
                    <td className="py-2.5 pr-3 font-semibold">
                      {ap.server_id}/{ap.tool_name}
                    </td>
                    <td className="py-2.5 pr-3">{ap.principal_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                      {ap.args_sha256.slice(0, 12)}
                    </td>
                    <td className="py-2.5 pr-3">
                      <HealthPill
                        state={
                          ap.status === "APPROVED" || ap.status === "CONSUMED"
                            ? "online"
                            : ap.status === "REVOKED" || ap.status === "EXPIRED"
                              ? "offline"
                              : "warn"
                        }
                        label={ap.status}
                      />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px]" style={{ color: "var(--muted)" }}>
                      {ap.expires_at}
                    </td>
                    <td className="py-2.5 text-[11px]" style={{ color: "var(--muted)" }}>
                      {ap.approver_id || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
