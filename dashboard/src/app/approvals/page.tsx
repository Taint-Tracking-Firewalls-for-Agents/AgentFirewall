"use client";

import React, { useState } from "react";
import { useCommandCenter } from "@/components/CommandCenterProvider";
import { SecurityBadge } from "@/components/SecurityBadge";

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
        <h1 className="font-display font-black text-4xl uppercase">Approvals</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Pending ASK decisions bound to principal, tool, exact arguments hash, policy version, and expiration. Approving authorizes a single one-time retry of that exact request — never broad or permanent permissions.
        </p>
      </div>

      {/* Operator Session Panel */}
      <section className="afw-panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-[11px] uppercase tracking-wider font-semibold">
              Operator Session
            </div>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>
              {isAuthed
                ? `Signed in as ${overview?.operator.operatorId}`
                : "Sign in with an individual operator_id (generic 'admin' is rejected by the engine)."}
            </div>
          </div>
          {isAuthed && (
            <button
              type="button"
              onClick={() => void logoutOperator()}
              className="px-3 py-1.5 rounded border text-[11px] font-semibold cursor-pointer"
              style={{ borderColor: "var(--line-strong)" }}
            >
              Sign out
            </button>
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
              className="flex-1 min-w-[200px] px-3 py-1.5 rounded border text-[12px] disabled:opacity-50"
              style={{
                backgroundColor: "var(--panel-alt)",
                borderColor: "var(--line-strong)",
                color: "var(--ink)",
              }}
            />
            <button
              type="submit"
              disabled={!isLive || !operatorId.trim()}
              className="px-3.5 py-1.5 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-50"
              style={{ backgroundColor: "var(--ink)", color: "var(--panel)" }}
            >
              Sign in as Operator
            </button>
          </form>
        )}

        {!isLive && (
          <div className="text-[10px]" style={{ color: "var(--sec-ask)" }}>
            Mutations are disabled while offline or in Preview mode.
          </div>
        )}
        {authMsg && <div role="status" aria-live="polite" className="text-[11px]">{authMsg}</div>}
      </section>

      <section className="afw-panel-alt p-3 text-[11px] space-y-1">
        <div className="font-semibold uppercase tracking-wider text-[10px]">
          Approval Scope &amp; Security Boundary
        </div>
        <div style={{ color: "var(--muted)" }}>
          <strong>Approve Once</strong> permits exactly one retry of the exact tool and arguments hash shown below before expiration.
          It cannot authorize unrelated tools/resources, cannot override a mandatory <strong>BLOCK</strong>, and agents cannot approve their own requests.
          Every decision is recorded in the HMAC-authenticated audit log.
        </div>
      </section>

      {actionMsg && <div role="status" aria-live="polite" className="afw-panel-alt p-3 text-[11px]">{actionMsg}</div>}

      {/* Approvals Table */}
      <section className="afw-panel p-4">
        {approvals.length === 0 ? (
          <div className="afw-panel-alt p-4 text-[12px]" style={{ color: "var(--muted)" }}>
            No approval tokens present.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px] border-collapse">
              <thead>
                <tr className="border-b text-[10px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                  <th className="py-2 pr-3">Tool</th>
                  <th className="py-2 pr-3">Agent</th>
                  <th className="py-2 pr-3">Args Hash</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Expires</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {approvals.map((ap) => (
                  <tr key={ap.nonce} className="border-b last:border-b-0" style={{ borderColor: "var(--line)" }}>
                    <td className="py-2.5 pr-3 font-semibold">
                      {ap.server_id}/{ap.tool_name}
                    </td>
                    <td className="py-2.5 pr-3">{ap.principal_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px]" style={{ color: "var(--muted)" }}>
                      {ap.args_sha256.slice(0, 12)}
                    </td>
                    <td className="py-2.5 pr-3">
                      <SecurityBadge label={ap.status} />
                    </td>
                    <td className="py-2.5 pr-3 text-[10px]" style={{ color: "var(--muted)" }}>
                      {ap.expires_at}
                    </td>
                    <td className="py-2.5">
                      {ap.status === "PENDING" && canMutate ? (
                        <div className="flex gap-1.5">
                          <button
                            type="button"
                            onClick={async () => {
                              const r = await approveAction(ap.nonce);
                              setActionMsg(r.ok ? `Approved ${ap.nonce}` : `Error: ${r.error}`);
                            }}
                            className="px-2 py-0.5 rounded border text-[10px] font-semibold cursor-pointer"
                            style={{ borderColor: "var(--sec-allow)", color: "var(--sec-allow)" }}
                          >
                            Approve Once
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              const r = await revokeAction(ap.nonce);
                              setActionMsg(r.ok ? `Revoked ${ap.nonce}` : `Error: ${r.error}`);
                            }}
                            className="px-2 py-0.5 rounded border text-[10px] font-semibold cursor-pointer"
                            style={{ borderColor: "var(--sec-block)", color: "var(--sec-block)" }}
                          >
                            Deny / Revoke
                          </button>
                        </div>
                      ) : (
                        <span className="text-[10px]" style={{ color: "var(--muted)" }}>
                          {ap.status === "PENDING" ? "Locked" : ap.approver_id || "—"}
                        </span>
                      )}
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
