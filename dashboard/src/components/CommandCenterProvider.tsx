"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { OverviewPayload } from "@/lib/types";

export type ThemeMode = "light" | "dark";
export type DataMode = "live" | "preview";

interface CommandCenterContextValue {
  theme: ThemeMode;
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  dataMode: DataMode;
  setDataMode: (mode: DataMode) => void;
  overview: OverviewPayload | null;
  loading: boolean;
  refreshError: string | null;
  lastSyncedAt: Date | null;
  refresh: () => Promise<void>;
  loginOperator: (operatorId: string) => Promise<{ ok: boolean; error?: string }>;
  logoutOperator: () => Promise<void>;
  approveAction: (nonce: string) => Promise<{ ok: boolean; error?: string }>;
  revokeAction: (nonce: string) => Promise<{ ok: boolean; error?: string }>;
  applyContainment: (params: {
    action_type: "suspend_session" | "release_session" | "restrict_tool" | "revoke_credential";
    target: string;
    reason: string;
    tool_name?: string;
  }) => Promise<{ ok: boolean; error?: string }>;
}

const CommandCenterContext = createContext<CommandCenterContextValue | null>(null);
const POLL_INTERVAL_MS = 10_000;

export function CommandCenterProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>("dark");
  const [dataMode, setDataMode] = useState<DataMode>("live");
  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<Date | null>(null);

  useEffect(() => {
    const saved = typeof window !== "undefined" ? window.localStorage.getItem("afw_theme") : null;
    const initial: ThemeMode = saved === "light" ? "light" : "dark";
    setThemeState(initial);
    document.documentElement.setAttribute("data-theme", initial);
  }, []);

  const setTheme = useCallback((next: ThemeMode) => {
    setThemeState(next);
    document.documentElement.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem("afw_theme", next);
    } catch {
      // ignore storage errors
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme(theme === "light" ? "dark" : "light");
  }, [theme, setTheme]);

  const refresh = useCallback(async () => {
    setLoading(true);
    setRefreshError(null);
    try {
      const res = await fetch(`/api/overview?mode=${dataMode}`, { cache: "no-store" });
      if (!res.ok) {
        throw new Error(`BFF returned HTTP ${res.status}`);
      }
      const data = (await res.json()) as OverviewPayload;
      setOverview(data);
      setLastSyncedAt(new Date());
    } catch (err) {
      setRefreshError(err instanceof Error ? err.message : "Failed to load overview");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Pause-aware live polling every 10s when tab is visible in live mode
  useEffect(() => {
    if (dataMode !== "live") return;
    let timer: number | null = null;

    const start = () => {
      if (timer !== null) return;
      timer = window.setInterval(() => {
        if (!document.hidden) {
          void refresh();
        }
      }, POLL_INTERVAL_MS);
    };
    const stop = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    };
    const onVisibility = () => {
      if (document.hidden) {
        stop();
      } else {
        void refresh();
        start();
      }
    };

    if (!document.hidden) start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [dataMode, refresh]);

  const loginOperator = useCallback(
    async (operatorId: string) => {
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-AFW-CSRF": "1" },
          body: JSON.stringify({ operator_id: operatorId }),
        });
        const data = await res.json();
        if (!res.ok) {
          return { ok: false, error: data.error || "Sign-in rejected" };
        }
        await refresh();
        return { ok: true };
      } catch {
        return { ok: false, error: "Network error during operator sign-in" };
      }
    },
    [refresh]
  );

  const logoutOperator = useCallback(async () => {
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { "X-AFW-CSRF": "1" },
    }).catch(() => undefined);
    await refresh();
  }, [refresh]);

  const approveAction = useCallback(
    async (nonce: string) => {
      if (dataMode === "preview") {
        return { ok: false, error: "Mutations are disabled in Preview mode" };
      }
      const res = await fetch(`/api/approvals/${encodeURIComponent(nonce)}/approve`, {
        method: "POST",
        headers: { "X-AFW-CSRF": "1" },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: data.error || "Approval failed" };
      await refresh();
      return { ok: true };
    },
    [dataMode, refresh]
  );

  const revokeAction = useCallback(
    async (nonce: string) => {
      if (dataMode === "preview") {
        return { ok: false, error: "Mutations are disabled in Preview mode" };
      }
      const res = await fetch(`/api/approvals/${encodeURIComponent(nonce)}/revoke`, {
        method: "POST",
        headers: { "X-AFW-CSRF": "1" },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: data.error || "Revocation failed" };
      await refresh();
      return { ok: true };
    },
    [dataMode, refresh]
  );

  const applyContainment = useCallback(
    async (params: {
      action_type: "suspend_session" | "release_session" | "restrict_tool" | "revoke_credential";
      target: string;
      reason: string;
      tool_name?: string;
    }) => {
      if (dataMode === "preview") {
        return { ok: false, error: "Mutations are disabled in Preview mode" };
      }
      const res = await fetch("/api/containment", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-AFW-CSRF": "1" },
        body: JSON.stringify(params),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: data.error || "Containment action failed" };
      await refresh();
      return { ok: true };
    },
    [dataMode, refresh]
  );

  return (
    <CommandCenterContext.Provider
      value={{
        theme,
        setTheme,
        toggleTheme,
        dataMode,
        setDataMode,
        overview,
        loading,
        refreshError,
        lastSyncedAt,
        refresh,
        loginOperator,
        logoutOperator,
        approveAction,
        revokeAction,
        applyContainment,
      }}
    >
      {children}
    </CommandCenterContext.Provider>
  );
}

export function useCommandCenter(): CommandCenterContextValue {
  const ctx = useContext(CommandCenterContext);
  if (!ctx) {
    throw new Error("useCommandCenter must be used inside CommandCenterProvider");
  }
  return ctx;
}
