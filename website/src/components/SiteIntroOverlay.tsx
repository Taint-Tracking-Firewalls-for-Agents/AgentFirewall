"use client";

import React, { useEffect, useRef, useState } from "react";

const INTRO_STORAGE_KEY = "afw_site_intro_seen_v2";
const INTRO_DURATION_MS = 2850;
const INTRO_FADE_MS = 650;

export function triggerSiteIntroReplay(): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(INTRO_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
  window.dispatchEvent(new CustomEvent("afw:site-replay-intro"));
}

export function SiteIntroOverlay() {
  const [visible, setVisible] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [fading, setFading] = useState(false);
  const [runKey, setRunKey] = useState(0);
  const dismissedRef = useRef(false);
  const skipBtnRef = useRef<HTMLButtonElement | null>(null);
  const prevFocusedRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const mq = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    const prefersReduced = Boolean(mq?.matches);
    setReducedMotion(prefersReduced);

    let seen = false;
    try {
      seen = window.sessionStorage.getItem(INTRO_STORAGE_KEY) === "1";
    } catch {
      seen = false;
    }
    if (!seen) {
      dismissedRef.current = false;
      setVisible(true);
    }

    const onReplay = () => {
      dismissedRef.current = false;
      setFading(false);
      setRunKey((k) => k + 1);
      setReducedMotion(Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches));
      setVisible(true);
    };
    window.addEventListener("afw:site-replay-intro", onReplay);
    return () => window.removeEventListener("afw:site-replay-intro", onReplay);
  }, []);

  function dismiss() {
    if (dismissedRef.current) return;
    dismissedRef.current = true;
    try {
      window.sessionStorage.setItem(INTRO_STORAGE_KEY, "1");
    } catch {
      // ignore storage errors
    }
    setFading(true);
    window.setTimeout(() => {
      setVisible(false);
      setFading(false);
    }, INTRO_FADE_MS);
  }

  useEffect(() => {
    if (!visible) {
      if (prevFocusedRef.current) {
        prevFocusedRef.current.focus();
        prevFocusedRef.current = null;
      }
      return;
    }
    if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
      prevFocusedRef.current = document.activeElement;
    }
    skipBtnRef.current?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") dismiss();
    };
    window.addEventListener("keydown", onKey);
    const timer = window.setTimeout(
      () => dismiss(),
      reducedMotion ? 1300 : INTRO_DURATION_MS
    );
    return () => {
      window.removeEventListener("keydown", onKey);
      window.clearTimeout(timer);
    };
  }, [visible, reducedMotion, runKey]);

  if (!visible) return null;

  return (
    <div
      key={runKey}
      role="dialog"
      aria-modal="true"
      aria-label="AgentFirewall intro animation"
      className="fixed inset-0 z-[100] flex items-center justify-center overflow-hidden"
      style={{
        backgroundColor: "#090d14",
        backgroundImage:
          "linear-gradient(to right, rgba(148,163,184,0.07) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.07) 1px, transparent 1px)",
        backgroundSize: "48px 48px",
        opacity: fading ? 0 : 1,
        transform: fading ? "scale(1.04)" : "scale(1)",
        transition: `opacity ${INTRO_FADE_MS}ms cubic-bezier(0.22, 1, 0.36, 1), transform ${INTRO_FADE_MS}ms cubic-bezier(0.22, 1, 0.36, 1)`,
        pointerEvents: fading ? "none" : "auto",
      }}
    >
      {/* Matching dark-mode emerald/cobalt ambient glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(circle at 50% 48%, rgba(163,230,53,0.20) 0%, rgba(96,165,250,0.09) 34%, transparent 66%)",
        }}
      />

      {/* Horizontal lime laser scan line */}
      {!reducedMotion && (
        <div
          aria-hidden="true"
          className="afw-intro-scan pointer-events-none absolute left-0 right-0 h-[2px]"
          style={{
            background:
              "linear-gradient(90deg, transparent 0%, rgba(163,230,53,0.9) 50%, transparent 100%)",
            boxShadow: "0 0 28px 6px rgba(163,230,53,0.35)",
          }}
        />
      )}

      {/* Center logo + expanding sonar rings + razor-sharp typography */}
      <div className="relative z-10 flex flex-col items-center gap-6 px-6 text-center">
        <div className="relative flex items-center justify-center w-52 h-52">
          {!reducedMotion && (
            <>
              <span
                aria-hidden="true"
                className="afw-intro-ring absolute inset-0 rounded-full"
                style={{ border: "1.5px solid rgba(163,230,53,0.55)" }}
              />
              <span
                aria-hidden="true"
                className="afw-intro-ring afw-intro-ring-2 absolute inset-0 rounded-full"
                style={{ border: "1px solid rgba(96,165,250,0.45)" }}
              />
            </>
          )}
          <img
            src="/brand/logo-256.png"
            alt="AgentFirewall"
            width={148}
            height={148}
            className="afw-intro-logo relative object-contain"
            style={{
              filter: "drop-shadow(0 0 34px rgba(163,230,53,0.30))",
            }}
          />
        </div>

        <div className="afw-intro-title space-y-2">
          <div className="font-display font-extrabold text-3xl sm:text-5xl tracking-tight text-white">
            AGENT <span style={{ color: "#a3e635" }}>FIREWALL</span>
          </div>
          <p className="text-[13px] sm:text-[14px] tracking-wide" style={{ color: "#94a3b8" }}>
            Know what influenced your AI. Control what it can do.
          </p>
        </div>

        {/* Crisp animated policy chips */}
        <div className="afw-intro-pills flex items-center gap-2.5 text-[11px] font-mono font-bold tracking-wider">
          <span
            className="px-3 py-1 rounded-full border"
            style={{ color: "#34d399", borderColor: "rgba(52,211,153,0.45)", backgroundColor: "rgba(52,211,153,0.10)" }}
          >
            ALLOW
          </span>
          <span
            className="px-3 py-1 rounded-full border"
            style={{ color: "#fbbf24", borderColor: "rgba(251,191,36,0.45)", backgroundColor: "rgba(251,191,36,0.10)" }}
          >
            ASK
          </span>
          <span
            className="px-3 py-1 rounded-full border"
            style={{ color: "#fb7185", borderColor: "rgba(251,113,133,0.45)", backgroundColor: "rgba(251,113,133,0.10)" }}
          >
            BLOCK
          </span>
        </div>

        {/* Sleek loading progress bar synced to auto-dissolve */}
        <div
          aria-hidden="true"
          className="w-52 h-[2px] rounded-full overflow-hidden mt-1"
          style={{ backgroundColor: "rgba(148,163,184,0.18)" }}
        >
          <div
            className="afw-intro-bar h-full rounded-full"
            style={{ backgroundColor: "#a3e635" }}
          />
        </div>
      </div>

      <button
        ref={skipBtnRef}
        type="button"
        onClick={dismiss}
        className="fixed bottom-6 right-6 z-20 px-3.5 py-1.5 rounded-lg text-[11px] font-semibold tracking-wide cursor-pointer opacity-75 hover:opacity-100 focus:opacity-100 transition-opacity"
        style={{
          backgroundColor: "rgba(16, 22, 34, 0.9)",
          color: "#f1f5f9",
          border: "1px solid rgba(163, 230, 53, 0.45)",
        }}
      >
        Skip intro (Esc)
      </button>
    </div>
  );
}
