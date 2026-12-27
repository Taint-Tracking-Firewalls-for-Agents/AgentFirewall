import { describe, expect, it } from "vitest";
import fs from "fs";
import path from "path";
import { validateCsrfRequest } from "../csrf";
import {
  createOperatorBffSession,
  destroyOperatorBffSession,
  getOperatorBffSession,
  parseCookieHeader,
  verifySignedCookie,
} from "../session";
import { deriveCoverage, deriveEnforcementTotals } from "../engine";
import { buildPreviewOverview } from "../fixtures";

describe("BFF CSRF protection", () => {
  it("allows safe GET requests without CSRF header", () => {
    const req = new Request("http://127.0.0.1:3000/api/overview", { method: "GET" });
    expect(validateCsrfRequest(req).ok).toBe(true);
  });

  it("rejects POST missing X-AFW-CSRF header", () => {
    const req = new Request("http://127.0.0.1:3000/api/auth/login", { method: "POST" });
    expect(validateCsrfRequest(req).ok).toBe(false);
  });

  it("rejects cross-origin POST even with X-AFW-CSRF", () => {
    const req = new Request("http://127.0.0.1:3000/api/auth/login", {
      method: "POST",
      headers: {
        "X-AFW-CSRF": "1",
        Origin: "https://attacker.example",
      },
    });
    expect(validateCsrfRequest(req).ok).toBe(false);
  });

  it("rejects cross-site Sec-Fetch-Site", () => {
    const req = new Request("http://127.0.0.1:3000/api/auth/login", {
      method: "POST",
      headers: {
        "X-AFW-CSRF": "1",
        "Sec-Fetch-Site": "cross-site",
      },
    });
    expect(validateCsrfRequest(req).ok).toBe(false);
  });

  it("accepts same-origin local POST with X-AFW-CSRF", () => {
    const req = new Request("http://127.0.0.1:3000/api/auth/login", {
      method: "POST",
      headers: {
        "X-AFW-CSRF": "1",
        Origin: "http://127.0.0.1:3000",
        "Sec-Fetch-Site": "same-origin",
      },
    });
    expect(validateCsrfRequest(req).ok).toBe(true);
  });

  it("rejects DNS-rebinding Host header and protocol downgrade Origin", () => {
    const rebind = new Request("http://evil-rebind.example:3000/api/overview", { method: "GET" });
    expect(validateCsrfRequest(rebind).ok).toBe(false);

    const protoMismatch = new Request("https://127.0.0.1:3000/api/auth/login", {
      method: "POST",
      headers: {
        "X-AFW-CSRF": "1",
        Origin: "http://127.0.0.1:3000",
        "Sec-Fetch-Site": "same-origin",
      },
    });
    expect(validateCsrfRequest(protoMismatch).ok).toBe(false);
  });
});

describe("Operator BFF signed session cookies", () => {
  it("creates, verifies, rejects tampering, expires, and destroys sessions", () => {
    const futureExp = Math.floor(Date.now() / 1000) + 300;
    const { cookieValue } = createOperatorBffSession({
      operatorId: "alice",
      engineOperatorToken: "secret-engine-op-token",
      expiresAtEpoch: futureExp,
    });

    expect(verifySignedCookie(cookieValue)).toBeTruthy();
    expect(verifySignedCookie(`${cookieValue}x`)).toBeNull();
    expect(getOperatorBffSession(cookieValue)?.operatorId).toBe("alice");

    const destroyed = destroyOperatorBffSession(cookieValue);
    expect(destroyed).toBe("secret-engine-op-token");
    expect(getOperatorBffSession(cookieValue)).toBeNull();

    const expired = createOperatorBffSession({
      operatorId: "bob",
      engineOperatorToken: "expired-token",
      expiresAtEpoch: Math.floor(Date.now() / 1000) - 10,
    });
    expect(getOperatorBffSession(expired.cookieValue)).toBeNull();
    expect(parseCookieHeader("afw_operator_sid=%E0%A4%A", "afw_operator_sid")).toBeNull();
  });
});

describe("Honest coverage & enforcement derivation", () => {
  it("never reports PROTECTED when engine is unreachable or tools empty", () => {
    const offline = deriveCoverage({
      engineReachable: false,
      health: null,
      tools: [],
      inventory: [],
    });
    expect(offline.status).toBe("UNVERIFIED");

    const noTools = deriveCoverage({
      engineReachable: true,
      health: {
        status: "ok",
        principal_id: "admin",
        role: "admin",
        policy_version: "v1",
        policy_sha256: "abc",
        registered_tools: 0,
        audit_integrity: "hmac-sha256",
        authoritative_sessions: true,
      },
      tools: [],
      inventory: [],
    });
    expect(noTools.status).toBe("UNVERIFIED");

    const noHmac = deriveCoverage({
      engineReachable: true,
      health: {
        status: "ok",
        principal_id: "admin",
        role: "admin",
        policy_version: "v1",
        policy_sha256: "abc",
        registered_tools: 1,
        audit_integrity: "hash-only",
        authoritative_sessions: true,
      },
      tools: [{ server_id: "s", tool_name: "t", risk_tier: "read_only", output_label: "trusted", definition_sha256: "1" }],
      inventory: [],
    });
    expect(noHmac.status).toBe("PARTIALLY PROTECTED");
  });

  it("counts ALLOW / ASK / BLOCK verdicts accurately", () => {
    const totals = deriveEnforcementTotals([
      { verdict: "ALLOW" },
      { verdict: "ALLOW" },
      { verdict: "ASK" },
      { verdict: "BLOCK" },
    ]);
    expect(totals).toEqual({ allow: 2, ask: 1, block: 1 });
  });

  it("marks preview fixtures honestly as preview (never live)", () => {
    const preview = buildPreviewOverview({ authenticated: false, operatorId: null, expiresAtEpoch: null });
    expect(preview.source).toBe("preview");
    expect(preview.engineReachable).toBe(false);
  });
});

describe("Secret exposure hygiene", () => {
  it("contains zero NEXT_PUBLIC_ secret references in dashboard/src", () => {
    const srcRoot = path.resolve(process.cwd(), "src");
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(ts|tsx|css|mjs)$/.test(entry.name) && !full.includes("__tests__")) {
          const text = fs.readFileSync(full, "utf8");
          if (text.includes("NEXT_PUBLIC_")) hits.push(full);
        }
      }
    };
    walk(srcRoot);
    expect(hits).toEqual([]);
  });
});
