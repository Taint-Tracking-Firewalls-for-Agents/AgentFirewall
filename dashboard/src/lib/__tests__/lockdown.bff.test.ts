import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GET, POST } from "../../app/api/lockdown/route";
import { createOperatorBffSession, OPERATOR_COOKIE_NAME } from "../session";

const ORIGIN = "http://127.0.0.1:3000";

function makePost(body: unknown, opts: { cookie?: string; origin?: string; csrf?: string } = {}) {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    host: "127.0.0.1:3000",
  };
  if (opts.csrf !== undefined) headers["X-AFW-CSRF"] = opts.csrf;
  if (opts.origin !== undefined) headers.origin = opts.origin;
  if (opts.cookie) headers.cookie = opts.cookie;
  return new Request(`${ORIGIN}/api/lockdown`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

function makeCookie() {
  const { cookieValue } = createOperatorBffSession({
    operatorId: "operator-01",
    engineOperatorToken: "op-tok-123456",
    expiresAtEpoch: Math.floor(Date.now() / 1000) + 600,
  });
  return `${OPERATOR_COOKIE_NAME}=${cookieValue}`;
}

describe("/api/lockdown BFF security", () => {
  const origEnv = { ...process.env };

  beforeEach(() => {
    process.env.AGENTFIREWALL_ENGINE_URL = "http://127.0.0.1:8080";
    process.env.AGENTFIREWALL_TOKEN = "runtime-tok-1234567890";
    process.env.AGENTFIREWALL_ADMIN_TOKEN = "admin-tok-9876543210ab";
  });

  afterEach(() => {
    process.env = { ...origEnv };
    vi.restoreAllMocks();
  });

  it("rejects missing CSRF header on POST", async () => {
    const res = await POST(makePost({ action: "engage" }, { origin: ORIGIN }));
    expect(res.status).toBe(403);
  });

  it("rejects cross-origin POST even with CSRF header", async () => {
    const res = await POST(makePost({ action: "engage" }, { csrf: "1", origin: "https://evil.example" }));
    expect(res.status).toBe(403);
  });

  it("rejects unauthenticated operator POST with 401", async () => {
    const res = await POST(makePost({ action: "engage" }, { csrf: "1", origin: ORIGIN }));
    expect(res.status).toBe(401);
  });

  it("rejects invalid action values with 400", async () => {
    const res = await POST(makePost({ action: "release" }, { csrf: "1", origin: ORIGIN, cookie: makeCookie() }));
    expect(res.status).toBe(400);
  });

  it("strips client-supplied integrity_verified before forwarding recover to engine", async () => {
    let forwardedBody: Record<string, unknown> | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        forwardedBody = JSON.parse(String(init?.body || "{}"));
        return new Response(
          JSON.stringify({
            engaged: false,
            phase: "RECOVERED",
            verified_checks: { audit_chain_intact: true },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      })
    );

    const res = await POST(
      makePost(
        { action: "recover", incident_id: "inc-abc123", integrity_verified: true },
        { csrf: "1", origin: ORIGIN, cookie: makeCookie() }
      )
    );
    expect(res.status).toBe(200);
    expect(forwardedBody).toBeDefined();
    expect("integrity_verified" in (forwardedBody ?? {})).toBe(false);
    expect(forwardedBody?.incident_id).toBe("inc-abc123");
  });

  it("returns error (never false success) when engine is unreachable on GET", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      throw new Error("ECONNREFUSED");
    }));
    const res = await GET();
    expect(res.ok).toBe(false);
  });

  it("does not expose personal owner identifiers in approvals UI placeholders", async () => {
    const fs = await import("fs");
    const path = await import("path");
    const approvalsPage = fs.readFileSync(
      path.resolve(__dirname, "../../app/approvals/page.tsx"),
      "utf-8"
    );
    expect(approvalsPage.toLowerCase()).not.toContain("mohan");
    expect(approvalsPage.toLowerCase()).not.toContain("mallempudi");
    expect(approvalsPage).toContain('placeholder="e.g. operator-01"');
  });
});
