import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  getOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

const ALLOWED_MODES = new Set(["assistive", "supervised", "bounded"]);

export async function GET(request: Request) {
  const csrf = validateCsrfRequest(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "Invalid request origin" }, { status: 403 });
  }
  const { adminToken, runtimeToken } = getEngineConfig();
  const token = adminToken || runtimeToken;
  if (!token) {
    return NextResponse.json({ error: "Engine token not configured on BFF" }, { status: 503 });
  }
  const res = await engineFetch("/v1/automation-boundaries", { method: "GET", token });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Failed to fetch automation boundaries" },
    {
      status: res.status || (res.ok ? 200 : 502),
      headers: { "Cache-Control": "no-store" },
    }
  );
}

export async function PUT(request: Request) {
  const csrf = validateCsrfRequest(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "CSRF validation failed" }, { status: 403 });
  }

  const { adminToken } = getEngineConfig();
  if (!adminToken) {
    return NextResponse.json({ error: "Admin token not configured on BFF" }, { status: 503 });
  }

  const cookieVal = parseCookieHeader(request.headers.get("cookie"), OPERATOR_COOKIE_NAME);
  const session = getOperatorBffSession(cookieVal);
  if (!session) {
    return NextResponse.json(
      { error: "Operator authentication required to change automation boundaries." },
      { status: 401 }
    );
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return NextResponse.json({ error: "Request body must be a JSON object" }, { status: 400 });
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const mode = String(body.mode || "").trim().toLowerCase();
  if (!ALLOWED_MODES.has(mode)) {
    return NextResponse.json(
      { error: "mode must be 'assistive', 'supervised', or 'bounded'." },
      { status: 400 }
    );
  }

  const payload: Record<string, unknown> = {
    mode,
    operator_token: session.engineOperatorToken,
  };
  if (typeof body.max_duration_seconds === "number") {
    payload.max_duration_seconds = body.max_duration_seconds;
  }
  if (typeof body.max_scope_steps === "number") {
    payload.max_scope_steps = body.max_scope_steps;
  }
  if (typeof body.with_expiry === "boolean") {
    payload.with_expiry = body.with_expiry;
  }

  const res = await engineFetch("/v1/automation-boundaries", {
    method: "PUT",
    token: adminToken,
    body: payload,
  });

  return NextResponse.json(
    res.data ?? { error: res.error || "Failed to update automation boundaries" },
    { status: res.status || (res.ok ? 200 : 502) }
  );
}
