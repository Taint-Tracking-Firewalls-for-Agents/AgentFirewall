import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  getOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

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
  const url = new URL(request.url);
  const includeInactive = url.searchParams.get("include_inactive") === "true" ? "true" : "false";
  const res = await engineFetch(`/v1/device-privacy/status?include_inactive=${includeInactive}`, {
    method: "GET",
    token,
  });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Failed to fetch device privacy status" },
    {
      status: res.status || (res.ok ? 200 : 502),
      headers: { "Cache-Control": "no-store" },
    }
  );
}

export async function POST(request: Request) {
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
      { error: "Operator authentication required to create a scoped device privacy grant." },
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

  const payload = {
    principal_id: String(body.principal_id || "").trim(),
    session_id: String(body.session_id || "").trim(),
    capability: String(body.capability || "").trim().toLowerCase(),
    purpose: String(body.purpose || "").trim(),
    resource: String(body.resource || "*").trim() || "*",
    ttl_seconds: Math.min(3600, Math.max(15, Number(body.ttl_seconds || 60))),
    max_uses: Math.min(20, Math.max(1, Number(body.max_uses || 1))),
    operator_token: session.engineOperatorToken,
  };

  if (!payload.principal_id || !payload.session_id || !payload.capability || !payload.purpose) {
    return NextResponse.json(
      { error: "principal_id, session_id, capability, and purpose are required." },
      { status: 400 }
    );
  }

  const res = await engineFetch("/v1/device-privacy/grants", {
    method: "POST",
    token: adminToken,
    body: payload,
  });

  return NextResponse.json(
    res.data ?? { error: res.error || "Failed to create device privacy grant" },
    { status: res.status || (res.ok ? 200 : 502) }
  );
}
