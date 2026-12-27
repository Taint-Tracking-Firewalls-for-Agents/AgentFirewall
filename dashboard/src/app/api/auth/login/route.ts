import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  buildOperatorCookieHeader,
  createOperatorBffSession,
} from "@/lib/session";

export async function POST(request: Request) {
  const csrf = validateCsrfRequest(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "CSRF validation failed" }, { status: 403 });
  }

  const { adminToken } = getEngineConfig();
  if (!adminToken) {
    return NextResponse.json(
      { error: "AGENTFIREWALL_ADMIN_TOKEN is not configured on the BFF server." },
      { status: 503 }
    );
  }

  let operatorId = "";
  let ttlSeconds = 900;
  try {
    const body = await request.json();
    operatorId = typeof body?.operator_id === "string" ? body.operator_id.trim() : "";
    if (typeof body?.ttl_seconds === "number" && Number.isFinite(body.ttl_seconds)) {
      ttlSeconds = Math.max(60, Math.min(3600, Math.floor(body.ttl_seconds)));
    }
  } catch {
    return NextResponse.json({ error: "Invalid JSON request body" }, { status: 400 });
  }

  const normalizedOp = operatorId.replace(/[\u200b-\u200f\u2060\ufeff]/g, "").trim();
  if (
    !normalizedOp ||
    normalizedOp.length > 64 ||
    !/^[A-Za-z0-9._@-]+$/.test(normalizedOp) ||
    new Set(["admin", "root", "system", "owner", "superuser"]).has(normalizedOp.toLowerCase())
  ) {
    return NextResponse.json(
      { error: "Provide an individual operator_id (reserved names like 'admin', 'root', 'system' are rejected)." },
      { status: 400 }
    );
  }
  operatorId = normalizedOp;

  const res = await engineFetch<{
    operator_token: string;
    operator_id: string;
    expires_at_epoch: number;
  }>("/v1/operators/login", {
    method: "POST",
    token: adminToken,
    body: { operator_id: operatorId, ttl_seconds: ttlSeconds },
  });

  if (!res.ok || !res.data?.operator_token) {
    return NextResponse.json(
      { error: res.error || "Operator login failed on Security Engine" },
      { status: res.status || 401 }
    );
  }

  const { cookieValue, info } = createOperatorBffSession({
    operatorId: res.data.operator_id,
    engineOperatorToken: res.data.operator_token,
    expiresAtEpoch: res.data.expires_at_epoch,
  });

  const maxAge = Math.max(0, Math.floor(res.data.expires_at_epoch - Date.now() / 1000));
  const response = NextResponse.json({ operator: info }, { status: 201 });
  response.headers.set("Set-Cookie", buildOperatorCookieHeader(cookieValue, maxAge));
  response.headers.set("Cache-Control", "no-store");
  return response;
}
