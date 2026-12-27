import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  getOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

const ALLOWED_ACTIONS = new Set([
  "suspend_session",
  "release_session",
  "restrict_tool",
  "revoke_credential",
]);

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
      { error: "Operator authentication required for containment actions." },
      { status: 401 }
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  if (!rawBody || typeof rawBody !== "object" || Array.isArray(rawBody)) {
    return NextResponse.json({ error: "Request body must be a JSON object" }, { status: 400 });
  }
  const body = rawBody as Record<string, unknown>;

  const actionType = String(body.action_type || "");
  const target = String(body.target || "").trim();
  const reason = String(body.reason || "operator_action").trim().slice(0, 200);
  if (!ALLOWED_ACTIONS.has(actionType) || !target || target.length > 256) {
    return NextResponse.json({ error: "Invalid containment action or target" }, { status: 400 });
  }

  const res = await engineFetch("/v1/containment", {
    method: "POST",
    token: adminToken,
    body: {
      action_type: actionType,
      target,
      reason,
      tool_name: typeof body.tool_name === "string" && body.tool_name.length <= 128 ? body.tool_name : undefined,
      operator_token: session.engineOperatorToken,
      ttl_seconds: 900,
    },
  });

  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Containment request failed" },
    { status: res.status || (res.ok ? 201 : 500), headers: { "Cache-Control": "no-store" } }
  );
}
