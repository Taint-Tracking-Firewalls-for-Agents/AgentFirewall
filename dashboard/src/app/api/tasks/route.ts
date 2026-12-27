import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  getOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

export async function POST(request: Request) {
  const csrf = validateCsrfRequest(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "CSRF validation failed" }, { status: 403 });
  }
  const cookieVal = parseCookieHeader(request.headers.get("cookie"), OPERATOR_COOKIE_NAME);
  const session = getOperatorBffSession(cookieVal);
  if (!session) {
    return NextResponse.json(
      { error: "Operator authentication required to submit governed tasks." },
      { status: 401, headers: { "Cache-Control": "no-store" } }
    );
  }
  const { runtimeToken } = getEngineConfig();
  if (!runtimeToken) {
    return NextResponse.json({ error: "Engine runtime token not configured on BFF" }, { status: 503 });
  }
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return NextResponse.json({ error: "Request body must be a JSON object" }, { status: 400 });
  }
  const raw = body as Record<string, unknown>;
  const safeBody: Record<string, unknown> = {};
  for (const key of ["title", "goal", "session_id", "allowed_tools", "steps", "policy_only", "require_intel_before_exec"]) {
    if (key in raw) safeBody[key] = raw[key];
  }
  const res = await engineFetch("/v1/tasks", { method: "POST", token: runtimeToken, body: safeBody });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Task submission failed" },
    { status: res.status || (res.ok ? 201 : 500), headers: { "Cache-Control": "no-store" } }
  );
}
