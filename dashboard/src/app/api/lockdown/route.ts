import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  getOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

const ALLOWED_ACTIONS = new Set(["engage", "recover"]);
const ALLOWED_PHASES = new Set(["SUSPECTED", "CONFIRMED", "LOCKDOWN"]);

export async function GET() {
  const { adminToken, runtimeToken } = getEngineConfig();
  const token = adminToken || runtimeToken;
  if (!token) {
    return NextResponse.json({ error: "Engine token not configured on BFF" }, { status: 503 });
  }
  const res = await engineFetch("/v1/lockdown", { method: "GET", token });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Failed to fetch lockdown status" },
    { status: res.status || (res.ok ? 200 : 502) }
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
      { error: "Operator authentication required for lockdown and recovery actions." },
      { status: 401 }
    );
  }

  let body: Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const action = String(body.action || "").trim().toLowerCase();
  if (!ALLOWED_ACTIONS.has(action)) {
    return NextResponse.json({ error: "Action must be 'engage' or 'recover'." }, { status: 400 });
  }

  const reason = String(body.reason || (action === "engage" ? "operator_lockdown" : "operator_recovery"))
    .trim()
    .slice(0, 200);

  // Never forward any client-supplied integrity_verified Boolean.
  const payload: Record<string, unknown> = { action, reason };
  if (action === "engage") {
    const phase = String(body.phase || "LOCKDOWN").trim().toUpperCase();
    payload.phase = ALLOWED_PHASES.has(phase) ? phase : "LOCKDOWN";
  } else if (typeof body.incident_id === "string" && body.incident_id.trim()) {
    payload.incident_id = body.incident_id.trim();
  }

  const res = await engineFetch("/v1/lockdown", {
    method: "POST",
    token: adminToken,
    body: payload,
  });

  return NextResponse.json(
    res.data ?? { error: res.error || "Lockdown request failed" },
    { status: res.status || (res.ok ? 200 : 502) }
  );
}
