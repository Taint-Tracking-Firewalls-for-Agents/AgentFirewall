import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  getOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

export async function POST(
  request: Request,
  context: { params: Promise<{ grantId: string }> }
) {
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
      { error: "Operator authentication required to revoke a device privacy grant." },
      { status: 401 }
    );
  }

  const { grantId } = await context.params;
  if (!grantId || grantId.length > 128) {
    return NextResponse.json({ error: "Invalid grantId" }, { status: 400 });
  }

  const res = await engineFetch(
    `/v1/device-privacy/grants/${encodeURIComponent(grantId)}/revoke`,
    {
      method: "POST",
      token: adminToken,
      body: { operator_token: session.engineOperatorToken },
    }
  );

  return NextResponse.json(
    res.data ?? { error: res.error || "Failed to revoke device privacy grant" },
    { status: res.status || (res.ok ? 200 : 502) }
  );
}
