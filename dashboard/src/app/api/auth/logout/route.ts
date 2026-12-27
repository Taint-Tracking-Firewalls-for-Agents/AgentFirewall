import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";
import {
  buildClearOperatorCookieHeader,
  destroyOperatorBffSession,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

export async function POST(request: Request) {
  const csrf = validateCsrfRequest(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "CSRF validation failed" }, { status: 403 });
  }

  const cookieVal = parseCookieHeader(request.headers.get("cookie"), OPERATOR_COOKIE_NAME);
  const engineOpToken = destroyOperatorBffSession(cookieVal);

  const { adminToken } = getEngineConfig();
  let revokedOnEngine = true;
  if (engineOpToken && adminToken) {
    const revRes = await engineFetch("/v1/operators/logout", {
      method: "POST",
      token: adminToken,
      body: { operator_token: engineOpToken },
    });
    revokedOnEngine = Boolean(revRes.ok);
  }

  const response = NextResponse.json({
    operator: { authenticated: false, operatorId: null, expiresAtEpoch: null },
    revokedOnEngine,
  });
  response.headers.set("Set-Cookie", buildClearOperatorCookieHeader());
  response.headers.set("Cache-Control", "no-store");
  return response;
}
