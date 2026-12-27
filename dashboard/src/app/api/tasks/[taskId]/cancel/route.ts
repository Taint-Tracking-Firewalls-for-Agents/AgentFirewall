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
  context: { params: Promise<{ taskId: string }> }
) {
  const csrf = validateCsrfRequest(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "CSRF validation failed" }, { status: 403 });
  }
  const cookieVal = parseCookieHeader(request.headers.get("cookie"), OPERATOR_COOKIE_NAME);
  const session = getOperatorBffSession(cookieVal);
  if (!session) {
    return NextResponse.json(
      { error: "Operator authentication required to cancel tasks." },
      { status: 401, headers: { "Cache-Control": "no-store" } }
    );
  }
  const { runtimeToken } = getEngineConfig();
  if (!runtimeToken) {
    return NextResponse.json({ error: "Engine runtime token not configured on BFF" }, { status: 503 });
  }
  const { taskId } = await context.params;
  if (!taskId || !/^[A-Za-z0-9_-]+$/.test(taskId)) {
    return NextResponse.json({ error: "Invalid taskId" }, { status: 400 });
  }
  const res = await engineFetch(`/v1/tasks/${encodeURIComponent(taskId)}/cancel`, {
    method: "POST",
    token: runtimeToken,
  });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Task cancel failed" },
    { status: res.status || (res.ok ? 200 : 500), headers: { "Cache-Control": "no-store" } }
  );
}
