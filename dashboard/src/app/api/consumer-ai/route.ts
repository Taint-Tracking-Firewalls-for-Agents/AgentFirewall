import { NextResponse } from "next/server";
import { validateCsrfRequest } from "@/lib/csrf";
import { engineFetch, getEngineConfig } from "@/lib/engine";

export const dynamic = "force-dynamic";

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
  const limitRaw = Number(url.searchParams.get("limit") || 25);
  const limit = Number.isFinite(limitRaw) ? Math.min(100, Math.max(1, Math.floor(limitRaw))) : 25;
  const res = await engineFetch(`/v1/consumer-ai/status?limit=${limit}`, {
    method: "GET",
    token,
  });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Failed to fetch consumer AI protection status" },
    {
      status: res.status || (res.ok ? 200 : 502),
      headers: { "Cache-Control": "no-store" },
    }
  );
}
