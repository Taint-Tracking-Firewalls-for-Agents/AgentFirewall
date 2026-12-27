import { NextResponse } from "next/server";
import { engineFetch, getEngineConfig } from "@/lib/engine";

export const dynamic = "force-dynamic";

export async function GET(
  _request: Request,
  context: { params: Promise<{ sessionId: string }> }
) {
  const { adminToken } = getEngineConfig();
  if (!adminToken) {
    return NextResponse.json(
      { error: "Admin token not configured on BFF for provenance queries" },
      { status: 503 }
    );
  }

  const { sessionId } = await context.params;
  if (!sessionId || !/^[A-Za-z0-9._:-]+$/.test(sessionId)) {
    return NextResponse.json({ error: "Invalid session_id" }, { status: 400 });
  }

  const res = await engineFetch(`/v1/provenance/${encodeURIComponent(sessionId)}`, {
    token: adminToken,
  });
  return NextResponse.json(
    res.ok ? res.data : { error: res.error || "Provenance lookup failed" },
    { status: res.status || (res.ok ? 200 : 500) }
  );
}
