import { NextResponse } from "next/server";
import { fetchLiveOverview } from "@/lib/engine";
import { buildPreviewOverview } from "@/lib/fixtures";
import {
  getOperatorInfo,
  OPERATOR_COOKIE_NAME,
  parseCookieHeader,
} from "@/lib/session";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const url = new URL(request.url);
  const mode = url.searchParams.get("mode");
  const cookieVal = parseCookieHeader(request.headers.get("cookie"), OPERATOR_COOKIE_NAME);
  const operator = getOperatorInfo(cookieVal);

  if (mode === "preview") {
    return NextResponse.json(buildPreviewOverview(operator), {
      headers: { "Cache-Control": "no-store" },
    });
  }

  const payload = await fetchLiveOverview(operator);
  return NextResponse.json(payload, {
    headers: { "Cache-Control": "no-store" },
  });
}
