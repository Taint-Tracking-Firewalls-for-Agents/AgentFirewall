import { NextResponse } from "next/server";
import { engineFetch, getEngineConfig } from "@/lib/engine";

export const dynamic = "force-dynamic";

export async function GET() {
  const { adminToken } = getEngineConfig();
  if (!adminToken) {
    return NextResponse.json(
      { error: "Admin token not configured on BFF" },
      { status: 503 }
    );
  }
  const [agbom, compliance] = await Promise.all([
    engineFetch("/v1/agbom", { token: adminToken }),
    engineFetch("/v1/compliance", { token: adminToken }),
  ]);
  return NextResponse.json(
    {
      agbom: agbom.ok ? agbom.data : null,
      compliance: compliance.ok ? compliance.data : null,
      errors: [
        ...(!agbom.ok ? [`agbom: ${agbom.error}`] : []),
        ...(!compliance.ok ? [`compliance: ${compliance.error}`] : []),
      ],
    },
    { headers: { "Cache-Control": "no-store" } }
  );
}
