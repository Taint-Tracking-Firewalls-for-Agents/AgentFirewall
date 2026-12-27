import type {
  ApprovalRecord,
  AuditEvent,
  CoverageState,
  EngineHealth,
  OverviewPayload,
  ProvenanceNode,
  RegisteredTool,
  SecurityFinding,
  ContainmentRecord,
  AgentInventoryItem,
  TaskRecord,
  OperatorSessionInfo,
} from "./types";
import { formatAuditEventLabel, getAuditTaintRoots } from "./format";

const DEFAULT_TIMEOUT_MS = 3500;

export function getEngineConfig(): {
  url: string;
  runtimeToken: string;
  adminToken: string;
} {
  return {
    url: (process.env.AGENTFIREWALL_ENGINE_URL || "http://127.0.0.1:8080").replace(/\/+$/, ""),
    runtimeToken: (process.env.AGENTFIREWALL_TOKEN || "").trim(),
    adminToken: (process.env.AGENTFIREWALL_ADMIN_TOKEN || "").trim(),
  };
}

export function isLocalEngineUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      ["127.0.0.1", "localhost", "[::1]"].includes(parsed.hostname)
    );
  } catch {
    return false;
  }
}

export async function engineFetch<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT";
    token?: string;
    body?: unknown;
    timeoutMs?: number;
  } = {}
): Promise<{ ok: boolean; status: number; data?: T; error?: string }> {
  const { url, runtimeToken } = getEngineConfig();
  const bearer = (options.token ?? runtimeToken).trim();
  if (!bearer) {
    return { ok: false, status: 401, error: "Engine bearer token not configured on BFF server" };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  try {
    const resp = await fetch(`${url}${path}`, {
      method: options.method ?? "GET",
      headers: {
        Authorization: `Bearer ${bearer}`,
        "Content-Type": "application/json",
      },
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
      cache: "no-store",
    });
    const text = await resp.text();
    let json: unknown = undefined;
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      return { ok: false, status: resp.status, error: "Engine returned invalid JSON" };
    }
    if (!resp.ok) {
      const msg =
        typeof json === "object" && json !== null && "error" in json
          ? String((json as { error: unknown }).error)
          : `Engine HTTP ${resp.status}`;
      return { ok: false, status: resp.status, error: msg };
    }
    return { ok: true, status: resp.status, data: json as T };
  } catch (err) {
    const name = err instanceof Error ? err.name : "FetchError";
    return {
      ok: false,
      status: 503,
      error: name === "AbortError" ? "Engine request timed out" : "Security Engine unreachable",
    };
  } finally {
    clearTimeout(timer);
  }
}

export function deriveEnforcementTotals(events: AuditEvent[]): {
  allow: number;
  ask: number;
  block: number;
} {
  let allow = 0;
  let ask = 0;
  let block = 0;
  for (const ev of events) {
    const v = String(ev.verdict || "").toUpperCase();
    if (v === "ALLOW") allow += 1;
    else if (v === "ASK") ask += 1;
    else if (v === "BLOCK") block += 1;
  }
  return { allow, ask, block };
}

export function deriveCoverage(params: {
  engineReachable: boolean;
  health: EngineHealth | null;
  tools: RegisteredTool[];
  inventory: AgentInventoryItem[];
}): OverviewPayload["coverage"] {
  const counts: Record<CoverageState, number> = {
    PROTECTED: 0,
    "PARTIALLY PROTECTED": 0,
    UNPROTECTED: 0,
    UNVERIFIED: 0,
  };
  const reasons: string[] = [];

  if (!params.engineReachable || !params.health) {
    counts.UNVERIFIED = Math.max(1, params.tools.length);
    reasons.push("Security Engine is unreachable or unauthenticated; coverage cannot be verified.");
    return { status: "UNVERIFIED", counts, reasons };
  }

  const hmacOn = params.health.audit_integrity === "hmac-sha256";
  const authSessions = Boolean(params.health.authoritative_sessions);

  if (!hmacOn) {
    reasons.push("Audit log is not configured with HMAC-SHA256 integrity key.");
  }
  if (!authSessions) {
    reasons.push("Authoritative server-side sessions are disabled.");
  }
  if (params.tools.length === 0) {
    counts.UNVERIFIED = 1;
    reasons.push("Zero MCP tools are registered in the authoritative registry.");
    return { status: "UNVERIFIED", counts, reasons };
  }

  if (hmacOn && authSessions) {
    counts.PROTECTED = params.tools.length;
    reasons.push(
      "Registered tools are gated by authoritative sessions and HMAC-SHA256 audit logging."
    );
    return { status: "PROTECTED", counts, reasons };
  }

  counts["PARTIALLY PROTECTED"] = params.tools.length;
  return { status: "PARTIALLY PROTECTED", counts, reasons };
}

export async function fetchLiveOverview(
  operator: OperatorSessionInfo
): Promise<OverviewPayload> {
  const cfg = getEngineConfig();
  const checkedAt = new Date().toISOString();
  const engineUrlConfigured = Boolean(cfg.url && (cfg.runtimeToken || cfg.adminToken));
  const adminConfigured = Boolean(cfg.adminToken);

  const emptyBase = {
    engineUrlConfigured,
    adminConfigured,
    checkedAt,
    operator,
    capabilityStatus: {
      liveHealth: false,
      liveTools: false,
      liveAudit: false,
      liveApprovals: false,
      liveSecops: false,
      liveProvenanceApi: true,
      liveTaskOrchestration: false,
      liveNetworkEgressStream: false,
    },
  };

  if (!cfg.runtimeToken && !cfg.adminToken) {
    return {
      ...emptyBase,
      source: "offline",
      engineReachable: false,
      error: "Set AGENTFIREWALL_TOKEN (and optionally AGENTFIREWALL_ADMIN_TOKEN) in dashboard/.env.local.",
      health: null,
      tools: [],
      auditEvents: [],
      approvals: [],
      inventory: [],
      findings: [],
      containmentHistory: [],
      tasks: [],
      provenanceNodes: [],
      egress: [],
      coverage: {
        status: "UNVERIFIED",
        counts: { PROTECTED: 0, "PARTIALLY PROTECTED": 0, UNPROTECTED: 0, UNVERIFIED: 1 },
        reasons: ["BFF server credentials are not configured; engine cannot be queried."],
      },
      enforcementTotals: { allow: 0, ask: 0, block: 0 },
    };
  }

  const healthToken = cfg.adminToken || cfg.runtimeToken;
  const healthRes = await engineFetch<EngineHealth>("/health", { token: healthToken });
  if (!healthRes.ok || !healthRes.data) {
    return {
      ...emptyBase,
      source: "offline",
      engineReachable: false,
      error: healthRes.error || "Security Engine unavailable",
      health: null,
      tools: [],
      auditEvents: [],
      approvals: [],
      inventory: [],
      findings: [],
      containmentHistory: [],
      tasks: [],
      provenanceNodes: [],
      egress: [],
      coverage: {
        status: "UNPROTECTED",
        counts: { PROTECTED: 0, "PARTIALLY PROTECTED": 0, UNPROTECTED: 1, UNVERIFIED: 0 },
        reasons: [healthRes.error || "Security Engine unreachable; protected routes fail closed."],
      },
      enforcementTotals: { allow: 0, ask: 0, block: 0 },
    };
  }

  const toolsRes = await engineFetch<{ tools: RegisteredTool[] }>("/v1/tools", {
    token: healthToken,
  });
  const tools = toolsRes.ok && Array.isArray(toolsRes.data?.tools) ? toolsRes.data!.tools : [];

  let auditEvents: AuditEvent[] = [];
  let liveAudit = false;
  let approvals: ApprovalRecord[] = [];
  let liveApprovals = false;
  let inventory: AgentInventoryItem[] = [];
  let findings: SecurityFinding[] = [];
  let containmentHistory: ContainmentRecord[] = [];
  let liveSecops = false;

  let tasksFromApi: TaskRecord[] | null = null;
  let egressEvents: OverviewPayload["egress"] = [];
  let liveEgress = false;
  let liveTasks = false;

  const [tasksRes, intelRes] = await Promise.all([
    engineFetch<{ tasks?: TaskRecord[] }>("/v1/tasks", { token: healthToken }),
    engineFetch<OverviewPayload["intelStatus"]>("/v1/intel/status", { token: healthToken }),
  ]);
  if (tasksRes.ok && Array.isArray(tasksRes.data?.tasks)) {
    tasksFromApi = tasksRes.data!.tasks;
    liveTasks = true;
  }
  const intelStatus = intelRes.ok ? (intelRes.data ?? null) : null;

  if (cfg.adminToken) {
    const [auditRes, appRes, secopsRes, egressRes] = await Promise.all([
      engineFetch<{ events?: AuditEvent[] }>("/v1/audit?limit=100", { token: cfg.adminToken }),
      engineFetch<{ approvals?: ApprovalRecord[] }>("/v1/approvals", { token: cfg.adminToken }),
      engineFetch<{
        inventory?: AgentInventoryItem[];
        findings?: SecurityFinding[];
        containment_history?: ContainmentRecord[];
      }>("/v1/secops", { token: cfg.adminToken }),
      engineFetch<{ events?: OverviewPayload["egress"] }>("/v1/egress?limit=100", { token: cfg.adminToken }),
    ]);

    if (auditRes.ok && Array.isArray(auditRes.data?.events)) {
      auditEvents = auditRes.data!.events;
      liveAudit = true;
    }
    if (appRes.ok && Array.isArray(appRes.data?.approvals)) {
      approvals = appRes.data!.approvals;
      liveApprovals = true;
    }
    if (secopsRes.ok && secopsRes.data) {
      inventory = Array.isArray(secopsRes.data.inventory) ? secopsRes.data.inventory : [];
      findings = Array.isArray(secopsRes.data.findings) ? secopsRes.data.findings : [];
      containmentHistory = Array.isArray(secopsRes.data.containment_history)
        ? secopsRes.data.containment_history
        : [];
      liveSecops = true;
    }
    if (egressRes.ok && Array.isArray(egressRes.data?.events)) {
      egressEvents = egressRes.data!.events;
      liveEgress = true;
    }
  }

  // Prefer live managed tasks from GET /v1/tasks; fallback strictly to observed audit rows.
  const tasks: TaskRecord[] =
    tasksFromApi && tasksFromApi.length > 0
      ? tasksFromApi
      : auditEvents.slice(-8).reverse().map((ev, idx) => {
    const verdict = String(ev.verdict || "").toUpperCase();
    const status: TaskRecord["status"] =
      verdict === "BLOCK" ? "BLOCKED" : verdict === "ASK" ? "AWAITING_ASK" : "COMPLETED";
    return {
      task_id: `ev-${ev.seq ?? idx}`,
      title: `${formatAuditEventLabel(ev)}${ev.event_type ? ` (${ev.event_type})` : ""}`,
      agent_id: ev.principal_id || "runtime-default",
      stage: ev.rule_id || "evaluated",
      status,
      latest_action: ev.reason || "Evaluated by Security Engine",
      latest_verdict: (["ALLOW", "ASK", "BLOCK"].includes(verdict) ? verdict : undefined) as
        | "ALLOW"
        | "ASK"
        | "BLOCK"
        | undefined,
      outcome: ev.outcome,
      updated_at: ev.timestamp || checkedAt,
      provenance_chain: getAuditTaintRoots(ev),
    };
  });

  const provenanceNodes: ProvenanceNode[] = [];

  return {
    source: "live",
    engineReachable: true,
    engineUrlConfigured,
    adminConfigured,
    checkedAt,
    health: healthRes.data,
    tools,
    auditEvents,
    approvals,
    inventory,
    findings,
    containmentHistory,
    tasks,
    provenanceNodes,
    egress: egressEvents,
    intelStatus,
    coverage: deriveCoverage({
      engineReachable: true,
      health: healthRes.data,
      tools,
      inventory,
    }),
    enforcementTotals: deriveEnforcementTotals(auditEvents),
    operator,
    capabilityStatus: {
      liveHealth: true,
      liveTools: toolsRes.ok,
      liveAudit,
      liveApprovals,
      liveSecops,
      liveProvenanceApi: true,
      liveTaskOrchestration: liveTasks,
      liveNetworkEgressStream: liveEgress,
    },
  };
}
