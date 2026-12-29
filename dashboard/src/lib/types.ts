export type Verdict = "ALLOW" | "ASK" | "BLOCK";

export type CoverageState =
  | "PROTECTED"
  | "PARTIALLY PROTECTED"
  | "UNPROTECTED"
  | "UNVERIFIED";

export interface EngineHealth {
  status: string;
  principal_id: string;
  role: string;
  policy_version: string;
  policy_sha256: string;
  registered_tools: number;
  audit_integrity: string;
  authoritative_sessions: boolean;
  sessions?: {
    active_sessions?: number;
    total_events?: number;
  };
}

export interface RegisteredTool {
  server_id: string;
  tool_name: string;
  risk_tier: string;
  output_label: string;
  definition_sha256: string;
  tainted_action?: string;
  provenance_override?: boolean;
  default_tainted_verdict?: Verdict | string;
}

export interface AuditEvent {
  seq?: number;
  timestamp?: string;
  event_type?: string;
  tool?: string;
  tool_name?: string;
  verdict?: Verdict | string;
  rule_id?: string;
  reason?: string;
  principal_id?: string;
  session_id?: string;
  server_id?: string;
  taint_roots?: string[];
  tainted_by?: string[];
  outcome?: string;
}

export interface ApprovalRecord {
  nonce: string;
  principal_id: string;
  server_id: string;
  tool_name: string;
  args_sha256: string;
  policy_version: string;
  policy_sha256: string;
  status: "PENDING" | "APPROVED" | "CONSUMED" | "REVOKED" | "EXPIRED" | string;
  expires_at: string;
  approver_id?: string | null;
  consumed_at?: string | null;
}

export interface AgentInventoryItem {
  principal_id: string;
  session_id?: string;
  state?: string;
  task_summary?: string;
  last_tool?: string;
  last_verdict?: Verdict;
  coverage?: CoverageState;
  coverage_reason?: string;
  tool_calls?: number;
  blocked_calls?: number;
  ask_calls?: number;
  last_seen?: string;
}

export interface SecurityFinding {
  finding_id?: string;
  title?: string;
  severity?: string;
  rule_id?: string;
  description?: string;
  principal_id?: string;
  cves?: string[];
  recommended_action?: string;
}

export interface ContainmentRecord {
  action_id: string;
  action_type: string;
  target: string;
  authorized_by: string;
  reason: string;
  expires_at?: string | null;
}

export interface ProvenanceNode {
  node_id: string;
  kind: "user" | "email" | "webpage" | "file" | "tool" | "decision" | string;
  trust_label: "trusted" | "untrusted" | "tainted" | "unknown" | string;
  source_uri: string;
  parent_ids: string[];
  content_sha256?: string;
  declassified_by?: string | null;
  label?: string;
  detail?: string;
}

export interface TaskRecord {
  task_id: string;
  title: string;
  agent_id: string;
  stage: string;
  status: "RUNNING" | "COMPLETED" | "AWAITING_ASK" | "BLOCKED" | "UNVERIFIED";
  latest_action: string;
  latest_verdict?: Verdict;
  outcome?: string;
  updated_at: string;
  provenance_chain: string[];
}

export interface EgressObservation {
  id: string;
  timestamp: string;
  agent_id: string;
  destination: string;
  protocol: string;
  verdict: Verdict;
  reason: string;
}

export interface OperatorSessionInfo {
  authenticated: boolean;
  operatorId: string | null;
  expiresAtEpoch: number | null;
}

export interface IntelStatus {
  offline_mode: boolean;
  kb_stats: {
    total_docs: number;
    tracked_cves: number;
    tracked_pkg_ranges: number;
    backend?: string;
    model_name?: string;
    model_version?: string;
    dim?: number;
    is_neural?: boolean;
    local_only?: boolean;
    indexed_vectors?: number;
    fts5_enabled?: boolean;
    indexing_state?: string;
    migration_required?: boolean;
    corrupted_vectors_dropped?: number;
    fallback_reason?: string | null;
  };
  feeds: Array<{
    feed: string;
    freshness: string;
    last_success_at: string | null;
    last_error: string | null;
    last_ingested: number;
  }>;
}

export interface OverviewPayload {
  source: "live" | "offline" | "preview";
  engineReachable: boolean;
  engineUrlConfigured: boolean;
  adminConfigured: boolean;
  error?: string;
  checkedAt: string;
  health: EngineHealth | null;
  tools: RegisteredTool[];
  auditEvents: AuditEvent[];
  approvals: ApprovalRecord[];
  inventory: AgentInventoryItem[];
  findings: SecurityFinding[];
  containmentHistory: ContainmentRecord[];
  tasks: TaskRecord[];
  provenanceNodes: ProvenanceNode[];
  egress: EgressObservation[];
  intelStatus?: IntelStatus | null;
  coverage: {
    status: CoverageState;
    counts: Record<CoverageState, number>;
    reasons: string[];
  };
  enforcementTotals: {
    allow: number;
    ask: number;
    block: number;
  };
  operator: OperatorSessionInfo;
  capabilityStatus: {
    liveHealth: boolean;
    liveTools: boolean;
    liveAudit: boolean;
    liveApprovals: boolean;
    liveSecops: boolean;
    liveProvenanceApi: boolean;
    liveTaskOrchestration: boolean;
    liveNetworkEgressStream: boolean;
  };
}
