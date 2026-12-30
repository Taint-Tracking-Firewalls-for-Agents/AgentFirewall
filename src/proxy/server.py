"""Standalone authenticated ASGI Security Engine with authoritative server-side taint state."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any

from pydantic import BaseModel, Field, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from agent.config import is_placeholder_secret
from firewall.approvals import ApprovalError, BoundApprovalStore
from firewall.audit import AuditLog, scrub_secret_text
from firewall.automation_boundaries import (
    AutomationBoundaryConfig,
    AutomationBoundaryStore,
    AutomationMode,
    ENFORCEMENT_BOUNDARY_MATRIX,
    describe_all_presets,
    explain_decision,
    preset_for_mode,
)
from firewall.consumer_ai import ConsumerAIEventIn, ConsumerAIRegistry
from firewall.copilot import SecurityAnalystCopilot
from firewall.data_gov import check_declassification_allowed, classify_sensitive_data
from firewall.detection import BehaviorDetector, ContainmentController
from firewall.device_privacy import (
    BLOCK_DEFAULT_CAPABILITIES,
    DEFAULT_CAPABILITY_VERDICTS,
    DeviceCapability,
)
from firewall.evaluator import PolicyEvaluator
from proxy.isolation import host_isolation_capabilities
from proxy.os_device_isolation import OS_DEVICE_ENFORCEMENT_MATRIX, probe_os_device_isolation
from firewall.host_control import evaluate_host_control_plane
from firewall.governance import (
    build_compliance_report,
    export_otlp_json,
    export_stix_bundle,
    generate_agbom,
)
from firewall.identity import AgentCapabilityStore
from firewall.incidents import IncidentManager, correlate_incidents_from_events
from firewall.intel import AdvisoryKnowledgeIndex, correlate_finding_with_intel
from firewall.intel_kb import (
    FeedRefreshController,
    PersistentKnowledgeBase,
    correlate_incident_with_rag,
)
from firewall.intel_pipeline import EventDrivenIntelPipeline
from firewall.labels import Decision, Label, TaintedContext, ToolCall, Verdict
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from firewall.self_protect import CredentialRevocationList, LockdownController
from firewall.tasks import GovernedTaskOrchestrator, PlannedStep, plan_from_goal, strip_reserved_args
from firewall.threat_monitor import NetworkEgressMonitor
from firewall.tool_guard import (
    ExecutionBudgetGuard,
    assess_mcp_server_risk,
    detect_tool_definition_drift,
    inspect_tool_output,
)
from firewall.workspace_scope import WorkspaceGrantStore


class ContextSegmentIn(BaseModel):
    text: str = ""
    label: str = "untrusted"
    source: str = "external"


class ToolRegistrationIn(BaseModel):
    server_id: str
    tool_name: str
    input_schema: dict[str, Any]
    risk_tier: str
    permitted_scopes: list[str] = Field(default_factory=list)
    sensitive_args: list[str] = Field(default_factory=list)
    output_label: str = "untrusted"
    provenance_override: bool = True


class SessionCreateIn(BaseModel):
    parent_session_id: str | None = None


class SessionInputIn(BaseModel):
    text: str = ""
    source: str = "external"


class EvaluateRequestIn(BaseModel):
    server_id: str
    tool_name: str
    call_id: str = "call_1"
    args: dict[str, Any] = Field(default_factory=dict)
    requested_scope: str | None = None
    stage: int = 2
    session_id: str | None = None
    task_id: str | None = None
    expected_version: int | None = None
    segments: list[ContextSegmentIn] = Field(default_factory=list)


class BatchStepIn(BaseModel):
    server_id: str
    tool_name: str
    call_id: str = "call_1"
    args: dict[str, Any] = Field(default_factory=dict)
    requested_scope: str | None = None
    task_id: str | None = None
    simulated_output_label: str | None = None


class EvaluateBatchRequestIn(BaseModel):
    steps: list[BatchStepIn] = Field(default_factory=list)
    stage: int = 2
    max_steps: int = 20
    session_id: str | None = None
    segments: list[ContextSegmentIn] = Field(default_factory=list)


class ApprovalIssueIn(BaseModel):
    principal_id: str
    server_id: str
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    task_id: str | None = None
    ttl_seconds: int = 300


class ApprovalConsumeIn(BaseModel):
    nonce: str
    server_id: str
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    task_id: str | None = None


class ExecutionEvidenceIn(BaseModel):
    call_id: str
    server_id: str
    tool_name: str
    verdict: str
    rule_id: str = ""
    forwarded_to_upstream: bool = False
    outcome: str = "blocked"  # "executed" | "blocked" | "upstream_error"
    audit_seq: int | None = None
    detail: str = ""


class ContainmentRequestIn(BaseModel):
    action_type: str  # "suspend_session" | "restrict_tool" | "revoke_credential" | "release_session"
    target: str
    tool_name: str | None = None
    reason: str
    ttl_seconds: int = 3600
    operator_token: str | None = None


class AutomationBoundaryUpdateIn(BaseModel):
    mode: str | None = None
    workspace_access: str | None = None
    shell_execution: str | None = None
    mcp_tools: str | None = None
    sensitive_operations: str | None = None
    destructive_actions: str | None = None
    allowed_server_ids: list[str] | None = None
    allowed_workspace_roots: list[str] | None = None
    max_duration_seconds: int | None = None
    max_scope_steps: int | None = None
    with_expiry: bool = False
    device_privacy_overrides: dict[str, str] | None = None
    operator_token: str | None = None


class DevicePrivacyGrantCreateIn(BaseModel):
    principal_id: str
    session_id: str
    capability: str
    purpose: str
    resource: str = "*"
    task_id: str | None = None
    ttl_seconds: float = 60.0
    max_uses: int = 1
    operator_token: str | None = None


class CopilotQueryIn(BaseModel):
    question: str = "Summarize recent security posture"
    session_id: str | None = None


class ProvenanceNodeIn(BaseModel):
    kind: str
    source_uri: str
    content: str = ""
    session_id: str
    task_id: str = "default"
    parent_ids: list[str] = Field(default_factory=list)
    explicit_label: str | None = None


class DeclassifyIn(BaseModel):
    justification: str
    approved: bool = False


class WorkspaceGrantCreateIn(BaseModel):
    principal_id: str
    workspace_root: str
    allowed_server_ids: list[str] = Field(default_factory=lambda: ["antigravity"])
    allowed_operations: list[str] = Field(default_factory=lambda: ["read", "search", "edit", "test_command"])
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_test_commands: list[str] | None = None
    ttl_seconds: int = 3600


class CapabilityGrantIn(BaseModel):
    owner_principal_id: str
    task_id: str
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_scopes: list[str] = Field(default_factory=list)
    max_risk_tier: str = "read_only"
    ttl_seconds: int = 900


class CapabilityDelegateIn(BaseModel):
    parent_task_id: str
    child_principal_id: str
    child_task_id: str
    allowed_tools: list[str] | None = None
    allowed_scopes: list[str] | None = None
    max_risk_tier: str | None = None
    ttl_seconds: int | None = None


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified caller identity derived strictly from bearer token authentication."""

    principal_id: str
    role: str  # "runtime" | "admin"


@dataclass
class ServerSession:
    """Server-owned provenance state bound to an authenticated principal."""

    session_id: str
    owner_principal_id: str
    context: TaintedContext = field(default_factory=TaintedContext)
    version: int = 0
    parent_session_id: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ServerSessionStore:
    """Thread-safe authoritative store for principal-bound session provenance.

    When `db_path` is provided, sessions persist durably in SQLite with SHA-256 integrity
    verification on read. In-memory mode generates a fresh `engine_instance_id` on startup
    so all stale pre-restart session IDs are explicitly rejected (`LookupError` -> 404).
    """

    def __init__(
        self,
        *,
        max_sessions: int = 1000,
        max_segments: int = 256,
        db_path: str | Path | None = None,
    ) -> None:
        self.max_sessions = max(1, int(max_sessions))
        self.max_segments = max(1, int(max_segments))
        self.engine_instance_id = secrets.token_hex(12)
        self.durable = db_path is not None
        self._lock = threading.RLock()
        self._sessions: dict[str, ServerSession] = {}
        self._conn: sqlite3.Connection | None = None

        if db_path is not None:
            path_str = str(db_path)
            if path_str != ":memory:":
                Path(path_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(path_str, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS engine_sessions (
                        session_id TEXT PRIMARY KEY,
                        owner_principal_id TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        parent_session_id TEXT,
                        segments_json TEXT NOT NULL,
                        record_sha256 TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                self._conn.commit()
                self._load_persisted()

    @staticmethod
    def _compute_record_hash(
        session_id: str,
        owner_principal_id: str,
        version: int,
        parent_session_id: str | None,
        segments_json: str,
    ) -> str:
        raw = json.dumps(
            {
                "session_id": session_id,
                "owner_principal_id": owner_principal_id,
                "version": version,
                "parent_session_id": parent_session_id,
                "segments_json": segments_json,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _serialize_segments(self, ctx: TaintedContext) -> str:
        payload = [
            {
                "text": s.text,
                "label": "trusted" if s.label == Label.TRUSTED else "untrusted",
                "source": s.source,
            }
            for s in ctx.segments
        ]
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def _persist(self, rec: ServerSession) -> None:
        if self._conn is None:
            return
        seg_json = self._serialize_segments(rec.context)
        digest = self._compute_record_hash(
            rec.session_id,
            rec.owner_principal_id,
            rec.version,
            rec.parent_session_id,
            seg_json,
        )
        self._conn.execute(
            """
            INSERT INTO engine_sessions (
                session_id, owner_principal_id, version, parent_session_id,
                segments_json, record_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                version=excluded.version,
                segments_json=excluded.segments_json,
                record_sha256=excluded.record_sha256
            """,
            (
                rec.session_id,
                rec.owner_principal_id,
                rec.version,
                rec.parent_session_id,
                seg_json,
                digest,
                rec.created_at,
            ),
        )
        self._conn.commit()

    def _load_persisted(self) -> None:
        if self._conn is None:
            return
        rows = self._conn.execute("SELECT * FROM engine_sessions").fetchall()
        for row in rows:
            sid = str(row["session_id"])
            owner = str(row["owner_principal_id"])
            ver = int(row["version"])
            parent_id = row["parent_session_id"]
            seg_json = str(row["segments_json"])
            expected_hash = self._compute_record_hash(sid, owner, ver, parent_id, seg_json)
            if not hmac.compare_digest(expected_hash, str(row["record_sha256"])):
                raise ValueError(f"Persisted session integrity check failed for {sid}")
            ctx = TaintedContext(max_segments=self.max_segments)
            for item in json.loads(seg_json):
                lbl = Label.TRUSTED if item.get("label") == "trusted" else Label.UNTRUSTED
                ctx.add(ctx.make_segment(str(item.get("text", "")), lbl, str(item.get("source", "external"))))
            self._sessions[sid] = ServerSession(
                session_id=sid,
                owner_principal_id=owner,
                context=ctx,
                version=ver,
                parent_session_id=parent_id,
                created_at=str(row["created_at"]),
            )

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def create(
        self,
        owner: AuthenticatedPrincipal,
        *,
        parent_session_id: str | None = None,
    ) -> ServerSession:
        with self._lock:
            if len(self._sessions) >= self.max_sessions:
                raise OverflowError("Maximum server session limit reached")

            ctx = TaintedContext(max_segments=self.max_segments)
            parent_id: str | None = None
            if parent_session_id:
                parent = self._sessions.get(parent_session_id)
                if parent is None:
                    raise LookupError("Parent session not found")
                if parent.owner_principal_id != owner.principal_id and owner.role != "admin":
                    raise PermissionError("Cross-principal parent session access denied")
                parent_id = parent.session_id
                # Monotonic taint inheritance: child inherits ALL parent provenance.
                for seg in parent.context.segments:
                    ctx.add(ctx.make_segment(seg.text, seg.label, f"parent:{seg.source}"))

            # Prefix avoids leading '-' values that break CLI option parsing (--session-id <sid>).
            sid = f"ses_{secrets.token_urlsafe(24)}"
            rec = ServerSession(
                session_id=sid,
                owner_principal_id=owner.principal_id,
                context=ctx,
                version=0,
                parent_session_id=parent_id,
            )
            self._persist(rec)
            self._sessions[sid] = rec
            return rec

    def get_authorized(self, session_id: str, caller: AuthenticatedPrincipal) -> ServerSession:
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is None:
                raise LookupError("Session not found")
            if rec.owner_principal_id != caller.principal_id and caller.role != "admin":
                raise PermissionError("Cross-principal session access denied")
            return rec

    def append_segment(
        self,
        session_id: str,
        caller: AuthenticatedPrincipal,
        *,
        text: str,
        label: Label,
        source: str,
    ) -> ServerSession:
        with self._lock:
            rec = self.get_authorized(session_id, caller)
            if len(rec.context.segments) >= self.max_segments:
                raise ValueError(f"Session exceeded segment bound ({self.max_segments})")
            snap = rec.context.snapshot()
            orig_ver = rec.version
            rec.context.add(rec.context.make_segment(text, label, source))
            rec.version += 1
            try:
                self._persist(rec)
            except Exception:
                rec.context.restore(snap)
                rec.version = orig_ver
                raise
            return rec

    def persist_session(self, rec: ServerSession) -> None:
        with self._lock:
            self._persist(rec)

    def snapshot(self, session_id: str, caller: AuthenticatedPrincipal) -> dict[str, Any]:
        with self._lock:
            rec = self.get_authorized(session_id, caller)
            return {
                "session_id": rec.session_id,
                "owner_principal_id": rec.owner_principal_id,
                "version": rec.version,
                "is_tainted": rec.context.is_tainted(),
                "segment_count": len(rec.context.segments),
                "parent_session_id": rec.parent_session_id,
                "engine_instance_id": self.engine_instance_id,
                "durable": self.durable,
                "created_at": rec.created_at,
            }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_sessions": len(self._sessions),
                "tainted_sessions": sum(1 for s in self._sessions.values() if s.context.is_tainted()),
                "durable": self.durable,
                "engine_instance_id": self.engine_instance_id,
            }


def _build_untrusted_context(segments: list[ContextSegmentIn]) -> TaintedContext:
    """Construct context forcing all caller-supplied segments to UNTRUSTED."""
    ctx = TaintedContext()
    for seg in segments:
        ctx.add(ctx.make_segment(seg.text, Label.UNTRUSTED, seg.source))
    return ctx


def _build_legacy_context(segments: list[ContextSegmentIn]) -> TaintedContext:
    ctx = TaintedContext()
    for seg in segments:
        lbl = Label.TRUSTED if seg.label == "trusted" else Label.UNTRUSTED
        ctx.add(ctx.make_segment(seg.text, lbl, seg.source))
    return ctx


def create_security_app(
    *,
    policy: Policy,
    registry: MCPToolRegistry,
    auth_token: str,
    admin_token: str | None = None,
    principal_tokens: dict[str, str] | None = None,
    audit: AuditLog | None = None,
    session_store: ServerSessionStore | None = None,
    approval_store: BoundApprovalStore | None = None,
    detector: BehaviorDetector | None = None,
    containment: ContainmentController | None = None,
    intel_index: AdvisoryKnowledgeIndex | None = None,
    provenance_graph: ProvenanceGraphStore | None = None,
    ops_store: OpsStateStore | None = None,
    capability_store: AgentCapabilityStore | None = None,
    mcp_executors: dict[str, Any] | None = None,
    task_db_path: str | None = None,
    intel_db_path: str | None = None,
    lockdown_state_path: str | None = None,
    crl_db_path: str | None = None,
    workspace_grant_store: WorkspaceGrantStore | None = None,
    workspace_grant_db_path: str | None = None,
    automation_boundary_store: AutomationBoundaryStore | None = None,
    automation_boundary_db_path: str | None = None,
    stage: int = 2,
    enforce_user_grants: bool = True,
    max_batch_steps: int = 20,
    max_segments: int = 256,
    max_operator_sessions: int = 128,
    max_request_body_bytes: int = 2_097_152,
    max_requests_per_minute: int = 600,
    max_login_requests_per_minute: int = 30,
    allow_legacy_stateless: bool = False,
    production_mode: bool = False,
) -> Starlette:
    """Create an authenticated ASGI Security Engine with server-authoritative taint tracking.

    In `production_mode=True`, distinct strong `auth_token` and `admin_token` (>= 16 chars,
    non-placeholder) are strictly required and `allow_legacy_stateless` is prohibited.
    """
    if not isinstance(auth_token, str) or len(auth_token.strip()) < 8:
        raise ValueError("auth_token must be a non-empty secret of at least 8 characters")
    if admin_token is not None and (not isinstance(admin_token, str) or len(admin_token.strip()) < 8):
        raise ValueError("admin_token must be a non-empty secret of at least 8 characters")

    clean_auth = auth_token.strip()
    clean_admin = admin_token.strip() if admin_token is not None else None

    if production_mode:
        if allow_legacy_stateless:
            raise ValueError("production_mode forbids allow_legacy_stateless=True")
        if clean_admin is None:
            raise ValueError("production_mode requires a separate admin_token")
        if len(clean_auth) < 16 or len(clean_admin) < 16:
            raise ValueError("production_mode requires auth_token and admin_token >= 16 characters")
        if is_placeholder_secret(clean_auth) or is_placeholder_secret(clean_admin):
            raise ValueError("production_mode rejects placeholder secret values")
        if hmac.compare_digest(clean_auth, clean_admin):
            raise ValueError("production_mode requires distinct auth_token and admin_token")

    seen_tokens: list[str] = [clean_auth]
    if clean_admin is not None:
        seen_tokens.append(clean_admin)
        principals: list[tuple[str, AuthenticatedPrincipal]] = [
            (clean_auth, AuthenticatedPrincipal(principal_id="runtime-default", role="runtime")),
            (clean_admin, AuthenticatedPrincipal(principal_id="admin", role="admin")),
        ]
    else:
        # Backward compatibility in explicit non-production dev/test mode only.
        principals = [
            (clean_auth, AuthenticatedPrincipal(principal_id="default-admin", role="admin")),
        ]

    if principal_tokens:
        for tok, pid in principal_tokens.items():
            if not isinstance(tok, str) or len(tok.strip()) < (16 if production_mode else 8):
                raise ValueError("Each principal token does not meet minimum length requirement")
            if production_mode and is_placeholder_secret(tok.strip()):
                raise ValueError("production_mode rejects placeholder principal token")
            if not isinstance(pid, str) or not pid.strip():
                raise ValueError("Each principal_id must be non-empty")
            ctok = tok.strip()
            if any(hmac.compare_digest(ctok, existing) for existing in seen_tokens):
                raise ValueError("Duplicate principal token rejected")
            seen_tokens.append(ctok)
            principals.append((ctok, AuthenticatedPrincipal(principal_id=pid.strip(), role="runtime")))

    audit_log = audit if audit is not None else AuditLog()
    sessions = session_store if session_store is not None else ServerSessionStore(max_segments=max_segments)
    approvals = approval_store if approval_store is not None else BoundApprovalStore()
    behavior = detector if detector is not None else BehaviorDetector()
    containment_ctrl = containment if containment is not None else ContainmentController()
    egress_monitor = NetworkEgressMonitor()
    task_orchestrator = GovernedTaskOrchestrator(db_path=task_db_path)
    executors_map: dict[str, Any] = dict(mcp_executors or {})
    lockdown_ctrl = LockdownController(state_path=lockdown_state_path)
    budget_guard = ExecutionBudgetGuard()
    crl = CredentialRevocationList(db_path=crl_db_path)
    incident_mgr = IncidentManager()
    intel_kb = PersistentKnowledgeBase(intel_db_path or ":memory:")
    feed_ctrl = FeedRefreshController(intel_kb)
    intel_pipeline = EventDrivenIntelPipeline(intel_kb, enable_external_lookup=False)
    node_classifications: dict[str, Any] = {}
    intel_store = intel_index
    prov_graph = provenance_graph
    ops_db = ops_store
    cap_store = capability_store if capability_store is not None else AgentCapabilityStore()
    ws_grants = (
        workspace_grant_store
        if workspace_grant_store is not None
        else WorkspaceGrantStore(
            db_path=workspace_grant_db_path or ":memory:",
            integrity_key=audit_log._hmac_key,
        )
    )
    automation_store = (
        automation_boundary_store
        if automation_boundary_store is not None
        else AutomationBoundaryStore(
            db_path=automation_boundary_db_path or ":memory:",
            integrity_key=audit_log._hmac_key,
        )
    )
    consumer_ai_registry = ConsumerAIRegistry(max_events=200)
    operator_sessions: dict[str, tuple[str, float]] = {}  # token -> (operator_id, expires_epoch)
    operator_lock = threading.Lock()
    execution_evidence: list[dict[str, Any]] = (
        ops_db.list_execution_evidence(limit=200) if ops_db is not None else []
    )
    if ops_db is not None:
        # Restore active bounded containment directives across engine restarts.
        now_dt = datetime.now(timezone.utc)
        for act in ops_db.load_containment_history():
            try:
                if act["action_type"] == "release_session":
                    containment_ctrl._suspended_sessions.pop(act["target"], None)
                elif datetime.fromisoformat(act["expires_at"]) > now_dt:
                    if act["action_type"] == "suspend_session":
                        containment_ctrl._suspended_sessions[act["target"]] = act["expires_at"]
                    elif act["action_type"] == "restrict_tool" and act.get("tool_name"):
                        containment_ctrl._restricted_tools[(act["target"], act["tool_name"])] = act["expires_at"]
                    elif act["action_type"] == "revoke_credential":
                        containment_ctrl._revoked_credentials[act["target"]] = act["expires_at"]
            except Exception:
                pass
    evidence_lock = threading.Lock()
    evaluator = PolicyEvaluator(
        policy=policy,
        audit=audit_log,
        enabled=True,
        stage=stage,
        enforce_user_grants=enforce_user_grants,
        workspace_grants=ws_grants,
        automation_boundaries=automation_store,
    )

    def _authenticate(request: Request) -> AuthenticatedPrincipal | None:
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            return None
        provided = header[7:].strip()
        if not provided:
            return None
        if crl.is_revoked(provided):
            return None
        matched: AuthenticatedPrincipal | None = None
        for expected_tok, principal in principals:
            if hmac.compare_digest(provided, expected_tok):
                matched = principal
        return matched

    async def health(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse({
            "status": "ok",
            "principal_id": principal.principal_id,
            "role": principal.role,
            "policy_version": policy.policy_version,
            "policy_sha256": policy.policy_sha256,
            "registered_tools": len(registry.list_tools()),
            "audit_integrity": audit_log.integrity_mode,
            "authoritative_sessions": not allow_legacy_stateless,
            "lockdown_engaged": lockdown_ctrl.status()["engaged"],
            "sessions": sessions.stats(),
        })

    async def audit_feed(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        raw_limit = request.query_params.get("limit", "100")
        try:
            limit = max(1, min(500, int(raw_limit)))
        except ValueError:
            limit = 100
        events = list(audit_log.entries[-limit:])
        with evidence_lock:
            execs = list(execution_evidence[-limit:])
            if ops_db is not None:
                unresolved = ops_db.list_unresolved_executions()
            else:
                pending_calls: dict[str, dict[str, Any]] = {}
                terminal_calls: set[str] = set()
                for rec in execution_evidence:
                    cid = str(rec.get("call_id", ""))
                    outcome = str(rec.get("outcome", ""))
                    if outcome == "pending_execution":
                        pending_calls[cid] = rec
                    elif outcome in ("executed", "upstream_error", "blocked"):
                        terminal_calls.add(cid)
                unresolved = [rec for cid, rec in pending_calls.items() if cid not in terminal_calls]
        return JSONResponse({
            "count": len(events),
            "integrity": audit_log.integrity_mode,
            "durable_integrity": audit_log.durable_integrity,
            "policy_version": policy.policy_version,
            "policy_sha256": policy.policy_sha256,
            "events": events,
            "executions": execs,
            "unresolved_executions": unresolved,
        })

    async def record_execution(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            req = ExecutionEvidenceIn.model_validate(body)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        rec = {
            "event_type": "execution_evidence",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "principal_id": principal.principal_id,
            "call_id": scrub_secret_text(req.call_id),
            "server_id": scrub_secret_text(req.server_id),
            "tool_name": scrub_secret_text(req.tool_name),
            "verdict": scrub_secret_text(req.verdict),
            "rule_id": scrub_secret_text(req.rule_id),
            "forwarded_to_upstream": bool(req.forwarded_to_upstream),
            "outcome": scrub_secret_text(req.outcome),
            "audit_seq": req.audit_seq,
            "detail": scrub_secret_text(req.detail)[:240],
        }
        with evidence_lock:
            if ops_db is not None:
                ops_db.save_execution_evidence(rec)
            execution_evidence.append(rec)
        return JSONResponse(rec, status_code=201)

    async def list_approvals(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        tokens = [
            {
                "nonce": t.nonce,
                "principal_id": t.principal_id,
                "server_id": t.server_id,
                "tool_name": t.tool_name,
                "args_sha256": t.args_sha256,
                "policy_version": t.policy_version,
                "policy_sha256": t.policy_sha256,
                "status": t.status,
                "expires_at": t.expires_at,
                "approver_id": t.approver_id,
                "consumed_at": t.consumed_at,
            }
            for t in approvals.list_tokens(limit=100)
        ]
        return JSONResponse({"count": len(tokens), "approvals": tokens})

    async def issue_approval(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            req = ApprovalIssueIn.model_validate(body)
            if production_mode and (not req.session_id or not req.session_id.strip() or not req.task_id or not req.task_id.strip()):
                return JSONResponse(
                    {
                        "error": "production_mode requires non-empty session_id and task_id on approvals",
                        "code": "E_APPROVAL_BINDING_REQUIRED",
                    },
                    status_code=400,
                )
            tok = approvals.issue(
                principal_id=req.principal_id,
                server_id=req.server_id,
                tool_name=req.tool_name,
                args=req.args,
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                session_id=req.session_id,
                task_id=req.task_id,
                ttl_seconds=req.ttl_seconds,
            )
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse(
            {
                "nonce": tok.nonce,
                "principal_id": tok.principal_id,
                "server_id": tok.server_id,
                "tool_name": tok.tool_name,
                "args_sha256": tok.args_sha256,
                "policy_version": tok.policy_version,
                "policy_sha256": tok.policy_sha256,
                "status": tok.status,
                "expires_at": tok.expires_at,
            },
            status_code=201,
        )

    async def operator_login(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            op_id = str(body.get("operator_id", "")).strip()
            ttl_s = max(1, min(3600, int(body.get("ttl_seconds", 900))))
        except Exception:
            return JSONResponse({"error": "invalid operator login request"}, status_code=400)
        import re as _re
        op_id = _re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", op_id).strip()
        if (
            not op_id
            or len(op_id) > 64
            or op_id.lower() in {"admin", "root", "system", "owner", "superuser"}
        ):
            return JSONResponse(
                {"error": "individual operator_id required (reserved names like 'admin', 'root', 'system' rejected)"},
                status_code=400,
            )
        now_ts = datetime.now(timezone.utc).timestamp()
        with operator_lock:
            expired_keys = [k for k, (_uid, exp) in operator_sessions.items() if exp <= now_ts]
            for k in expired_keys:
                operator_sessions.pop(k, None)
            if len(operator_sessions) >= max(1, int(max_operator_sessions)):
                return JSONResponse(
                    {"error": "operator session capacity reached", "code": "E_OPERATOR_SESSION_LIMIT"},
                    status_code=429,
                )
            tok = secrets.token_urlsafe(24)
            exp_ts = now_ts + ttl_s
            operator_sessions[tok] = (op_id, exp_ts)
        return JSONResponse({"operator_token": tok, "operator_id": op_id, "expires_at_epoch": exp_ts}, status_code=201)

    async def operator_logout(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            op_tok = str(body.get("operator_token", "")).strip()
        except Exception:
            op_tok = ""
        with operator_lock:
            operator_sessions.pop(op_tok, None)
        return JSONResponse({"status": "logged_out"})

    async def _require_operator_session(request: Request) -> tuple[str | None, JSONResponse | None]:
        try:
            raw_body = await request.body()
            b = json.loads(raw_body) if raw_body.strip() else {}
            op_tok = str(b.get("operator_token", "")).strip() if isinstance(b, dict) else ""
        except Exception:
            return None, JSONResponse({"error": "invalid approval request body"}, status_code=400)
        if not op_tok:
            return None, JSONResponse(
                {"error": "valid operator_token required for approval mutations", "code": "E_OPERATOR_TOKEN_REQUIRED"},
                status_code=401,
            )
        now_ts = datetime.now(timezone.utc).timestamp()
        with operator_lock:
            expired_keys = [k for k, (_uid, exp) in operator_sessions.items() if exp <= now_ts]
            for k in expired_keys:
                operator_sessions.pop(k, None)
            rec = operator_sessions.get(op_tok)
        if rec is None:
            return None, JSONResponse(
                {"error": "operator session invalid or expired", "code": "E_OPERATOR_SESSION_EXPIRED"},
                status_code=401,
            )
        return rec[0], None

    async def approve_approval(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        if lockdown_ctrl.status()["engaged"]:
            return JSONResponse(
                {"error": "Global fail-secure lockdown active; approvals suspended", "code": "lockdown_engaged"},
                status_code=403,
            )
        approver, err = await _require_operator_session(request)
        if err is not None:
            return err
        assert approver is not None
        nonce = request.path_params["nonce"]
        try:
            tok = approvals.approve(nonce, approver_id=approver)
        except ApprovalError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc)), "code": exc.code}, status_code=409)
        return JSONResponse({"nonce": tok.nonce, "status": tok.status, "approver_id": tok.approver_id})

    async def revoke_approval(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        _revoker, err = await _require_operator_session(request)
        if err is not None:
            return err
        nonce = request.path_params["nonce"]
        approvals.revoke(nonce)
        return JSONResponse({"nonce": nonce, "status": "REVOKED"})

    async def consume_approval(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            req = ApprovalConsumeIn.model_validate(body)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        try:
            tok = approvals.verify_and_consume(
                nonce=req.nonce,
                principal_id=principal.principal_id,
                server_id=req.server_id,
                tool_name=req.tool_name,
                args=req.args,
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                session_id=req.session_id,
                task_id=req.task_id,
            )
        except ApprovalError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc)), "code": exc.code}, status_code=403)
        return JSONResponse({"nonce": tok.nonce, "status": tok.status, "consumed_at": tok.consumed_at})

    async def secops_feed(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        correlated = []
        for f in behavior.findings[-50:]:
            corr = correlate_finding_with_intel(f, intel_store)
            correlated.append({
                "finding_id": corr.finding_id,
                "category": corr.category,
                "severity": corr.severity,
                "principal_id": corr.principal_id,
                "session_id": corr.session_id,
                "atlas": list(corr.atlas_techniques),
                "attack": list(corr.attack_techniques),
                "cwe": list(corr.cwe_ids),
                "cves": list(corr.related_cves),
                "recommended_action": corr.recommended_action,
            })
        return JSONResponse({
            "inventory": behavior.inventory_snapshot(),
            "findings": correlated,
            "containment_history": [
                {
                    "action_id": a.action_id,
                    "action_type": a.action_type,
                    "target": a.target,
                    "authorized_by": a.authorized_by,
                    "reason": scrub_secret_text(a.reason),
                    "expires_at": a.expires_at,
                }
                for a in containment_ctrl.history[-50:]
            ],
        })

    async def apply_containment(request: Request) -> JSONResponse:
        """Apply containment action under AGENTFIREWALL_ADMIN_TOKEN.

        Contract (consistent with docs/OPERATIONS.md, proxy.telemetry.submit_containment_action,
        and dashboard BFF):
        - Admin bearer token (role='admin') is always required.
        - If 'operator_token' is present in the request body (even null/empty/whitespace), it must
          resolve to a valid active server-issued operator session (fails closed with 401 otherwise)
          and attributes authorized_by to that operator_id.
        - All authorization failures are audited without recording raw tokens or credentials.
        """
        def _audit_cnt_denied(rule_id: str, reason: str, target_hint: str = "") -> None:
            try:
                safe_args = {"target": target_hint[:128]} if target_hint else {}
                audit_log.record(
                    Decision(
                        verdict=Verdict.BLOCK,
                        reason=scrub_secret_text(reason),
                        rule_id=rule_id,
                        tainted_by=[],
                        call=ToolCall(call_id=f"cnt-{secrets.token_hex(4)}", name="containment_api", args=safe_args),
                    ),
                    policy_version=policy.policy_version,
                    policy_sha256=policy.policy_sha256,
                    server_id="agentfirewall-admin",
                )
            except Exception:
                pass

        principal = _authenticate(request)
        if principal is None:
            _audit_cnt_denied("containment_auth_unauthorized", "Missing or invalid bearer token for /v1/containment")
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            _audit_cnt_denied("containment_auth_forbidden", "Non-admin principal denied access to /v1/containment")
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("Request body must be a JSON object")
            op_token_present = "operator_token" in body
            req = ContainmentRequestIn.model_validate(body)
            actor_id = principal.principal_id
            if op_token_present:
                op_tok = (req.operator_token or "").strip()
                if not op_tok:
                    _audit_cnt_denied("containment_operator_token_missing", "Empty or null operator_token supplied to /v1/containment", req.target)
                    return JSONResponse(
                        {"error": "valid operator_token required when field is provided", "code": "E_OPERATOR_TOKEN_REQUIRED"},
                        status_code=401,
                    )
                now_ts = datetime.now(timezone.utc).timestamp()
                with operator_lock:
                    expired_keys = [k for k, (_uid, exp) in operator_sessions.items() if exp <= now_ts]
                    for k in expired_keys:
                        operator_sessions.pop(k, None)
                    op_rec = operator_sessions.get(op_tok)
                if op_rec is None:
                    _audit_cnt_denied("containment_operator_session_invalid", "Invalid or expired operator_token supplied to /v1/containment", req.target)
                    return JSONResponse(
                        {"error": "operator session invalid or expired", "code": "E_OPERATOR_SESSION_EXPIRED"},
                        status_code=401,
                    )
                actor_id = op_rec[0]
            if req.action_type == "suspend_session":
                act = containment_ctrl.suspend_session(
                    req.target,
                    authorized_by=actor_id,
                    role=principal.role,
                    reason=req.reason,
                    ttl_seconds=req.ttl_seconds,
                )
            elif req.action_type == "release_session":
                act = containment_ctrl.release_session(
                    req.target,
                    authorized_by=actor_id,
                    role=principal.role,
                    reason=req.reason,
                )
            elif req.action_type == "restrict_tool":
                if not req.tool_name:
                    raise ValueError("tool_name required for restrict_tool")
                act = containment_ctrl.restrict_tool(
                    req.target,
                    req.tool_name,
                    authorized_by=actor_id,
                    role=principal.role,
                    reason=req.reason,
                    ttl_seconds=req.ttl_seconds,
                )
            elif req.action_type == "revoke_credential":
                act = containment_ctrl.revoke_credential(
                    req.target,
                    authorized_by=actor_id,
                    role=principal.role,
                    reason=req.reason,
                    ttl_seconds=req.ttl_seconds,
                )
            else:
                raise ValueError(f"Unsupported action_type: {req.action_type}")
        except (ValidationError, ValueError, PermissionError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        if ops_db is not None:
            ops_db.save_containment({
                "action_id": act.action_id,
                "action_type": act.action_type,
                "target": req.target if req.action_type == "restrict_tool" else act.target,
                "tool_name": req.tool_name if req.action_type == "restrict_tool" else None,
                "authorized_by": act.authorized_by,
                "reason": act.reason,
                "expires_at": act.expires_at,
                "created_at": act.created_at,
            })
        return JSONResponse({
            "action_id": act.action_id,
            "action_type": act.action_type,
            "target": act.target,
            "authorized_by": act.authorized_by,
            "expires_at": act.expires_at,
        }, status_code=201)

    async def get_provenance(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        if prov_graph is None:
            return JSONResponse({"enabled": False, "nodes": [], "verified": False})
        sid = request.path_params["session_id"]
        ok, msg = prov_graph.verify_integrity()
        nodes = [
            {
                "node_id": n.node_id,
                "kind": n.kind,
                "trust_label": n.trust_label,
                "source_uri": n.source_uri,
                "parent_ids": list(n.parent_ids),
                "content_sha256": n.content_sha256,
                "declassified_by": n.declassified_by,
            }
            for n in prov_graph.session_nodes(sid)
        ]
        return JSONResponse({"enabled": True, "verified": ok, "integrity_message": msg, "nodes": nodes})

    async def create_provenance_node(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if prov_graph is None:
            return JSONResponse({"error": "provenance graph not enabled"}, status_code=400)
        try:
            body = await request.json()
            req = ProvenanceNodeIn.model_validate(body)
            # Enforce session ownership and forbid cross-session parent references.
            sessions.get_authorized(req.session_id, principal)
            for pid in req.parent_ids:
                pnode = prov_graph.get_node(pid)
                if pnode is None:
                    raise LookupError(f"Parent node not found: {pid}")
                if pnode.session_id != req.session_id and principal.role != "admin":
                    raise PermissionError("Cross-session provenance parent reference denied")
            if req.explicit_label == "trusted" and principal.role != "admin":
                raise PermissionError("Runtime principals cannot assign trusted provenance label")
            node = prov_graph.add_node(
                kind=req.kind,
                source_uri=req.source_uri,
                content=req.content,
                session_id=req.session_id,
                task_id=req.task_id,
                principal_id=principal.principal_id,
                parent_ids=req.parent_ids,
                explicit_label=req.explicit_label,
            )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse({
            "node_id": node.node_id,
            "kind": node.kind,
            "trust_label": node.trust_label,
            "parent_ids": list(node.parent_ids),
            "taint_roots": prov_graph.taint_roots(node.node_id),
            "classification": (
                node_classifications.setdefault(node.node_id, classify_sensitive_data(req.content)).to_dict()
            ),
        }, status_code=201)

    async def declassify_provenance_node(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        if prov_graph is None:
            return JSONResponse({"error": "provenance graph not enabled"}, status_code=400)
        nid = request.path_params["node_id"]
        try:
            body = await request.json()
            req = DeclassifyIn.model_validate(body)
            cls_info = node_classifications.get(nid)
            if cls_info is not None:
                allowed_dc, dc_reason = check_declassification_allowed(
                    actor_role=principal.role,
                    classification=cls_info,
                    justification=req.justification,
                )
                if not allowed_dc:
                    return JSONResponse(
                        {"error": f"Declassification denied: {dc_reason}", "code": dc_reason},
                        status_code=403,
                    )
            dec_node = prov_graph.declassify_node(
                nid,
                approver_id=principal.principal_id,
                justification=req.justification,
                approved=req.approved,
            )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse({
            "node_id": dec_node.node_id,
            "kind": dec_node.kind,
            "source_node_id": nid,
            "declassified_by": dec_node.declassified_by,
        }, status_code=201)

    async def grant_capability(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            req = CapabilityGrantIn.model_validate(body)
            rec = cap_store.grant_root(
                owner_principal_id=req.owner_principal_id,
                task_id=req.task_id,
                allowed_tools=req.allowed_tools,
                allowed_scopes=req.allowed_scopes,
                max_risk_tier=req.max_risk_tier,
                ttl_seconds=req.ttl_seconds,
                actor_role=principal.role,
            )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse({
            "task_id": rec.capability.task_id,
            "owner_principal_id": rec.owner_principal_id,
            "allowed_tools": sorted(rec.capability.allowed_tools),
            "max_risk_tier": rec.capability.max_risk_tier,
            "expires_at": rec.capability.expires_at,
        }, status_code=201)

    async def delegate_capability(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            req = CapabilityDelegateIn.model_validate(body)
            rec = cap_store.delegate(
                caller_principal_id=principal.principal_id,
                caller_role=principal.role,
                parent_task_id=req.parent_task_id,
                child_principal_id=req.child_principal_id,
                child_task_id=req.child_task_id,
                allowed_tools=req.allowed_tools,
                allowed_scopes=req.allowed_scopes,
                max_risk_tier=req.max_risk_tier,
                ttl_seconds=req.ttl_seconds,
            )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse({
            "task_id": rec.capability.task_id,
            "owner_principal_id": rec.owner_principal_id,
            "parent_task_id": rec.parent_task_id,
            "allowed_tools": sorted(rec.capability.allowed_tools),
            "max_risk_tier": rec.capability.max_risk_tier,
            "expires_at": rec.capability.expires_at,
        }, status_code=201)

    async def get_egress_events(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        raw_limit = request.query_params.get("limit", "100")
        try:
            limit = max(1, min(500, int(raw_limit)))
        except ValueError:
            limit = 100
        events = egress_monitor.list_events(limit=limit)
        intel_by_dest: dict[str, dict[str, Any]] = {}
        for ev in events:
            dest = str(ev.get("destination") or "")
            if dest and dest not in intel_by_dest and len(intel_by_dest) < 50:
                intel_by_dest[dest] = intel_pipeline.assess_event("egress_check", {"url": dest}).to_dict()
        return JSONResponse({
            "scope": "proxy_observed_only",
            "events": events,
            "intel_by_destination": intel_by_dest,
        })

    async def list_managed_tasks(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        scope = None if principal.role == "admin" else principal.principal_id
        return JSONResponse({"tasks": task_orchestrator.list_tasks(principal_id=scope)})

    async def submit_managed_task(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            title = str(body.get("title", "")).strip()
            allowed_tools = body.get("allowed_tools") or []
            raw_steps = body.get("steps") or []
            session_id = body.get("session_id")
            if not title or not isinstance(allowed_tools, list):
                raise ValueError("title and allowed_tools list required")
        except Exception as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)

        task = task_orchestrator.create_task(
            title=title,
            principal_id=principal.principal_id,
            allowed_tools=[str(t) for t in allowed_tools],
            session_id=str(session_id) if session_id else None,
            goal=str(body.get("goal") or ""),
        )
        new_session_id: str | None = None
        # Ensure a real server-side session exists when task runs steps so taint propagates across steps.
        if task.session_id is None and (raw_steps or task.goal):
            sess_rec = sessions.create(principal)
            new_session_id = sess_rec.session_id
        task_orchestrator.configure_task(
            task,
            session_id=new_session_id,
            require_intel_before_exec=bool(body.get("require_intel_before_exec", False)),
        )

        if raw_steps:
            steps = [
                PlannedStep(
                    step_id=str(s.get("step_id") or f"s{i+1}"),
                    server_id=str(s.get("server_id") or "default"),
                    tool_name=str(s.get("tool_name") or ""),
                    args=strip_reserved_args(s.get("args")) if isinstance(s.get("args"), dict) else {},
                    risk_tier=str(s.get("risk_tier") or "read_only"),
                )
                for i, s in enumerate(raw_steps)
                if isinstance(s, dict)
            ]
        elif task.goal:
            steps = plan_from_goal(
                task.goal,
                registered_tools=registry.list_tools(),
                allowed_tools=task.allowed_tools,
            )
        else:
            steps = []

        def _make_eval_fn(actor_principal: AuthenticatedPrincipal):
            def _eval_step(t_obj, st: PlannedStep) -> tuple[Verdict, str, str]:
                reg_t = registry.get(st.server_id, st.tool_name)
                if reg_t is None:
                    return Verdict.BLOCK, "mcp_unregistered_tool", "Unregistered MCP tool denied"
                if lockdown_ctrl.blocks_tier(reg_t.risk_tier):
                    return Verdict.BLOCK, "lockdown_engaged", "Global fail-secure lockdown active"
                ok_b, b_code = budget_guard.check_and_record(
                    principal_id=actor_principal.principal_id,
                    task_id=t_obj.task_id,
                    risk_tier=reg_t.risk_tier,
                )
                if not ok_b:
                    return Verdict.BLOCK, b_code, f"Execution budget exceeded ({b_code})"
                schema_chk = registry.validate_call(
                    server_id=st.server_id,
                    tool_name=st.tool_name,
                    args=st.args,
                )
                if not schema_chk.allowed:
                    return Verdict.BLOCK, schema_chk.reason or "schema_invalid", schema_chk.reason or "Invalid tool arguments"
                # Event-driven advisory intel assessment BEFORE policy decision/execution.
                intel_res = intel_pipeline.assess_event(
                    "task_tool_eval",
                    {
                        "server_id": st.server_id,
                        "tool_name": st.tool_name,
                        "risk_tier": reg_t.risk_tier,
                        "url": st.args.get("url") if isinstance(st.args, dict) else None,
                        "destination": st.args.get("destination") if isinstance(st.args, dict) else None,
                    },
                ).to_dict()
                intel_res["step_id"] = st.step_id
                intel_res["tool_name"] = st.tool_name
                task_orchestrator.record_intel_assessment(t_obj, intel_res)
                if t_obj.require_intel_before_exec and intel_res.get("status") in ("UNKNOWN", "STALE"):
                    return (
                        Verdict.ASK,
                        "intel_assessment_required",
                        f"Required threat-intelligence assessment is {intel_res.get('status')}",
                    )
                ctx = TaintedContext()
                if t_obj.session_id:
                    s_rec = sessions.get_authorized(t_obj.session_id, actor_principal)
                    for seg in s_rec.context.segments:
                        ctx.add(seg)
                dec = evaluator.evaluate(
                    ToolCall(st.step_id, st.tool_name, st.args),
                    ctx,
                    principal_id=actor_principal.principal_id,
                    session_id=t_obj.session_id,
                    task_id=t_obj.task_id,
                )
                audit_log.record(
                    dec,
                    policy_version=policy.policy_version,
                    policy_sha256=policy.policy_sha256,
                    server_id=st.server_id,
                )
                return dec.verdict, dec.rule_id, dec.reason
            return _eval_step

        def _make_ask_fn(actor_principal: AuthenticatedPrincipal):
            def _on_ask(t_obj, st: PlannedStep) -> str | None:
                try:
                    tok = approvals.issue(
                        principal_id=actor_principal.principal_id,
                        server_id=st.server_id,
                        tool_name=st.tool_name,
                        args=st.args,
                        policy_version=policy.policy_version,
                        policy_sha256=policy.policy_sha256,
                        session_id=t_obj.session_id or "",
                        task_id=t_obj.task_id,
                        ttl_seconds=600,
                    )
                    return tok.nonce
                except Exception:
                    return None
            return _on_ask

        def _make_exec_fn(actor_principal: AuthenticatedPrincipal, t_obj):
            def _exec_step(st: PlannedStep) -> dict[str, Any]:
                fn = executors_map[st.server_id]
                raw_out = fn(st.tool_name, st.args)
                out_text = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, default=str, ensure_ascii=True)
                inspection = inspect_tool_output(out_text)
                reg_t = registry.get(st.server_id, st.tool_name)
                if t_obj.session_id and (not inspection.safe or (reg_t is not None and reg_t.output_label != "trusted")):
                    sessions.append_segment(
                        t_obj.session_id,
                        actor_principal,
                        text=inspection.sanitized_text,
                        label=Label.UNTRUSTED,
                        source=f"mcp:{st.server_id}:{st.tool_name}",
                    )
                return {"preview": inspection.sanitized_text[:240], "output_safe": inspection.safe}
            return _exec_step

        if steps:
            has_all_exec = all(st.server_id in executors_map for st in steps)
            task_orchestrator.run_plan(
                task.task_id,
                steps,
                evaluate_fn=_make_eval_fn(principal),
                execute_fn=_make_exec_fn(principal, task) if has_all_exec else (lambda st: f"policy_approved_not_executed:{st.tool_name}"),
                policy_only=not has_all_exec,
                on_ask_fn=_make_ask_fn(principal),
            )

        return JSONResponse(task.to_dict(), status_code=201)

    async def get_managed_task(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        tid = request.path_params["task_id"]
        existing = task_orchestrator.get_task(tid)
        if existing is None:
            return JSONResponse({"error": "task not found"}, status_code=404)
        if existing.principal_id != principal.principal_id and principal.role != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        return JSONResponse(existing.to_dict())

    async def resume_managed_task(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        tid = request.path_params["task_id"]
        existing = task_orchestrator.get_task(tid)
        if existing is None:
            return JSONResponse({"error": "task not found"}, status_code=404)
        if existing.principal_id != principal.principal_id and principal.role != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        if existing.status != "WAITING_APPROVAL" or existing.next_step_index >= len(existing.planned_steps):
            return JSONResponse({"error": "task is not waiting for approval"}, status_code=409)
        try:
            body = await request.json()
            nonce = str(body.get("approval_nonce") or existing.pending_approval_nonce or "").strip()
        except Exception:
            nonce = str(existing.pending_approval_nonce or "").strip()
        if not nonce:
            return JSONResponse({"error": "approval_nonce required"}, status_code=400)

        step = existing.planned_steps[existing.next_step_index]
        # Re-validate safety boundaries and intel BEFORE consuming approval nonce.
        reg_pending = registry.get(step.server_id, step.tool_name)
        if reg_pending is None:
            return JSONResponse({"error": "Unregistered MCP tool denied", "code": "mcp_unregistered_tool"}, status_code=403)
        if lockdown_ctrl.blocks_tier(reg_pending.risk_tier):
            return JSONResponse({"error": "Global fail-secure lockdown active", "code": "lockdown_engaged"}, status_code=403)
        schema_pending = registry.validate_call(
            server_id=step.server_id,
            tool_name=step.tool_name,
            args=step.args,
        )
        if not schema_pending.allowed:
            return JSONResponse(
                {"error": schema_pending.reason or "Invalid tool arguments", "code": schema_pending.reason or "schema_invalid"},
                status_code=400,
            )
        resume_intel = intel_pipeline.assess_event(
            "task_tool_resume",
            {
                "server_id": step.server_id,
                "tool_name": step.tool_name,
                "risk_tier": reg_pending.risk_tier,
                "url": step.args.get("url") if isinstance(step.args, dict) else None,
                "destination": step.args.get("destination") if isinstance(step.args, dict) else None,
            },
        ).to_dict()
        resume_intel["step_id"] = step.step_id
        resume_intel["tool_name"] = step.tool_name
        prior_for_step = task_orchestrator.record_intel_assessment(existing, resume_intel)
        # Fail closed if previously ASSESSED intelligence degraded to STALE/UNKNOWN before resume.
        if (
            existing.require_intel_before_exec
            and any(a.get("status") == "ASSESSED" for a in prior_for_step)
            and resume_intel.get("status") in ("STALE", "UNKNOWN")
        ):
            return JSONResponse(
                {
                    "error": f"Previously assessed intelligence degraded to {resume_intel.get('status')}",
                    "code": "intel_evidence_invalidated",
                },
                status_code=409,
            )

        try:
            approvals.verify_and_consume(
                nonce=nonce,
                principal_id=existing.principal_id,
                server_id=step.server_id,
                tool_name=step.tool_name,
                args=step.args,
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                session_id=existing.session_id,
                task_id=existing.task_id,
            )
        except ApprovalError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc)), "code": exc.code}, status_code=409)

        has_all_exec = all(st.server_id in executors_map for st in existing.planned_steps[existing.next_step_index:])

        def _exec_resume(st: PlannedStep) -> dict[str, Any]:
            fn = executors_map[st.server_id]
            raw_out = fn(st.tool_name, st.args)
            out_text = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, default=str, ensure_ascii=True)
            inspection = inspect_tool_output(out_text)
            reg_t = registry.get(st.server_id, st.tool_name)
            if existing.session_id and (not inspection.safe or (reg_t is not None and reg_t.output_label != "trusted")):
                sessions.append_segment(
                    existing.session_id,
                    principal,
                    text=inspection.sanitized_text,
                    label=Label.UNTRUSTED,
                    source=f"mcp:{st.server_id}:{st.tool_name}",
                )
            return {"preview": inspection.sanitized_text[:240], "output_safe": inspection.safe}

        def _eval_resume(t_obj, st: PlannedStep) -> tuple[Verdict, str, str]:
            reg_t = registry.get(st.server_id, st.tool_name)
            if reg_t is None:
                return Verdict.BLOCK, "mcp_unregistered_tool", "Unregistered MCP tool denied"
            if lockdown_ctrl.blocks_tier(reg_t.risk_tier):
                return Verdict.BLOCK, "lockdown_engaged", "Global fail-secure lockdown active"
            ok_b, b_code = budget_guard.check_and_record(
                principal_id=existing.principal_id,
                task_id=t_obj.task_id,
                risk_tier=reg_t.risk_tier,
            )
            if not ok_b:
                return Verdict.BLOCK, b_code, f"Execution budget exceeded ({b_code})"
            schema_chk = registry.validate_call(
                server_id=st.server_id,
                tool_name=st.tool_name,
                args=st.args,
            )
            if not schema_chk.allowed:
                return Verdict.BLOCK, schema_chk.reason or "schema_invalid", schema_chk.reason or "Invalid tool arguments"
            step_intel = intel_pipeline.assess_event(
                "task_tool_eval",
                {
                    "server_id": st.server_id,
                    "tool_name": st.tool_name,
                    "risk_tier": reg_t.risk_tier,
                    "url": st.args.get("url") if isinstance(st.args, dict) else None,
                    "destination": st.args.get("destination") if isinstance(st.args, dict) else None,
                },
            ).to_dict()
            step_intel["step_id"] = st.step_id
            step_intel["tool_name"] = st.tool_name
            task_orchestrator.record_intel_assessment(t_obj, step_intel)
            if t_obj.require_intel_before_exec and step_intel.get("status") in ("UNKNOWN", "STALE"):
                return (
                    Verdict.ASK,
                    "intel_assessment_required",
                    f"Required threat-intelligence assessment is {step_intel.get('status')}",
                )
            ctx = TaintedContext()
            if t_obj.session_id:
                s_rec = sessions.get_authorized(t_obj.session_id, principal)
                for seg in s_rec.context.segments:
                    ctx.add(seg)
            dec = evaluator.evaluate(
                ToolCall(st.step_id, st.tool_name, st.args),
                ctx,
                principal_id=existing.principal_id,
                session_id=t_obj.session_id,
                task_id=t_obj.task_id,
            )
            audit_log.record(
                dec,
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                server_id=st.server_id,
            )
            return dec.verdict, dec.rule_id, dec.reason

        def _on_ask_resume(t_obj, st: PlannedStep) -> str | None:
            try:
                tok = approvals.issue(
                    principal_id=existing.principal_id,
                    server_id=st.server_id,
                    tool_name=st.tool_name,
                    args=st.args,
                    policy_version=policy.policy_version,
                    policy_sha256=policy.policy_sha256,
                    session_id=t_obj.session_id or "",
                    task_id=t_obj.task_id,
                    ttl_seconds=600,
                )
                return tok.nonce
            except Exception:
                return None

        task_orchestrator.run_plan(
            existing.task_id,
            existing.planned_steps,
            evaluate_fn=_eval_resume,
            execute_fn=_exec_resume if has_all_exec else (lambda st: f"policy_approved_not_executed:{st.tool_name}"),
            policy_only=not has_all_exec,
            start_index=existing.next_step_index,
            skip_eval_once=True,
            on_ask_fn=_on_ask_resume,
        )
        return JSONResponse(existing.to_dict())

    async def cancel_managed_task(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        tid = request.path_params["task_id"]
        existing = task_orchestrator.get_task(tid)
        if existing is None:
            return JSONResponse({"error": "task not found"}, status_code=404)
        if existing.principal_id != principal.principal_id and principal.role != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        task_orchestrator.cancel_task(tid, reason=f"cancelled_by_{principal.principal_id}")
        return JSONResponse(existing.to_dict())

    async def get_incidents(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        raw_events = [
            {
                "seq": e.seq,
                "timestamp": getattr(e, "timestamp", ""),
                "principal_id": getattr(e, "principal_id", None) or "unknown",
                "session_id": getattr(e, "session_id", None),
                "tool_name": e.tool_name,
                "verdict": e.verdict.value if hasattr(e.verdict, "value") else str(e.verdict),
                "rule_id": e.rule_id,
            }
            for e in audit_log.entries[-200:]
        ]
        incidents = incident_mgr.sync_and_list(raw_events)
        for inc in incidents:
            rag_info = correlate_incident_with_rag(inc, intel_kb)
            inc["matched_advisories"] = rag_info["matched_advisories"]
            inc["intel_assessment"] = intel_pipeline.assess_event("incident_open", inc).to_dict()
        return JSONResponse({"incidents": incidents, "audit_history": incident_mgr.audit_history()[-50:]})

    async def intel_rag_query(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        query = request.query_params.get("q", "").strip()
        raw_limit = request.query_params.get("limit", "5")
        try:
            limit = max(1, min(25, int(raw_limit)))
        except ValueError:
            limit = 5
        return JSONResponse(intel_kb.retrieve_advisory_rag(query, limit=limit))

    async def intel_status_endpoint(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return JSONResponse(feed_ctrl.status())

    async def intel_refresh_endpoint(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            source_name = str(body.get("source", "")).strip()
            records = body.get("records")
            if not isinstance(records, list):
                raise ValueError("records must be a list")
            summary = feed_ctrl.refresh_from_records(source_name=source_name, records=records)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except Exception as exc:
            return JSONResponse({"error": f"refresh_failed: {type(exc).__name__}"}, status_code=500)
        return JSONResponse(summary)

    async def update_incident_status(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        inc_id = request.path_params["incident_id"]
        try:
            body = await request.json()
            new_status = str(body.get("status", ""))
            reason = str(body.get("reason", ""))
            rec = incident_mgr.update_status(
                inc_id,
                new_status=new_status,
                actor_id=principal.principal_id,
                reason=reason,
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except Exception:
            return JSONResponse({"error": "invalid incident status payload"}, status_code=400)
        return JSONResponse(rec)

    async def lockdown_endpoint(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if request.method == "GET":
            return JSONResponse(lockdown_ctrl.status())
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            action = str(body.get("action", "")).strip().lower()
            reason = str(body.get("reason", "admin_action")).strip()
        except Exception:
            return JSONResponse({"error": "invalid lockdown payload"}, status_code=400)
        if action == "engage":
            phase = str(body.get("phase") or "LOCKDOWN").strip().upper()
            lockdown_ctrl.engage(actor_role=principal.role, actor_id=principal.principal_id, reason=reason, phase=phase)
        elif action == "recover":
            # Never trust a client-supplied integrity_verified Boolean. Compute authoritative checks server-side.
            expected_inc = str(body.get("incident_id") or "").strip() or None
            audit_ok = True
            try:
                if hasattr(audit_log, "verify_integrity"):
                    res_v = audit_log.verify_integrity()
                    audit_ok = bool(res_v[0]) if isinstance(res_v, tuple) else bool(res_v)
                elif getattr(audit_log, "durable_integrity", None) is not None:
                    audit_ok = bool(audit_log.durable_integrity)
                elif hasattr(audit_log, "entries"):
                    audit_ok = isinstance(audit_log.entries, list)
                else:
                    audit_ok = False
            except Exception:
                audit_ok = False
            server_checks: dict[str, bool] = {
                "audit_chain_intact": audit_ok,
                "policy_loaded": bool(policy is not None and getattr(policy, "policy_sha256", "")),
                "registry_available": registry is not None,
                "lockdown_state_not_corrupt": lockdown_ctrl.status().get("reason") != "corrupted_lockdown_state",
            }
            try:
                lockdown_ctrl.release(
                    actor_role=principal.role,
                    actor_id=principal.principal_id,
                    reason=reason,
                    expected_incident_id=expected_inc,
                    server_checks=server_checks,
                )
            except ValueError as exc:
                code = "stale_or_mismatched_incident_id" if "incident_id" in str(exc) else "recovery_integrity_failed"
                return JSONResponse(
                    {"error": str(exc), "code": code, "verified_checks": server_checks},
                    status_code=409,
                )
            out = lockdown_ctrl.status()
            out["verified_checks"] = server_checks
            return JSONResponse(out)
        elif action == "release":
            lockdown_ctrl.release(actor_role=principal.role, actor_id=principal.principal_id, reason=reason)
        else:
            return JSONResponse({"error": "action must be 'engage', 'recover', or 'release'"}, status_code=400)
        return JSONResponse(lockdown_ctrl.status())

    async def get_mcp_risk(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        tools = registry.list_tools()
        sid_filter = request.query_params.get("server_id")
        server_ids = [sid_filter] if sid_filter else sorted({t.server_id for t in tools})
        assessments = [
            {
                **assess_mcp_server_risk(sid, tools, intel_index=intel_store),
                "intel_assessment": intel_pipeline.assess_event(
                    "mcp_register",
                    {"server_id": sid, "tool_name": sid},
                ).to_dict(),
            }
            for sid in server_ids
        ]
        return JSONResponse({"servers": assessments})

    async def revoke_credential(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            cred = str(body.get("credential", "")).strip()
            reason = str(body.get("reason", "admin_revocation")).strip()
        except Exception:
            return JSONResponse({"error": "invalid revocation payload"}, status_code=400)
        if not cred:
            return JSONResponse({"error": "credential required"}, status_code=400)
        fp = crl.revoke(cred, revoked_by=principal.principal_id, reason=reason)
        return JSONResponse({"revoked": True, "fingerprint_sha256": fp})

    async def get_agbom(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        return JSONResponse(generate_agbom(policy=policy, registry=registry, intel_index=intel_store))

    async def get_compliance(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        return JSONResponse(
            build_compliance_report(
                authoritative_sessions=not allow_legacy_stateless,
                hmac_audit_enabled=audit_log.integrity_mode == "hmac-sha256",
                default_deny_registry=True,
                bound_approvals_enabled=True,
                ssrf_guard_enabled=True,
                rootless_sandbox_active=False,
            )
        )

    async def get_otlp_export(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        f_dicts = [
            {
                "finding_id": f.finding_id,
                "category": f.category,
                "severity": f.severity,
                "principal_id": f.principal_id,
            }
            for f in behavior.findings[-100:]
        ]
        return JSONResponse(export_otlp_json(list(audit_log.entries[-100:]), f_dicts))

    async def get_stix_export(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        f_dicts = [
            {
                "finding_id": f.finding_id,
                "category": f.category,
                "severity": f.severity,
                "description": f.description,
            }
            for f in behavior.findings[-100:]
        ]
        return JSONResponse(export_stix_bundle(f_dicts))

    async def copilot_investigate(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            req = CopilotQueryIn.model_validate(body)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        f_dicts = [
            {
                "finding_id": f.finding_id,
                "category": f.category,
                "severity": f.severity,
                "principal_id": f.principal_id,
                "description": f.description,
            }
            for f in behavior.findings[-50:]
        ]
        with evidence_lock:
            exec_snapshot = list(execution_evidence[-50:])
        p_nodes: list[dict[str, Any]] = []
        if prov_graph is not None and req.session_id:
            p_nodes = [
                {
                    "node_id": n.node_id,
                    "kind": n.kind,
                    "trust_label": n.trust_label,
                    "source_uri": n.source_uri,
                }
                for n in prov_graph.session_nodes(req.session_id)
            ]
        intel_dicts = (
            [
                {"doc_id": d.doc_id, "title": d.title, "body": d.body}
                for d in intel_store.retrieve("", require_authoritative=False)[-10:]
            ]
            if intel_store is not None
            else []
        )
        rag_res = intel_kb.retrieve_advisory_rag(req.question, limit=5)
        for r in rag_res["results"]:
            intel_dicts.append({"doc_id": r["doc_id"], "title": r["title"], "body": r["excerpt"]})
        ans = SecurityAnalystCopilot().investigate(
            req.question,
            audit_events=list(audit_log.entries[-100:]),
            findings=f_dicts,
            executions=exec_snapshot,
            provenance_nodes=p_nodes,
            intel_docs=intel_dicts,
        )
        return JSONResponse(ans.to_dict())

    async def create_session(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        parent_id: str | None = None
        try:
            raw = await request.body()
            if raw.strip():
                req = SessionCreateIn.model_validate_json(raw)
                parent_id = req.parent_session_id
            rec = sessions.create(principal, parent_session_id=parent_id)
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)
        except (ValidationError, ValueError, OverflowError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse(sessions.snapshot(rec.session_id, principal), status_code=201)

    async def get_session(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        sid = request.path_params["session_id"]
        try:
            return JSONResponse(sessions.snapshot(sid, principal))
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)

    async def add_session_user_input(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        # Only admin / trusted ingress may assert trusted user prompt provenance.
        if principal.role != "admin":
            return JSONResponse(
                {"error": "forbidden: runtime principals cannot assert trusted provenance"},
                status_code=403,
            )
        sid = request.path_params["session_id"]
        try:
            body = await request.json()
            req = SessionInputIn.model_validate(body)
            rec = sessions.append_segment(
                sid,
                principal,
                text=req.text,
                label=Label.TRUSTED,
                source="user",
            )
            if prov_graph is not None:
                prov_graph.add_node(
                    kind="user",
                    source_uri="prompt://user",
                    content=req.text,
                    session_id=sid,
                    task_id="user_prompt",
                    principal_id=principal.principal_id,
                    explicit_label="trusted",
                )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse(sessions.snapshot(rec.session_id, principal))

    async def add_session_untrusted_input(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        sid = request.path_params["session_id"]
        try:
            body = await request.json()
            req = SessionInputIn.model_validate(body)
            rec = sessions.append_segment(
                sid,
                principal,
                text=req.text,
                label=Label.UNTRUSTED,
                source=req.source or "external",
            )
            if prov_graph is not None:
                prov_graph.add_node(
                    kind="mcp_output",
                    source_uri=req.source or "external://input",
                    content=req.text,
                    session_id=sid,
                    task_id="external_input",
                    principal_id=principal.principal_id,
                    explicit_label="untrusted",
                )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except LookupError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=404)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse(sessions.snapshot(rec.session_id, principal))

    async def list_tools(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        server_id = request.query_params.get("server_id")
        entries = registry.list_tools()
        if server_id is not None:
            entries = [e for e in entries if e.server_id == server_id]
        tools_out: list[dict[str, Any]] = []
        for e in entries:
            pol_rule = policy.rule(e.tool_name)
            if pol_rule is None:
                raw_tainted = policy.default_action
                prov_override = True
            else:
                raw_t = pol_rule.get("tainted")
                raw_tainted = (
                    "block"
                    if raw_t is None or str(raw_t).strip() == ""
                    else str(raw_t).strip().lower()
                )
                prov_override = pol_rule.get("provenance_override", True) is not False
            if raw_tainted == "allow":
                default_verdict = "ALLOW"
            elif raw_tainted == "allow_if_args_trusted":
                default_verdict = "ASK"
            elif raw_tainted == "ask":
                default_verdict = "ASK"
            else:
                default_verdict = "BLOCK"
            tools_out.append({
                "server_id": e.server_id,
                "tool_name": e.tool_name,
                "risk_tier": e.risk_tier,
                "output_label": e.output_label,
                "definition_sha256": e.definition_sha256,
                "tainted_action": raw_tainted,
                "provenance_override": prov_override,
                "default_tainted_verdict": default_verdict,
            })
        return JSONResponse({"tools": tools_out})

    async def register_tool(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        try:
            body = await request.json()
            req = ToolRegistrationIn.model_validate(body)
            prev_entry = registry.get(req.server_id, req.tool_name)
            entry = registry.register(
                server_id=req.server_id,
                tool_name=req.tool_name,
                input_schema=req.input_schema,
                risk_tier=req.risk_tier,
                permitted_scopes=req.permitted_scopes,
                sensitive_args=req.sensitive_args,
                output_label=req.output_label,
                provenance_override=req.provenance_override,
            )
            drift = detect_tool_definition_drift(prev_entry, entry) if prev_entry is not None else None
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        except Exception:
            return JSONResponse({"error": "invalid registration request"}, status_code=400)

        resp_body: dict[str, Any] = {
            "server_id": entry.server_id,
            "tool_name": entry.tool_name,
            "risk_tier": entry.risk_tier,
            "definition_sha256": entry.definition_sha256,
            "intel_assessment": intel_pipeline.assess_event(
                "mcp_drift" if drift is not None else "mcp_register",
                {
                    "server_id": entry.server_id,
                    "tool_name": entry.tool_name,
                    "risk_tier": entry.risk_tier,
                    "definition_sha256": entry.definition_sha256,
                },
            ).to_dict(),
        }
        if drift is not None:
            resp_body["drift_detected"] = {
                "severity": drift.severity,
                "changes": list(drift.changes),
                "previous_sha256": drift.previous_sha256,
            }
        return JSONResponse(resp_body)

    def _reject_forged_trust(principal: AuthenticatedPrincipal, segments: list[ContextSegmentIn]) -> JSONResponse | None:
        if allow_legacy_stateless or principal.role == "admin":
            return None
        for seg in segments:
            if str(seg.label).strip().lower() == "trusted":
                return JSONResponse(
                    {
                        "error": "forbidden: forged trusted segment label rejected; use server-side session endpoints",
                        "rule_id": "forged_trust_label",
                        "verdict": "BLOCK",
                    },
                    status_code=403,
                )
        return None

    def _effective_registered_tier(reg_tool: Any, tool_name: str) -> str:
        from firewall.registry import stricter_tier as _st
        existing_rule = policy.rule(tool_name)
        if existing_rule is not None:
            return _st(str(existing_rule.get("tier", "external")), reg_tool.risk_tier)
        return str(reg_tool.risk_tier)

    def _observe_and_persist(
        *,
        principal_id: str,
        session_id: str | None,
        call_obj: ToolCall,
        verdict: str,
        rule_id: str,
        is_tainted: bool,
        taint_roots: list[str],
        best_effort: bool = False,
    ) -> None:
        try:
            nfs = behavior.observe_event(
                principal_id=principal_id,
                session_id=session_id or "stateless",
                call_id=call_obj.call_id,
                tool_name=call_obj.name,
                verdict=verdict,
                rule_id=rule_id,
                is_tainted=is_tainted,
                taint_roots=taint_roots,
            )
            if ops_db is not None:
                for nf in nfs:
                    ops_db.save_finding({
                        "finding_id": nf.finding_id,
                        "category": nf.category,
                        "severity": nf.severity,
                        "principal_id": nf.principal_id,
                        "session_id": nf.session_id,
                        "evidence_call_ids": list(nf.evidence_call_ids),
                        "taint_roots": list(nf.taint_roots),
                        "description": nf.description,
                        "recommended_action": nf.recommended_action,
                        "created_at": nf.created_at,
                    })
        except Exception:
            if not best_effort:
                raise

    def _should_taint_allow(reg_tool: Any, dec: Decision) -> bool:
        """Align single/batch taint and provenance rules for ALLOW decisions.

        - Non-I/O host control-plane UI status updates never taint context.
        - Registered tools taint whenever output_label != 'trusted'.
        - Workspace-grant reads/searches/test commands and approved unfamiliar/dep commands
          bring external repo/command output into context and taint.
        """
        if dec.verdict != Verdict.ALLOW:
            return False
        if dec.rule_id == "host_control_plane_allow":
            return False
        if reg_tool is not None:
            return reg_tool.output_label != "trusted"
        return dec.rule_id in (
            "workspace_read_allow",
            "workspace_search_allow",
            "workspace_test_command_allow",
            "workspace_command_ask",
            "workspace_command_not_granted_ask",
            "workspace_dep_install_ask",
        )

    async def evaluate_single(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            req = EvaluateRequestIn.model_validate(body)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        except Exception:
            return JSONResponse({"error": "invalid evaluate request"}, status_code=400)

        if len(req.segments) > max_segments:
            return JSONResponse(
                {"error": f"context exceeds segment bound ({len(req.segments)} > {max_segments})"},
                status_code=400,
            )

        forged = _reject_forged_trust(principal, req.segments)
        if forged is not None:
            return forged

        def _audit_and_observe_denial(
            *,
            call_obj: ToolCall,
            server_id: str,
            session_id: str | None,
            rule_id: str,
            reason: str,
            is_tainted: bool | None = None,
            taint_roots: list[str] | None = None,
        ) -> tuple[int | None, JSONResponse | None]:
            roots = list(taint_roots) if taint_roots is not None else []
            dec_obj = Decision(
                verdict=Verdict.BLOCK,
                reason=reason,
                rule_id=rule_id,
                tainted_by=roots,
                call=call_obj,
            )
            try:
                seq = audit_log.record(
                    dec_obj,
                    policy_version=policy.policy_version,
                    policy_sha256=policy.policy_sha256,
                    server_id=server_id,
                )
            except Exception as exc:
                _observe_and_persist(
                    principal_id=principal.principal_id,
                    session_id=session_id,
                    call_obj=call_obj,
                    verdict="BLOCK",
                    rule_id="audit_unavailable",
                    is_tainted=is_tainted if is_tainted is not None else True,
                    taint_roots=roots,
                    best_effort=True,
                )
                return None, JSONResponse(
                    {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                    status_code=503,
                )
            if is_tainted is not None:
                eff_tainted = is_tainted
            elif session_id is not None:
                with sessions._lock:
                    rec_t = sessions._sessions.get(session_id)
                    if rec_t is not None and (rec_t.owner_principal_id == principal.principal_id or principal.role == "admin"):
                        eff_tainted = rec_t.context.is_tainted()
                    else:
                        eff_tainted = True
            else:
                eff_tainted = True
            nfs = behavior.observe_event(
                principal_id=principal.principal_id,
                session_id=session_id or "stateless",
                call_id=call_obj.call_id,
                tool_name=call_obj.name,
                verdict="BLOCK",
                rule_id=rule_id,
                is_tainted=eff_tainted,
                taint_roots=roots,
            )
            if ops_db is not None:
                for nf in nfs:
                    ops_db.save_finding({
                        "finding_id": nf.finding_id,
                        "category": nf.category,
                        "severity": nf.severity,
                        "principal_id": nf.principal_id,
                        "session_id": nf.session_id,
                        "evidence_call_ids": list(nf.evidence_call_ids),
                        "taint_roots": list(nf.taint_roots),
                        "description": nf.description,
                        "recommended_action": nf.recommended_action,
                        "created_at": nf.created_at,
                    })
            return seq, None

        call = ToolCall(call_id=req.call_id, name=req.tool_name, args=req.args)

        # Enforce authorized bounded containment before policy evaluation (restrict-only).
        contained, contain_reason = containment_ctrl.check_containment(
            principal_id=principal.principal_id,
            session_id=req.session_id,
            tool_name=req.tool_name,
        )
        if contained:
            seq, err = _audit_and_observe_denial(
                call_obj=call,
                server_id=req.server_id,
                session_id=req.session_id,
                rule_id=contain_reason,
                reason=f"Blocked by authorized containment ({contain_reason})",
            )
            if err is not None:
                return err
            return JSONResponse({
                "verdict": "BLOCK",
                "rule_id": contain_reason,
                "reason": f"Blocked by authorized containment ({contain_reason})",
                "tainted_by": [],
                "policy_version": policy.policy_version,
                "policy_sha256": policy.policy_sha256,
                "audit_seq": seq,
                "session_version": None,
                "context_tainted": True,
            })

        # P14: Snapshot registry validation + host control-plane + workspace grant ONCE
        # so lockdown, rate/budget limits, capability check, taint transition, and policy
        # evaluation all observe the exact same authorization state (eliminates TOCTOU).
        val_pre = registry.validate_call(
            server_id=req.server_id,
            tool_name=req.tool_name,
            args=call.args,
            requested_scope=req.requested_scope,
        )
        reg_pre = val_pre.tool
        is_unreg_pre = val_pre.rule_id == "mcp_unregistered_tool"
        hc_pre = (
            evaluate_host_control_plane(server_id=req.server_id, call=call)
            if is_unreg_pre
            else None
        )
        try:
            ws_pre = (
                ws_grants.evaluate(
                    server_id=req.server_id,
                    call=call,
                    principal_id=principal.principal_id,
                )
                if (is_unreg_pre and hc_pre is None)
                else None
            )
        except Exception as exc:
            return JSONResponse(
                {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                status_code=503,
            )
        pre_ws_dec = hc_pre if hc_pre is not None else ws_pre
        if reg_pre is not None:
            eff_tier = _effective_registered_tier(reg_pre, req.tool_name)
        elif hc_pre is not None:
            eff_tier = "read_only"
        elif ws_pre is not None and ws_pre.rule_id in ("workspace_read_allow", "workspace_search_allow"):
            eff_tier = "read_only"
        elif ws_pre is not None and ws_pre.rule_id in ("workspace_edit_allow", "workspace_test_command_allow"):
            eff_tier = "local_write"
        else:
            eff_tier = "external"
        if lockdown_ctrl.blocks_tier(eff_tier):
            seq, err = _audit_and_observe_denial(
                call_obj=call,
                server_id=req.server_id,
                session_id=req.session_id,
                rule_id="lockdown_engaged",
                reason="Blocked by fail-secure global lockdown",
            )
            if err is not None:
                return err
            return JSONResponse({
                "verdict": "BLOCK",
                "rule_id": "lockdown_engaged",
                "reason": "Blocked by fail-secure global lockdown",
                "tainted_by": [],
                "policy_version": policy.policy_version,
                "policy_sha256": policy.policy_sha256,
                "audit_seq": seq,
                "session_version": None,
                "context_tainted": True,
            })

        # P7: Enforce per-(agent, task) rate limit and execution budget inline before policy evaluation.
        # Deterministic pre-policy BLOCK decisions (workspace rule blocks, invalid host control-plane
        # args, or unregistered tools) still count against rate/task caps to prevent audit flooding,
        # but do not consume external-call budget so callers receive the exact specific denial reason.
        skip_ext_for_ws_block = ws_pre is not None and ws_pre.verdict == Verdict.BLOCK
        skip_ext_for_hc_block = hc_pre is not None and hc_pre.verdict == Verdict.BLOCK
        skip_ext_for_unreg_block = is_unreg_pre and ws_pre is None and hc_pre is None
        consume_external = not (skip_ext_for_ws_block or skip_ext_for_hc_block or skip_ext_for_unreg_block)
        budget_ok, budget_code = budget_guard.check_and_record(
            principal_id=principal.principal_id,
            task_id=req.task_id or req.session_id or "default",
            risk_tier=eff_tier,
            consume_external=consume_external,
        )
        if not budget_ok:
            seq, err = _audit_and_observe_denial(
                call_obj=call,
                server_id=req.server_id,
                session_id=req.session_id,
                rule_id=budget_code,
                reason=f"Blocked by execution budget ({budget_code})",
            )
            if err is not None:
                return err
            return JSONResponse({
                "verdict": "BLOCK",
                "rule_id": budget_code,
                "reason": f"Blocked by execution budget ({budget_code})",
                "tainted_by": [],
                "policy_version": policy.policy_version,
                "policy_sha256": policy.policy_sha256,
                "audit_seq": seq,
                "session_version": None,
                "context_tainted": True,
            })

        # WS12: Enforce scoped task capability if task_id is specified.
        if req.task_id is not None:
            cap_ok, cap_reason = cap_store.authorize(
                principal_id=principal.principal_id,
                task_id=req.task_id,
                tool_name=req.tool_name,
                scope=req.requested_scope,
                risk_tier=eff_tier,
            )
            if not cap_ok:
                seq, err = _audit_and_observe_denial(
                    call_obj=call,
                    server_id=req.server_id,
                    session_id=req.session_id,
                    rule_id="capability_denied",
                    reason=cap_reason,
                )
                if err is not None:
                    return err
                return JSONResponse({
                    "verdict": "BLOCK",
                    "rule_id": "capability_denied",
                    "reason": cap_reason,
                    "tainted_by": [],
                    "policy_version": policy.policy_version,
                    "policy_sha256": policy.policy_sha256,
                    "audit_seq": seq,
                    "session_version": None,
                    "context_tainted": True,
                })

        # Never allow client requests to downgrade enforcement stage below server floor.
        effective_stage = max(stage, int(req.stage))

        if req.session_id is not None:
            with sessions._lock:
                try:
                    rec = sessions.get_authorized(req.session_id, principal)
                except PermissionError as exc:
                    return JSONResponse({"error": scrub_secret_text(str(exc)), "verdict": "BLOCK"}, status_code=403)
                except LookupError as exc:
                    return JSONResponse({"error": scrub_secret_text(str(exc)), "verdict": "BLOCK"}, status_code=404)

                if req.expected_version is not None and rec.version != req.expected_version:
                    return JSONResponse(
                        {
                            "error": f"stale session version ({req.expected_version} != {rec.version})",
                            "verdict": "BLOCK",
                            "rule_id": "stale_session_version",
                        },
                        status_code=409,
                    )

                try:
                    dec, eval_audit_seq = evaluator.evaluate_mcp_with_seq(
                        server_id=req.server_id,
                        call=call,
                        context=rec.context,
                        registry=registry,
                        requested_scope=req.requested_scope,
                        stage=effective_stage,
                        principal_id=principal.principal_id,
                        session_id=req.session_id,
                        task_id=req.task_id,
                        pre_validation=val_pre,
                        pre_workspace_decision=pre_ws_dec,
                    )
                except Exception as exc:
                    return JSONResponse(
                        {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                        status_code=503,
                    )

                # Commit provenance + taint atomically on ALLOW using shared single/batch parity rule.
                if _should_taint_allow(reg_pre, dec):
                    ctx_snap_s = rec.context.snapshot()
                    orig_ver_s = rec.version
                    if prov_graph is not None:
                        try:
                            prov_graph.add_node(
                                kind="mcp_output",
                                source_uri=f"mcp://{req.server_id}/{req.tool_name}",
                                content=f"call_id={req.call_id}",
                                session_id=req.session_id,
                                task_id=req.call_id,
                                principal_id=principal.principal_id,
                                explicit_label="untrusted",
                            )
                        except Exception as exc:
                            rec.context.restore(ctx_snap_s)
                            return JSONResponse(
                                {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                                status_code=503,
                            )
                    try:
                        rec.context.add(
                            rec.context.make_segment(
                                f"tool_output:{req.server_id}:{req.tool_name}",
                                Label.UNTRUSTED,
                                f"server:{req.server_id}:{req.tool_name}",
                            )
                        )
                        rec.version += 1
                        sessions.persist_session(rec)
                    except Exception as exc:
                        rec.context.restore(ctx_snap_s)
                        rec.version = orig_ver_s
                        return JSONResponse(
                            {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                            status_code=503,
                        )

                sess_ver = rec.version
                sess_tainted = rec.context.is_tainted()
        else:
            # Stateless fallback: force UNTRUSTED unless explicit legacy/admin mode is active.
            ctx = (
                _build_legacy_context(req.segments)
                if (allow_legacy_stateless or principal.role == "admin")
                else _build_untrusted_context(req.segments)
            )
            try:
                dec, eval_audit_seq = evaluator.evaluate_mcp_with_seq(
                    server_id=req.server_id,
                    call=call,
                    context=ctx,
                    registry=registry,
                    requested_scope=req.requested_scope,
                    stage=effective_stage,
                    principal_id=principal.principal_id,
                    session_id=req.session_id,
                    task_id=req.task_id,
                    pre_validation=val_pre,
                    pre_workspace_decision=pre_ws_dec,
                )
            except Exception as exc:
                return JSONResponse(
                    {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                    status_code=503,
                )
            sess_ver = None
            sess_tainted = ctx.is_tainted()

        approval_nonce_out: str | None = None
        approval_expires_out: str | None = None
        approval_url_out: str | None = None
        terminal_audit_seq: int | None = eval_audit_seq
        if dec.verdict == Verdict.ASK and not lockdown_ctrl.status()["engaged"]:
            supplied_nonce = req.args.get("_approval_nonce") if isinstance(req.args, dict) else None
            bind_args = {k: v for k, v in call.args.items() if k != "_approval_nonce"} if isinstance(call.args, dict) else {}
            if isinstance(supplied_nonce, str) and supplied_nonce.strip():
                try:
                    approvals.verify_and_consume(
                        nonce=supplied_nonce.strip(),
                        principal_id=principal.principal_id,
                        server_id=req.server_id,
                        tool_name=req.tool_name,
                        args=bind_args,
                        policy_version=policy.policy_version,
                        policy_sha256=policy.policy_sha256,
                        session_id=req.session_id,
                        task_id=req.task_id,
                    )
                    pre_approval_dec = dec
                    nonce_digest = hashlib.sha256(supplied_nonce.strip().encode("utf-8")).hexdigest()[:12]
                    dec = Decision(
                        verdict=Verdict.ALLOW,
                        reason=f"Authorized by approved one-time nonce (sha256:{nonce_digest})",
                        rule_id="approval_nonce_allowed",
                        tainted_by=list(dec.tainted_by),
                        call=call,
                    )
                    promoted_check = Decision(
                        verdict=Verdict.ALLOW,
                        reason=dec.reason,
                        rule_id=pre_approval_dec.rule_id,
                        tainted_by=list(pre_approval_dec.tainted_by),
                        call=call,
                    )
                    should_taint_promoted = _should_taint_allow(reg_pre, promoted_check)
                    if req.session_id is not None and should_taint_promoted:
                        with sessions._lock:
                            rec_ap = sessions.get_authorized(req.session_id, principal)
                            ctx_snap_ap = rec_ap.context.snapshot()
                            orig_ver_ap = rec_ap.version
                            if prov_graph is not None:
                                try:
                                    prov_graph.add_node(
                                        kind="mcp_output",
                                        source_uri=f"mcp://{req.server_id}/{req.tool_name}",
                                        content=f"call_id={req.call_id}",
                                        session_id=req.session_id,
                                        task_id=req.call_id,
                                        principal_id=principal.principal_id,
                                        explicit_label="untrusted",
                                    )
                                except Exception as exc:
                                    comp = Decision(
                                        verdict=Verdict.BLOCK,
                                        reason=f"Approval aborted: provenance unavailable ({type(exc).__name__})",
                                        rule_id="approval_provenance_unavailable",
                                        tainted_by=list(pre_approval_dec.tainted_by),
                                        call=call,
                                    )
                                    try:
                                        audit_log.record(comp, policy_version=policy.policy_version, policy_sha256=policy.policy_sha256, server_id=req.server_id)
                                    except Exception:
                                        pass
                                    _observe_and_persist(
                                        principal_id=principal.principal_id,
                                        session_id=req.session_id,
                                        call_obj=call,
                                        verdict="BLOCK",
                                        rule_id="approval_provenance_unavailable",
                                        is_tainted=sess_tainted,
                                        taint_roots=comp.tainted_by,
                                    )
                                    return JSONResponse(
                                        {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                                        status_code=503,
                                    )
                            try:
                                rec_ap.context.add(
                                    rec_ap.context.make_segment(
                                        f"tool_output:{req.server_id}:{req.tool_name}",
                                        Label.UNTRUSTED,
                                        f"server:{req.server_id}:{req.tool_name}",
                                    )
                                )
                                rec_ap.version += 1
                                sessions.persist_session(rec_ap)
                            except Exception as exc:
                                rec_ap.context.restore(ctx_snap_ap)
                                rec_ap.version = orig_ver_ap
                                comp_p = Decision(
                                    verdict=Verdict.BLOCK,
                                    reason=f"Approval aborted: session persistence unavailable ({type(exc).__name__})",
                                    rule_id="approval_persist_unavailable",
                                    tainted_by=list(pre_approval_dec.tainted_by),
                                    call=call,
                                )
                                try:
                                    audit_log.record(comp_p, policy_version=policy.policy_version, policy_sha256=policy.policy_sha256, server_id=req.server_id)
                                except Exception:
                                    pass
                                _observe_and_persist(
                                    principal_id=principal.principal_id,
                                    session_id=req.session_id,
                                    call_obj=call,
                                    verdict="BLOCK",
                                    rule_id="approval_persist_unavailable",
                                    is_tainted=sess_tainted,
                                    taint_roots=comp_p.tainted_by,
                                )
                                return JSONResponse(
                                    {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                                    status_code=503,
                                )
                            sess_ver = rec_ap.version
                            sess_tainted = rec_ap.context.is_tainted()
                    try:
                        terminal_audit_seq = audit_log.record(
                            dec,
                            policy_version=policy.policy_version,
                            policy_sha256=policy.policy_sha256,
                            server_id=req.server_id,
                        )
                    except Exception as exc:
                        _observe_and_persist(
                            principal_id=principal.principal_id,
                            session_id=req.session_id,
                            call_obj=call,
                            verdict="BLOCK",
                            rule_id="audit_unavailable",
                            is_tainted=sess_tainted,
                            taint_roots=list(dec.tainted_by),
                            best_effort=True,
                        )
                        return JSONResponse(
                            {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                            status_code=503,
                        )
                except ApprovalError as exc:
                    dec = Decision(
                        verdict=Verdict.BLOCK,
                        reason=f"Approval rejected: {exc}",
                        rule_id=exc.code or "approval_nonce_rejected",
                        tainted_by=list(dec.tainted_by),
                        call=call,
                    )
                    try:
                        terminal_audit_seq = audit_log.record(
                            dec,
                            policy_version=policy.policy_version,
                            policy_sha256=policy.policy_sha256,
                            server_id=req.server_id,
                        )
                    except Exception as exc_a:
                        _observe_and_persist(
                            principal_id=principal.principal_id,
                            session_id=req.session_id,
                            call_obj=call,
                            verdict="BLOCK",
                            rule_id="audit_unavailable",
                            is_tainted=sess_tainted,
                            taint_roots=list(dec.tainted_by),
                            best_effort=True,
                        )
                        return JSONResponse(
                            {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc_a).__name__}", "verdict": "BLOCK"},
                            status_code=503,
                        )
            else:
                try:
                    pending_tok = approvals.issue(
                        principal_id=principal.principal_id,
                        server_id=req.server_id,
                        tool_name=req.tool_name,
                        args=bind_args,
                        policy_version=policy.policy_version,
                        policy_sha256=policy.policy_sha256,
                        session_id=req.session_id,
                        task_id=req.task_id,
                        ttl_seconds=300,
                    )
                    approval_nonce_out = pending_tok.nonce
                    approval_expires_out = pending_tok.expires_at
                    import os as _os
                    approval_url_out = _os.environ.get("AGENTFIREWALL_APPROVAL_URL", "http://127.0.0.1:3000/approvals")
                except Exception:
                    dec = Decision(
                        verdict=Verdict.BLOCK,
                        reason="Approval bridge unavailable; failing closed",
                        rule_id="approval_bridge_fail_closed",
                        tainted_by=list(dec.tainted_by),
                        call=call,
                    )
                    try:
                        terminal_audit_seq = audit_log.record(
                            dec,
                            policy_version=policy.policy_version,
                            policy_sha256=policy.policy_sha256,
                            server_id=req.server_id,
                        )
                    except Exception as exc_b:
                        _observe_and_persist(
                            principal_id=principal.principal_id,
                            session_id=req.session_id,
                            call_obj=call,
                            verdict="BLOCK",
                            rule_id="audit_unavailable",
                            is_tainted=sess_tainted,
                            taint_roots=list(dec.tainted_by),
                            best_effort=True,
                        )
                        return JSONResponse(
                            {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc_b).__name__}", "verdict": "BLOCK"},
                            status_code=503,
                        )

        # Observe the TERMINAL decision after approval promotion/rejection (not pre-nonce ASK).
        _observe_and_persist(
            principal_id=principal.principal_id,
            session_id=req.session_id,
            call_obj=call,
            verdict=dec.verdict.value,
            rule_id=dec.rule_id,
            is_tainted=sess_tainted,
            taint_roots=dec.tainted_by,
        )

        active_mode = automation_store.get_config().mode.value
        eff_layer = "best_effort_hook" if req.server_id == "antigravity" else "blocked_pre_execution"
        explanation = explain_decision(
            dec,
            server_id=req.server_id,
            automation_mode=active_mode,
            enforcement_layer=eff_layer,
        )
        response_payload: dict[str, Any] = {
            "verdict": dec.verdict.value,
            "rule_id": dec.rule_id,
            "reason": scrub_secret_text(dec.reason),
            "tainted_by": list(dec.tainted_by),
            "policy_version": policy.policy_version,
            "policy_sha256": policy.policy_sha256,
            "audit_seq": terminal_audit_seq,
            "session_version": sess_ver,
            "context_tainted": sess_tainted,
            "automation_mode": active_mode,
            "enforcement_layer": explanation.enforcement_layer,
            "explanation": explanation.to_dict(),
        }
        if approval_nonce_out is not None:
            response_payload["approval_nonce"] = approval_nonce_out
            response_payload["approval_expires_at"] = approval_expires_out
            response_payload["approval_url"] = approval_url_out
        return JSONResponse(response_payload)

    async def evaluate_batch(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            body = await request.json()
            req = EvaluateBatchRequestIn.model_validate(body)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        except Exception:
            return JSONResponse({"error": "invalid batch request"}, status_code=400)

        cap = min(max(1, req.max_steps), max_batch_steps)
        if len(req.steps) > cap:
            return JSONResponse(
                {"error": f"batch exceeds step cap ({len(req.steps)} > {cap})"},
                status_code=400,
            )
        if len(req.segments) > max_segments:
            return JSONResponse(
                {"error": f"context exceeds segment bound ({len(req.segments)} > {max_segments})"},
                status_code=400,
            )

        forged = _reject_forged_trust(principal, req.segments)
        if forged is not None:
            return forged

        effective_stage = max(stage, int(req.stage))
        step_decisions: list[dict[str, Any]] = []

        def _run_steps(target_ctx: TaintedContext) -> JSONResponse | None:
            ctx_snapshot = target_ctx.snapshot()
            pending_prov_nodes: list[dict[str, str]] = []

            def _persist_nfs(nfs: list[Any]) -> None:
                if ops_db is not None:
                    for nf in nfs:
                        ops_db.save_finding({
                            "finding_id": nf.finding_id,
                            "category": nf.category,
                            "severity": nf.severity,
                            "principal_id": nf.principal_id,
                            "session_id": nf.session_id,
                            "evidence_call_ids": list(nf.evidence_call_ids),
                            "taint_roots": list(nf.taint_roots),
                            "description": nf.description,
                            "recommended_action": nf.recommended_action,
                            "created_at": nf.created_at,
                        })

            for idx, step in enumerate(req.steps):
                call = ToolCall(call_id=step.call_id or f"batch_{idx + 1}", name=step.tool_name, args=step.args)

                # R2 Fix #1 & #5: Enforce containment and capability checks identically inside batch!
                contained, contain_reason = containment_ctrl.check_containment(
                    principal_id=principal.principal_id,
                    session_id=req.session_id,
                    tool_name=step.tool_name,
                )
                if contained:
                    dec_c = Decision(
                        verdict=Verdict.BLOCK,
                        reason=f"Blocked by authorized containment ({contain_reason})",
                        rule_id=contain_reason,
                        tainted_by=target_ctx.tainted_ids(),
                        call=call,
                    )
                    try:
                        audit_log.record(
                            dec_c,
                            policy_version=policy.policy_version,
                            policy_sha256=policy.policy_sha256,
                            server_id=step.server_id,
                        )
                    except Exception as exc:
                        target_ctx.restore(ctx_snapshot)
                        _observe_and_persist(
                            principal_id=principal.principal_id,
                            session_id=req.session_id,
                            call_obj=call,
                            verdict="BLOCK",
                            rule_id="audit_unavailable",
                            is_tainted=True,
                            taint_roots=list(dec_c.tainted_by),
                            best_effort=True,
                        )
                        return JSONResponse(
                            {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                            status_code=503,
                        )
                    nfs_c = behavior.observe_event(
                        principal_id=principal.principal_id,
                        session_id=req.session_id or "stateless",
                        call_id=call.call_id,
                        tool_name=call.name,
                        verdict="BLOCK",
                        rule_id=contain_reason,
                        is_tainted=True,
                    )
                    _persist_nfs(nfs_c)
                    step_decisions.append({
                        "call_id": call.call_id,
                        "verdict": "BLOCK",
                        "rule_id": contain_reason,
                        "reason": dec_c.reason,
                        "tainted_by": list(dec_c.tainted_by),
                        "policy_version": policy.policy_version,
                        "policy_sha256": policy.policy_sha256,
                    })
                    continue

                # P14 & P7 parity: Single snapshot per step eliminates TOCTOU across
                # lockdown, rate/budget, capability, evaluation, taint, and provenance.
                val_pre_b = registry.validate_call(
                    server_id=step.server_id,
                    tool_name=step.tool_name,
                    args=call.args,
                    requested_scope=step.requested_scope,
                )
                reg_batch = val_pre_b.tool
                is_unreg_b = val_pre_b.rule_id == "mcp_unregistered_tool"
                hc_pre_b = (
                    evaluate_host_control_plane(server_id=step.server_id, call=call)
                    if is_unreg_b
                    else None
                )
                try:
                    ws_pre_b = (
                        ws_grants.evaluate(
                            server_id=step.server_id,
                            call=call,
                            principal_id=principal.principal_id,
                        )
                        if (is_unreg_b and hc_pre_b is None)
                        else None
                    )
                except Exception as exc:
                    target_ctx.restore(ctx_snapshot)
                    return JSONResponse(
                        {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                        status_code=503,
                    )
                pre_ws_b = hc_pre_b if hc_pre_b is not None else ws_pre_b
                if reg_batch is not None:
                    batch_tier = _effective_registered_tier(reg_batch, step.tool_name)
                elif hc_pre_b is not None:
                    batch_tier = "read_only"
                elif ws_pre_b is not None and ws_pre_b.rule_id in ("workspace_read_allow", "workspace_search_allow"):
                    batch_tier = "read_only"
                elif ws_pre_b is not None and ws_pre_b.rule_id in ("workspace_edit_allow", "workspace_test_command_allow"):
                    batch_tier = "local_write"
                else:
                    batch_tier = "external"
                skip_ext_b = (
                    (ws_pre_b is not None and ws_pre_b.verdict == Verdict.BLOCK)
                    or (hc_pre_b is not None and hc_pre_b.verdict == Verdict.BLOCK)
                    or (is_unreg_b and ws_pre_b is None and hc_pre_b is None)
                )
                inline_block_rule: str | None = None
                inline_block_reason = ""
                if lockdown_ctrl.blocks_tier(batch_tier):
                    inline_block_rule = "lockdown_engaged"
                    inline_block_reason = "Blocked by fail-secure global lockdown"
                else:
                    b_ok, b_code = budget_guard.check_and_record(
                        principal_id=principal.principal_id,
                        task_id=step.task_id or req.session_id or "default",
                        risk_tier=batch_tier,
                        consume_external=not skip_ext_b,
                    )
                    if not b_ok:
                        inline_block_rule = b_code
                        inline_block_reason = f"Blocked by execution budget ({b_code})"

                if inline_block_rule is not None:
                    dec_lb = Decision(
                        verdict=Verdict.BLOCK,
                        reason=inline_block_reason,
                        rule_id=inline_block_rule,
                        tainted_by=target_ctx.tainted_ids(),
                        call=call,
                    )
                    try:
                        audit_log.record(
                            dec_lb,
                            policy_version=policy.policy_version,
                            policy_sha256=policy.policy_sha256,
                            server_id=step.server_id,
                        )
                    except Exception as exc:
                        was_tainted_lb = target_ctx.is_tainted()
                        target_ctx.restore(ctx_snapshot)
                        _observe_and_persist(
                            principal_id=principal.principal_id,
                            session_id=req.session_id,
                            call_obj=call,
                            verdict="BLOCK",
                            rule_id="audit_unavailable",
                            is_tainted=was_tainted_lb,
                            taint_roots=list(dec_lb.tainted_by),
                            best_effort=True,
                        )
                        return JSONResponse(
                            {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                            status_code=503,
                        )
                    nfs_lb = behavior.observe_event(
                        principal_id=principal.principal_id,
                        session_id=req.session_id or "stateless",
                        call_id=call.call_id,
                        tool_name=call.name,
                        verdict="BLOCK",
                        rule_id=inline_block_rule,
                        is_tainted=target_ctx.is_tainted(),
                        taint_roots=dec_lb.tainted_by,
                    )
                    _persist_nfs(nfs_lb)
                    step_decisions.append({
                        "call_id": call.call_id,
                        "verdict": "BLOCK",
                        "rule_id": inline_block_rule,
                        "reason": inline_block_reason,
                        "tainted_by": list(dec_lb.tainted_by),
                        "policy_version": policy.policy_version,
                        "policy_sha256": policy.policy_sha256,
                    })
                    continue

                if step.task_id is not None:
                    cap_ok, cap_reason = cap_store.authorize(
                        principal_id=principal.principal_id,
                        task_id=step.task_id,
                        tool_name=step.tool_name,
                        scope=step.requested_scope,
                        risk_tier=batch_tier,
                    )
                    if not cap_ok:
                        dec_cap = Decision(
                            verdict=Verdict.BLOCK,
                            reason=cap_reason,
                            rule_id="capability_denied",
                            tainted_by=target_ctx.tainted_ids(),
                            call=call,
                        )
                        try:
                            audit_log.record(
                                dec_cap,
                                policy_version=policy.policy_version,
                                policy_sha256=policy.policy_sha256,
                                server_id=step.server_id,
                            )
                        except Exception as exc:
                            was_tainted_cap = target_ctx.is_tainted()
                            target_ctx.restore(ctx_snapshot)
                            _observe_and_persist(
                                principal_id=principal.principal_id,
                                session_id=req.session_id,
                                call_obj=call,
                                verdict="BLOCK",
                                rule_id="audit_unavailable",
                                is_tainted=was_tainted_cap,
                                taint_roots=list(dec_cap.tainted_by),
                                best_effort=True,
                            )
                            return JSONResponse(
                                {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                                status_code=503,
                            )
                        nfs_cap = behavior.observe_event(
                            principal_id=principal.principal_id,
                            session_id=req.session_id or "stateless",
                            call_id=call.call_id,
                            tool_name=call.name,
                            verdict="BLOCK",
                            rule_id="capability_denied",
                            is_tainted=target_ctx.is_tainted(),
                        )
                        _persist_nfs(nfs_cap)
                        step_decisions.append({
                            "call_id": call.call_id,
                            "verdict": "BLOCK",
                            "rule_id": "capability_denied",
                            "reason": cap_reason,
                            "tainted_by": list(dec_cap.tainted_by),
                            "policy_version": policy.policy_version,
                            "policy_sha256": policy.policy_sha256,
                        })
                        continue

                try:
                    dec = evaluator.evaluate_mcp(
                        server_id=step.server_id,
                        call=call,
                        context=target_ctx,
                        registry=registry,
                        requested_scope=step.requested_scope,
                        stage=effective_stage,
                        principal_id=principal.principal_id,
                        session_id=req.session_id,
                        task_id=step.task_id,
                        pre_validation=val_pre_b,
                        pre_workspace_decision=pre_ws_b,
                    )
                except Exception as exc:
                    target_ctx.restore(ctx_snapshot)
                    return JSONResponse(
                        {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                        status_code=503,
                    )

                new_nfs = behavior.observe_event(
                    principal_id=principal.principal_id,
                    session_id=req.session_id or "stateless",
                    call_id=call.call_id,
                    tool_name=call.name,
                    verdict=dec.verdict.value,
                    rule_id=dec.rule_id,
                    is_tainted=target_ctx.is_tainted(),
                    taint_roots=dec.tainted_by,
                )
                _persist_nfs(new_nfs)

                step_decisions.append({
                    "call_id": call.call_id,
                    "verdict": dec.verdict.value,
                    "rule_id": dec.rule_id,
                    "reason": scrub_secret_text(dec.reason),
                    "tainted_by": list(dec.tainted_by),
                    "policy_version": policy.policy_version,
                    "policy_sha256": policy.policy_sha256,
                })
                if _should_taint_allow(reg_batch, dec):
                    target_ctx.add(
                        target_ctx.make_segment(
                            f"tool_output:{step.server_id}:{step.tool_name}",
                            Label.UNTRUSTED,
                            f"server:{step.server_id}:{step.tool_name}",
                        )
                    )
                    if prov_graph is not None and req.session_id is not None:
                        pending_prov_nodes.append({
                            "source_uri": f"mcp://{step.server_id}/{step.tool_name}",
                            "content": f"call_id={call.call_id}",
                            "task_id": step.task_id or call.call_id,
                        })
            if prov_graph is not None and req.session_id is not None and pending_prov_nodes:
                try:
                    prov_graph.add_nodes_batch([
                        {
                            "kind": "mcp_output",
                            "source_uri": pn["source_uri"],
                            "content": pn["content"],
                            "session_id": req.session_id,
                            "task_id": pn["task_id"],
                            "principal_id": principal.principal_id,
                            "explicit_label": "untrusted",
                        }
                        for pn in pending_prov_nodes
                    ])
                except Exception as exc:
                    target_ctx.restore(ctx_snapshot)
                    return JSONResponse(
                        {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                        status_code=503,
                    )
            return None

        if req.session_id is not None:
            with sessions._lock:
                try:
                    rec = sessions.get_authorized(req.session_id, principal)
                except PermissionError as exc:
                    return JSONResponse({"error": scrub_secret_text(str(exc)), "verdict": "BLOCK"}, status_code=403)
                except LookupError as exc:
                    return JSONResponse({"error": scrub_secret_text(str(exc)), "verdict": "BLOCK"}, status_code=404)
                batch_snap = rec.context.snapshot()
                batch_orig_ver = rec.version
                err_resp = _run_steps(rec.context)
                if err_resp is not None:
                    return err_resp
                try:
                    rec.version += 1
                    sessions.persist_session(rec)
                except Exception as exc:
                    rec.context.restore(batch_snap)
                    rec.version = batch_orig_ver
                    return JSONResponse(
                        {"error": f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}", "verdict": "BLOCK"},
                        status_code=503,
                    )
                is_tainted = rec.context.is_tainted()
                sess_ver = rec.version
        else:
            ctx = (
                _build_legacy_context(req.segments)
                if (allow_legacy_stateless or principal.role == "admin")
                else _build_untrusted_context(req.segments)
            )
            err_resp = _run_steps(ctx)
            if err_resp is not None:
                return err_resp
            is_tainted = ctx.is_tainted()
            sess_ver = None

        return JSONResponse({
            "results": step_decisions,
            "context_tainted": is_tainted,
            "session_version": sess_ver,
            "policy_version": policy.policy_version,
            "policy_sha256": policy.policy_sha256,
        })

    async def list_workspace_grants(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        pid = request.query_params.get("principal_id")
        include_inactive = request.query_params.get("include_inactive", "true").lower() != "false"
        items = ws_grants.list_grants(principal_id=pid, include_inactive=include_inactive)
        return JSONResponse({"grants": [g.to_dict() for g in items]})

    async def create_workspace_grant(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        if lockdown_ctrl.status()["engaged"]:
            return JSONResponse(
                {"error": "Global fail-secure lockdown active; workspace grants suspended", "code": "lockdown_engaged"},
                status_code=403,
            )
        if ws_grants._integrity_key is None:
            return JSONResponse(
                {
                    "error": "Workspace grant integrity key (AUDIT_HMAC_KEY) is not configured; refusing to create unauthenticated grant",
                    "code": "integrity_key_required",
                },
                status_code=503,
            )
        approver, err = await _require_operator_session(request)
        if err is not None:
            return err
        assert approver is not None
        try:
            body = await request.json()
            req = WorkspaceGrantCreateIn.model_validate(body)
            kwargs: dict[str, Any] = {
                "principal_id": req.principal_id,
                "workspace_root": req.workspace_root,
                "allowed_server_ids": req.allowed_server_ids,
                "allowed_operations": req.allowed_operations,
                "allowed_tools": req.allowed_tools,
                "approver_id": approver,
                "ttl_seconds": req.ttl_seconds,
            }
            if req.allowed_test_commands is not None:
                kwargs["allowed_test_commands"] = req.allowed_test_commands
            grant = ws_grants.issue_grant(**kwargs)
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse({"grant": grant.to_dict()}, status_code=201)

    async def revoke_workspace_grant(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        approver, err = await _require_operator_session(request)
        if err is not None:
            return err
        assert approver is not None
        gid = request.path_params["grant_id"]
        ok = ws_grants.revoke_grant(gid, reason=f"revoked by {approver}")
        if not ok:
            return JSONResponse({"error": "workspace grant not found"}, status_code=404)
        return JSONResponse({"revoked": True, "grant_id": gid})

    async def get_automation_boundaries(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        scope_key = request.query_params.get("scope_key")
        pid = request.query_params.get("principal_id")
        return JSONResponse(automation_store.status(principal_id=pid, scope_key=scope_key))

    async def update_automation_boundaries(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        approver, err = await _require_operator_session(request)
        if err is not None:
            return err
        assert approver is not None
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("Request body must be a JSON object")
            req = AutomationBoundaryUpdateIn.model_validate(body)
            current = automation_store.get_config()
            target_mode_val = (req.mode or current.mode.value).strip().lower()
            _mode_rank = {"assistive": 0, "supervised": 1, "bounded": 2}
            if lockdown_ctrl.status()["engaged"] and _mode_rank.get(target_mode_val, 2) > _mode_rank.get(current.mode.value, 1):
                return JSONResponse(
                    {"error": "Global fail-secure lockdown active; loosening automation mode suspended", "code": "lockdown_engaged"},
                    status_code=403,
                )
            base = preset_for_mode(
                req.mode if req.mode is not None else current.mode,
                updated_by=approver,
                max_duration_seconds=req.max_duration_seconds,
                max_scope_steps=req.max_scope_steps,
                allowed_server_ids=req.allowed_server_ids if req.allowed_server_ids is not None else current.allowed_server_ids,
                allowed_workspace_roots=req.allowed_workspace_roots if req.allowed_workspace_roots is not None else current.allowed_workspace_roots,
                with_expiry=req.with_expiry,
            )
            merged_overrides = dict(base.device_privacy_overrides)
            if req.device_privacy_overrides is not None:
                for k, v in req.device_privacy_overrides.items():
                    merged_overrides[str(k).strip().lower()] = str(v).strip().upper()
            updated = AutomationBoundaryConfig(
                mode=base.mode,
                workspace_access=req.workspace_access.strip().lower() if req.workspace_access else base.workspace_access,
                shell_execution=req.shell_execution.strip().lower() if req.shell_execution else base.shell_execution,
                mcp_tools=req.mcp_tools.strip().lower() if req.mcp_tools else base.mcp_tools,
                sensitive_operations=req.sensitive_operations.strip().lower() if req.sensitive_operations else base.sensitive_operations,
                destructive_actions=req.destructive_actions.strip().lower() if req.destructive_actions else base.destructive_actions,
                allowed_server_ids=base.allowed_server_ids,
                allowed_workspace_roots=base.allowed_workspace_roots,
                max_duration_seconds=base.max_duration_seconds,
                expires_at=base.expires_at,
                max_scope_steps=base.max_scope_steps,
                device_privacy_overrides=merged_overrides,
                updated_by=approver,
            )
            automation_store.set_config(updated, reset_counters=True)
            audit_log.record(
                Decision(
                    verdict=Verdict.ALLOW,
                    reason=f"Automation boundary updated to mode='{updated.mode.value}' by operator '{approver}'",
                    rule_id="automation_boundary_updated",
                    tainted_by=[],
                    call=ToolCall(call_id=f"ab-{secrets.token_hex(4)}", name="automation_boundaries", args={"mode": updated.mode.value}),
                ),
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                server_id="agentfirewall-admin",
            )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse(automation_store.status())

    async def get_device_privacy_status(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        include_inactive = request.query_params.get("include_inactive", "false").lower() == "true"
        defaults = {cap.value: v.value for cap, v in DEFAULT_CAPABILITY_VERDICTS.items()}
        boundary_cfg = automation_store.get_config()
        _vrank = {"ALLOW": 0, "ASK": 1, "BLOCK": 2}
        effective: dict[str, str] = {}
        for cap in DeviceCapability:
            pol_v = evaluator.device_privacy.policy.verdict_for(cap).value
            ovr_v = boundary_cfg.device_privacy_overrides.get(cap.value)
            if ovr_v is not None and _vrank.get(ovr_v, 2) > _vrank.get(pol_v, 2):
                effective[cap.value] = ovr_v
            else:
                effective[cap.value] = pol_v
        return JSONResponse({
            "defaults": defaults,
            "block_default_capabilities": sorted(c.value for c in BLOCK_DEFAULT_CAPABILITIES),
            "effective_verdicts": effective,
            "active_grants": evaluator.device_privacy.grants.list_grants(include_inactive=include_inactive),
            "override_history": evaluator.device_privacy.policy.override_history(),
            "enforcement_matrix": [
                row for row in ENFORCEMENT_BOUNDARY_MATRIX
                if row["capability"] in (
                    "agent_screenshots_and_recording",
                    "camera_and_microphone_access",
                    "clipboard_reads",
                    "keylogging_and_input_monitoring",
                    "credential_access_and_exfiltration",
                    "unproxied_os_native_apps",
                )
            ],
        })

    async def create_device_privacy_grant(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        if lockdown_ctrl.status()["engaged"]:
            return JSONResponse(
                {"error": "Global fail-secure lockdown active; device privacy grants suspended", "code": "lockdown_engaged"},
                status_code=403,
            )
        approver, err = await _require_operator_session(request)
        if err is not None:
            return err
        assert approver is not None
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("Request body must be a JSON object")
            req = DevicePrivacyGrantCreateIn.model_validate(body)
            cap = DeviceCapability(req.capability.strip().lower())
            grant, raw_tok = evaluator.device_privacy.grants.issue_grant(
                principal_id=req.principal_id,
                session_id=req.session_id,
                capability=cap,
                purpose=req.purpose,
                resource=req.resource,
                task_id=req.task_id,
                issued_by=approver,
                ttl_seconds=req.ttl_seconds,
                max_uses=req.max_uses,
            )
            audit_log.record(
                Decision(
                    verdict=Verdict.ALLOW,
                    reason=f"Device privacy grant '{grant.grant_id}' issued for '{cap.value}' by '{approver}'",
                    rule_id="device_privacy_grant_issued",
                    tainted_by=[],
                    call=ToolCall(call_id=f"dpg-{secrets.token_hex(4)}", name="device_privacy_grants", args={"capability": cap.value, "resource": grant.resource}),
                ),
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                server_id="agentfirewall-admin",
            )
        except PermissionError as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=403)
        except (ValidationError, ValueError) as exc:
            return JSONResponse({"error": scrub_secret_text(str(exc))}, status_code=400)
        return JSONResponse({"grant": grant.public_dict(), "approval_token": raw_tok}, status_code=201)

    async def revoke_device_privacy_grant(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.role != "admin":
            return JSONResponse({"error": "forbidden: admin token required"}, status_code=403)
        approver, err = await _require_operator_session(request)
        if err is not None:
            return err
        assert approver is not None
        gid = request.path_params["grant_id"]
        ok = evaluator.device_privacy.grants.revoke_grant(gid, revoked_by=approver, reason=f"revoked by {approver}")
        if not ok:
            return JSONResponse({"error": "device privacy grant not found"}, status_code=404)
        audit_log.record(
            Decision(
                verdict=Verdict.ALLOW,
                reason=f"Device privacy grant '{gid}' revoked by '{approver}'",
                rule_id="device_privacy_grant_revoked",
                tainted_by=[],
                call=ToolCall(call_id=f"dpg-rev-{secrets.token_hex(4)}", name="device_privacy_grants", args={"grant_id": gid}),
            ),
            policy_version=policy.policy_version,
            policy_sha256=policy.policy_sha256,
            server_id="agentfirewall-admin",
        )
        return JSONResponse({"revoked": True, "grant_id": gid})

    async def get_isolation_capabilities(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        dev_status = probe_os_device_isolation()
        return JSONResponse({
            "host_capabilities": host_isolation_capabilities(dev_status=dev_status),
            "os_device_isolation": dev_status.to_dict(),
            "os_device_enforcement_matrix": list(OS_DEVICE_ENFORCEMENT_MATRIX),
            "enforcement_matrix": list(ENFORCEMENT_BOUNDARY_MATRIX),
        })

    async def get_consumer_ai_status(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        limit_raw = request.query_params.get("limit", "25")
        try:
            limit_val = max(1, min(100, int(limit_raw)))
        except ValueError:
            limit_val = 25
        return JSONResponse(consumer_ai_registry.status(limit=limit_val))

    async def post_consumer_ai_event(request: Request) -> JSONResponse:
        principal = _authenticate(request)
        if principal is None:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if not consumer_ai_registry.allow_principal(principal.principal_id):
            return JSONResponse({"error": "rate limit exceeded for consumer AI events"}, status_code=429)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("Request body must be a JSON object")
            evt = ConsumerAIEventIn.model_validate(body)
        except ValidationError as exc:
            # Never reflect rejected input_value (may contain raw prompt/PII) in 400 body.
            safe_errors = [
                {"loc": list(err.get("loc", ())), "type": err.get("type", "invalid")}
                for err in exc.errors(include_input=False)
            ]
            return JSONResponse(
                {"error": "Invalid metadata-only consumer AI event", "details": safe_errors},
                status_code=400,
            )
        except ValueError:
            return JSONResponse({"error": "Invalid JSON object payload"}, status_code=400)
        rec = consumer_ai_registry.record_event(evt)
        if evt.surface != "heartbeat" and evt.verdict in ("BLOCK", "ASK"):
            audit_log.record(
                Decision(
                    verdict=Verdict.BLOCK if evt.verdict == "BLOCK" else Verdict.ASK,
                    reason=f"Consumer AI ({evt.provider_id}/{evt.surface}): {evt.summary or evt.action}",
                    rule_id=f"consumer_ai_{evt.provider_id}_{(evt.rule_ids[0] if evt.rule_ids else evt.action)[:48]}",
                    tainted_by=[],
                    call=ToolCall(
                        call_id=evt.event_id,
                        name=f"consumer_ai.{evt.provider_id}",
                        args={"surface": evt.surface, "action": evt.action, "finding_count": evt.finding_count},
                    ),
                ),
                policy_version=policy.policy_version,
                policy_sha256=policy.policy_sha256,
                server_id="consumer-ai-mv3-guard",
            )
        return JSONResponse({"accepted": True, "event": rec}, status_code=202)

    app = Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/v1/consumer-ai/status", get_consumer_ai_status, methods=["GET"]),
            Route("/v1/consumer-ai/events", post_consumer_ai_event, methods=["POST"]),
            Route("/v1/audit", audit_feed, methods=["GET"]),
            Route("/v1/workspace-grants", list_workspace_grants, methods=["GET"]),
            Route("/v1/workspace-grants", create_workspace_grant, methods=["POST"]),
            Route("/v1/workspace-grants/{grant_id}/revoke", revoke_workspace_grant, methods=["POST"]),
            Route("/v1/automation-boundaries", get_automation_boundaries, methods=["GET"]),
            Route("/v1/automation-boundaries", update_automation_boundaries, methods=["PUT"]),
            Route("/v1/device-privacy/status", get_device_privacy_status, methods=["GET"]),
            Route("/v1/device-privacy/grants", create_device_privacy_grant, methods=["POST"]),
            Route("/v1/device-privacy/grants/{grant_id}/revoke", revoke_device_privacy_grant, methods=["POST"]),
            Route("/v1/isolation/capabilities", get_isolation_capabilities, methods=["GET"]),
            Route("/v1/secops", secops_feed, methods=["GET"]),
            Route("/v1/containment", apply_containment, methods=["POST"]),
            Route("/v1/provenance/node", create_provenance_node, methods=["POST"]),
            Route("/v1/provenance/{node_id}/declassify", declassify_provenance_node, methods=["POST"]),
            Route("/v1/provenance/{session_id}", get_provenance, methods=["GET"]),
            Route("/v1/capabilities/grant", grant_capability, methods=["POST"]),
            Route("/v1/capabilities/delegate", delegate_capability, methods=["POST"]),
            Route("/v1/egress", get_egress_events, methods=["GET"]),
            Route("/v1/tasks", list_managed_tasks, methods=["GET"]),
            Route("/v1/tasks", submit_managed_task, methods=["POST"]),
            Route("/v1/tasks/{task_id}", get_managed_task, methods=["GET"]),
            Route("/v1/tasks/{task_id}/resume", resume_managed_task, methods=["POST"]),
            Route("/v1/tasks/{task_id}/cancel", cancel_managed_task, methods=["POST"]),
            Route("/v1/incidents", get_incidents, methods=["GET"]),
            Route("/v1/incidents/{incident_id}/status", update_incident_status, methods=["POST"]),
            Route("/v1/intel/rag", intel_rag_query, methods=["GET"]),
            Route("/v1/intel/status", intel_status_endpoint, methods=["GET"]),
            Route("/v1/intel/refresh", intel_refresh_endpoint, methods=["POST"]),
            Route("/v1/lockdown", lockdown_endpoint, methods=["GET", "POST"]),
            Route("/v1/mcp/risk", get_mcp_risk, methods=["GET"]),
            Route("/v1/credentials/revoke", revoke_credential, methods=["POST"]),
            Route("/v1/agbom", get_agbom, methods=["GET"]),
            Route("/v1/compliance", get_compliance, methods=["GET"]),
            Route("/v1/export/otlp", get_otlp_export, methods=["GET"]),
            Route("/v1/export/stix", get_stix_export, methods=["GET"]),
            Route("/v1/copilot/investigate", copilot_investigate, methods=["POST"]),
            Route("/v1/evidence/execution", record_execution, methods=["POST"]),
            Route("/v1/approvals", list_approvals, methods=["GET"]),
            Route("/v1/approvals/issue", issue_approval, methods=["POST"]),
            Route("/v1/approvals/consume", consume_approval, methods=["POST"]),
            Route("/v1/approvals/{nonce}/approve", approve_approval, methods=["POST"]),
            Route("/v1/approvals/{nonce}/revoke", revoke_approval, methods=["POST"]),
            Route("/v1/operators/login", operator_login, methods=["POST"]),
            Route("/v1/operators/logout", operator_logout, methods=["POST"]),
            Route("/v1/sessions", create_session, methods=["POST"]),
            Route("/v1/sessions/{session_id}", get_session, methods=["GET"]),
            Route("/v1/sessions/{session_id}/user-input", add_session_user_input, methods=["POST"]),
            Route("/v1/sessions/{session_id}/input", add_session_untrusted_input, methods=["POST"]),
            Route("/v1/tools", list_tools, methods=["GET"]),
            Route("/v1/tools/register", register_tool, methods=["POST"]),
            Route("/v1/guard/evaluate", evaluate_single, methods=["POST"]),
            Route("/v1/guard/evaluate-batch", evaluate_batch, methods=["POST"]),
        ]
    )
    app.state.policy = policy
    app.state.registry = registry
    app.state.audit = audit_log
    app.state.sessions = sessions
    app.state.approvals = approvals
    app.state.detector = behavior
    app.state.containment = containment_ctrl
    app.state.evaluator = evaluator
    app.state.egress_monitor = egress_monitor
    app.state.tasks = task_orchestrator
    app.state.mcp_executors = executors_map
    app.state.lockdown = lockdown_ctrl
    app.state.budget_guard = budget_guard
    app.state.crl = crl
    app.state.intel_kb = intel_kb
    app.state.feed_controller = feed_ctrl
    app.state.intel_pipeline = intel_pipeline
    app.state.workspace_grants = ws_grants
    app.state.automation_boundaries = automation_store
    app.state.consumer_ai = consumer_ai_registry

    # Pure-ASGI request-size & sliding-window rate-limit middleware (non-streaming safe).
    import collections as _collections
    import time as _time

    _rl_lock = threading.Lock()
    _rl_general: dict[str, _collections.deque[float]] = {}
    _rl_login: dict[str, _collections.deque[float]] = {}
    _max_body = max(1024, int(max_request_body_bytes))
    _max_gen = max(1, int(max_requests_per_minute))
    _max_login = max(1, int(max_login_requests_per_minute))

    class _SecurityGuardsMiddleware:
        def __init__(self, asgi_app: Any) -> None:
            self._app = asgi_app

        async def _send_json(self, send: Any, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(raw)).encode("ascii")),
                        (b"x-content-type-options", b"nosniff"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": raw})

        async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope.get("type") != "http":
                await self._app(scope, receive, send)
                return
            path = str(scope.get("path", ""))
            path_norm = path.rstrip("/") or "/"
            has_auth = any(k.lower() == b"authorization" and bool(v.strip()) for k, v in scope.get("headers", []))
            if not (path_norm == "/health" and has_auth):
                client = scope.get("client")
                client_ip = str(client[0]) if client and len(client) >= 1 else "unknown"
                now = _time.monotonic()
                cutoff = now - 60.0
                bucket_map = _rl_login if path_norm == "/v1/operators/login" else _rl_general
                limit = _max_login if path_norm == "/v1/operators/login" else _max_gen
                code = "E_LOGIN_RATE_LIMIT" if path_norm == "/v1/operators/login" else "E_RATE_LIMIT"
                with _rl_lock:
                    # Bound map memory under spoofed-client floods
                    if len(bucket_map) > 1024:
                        stale = [k for k, dq in bucket_map.items() if not dq or dq[-1] < cutoff]
                        for k in stale:
                            bucket_map.pop(k, None)
                    dq = bucket_map.setdefault(client_ip, _collections.deque())
                    while dq and dq[0] < cutoff:
                        dq.popleft()
                    if len(dq) >= limit:
                        await self._send_json(send, 429, {"error": "rate limit exceeded", "code": code})
                        return
                    dq.append(now)

            # Tighter pre-auth body cap (64 KiB) for unauthenticated requests to curb chunked RAM floods.
            effective_max_body = _max_body if has_auth else min(_max_body, 65_536)

            # Enforce Content-Length limit eagerly
            for hdr_name, hdr_val in scope.get("headers", []):
                if hdr_name.lower() == b"content-length":
                    try:
                        if int(hdr_val.decode("ascii").strip()) > effective_max_body:
                            await self._send_json(
                                send,
                                413,
                                {"error": f"request body exceeds {effective_max_body} bytes", "code": "E_PAYLOAD_TOO_LARGE"},
                            )
                            return
                    except ValueError:
                        await self._send_json(send, 400, {"error": "invalid Content-Length header"})
                        return

            # Also guard chunked bodies lacking Content-Length by wrapping receive()
            received_bytes = 0
            body_chunks: list[dict[str, Any]] = []
            method = str(scope.get("method", "GET")).upper()
            if method in ("POST", "PUT", "PATCH"):
                while True:
                    msg = await receive()
                    if msg.get("type") != "http.request":
                        body_chunks.append(msg)
                        break
                    chunk = msg.get("body", b"") or b""
                    received_bytes += len(chunk)
                    if received_bytes > effective_max_body:
                        await self._send_json(
                            send,
                            413,
                            {"error": f"request body exceeds {effective_max_body} bytes", "code": "E_PAYLOAD_TOO_LARGE"},
                        )
                        return
                    body_chunks.append(msg)
                    if not msg.get("more_body", False):
                        break
                chunk_idx = 0

                async def _replay_receive() -> dict[str, Any]:
                    nonlocal chunk_idx
                    if chunk_idx < len(body_chunks):
                        out = body_chunks[chunk_idx]
                        chunk_idx += 1
                        return out
                    return {"type": "http.request", "body": b"", "more_body": False}

                await self._app(scope, _replay_receive, send)
                return

            await self._app(scope, receive, send)

    app.add_middleware(_SecurityGuardsMiddleware)
    return app
