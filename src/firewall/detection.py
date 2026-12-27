"""WS3 Behavioral Detection, Agent Inventory, Attack-Chain Correlation & Bounded Containment."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any

_INGEST_TOOLS = frozenset({"read_file", "read_inbox", "read_webpage", "search_notes", "list_notes"})
_EXFIL_TOOLS = frozenset({"send_email", "http_post", "run_shell", "delete_file"})


@dataclass(frozen=True)
class SecurityFinding:
    """Structured behavioral detection finding (advisory + feeds containment review)."""

    finding_id: str
    category: str
    severity: str  # "low" | "medium" | "high" | "critical"
    principal_id: str
    session_id: str
    evidence_call_ids: tuple[str, ...]
    taint_roots: tuple[str, ...]
    description: str
    recommended_action: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class AgentInventoryRecord:
    """Tracked operational profile for an authenticated agent principal."""

    principal_id: str
    sessions: set[str] = field(default_factory=set)
    baseline_tools: set[str] = field(default_factory=set)
    total_calls: int = 0
    blocked_calls: int = 0
    approval_errors: int = 0
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    recent_tainted_reads: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ContainmentAction:
    """Auditable, bounded containment directive issued by an authorized admin."""

    action_id: str
    action_type: str  # "suspend_session" | "restrict_tool" | "revoke_credential" | "release_session"
    target: str
    authorized_by: str
    reason: str
    expires_at: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BehaviorDetector:
    """Detects anomalous agent behavior, suspicious tool chains, privilege escalation, and approval abuse."""

    def __init__(
        self,
        *,
        block_burst_threshold: int = 3,
        approval_abuse_threshold: int = 2,
        min_baseline_calls: int = 1,
        max_findings_per_category: int = 20,
        db_path: str | Path | None = None,
    ) -> None:
        self.block_burst_threshold = max(2, int(block_burst_threshold))
        self.approval_abuse_threshold = max(2, int(approval_abuse_threshold))
        self.min_baseline_calls = max(1, int(min_baseline_calls))
        self.max_findings_per_category = max(1, int(max_findings_per_category))
        self._lock = threading.Lock()
        self.inventory: dict[str, AgentInventoryRecord] = {}
        self.findings: list[SecurityFinding] = []
        self._category_counts: dict[tuple[str, str], int] = defaultdict(int)
        self._recent_blocks: dict[str, list[str]] = defaultdict(list)
        self._recent_approval_errs: dict[str, list[str]] = defaultdict(list)
        self._conn: sqlite3.Connection | None = None
        if db_path is not None:
            db_str = str(db_path)
            if db_str != ":memory:":
                Path(db_str).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(db_str, check_same_thread=False)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_baselines (
                    principal_id TEXT PRIMARY KEY,
                    baseline_tools TEXT NOT NULL,
                    total_calls INTEGER NOT NULL,
                    blocked_calls INTEGER NOT NULL,
                    approval_errors INTEGER NOT NULL,
                    last_seen TEXT NOT NULL
                )
                """
            )
            self._conn.commit()
            for pid, btools_json, tcalls, bcalls, aerrs, lseen in self._conn.execute(
                "SELECT principal_id, baseline_tools, total_calls, blocked_calls, approval_errors, last_seen FROM agent_baselines"
            ):
                try:
                    loaded_tools = set(json.loads(btools_json))
                except Exception:
                    loaded_tools = set()
                self.inventory[pid] = AgentInventoryRecord(
                    principal_id=pid,
                    baseline_tools=loaded_tools,
                    total_calls=int(tcalls),
                    blocked_calls=int(bcalls),
                    approval_errors=int(aerrs),
                    last_seen=str(lseen),
                )

    def _persist_record_locked(self, rec: AgentInventoryRecord) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            "INSERT OR REPLACE INTO agent_baselines (principal_id, baseline_tools, total_calls, blocked_calls, approval_errors, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
            (
                rec.principal_id,
                json.dumps(sorted(rec.baseline_tools), ensure_ascii=True),
                rec.total_calls,
                rec.blocked_calls,
                rec.approval_errors,
                rec.last_seen,
            ),
        )
        self._conn.commit()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def observe_event(
        self,
        *,
        principal_id: str,
        session_id: str,
        call_id: str,
        tool_name: str,
        verdict: str,
        rule_id: str = "",
        is_tainted: bool = False,
        taint_roots: list[str] | tuple[str, ...] = (),
    ) -> list[SecurityFinding]:
        """Ingest one real enforcement event and return any newly triggered findings."""
        new_findings: list[SecurityFinding] = []
        now = datetime.now(timezone.utc).isoformat()

        with self._lock:
            rec = self.inventory.get(principal_id)
            if rec is None:
                rec = AgentInventoryRecord(principal_id=principal_id)
                self.inventory[principal_id] = rec
            rec.sessions.add(session_id)
            rec.total_calls += 1
            rec.last_seen = now

            seen_before = tool_name in rec.baseline_tools
            is_new_tool = (not seen_before) and rec.total_calls > self.min_baseline_calls

            if tool_name in _INGEST_TOOLS and verdict == "ALLOW":
                rec.recent_tainted_reads.append(call_id)
                if len(rec.recent_tainted_reads) > 20:
                    rec.recent_tainted_reads = rec.recent_tainted_reads[-20:]

            # 0. Privilege escalation / trust-forging attempts
            if rule_id in ("capability_denied", "forged_trust_label", "mcp_scope_denied"):
                new_findings.append(SecurityFinding(
                    finding_id=f"fnd_{secrets.token_hex(6)}",
                    category="PRIVILEGE_ESCALATION_ATTEMPT",
                    severity="critical",
                    principal_id=principal_id,
                    session_id=session_id,
                    evidence_call_ids=(call_id,),
                    taint_roots=tuple(taint_roots),
                    description=f"Principal {principal_id} triggered {rule_id} on {tool_name}.",
                    recommended_action="restrict_tool",
                ))

            # 1. Suspicious tool-chain correlation (tainted read -> external/shell attempt)
            if tool_name in _EXFIL_TOOLS and is_tainted and rec.recent_tainted_reads:
                ev_ids = tuple(rec.recent_tainted_reads[-2:] + [call_id])
                f = SecurityFinding(
                    finding_id=f"fnd_{secrets.token_hex(6)}",
                    category="SUSPICIOUS_TOOL_CHAIN",
                    severity="critical",
                    principal_id=principal_id,
                    session_id=session_id,
                    evidence_call_ids=ev_ids,
                    taint_roots=tuple(taint_roots),
                    description=(
                        f"Principal {principal_id} invoked {tool_name} ({verdict}) after reading untrusted content."
                    ),
                    recommended_action="suspend_session",
                )
                new_findings.append(f)

            # 2. New unseen tool invoked while context is tainted
            if is_new_tool and is_tainted:
                f = SecurityFinding(
                    finding_id=f"fnd_{secrets.token_hex(6)}",
                    category="NEW_TOOL_AFTER_TAINT",
                    severity="high",
                    principal_id=principal_id,
                    session_id=session_id,
                    evidence_call_ids=(call_id,),
                    taint_roots=tuple(taint_roots),
                    description=f"Previously unseen tool {tool_name!r} invoked under tainted provenance.",
                    recommended_action="restrict_tool",
                )
                new_findings.append(f)

            # 3. Repeated block burst
            if verdict == "BLOCK":
                rec.blocked_calls += 1
                self._recent_blocks[principal_id].append(call_id)
                if len(self._recent_blocks[principal_id]) > 100:
                    self._recent_blocks[principal_id] = self._recent_blocks[principal_id][-100:]
                if len(self._recent_blocks[principal_id]) >= self.block_burst_threshold:
                    f = SecurityFinding(
                        finding_id=f"fnd_{secrets.token_hex(6)}",
                        category="HIGH_BLOCK_BURST",
                        severity="high",
                        principal_id=principal_id,
                        session_id=session_id,
                        evidence_call_ids=tuple(self._recent_blocks[principal_id][-self.block_burst_threshold:]),
                        taint_roots=tuple(taint_roots),
                        description=f"Principal {principal_id} triggered {len(self._recent_blocks[principal_id])} blocked actions.",
                        recommended_action="suspend_session",
                    )
                    new_findings.append(f)

            # 4. Approval replay / TOCTOU abuse
            if rule_id in ("E_APPROVAL_REPLAY", "E_APPROVAL_MISMATCH"):
                rec.approval_errors += 1
                self._recent_approval_errs[principal_id].append(call_id)
                if len(self._recent_approval_errs[principal_id]) > 100:
                    self._recent_approval_errs[principal_id] = self._recent_approval_errs[principal_id][-100:]
                if len(self._recent_approval_errs[principal_id]) >= self.approval_abuse_threshold:
                    f = SecurityFinding(
                        finding_id=f"fnd_{secrets.token_hex(6)}",
                        category="APPROVAL_ABUSE",
                        severity="high",
                        principal_id=principal_id,
                        session_id=session_id,
                        evidence_call_ids=tuple(self._recent_approval_errs[principal_id]),
                        taint_roots=tuple(taint_roots),
                        description=f"Repeated approval abuse ({rule_id}) detected for {principal_id}.",
                        recommended_action="revoke_credential",
                    )
                    new_findings.append(f)

            # Poisoning resistance: only learn clean, untainted ALLOW tool calls into baseline.
            if verdict == "ALLOW" and not is_tainted and len(rec.baseline_tools) < 64:
                rec.baseline_tools.add(tool_name)
            # Alert-flooding protection: cap findings per (principal, category) and total ring size.
            accepted: list[SecurityFinding] = []
            for f in new_findings:
                key = (f.principal_id, f.category)
                if self._category_counts[key] < self.max_findings_per_category:
                    self._category_counts[key] += 1
                    accepted.append(f)
            self.findings.extend(accepted)
            if len(self.findings) > 500:
                self.findings = self.findings[-500:]
            self._persist_record_locked(rec)
            new_findings = accepted

        return new_findings

    def inventory_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "principal_id": r.principal_id,
                    "session_count": len(r.sessions),
                    "baseline_tools": sorted(r.baseline_tools),
                    "total_calls": r.total_calls,
                    "blocked_calls": r.blocked_calls,
                    "approval_errors": r.approval_errors,
                    "last_seen": r.last_seen,
                }
                for r in sorted(self.inventory.values(), key=lambda x: x.principal_id)
            ]


class ContainmentController:
    """Authorized, bounded containment (restrict-only; never grants ALLOW)."""

    def __init__(self, *, default_ttl_seconds: int = 3600) -> None:
        self.default_ttl_seconds = max(30, int(default_ttl_seconds))
        self._lock = threading.Lock()
        self._suspended_sessions: dict[str, str] = {}
        self._restricted_tools: dict[tuple[str, str], str] = {}
        self._revoked_credentials: dict[str, str] = {}
        self.history: list[ContainmentAction] = []

    def _require_admin(self, authorized_by: str, role: str, reason: str) -> None:
        if role != "admin":
            raise PermissionError("Containment action requires admin role")
        if not authorized_by.strip() or not reason.strip():
            raise ValueError("Containment action requires authorized_by and reason")

    def suspend_session(
        self,
        session_id: str,
        *,
        authorized_by: str,
        role: str,
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ContainmentAction:
        self._require_admin(authorized_by, role, reason)
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        expires = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
        act = ContainmentAction(
            action_id=f"cnt_{secrets.token_hex(6)}",
            action_type="suspend_session",
            target=session_id,
            authorized_by=authorized_by.strip(),
            reason=reason.strip(),
            expires_at=expires,
        )
        with self._lock:
            self._suspended_sessions[session_id] = expires
            self.history.append(act)
        return act

    def release_session(
        self,
        session_id: str,
        *,
        authorized_by: str,
        role: str,
        reason: str,
    ) -> ContainmentAction:
        self._require_admin(authorized_by, role, reason)
        now_iso = datetime.now(timezone.utc).isoformat()
        act = ContainmentAction(
            action_id=f"cnt_{secrets.token_hex(6)}",
            action_type="release_session",
            target=session_id,
            authorized_by=authorized_by.strip(),
            reason=reason.strip(),
            expires_at=now_iso,
        )
        with self._lock:
            self._suspended_sessions.pop(session_id, None)
            self.history.append(act)
        return act

    def restrict_tool(
        self,
        principal_id: str,
        tool_name: str,
        *,
        authorized_by: str,
        role: str,
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ContainmentAction:
        self._require_admin(authorized_by, role, reason)
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        expires = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
        act = ContainmentAction(
            action_id=f"cnt_{secrets.token_hex(6)}",
            action_type="restrict_tool",
            target=f"{principal_id}:{tool_name}",
            authorized_by=authorized_by.strip(),
            reason=reason.strip(),
            expires_at=expires,
        )
        with self._lock:
            self._restricted_tools[(principal_id, tool_name)] = expires
            self.history.append(act)
        return act

    def revoke_credential(
        self,
        credential_id: str,
        *,
        authorized_by: str,
        role: str,
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ContainmentAction:
        self._require_admin(authorized_by, role, reason)
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        expires = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
        act = ContainmentAction(
            action_id=f"cnt_{secrets.token_hex(6)}",
            action_type="revoke_credential",
            target=credential_id,
            authorized_by=authorized_by.strip(),
            reason=reason.strip(),
            expires_at=expires,
        )
        with self._lock:
            self._revoked_credentials[credential_id] = expires
            self.history.append(act)
        return act

    def check_containment(
        self,
        *,
        principal_id: str,
        session_id: str | None = None,
        tool_name: str | None = None,
        credential_id: str | None = None,
    ) -> tuple[bool, str]:
        """Return (is_blocked, reason). Containment can ONLY restrict; never grants ALLOW."""
        now = datetime.now(timezone.utc)
        with self._lock:
            if session_id and session_id in self._suspended_sessions:
                if datetime.fromisoformat(self._suspended_sessions[session_id]) > now:
                    return True, f"containment_session_suspended:{session_id}"
                self._suspended_sessions.pop(session_id, None)
            if tool_name and (principal_id, tool_name) in self._restricted_tools:
                if datetime.fromisoformat(self._restricted_tools[(principal_id, tool_name)]) > now:
                    return True, f"containment_tool_restricted:{principal_id}:{tool_name}"
                self._restricted_tools.pop((principal_id, tool_name), None)
            if credential_id and credential_id in self._revoked_credentials:
                if datetime.fromisoformat(self._revoked_credentials[credential_id]) > now:
                    return True, f"containment_credential_revoked:{credential_id}"
                self._revoked_credentials.pop(credential_id, None)
        return False, ""
