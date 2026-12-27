"""WS2 Persistent Provenance Graph, Mixed-Trust Propagation, Attenuation & Declassification."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any

from firewall.labels import Label, TaintedContext

VALID_NODE_KINDS = frozenset({
    "user",
    "task",
    "file",
    "memory",
    "summary",
    "mcp_output",
    "delegated_agent",
    "declassification",
})
VALID_TRUST_LABELS = frozenset({"trusted", "untrusted", "mixed"})
_TIER_ORDER = {"read_only": 0, "network_read": 1, "local_write": 2, "external": 3}


def propagate_trust_label(parent_labels: list[str] | tuple[str, ...]) -> str:
    """Deterministically propagate trust across parent lineage.

    - All parents trusted -> 'trusted'
    - All parents untrusted -> 'untrusted'
    - Any mix (or any 'mixed' parent) -> 'mixed' (conservatively treated as tainted)
    - Empty parents -> 'untrusted' (fail closed)
    """
    if not parent_labels:
        return "untrusted"
    uniq = set(parent_labels)
    if uniq == {"trusted"}:
        return "trusted"
    if uniq == {"untrusted"}:
        return "untrusted"
    return "mixed"


@dataclass(frozen=True)
class ProvenanceNode:
    """Immutable integrity-protected provenance node."""

    node_id: str
    kind: str
    trust_label: str
    source_uri: str
    content_sha256: str
    parent_ids: tuple[str, ...]
    session_id: str
    task_id: str
    principal_id: str
    created_at: str
    record_sha256: str
    declassified_by: str | None = None
    justification: str | None = None

    @property
    def is_tainted(self) -> bool:
        return self.trust_label != "trusted"


@dataclass(frozen=True)
class TaskCapability:
    """Task-scoped authority envelope supporting strictly monotonic attenuation."""

    task_id: str
    allowed_tools: frozenset[str]
    allowed_scopes: frozenset[str]
    max_risk_tier: str
    expires_at: str

    def attenuate(
        self,
        *,
        child_task_id: str,
        allowed_tools: set[str] | frozenset[str] | None = None,
        allowed_scopes: set[str] | frozenset[str] | None = None,
        max_risk_tier: str | None = None,
        expires_at: str | None = None,
    ) -> "TaskCapability":
        """Derive a strictly narrower child capability; rejects any privilege expansion."""
        new_tools = self.allowed_tools if allowed_tools is None else frozenset(allowed_tools)
        new_scopes = self.allowed_scopes if allowed_scopes is None else frozenset(allowed_scopes)
        new_tier = self.max_risk_tier if max_risk_tier is None else max_risk_tier
        new_exp = self.expires_at if expires_at is None else expires_at

        if not new_tools.issubset(self.allowed_tools):
            extra = sorted(new_tools - self.allowed_tools)
            raise PermissionError(f"Capability escalation denied: unauthorized tools {extra}")
        if not new_scopes.issubset(self.allowed_scopes):
            extra = sorted(new_scopes - self.allowed_scopes)
            raise PermissionError(f"Capability escalation denied: unauthorized scopes {extra}")
        if _TIER_ORDER.get(new_tier, 99) > _TIER_ORDER.get(self.max_risk_tier, 0):
            raise PermissionError(
                f"Capability escalation denied: tier {new_tier!r} exceeds parent {self.max_risk_tier!r}"
            )
        if datetime.fromisoformat(new_exp) > datetime.fromisoformat(self.expires_at):
            raise PermissionError("Capability escalation denied: child expiry exceeds parent expiry")

        return TaskCapability(
            task_id=child_task_id,
            allowed_tools=new_tools,
            allowed_scopes=new_scopes,
            max_risk_tier=new_tier,
            expires_at=new_exp,
        )

    def permits(self, tool_name: str, *, scope: str | None = None, risk_tier: str | None = None) -> tuple[bool, str]:
        if datetime.fromisoformat(self.expires_at) <= datetime.now(timezone.utc):
            return False, "Task capability expired"
        if tool_name not in self.allowed_tools:
            return False, f"Tool {tool_name!r} outside task capability allowlist"
        if scope is not None and scope not in self.allowed_scopes:
            return False, f"Scope {scope!r} outside task capability allowlist"
        if risk_tier is not None and _TIER_ORDER.get(risk_tier, 99) > _TIER_ORDER.get(self.max_risk_tier, 0):
            return False, f"Risk tier {risk_tier!r} exceeds task max tier {self.max_risk_tier!r}"
        return True, "Authorized by task capability"


class ProvenanceGraphStore:
    """SQLite-backed integrity-protected provenance DAG with declassification audit Trail."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS provenance_nodes (
                    node_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    trust_label TEXT NOT NULL,
                    source_uri TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    parent_ids_json TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    declassified_by TEXT,
                    justification TEXT,
                    record_sha256 TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _hash_record(payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> ProvenanceNode:
        return ProvenanceNode(
            node_id=str(row["node_id"]),
            kind=str(row["kind"]),
            trust_label=str(row["trust_label"]),
            source_uri=str(row["source_uri"]),
            content_sha256=str(row["content_sha256"]),
            parent_ids=tuple(json.loads(row["parent_ids_json"])),
            session_id=str(row["session_id"]),
            task_id=str(row["task_id"]),
            principal_id=str(row["principal_id"]),
            created_at=str(row["created_at"]),
            record_sha256=str(row["record_sha256"]),
            declassified_by=row["declassified_by"],
            justification=row["justification"],
        )

    def _prepare_and_insert_node_locked(
        self,
        *,
        kind: str,
        source_uri: str,
        content: str,
        session_id: str,
        task_id: str,
        principal_id: str,
        parent_ids: list[str] | tuple[str, ...] = (),
        explicit_label: str | None = None,
        node_id: str | None = None,
    ) -> str:
        """Validate invariants and insert a provenance node while caller holds self._lock."""
        if kind not in VALID_NODE_KINDS or kind == "declassification":
            raise ValueError(f"Invalid node kind: {kind!r}")

        parents: list[ProvenanceNode] = []
        for pid in parent_ids:
            row = self._conn.execute("SELECT * FROM provenance_nodes WHERE node_id = ?", (str(pid),)).fetchone()
            if row is None:
                raise LookupError(f"Parent provenance node not found: {pid}")
            parents.append(self._row_to_node(row))

        if parents:
            trust_label = propagate_trust_label([p.trust_label for p in parents])
        elif explicit_label is not None:
            lbl_str = str(explicit_label)
            # Only verified user root nodes may start trusted without parents.
            if lbl_str == "trusted" and kind != "user":
                raise PermissionError("Only root kind='user' nodes may start with label='trusted'")
            if lbl_str not in VALID_TRUST_LABELS:
                raise ValueError(f"Invalid trust label: {lbl_str!r}")
            trust_label = lbl_str
        else:
            trust_label = "trusted" if kind == "user" else "untrusted"

        nid = str(node_id) if node_id else f"pn_{secrets.token_hex(8)}"
        content_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        created_at = datetime.now(timezone.utc).isoformat()
        parent_ids_tuple = tuple(p.node_id for p in parents)
        payload = {
            "node_id": nid,
            "kind": kind,
            "trust_label": trust_label,
            "source_uri": source_uri,
            "content_sha256": content_sha,
            "parent_ids": list(parent_ids_tuple),
            "session_id": session_id,
            "task_id": task_id,
            "principal_id": principal_id,
            "created_at": created_at,
            "declassified_by": None,
            "justification": None,
        }
        rec_sha = self._hash_record(payload)
        self._conn.execute(
            """
            INSERT INTO provenance_nodes (
                node_id, kind, trust_label, source_uri, content_sha256,
                parent_ids_json, session_id, task_id, principal_id,
                created_at, declassified_by, justification, record_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                nid,
                kind,
                trust_label,
                source_uri,
                content_sha,
                json.dumps(list(parent_ids_tuple), ensure_ascii=True),
                session_id,
                task_id,
                principal_id,
                created_at,
                None,
                None,
                rec_sha,
            ),
        )
        return nid

    def add_node(
        self,
        *,
        kind: str,
        source_uri: str,
        content: str,
        session_id: str,
        task_id: str,
        principal_id: str,
        parent_ids: list[str] | tuple[str, ...] = (),
        explicit_label: str | None = None,
        node_id: str | None = None,
    ) -> ProvenanceNode:
        """Record a provenance node; derives trust deterministically from parent lineage."""
        with self._lock:
            try:
                nid = self._prepare_and_insert_node_locked(
                    kind=kind,
                    source_uri=source_uri,
                    content=content,
                    session_id=session_id,
                    task_id=task_id,
                    principal_id=principal_id,
                    parent_ids=parent_ids,
                    explicit_label=explicit_label,
                    node_id=node_id,
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            row = self._conn.execute("SELECT * FROM provenance_nodes WHERE node_id = ?", (nid,)).fetchone()
            assert row is not None
            return self._row_to_node(row)

    def add_nodes_batch(self, items: list[dict[str, Any]]) -> list[ProvenanceNode]:
        """Atomically insert multiple provenance nodes enforcing the same invariants as add_node()."""
        if not items:
            return []
        created_ids: list[str] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for it in items:
                    nid = self._prepare_and_insert_node_locked(
                        kind=str(it["kind"]),
                        source_uri=str(it["source_uri"]),
                        content=str(it["content"]),
                        session_id=str(it["session_id"]),
                        task_id=str(it["task_id"]),
                        principal_id=str(it["principal_id"]),
                        parent_ids=list(it.get("parent_ids") or ()),
                        explicit_label=it.get("explicit_label"),
                        node_id=str(it["node_id"]) if it.get("node_id") else None,
                    )
                    created_ids.append(nid)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            rows = [
                self._conn.execute("SELECT * FROM provenance_nodes WHERE node_id = ?", (nid,)).fetchone()
                for nid in created_ids
            ]
            return [self._row_to_node(r) for r in rows if r is not None]

    def declassify_node(
        self,
        source_node_id: str,
        *,
        approver_id: str,
        justification: str,
        approved: bool,
    ) -> ProvenanceNode:
        """Create an auditable human-authorized declassification node without erasing history."""
        if not approved:
            raise PermissionError("Declassification rejected: explicit human approval required")
        if not approver_id.strip() or not justification.strip():
            raise ValueError("Declassification requires non-empty approver_id and justification")

        with self._lock:
            row = self._conn.execute("SELECT * FROM provenance_nodes WHERE node_id = ?", (source_node_id,)).fetchone()
            if row is None:
                raise LookupError(f"Source node not found: {source_node_id}")
            src = self._row_to_node(row)
            nid = f"dec_{secrets.token_hex(8)}"
            created_at = datetime.now(timezone.utc).isoformat()
            payload = {
                "node_id": nid,
                "kind": "declassification",
                "trust_label": "trusted",
                "source_uri": f"declassified:{src.node_id}",
                "content_sha256": src.content_sha256,
                "parent_ids": [src.node_id],
                "session_id": src.session_id,
                "task_id": src.task_id,
                "principal_id": src.principal_id,
                "created_at": created_at,
                "declassified_by": approver_id.strip(),
                "justification": justification.strip(),
            }
            rec_sha = self._hash_record(payload)
            self._conn.execute(
                """
                INSERT INTO provenance_nodes (
                    node_id, kind, trust_label, source_uri, content_sha256,
                    parent_ids_json, session_id, task_id, principal_id,
                    created_at, declassified_by, justification, record_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    nid,
                    "declassification",
                    "trusted",
                    payload["source_uri"],
                    src.content_sha256,
                    json.dumps([src.node_id], ensure_ascii=True),
                    src.session_id,
                    src.task_id,
                    src.principal_id,
                    created_at,
                    approver_id.strip(),
                    justification.strip(),
                    rec_sha,
                ),
            )
            self._conn.commit()
            new_row = self._conn.execute("SELECT * FROM provenance_nodes WHERE node_id = ?", (nid,)).fetchone()
            assert new_row is not None
            return self._row_to_node(new_row)

    def get_node(self, node_id: str) -> ProvenanceNode | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM provenance_nodes WHERE node_id = ?", (node_id,)).fetchone()
            return self._row_to_node(row) if row is not None else None

    def taint_roots(self, node_id: str) -> list[str]:
        """Trace all untrusted root ancestor node_ids influencing node_id."""
        roots: list[str] = []
        visited: set[str] = set()
        stack = [node_id]
        with self._lock:
            while stack:
                cur_id = stack.pop()
                if cur_id in visited:
                    continue
                visited.add(cur_id)
                node = self.get_node(cur_id)
                if node is None:
                    continue
                if node.kind == "declassification":
                    continue
                if not node.parent_ids and node.trust_label != "trusted":
                    roots.append(node.node_id)
                else:
                    stack.extend(node.parent_ids)
        return sorted(set(roots))

    def session_nodes(self, session_id: str) -> list[ProvenanceNode]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM provenance_nodes WHERE session_id = ? ORDER BY rowid ASC",
                (session_id,),
            ).fetchall()
        return [self._row_to_node(r) for r in rows]

    def sync_to_tainted_context(self, session_id: str) -> TaintedContext:
        """Build a conservative TaintedContext from session provenance graph nodes."""
        nodes = self.session_nodes(session_id)
        declassified_sources = {
            pid for n in nodes if n.kind == "declassification" for pid in n.parent_ids
        }
        ctx = TaintedContext()
        for n in nodes:
            if n.kind == "declassification":
                continue
            if n.node_id in declassified_sources:
                continue
            lbl = Label.TRUSTED if n.trust_label == "trusted" else Label.UNTRUSTED
            ctx.add(ctx.make_segment(f"[{n.kind}:{n.node_id}]", lbl, n.source_uri))
        return ctx

    def verify_integrity(self) -> tuple[bool, str]:
        """Verify SHA-256 record integrity across every stored provenance node."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM provenance_nodes ORDER BY rowid ASC").fetchall()
        for row in rows:
            n = self._row_to_node(row)
            payload = {
                "node_id": n.node_id,
                "kind": n.kind,
                "trust_label": n.trust_label,
                "source_uri": n.source_uri,
                "content_sha256": n.content_sha256,
                "parent_ids": list(n.parent_ids),
                "session_id": n.session_id,
                "task_id": n.task_id,
                "principal_id": n.principal_id,
                "created_at": n.created_at,
                "declassified_by": n.declassified_by,
                "justification": n.justification,
            }
            expected = self._hash_record(payload)
            if not hmac.compare_digest(expected, n.record_sha256):
                return False, f"Tampered provenance node detected: {n.node_id}"
        return True, f"Verified {len(rows)} provenance nodes"
