"""Default-deny MCP tool registry with JSON Schema, risk-tier validation, and optional SQLite persistence."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError as JSONSchemaValidationError
from jsonschema.exceptions import SchemaError

VALID_RISK_TIERS = frozenset({"read_only", "network_read", "local_write", "external"})
VALID_OUTPUT_LABELS = frozenset({"trusted", "untrusted", "from_store", "inherit"})
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

_TIER_TO_ACTION = {
    "read_only": "allow",
    "network_read": "allow_if_args_trusted",
    "local_write": "ask",
    "external": "block",
}
_TIER_SEVERITY = {
    "read_only": 0,
    "network_read": 1,
    "local_write": 2,
    "external": 3,
}


@dataclass(frozen=True)
class RegisteredMCPTool:
    """Immutable validated definition of an authorized MCP tool."""

    server_id: str
    tool_name: str
    input_schema: dict[str, Any]
    risk_tier: str
    permitted_scopes: tuple[str, ...] = ()
    sensitive_args: tuple[str, ...] = ()
    output_label: str = "untrusted"
    provenance_override: bool = True
    registered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    definition_sha256: str = ""
    revoked: bool = False
    revocation_reason: str | None = None

    def to_policy_rule(self) -> dict[str, Any]:
        """Convert registered tool risk tier into an explicit declarative policy rule."""
        return {
            "tier": self.risk_tier,
            "tainted": _TIER_TO_ACTION[self.risk_tier],
            "output_label": self.output_label,
            "sensitive_args": list(self.sensitive_args),
            "provenance_override": self.provenance_override,
        }


@dataclass(frozen=True)
class ToolValidationResult:
    """Outcome of default-deny MCP tool registration and schema validation."""

    allowed: bool
    reason: str
    rule_id: str
    tool: RegisteredMCPTool | None = None


class MCPToolRegistry:
    """Default-deny registry requiring explicit identity, schema, risk tier, and scope per tool.

    When `db_path` is provided, registrations and revocations persist in SQLite with per-row
    SHA-256 integrity checks that fail closed on tampering at load time.
    """

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._tools: dict[tuple[str, str], RegisteredMCPTool] = {}
        self._conn: sqlite3.Connection | None = None
        self.durable = db_path is not None

        if db_path is not None:
            p = str(db_path)
            if p != ":memory:":
                Path(p).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(p, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS registered_mcp_tools (
                        server_id TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        record_sha256 TEXT NOT NULL,
                        PRIMARY KEY (server_id, tool_name)
                    )
                    """
                )
                self._conn.commit()
                self._load_persisted()

    @staticmethod
    def _entry_to_payload(entry: RegisteredMCPTool) -> dict[str, Any]:
        return {
            "server_id": entry.server_id,
            "tool_name": entry.tool_name,
            "input_schema": entry.input_schema,
            "risk_tier": entry.risk_tier,
            "permitted_scopes": list(entry.permitted_scopes),
            "sensitive_args": list(entry.sensitive_args),
            "output_label": entry.output_label,
            "provenance_override": entry.provenance_override,
            "registered_at": entry.registered_at,
            "definition_sha256": entry.definition_sha256,
            "revoked": entry.revoked,
            "revocation_reason": entry.revocation_reason,
        }

    @staticmethod
    def _compute_record_sha(payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _persist(self, entry: RegisteredMCPTool) -> None:
        if self._conn is None:
            return
        payload = self._entry_to_payload(entry)
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = self._compute_record_sha(payload)
        self._conn.execute(
            """
            INSERT INTO registered_mcp_tools (server_id, tool_name, payload_json, record_sha256)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(server_id, tool_name) DO UPDATE SET
                payload_json=excluded.payload_json,
                record_sha256=excluded.record_sha256
            """,
            (entry.server_id, entry.tool_name, payload_json, digest),
        )
        self._conn.commit()

    def _load_persisted(self) -> None:
        if self._conn is None:
            return
        rows = self._conn.execute("SELECT * FROM registered_mcp_tools").fetchall()
        for row in rows:
            sid = str(row["server_id"])
            tname = str(row["tool_name"])
            payload = json.loads(str(row["payload_json"]))
            expected = self._compute_record_sha(payload)
            if not hmac.compare_digest(expected, str(row["record_sha256"])):
                raise ValueError(f"Persisted MCP tool integrity check failed for {sid}:{tname}")
            if payload.get("server_id") != sid or payload.get("tool_name") != tname:
                raise ValueError(f"Persisted MCP tool key mismatch for {sid}:{tname}")
            self._tools[(sid, tname)] = RegisteredMCPTool(
                server_id=sid,
                tool_name=tname,
                input_schema=dict(payload["input_schema"]),
                risk_tier=str(payload["risk_tier"]),
                permitted_scopes=tuple(payload.get("permitted_scopes") or ()),
                sensitive_args=tuple(payload.get("sensitive_args") or ()),
                output_label=str(payload.get("output_label", "untrusted")),
                provenance_override=bool(payload.get("provenance_override", True)),
                registered_at=str(payload.get("registered_at", "")),
                definition_sha256=str(payload.get("definition_sha256", "")),
                revoked=bool(payload.get("revoked", False)),
                revocation_reason=payload.get("revocation_reason"),
            )

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def register(
        self,
        *,
        server_id: str,
        tool_name: str,
        input_schema: dict[str, Any],
        risk_tier: str,
        permitted_scopes: list[str] | tuple[str, ...] | None = None,
        sensitive_args: list[str] | tuple[str, ...] | None = None,
        output_label: str = "untrusted",
        provenance_override: bool = True,
    ) -> RegisteredMCPTool:
        """Validate and register an MCP tool; rejects invalid identities, schemas, or tiers."""
        if not isinstance(server_id, str) or not _ID_PATTERN.match(server_id):
            raise ValueError(f"Invalid server_id: {server_id!r}")
        if not isinstance(tool_name, str) or not _ID_PATTERN.match(tool_name):
            raise ValueError(f"Invalid tool_name: {tool_name!r}")
        if risk_tier not in VALID_RISK_TIERS:
            raise ValueError(f"Invalid risk_tier {risk_tier!r}; must be one of {sorted(VALID_RISK_TIERS)}")
        if output_label not in VALID_OUTPUT_LABELS:
            raise ValueError(f"Invalid output_label {output_label!r}")
        if not isinstance(input_schema, dict) or input_schema.get("type") != "object":
            raise ValueError("input_schema must be a JSON Schema object definition (type='object')")

        try:
            Draft202012Validator.check_schema(input_schema)
        except SchemaError as exc:
            raise ValueError(f"Invalid JSON Schema for {server_id}:{tool_name}: {exc.message}") from exc

        scopes = tuple(str(s).strip() for s in (permitted_scopes or []) if str(s).strip())
        sens = tuple(str(a).strip() for a in (sensitive_args or []) if str(a).strip())
        if risk_tier in ("external", "local_write", "network_read"):
            schema_props = input_schema.get("properties", {})
            if isinstance(schema_props, dict):
                for arg in sens:
                    if arg not in schema_props:
                        raise ValueError(f"sensitive_arg {arg!r} missing from input_schema properties")

        effective_override = False if risk_tier == "external" and not sens else bool(provenance_override)
        payload = {
            "server_id": server_id,
            "tool_name": tool_name,
            "input_schema": input_schema,
            "risk_tier": risk_tier,
            "permitted_scopes": list(scopes),
            "sensitive_args": list(sens),
            "output_label": output_label,
            "provenance_override": effective_override,
        }
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        ).hexdigest()

        entry = RegisteredMCPTool(
            server_id=server_id,
            tool_name=tool_name,
            input_schema=dict(input_schema),
            risk_tier=risk_tier,
            permitted_scopes=scopes,
            sensitive_args=sens,
            output_label=output_label,
            provenance_override=effective_override,
            definition_sha256=digest,
            revoked=False,
            revocation_reason=None,
        )
        with self._lock:
            self._persist(entry)
            self._tools[(server_id, tool_name)] = entry
        return entry

    def revoke(self, server_id: str, tool_name: str, *, reason: str = "revoked by admin") -> bool:
        """Persistently revoke a registered MCP tool so calls fail closed across restarts."""
        with self._lock:
            existing = self._tools.get((server_id, tool_name))
            if existing is None:
                return False
            updated = RegisteredMCPTool(
                server_id=existing.server_id,
                tool_name=existing.tool_name,
                input_schema=existing.input_schema,
                risk_tier=existing.risk_tier,
                permitted_scopes=existing.permitted_scopes,
                sensitive_args=existing.sensitive_args,
                output_label=existing.output_label,
                provenance_override=existing.provenance_override,
                registered_at=existing.registered_at,
                definition_sha256=existing.definition_sha256,
                revoked=True,
                revocation_reason=reason,
            )
            self._persist(updated)
            self._tools[(server_id, tool_name)] = updated
            return True

    def get(self, server_id: str, tool_name: str) -> RegisteredMCPTool | None:
        with self._lock:
            return self._tools.get((server_id, tool_name))

    def unregister(self, server_id: str, tool_name: str) -> bool:
        with self._lock:
            removed = self._tools.pop((server_id, tool_name), None) is not None
            if self._conn is not None and removed:
                self._conn.execute(
                    "DELETE FROM registered_mcp_tools WHERE server_id = ? AND tool_name = ?",
                    (server_id, tool_name),
                )
                self._conn.commit()
            return removed

    def list_tools(self) -> list[RegisteredMCPTool]:
        with self._lock:
            return [self._tools[k] for k in sorted(self._tools)]

    def validate_call(
        self,
        *,
        server_id: str,
        tool_name: str,
        args: dict[str, Any] | None,
        requested_scope: str | None = None,
    ) -> ToolValidationResult:
        """Strictly verify registration, revocation, input schema, and scope before policy evaluation."""
        with self._lock:
            entry = self._tools.get((server_id, tool_name))
        if entry is None:
            return ToolValidationResult(
                allowed=False,
                reason=f"Unregistered MCP tool rejected (default-deny): {server_id}:{tool_name}",
                rule_id="mcp_unregistered_tool",
                tool=None,
            )

        if entry.revoked:
            return ToolValidationResult(
                allowed=False,
                reason=f"Revoked MCP tool rejected: {server_id}:{tool_name} ({entry.revocation_reason or 'revoked'})",
                rule_id="mcp_tool_revoked",
                tool=entry,
            )

        if requested_scope is not None:
            if not entry.permitted_scopes or requested_scope not in entry.permitted_scopes:
                return ToolValidationResult(
                    allowed=False,
                    reason=(
                        f"Requested scope '{requested_scope}' not permitted for "
                        f"{server_id}:{tool_name}"
                    ),
                    rule_id="mcp_scope_denied",
                    tool=entry,
                )

        if not isinstance(args, dict):
            return ToolValidationResult(
                allowed=False,
                reason=f"Invalid tool arguments for {server_id}:{tool_name}: expected object",
                rule_id="mcp_invalid_schema",
                tool=entry,
            )

        try:
            validator = Draft202012Validator(entry.input_schema, format_checker=FormatChecker())
            validator.validate(args)
        except JSONSchemaValidationError as exc:
            return ToolValidationResult(
                allowed=False,
                reason=f"Schema validation failed for {server_id}:{tool_name}: {exc.message}",
                rule_id="mcp_invalid_schema",
                tool=entry,
            )

        return ToolValidationResult(
            allowed=True,
            reason="MCP tool registration and schema verified",
            rule_id="mcp_registered",
            tool=entry,
        )


def stricter_tier(tier_a: str, tier_b: str) -> str:
    """Return the higher-privilege/stricter risk tier between two declarations."""
    return tier_a if _TIER_SEVERITY.get(tier_a, 3) >= _TIER_SEVERITY.get(tier_b, 3) else tier_b
