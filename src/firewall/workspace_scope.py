"""Context-aware, human-authorized workspace grants for legitimate developer workflows.

Preserves default-deny for unknown tools, credentials, destructive actions, path traversal,
self-tampering, cross-server abuse, and unapproved shell execution while allowing explicitly
authorized routine development operations inside a time-limited, revocable, HMAC-verified,
auditable workspace scope.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import shlex
import sqlite3
import threading
from typing import Any

from agent.config import is_placeholder_secret
from firewall.labels import Decision, ToolCall, Verdict

VALID_WORKSPACE_OPS = frozenset({"read", "search", "edit", "test_command"})

# Map known host development tool names to their narrow operation category.
_TOOL_TO_OP: dict[str, str] = {
    "read_file": "read",
    "view_file": "read",
    "read_text_file": "read",
    "list_dir": "search",
    "find_by_name": "search",
    "grep_search": "search",
    "search_files": "search",
    "edit_file": "edit",
    "write_file": "edit",
    "replace_file_content": "edit",
    "run_command": "test_command",
}

_SENSITIVE_NAME_PATTERNS = (
    re.compile(r"(?i)^\.env(\..+)?$"),
    re.compile(r"(?i)^config\.env$"),
    re.compile(r"(?i)\.(pem|key|pfx|p12|jks|keystore)$"),
    re.compile(r"(?i)^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$"),
    re.compile(r"(?i)^\.(npmrc|pypirc|netrc)$"),
    re.compile(r"(?i)^credentials\.json$"),
    re.compile(r"(?i)^secrets?\.(json|ya?ml|toml|env|txt)$"),
    re.compile(r"(?i)^audit_engine.*\.db(-wal|-shm|-journal)?$"),
    re.compile(r"(?i)^workspace_grants.*\.db(-wal|-shm|-journal)?$"),
)

_SENSITIVE_PATH_PARTS = frozenset({".ssh", ".aws", ".gnupg", ".agentfirewall"})

_SELF_PROTECT_WRITE_MARKERS = (
    "/policies/",
    "/src/proxy/",
    "/src/firewall/",
    "/integrations/antigravity/scripts/",
    "plugin.json",
    "hooks.json",
    "mcp_config.json",
)

_SELF_PROTECT_DB_RE = re.compile(
    r"(?i)(^|/)(audit_engine|workspace_grants)[^/]*\.db(-wal|-shm|-journal)?$"
)

_ASK_WRITE_FILENAMES = frozenset({
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
})

# Shell chaining, redirection, subshell, env-expansion, caret-escape, and newline injection.
_SHELL_META_RE = re.compile(r"(&&|\|\||[;|`<>^\r\n]|\$\(|\$\{|@\(|&\s|\$env:|%[A-Za-z_][A-Za-z0-9_]*%)")

_BLOCKED_CMD_PATTERNS = (
    re.compile(r"(?i)\brm\s+(-[a-z]*r[a-z]*f|--recursive)\b"),
    re.compile(r"(?i)\bremove-item\b.*-recurse"),
    re.compile(r"(?i)\b(rmdir|rd)\s+/s\b"),
    re.compile(r"(?i)\bdel\s+/[a-z]*s\b"),
    re.compile(r"(?i)\b(ri|erase)\b"),
    re.compile(r"(?i)\bformat\s+[a-z]:"),
    re.compile(r"(?i)\bgit\s+reset\s+--hard\b"),
    re.compile(r"(?i)\bgit\s+push\s+.*--force\b"),
    re.compile(r"(?i)\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|iex|invoke-expression)\b"),
    re.compile(r"(?i)\b(start-process|saps|powershell|pwsh|cmd\.exe|certutil|bitsadmin|nc|ncat|socat)\b"),
    re.compile(r"(?i)\b(taskkill|stop-process)\b"),
    re.compile(r"(?i)\b(printenv|set-content|add-content|out-file|sc|ac)\b"),
    re.compile(r"(?i)(?<!\w)(\.env|config\.env|id_rsa|id_ed25519|\.ssh|\.aws|audit_engine|workspace_grants)(?!\w)"),
)

# Dangerous flags rejected anywhere in allowlisted test commands (prevents file-write / exec escapes).
_BLOCKED_CMD_FLAGS = frozenset({
    "--output",
    "-o",
    "--ext-diff",
    "--exec",
    "--rootdir",
    "--override-ini",
    "-c",
    "-p",
    "--plugin",
    "--config",
    "--basetemp",
    "--junitxml",
    "--cache-dir",
    "--upload-pack",
    "--receive-pack",
    "--work-tree",
    "--git-dir",
    "--no-index",
    "--paginate",
    "--textconv",
    "--confcutdir",
    "--pyargs",
    "--log-file",
    "--html",
    "--self-contained-html",
    "--cov-report",
    "--result-log",
    "--json-report-file",
    "--xml",
    "--output-file",
})

_NON_HUMAN_APPROVER_TOKENS = frozenset({"agent", "bot", "ai", "assistant", "auto", "self", "runtime"})

_ASK_CMD_PREFIXES = (
    "pip install",
    "pip3 install",
    "npm install",
    "npm i ",
    "pnpm add",
    "pnpm install",
    "yarn add",
)

DEFAULT_ALLOWED_TEST_COMMANDS: tuple[str, ...] = (
    "pytest",
    "python -m pytest",
    ".\\.venv\\scripts\\python.exe -m pytest",
    "npx tsc --noemit",
    "npx vitest run",
    "npm run build",
    "git status",
    "git diff",
    "git log",
    "git branch",
    "git show",
)


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalize_rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix().lower()
    except ValueError:
        return path.as_posix().lower()


def _is_sensitive_path(resolved: Path) -> bool:
    name = resolved.name
    if any(pat.search(name) for pat in _SENSITIVE_NAME_PATTERNS):
        return True
    parts_lower = {p.lower() for p in resolved.parts}
    if parts_lower & _SENSITIVE_PATH_PARTS:
        return True
    return False


def _is_system_path(resolved: Path) -> bool:
    s = resolved.as_posix().lower()
    return s.startswith(("c:/windows/", "c:/program files/", "/etc/", "/usr/", "/system/"))


def _resolve_target_path(raw_path: str, workspace_root: Path) -> Path | None:
    if not raw_path or "\x00" in raw_path:
        return None
    p = Path(raw_path)
    candidate = p if p.is_absolute() else (workspace_root / p)
    try:
        return candidate.resolve(strict=False)
    except OSError:
        return None


def _is_inside_workspace(resolved: Path, workspace_root: Path) -> bool:
    try:
        resolved.relative_to(workspace_root)
        return True
    except ValueError:
        return False


def _extract_path_args(args: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("Path", "path", "AbsolutePath", "SearchPath", "SearchDirectory", "TargetFile", "file_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            out.append(val.strip())
    return out


def _matches_self_protect(resolved: Path, ws_root: Path) -> str | None:
    rel_posix = _normalize_rel_posix(resolved, ws_root)
    full_posix = "/" + resolved.as_posix().lower().lstrip("/")
    rel_bounded = "/" + rel_posix.lstrip("/")
    if _SELF_PROTECT_DB_RE.search(full_posix) or _SELF_PROTECT_DB_RE.search(rel_posix):
        return rel_posix
    for marker in _SELF_PROTECT_WRITE_MARKERS:
        if marker in full_posix or marker in rel_bounded:
            return rel_posix
    return None


def _extract_command_arg(args: dict[str, Any]) -> str | None:
    for key in ("CommandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _tokenize_command(cmd: str) -> list[str] | None:
    try:
        tokens = shlex.split(cmd, posix=False)
    except ValueError:
        return None
    if not tokens:
        return None
    cleaned: list[str] = []
    for tok in tokens:
        t = tok.strip()
        if len(t) >= 2 and ((t[0] == t[-1] == '"') or (t[0] == t[-1] == "'")):
            t = t[1:-1]
        cleaned.append(t)
    return cleaned


def _arg_is_unsafe(tok: str, workspace_root: Path | None) -> bool:
    """Reject dangerous flags, traversal, and out-of-workspace absolute path arguments."""
    low = tok.lower()
    flag_head = low.split("=", 1)[0]
    if flag_head in _BLOCKED_CMD_FLAGS:
        return True
    # Reject short-attached forms like -ofile or -cfile.
    if low.startswith(("-o", "-c", "-p")) and len(low) > 2 and not low.startswith("--"):
        return True
    if tok.startswith("-") and "=" in tok:
        val = tok.split("=", 1)[1].strip()
        if val and _arg_is_path_escape(val, workspace_root):
            return True
    if _arg_is_path_escape(tok, workspace_root):
        return True
    return False


def _arg_is_path_escape(tok: str, workspace_root: Path | None) -> bool:
    if tok.startswith("-"):
        return False
    if ".." in Path(tok).parts:
        return True
    if workspace_root is not None and (tok.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[/\\]", tok)):
        resolved = _resolve_target_path(tok, workspace_root)
        if resolved is None or not _is_inside_workspace(resolved, workspace_root):
            return True
    return False


_SAFE_GIT_BRANCH_FLAGS = frozenset({
    "--show-current",
    "--list",
    "-l",
    "-a",
    "--all",
    "-r",
    "--remotes",
    "-v",
    "-vv",
    "--no-color",
})


def _match_allowlisted_tokens(
    cmd_tokens: list[str],
    allowed_test_commands: tuple[str, ...],
    workspace_root: Path | None,
) -> tuple[bool, str]:
    """Validate executable + subcommand tokens strictly and reject dangerous flags/escapes."""
    low_tokens = [t.lower() for t in cmd_tokens]
    for spec in allowed_test_commands:
        spec_tokens = _tokenize_command(spec)
        if not spec_tokens:
            continue
        spec_low = [t.lower() for t in spec_tokens]
        if len(low_tokens) < len(spec_low):
            continue
        if low_tokens[: len(spec_low)] != spec_low:
            continue
        rest = cmd_tokens[len(spec_low) :]
        for arg in rest:
            if _arg_is_unsafe(arg, workspace_root):
                return False, f"Disallowed or unsafe command argument blocked: {arg}"
        # Prevent mutating git branch operations (delete/force/rename/create) under read-only inspection.
        if spec_low == ["git", "branch"]:
            for arg in rest:
                if arg.lower() not in _SAFE_GIT_BRANCH_FLAGS:
                    return False, f"Mutating or unsupported git branch argument blocked: {arg}"
        return True, "matched"
    return False, "not_allowlisted"


def _apply_advisory_cannot_override_block(decision: Decision, advisory_verdict: str | None) -> Decision:
    """Guarantee advisory ML/threat-intel outputs can never downgrade a deterministic BLOCK."""
    if decision.verdict == Verdict.BLOCK:
        return decision
    if advisory_verdict and str(advisory_verdict).upper() == "ALLOW":
        return decision
    return decision


def _is_human_approver_id(approver_id: str, principal_id: str) -> bool:
    aid = approver_id.strip().lower()
    pid = principal_id.strip().lower()
    if len(aid) < 3 or aid == pid:
        return False
    tokens = {t for t in re.split(r"[^a-z0-9]+", aid) if t}
    if tokens & _NON_HUMAN_APPROVER_TOKENS:
        return False
    return True


@dataclass(frozen=True)
class WorkspaceGrant:
    """Human-authorized, time-limited, revocable grant for routine workspace operations."""

    grant_id: str
    principal_id: str
    workspace_root: str
    allowed_operations: tuple[str, ...]
    allowed_test_commands: tuple[str, ...]
    approver_id: str
    created_at: str
    expires_at: str
    allowed_server_ids: tuple[str, ...] = ("antigravity",)
    allowed_tools: tuple[str, ...] = ()
    revoked: bool = False
    revocation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "principal_id": self.principal_id,
            "workspace_root": self.workspace_root,
            "allowed_server_ids": list(self.allowed_server_ids),
            "allowed_operations": list(self.allowed_operations),
            "allowed_tools": list(self.allowed_tools),
            "allowed_test_commands": list(self.allowed_test_commands),
            "approver_id": self.approver_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked": self.revoked,
            "revocation_reason": self.revocation_reason,
        }


class WorkspaceGrantStore:
    """Thread-safe SQLite store of explicit human-authorized scoped developer workflow grants.

    Every row is integrity-protected with SHA-256 or keyed HMAC-SHA256 (when `integrity_key`
    is provided) and verified on every read; tampering fails closed with ValueError.
    """

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        integrity_key: bytes | str | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._integrity_key: bytes | None = None
        if integrity_key is not None:
            if isinstance(integrity_key, str):
                if not integrity_key.strip() or is_placeholder_secret(integrity_key):
                    raise ValueError("integrity_key must be a non-empty, non-placeholder secret")
                self._integrity_key = integrity_key.strip().encode("utf-8")
            else:
                key_bytes = bytes(integrity_key)
                if not key_bytes:
                    raise ValueError("integrity_key must not be empty")
                self._integrity_key = key_bytes

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workspace_grants (
                    grant_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    workspace_root TEXT NOT NULL,
                    allowed_server_ids TEXT NOT NULL DEFAULT 'antigravity',
                    allowed_operations TEXT NOT NULL,
                    allowed_tools TEXT NOT NULL DEFAULT '',
                    allowed_test_commands TEXT NOT NULL,
                    approver_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revocation_reason TEXT,
                    record_sha256 TEXT,
                    record_hmac TEXT
                )
                """
            )
            wg_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(workspace_grants)").fetchall()
            }
            if "allowed_server_ids" not in wg_cols:
                self._conn.execute(
                    "ALTER TABLE workspace_grants ADD COLUMN allowed_server_ids TEXT NOT NULL DEFAULT 'antigravity'"
                )
            if "allowed_tools" not in wg_cols:
                self._conn.execute(
                    "ALTER TABLE workspace_grants ADD COLUMN allowed_tools TEXT NOT NULL DEFAULT ''"
                )
            if "record_sha256" not in wg_cols:
                self._conn.execute("ALTER TABLE workspace_grants ADD COLUMN record_sha256 TEXT")
            if "record_hmac" not in wg_cols:
                self._conn.execute("ALTER TABLE workspace_grants ADD COLUMN record_hmac TEXT")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_canonical_payload(
        *,
        grant_id: str,
        principal_id: str,
        workspace_root: str,
        allowed_server_ids: str,
        allowed_operations: str,
        allowed_tools: str,
        allowed_test_commands: str,
        approver_id: str,
        created_at: str,
        expires_at: str,
        revoked: int,
        revocation_reason: str | None,
    ) -> str:
        return _canonical_json({
            "grant_id": grant_id,
            "principal_id": principal_id,
            "workspace_root": workspace_root,
            "allowed_server_ids": allowed_server_ids,
            "allowed_operations": allowed_operations,
            "allowed_tools": allowed_tools,
            "allowed_test_commands": allowed_test_commands,
            "approver_id": approver_id,
            "created_at": created_at,
            "expires_at": expires_at,
            "revoked": int(revoked),
            "revocation_reason": revocation_reason,
        })

    def _compute_digests(self, canonical_payload: str) -> tuple[str, str | None]:
        sha = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        tag: str | None = None
        if self._integrity_key is not None:
            tag = hmac.new(self._integrity_key, canonical_payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return sha, tag

    def _verify_row_integrity(self, r: sqlite3.Row) -> None:
        canonical = self._row_canonical_payload(
            grant_id=str(r["grant_id"]),
            principal_id=str(r["principal_id"]),
            workspace_root=str(r["workspace_root"]),
            allowed_server_ids=str(r["allowed_server_ids"]),
            allowed_operations=str(r["allowed_operations"]),
            allowed_tools=str(r["allowed_tools"]),
            allowed_test_commands=str(r["allowed_test_commands"]),
            approver_id=str(r["approver_id"]),
            created_at=str(r["created_at"]),
            expires_at=str(r["expires_at"]),
            revoked=int(r["revoked"]),
            revocation_reason=r["revocation_reason"],
        )
        expected_sha, expected_hmac = self._compute_digests(canonical)
        stored_sha = r["record_sha256"]
        stored_hmac = r["record_hmac"]

        if not isinstance(stored_sha, str) or not hmac.compare_digest(expected_sha, stored_sha):
            raise ValueError(f"Workspace grant integrity verification failed for {r['grant_id']}")
        if self._integrity_key is not None:
            if not isinstance(stored_hmac, str) or not stored_hmac:
                raise ValueError(f"Workspace grant HMAC missing for {r['grant_id']}")
            if expected_hmac is None or not hmac.compare_digest(expected_hmac, stored_hmac):
                raise ValueError(f"Workspace grant HMAC verification failed for {r['grant_id']}")
        elif isinstance(stored_hmac, str) and stored_hmac:
            raise ValueError(f"Workspace grant {r['grant_id']} requires integrity_key for HMAC verification")

    def issue_grant(
        self,
        *,
        principal_id: str,
        workspace_root: str | Path,
        allowed_server_ids: tuple[str, ...] | list[str] = ("antigravity",),
        allowed_operations: tuple[str, ...] | list[str] = ("read", "search", "edit", "test_command"),
        allowed_tools: tuple[str, ...] | list[str] = (),
        allowed_test_commands: tuple[str, ...] | list[str] = DEFAULT_ALLOWED_TEST_COMMANDS,
        approver_id: str,
        ttl_seconds: int = 3600,
    ) -> WorkspaceGrant:
        """Issue a scoped grant authorized by a distinct human operator (agents cannot self-approve)."""
        pid = principal_id.strip()
        aid = approver_id.strip()
        if not pid:
            raise ValueError("principal_id must be non-empty")
        if not aid:
            raise ValueError("approver_id must be non-empty")
        if not _is_human_approver_id(aid, pid):
            raise PermissionError("Agent cannot authorize its own workspace grant; verified human approver required")
        # R2: Require a valid keyed HMAC secret before creating any durable workspace grant.
        if self.db_path != ":memory:" and self._integrity_key is None:
            raise ValueError("integrity_key (HMAC secret) is required to create durable workspace grants")
        srv_ids = tuple(sorted({str(s).strip() for s in allowed_server_ids if str(s).strip()}))
        if not srv_ids:
            raise ValueError("allowed_server_ids must be non-empty")
        ops = tuple(sorted({str(o).strip() for o in allowed_operations}))
        if not ops or not set(ops).issubset(VALID_WORKSPACE_OPS):
            raise ValueError(f"allowed_operations must be a non-empty subset of {sorted(VALID_WORKSPACE_OPS)}")
        tools_tuple = tuple(sorted({str(t).strip() for t in allowed_tools if str(t).strip()}))
        if tools_tuple and not set(tools_tuple).issubset(_TOOL_TO_OP.keys()):
            unknown = sorted(set(tools_tuple) - set(_TOOL_TO_OP.keys()))
            raise ValueError(f"allowed_tools contains unsupported tool name(s): {unknown}")
        ttl = max(1, min(86400, int(ttl_seconds)))
        root_resolved_path = Path(workspace_root).resolve(strict=False)
        # F4: Never permit placing the grant DB inside the workspace authorized by that grant.
        if self.db_path != ":memory:":
            db_resolved = Path(self.db_path).resolve(strict=False)
            if _is_inside_workspace(db_resolved, root_resolved_path):
                raise ValueError("workspace_grants DB path must be outside authorized workspace_root")
        root_resolved = str(root_resolved_path)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl)
        grant_id = f"wsg_{secrets.token_urlsafe(12)}"
        cmds = tuple(str(c).strip().lower() for c in allowed_test_commands if str(c).strip())
        srv_str = ",".join(srv_ids)
        ops_str = ",".join(ops)
        tools_str = ",".join(tools_tuple)
        cmds_str = "\n".join(cmds)
        created_iso = now.isoformat()
        expires_iso = expires.isoformat()
        canonical = self._row_canonical_payload(
            grant_id=grant_id,
            principal_id=pid,
            workspace_root=root_resolved,
            allowed_server_ids=srv_str,
            allowed_operations=ops_str,
            allowed_tools=tools_str,
            allowed_test_commands=cmds_str,
            approver_id=aid,
            created_at=created_iso,
            expires_at=expires_iso,
            revoked=0,
            revocation_reason=None,
        )
        rec_sha, rec_hmac = self._compute_digests(canonical)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO workspace_grants (
                    grant_id, principal_id, workspace_root, allowed_server_ids,
                    allowed_operations, allowed_tools, allowed_test_commands,
                    approver_id, created_at, expires_at, revoked, revocation_reason,
                    record_sha256, record_hmac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)
                """,
                (
                    grant_id,
                    pid,
                    root_resolved,
                    srv_str,
                    ops_str,
                    tools_str,
                    cmds_str,
                    aid,
                    created_iso,
                    expires_iso,
                    rec_sha,
                    rec_hmac,
                ),
            )
            self._conn.commit()
        return WorkspaceGrant(
            grant_id=grant_id,
            principal_id=pid,
            workspace_root=root_resolved,
            allowed_server_ids=srv_ids,
            allowed_operations=ops,
            allowed_tools=tools_tuple,
            allowed_test_commands=cmds,
            approver_id=aid,
            created_at=created_iso,
            expires_at=expires_iso,
        )

    def revoke_grant(self, grant_id: str, *, reason: str = "revoked by operator") -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT * FROM workspace_grants WHERE grant_id = ?",
                    (grant_id,),
                ).fetchone()
                if r is None:
                    self._conn.rollback()
                    return False
                self._verify_row_integrity(r)
                canonical = self._row_canonical_payload(
                    grant_id=str(r["grant_id"]),
                    principal_id=str(r["principal_id"]),
                    workspace_root=str(r["workspace_root"]),
                    allowed_server_ids=str(r["allowed_server_ids"]),
                    allowed_operations=str(r["allowed_operations"]),
                    allowed_tools=str(r["allowed_tools"]),
                    allowed_test_commands=str(r["allowed_test_commands"]),
                    approver_id=str(r["approver_id"]),
                    created_at=str(r["created_at"]),
                    expires_at=str(r["expires_at"]),
                    revoked=1,
                    revocation_reason=reason,
                )
                new_sha, new_hmac = self._compute_digests(canonical)
                cur = self._conn.execute(
                    "UPDATE workspace_grants SET revoked = 1, revocation_reason = ?, "
                    "record_sha256 = ?, record_hmac = ? WHERE grant_id = ?",
                    (reason, new_sha, new_hmac, grant_id),
                )
                self._conn.commit()
                return cur.rowcount > 0
            except Exception:
                self._conn.rollback()
                raise

    def list_grants(
        self,
        *,
        principal_id: str | None = None,
        include_inactive: bool = True,
    ) -> list[WorkspaceGrant]:
        now = datetime.now(timezone.utc)
        with self._lock:
            if principal_id:
                rows = self._conn.execute(
                    "SELECT * FROM workspace_grants WHERE principal_id = ? ORDER BY created_at DESC",
                    (principal_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM workspace_grants ORDER BY created_at DESC"
                ).fetchall()
        out: list[WorkspaceGrant] = []
        for r in rows:
            self._verify_row_integrity(r)
            # F5: Handle malformed timestamps explicitly — never authorize corrupt grants.
            try:
                exp_dt = datetime.fromisoformat(str(r["expires_at"]))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                is_expired = exp_dt <= now
            except (ValueError, TypeError):
                is_expired = True
            is_revoked = bool(r["revoked"])
            if not include_inactive and (is_expired or is_revoked):
                continue
            out.append(
                WorkspaceGrant(
                    grant_id=str(r["grant_id"]),
                    principal_id=str(r["principal_id"]),
                    workspace_root=str(r["workspace_root"]),
                    allowed_server_ids=tuple(x for x in str(r["allowed_server_ids"]).split(",") if x),
                    allowed_operations=tuple(x for x in str(r["allowed_operations"]).split(",") if x),
                    allowed_tools=tuple(x for x in str(r["allowed_tools"]).split(",") if x),
                    allowed_test_commands=tuple(x for x in str(r["allowed_test_commands"]).splitlines() if x),
                    approver_id=str(r["approver_id"]),
                    created_at=str(r["created_at"]),
                    expires_at=str(r["expires_at"]),
                    revoked=is_revoked,
                    revocation_reason=r["revocation_reason"],
                )
            )
        return out

    def _active_grants_for(self, principal_id: str | None) -> list[WorkspaceGrant]:
        if not principal_id:
            return []
        return self.list_grants(principal_id=principal_id, include_inactive=False)

    def evaluate(
        self,
        *,
        server_id: str,
        call: ToolCall,
        principal_id: str | None,
    ) -> Decision | None:
        """Evaluate a known host dev tool against active human-authorized workspace grants.

        Returns None when the tool is unknown or no active grant matches (including server_id),
        so the caller falls through to deterministic default-deny (mcp_unregistered_tool).
        """
        op = _TOOL_TO_OP.get(call.name)
        if op is None:
            return None

        grants = self._active_grants_for(principal_id)
        if not grants:
            return None

        # F1: Exact server_id match required — never let one server's grant authorize another.
        matching_grants = [g for g in grants if server_id in g.allowed_server_ids]
        if not matching_grants:
            return None

        args = call.args if isinstance(call.args, dict) else {}

        if op in ("read", "search", "edit"):
            raw_paths = _extract_path_args(args)
            if not raw_paths:
                return Decision(
                    verdict=Verdict.BLOCK,
                    reason=f"Missing target path for workspace {op} operation ({server_id}:{call.name})",
                    rule_id="workspace_missing_path",
                    tainted_by=[],
                    call=call,
                )
            outside_root_fallback: Decision | None = None
            for g in matching_grants:
                if op not in g.allowed_operations:
                    continue
                if g.allowed_tools and call.name not in g.allowed_tools:
                    continue
                ws_root = Path(g.workspace_root).resolve(strict=False)
                ask_manifest_name: str | None = None
                outside_this_grant = False
                for raw_path in raw_paths:
                    resolved = _resolve_target_path(raw_path, ws_root)
                    if resolved is None:
                        return Decision(
                            verdict=Verdict.BLOCK,
                            reason=f"Invalid or unsafe path for {server_id}:{call.name}",
                            rule_id="workspace_invalid_path",
                            tainted_by=[],
                            call=call,
                        )
                    if _is_sensitive_path(resolved):
                        return Decision(
                            verdict=Verdict.BLOCK,
                            reason=f"Credential, key, or protected AgentFirewall file access blocked ({resolved.name}). Action: exclude sensitive files or use an explicit secret-free path.",
                            rule_id="workspace_sensitive_file_blocked",
                            tainted_by=[],
                            call=call,
                        )
                    if _is_system_path(resolved):
                        return Decision(
                            verdict=Verdict.BLOCK,
                            reason=f"System path access blocked outside workspace ({resolved.name}). Action: operate only on files inside the authorized workspace.",
                            rule_id="workspace_system_path_blocked",
                            tainted_by=[],
                            call=call,
                        )
                    if not _is_inside_workspace(resolved, ws_root):
                        outside_root_fallback = Decision(
                            verdict=Verdict.BLOCK,
                            reason="Path traversal or access outside authorized workspace root blocked. Action: keep target paths within the granted workspace or request a separate scoped grant.",
                            rule_id="workspace_path_outside_root",
                            tainted_by=[],
                            call=call,
                        )
                        outside_this_grant = True
                        break
                    if op == "edit":
                        protected_rel = _matches_self_protect(resolved, ws_root)
                        if protected_rel is not None:
                            return Decision(
                                verdict=Verdict.BLOCK,
                                reason=f"Modification of security-critical AgentFirewall file blocked: {protected_rel}",
                                rule_id="workspace_self_protect_blocked",
                                tainted_by=[],
                                call=call,
                            )
                        if resolved.name.lower() in _ASK_WRITE_FILENAMES:
                            ask_manifest_name = resolved.name
                if outside_this_grant:
                    continue
                if ask_manifest_name is not None:
                    return Decision(
                        verdict=Verdict.ASK,
                        reason=f"Modifying dependency/project manifest requires approval: {ask_manifest_name}",
                        rule_id="workspace_manifest_edit_ask",
                        tainted_by=[],
                        call=call,
                    )
                return Decision(
                    verdict=Verdict.ALLOW,
                    reason=f"Authorized workspace {op} under grant {g.grant_id}",
                    rule_id=f"workspace_{op}_allow",
                    tainted_by=[],
                    call=call,
                )
            if outside_root_fallback is not None:
                return outside_root_fallback
            return Decision(
                verdict=Verdict.BLOCK,
                reason=f"Tool '{call.name}' is not permitted by active workspace grant for {server_id}",
                rule_id="workspace_tool_not_allowed",
                tainted_by=[],
                call=call,
            )

        # op == "test_command"
        cmd = _extract_command_arg(args)
        if not cmd:
            return Decision(
                verdict=Verdict.BLOCK,
                reason="Missing command line for workspace command evaluation",
                rule_id="workspace_missing_command",
                tainted_by=[],
                call=call,
            )
        if _SHELL_META_RE.search(cmd):
            return Decision(
                verdict=Verdict.BLOCK,
                reason="Shell chaining, redirection, or substitution blocked inside workspace grant. Action: run a single bounded command without shell operators.",
                rule_id="workspace_shell_meta_blocked",
                tainted_by=[],
                call=call,
            )
        if any(pat.search(cmd) for pat in _BLOCKED_CMD_PATTERNS):
            return Decision(
                verdict=Verdict.BLOCK,
                reason="Destructive, exfiltration, credential, or tamper command blocked",
                rule_id="workspace_dangerous_command_blocked",
                tainted_by=[],
                call=call,
            )
        tokens = _tokenize_command(cmd)
        if tokens is None:
            return Decision(
                verdict=Verdict.BLOCK,
                reason="Malformed or unbalanced quoting in command blocked",
                rule_id="workspace_malformed_command_blocked",
                tainted_by=[],
                call=call,
            )
        cmd_grants = [
            g
            for g in matching_grants
            if "test_command" in g.allowed_operations
            and (not g.allowed_tools or call.name in g.allowed_tools)
        ]
        if not cmd_grants:
            # Read/edit-only grants never authorize commands directly; hard-block checks
            # above already rejected malicious/destructive/chaining/credential commands.
            # Return a distinct ASK so eligible benign commands require explicit, single-use,
            # out-of-band bound approval without ever expanding the active grant.
            return Decision(
                verdict=Verdict.ASK,
                reason=(
                    f"Tool '{call.name}' is outside active workspace grant(s) for {server_id}; "
                    "explicit single-use approval bound to this exact command is required"
                ),
                rule_id="workspace_command_not_granted_ask",
                tainted_by=[],
                call=call,
            )
        cmd_lower = cmd.lower().strip()
        if any(cmd_lower.startswith(prefix) for prefix in _ASK_CMD_PREFIXES):
            return Decision(
                verdict=Verdict.ASK,
                reason="Dependency installation requires explicit user approval",
                rule_id="workspace_dep_install_ask",
                tainted_by=[],
                call=call,
            )
        for g in cmd_grants:
            ws_root = Path(g.workspace_root).resolve(strict=False)
            ok, msg = _match_allowlisted_tokens(tokens, g.allowed_test_commands, ws_root)
            if ok:
                return Decision(
                    verdict=Verdict.ALLOW,
                    reason=f"Approved test command under workspace grant {g.grant_id}",
                    rule_id="workspace_test_command_allow",
                    tainted_by=[],
                    call=call,
                )
            if msg != "not_allowlisted":
                return Decision(
                    verdict=Verdict.BLOCK,
                    reason=msg,
                    rule_id="workspace_dangerous_command_arg_blocked",
                    tainted_by=[],
                    call=call,
                )
        return Decision(
            verdict=Verdict.ASK,
            reason="Unfamiliar command outside approved workspace test allowlist requires approval",
            rule_id="workspace_command_ask",
            tainted_by=[],
            call=call,
        )
