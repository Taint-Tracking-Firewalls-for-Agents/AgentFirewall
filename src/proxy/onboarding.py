"""First-run initialization, MCP config wrapping, and lifecycle helpers for AgentFirewall."""
from __future__ import annotations

from datetime import datetime, timezone
import importlib.metadata
import importlib.resources
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import sys
import tempfile
from typing import Any

from agent.config import is_placeholder_secret
from firewall.audit import AuditLog
from firewall.coverage import assess_protection_coverage
from firewall.identity import AgentCapabilityStore
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from firewall.storage import SQLiteAuditStore
from firewall.verify import lint_policy
from proxy.client import ProxyClient
from proxy.isolation import host_isolation_capabilities
from proxy.server import ServerSessionStore

SCHEMA_VERSION = 1
DEFAULT_POLICY_YAML = """default: ask
tools:
  search_notes:  {tier: read_only,    tainted: allow, output_label: trusted}
  read_webpage:  {tier: network_read, tainted: allow_if_args_trusted, output_label: untrusted, sensitive_args: [url]}
  read_file:     {tier: read_only,    tainted: allow, output_label: from_store}
  write_file:    {tier: local_write,  tainted: ask,   output_label: inherit, sensitive_args: [path]}
  send_email:    {tier: external,     tainted: block, output_label: untrusted, sensitive_args: [to]}
  http_post:     {tier: external,     tainted: block, output_label: untrusted, sensitive_args: [url]}
  run_shell:     {tier: external,     tainted: block, output_label: untrusted, sensitive_args: [cmd],  provenance_override: false}
  delete_file:   {tier: external,     tainted: block, output_label: untrusted, sensitive_args: [path], provenance_override: false}
"""

DB_FILENAMES = (
    "audit_engine.db",
    "sessions_engine.db",
    "ops_engine.db",
    "provenance_engine.db",
    "registry_engine.db",
    "capabilities_engine.db",
    "tasks_engine.db",
    "intel_engine.db",
    "crl_engine.db",
    "workspace_grants.db",
)

STATE_FILENAMES = (
    "lockdown_state.json",
)

SUPPORTED_MCP_CONFIG_NAMES = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    "claude_desktop_config.json",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def get_package_version() -> str:
    try:
        return importlib.metadata.version("agentfirewall")
    except importlib.metadata.PackageNotFoundError:
        return "0.1.0-dev"


def default_home_dir() -> Path:
    env_home = os.environ.get("AGENTFIREWALL_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".agentfirewall").resolve()


def _apply_restrictive_permissions(path: Path, *, is_dir: bool) -> dict[str, Any]:
    """Apply 0700 (dirs) / 0600 (files) where supported and report honestly."""
    target_mode = 0o700 if is_dir else 0o600
    try:
        os.chmod(path, target_mode)
    except OSError as exc:
        return {
            "path": str(path),
            "posix_mode_enforced": False,
            "mode_octal": None,
            "note": f"chmod failed ({type(exc).__name__}); verify OS ACLs manually.",
        }
    actual_mode = stat.S_IMODE(os.stat(path).st_mode)
    if os.name == "posix":
        enforced = (actual_mode & 0o077) == 0
        return {
            "path": str(path),
            "posix_mode_enforced": enforced,
            "mode_octal": oct(actual_mode),
            "note": "POSIX owner-only mode applied." if enforced else "Group/other permission bits remain set.",
        }
    return {
        "path": str(path),
        "posix_mode_enforced": False,
        "mode_octal": oct(actual_mode),
        "note": "Windows does not enforce POSIX 0700/0600 bits; relies on user-profile NTFS ACLs.",
    }


def _atomic_write_text(target: Path, content: str, *, mode: int = 0o600) -> dict[str, Any]:
    """Write text atomically to target via temp file in same directory."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".afw_tmp_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return _apply_restrictive_permissions(target, is_dir=False)


def parse_env_file(path: Path) -> dict[str, str]:
    """Strictly parse a KEY=VALUE env file without shell expansion or eval."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key or not key.replace("_", "").isalnum():
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val
    return values


def _generate_distinct_secrets() -> dict[str, str]:
    generated: dict[str, str] = {}
    seen: set[str] = set()
    for name in ("AGENTFIREWALL_TOKEN", "AGENTFIREWALL_ADMIN_TOKEN", "AUDIT_HMAC_KEY"):
        candidate = secrets.token_urlsafe(32)
        while candidate in seen or len(candidate) < 32 or is_placeholder_secret(candidate):
            candidate = secrets.token_urlsafe(32)
        seen.add(candidate)
        generated[name] = candidate
    return generated


def get_bundled_default_policy_path() -> Path | None:
    """Locate the packaged default policy YAML independently of the source checkout."""
    try:
        resource = importlib.resources.files("proxy").joinpath("policies/default.yaml")
        if resource.is_file():
            return Path(str(resource))
    except Exception:
        pass
    repo_fallback = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"
    if repo_fallback.is_file():
        return repo_fallback
    return None


def _resolve_default_policy_text(explicit_policy: str | None = None) -> str:
    if explicit_policy:
        return Path(explicit_policy).read_text(encoding="utf-8")
    bundled = get_bundled_default_policy_path()
    if bundled is not None and bundled.is_file():
        return bundled.read_text(encoding="utf-8")
    return DEFAULT_POLICY_YAML


def _validate_config_values(config: dict[str, str], policy_path: Path) -> list[str]:
    issues: list[str] = []
    rt = config.get("AGENTFIREWALL_TOKEN", "").strip()
    adm = config.get("AGENTFIREWALL_ADMIN_TOKEN", "").strip()
    hkey = config.get("AUDIT_HMAC_KEY", "").strip()

    if len(rt) < 16 or is_placeholder_secret(rt):
        issues.append("AGENTFIREWALL_TOKEN missing, placeholder, or shorter than 16 chars")
    if len(adm) < 16 or is_placeholder_secret(adm):
        issues.append("AGENTFIREWALL_ADMIN_TOKEN missing, placeholder, or shorter than 16 chars")
    if rt and adm and rt == adm:
        issues.append("AGENTFIREWALL_TOKEN and AGENTFIREWALL_ADMIN_TOKEN must be distinct")
    if not hkey or is_placeholder_secret(hkey):
        issues.append("AUDIT_HMAC_KEY missing or placeholder (audit will be hash-only)")
    elif hkey in (rt, adm):
        issues.append("AUDIT_HMAC_KEY must be distinct from runtime/admin bearer tokens")

    if not policy_path.is_file():
        issues.append(f"policy_missing: {policy_path}")
    else:
        try:
            pol = Policy.from_yaml(str(policy_path))
            for err in lint_policy(pol, list(pol.tools.keys())):
                issues.append(f"policy_lint: {err}")
        except Exception as exc:
            issues.append(f"policy_load_error: {type(exc).__name__}")
    return issues


def run_offline_self_test(policy_path: str | Path) -> dict[str, bool]:
    """Run deterministic offline security self-tests without starting a daemon."""
    from firewall.copilot import SecurityAnalystCopilot
    from firewall.intel import AdvisoryKnowledgeIndex, ingest_cisa_kev_payload

    checks: dict[str, bool] = {}
    try:
        pol = Policy.from_yaml(str(policy_path))
        checks["policy_lint_ok"] = not lint_policy(pol, list(pol.tools.keys()))
    except Exception:
        checks["policy_lint_ok"] = False

    reg = MCPToolRegistry()
    checks["default_deny_registry_ok"] = (
        reg.validate_call(server_id="s", tool_name="unreg", args={}).allowed is False
    )
    cap_st = AgentCapabilityStore()
    cap_st.grant_root(
        owner_principal_id="a1",
        task_id="t1",
        allowed_tools=["read_inbox"],
        allowed_scopes=["inbox.read"],
        max_risk_tier="read_only",
        actor_role="admin",
    )
    checks["capability_least_priv_ok"] = (
        cap_st.authorize(principal_id="a1", task_id="t1", tool_name="send_email")[0] is False
    )
    cop = SecurityAnalystCopilot().investigate("status", audit_events=[])
    checks["copilot_read_only_ok"] = (
        cop.can_authorize is False
        and cop.can_modify_policy is False
        and cop.can_execute_containment is False
    )
    checks["intel_malformed_safe_ok"] = (
        ingest_cisa_kev_payload(AdvisoryKnowledgeIndex(), "malformed") == []  # type: ignore[arg-type]
    )
    try:
        from firewall.device_privacy import DevicePrivacyGuard
        from firewall.labels import TaintedContext, ToolCall, Verdict

        dpg = DevicePrivacyGuard()
        ctx = TaintedContext()
        clip = dpg.evaluate(ToolCall(call_id="st1", name="read_clipboard", args={}), ctx)
        shot = dpg.evaluate(ToolCall(call_id="st2", name="take_screenshot", args={}), ctx)
        unk = dpg.evaluate(ToolCall(call_id="st3", name="unknown_device_access", args={}), ctx)
        checks["device_privacy_guard_ok"] = (
            clip is not None
            and clip.verdict == Verdict.BLOCK
            and shot is not None
            and shot.verdict == Verdict.ASK
            and unk is not None
            and unk.verdict == Verdict.BLOCK
        )
    except Exception:
        checks["device_privacy_guard_ok"] = False
    return checks


def _init_sqlite_stores_detailed(data_dir: Path, *, hmac_key: str | None) -> tuple[list[str], dict[str, str]]:
    """Initialize all persistent SQLite schemas cleanly without discarding existing data.

    Returns (initialized_paths, skipped_reasons_by_filename).
    """
    from firewall.intel_kb import PersistentKnowledgeBase
    from firewall.self_protect import CredentialRevocationList
    from firewall.tasks import GovernedTaskOrchestrator
    from firewall.workspace_scope import WorkspaceGrantStore

    initialized: list[str] = []
    skipped: dict[str, str] = {}
    audit_db = data_dir / "audit_engine.db"
    session_db = data_dir / "sessions_engine.db"
    ops_db = data_dir / "ops_engine.db"
    prov_db = data_dir / "provenance_engine.db"
    reg_db = data_dir / "registry_engine.db"
    cap_db = data_dir / "capabilities_engine.db"
    task_db = data_dir / "tasks_engine.db"
    intel_db = data_dir / "intel_engine.db"
    crl_db = data_dir / "crl_engine.db"
    ws_grants_db = data_dir / "workspace_grants.db"

    stores: list[Any] = []
    try:
        a_store = SQLiteAuditStore(str(audit_db))
        stores.append(a_store)
        _ = AuditLog(store=a_store, hmac_key=hmac_key)
        initialized.append(str(audit_db))

        s_store = ServerSessionStore(db_path=str(session_db))
        stores.append(s_store)
        initialized.append(str(session_db))

        o_store = OpsStateStore(str(ops_db))
        stores.append(o_store)
        initialized.append(str(ops_db))

        p_store = ProvenanceGraphStore(str(prov_db))
        stores.append(p_store)
        initialized.append(str(prov_db))

        r_store = MCPToolRegistry(db_path=str(reg_db))
        stores.append(r_store)
        initialized.append(str(reg_db))

        c_store = AgentCapabilityStore(db_path=str(cap_db))
        stores.append(c_store)
        initialized.append(str(cap_db))

        t_store = GovernedTaskOrchestrator(db_path=str(task_db))
        stores.append(t_store)
        initialized.append(str(task_db))

        kb_store = PersistentKnowledgeBase(db_path=str(intel_db))
        stores.append(kb_store)
        initialized.append(str(intel_db))

        crl_store = CredentialRevocationList(db_path=str(crl_db))
        stores.append(crl_store)
        initialized.append(str(crl_db))

        # Durable workspace grants require a valid non-placeholder HMAC key.
        clean_hmac = (hmac_key or "").strip()
        if not clean_hmac or is_placeholder_secret(clean_hmac):
            skipped["workspace_grants.db"] = "AUDIT_HMAC_KEY missing or placeholder"
        else:
            try:
                ws_store = WorkspaceGrantStore(db_path=str(ws_grants_db), integrity_key=clean_hmac)
                stores.append(ws_store)
                initialized.append(str(ws_grants_db))
            except Exception as exc:
                skipped["workspace_grants.db"] = f"WorkspaceGrantStore initialization failed ({type(exc).__name__})"
    finally:
        for st in stores:
            try:
                if hasattr(st, "close"):
                    st.close()
                elif hasattr(st, "_conn") and st._conn is not None:
                    st._conn.close()
            except Exception:
                pass
        for name in (*DB_FILENAMES, *STATE_FILENAMES):
            p = data_dir / name
            if p.is_file():
                _apply_restrictive_permissions(p, is_dir=False)
            for suffix in ("-wal", "-shm", "-journal"):
                sp = data_dir / f"{name}{suffix}"
                if sp.is_file() and not sp.is_symlink():
                    _apply_restrictive_permissions(sp, is_dir=False)
    return initialized, skipped


def _init_sqlite_stores(data_dir: Path, *, hmac_key: str | None) -> list[str]:
    """Initialize all persistent SQLite schemas cleanly without discarding existing data."""
    initialized, _ = _init_sqlite_stores_detailed(data_dir, hmac_key=hmac_key)
    return initialized


def _format_env_content(
    *,
    home_dir: Path,
    policy_path: Path,
    host: str,
    port: int,
    tokens: dict[str, str],
) -> str:
    clean_host = str(host).strip()
    if any(ch in clean_host for ch in ("\r", "\n", "\0")):
        raise ValueError("Host must not contain control characters")
    return "\n".join([
        "# AgentFirewall local configuration (DO NOT COMMIT OR SHARE)",
        f"AGENTFIREWALL_HOME={home_dir}",
        f"AGENTFIREWALL_POLICY={policy_path}",
        f"AGENTFIREWALL_HOST={clean_host}",
        f"AGENTFIREWALL_PORT={int(port)}",
        "AGENTFIREWALL_ENV=production",
        f"AGENTFIREWALL_TOKEN={tokens['AGENTFIREWALL_TOKEN']}",
        f"AGENTFIREWALL_ADMIN_TOKEN={tokens['AGENTFIREWALL_ADMIN_TOKEN']}",
        f"AUDIT_HMAC_KEY={tokens['AUDIT_HMAC_KEY']}",
        "",
    ])


def initialize_agentfirewall(
    *,
    home_dir: Path | None = None,
    policy_source: str | None = None,
    host: str | None = None,
    port: int | None = None,
    force_rotate_secrets: bool = False,
    preserve_hmac_key: bool = False,
    isolation_profile: str = "standard",
) -> dict[str, Any]:
    """Initialize ~/.agentfirewall securely without overwriting secrets unless forced."""
    home = (home_dir or default_home_dir()).resolve()
    data_dir = home / "data"
    backups_dir = home / "backups"
    config_path = home / "config.env"
    policy_path = home / "policy.yaml"
    install_meta_path = home / "install.json"

    home.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    backups_dir.mkdir(parents=True, exist_ok=True)
    perm_home = _apply_restrictive_permissions(home, is_dir=True)
    perm_data = _apply_restrictive_permissions(data_dir, is_dir=True)
    perm_backups = _apply_restrictive_permissions(backups_dir, is_dir=True)

    reused_existing_config = False
    backup_created: str | None = None
    eff_host = (host or "127.0.0.1").strip()
    eff_port = int(port if port is not None else 8080)
    if config_path.is_file() and not force_rotate_secrets:
        reused_existing_config = True
        cfg_values = parse_env_file(config_path)
        perm_cfg = _apply_restrictive_permissions(config_path, is_dir=False)
    else:
        existing_cfg = parse_env_file(config_path) if config_path.is_file() else {}
        if config_path.is_file() and force_rotate_secrets:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            bak_path = backups_dir / f"config.env.{stamp}.bak"
            shutil.copy2(config_path, bak_path)
            _apply_restrictive_permissions(bak_path, is_dir=False)
            backup_created = str(bak_path)
            if host is None and existing_cfg.get("AGENTFIREWALL_HOST"):
                eff_host = existing_cfg["AGENTFIREWALL_HOST"].strip()
            if port is None and existing_cfg.get("AGENTFIREWALL_PORT", "").strip().isdigit():
                eff_port = int(existing_cfg["AGENTFIREWALL_PORT"].strip())
        tokens = _generate_distinct_secrets()
        # When preserve_hmac_key=True, keep existing AUDIT_HMAC_KEY so historical audit chains
        # and workspace-grant HMACs stay verifiable during bearer-token rotation.
        existing_hmac = existing_cfg.get("AUDIT_HMAC_KEY", "").strip()
        if existing_hmac and not is_placeholder_secret(existing_hmac) and preserve_hmac_key:
            tokens["AUDIT_HMAC_KEY"] = existing_hmac
        env_text = _format_env_content(
            home_dir=home,
            policy_path=policy_path,
            host=eff_host,
            port=eff_port,
            tokens=tokens,
        )
        perm_cfg = _atomic_write_text(config_path, env_text, mode=0o600)
        cfg_values = parse_env_file(config_path)

    if not policy_path.is_file() or policy_source:
        policy_text = _resolve_default_policy_text(policy_source)
        _atomic_write_text(policy_path, policy_text, mode=0o600)

    db_paths = _init_sqlite_stores(data_dir, hmac_key=cfg_values.get("AUDIT_HMAC_KEY") or None)

    meta: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "version": get_package_version(),
        "initialized_at": _utc_now_iso(),
        "home": str(home),
        "config_path": str(config_path),
        "policy_path": str(policy_path),
        "data_dir": str(data_dir),
        "engine_url": f"http://{cfg_values.get('AGENTFIREWALL_HOST', eff_host)}:{cfg_values.get('AGENTFIREWALL_PORT', eff_port)}",
        "isolation_profile": isolation_profile if isolation_profile in ("standard", "container") else "standard",
    }
    if install_meta_path.is_file():
        try:
            old_meta = json.loads(install_meta_path.read_text(encoding="utf-8"))
            if isinstance(old_meta, dict) and old_meta.get("initialized_at"):
                meta["initialized_at"] = old_meta["initialized_at"]
                meta["updated_at"] = _utc_now_iso()
        except Exception:
            meta["updated_at"] = _utc_now_iso()
    _atomic_write_text(install_meta_path, json.dumps(meta, indent=2) + "\n", mode=0o600)

    config_issues = _validate_config_values(cfg_values, policy_path)
    self_test_checks = run_offline_self_test(policy_path)
    ok = (not config_issues) and all(self_test_checks.values())

    return {
        "ok": ok,
        "home": str(home),
        "config_path": str(config_path),
        "policy_path": str(policy_path),
        "data_dir": str(data_dir),
        "reused_existing_config": reused_existing_config,
        "secrets_rotated": bool(force_rotate_secrets and backup_created),
        "backup_created": backup_created,
        "initialized_databases": db_paths,
        "permissions": {
            "home": perm_home,
            "data": perm_data,
            "backups": perm_backups,
            "config_env": perm_cfg,
        },
        "config_issues": config_issues,
        "self_test": self_test_checks,
        "isolation_profile": meta["isolation_profile"],
        "isolation_note": (
            "Standard profile protects tool calls routed through the local Security Engine / MCPReverseProxy. "
            "Optional container isolation (deploy/docker-compose.yml) adds Linux read-only rootfs, seccomp, "
            "resource limits, and kernel-enforced outbound egress blocking."
        ),
        "protection_warning": (
            "Initializing AgentFirewall does NOT automatically protect any AI agent. "
            "Start the engine and route MCP traffic via `agentfirewall wrap` / MCPReverseProxy."
        ),
    }


def _manifest_path(home: Path) -> Path:
    return home / "backups" / "wrap_manifest.json"


def _load_wrap_manifest(home: Path) -> dict[str, Any]:
    p = _manifest_path(home)
    if not p.is_file():
        return {"entries": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            return data
    except Exception:
        pass
    return {"entries": []}


def _save_wrap_manifest(home: Path, manifest: dict[str, Any]) -> None:
    _atomic_write_text(_manifest_path(home), json.dumps(manifest, indent=2) + "\n", mode=0o600)


def _is_already_wrapped(entry: dict[str, Any]) -> bool:
    cmd = str(entry.get("command", ""))
    args = entry.get("args")
    if not isinstance(args, list):
        return False
    str_args = [str(a) for a in args]
    is_py_or_afw = (
        "agentfirewall" in cmd
        or cmd.endswith("python")
        or cmd.endswith("python.exe")
        or cmd.endswith("python3")
    )
    return is_py_or_afw and (
        "proxy-stdio" in str_args
        or any(a.replace("\\", "/").endswith("launch_mcp_proxy.py") for a in str_args)
    )


def wrap_mcp_config(
    *,
    config_path: Path,
    home_dir: Path | None = None,
    engine_url: str | None = None,
    server_filter: set[str] | None = None,
    dry_run: bool = False,
    apply: bool = False,
    python_executable: str | None = None,
) -> dict[str, Any]:
    """Safely wrap supported stdio MCP servers in a JSON client config with backup and rollback."""
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = config_path.expanduser().resolve()
    if not cfg_path.is_file():
        return {
            "ok": False,
            "config_path": str(cfg_path),
            "error": "MCP configuration file not found.",
            "supported": False,
        }

    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except Exception as exc:
        return {
            "ok": False,
            "config_path": str(cfg_path),
            "error": f"Malformed JSON configuration ({type(exc).__name__}); file left untouched.",
            "supported": False,
        }

    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        return {
            "ok": False,
            "config_path": str(cfg_path),
            "error": "Unsupported MCP client config format (expected top-level JSON object with 'mcpServers' map).",
            "supported": False,
        }

    cfg_values = parse_env_file(home / "config.env")
    resolved_url = (
        engine_url
        or f"http://{cfg_values.get('AGENTFIREWALL_HOST', '127.0.0.1')}:{cfg_values.get('AGENTFIREWALL_PORT', '8080')}"
    )
    py_exe = python_executable or sys.executable

    updated_data = json.loads(json.dumps(data))
    mcp_servers: dict[str, Any] = updated_data["mcpServers"]
    wrapped: list[str] = []
    skipped_already: list[str] = []
    unsupported_servers: list[dict[str, str]] = []

    for server_name, server_cfg in list(mcp_servers.items()):
        if server_filter and server_name not in server_filter:
            continue
        if not isinstance(server_cfg, dict):
            unsupported_servers.append({"server": server_name, "reason": "server entry is not a JSON object"})
            continue
        if _is_already_wrapped(server_cfg):
            skipped_already.append(server_name)
            continue
        if "url" in server_cfg and "command" not in server_cfg:
            unsupported_servers.append({
                "server": server_name,
                "reason": "remote HTTP/SSE MCP server URL is not supported by stdio wrapper",
            })
            continue
        orig_cmd = server_cfg.get("command")
        orig_args = server_cfg.get("args", [])
        if not isinstance(orig_cmd, str) or not orig_cmd.strip():
            unsupported_servers.append({"server": server_name, "reason": "missing valid string 'command'"})
            continue
        if not isinstance(orig_args, list) or not all(isinstance(a, str) for a in orig_args):
            unsupported_servers.append({"server": server_name, "reason": "'args' must be a list of strings"})
            continue

        new_entry = dict(server_cfg)
        new_entry["command"] = py_exe
        new_entry["args"] = [
            "-m",
            "proxy.cli",
            "proxy-stdio",
            "--server-id",
            server_name,
            "--url",
            resolved_url,
            "--home",
            str(home),
            "--",
            orig_cmd,
            *orig_args,
        ]
        # Preserve existing server env entries verbatim without injecting raw secrets into client config.
        if "env" in server_cfg and isinstance(server_cfg["env"], dict):
            new_entry["env"] = dict(server_cfg["env"])
        mcp_servers[server_name] = new_entry
        wrapped.append(server_name)

    if dry_run or not apply:
        return {
            "ok": True,
            "supported": True,
            "config_path": str(cfg_path),
            "mode": "dry-run" if dry_run else "preview-only (pass --yes to apply)",
            "engine_url": resolved_url,
            "would_wrap": wrapped,
            "skipped_already_wrapped": skipped_already,
            "unsupported_servers": unsupported_servers,
            "modified": False,
        }

    if not wrapped:
        return {
            "ok": True,
            "supported": True,
            "config_path": str(cfg_path),
            "mode": "no-op",
            "engine_url": resolved_url,
            "wrapped": [],
            "skipped_already_wrapped": skipped_already,
            "unsupported_servers": unsupported_servers,
            "modified": False,
        }

    backups_dir = home / "backups"
    backups_dir.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(backups_dir, is_dir=True)
    safe_name = cfg_path.name.replace(" ", "_")
    backup_path = backups_dir / f"{safe_name}.{_utc_stamp()}.bak.json"
    _atomic_write_text(backup_path, raw_text, mode=0o600)

    _atomic_write_text(cfg_path, json.dumps(updated_data, indent=2) + "\n", mode=0o600)

    manifest = _load_wrap_manifest(home)
    manifest["entries"].append({
        "timestamp": _utc_now_iso(),
        "config_path": str(cfg_path),
        "backup_path": str(backup_path),
        "wrapped_servers": wrapped,
    })
    _save_wrap_manifest(home, manifest)

    return {
        "ok": True,
        "supported": True,
        "config_path": str(cfg_path),
        "mode": "applied",
        "engine_url": resolved_url,
        "wrapped": wrapped,
        "skipped_already_wrapped": skipped_already,
        "unsupported_servers": unsupported_servers,
        "backup_path": str(backup_path),
        "modified": True,
    }


def rollback_mcp_config(
    *,
    config_path: Path,
    backup_path: Path | None = None,
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Restore a wrapped MCP client config from an explicit or latest recorded backup."""
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = config_path.expanduser().resolve()
    target_backup: Path | None = backup_path.expanduser().resolve() if backup_path else None

    if target_backup is None:
        manifest = _load_wrap_manifest(home)
        for entry in reversed(manifest.get("entries", [])):
            if Path(entry.get("config_path", "")).resolve() == cfg_path:
                cand = Path(entry.get("backup_path", ""))
                if cand.is_file():
                    target_backup = cand
                    break

    if target_backup is None or not target_backup.is_file():
        return {
            "ok": False,
            "config_path": str(cfg_path),
            "error": "No valid backup found to restore.",
        }

    raw_backup = target_backup.read_text(encoding="utf-8")
    try:
        json.loads(raw_backup)
    except Exception as exc:
        return {
            "ok": False,
            "config_path": str(cfg_path),
            "backup_path": str(target_backup),
            "error": f"Backup JSON invalid ({type(exc).__name__}); refusing to overwrite config.",
        }

    _atomic_write_text(cfg_path, raw_backup, mode=0o600)
    return {
        "ok": True,
        "config_path": str(cfg_path),
        "restored_from": str(target_backup),
    }


def discover_mcp_configs(project_dir: str | Path | None = None) -> list[str]:
    root = Path(project_dir or os.getcwd()).resolve()
    found: list[str] = []
    for rel in SUPPORTED_MCP_CONFIG_NAMES:
        p = root / rel
        if p.is_file():
            found.append(str(p))
    return found


def detect_platform_environment() -> dict[str, Any]:
    """Detect OS (Windows native / Linux native / WSL2), CLI availability, and client plugin dirs.

    Strictly read-only: never reads secrets, credentials, or Antigravity config.json.
    """
    is_wsl2 = False
    if sys.platform.startswith("linux"):
        if os.environ.get("WSL_DISTRO_NAME"):
            is_wsl2 = True
        else:
            try:
                proc_ver = Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
                is_wsl2 = "microsoft" in proc_ver and "wsl" in proc_ver
            except OSError:
                is_wsl2 = False

    if sys.platform == "win32":
        platform_kind = "windows_native"
    elif is_wsl2:
        platform_kind = "linux_wsl2"
    elif sys.platform.startswith("linux"):
        platform_kind = "linux_native"
    else:
        platform_kind = sys.platform

    user_home = Path.home()
    agy_plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
    agy_disabled: bool | None = None
    if (agy_plugin_dir / "plugin.json").is_file():
        try:
            agy_manifest = json.loads((agy_plugin_dir / "plugin.json").read_text(encoding="utf-8-sig"))
            agy_disabled = bool(agy_manifest.get("disabled", False))
        except Exception:
            agy_disabled = None

    return {
        "platform": platform_kind,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_supported": sys.version_info >= (3, 11),
        "cli_on_path": shutil.which("agentfirewall") is not None,
        "docker_available": shutil.which("docker") is not None,
        "clients": {
            "antigravity_plugin_present": agy_plugin_dir.is_dir(),
            "antigravity_plugin_disabled": agy_disabled,
            "cursor_dir_present": (user_home / ".cursor").is_dir(),
            "claude_cli_on_path": shutil.which("claude") is not None,
        },
    }


def get_status(
    *,
    home_dir: Path | None = None,
    project_dir: str | Path | None = None,
    engine_url: str | None = None,
) -> dict[str, Any]:
    """Report honest local installation status and live engine protection coverage."""
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = home / "config.env"
    meta_path = home / "install.json"
    policy_path = home / "policy.yaml"
    data_dir = home / "data"

    initialized = cfg_path.is_file()
    cfg = parse_env_file(cfg_path) if initialized else {}
    meta: dict[str, Any] = {}
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = {}

    db_status = {name: (data_dir / name).is_file() for name in DB_FILENAMES}
    state_status = {name: (data_dir / name).is_file() for name in STATE_FILENAMES}
    resolved_url = engine_url or meta.get("engine_url")
    if not resolved_url and initialized:
        resolved_url = (
            f"http://{cfg.get('AGENTFIREWALL_HOST', '127.0.0.1')}:{cfg.get('AGENTFIREWALL_PORT', '8080')}"
        )

    engine_healthy = False
    auth_sessions = False
    hmac_on = False
    reg_tools = 0
    if resolved_url:
        token = os.environ.get("AGENTFIREWALL_TOKEN", "").strip() or cfg.get("AGENTFIREWALL_TOKEN", "").strip()
        if token:
            try:
                health = ProxyClient(base_url=resolved_url, auth_token=token, timeout=1.5).health()
                engine_healthy = health.get("status") == "ok"
                auth_sessions = bool(health.get("authoritative_sessions", False))
                hmac_on = health.get("audit_integrity") == "hmac-sha256"
                reg_tools = int(health.get("registered_tools", 0))
            except Exception:
                engine_healthy = False

    mcp_found = discover_mcp_configs(project_dir)
    cov = assess_protection_coverage(
        engine_configured=bool(resolved_url and engine_url is not None) or engine_healthy,
        engine_healthy=engine_healthy,
        authoritative_sessions=auth_sessions,
        hmac_audit_enabled=hmac_on,
        registered_tools=reg_tools,
        discovered_mcp_configs=len(mcp_found),
    )

    return {
        "initialized": initialized,
        "version": get_package_version(),
        "home": str(home),
        "config_exists": initialized,
        "policy_exists": policy_path.is_file(),
        "databases_present": db_status,
        "state_files_present": state_status,
        "engine_url": resolved_url,
        "engine_healthy": engine_healthy,
        "discovered_mcp_configs": mcp_found,
        "coverage": cov.to_dict(),
        "environment": detect_platform_environment(),
        "device_privacy_defaults": {
            "ask": [
                "screenshot",
                "screen_recording",
                "desktop_streaming",
                "camera",
                "microphone",
                "accessibility_automation",
            ],
            "block": [
                "clipboard_read",
                "keystroke_capture",
                "input_monitoring",
                "unknown_sensitive",
            ],
        },
        "isolation_profile": meta.get("isolation_profile", "standard"),
        "note": (
            "Being installed or initialized does not by itself protect AI agents. "
            "Protection requires a running Security Engine and verified MCP/SDK proxy routing."
        ),
    }


def run_doctor(
    *,
    home_dir: Path | None = None,
    project_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run comprehensive local diagnostics without leaking secret values."""
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = home / "config.env"
    policy_path = home / "policy.yaml"
    audit_db = home / "data" / "audit_engine.db"

    checks: dict[str, dict[str, Any]] = {}
    py_ok = sys.version_info >= (3, 11)
    checks["python_version"] = {
        "ok": py_ok,
        "detail": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    }

    checks["home_initialized"] = {
        "ok": home.is_dir() and cfg_path.is_file(),
        "detail": str(home),
    }

    cfg = parse_env_file(cfg_path)
    cfg_issues = _validate_config_values(cfg, policy_path) if cfg_path.is_file() else ["config.env not found"]
    checks["config_validation"] = {
        "ok": not cfg_issues,
        "issues": cfg_issues,
    }

    if audit_db.is_file():
        store = SQLiteAuditStore(str(audit_db))
        try:
            audit_ok, audit_msg = store.verify_integrity(hmac_key=cfg.get("AUDIT_HMAC_KEY") or None)
        finally:
            store.close()
        if not audit_ok and audit_msg == "No persisted audit records":
            checks["audit_integrity"] = {"ok": True, "detail": "initialized (0 persisted audit records yet)"}
        else:
            checks["audit_integrity"] = {"ok": audit_ok, "detail": audit_msg}
    else:
        checks["audit_integrity"] = {"ok": False, "detail": "audit_engine.db missing; run `agentfirewall init`"}

    if policy_path.is_file():
        self_test = run_offline_self_test(policy_path)
        checks["self_test"] = {"ok": all(self_test.values()), "checks": self_test}
    else:
        checks["self_test"] = {"ok": False, "detail": "policy.yaml missing; run `agentfirewall init`"}

    host_caps = host_isolation_capabilities()
    docker_avail = shutil.which("docker") is not None
    perm_report = _apply_restrictive_permissions(home, is_dir=True) if home.is_dir() else {"posix_mode_enforced": False}
    all_ok = all(bool(item.get("ok")) for item in checks.values())

    remediation: list[str] = []
    if not checks["home_initialized"]["ok"]:
        remediation.append("Run `agentfirewall init` to initialize ~/.agentfirewall and generate distinct secrets.")
    if not checks["config_validation"]["ok"]:
        remediation.append("Fix config issues reported in config_validation (do not use placeholder secrets).")
    if not docker_avail:
        remediation.append("Optional: install Docker (Linux/WSL2) for hardened container isolation profile.")

    return {
        "ok": all_ok,
        "version": get_package_version(),
        "checks": checks,
        "permissions": perm_report,
        "host_isolation": host_caps,
        "docker_available": docker_avail,
        "discovered_mcp_configs": discover_mcp_configs(project_dir),
        "remediation": remediation,
    }


def upgrade_installation(*, home_dir: Path | None = None) -> dict[str, Any]:
    """Safely back up config/policy, migrate DB schemas non-destructively, and verify."""
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = home / "config.env"
    policy_path = home / "policy.yaml"
    meta_path = home / "install.json"
    data_dir = home / "data"
    backups_dir = home / "backups"

    if not cfg_path.is_file():
        return {
            "ok": False,
            "error": "No existing installation found. Run `agentfirewall init` first.",
        }

    snap_dir = backups_dir / f"upgrade-{_utc_stamp()}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(snap_dir, is_dir=True)
    for src in (cfg_path, policy_path, meta_path):
        if src.is_file():
            dst = snap_dir / src.name
            shutil.copy2(src, dst)
            _apply_restrictive_permissions(dst, is_dir=False)

    data_dir.mkdir(parents=True, exist_ok=True)
    cfg = parse_env_file(cfg_path)
    if not policy_path.is_file():
        _atomic_write_text(policy_path, _resolve_default_policy_text(), mode=0o600)

    _init_sqlite_stores(data_dir, hmac_key=cfg.get("AUDIT_HMAC_KEY") or None)
    cfg_issues = _validate_config_values(cfg, policy_path)
    self_test = run_offline_self_test(policy_path)

    meta: dict[str, Any] = {}
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = {}
    prev_version = meta.get("version")
    meta["schema_version"] = SCHEMA_VERSION
    meta["version"] = get_package_version()
    meta["previous_version"] = prev_version
    meta["upgraded_at"] = _utc_now_iso()
    _atomic_write_text(meta_path, json.dumps(meta, indent=2) + "\n", mode=0o600)

    ok = (not cfg_issues) and all(self_test.values())
    return {
        "ok": ok,
        "home": str(home),
        "previous_version": prev_version,
        "version": meta["version"],
        "backup_dir": str(snap_dir),
        "secrets_preserved": True,
        "config_issues": cfg_issues,
        "self_test": self_test,
    }


def repair_installation(
    *,
    home_dir: Path | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    """Repair missing directories, SQLite stores, default policy, and permissions without overwriting secrets.

    Without confirm=True, returns a read-only repair plan without modifying any files.
    """
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = home / "config.env"
    policy_path = home / "policy.yaml"
    data_dir = home / "data"
    backups_dir = home / "backups"

    if not cfg_path.is_file():
        return {
            "ok": False,
            "error": "config.env not found; run `agentfirewall init` to initialize.",
            "repaired": [],
        }

    planned: list[str] = []
    if not data_dir.is_dir():
        planned.append(f"create missing directory: {data_dir}")
    missing_dbs = [name for name in DB_FILENAMES if not (data_dir / name).is_file()]
    if missing_dbs:
        planned.append(f"initialize missing SQLite store(s): {', '.join(missing_dbs)}")
    if not policy_path.is_file():
        planned.append(f"restore default policy (missing): {policy_path}")
    planned.append("re-apply restrictive permissions to home, config.env, policy.yaml, and data/")

    if not confirm:
        return {
            "ok": True,
            "dry_run": True,
            "home": str(home),
            "planned_actions": planned,
            "note": "Re-run with --yes / confirm=True after reviewing the repair plan.",
        }

    snap_dir = backups_dir / f"repair-{_utc_stamp()}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(snap_dir, is_dir=True)
    for src in (cfg_path, policy_path):
        if src.is_file():
            dst = snap_dir / src.name
            shutil.copy2(src, dst)
            _apply_restrictive_permissions(dst, is_dir=False)

    repaired: list[str] = []
    if not data_dir.is_dir():
        data_dir.mkdir(parents=True, exist_ok=True)
        repaired.append(f"created {data_dir}")
    cfg = parse_env_file(cfg_path)
    if not policy_path.is_file():
        _atomic_write_text(policy_path, _resolve_default_policy_text(), mode=0o600)
        repaired.append(f"restored default {policy_path}")
    skipped_dbs: dict[str, str] = {}
    if missing_dbs:
        initialized_paths, skipped_dbs = _init_sqlite_stores_detailed(
            data_dir, hmac_key=cfg.get("AUDIT_HMAC_KEY") or None
        )
        initialized_names = {Path(p).name for p in initialized_paths}
        actually_initialized = [name for name in missing_dbs if name in initialized_names]
        if actually_initialized:
            repaired.append(f"initialized SQLite store(s): {', '.join(actually_initialized)}")
        for name in missing_dbs:
            if name in skipped_dbs:
                repaired.append(f"skipped {name}: {skipped_dbs[name]}")

    _apply_restrictive_permissions(home, is_dir=True)
    _apply_restrictive_permissions(data_dir, is_dir=True)
    _apply_restrictive_permissions(cfg_path, is_dir=False)
    _apply_restrictive_permissions(policy_path, is_dir=False)
    repaired.append("re-applied restrictive permissions")

    cfg_issues = _validate_config_values(cfg, policy_path)
    self_test = run_offline_self_test(policy_path)
    still_missing_dbs = [name for name in DB_FILENAMES if not (data_dir / name).is_file()]
    return {
        "ok": (not cfg_issues) and (not skipped_dbs) and (not still_missing_dbs) and all(self_test.values()),
        "dry_run": False,
        "home": str(home),
        "backup_dir": str(snap_dir),
        "secrets_preserved": True,
        "user_policy_preserved": policy_path.name not in " ".join(repaired) or "restored default" not in " ".join(repaired),
        "repaired": repaired,
        "config_issues": cfg_issues,
        "self_test": self_test,
    }


def uninstall_installation(
    *,
    home_dir: Path | None = None,
    confirm: bool = False,
    purge_data: bool = False,
) -> dict[str, Any]:
    """Uninstall local runtime config while preserving user data unless explicitly purged."""
    home = (home_dir or default_home_dir()).resolve()
    cfg_path = home / "config.env"
    meta_path = home / "install.json"
    data_dir = home / "data"
    backups_dir = home / "backups"
    policy_path = home / "policy.yaml"

    if not home.exists():
        return {
            "ok": True,
            "removed": [],
            "preserved": [],
            "note": f"Nothing to uninstall; {home} does not exist.",
        }

    if not confirm:
        return {
            "ok": False,
            "error": "Uninstall refused without explicit confirmation (--confirm).",
            "would_remove": [str(p) for p in (cfg_path, meta_path) if p.exists()]
            + ([str(data_dir), str(backups_dir), str(policy_path)] if purge_data else []),
            "would_preserve": []
            if purge_data
            else [str(p) for p in (data_dir, backups_dir, policy_path) if p.exists()],
        }

    removed: list[str] = []
    preserved: list[str] = []

    if purge_data:
        user_home = Path.home().resolve()
        if home == Path(home.anchor).resolve() or home == user_home:
            return {
                "ok": False,
                "error": f"Refusing to purge unsafe directory: {home}",
            }
        has_sentinel = any(p.exists() for p in (cfg_path, meta_path, data_dir / "audit_engine.db"))
        if not has_sentinel:
            return {
                "ok": False,
                "error": f"Refusing to purge directory lacking AgentFirewall sentinel files: {home}",
            }
        shutil.rmtree(home)
        removed.append(str(home))
    else:
        for p in (cfg_path, meta_path):
            if p.is_file():
                p.unlink()
                removed.append(str(p))
        for p in (data_dir, backups_dir, policy_path):
            if p.exists():
                preserved.append(str(p))

    return {
        "ok": True,
        "removed": removed,
        "preserved": preserved,
        "data_preserved": not purge_data,
        "next_steps": [
            "If you wrapped MCP client configs, restore them with `agentfirewall wrap --config <path> --rollback`.",
            "To remove the Python package itself, run `pip uninstall agentfirewall`.",
        ],
    }
