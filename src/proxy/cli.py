"""WS3 Onboarding, Discovery, Engine Verification, and Standalone Engine CLI."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any

import requests

from agent.config import is_placeholder_secret
from firewall.audit import AuditLog
from firewall.audit import redact_sensitive_value
from firewall.coverage import assess_protection_coverage
from firewall.identity import AgentCapabilityStore
from firewall.labels import ToolCall
from firewall.persistence import OpsStateStore
from firewall.policy import Policy
from firewall.provenance_graph import ProvenanceGraphStore
from firewall.registry import MCPToolRegistry
from firewall.storage import PolicyVersionStore, SQLiteAuditStore
from firewall.workspace_scope import WorkspaceGrantStore
from firewall.verify import lint_policy
from proxy.client import ProxyClient
from proxy.integrations import IntegrationManager
from proxy.isolation import host_isolation_capabilities
from proxy.lifecycle import (
    get_effective_engine_url,
    get_engine_lifecycle_status,
    restart_engine,
    start_engine,
    stop_engine,
)
from proxy.mcp_executor import StdioMCPExecutorRegistry, load_mcp_server_commands
from proxy.mcp_proxy import MCPReverseProxy, SubprocessStdioMCPTransport
from proxy.onboarding import (
    default_home_dir,
    discover_mcp_configs,
    get_bundled_default_policy_path,
    get_status,
    initialize_agentfirewall,
    parse_env_file,
    repair_installation,
    rollback_mcp_config,
    run_doctor,
    uninstall_installation,
    upgrade_installation,
    wrap_mcp_config,
)
from proxy.updates import (
    detect_interrupted_update,
    rollback_update,
    verify_package_integrity,
    verify_release_manifest,
)
from firewall.self_protect import verify_policy_file_integrity
from proxy.server import ServerSessionStore, create_security_app


DEFAULT_DB_FILENAMES: dict[str, str] = {
    "db": "audit_engine.db",
    "session_db": "sessions_engine.db",
    "ops_db": "ops_engine.db",
    "prov_db": "provenance_engine.db",
    "registry_db": "registry_engine.db",
    "cap_db": "capabilities_engine.db",
    "task_db": "tasks_engine.db",
    "intel_db": "intel_engine.db",
    "crl_db": "crl_engine.db",
    "workspace_grants_db": "workspace_grants.db",
}

DEFAULT_LOCKDOWN_STATE_FILENAME = "lockdown_state.json"


@dataclass(frozen=True)
class EngineRuntimePaths:
    """Resolved persistent runtime paths for the standalone Security Engine."""

    home_dir: Path
    data_dir: Path
    policy: Path
    db: Path
    session_db: Path
    ops_db: Path
    prov_db: Path
    registry_db: Path
    cap_db: Path
    task_db: Path
    intel_db: Path
    crl_db: Path
    lockdown_state: Path
    workspace_grants_db: Path
    policy_source: str = "home"  # "explicit" | "home" | "bundled"


def _normalize_optional_override(raw: str | Path | None) -> str | Path | None:
    """Treat None and empty/whitespace-only strings as unset overrides."""
    if raw is None:
        return None
    if isinstance(raw, str) and not raw.strip():
        return None
    return raw


def _resolve_override_path(raw: str | Path, *, cwd_dir: Path, allow_memory: bool = False) -> Path:
    """Preserve explicit CLI path overrides without relocating them into AGENTFIREWALL_HOME."""
    if allow_memory and str(raw).strip() == ":memory:":
        return Path(":memory:")
    candidate = Path(raw).expanduser()
    if candidate.is_absolute():
        return candidate
    return (cwd_dir / candidate).resolve(strict=False)


def resolve_engine_runtime_paths(
    *,
    home_dir: str | Path | None = None,
    cwd: str | Path | None = None,
    policy: str | Path | None = None,
    db: str | Path | None = None,
    session_db: str | Path | None = None,
    ops_db: str | Path | None = None,
    prov_db: str | Path | None = None,
    registry_db: str | Path | None = None,
    cap_db: str | Path | None = None,
    task_db: str | Path | None = None,
    intel_db: str | Path | None = None,
    crl_db: str | Path | None = None,
    lockdown_state: str | Path | None = None,
    workspace_grants_db: str | Path | None = None,
    bundled_policy_path: str | Path | None = None,
) -> EngineRuntimePaths:
    """Resolve Security Engine runtime paths independently of CWD.

    - Default persistent DBs and lockdown state resolve under `<home>/data/`.
    - Default policy resolves to `<home>/policy.yaml`, falling back to the
      bundled `policies/default.yaml` when absent. Fails closed with an explicit
      error if neither exists.
    - Explicit overrides are preserved without relocating them into `<home>`.
    - When a default DB/state path is used, fails closed if a legacy CWD-relative
      file with the same default filename exists (prevents silently abandoning
      or initializing an empty store over existing data).
    """
    normalized_home = _normalize_optional_override(home_dir)
    home = (
        Path(normalized_home).expanduser().resolve()
        if normalized_home is not None
        else default_home_dir()
    )
    data_dir = home / "data"
    cwd_dir = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()

    policy = _normalize_optional_override(policy)
    if policy is not None:
        resolved_policy = _resolve_override_path(policy, cwd_dir=cwd_dir)
        if not resolved_policy.is_file():
            raise FileNotFoundError(f"Explicit policy file not found: {resolved_policy}")
        policy_source = "explicit"
    else:
        home_policy = home / "policy.yaml"
        if bundled_policy_path is not None:
            bundled: Path | None = Path(bundled_policy_path).expanduser().resolve(strict=False)
        else:
            bundled = get_bundled_default_policy_path()
        if home_policy.is_file():
            resolved_policy = home_policy
            policy_source = "home"
        elif bundled is not None and bundled.is_file():
            resolved_policy = bundled
            policy_source = "bundled"
        else:
            checked_bundled = str(bundled) if bundled is not None else "<packaged proxy/policies/default.yaml>"
            raise FileNotFoundError(
                f"Policy file not found. Checked '{home_policy}' and bundled default '{checked_bundled}'. "
                "Run `agentfirewall init` or pass --policy <path>."
            )

    overrides: dict[str, str | Path | None] = {
        "db": _normalize_optional_override(db),
        "session_db": _normalize_optional_override(session_db),
        "ops_db": _normalize_optional_override(ops_db),
        "prov_db": _normalize_optional_override(prov_db),
        "registry_db": _normalize_optional_override(registry_db),
        "cap_db": _normalize_optional_override(cap_db),
        "task_db": _normalize_optional_override(task_db),
        "intel_db": _normalize_optional_override(intel_db),
        "crl_db": _normalize_optional_override(crl_db),
        "workspace_grants_db": _normalize_optional_override(workspace_grants_db),
    }
    flag_names: dict[str, str] = {
        "db": "--db",
        "session_db": "--session-db",
        "ops_db": "--ops-db",
        "prov_db": "--prov-db",
        "registry_db": "--registry-db",
        "cap_db": "--cap-db",
        "task_db": "--task-db",
        "intel_db": "--intel-db",
        "crl_db": "--crl-db",
        "workspace_grants_db": "--workspace-grants-db",
    }

    legacy_conflicts: list[str] = []
    resolved_dbs: dict[str, Path] = {}
    for key, filename in DEFAULT_DB_FILENAMES.items():
        override = overrides[key]
        if override is not None:
            resolved_dbs[key] = _resolve_override_path(override, cwd_dir=cwd_dir, allow_memory=True)
            continue
        target = data_dir / filename
        legacy = cwd_dir / filename
        if legacy.is_file() and legacy.resolve(strict=False) != target.resolve(strict=False):
            if target.is_file():
                legacy_conflicts.append(
                    f"{filename}: found both legacy '{legacy}' and home store '{target}' "
                    f"(pass {flag_names[key]} <path> explicitly or archive/remove the legacy file)"
                )
            else:
                legacy_conflicts.append(
                    f"{filename}: found legacy CWD-relative store '{legacy}' while home store "
                    f"'{target}' does not exist (pass {flag_names[key]} '{legacy}' to keep using it "
                    f"or migrate it explicitly to '{target}')"
                )
        resolved_dbs[key] = target

    lockdown_state = _normalize_optional_override(lockdown_state)
    if lockdown_state is not None:
        resolved_lockdown = _resolve_override_path(lockdown_state, cwd_dir=cwd_dir)
    else:
        resolved_lockdown = data_dir / DEFAULT_LOCKDOWN_STATE_FILENAME
        legacy_lockdown = cwd_dir / DEFAULT_LOCKDOWN_STATE_FILENAME
        if (
            legacy_lockdown.is_file()
            and legacy_lockdown.resolve(strict=False) != resolved_lockdown.resolve(strict=False)
        ):
            if resolved_lockdown.is_file():
                legacy_conflicts.append(
                    f"{DEFAULT_LOCKDOWN_STATE_FILENAME}: found both legacy '{legacy_lockdown}' "
                    f"and home state '{resolved_lockdown}' "
                    "(pass --lockdown-state <path> explicitly or archive/remove the legacy file)"
                )
            else:
                legacy_conflicts.append(
                    f"{DEFAULT_LOCKDOWN_STATE_FILENAME}: found legacy CWD-relative state "
                    f"'{legacy_lockdown}' while home state '{resolved_lockdown}' does not exist "
                    f"(pass --lockdown-state '{legacy_lockdown}' to keep using it "
                    f"or migrate it explicitly to '{resolved_lockdown}')"
                )

    if legacy_conflicts:
        joined = "; ".join(legacy_conflicts)
        raise ValueError(
            "Legacy CWD-relative runtime file(s) detected. Refusing to silently switch defaults "
            f"or abandon existing data: {joined}"
        )

    return EngineRuntimePaths(
        home_dir=home,
        data_dir=data_dir,
        policy=resolved_policy,
        db=resolved_dbs["db"],
        session_db=resolved_dbs["session_db"],
        ops_db=resolved_dbs["ops_db"],
        prov_db=resolved_dbs["prov_db"],
        registry_db=resolved_dbs["registry_db"],
        cap_db=resolved_dbs["cap_db"],
        task_db=resolved_dbs["task_db"],
        intel_db=resolved_dbs["intel_db"],
        crl_db=resolved_dbs["crl_db"],
        lockdown_state=resolved_lockdown,
        workspace_grants_db=resolved_dbs["workspace_grants_db"],
        policy_source=policy_source,
    )


@dataclass(frozen=True)
class DiscoveryReport:
    """Honest discovery inventory distinguishing protected vs unproxied routes."""

    project_dir: str
    mcp_configs_found: tuple[str, ...]
    detected_frameworks: tuple[str, ...]
    docker_available: bool
    host_isolation: dict[str, bool]
    unproxied_warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_dir": self.project_dir,
            "mcp_configs_found": list(self.mcp_configs_found),
            "detected_frameworks": list(self.detected_frameworks),
            "docker_available": self.docker_available,
            "host_isolation": self.host_isolation,
            "unproxied_warnings": list(self.unproxied_warnings),
        }


def discover_environment(project_dir: str | Path | None = None) -> DiscoveryReport:
    """Inspect a project directory for MCP configs, agent frameworks, and isolation capabilities."""
    root = Path(project_dir or os.getcwd()).resolve()
    mcp_candidates = (".mcp.json", "mcp.json", "claude_desktop_config.json", ".cursor/mcp.json")
    found_mcp: list[str] = []
    for rel in mcp_candidates:
        p = root / rel
        if p.is_file():
            found_mcp.append(str(p))

    frameworks: list[str] = []
    for mod_name, label in (
        ("openai", "openai"),
        ("langchain", "langchain"),
        ("llama_index", "llamaindex"),
        ("streamlit", "streamlit"),
    ):
        try:
            __import__(mod_name)
            frameworks.append(label)
        except Exception:
            pass

    warnings: list[str] = []
    if found_mcp:
        warnings.append(
            "MCP config file(s) discovered; verify each server routes through MCPReverseProxy (not assumed protected)."
        )
    if "openai" in frameworks or "langchain" in frameworks or "llamaindex" in frameworks:
        warnings.append(
            "Agent framework installed; un-wrapped direct SDK calls bypass AgentFirewall unless wrapped via GuardedToolkit/adapters."
        )
    host_caps = host_isolation_capabilities()
    if host_caps.get("docker_rootless_required_for_full_sandbox"):
        warnings.append(
            "Full Linux namespace/seccomp isolation requires a Linux host or rootless container runtime."
        )

    return DiscoveryReport(
        project_dir=str(root),
        mcp_configs_found=tuple(found_mcp),
        detected_frameworks=tuple(frameworks),
        docker_available=shutil.which("docker") is not None,
        host_isolation=host_caps,
        unproxied_warnings=tuple(warnings),
    )


def verify_engine_enforcement(
    *,
    base_url: str,
    auth_token: str,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Independently probe a running Security Engine to prove auth and default-deny enforcement."""
    results: dict[str, Any] = {
        "base_url": base_url.rstrip("/"),
        "health_ok": False,
        "unauth_rejected_401": False,
        "unregistered_tool_blocked": False,
        "verified": False,
    }

    # 1. Confirm unauthenticated access is rejected with 401
    try:
        unauth = requests.get(f"{base_url.rstrip('/')}/health", timeout=timeout)
        results["unauth_rejected_401"] = unauth.status_code == 401
    except Exception as exc:
        results["error"] = f"Engine unreachable: {type(exc).__name__}"
        return results

    # 2. Confirm authenticated health succeeds
    client = ProxyClient(base_url=base_url, auth_token=auth_token, timeout=timeout)
    try:
        health = client.health()
        results["health_ok"] = health.get("status") == "ok"
        results["policy_version"] = health.get("policy_version")
        results["policy_sha256"] = health.get("policy_sha256")
        results["audit_integrity"] = health.get("audit_integrity")
    except Exception as exc:
        results["error"] = f"Authenticated health failed: {exc}"
        return results

    # 3. Confirm default-deny blocks an unregistered probe tool
    probe = client.evaluate(
        server_id="afw-self-probe",
        call=ToolCall("probe_1", "__unregistered_probe_tool__", {}),
        segments=[{"text": "self-test", "label": "untrusted", "source": "probe"}],
    )
    results["unregistered_tool_blocked"] = (
        probe.decision.verdict.value == "BLOCK"
        and probe.decision.rule_id == "mcp_unregistered_tool"
    )
    results["verified"] = bool(
        results["health_ok"]
        and results["unauth_rejected_401"]
        and results["unregistered_tool_blocked"]
    )
    return results


def validate_startup_config(*, policy_path: str = "policies/default.yaml") -> list[str]:
    """Validate production env secrets and policy YAML without echoing secret values."""
    issues: list[str] = []
    rt = os.environ.get("AGENTFIREWALL_TOKEN", "").strip()
    adm = os.environ.get("AGENTFIREWALL_ADMIN_TOKEN", "").strip()
    hkey = os.environ.get("AUDIT_HMAC_KEY", "").strip()

    if len(rt) < 16 or is_placeholder_secret(rt):
        issues.append("AGENTFIREWALL_TOKEN missing, placeholder, or shorter than 16 chars")
    if len(adm) < 16 or is_placeholder_secret(adm):
        issues.append("AGENTFIREWALL_ADMIN_TOKEN missing, placeholder, or shorter than 16 chars")
    if rt and adm and rt == adm:
        issues.append("AGENTFIREWALL_TOKEN and AGENTFIREWALL_ADMIN_TOKEN must be distinct")
    if not hkey or is_placeholder_secret(hkey):
        issues.append("AUDIT_HMAC_KEY missing or placeholder (audit will be hash-only)")

    try:
        pol = Policy.from_yaml(policy_path)
        for err in lint_policy(pol, list(pol.tools.keys())):
            issues.append(f"policy_lint: {err}")
    except Exception as exc:
        issues.append(f"policy_load_error: {type(exc).__name__}")
    return issues


def _cli_version() -> str:
    try:
        from importlib.metadata import version as _pkg_version
        return _pkg_version("agentfirewall")
    except Exception:
        return "2.0.0"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentfirewall", description="AgentFirewall Engine & Verification CLI")
    parser.add_argument("--version", action="version", version=f"%(prog)s {_cli_version()}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="First-run initialization of ~/.agentfirewall with secure distinct secrets")
    p_init.add_argument("--home", default=None, help="Override AgentFirewall home directory (default: ~/.agentfirewall)")
    p_init.add_argument("--policy", default=None, help="Optional policy YAML to copy into home directory")
    p_init.add_argument("--host", default="127.0.0.1")
    p_init.add_argument("--port", type=int, default=8080)
    p_init.add_argument("--profile", choices=["standard", "container"], default="standard")
    p_init.add_argument(
        "--force-rotate-secrets",
        action="store_true",
        help="Explicitly rotate existing secrets (backs up previous config.env first)",
    )

    p_wrap = sub.add_parser("wrap", help="Safely wrap supported stdio MCP configs with AgentFirewall proxy")
    p_wrap.add_argument("--config", default=None, help="Explicit MCP client JSON config path")
    p_wrap.add_argument("--path", default=".", help="Project directory to discover MCP configs when --config omitted")
    p_wrap.add_argument("--home", default=None, help="Override AgentFirewall home directory")
    p_wrap.add_argument("--url", default=None, help="Security Engine base URL")
    p_wrap.add_argument("--server", action="append", default=None, help="Restrict wrapping to specific server name(s)")
    p_wrap.add_argument("--dry-run", action="store_true", help="Preview proposed changes without modifying files")
    p_wrap.add_argument("--yes", action="store_true", help="Apply changes after creating a timestamped backup")
    p_wrap.add_argument("--rollback", action="store_true", help="Restore config from backup")
    p_wrap.add_argument("--backup", default=None, help="Explicit backup file path for --rollback")

    p_stdio = sub.add_parser("proxy-stdio", help="Run stdio JSON-RPC MCP reverse proxy for a wrapped server")
    p_stdio.add_argument("--server-id", required=True)
    p_stdio.add_argument("--url", default=None, help="Security Engine base URL")
    p_stdio.add_argument("--home", default=None)
    p_stdio.add_argument("--session-id", default=None, help="Optional bound server-side session_id")
    p_stdio.add_argument("--token-env", default="AGENTFIREWALL_TOKEN")
    p_stdio.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Upstream command after '--'")

    p_stat = sub.add_parser("status", help="Show local installation status and honest protection coverage")
    p_stat.add_argument("--home", default=None)
    p_stat.add_argument("--path", default=".")
    p_stat.add_argument("--url", default=None)

    p_doc = sub.add_parser("doctor", help="Run local diagnostics, config validation, and audit integrity checks")
    p_doc.add_argument("--home", default=None)
    p_doc.add_argument("--path", default=".")

    p_upg = sub.add_parser("upgrade", help="Back up config/policy and non-destructively migrate local storage")
    p_upg.add_argument("--home", default=None)

    p_rep = sub.add_parser("repair", help="Repair missing directories/DBs/default policy and permissions without overwriting secrets")
    p_rep.add_argument("--home", default=None)
    p_rep.add_argument("--yes", action="store_true", help="Apply repairs after creating a timestamped backup")

    p_uninst = sub.add_parser("uninstall", help="Remove runtime config while preserving user data by default")
    p_uninst.add_argument("--home", default=None)
    p_uninst.add_argument("--confirm", action="store_true", help="Explicitly confirm uninstallation")
    p_uninst.add_argument("--purge-data", action="store_true", help="Also delete data/, backups/, and policy.yaml")

    p_uchk = sub.add_parser("update-verify", help="Verify a local signed release manifest and optional wheel SHA-256")
    p_uchk.add_argument("--manifest", required=True, help="Path to signed release manifest JSON")
    p_uchk.add_argument("--pubkey", required=True, help="Path to trusted Ed25519 public key PEM")
    p_uchk.add_argument("--key-id", required=True, help="Expected trusted key_id")
    p_uchk.add_argument("--package", default=None, help="Optional wheel/archive path to check SHA-256")

    p_urb = sub.add_parser("update-rollback", help="Roll back an interrupted/failed update preserving secrets, policy, and audit")
    p_urb.add_argument("--home", default=None)
    p_urb.add_argument("--backup-dir", default=None)

    p_disc = sub.add_parser("discover", help="Inspect project for MCP configs, frameworks, and isolation support")
    p_disc.add_argument("--path", default=".", help="Project directory to inspect")

    p_ver = sub.add_parser("verify", help="Verify running Security Engine auth and default-deny enforcement")
    p_ver.add_argument("--url", required=True, help="Security Engine base URL")
    p_ver.add_argument("--token-env", default="AGENTFIREWALL_TOKEN", help="Env var holding bearer token")

    p_aud = sub.add_parser("audit-verify", help="Verify SQLite audit log chain integrity")
    p_aud.add_argument("--db", required=True, help="Path to SQLite audit DB")
    p_aud.add_argument("--hmac-env", default="AUDIT_HMAC_KEY", help="Optional env var holding HMAC key")

    p_insp = sub.add_parser("audit-inspect", help="Inspect sanitized audit events in SQLite")
    p_insp.add_argument("--db", required=True, help="Path to SQLite audit DB")
    p_insp.add_argument("--limit", type=int, default=20)

    p_dry = sub.add_parser("dry-run", help="Lint and validate a policy YAML without applying it")
    p_dry.add_argument("--policy", default="policies/default.yaml")

    p_rb = sub.add_parser("policy-rollback", help="Roll back stored policy revision in SQLite")
    p_rb.add_argument("--db", required=True)
    p_rb.add_argument("--sha256", required=True)
    p_rb.add_argument("--updated-by", default="secops")

    p_cov = sub.add_parser("coverage", help="Assess honest protection coverage and config drift")
    p_cov.add_argument("--path", default=".")
    p_cov.add_argument("--url", default=None)
    p_cov.add_argument("--baseline-sha256", default=None)
    p_cov.add_argument("--token-env", default="AGENTFIREWALL_TOKEN")

    p_cfg = sub.add_parser("config-check", help="Validate production secrets and policy without echoing secrets")
    p_cfg.add_argument("--policy", default="policies/default.yaml")

    p_onb = sub.add_parser("onboard", help="Guided discovery, config check, and remediation checklist")
    p_onb.add_argument("--path", default=".")
    p_onb.add_argument("--policy", default="policies/default.yaml")

    p_self = sub.add_parser("self-test", help="Run offline security self-tests without starting a daemon")
    p_self.add_argument(
        "--policy",
        default=None,
        help="Policy YAML path (default: ./policies/default.yaml if present, else bundled proxy/policies/default.yaml)",
    )

    p_start = sub.add_parser("start", help="Start the local Security Engine as a managed background process")
    p_start.add_argument("--home", default=None)
    p_start.add_argument("--host", default=None)
    p_start.add_argument("--port", type=int, default=None)
    p_start.add_argument("--policy", default=None)
    p_start.add_argument("--allow-public-bind", action="store_true", help="Explicitly permit non-loopback bind")
    p_start.add_argument("--wait-seconds", type=float, default=8.0)

    p_stop = sub.add_parser("stop", help="Gracefully stop the managed local Security Engine")
    p_stop.add_argument("--home", default=None)
    p_stop.add_argument("--timeout", type=float, default=5.0)

    p_restart = sub.add_parser("restart", help="Restart the managed local Security Engine")
    p_restart.add_argument("--home", default=None)
    p_restart.add_argument("--host", default=None)
    p_restart.add_argument("--port", type=int, default=None)
    p_restart.add_argument("--policy", default=None)
    p_restart.add_argument("--allow-public-bind", action="store_true", help="Explicitly permit non-loopback bind")
    p_restart.add_argument("--wait-seconds", type=float, default=8.0)

    p_health = sub.add_parser("health", help="Inspect honest engine lifecycle state (not_installed/stopped/running/healthy/degraded)")
    p_health.add_argument("--home", default=None)
    p_health.add_argument("--url", default=None)

    p_intel_sync = sub.add_parser("intel-sync", help="Opt-in threat-intelligence feed sync into local SQLite FTS5 KB")
    p_intel_sync.add_argument("--home", default=None, help="Override AgentFirewall home directory")
    p_intel_sync.add_argument("--intel-db", default=None, help="Override intel SQLite KB path")
    p_intel_sync.add_argument(
        "--sources",
        default="all",
        help="Comma-separated feed names or 'all' (nvd,osv,cisa_kev,cwe,capec,mitre_attack,mitre_atlas,owasp_genai,owasp_top10)",
    )
    p_intel_sync.add_argument("--timeout", type=float, default=12.0, help="Per-feed network timeout in seconds")
    p_intel_sync.add_argument("--dry-run", action="store_true", help="Report planned feed URLs without network access or DB writes")
    p_intel_sync.add_argument(
        "--embedding-mode",
        choices=("auto", "neural", "local"),
        default="auto",
        help="Embedding backend mode: auto (prefer local neural ONNX), neural (require ONNX), or local (non-neural hashed n-gram)",
    )

    p_intel_health = sub.add_parser("intel-health", help="Inspect local advisory KB, FTS5, and embedding model health")
    p_intel_health.add_argument("--home", default=None)
    p_intel_health.add_argument("--intel-db", default=None)
    p_intel_health.add_argument("--embedding-mode", choices=("auto", "neural", "local"), default="auto")

    p_intel_reindex = sub.add_parser("intel-reindex", help="Safely migrate and re-index advisory KB vectors for the active model")
    p_intel_reindex.add_argument("--home", default=None)
    p_intel_reindex.add_argument("--intel-db", default=None)
    p_intel_reindex.add_argument("--embedding-mode", choices=("auto", "neural", "local"), default="auto")

    p_integ = sub.add_parser("integrations", help="Read-only inspection or safe hook/script management for supported agent integrations")
    p_integ.add_argument("--path", default=".")
    p_integ.add_argument("--id", default=None, help="Restrict report to a single integration adapter ID")
    p_integ.add_argument("--home", default=None, help="Override AgentFirewall home directory for backups")
    p_integ.add_argument("--configure-hooks", action="store_true", help="Pin a verified Python interpreter in installed Antigravity hooks.json (dry-run unless --yes)")
    p_integ.add_argument("--repair-scripts", action="store_true", help="Safely synchronize installed Antigravity hook/launcher scripts with verified backups (dry-run unless --yes)")
    p_integ.add_argument("--repo-root", default=None, help="Optional authoritative repository root containing integrations/antigravity/scripts")
    p_integ.add_argument("--python", default=None, help="Optional explicit Python interpreter for --configure-hooks")
    p_integ.add_argument("--yes", action="store_true", help="Apply --configure-hooks or --repair-scripts after creating a verified backup")

    p_eng = sub.add_parser("engine", help="Run standalone AgentFirewall Security Engine")
    p_eng.add_argument("--home", default=None, help="Override AgentFirewall home directory containing config.env")
    p_eng.add_argument("--host", default=None, help="Bind host (default: AGENTFIREWALL_HOST in config.env or 127.0.0.1)")
    p_eng.add_argument("--port", type=int, default=None, help="Bind port (default: AGENTFIREWALL_PORT in config.env or 8080)")
    p_eng.add_argument(
        "--policy",
        default=None,
        help="Policy YAML path (default: <home>/policy.yaml, else bundled policies/default.yaml)",
    )
    p_eng.add_argument("--db", default=None, help="SQLite audit DB path (default: <home>/data/audit_engine.db)")
    p_eng.add_argument("--session-db", default=None, help="SQLite sessions DB path (default: <home>/data/sessions_engine.db)")
    p_eng.add_argument("--ops-db", default=None, help="SQLite ops DB path (default: <home>/data/ops_engine.db)")
    p_eng.add_argument("--prov-db", default=None, help="SQLite provenance DB path (default: <home>/data/provenance_engine.db)")
    p_eng.add_argument("--registry-db", default=None, help="SQLite registry DB path (default: <home>/data/registry_engine.db)")
    p_eng.add_argument("--cap-db", default=None, help="SQLite capabilities DB path (default: <home>/data/capabilities_engine.db)")
    p_eng.add_argument("--mcp-servers", default=None, help="Optional stdio MCP servers JSON config to attach real executors")
    p_eng.add_argument("--task-db", default=None, help="SQLite path for persistent governed tasks (default: <home>/data/tasks_engine.db)")
    p_eng.add_argument("--intel-db", default=None, help="SQLite path for persistent WS4 threat intelligence KB (default: <home>/data/intel_engine.db)")
    p_eng.add_argument("--lockdown-state", default=None, help="JSON path for persistent fail-secure lockdown state (default: <home>/data/lockdown_state.json)")
    p_eng.add_argument("--crl-db", default=None, help="SQLite path for persistent SHA-256 credential revocation list (default: <home>/data/crl_engine.db)")
    p_eng.add_argument(
        "--workspace-grants-db",
        default=None,
        help="SQLite path for persistent human-authorized workspace grants (default: <home>/data/workspace_grants.db)",
    )
    p_eng.add_argument("--expected-policy-sha256", default=None, help="Fail closed if policy file SHA-256 differs")
    p_eng.add_argument("--production", action="store_true", help="Enforce strict distinct strong credentials")

    args = parser.parse_args(argv)

    if args.command == "init":
        home = Path(args.home).expanduser() if args.home else None
        result = initialize_agentfirewall(
            home_dir=home,
            policy_source=args.policy,
            host=args.host,
            port=args.port,
            force_rotate_secrets=bool(args.force_rotate_secrets),
            isolation_profile=args.profile,
        )
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1

    if args.command == "wrap":
        home = Path(args.home).expanduser() if args.home else None
        if args.rollback:
            if not args.config:
                print(json.dumps({"ok": False, "error": "--rollback requires --config <path>"}), file=sys.stderr)
                return 2
            res = rollback_mcp_config(
                config_path=Path(args.config),
                backup_path=Path(args.backup) if args.backup else None,
                home_dir=home,
            )
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1

        targets = [args.config] if args.config else discover_mcp_configs(args.path)
        if not targets:
            print(json.dumps({
                "ok": False,
                "error": "No supported MCP client configs discovered.",
                "searched_dir": str(Path(args.path).resolve()),
            }, indent=2))
            return 1

        srv_filter = set(args.server) if args.server else None
        results = [
            wrap_mcp_config(
                config_path=Path(t),
                home_dir=home,
                engine_url=args.url,
                server_filter=srv_filter,
                dry_run=bool(args.dry_run),
                apply=bool(args.yes and not args.dry_run),
            )
            for t in targets
        ]
        all_ok = all(bool(r.get("ok")) for r in results)
        print(json.dumps({"ok": all_ok, "configs": results}, indent=2))
        return 0 if all_ok else 1

    if args.command == "proxy-stdio":
        upstream_cmd = list(args.upstream_cmd or [])
        if upstream_cmd and upstream_cmd[0] == "--":
            upstream_cmd = upstream_cmd[1:]
        if not upstream_cmd:
            print(json.dumps({"ok": False, "error": "Missing upstream command after '--'"}), file=sys.stderr)
            return 2
        home = Path(args.home).expanduser().resolve() if args.home else default_home_dir()
        cfg = parse_env_file(home / "config.env")
        token = os.environ.get(args.token_env, "").strip() or cfg.get("AGENTFIREWALL_TOKEN", "").strip()
        if not token:
            print(json.dumps({"ok": False, "error": f"Missing bearer token ({args.token_env} or config.env)"}), file=sys.stderr)
            return 2
        base_url = args.url or get_effective_engine_url(home)
        client = ProxyClient(base_url=base_url, auth_token=token, timeout=5.0)
        registered_tools: set[str] = set()
        try:
            tool_entries = client.list_registered_tools(server_id=args.server_id)
            registered_tools = {
                str(entry["tool_name"])
                for entry in tool_entries
                if entry.get("server_id") == args.server_id and isinstance(entry.get("tool_name"), str)
            }
        except Exception:
            # Fail safely: expose no tools in tools/list if registry discovery is unavailable.
            registered_tools = set()
        transport = SubprocessStdioMCPTransport(upstream_cmd)
        proxy = MCPReverseProxy(
            server_id=args.server_id,
            proxy_client=client,
            upstream=transport,
            registered_tools=registered_tools,
            session_id=args.session_id,
        )
        try:
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                else:
                    if not isinstance(msg, dict):
                        resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
                    # JSON-RPC 2.0 notifications (e.g. notifications/initialized) carry no id
                    # and must not emit an error response frame on the MCP stdio stream.
                    elif msg.get("id") is None and str(msg.get("method", "")).startswith("notifications/"):
                        continue
                    else:
                        resp = proxy.handle_message(msg)
                if isinstance(resp, dict) and "id" in resp:
                    orig_id = resp["id"]
                    safe_resp = redact_sensitive_value(
                        {k: v for k, v in resp.items() if k != "id"},
                        secret_values=(token,),
                        preserve_newlines=True,
                    )
                    # Preserve non-secret JSON-RPC envelope IDs (e.g. "token=request-1") unless
                    # they literally contain the active engine bearer token.
                    if isinstance(orig_id, str) and token and len(token) >= 4 and token in orig_id:
                        safe_resp["id"] = orig_id.replace(token, "[REDACTED_SECRET]")
                    else:
                        safe_resp["id"] = orig_id
                else:
                    safe_resp = redact_sensitive_value(
                        resp,
                        secret_values=(token,),
                        preserve_newlines=True,
                    )
                wire_line = json.dumps(safe_resp, ensure_ascii=True)
                # Final fail-closed guard on the MCP stdio JSON-RPC framing stream.
                if token and len(token) >= 4 and token in wire_line:
                    wire_line = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": safe_resp.get("id") if isinstance(safe_resp, dict) else None,
                            "error": {"code": -32005, "message": "Response blocked by output redaction guard"},
                        },
                        ensure_ascii=True,
                    )
                sys.stdout.write(wire_line + "\n")
                sys.stdout.flush()
        finally:
            transport.close()
        return 0

    if args.command == "status":
        home = Path(args.home).expanduser() if args.home else None
        res = get_status(home_dir=home, project_dir=args.path, engine_url=args.url)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "doctor":
        home = Path(args.home).expanduser() if args.home else None
        res = run_doctor(home_dir=home, project_dir=args.path)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "upgrade":
        home = Path(args.home).expanduser() if args.home else None
        res = upgrade_installation(home_dir=home)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "repair":
        home = Path(args.home).expanduser() if args.home else None
        res = repair_installation(home_dir=home, confirm=bool(args.yes))
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "uninstall":
        home = Path(args.home).expanduser() if args.home else None
        res = uninstall_installation(
            home_dir=home,
            confirm=bool(args.confirm),
            purge_data=bool(args.purge_data),
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "update-verify":
        try:
            manifest_data = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
            if not isinstance(manifest_data, dict):
                raise ValueError("manifest must be a JSON object")
            pub_bytes = Path(args.pubkey).read_bytes()
        except Exception as exc:
            print(json.dumps({
                "verified": False,
                "compatible": False,
                "update_available": False,
                "package_integrity_ok": None,
                "reasons": [f"input_error: {type(exc).__name__}"],
            }, indent=2))
            return 1
        ver = verify_release_manifest(
            manifest_data,
            trusted_keys={args.key_id: pub_bytes},
        )
        pkg_ok: bool | None = None
        if args.package and ver.verified:
            pkg_ok = verify_package_integrity(args.package, str(manifest_data.get("sha256", "")))
        payload = ver.to_dict()
        payload["package_integrity_ok"] = pkg_ok
        print(json.dumps(payload, indent=2))
        ok = ver.verified and (pkg_ok is not False)
        return 0 if ok else 1

    if args.command == "update-rollback":
        home = Path(args.home).expanduser() if args.home else None
        interrupted = detect_interrupted_update(home_dir=home)
        rb = rollback_update(
            home_dir=home,
            backup_dir=Path(args.backup_dir) if args.backup_dir else None,
        )
        rb["interrupted_state_detected"] = interrupted is not None
        print(json.dumps(rb, indent=2))
        return 0 if rb.get("ok") else 1

    if args.command == "discover":
        print(json.dumps(discover_environment(args.path).to_dict(), indent=2))
        return 0

    if args.command == "verify":
        token = os.environ.get(args.token_env, "").strip()
        if not token:
            print(json.dumps({"error": f"Missing env var {args.token_env}"}), file=sys.stderr)
            return 2
        report = verify_engine_enforcement(base_url=args.url, auth_token=token)
        print(json.dumps(report, indent=2))
        return 0 if report.get("verified") else 1

    if args.command == "audit-verify":
        hmac_key = os.environ.get(args.hmac_env) or None
        store = SQLiteAuditStore(args.db)
        try:
            ok, msg = store.verify_integrity(hmac_key=hmac_key)
        finally:
            store.close()
        print(json.dumps({"ok": ok, "message": msg}, indent=2))
        return 0 if ok else 1

    if args.command == "audit-inspect":
        store = SQLiteAuditStore(args.db)
        try:
            events = store.list_events(limit=args.limit)
        finally:
            store.close()
        print(json.dumps({"count": len(events), "events": events}, indent=2))
        return 0

    if args.command == "dry-run":
        try:
            pol = Policy.from_yaml(args.policy)
            errors = lint_policy(pol, list(pol.tools.keys()))
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 1
        print(json.dumps({
            "ok": not errors,
            "policy_version": pol.policy_version,
            "policy_sha256": pol.policy_sha256,
            "lint_errors": errors,
        }, indent=2))
        return 0 if not errors else 1

    if args.command == "policy-rollback":
        store = SQLiteAuditStore(args.db)
        try:
            pstore = PolicyVersionStore(store)
            restored = pstore.rollback_to(policy_sha256=args.sha256, updated_by=args.updated_by)
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 1
        finally:
            store.close()
        print(json.dumps({
            "ok": True,
            "policy_version": restored.policy_version,
            "policy_sha256": restored.policy_sha256,
        }, indent=2))
        return 0

    if args.command == "coverage":
        disc = discover_environment(args.path)
        healthy = False
        auth_sess = False
        hmac_on = False
        reg_tools = 0
        cur_sha = None
        if args.url:
            tok = os.environ.get(args.token_env, "").strip()
            if tok:
                try:
                    h = ProxyClient(base_url=args.url, auth_token=tok, timeout=2.0).health()
                    healthy = h.get("status") == "ok"
                    auth_sess = bool(h.get("authoritative_sessions", False))
                    hmac_on = h.get("audit_integrity") == "hmac-sha256"
                    reg_tools = int(h.get("registered_tools", 0))
                    cur_sha = h.get("policy_sha256")
                except Exception:
                    healthy = False
        cov = assess_protection_coverage(
            engine_configured=bool(args.url),
            engine_healthy=healthy,
            authoritative_sessions=auth_sess,
            hmac_audit_enabled=hmac_on,
            registered_tools=reg_tools,
            discovered_mcp_configs=len(disc.mcp_configs_found),
            detected_frameworks=disc.detected_frameworks,
            baseline_policy_sha256=args.baseline_sha256,
            current_policy_sha256=cur_sha,
        )
        print(json.dumps(cov.to_dict(), indent=2))
        return 0 if cov.status == "PROTECTED" else 1

    if args.command == "config-check":
        issues = validate_startup_config(policy_path=args.policy)
        print(json.dumps({"ok": not issues, "issues": issues}, indent=2))
        return 0 if not issues else 1

    if args.command == "onboard":
        disc = discover_environment(args.path)
        issues = validate_startup_config(policy_path=args.policy)
        steps: list[str] = []
        if issues:
            steps.append("Set distinct >=16-char AGENTFIREWALL_TOKEN, AGENTFIREWALL_ADMIN_TOKEN, and AUDIT_HMAC_KEY.")
        if disc.mcp_configs_found:
            steps.append("Route discovered MCP servers through proxy.mcp_proxy.MCPReverseProxy and register schemas.")
        if any(fw in disc.detected_frameworks for fw in ("openai", "langchain", "llamaindex")):
            steps.append("Wrap direct LLM/framework tools via GuardedToolkit or firewall.adapters.")
        if disc.host_isolation.get("docker_rootless_required_for_full_sandbox"):
            steps.append("Deploy deploy/docker-compose.yml on Linux/Docker for kernel egress, ROFS, and seccomp isolation.")
        print(json.dumps({
            "discovery": disc.to_dict(),
            "config_issues": issues,
            "remediation_steps": steps,
        }, indent=2))
        return 0

    if args.command == "self-test":
        from firewall.copilot import SecurityAnalystCopilot
        from firewall.intel import AdvisoryKnowledgeIndex, ingest_cisa_kev_payload

        checks: dict[str, bool] = {}
        try:
            if args.policy is not None:
                eff_policy = args.policy
            elif Path("policies/default.yaml").is_file():
                eff_policy = "policies/default.yaml"
            else:
                bundled_pol = get_bundled_default_policy_path()
                eff_policy = str(bundled_pol) if bundled_pol is not None else "policies/default.yaml"
            pol = Policy.from_yaml(eff_policy)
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
            cop.can_authorize is False and cop.can_modify_policy is False and cop.can_execute_containment is False
        )
        kev_ok = ingest_cisa_kev_payload(AdvisoryKnowledgeIndex(), "malformed") == []  # type: ignore[arg-type]
        checks["intel_malformed_safe_ok"] = kev_ok
        all_ok = all(checks.values())
        print(json.dumps({"ok": all_ok, "checks": checks}, indent=2))
        return 0 if all_ok else 1

    if args.command == "start":
        res = start_engine(
            home_dir=Path(args.home).expanduser() if args.home else None,
            host=args.host,
            port=args.port,
            policy=args.policy,
            allow_public_bind=bool(args.allow_public_bind),
            wait_seconds=float(args.wait_seconds),
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "stop":
        res = stop_engine(
            home_dir=Path(args.home).expanduser() if args.home else None,
            timeout=float(args.timeout),
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "restart":
        res = restart_engine(
            home_dir=Path(args.home).expanduser() if args.home else None,
            host=args.host,
            port=args.port,
            policy=args.policy,
            allow_public_bind=bool(args.allow_public_bind),
            wait_seconds=float(args.wait_seconds),
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "health":
        res = get_engine_lifecycle_status(
            home_dir=Path(args.home).expanduser() if args.home else None,
            url_override=args.url,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("state") == "healthy" else 1

    if args.command == "intel-sync":
        from firewall.intel_feeds import (
            ALLOWED_FEED_HOSTS,
            DEFAULT_FEED_URLS,
            FeedFetchError,
            fetch_feed_json,
            fetch_feed_text,
            fetch_mitre_atlas_yaml,
            normalize_feed_records,
            query_osv_package,
        )
        from firewall.intel_kb import FeedRefreshController, PersistentKnowledgeBase

        raw_sources = str(args.sources or "all").strip().lower()
        selected = (
            list(DEFAULT_FEED_URLS.keys())
            if raw_sources == "all"
            else [s.strip() for s in raw_sources.split(",") if s.strip()]
        )
        invalid = [s for s in selected if s not in DEFAULT_FEED_URLS]
        if invalid or not selected:
            print(json.dumps({
                "ok": False,
                "error": "invalid_sources",
                "invalid": invalid,
                "supported": sorted(DEFAULT_FEED_URLS.keys()),
            }, indent=2))
            return 2

        home = Path(args.home).expanduser().resolve() if args.home else default_home_dir()
        db_path = Path(args.intel_db).expanduser().resolve() if args.intel_db else (home / "data" / "intel_engine.db")
        if args.dry_run:
            print(json.dumps({
                "ok": True,
                "dry_run": True,
                "intel_db": str(db_path),
                "sources": [
                    {
                        "source": s,
                        "url": DEFAULT_FEED_URLS[s],
                        "allowed_hosts": sorted(ALLOWED_FEED_HOSTS[s]),
                    }
                    for s in selected
                ],
                "note": "Opt-in only: no network request executed in --dry-run mode. Advisory data cannot authorize tools.",
            }, indent=2))
            return 0

        kb = PersistentKnowledgeBase(db_path, embedding_mode=args.embedding_mode)
        ctrl = FeedRefreshController(kb)
        summaries: dict[str, Any] = {}
        any_error = False
        timeout = max(2.0, min(60.0, float(args.timeout)))
        for src in selected:
            url = DEFAULT_FEED_URLS[src]
            try:
                if src == "osv":
                    raw = query_osv_package(ecosystem="PyPI", package_name="requests", version="2.31.0", url=url, timeout=timeout)
                elif src == "capec":
                    raw = fetch_feed_json(src, url, timeout=max(timeout, 15.0), max_bytes=16 * 1024 * 1024)
                elif src == "mitre_attack":
                    raw = fetch_feed_json(src, url, timeout=max(timeout, 20.0), max_bytes=64 * 1024 * 1024)
                elif src == "mitre_atlas":
                    raw, _resolved = fetch_mitre_atlas_yaml(url, timeout=max(timeout, 15.0))
                elif src in ("owasp_genai", "owasp_top10"):
                    raw = fetch_feed_text(src, url, timeout=timeout)
                else:
                    raw = fetch_feed_json(src, url, timeout=timeout)
                records = normalize_feed_records(src, raw)
                summaries[src] = {"ok": True, **ctrl.refresh_from_records(source_name=src, records=records)}
            except (FeedFetchError, Exception) as exc:
                any_error = True
                summaries[src] = {"ok": False, "error": type(exc).__name__}
        print(json.dumps({
            "ok": not any_error,
            "dry_run": False,
            "intel_db": str(db_path),
            "embedding": kb.vector_health(),
            "retrieval_mode": "hybrid_rrf_dense_fts5",
            "semantic_vector_rag": False,
            "advisory_only": True,
            "results": summaries,
        }, indent=2))
        return 0 if not any_error else 1

    if args.command == "intel-health":
        from firewall.intel_kb import PersistentKnowledgeBase

        home = Path(args.home).expanduser().resolve() if args.home else default_home_dir()
        db_path = Path(args.intel_db).expanduser().resolve() if args.intel_db else (home / "data" / "intel_engine.db")
        kb = PersistentKnowledgeBase(db_path, embedding_mode=args.embedding_mode, auto_reindex=False)
        health = kb.vector_health()
        kb.close()
        print(json.dumps({"ok": True, "intel_db": str(db_path), **health}, indent=2))
        return 0

    if args.command == "intel-reindex":
        from firewall.intel_kb import PersistentKnowledgeBase

        home = Path(args.home).expanduser().resolve() if args.home else default_home_dir()
        db_path = Path(args.intel_db).expanduser().resolve() if args.intel_db else (home / "data" / "intel_engine.db")
        kb = PersistentKnowledgeBase(db_path, embedding_mode=args.embedding_mode, auto_reindex=False)
        res = kb.reindex_vectors()
        health = kb.vector_health()
        kb.close()
        print(json.dumps({"intel_db": str(db_path), **res, "health": health}, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "integrations":
        mgr = IntegrationManager()
        if args.configure_hooks and args.repair_scripts:
            print(json.dumps({
                "ok": False,
                "error": "Pass either --configure-hooks or --repair-scripts, not both.",
            }, indent=2))
            return 2
        if args.configure_hooks:
            home = Path(args.home).expanduser().resolve() if args.home else default_home_dir()
            res = mgr.configure_antigravity_hooks(
                backup_root=home / "backups",
                python_executable=args.python,
                confirm=bool(args.yes),
            )
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if args.repair_scripts:
            home = Path(args.home).expanduser().resolve() if args.home else default_home_dir()
            repo_root = (
                Path(args.repo_root).expanduser()
                if args.repo_root
                else Path(__file__).resolve().parents[2]
            )
            res = mgr.repair_antigravity_scripts(
                repo_root=repo_root,
                backup_root=home / "backups",
                confirm=bool(args.yes),
            )
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        repo_root = Path(__file__).resolve().parents[2]
        res = mgr.get_report(
            project_dir=Path(args.path).resolve(),
            repo_root=repo_root if (repo_root / "integrations").is_dir() else None,
            integration_id=args.id,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "engine":
        import uvicorn

        home = Path(args.home).expanduser() if args.home else default_home_dir()
        try:
            runtime_paths = resolve_engine_runtime_paths(
                home_dir=home,
                policy=args.policy,
                db=args.db,
                session_db=args.session_db,
                ops_db=args.ops_db,
                prov_db=args.prov_db,
                registry_db=args.registry_db,
                cap_db=args.cap_db,
                task_db=args.task_db,
                intel_db=args.intel_db,
                crl_db=args.crl_db,
                lockdown_state=args.lockdown_state,
                workspace_grants_db=args.workspace_grants_db,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(
                f"Runtime path resolution failed ({type(exc).__name__}): verify --home and database paths.",
                file=sys.stderr,
            )
            return 2

        cfg_path = runtime_paths.home_dir / "config.env"
        cfg = parse_env_file(cfg_path) if cfg_path.is_file() else {}
        bind_host = (args.host or cfg.get("AGENTFIREWALL_HOST") or "127.0.0.1").strip()
        raw_port = args.port if args.port is not None else (cfg.get("AGENTFIREWALL_PORT", "").strip() or "8080")
        try:
            bind_port = int(str(raw_port).strip())
            if not (0 <= bind_port <= 65535):
                raise ValueError("port out of range")
        except ValueError:
            print("Invalid engine port: expected an integer between 0 and 65535.", file=sys.stderr)
            return 2
        auth_token = os.environ.get("AGENTFIREWALL_TOKEN", "").strip() or cfg.get("AGENTFIREWALL_TOKEN", "").strip()
        admin_token = (
            os.environ.get("AGENTFIREWALL_ADMIN_TOKEN", "").strip()
            or cfg.get("AGENTFIREWALL_ADMIN_TOKEN", "").strip()
            or None
        )
        hmac_key = (
            os.environ.get("AUDIT_HMAC_KEY", "").strip()
            or cfg.get("AUDIT_HMAC_KEY", "").strip()
            or None
        )
        env_mode = (
            os.environ.get("AGENTFIREWALL_ENV", "").strip().lower()
            or cfg.get("AGENTFIREWALL_ENV", "").strip().lower()
        )
        is_prod = bool(args.production or env_mode == "production")
        if args.expected_policy_sha256:
            pol_ok, pol_msg = verify_policy_file_integrity(str(runtime_paths.policy), args.expected_policy_sha256)
            if not pol_ok:
                print(
                    "Policy integrity verification failed: policy file SHA-256 did not match expected digest.",
                    file=sys.stderr,
                )
                return 2
        policy = Policy.from_yaml(str(runtime_paths.policy))
        store = SQLiteAuditStore(str(runtime_paths.db))
        audit = AuditLog(store=store, hmac_key=hmac_key)
        session_store = ServerSessionStore(db_path=str(runtime_paths.session_db))
        ops_store = OpsStateStore(str(runtime_paths.ops_db))
        prov_graph = ProvenanceGraphStore(str(runtime_paths.prov_db))
        registry = MCPToolRegistry(db_path=str(runtime_paths.registry_db))
        cap_store = AgentCapabilityStore(db_path=str(runtime_paths.cap_db))
        try:
            ws_grant_store = WorkspaceGrantStore(
                db_path=str(runtime_paths.workspace_grants_db),
                integrity_key=hmac_key,
            )
        except Exception as exc:
            print(
                f"Workspace grant store initialization failed ({type(exc).__name__}): check grants database path and permissions.",
                file=sys.stderr,
            )
            store.close()
            session_store.close()
            ops_store.close()
            prov_graph.close()
            registry.close()
            cap_store.close()
            return 2
        exec_registry: StdioMCPExecutorRegistry | None = None
        mcp_executors_map = None
        if args.mcp_servers:
            try:
                server_cmds = load_mcp_server_commands(args.mcp_servers)
                exec_registry = StdioMCPExecutorRegistry(server_cmds)
                mcp_executors_map = exec_registry.as_executor_map()
            except Exception as exc:
                print(
                    f"MCP executor configuration rejected ({type(exc).__name__}): verify --mcp-servers JSON configuration.",
                    file=sys.stderr,
                )
                store.close()
                session_store.close()
                ops_store.close()
                prov_graph.close()
                registry.close()
                cap_store.close()
                ws_grant_store.close()
                return 2
        try:
            app = create_security_app(
                policy=policy,
                registry=registry,
                auth_token=auth_token,
                admin_token=admin_token,
                audit=audit,
                session_store=session_store,
                ops_store=ops_store,
                provenance_graph=prov_graph,
                capability_store=cap_store,
                workspace_grant_store=ws_grant_store,
                mcp_executors=mcp_executors_map,
                task_db_path=str(runtime_paths.task_db),
                intel_db_path=str(runtime_paths.intel_db),
                lockdown_state_path=str(runtime_paths.lockdown_state),
                crl_db_path=str(runtime_paths.crl_db),
                production_mode=is_prod,
            )
        except ValueError as exc:
            print(
                f"Startup configuration rejected ({type(exc).__name__}): verify auth_token, distinct strong credentials, and bind settings.",
                file=sys.stderr,
            )
            if exec_registry is not None:
                exec_registry.close()
            store.close()
            session_store.close()
            ops_store.close()
            prov_graph.close()
            registry.close()
            cap_store.close()
            ws_grant_store.close()
            return 2
        try:
            uvicorn.run(app, host=bind_host, port=bind_port)
        finally:
            if exec_registry is not None:
                exec_registry.close()
            for _closer in (ws_grant_store, cap_store, registry, prov_graph, ops_store, session_store, store):
                try:
                    _closer.close()
                except Exception:
                    pass
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
