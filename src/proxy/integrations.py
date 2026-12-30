"""Agent-agnostic Integration Manager for discovering, configuring, repairing, and verifying connectors.

Security invariants:
- Inspection is strictly read-only.
- Configuration/repair always creates timestamped backups before writing.
- Never enables a disabled plugin or modifies native agent permissions without explicit user action.
- Interception verification probes a live Security Engine to prove default-deny enforcement.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import stat
import time
from typing import Any, Iterator

from firewall.labels import ToolCall
from proxy.client import ProxyClient
from proxy.onboarding import (
    _apply_restrictive_permissions,
    _atomic_write_text,
    _is_already_wrapped,
    rollback_mcp_config,
    wrap_mcp_config,
)

_UNSAFE_PATH_CHARS = frozenset({'"', "'", "\r", "\n", "\x00", ";", "&", "|", "`", "$"})


def _validate_interpreter_path(raw: str | Path) -> str:
    """Validate that an interpreter path is safe to quote, exists, and is executable."""
    raw_str = str(raw).strip()
    if not raw_str:
        raise ValueError("Interpreter path must not be empty.")
    if any(ch in _UNSAFE_PATH_CHARS or ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
        raise ValueError("Interpreter path contains unsafe quote, shell, or control characters.")
    cand = Path(raw_str).expanduser()
    if not cand.is_file():
        raise FileNotFoundError(f"Configured Python interpreter does not exist or is not a file: {cand}")
    if os.name == "posix" and not os.access(cand, os.X_OK):
        raise PermissionError(f"Configured Python interpreter is not executable: {cand}")
    resolved = str(cand.resolve())
    if any(ch in _UNSAFE_PATH_CHARS or ord(ch) < 32 or ord(ch) == 127 for ch in resolved):
        raise ValueError("Resolved interpreter path contains unsafe quote, shell, or control characters.")
    return resolved


def _resolve_trusted_python_interpreter(python_executable: str | Path | None = None) -> str:
    """Resolve and validate a Python interpreter using trusted package code only.

    Never imports or executes installed plugin scripts.
    """
    if python_executable is not None and str(python_executable).strip():
        return _validate_interpreter_path(python_executable)
    env_py = os.environ.get("AGENTFIREWALL_PYTHON", "").strip()
    if env_py:
        return _validate_interpreter_path(env_py)
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            return _validate_interpreter_path(found)
    raise FileNotFoundError("No verified Python interpreter found for AgentFirewall hook launch.")


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(path, "is_junction", None)
    return bool(callable(is_junc) and is_junc())


def _assert_not_symlink_and_within(path: Path, parent: Path, label: str) -> None:
    if _is_symlink_or_junction(path):
        raise PermissionError(f"Refusing to access symlinked/junction {label}: {path}")
    resolved_parent = parent.resolve()
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_parent):
        raise PermissionError(f"{label} escapes expected directory: {path}")


def _assert_no_symlink_ancestors_within(path: Path, root: Path, label: str) -> None:
    """Reject symlinks and junctions on path itself and every intermediate component down to root."""
    cur = path
    while True:
        if _is_symlink_or_junction(cur):
            raise PermissionError(f"Refusing to traverse symlinked/junction component for {label}: {cur}")
        if cur == root or cur.parent == cur:
            break
        cur = cur.parent
    _assert_not_symlink_and_within(path, root, label)


def _is_regular_non_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


@contextmanager
def _repair_lock(lock_dir: Path, *, timeout: float = 5.0) -> Iterator[None]:
    """Serialize concurrent script repairs via an atomic O_EXCL lockfile."""
    lock_dir.mkdir(parents=True, exist_ok=True)
    if lock_dir.is_symlink():
        raise PermissionError(f"Refusing to place lockfile inside symlinked directory: {lock_dir}")
    lp = lock_dir / ".repair_scripts.lock"
    if lp.is_symlink():
        raise PermissionError(f"Refusing to use symlinked lockfile: {lp}")
    deadline = time.monotonic() + max(0.2, timeout)
    acquired = False
    while time.monotonic() < deadline:
        try:
            fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, f"{os.getpid()}:{time.time():.3f}\n".encode("ascii"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                if not lp.is_symlink() and (time.time() - lp.stat().st_mtime) > 30.0:
                    lp.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.05)
    if not acquired:
        raise TimeoutError(f"Could not acquire repair lock at {lp} within {timeout}s")
    try:
        yield
    finally:
        try:
            if not lp.is_symlink():
                lp.unlink(missing_ok=True)
        except OSError:
            pass


def _sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


@dataclass(frozen=True)
class IntegrationStatus:
    """Honest status report for a single agent integration adapter."""

    integration_id: str
    display_name: str
    status: str  # "not_installed" | "installed_disabled" | "installed_unverified" | "protected" | "drift_detected"
    installed: bool
    enabled: bool | None
    config_paths: tuple[str, ...]
    drift_issues: tuple[str, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "integration_id": self.integration_id,
            "display_name": self.display_name,
            "status": self.status,
            "installed": self.installed,
            "enabled": self.enabled,
            "config_paths": list(self.config_paths),
            "drift_issues": list(self.drift_issues),
            "details": dict(self.details),
        }


class IntegrationAdapter(ABC):
    """Base interface for agent-platform integration adapters."""

    integration_id: str
    display_name: str

    @abstractmethod
    def inspect(self, *, user_home: Path, project_dir: Path, repo_root: Path | None = None) -> IntegrationStatus:
        """Inspect installation, enablement, config wrapping, and drift without mutating state."""


class AntigravityAdapter(IntegrationAdapter):
    """Adapter for Google Antigravity global plugin and hook integration."""

    integration_id = "antigravity"
    display_name = "Google Antigravity"

    def inspect(self, *, user_home: Path, project_dir: Path, repo_root: Path | None = None) -> IntegrationStatus:
        plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
        manifest_path = plugin_dir / "plugin.json"
        hooks_path = plugin_dir / "hooks.json"
        mcp_path = plugin_dir / "mcp_config.json"

        if not plugin_dir.is_dir():
            return IntegrationStatus(
                integration_id=self.integration_id,
                display_name=self.display_name,
                status="not_installed",
                installed=False,
                enabled=None,
                config_paths=(),
                drift_issues=(),
                details={"plugin_dir": str(plugin_dir)},
            )

        found_paths = tuple(str(p) for p in (manifest_path, hooks_path, mcp_path) if p.is_file())
        enabled: bool | None = None
        drift: list[str] = []

        if manifest_path.is_file():
            raw_bytes = manifest_path.read_bytes()
            if raw_bytes.startswith(b"\xef\xbb\xbf"):
                drift.append("plugin.json contains UTF-8 BOM")
            try:
                manifest = json.loads(raw_bytes.decode("utf-8-sig"))
                enabled = not bool(manifest.get("disabled", False))
            except Exception as exc:
                drift.append(f"plugin.json parse error ({type(exc).__name__})")
        else:
            drift.append("plugin.json missing")

        if not hooks_path.is_file():
            drift.append("hooks.json missing")
        if not mcp_path.is_file():
            drift.append("mcp_config.json missing")

        scripts_checked: dict[str, str] = {}
        if repo_root is not None:
            src_scripts = repo_root / "integrations" / "antigravity" / "scripts"
            dst_scripts = plugin_dir / "scripts"
            for name in ("pre_tool_guard.py", "launch_mcp_proxy.py"):
                src_file = src_scripts / name
                dst_file = dst_scripts / name
                if src_file.is_file() and dst_file.is_file():
                    src_h = _sha256_file(src_file)
                    dst_h = _sha256_file(dst_file)
                    if src_h and dst_h and src_h == dst_h:
                        scripts_checked[name] = "match"
                    else:
                        scripts_checked[name] = "drift"
                        drift.append(f"scripts/{name} differs from repository source")
                elif src_file.is_file() and not dst_file.is_file():
                    scripts_checked[name] = "missing"
                    drift.append(f"scripts/{name} missing")

        if enabled is False:
            status = "installed_disabled"
        elif drift:
            status = "drift_detected"
        else:
            status = "installed_unverified"

        return IntegrationStatus(
            integration_id=self.integration_id,
            display_name=self.display_name,
            status=status,
            installed=True,
            enabled=enabled,
            config_paths=found_paths,
            drift_issues=tuple(drift),
            details={
                "plugin_dir": str(plugin_dir),
                "scripts_checked": scripts_checked,
                "live_interception_note": (
                    "Config presence does not prove live interception. "
                    "Verify with a live ALLOW/BLOCK probe against the running Security Engine."
                ),
            },
        )

    def repair_scripts(
        self,
        *,
        user_home: Path,
        repo_root: Path,
        backup_root: Path,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Synchronize Antigravity hook/launcher scripts with hardened atomic safety and rollback.

        Enforces:
        - Ancestor and leaf symlink rejection + strict directory containment.
        - Regular-file checks (os.lstat) rejecting symlinks, dirs, FIFOs, and special files.
        - Single-read SHA-256 verification of source, backup, and replaced destination.
        - Atomic replacement via _atomic_write_text() with owner-only safe modes (0o600).
        - Transaction-like rollback of already-written files on any partial failure.
        - Exclusive O_EXCL lockfile preventing concurrent repair races.
        - Idempotent no-op (no backup created) when scripts already match source.
        - Never executes installed scripts or modifies plugin.json / disabled / host config.json.
        """
        plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
        src_scripts = repo_root / "integrations" / "antigravity" / "scripts"
        dst_scripts = plugin_dir / "scripts"

        try:
            if not plugin_dir.is_dir():
                return {"ok": False, "error": "Antigravity plugin directory not installed."}
            _assert_no_symlink_ancestors_within(plugin_dir, user_home, "plugin directory")
            if _is_symlink_or_junction(src_scripts):
                raise PermissionError(f"Refusing to read from symlinked/junction source scripts dir: {src_scripts}")
            if _is_symlink_or_junction(dst_scripts):
                raise PermissionError(f"Refusing to write to symlinked/junction destination scripts dir: {dst_scripts}")
            if _is_symlink_or_junction(backup_root):
                raise PermissionError(f"Refusing to write backups to symlinked/junction root: {backup_root}")
            if dst_scripts.exists():
                _assert_not_symlink_and_within(dst_scripts, plugin_dir, "scripts directory")
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}

        targets = ("pre_tool_guard.py", "launch_mcp_proxy.py")
        sources: dict[str, tuple[str, str]] = {}  # name -> (text, sha256)
        planned: list[str] = []

        for name in targets:
            src_file = src_scripts / name
            dst_file = dst_scripts / name
            if src_file.is_symlink():
                return {"ok": False, "error": f"Refusing symlinked source script: {src_file}"}
            if not src_file.exists():
                continue
            if not _is_regular_non_symlink(src_file):
                return {"ok": False, "error": f"Source script is not a regular file: {src_file}"}
            try:
                _assert_not_symlink_and_within(src_file, src_scripts, f"source {name}")
                src_bytes = src_file.read_bytes()
                src_text = src_bytes.decode("utf-8")
            except Exception as exc:
                return {"ok": False, "error": f"Invalid source script {name}: {exc}"}
            src_sha = hashlib.sha256(src_bytes).hexdigest()
            sources[name] = (src_text, src_sha)

            if dst_file.is_symlink():
                return {"ok": False, "error": f"Refusing symlinked destination script: {dst_file}"}
            if dst_file.exists():
                if not _is_regular_non_symlink(dst_file):
                    return {"ok": False, "error": f"Destination script is not a regular file: {dst_file}"}
                try:
                    _assert_not_symlink_and_within(dst_file, plugin_dir, f"destination {name}")
                except PermissionError as exc:
                    return {"ok": False, "error": str(exc)}
                dst_sha = _sha256_file(dst_file)
                if dst_sha != src_sha:
                    planned.append(name)
            else:
                planned.append(name)

        if not confirm:
            return {"ok": True, "dry_run": True, "would_sync": planned}
        if not planned:
            return {
                "ok": True,
                "dry_run": False,
                "synced": [],
                "backup_dir": None,
                "plugin_enabled_state_modified": False,
                "note": "Scripts already match source.",
            }

        try:
            with _repair_lock(backup_root):
                snap_dir = backup_root / f"antigravity-scripts-{_utc_stamp()}"
                if snap_dir.is_symlink():
                    raise PermissionError(f"Refusing symlinked backup snapshot dir: {snap_dir}")
                snap_dir.mkdir(parents=True, exist_ok=True)
                _apply_restrictive_permissions(snap_dir, is_dir=True)
                dst_scripts.mkdir(parents=True, exist_ok=True)

                # Phase 1: Capture originals & verify backups before any destination write
                originals: dict[str, tuple[str | None, int]] = {}  # name -> (orig_text_or_None, safe_mode)
                for name in planned:
                    dst_file = dst_scripts / name
                    if dst_file.is_symlink():
                        raise PermissionError(f"Refusing symlinked destination script: {dst_file}")
                    if dst_file.exists():
                        orig_bytes = dst_file.read_bytes()
                        orig_sha = hashlib.sha256(orig_bytes).hexdigest()
                        orig_mode = stat.S_IMODE(os.lstat(dst_file).st_mode) & 0o600
                        safe_mode = orig_mode if (orig_mode & 0o400) else 0o600
                        bak_path = snap_dir / name
                        if bak_path.is_symlink():
                            raise PermissionError(f"Refusing symlinked backup file: {bak_path}")
                        _assert_not_symlink_and_within(bak_path, backup_root, f"backup {name}")
                        shutil.copy2(dst_file, bak_path)
                        _apply_restrictive_permissions(bak_path, is_dir=False)
                        if _sha256_file(bak_path) != orig_sha:
                            raise IOError(f"Backup SHA-256 verification failed for {name}")
                        originals[name] = (orig_bytes.decode("utf-8", errors="surrogateescape"), safe_mode)
                    else:
                        originals[name] = (None, 0o600)

                # Phase 2: Atomic replacement with SHA-256 verification & rollback on failure
                synced: list[dict[str, str]] = []
                applied: list[str] = []
                try:
                    for name in planned:
                        src_text, src_sha = sources[name]
                        dst_file = dst_scripts / name
                        _, safe_mode = originals[name]
                        _atomic_write_text(dst_file, src_text, mode=safe_mode)
                        actual_sha = _sha256_file(dst_file)
                        if actual_sha != src_sha:
                            raise IOError(f"Post-write SHA-256 mismatch for {name}")
                        applied.append(name)
                        synced.append({"file": name, "sha256": actual_sha})
                except Exception as write_exc:
                    rolled_back: list[str] = []
                    for name in reversed(applied):
                        dst_file = dst_scripts / name
                        orig_text, orig_mode = originals[name]
                        try:
                            if orig_text is None:
                                if dst_file.exists() and not dst_file.is_symlink():
                                    dst_file.unlink(missing_ok=True)
                            else:
                                _atomic_write_text(dst_file, orig_text, mode=orig_mode)
                            rolled_back.append(name)
                        except Exception:
                            pass
                    return {
                        "ok": False,
                        "dry_run": False,
                        "backup_dir": str(snap_dir),
                        "rolled_back": rolled_back,
                        "error": f"Script replacement failed: {write_exc}",
                        "plugin_enabled_state_modified": False,
                    }

                return {
                    "ok": True,
                    "dry_run": False,
                    "backup_dir": str(snap_dir),
                    "synced": synced,
                    "plugin_enabled_state_modified": False,
                }
        except Exception as exc:
            return {"ok": False, "error": f"Script repair aborted: {exc}"}

    def configure_hooks(
        self,
        *,
        user_home: Path,
        backup_root: Path,
        python_executable: str | Path | None = None,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Rewrite installed hooks.json to invoke a verified Python interpreter with backup.

        Resolves the interpreter using trusted package code only (never executes installed
        plugin scripts). Rejects symlinks and path escapes, verifies backup integrity before
        atomic replacement, preserves original permissions, and skips redundant backups when
        already configured. Never modifies plugin.json, disabled state, or host config.json.
        """
        plugin_dir = user_home / ".gemini" / "config" / "plugins" / "agentfirewall"
        scripts_dir = plugin_dir / "scripts"
        hooks_path = plugin_dir / "hooks.json"
        guard_script = scripts_dir / "pre_tool_guard.py"

        try:
            for lbl, target in (
                ("plugin directory", plugin_dir),
                ("scripts directory", scripts_dir),
                ("hooks.json", hooks_path),
                ("pre_tool_guard.py", guard_script),
                ("backup root", backup_root),
            ):
                if target.is_symlink():
                    raise PermissionError(f"Refusing to operate on symlinked {lbl}: {target}")
            if not plugin_dir.is_dir():
                return {"ok": False, "error": f"plugin directory not found: {plugin_dir}"}
            if not hooks_path.is_file():
                return {"ok": False, "error": f"hooks.json not found: {hooks_path}"}
            if not guard_script.is_file():
                return {"ok": False, "error": f"pre_tool_guard.py not found: {guard_script}"}
            _assert_no_symlink_ancestors_within(plugin_dir, user_home, "plugin directory")
            _assert_not_symlink_and_within(hooks_path, plugin_dir, "hooks.json")
            _assert_not_symlink_and_within(guard_script, plugin_dir, "pre_tool_guard.py")
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}

        try:
            resolved_py = _resolve_trusted_python_interpreter(python_executable)
        except Exception as exc:
            return {"ok": False, "error": f"Interpreter resolution failed: {exc}"}

        try:
            raw_hooks = hooks_path.read_text(encoding="utf-8-sig")
            hooks_data = json.loads(raw_hooks)
        except Exception as exc:
            return {"ok": False, "error": f"Malformed hooks.json ({type(exc).__name__})"}

        if not isinstance(hooks_data, dict) or not isinstance(hooks_data.get("agentfirewall"), dict):
            return {"ok": False, "error": "Unexpected hooks.json structure (missing 'agentfirewall' object)"}

        def _format_cmd(mode: str) -> str:
            return f'"{resolved_py}" "./scripts/pre_tool_guard.py" --mode {mode}'

        def _is_afw_guard_entry(entry: dict[str, Any]) -> bool:
            return (
                entry.get("type") == "command"
                and isinstance(entry.get("command"), str)
                and "pre_tool_guard.py" in entry["command"]
            )

        updated = json.loads(json.dumps(hooks_data))
        afw_hooks = updated["agentfirewall"]
        changed = False
        if isinstance(afw_hooks.get("PreInvocation"), list):
            for entry in afw_hooks["PreInvocation"]:
                if isinstance(entry, dict) and _is_afw_guard_entry(entry):
                    new_cmd = _format_cmd("pre-invocation")
                    if entry.get("command") != new_cmd:
                        entry["command"] = new_cmd
                        changed = True
        if isinstance(afw_hooks.get("PreToolUse"), list):
            for matcher_entry in afw_hooks["PreToolUse"]:
                if isinstance(matcher_entry, dict) and isinstance(matcher_entry.get("hooks"), list):
                    for hook_entry in matcher_entry["hooks"]:
                        if isinstance(hook_entry, dict) and _is_afw_guard_entry(hook_entry):
                            new_cmd = _format_cmd("pre-tool-use")
                            if hook_entry.get("command") != new_cmd:
                                hook_entry["command"] = new_cmd
                                changed = True

        if not confirm:
            return {
                "ok": True,
                "dry_run": True,
                "resolved_python": resolved_py,
                "would_update": changed,
            }

        if not changed:
            return {
                "ok": True,
                "dry_run": False,
                "resolved_python": resolved_py,
                "updated": False,
                "backup_path": None,
                "plugin_enabled_state_modified": False,
                "note": "hooks.json already configured.",
            }

        orig_hash = _sha256_file(hooks_path)
        if not orig_hash:
            return {"ok": False, "error": "Could not compute original hooks.json SHA-256 before backup."}
        try:
            orig_mode = stat.S_IMODE(hooks_path.stat().st_mode)
        except OSError:
            orig_mode = 0o600

        snap_dir = backup_root / f"antigravity-hooks-{_utc_stamp()}"
        bak_path = snap_dir / "hooks.json"
        try:
            if snap_dir.is_symlink() or bak_path.is_symlink():
                raise PermissionError("Refusing to write backup through a symlink.")
            snap_dir.mkdir(parents=True, exist_ok=True)
            _apply_restrictive_permissions(snap_dir, is_dir=True)
            _assert_not_symlink_and_within(bak_path, backup_root, "backup hooks.json")
            shutil.copy2(hooks_path, bak_path)
            _apply_restrictive_permissions(bak_path, is_dir=False)
            if _sha256_file(bak_path) != orig_hash:
                raise IOError("Backup SHA-256 verification failed.")
        except Exception as exc:
            return {"ok": False, "error": f"Backup creation/verification failed: {exc}"}

        try:
            _atomic_write_text(hooks_path, json.dumps(updated, indent=2) + "\n", mode=orig_mode)
        except Exception as exc:
            return {"ok": False, "error": f"Atomic hooks.json write failed: {exc}", "backup_path": str(bak_path)}

        return {
            "ok": True,
            "dry_run": False,
            "resolved_python": resolved_py,
            "updated": True,
            "backup_path": str(bak_path),
            "plugin_enabled_state_modified": False,
        }


class _MCPConfigAdapter(IntegrationAdapter):
    """Shared adapter for JSON stdio MCP client configs with safe wrap/rollback support."""

    def __init__(self, integration_id: str, display_name: str, rel_configs: tuple[str, ...]) -> None:
        self.integration_id = integration_id
        self.display_name = display_name
        self._rel_configs = rel_configs

    def _find_configs(self, project_dir: Path) -> list[Path]:
        return [project_dir / rel for rel in self._rel_configs if (project_dir / rel).is_file()]

    def inspect(self, *, user_home: Path, project_dir: Path, repo_root: Path | None = None) -> IntegrationStatus:
        found = self._find_configs(project_dir)
        if not found:
            return IntegrationStatus(
                integration_id=self.integration_id,
                display_name=self.display_name,
                status="not_installed",
                installed=False,
                enabled=None,
                config_paths=(),
                drift_issues=(),
                details={"searched_dir": str(project_dir)},
            )

        wrapped_servers: list[str] = []
        unwrapped_servers: list[str] = []
        drift: list[str] = []

        for cfg_path in found:
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            except Exception as exc:
                drift.append(f"{cfg_path.name}: malformed JSON ({type(exc).__name__})")
                continue
            servers = data.get("mcpServers") if isinstance(data, dict) else None
            if not isinstance(servers, dict):
                drift.append(f"{cfg_path.name}: missing mcpServers object")
                continue
            for srv_name, srv_cfg in servers.items():
                if isinstance(srv_cfg, dict) and _is_already_wrapped(srv_cfg):
                    wrapped_servers.append(srv_name)
                else:
                    unwrapped_servers.append(srv_name)

        if drift:
            status = "drift_detected"
        elif wrapped_servers and not unwrapped_servers:
            status = "installed_unverified"
        elif unwrapped_servers:
            status = "drift_detected"
            drift.append(f"unwrapped MCP server(s): {', '.join(sorted(unwrapped_servers))}")
        else:
            status = "installed_unverified"

        return IntegrationStatus(
            integration_id=self.integration_id,
            display_name=self.display_name,
            status=status,
            installed=True,
            enabled=None,
            config_paths=tuple(str(p) for p in found),
            drift_issues=tuple(drift),
            details={
                "wrapped_servers": sorted(wrapped_servers),
                "unwrapped_servers": sorted(unwrapped_servers),
            },
        )

    def configure(
        self,
        *,
        project_dir: Path,
        home_dir: Path,
        engine_url: str | None = None,
        apply: bool = False,
    ) -> dict[str, Any]:
        configs = self._find_configs(project_dir)
        if not configs:
            return {"ok": False, "error": f"No {self.display_name} MCP config found in {project_dir}."}
        results = [
            wrap_mcp_config(
                config_path=cfg,
                home_dir=home_dir,
                engine_url=engine_url,
                dry_run=not apply,
                apply=apply,
            )
            for cfg in configs
        ]
        return {"ok": all(bool(r.get("ok")) for r in results), "results": results}

    def rollback(self, *, config_path: Path, home_dir: Path, backup_path: Path | None = None) -> dict[str, Any]:
        return rollback_mcp_config(config_path=config_path, backup_path=backup_path, home_dir=home_dir)

    def configure_hooks(
        self,
        *,
        hooks_path: Path,
        script_path: Path,
        plugin_root: Path,
        backup_root: Path,
        python_executable: str | Path | None = None,
        timeout_seconds: int = 10,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Safely pin a verified Python interpreter inside Cursor/Claude hooks.json.

        Mirrors AntigravityAdapter hardening: rejects symlink ancestors, checks path
        containment, verifies backup SHA-256, preserves unrelated entries, enforces
        >=10s host timeout margin, and replaces hooks.json atomically.
        """
        plugin_root = Path(plugin_root)
        hooks_path = Path(hooks_path)
        script_path = Path(script_path)
        if not plugin_root.is_dir() or plugin_root.is_symlink():
            return {"ok": False, "error": f"Invalid or symlinked plugin root: {plugin_root}"}
        try:
            _assert_no_symlink_ancestors_within(hooks_path, plugin_root, "hooks.json")
            _assert_no_symlink_ancestors_within(script_path, plugin_root, "hook script")
            resolved_py = _validate_interpreter_path(python_executable) if python_executable else _resolve_trusted_python_interpreter()
        except (PermissionError, FileNotFoundError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        if not hooks_path.is_file():
            return {"ok": False, "error": f"hooks.json not found: {hooks_path}"}
        if not script_path.is_file():
            return {"ok": False, "error": f"hook script not found: {script_path}"}

        raw_bytes = hooks_path.read_bytes()
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            return {"ok": False, "error": "hooks.json is not valid UTF-8 JSON"}
        if not isinstance(data, dict) or not isinstance(data.get("hooks"), dict):
            return {"ok": False, "error": "hooks.json missing 'hooks' object"}

        quoted_py = f'"{resolved_py}"' if os.name == "nt" else shlex.quote(resolved_py)
        quoted_script = f'"{script_path.resolve()}"' if os.name == "nt" else shlex.quote(str(script_path.resolve()))
        new_cmd = f"{quoted_py} {quoted_script}"
        safe_timeout = max(10, int(timeout_seconds))
        target_name = script_path.name
        updated = 0

        for entries in data["hooks"].values():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if isinstance(entry.get("command"), str) and target_name in entry["command"]:
                    entry["command"] = new_cmd
                    entry["timeout"] = max(safe_timeout, int(entry.get("timeout", safe_timeout)))
                    updated += 1
                sub_hooks = entry.get("hooks")
                if isinstance(sub_hooks, list):
                    for sub in sub_hooks:
                        if isinstance(sub, dict) and isinstance(sub.get("command"), str) and target_name in sub["command"]:
                            sub["command"] = new_cmd
                            sub["timeout"] = max(safe_timeout, int(sub.get("timeout", safe_timeout)))
                            updated += 1

        if updated == 0:
            return {"ok": False, "error": f"No hook entries referencing {target_name} found in {hooks_path}"}

        rendered = (json.dumps(data, indent=2) + "\n").encode("utf-8")
        if rendered == raw_bytes:
            return {
                "ok": True,
                "changed": False,
                "dry_run": not confirm,
                "interpreter": resolved_py,
                "updated_entries": updated,
            }
        if not confirm:
            return {
                "ok": True,
                "changed": True,
                "dry_run": True,
                "interpreter": resolved_py,
                "updated_entries": updated,
                "planned_command": new_cmd,
                "timeout": safe_timeout,
            }

        backup_dir = Path(backup_root) / f"{self.integration_id}_hooks_{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        backup_dir.mkdir(parents=True, exist_ok=True)
        if backup_dir.is_symlink():
            return {"ok": False, "error": f"Refusing symlinked backup directory: {backup_dir}"}
        backup_file = backup_dir / hooks_path.name
        orig_sha = hashlib.sha256(raw_bytes).hexdigest()
        backup_file.write_bytes(raw_bytes)
        if hashlib.sha256(backup_file.read_bytes()).hexdigest() != orig_sha:
            return {"ok": False, "error": "Backup SHA-256 verification failed; aborting write."}
        _atomic_write_text(hooks_path, rendered.decode("utf-8"))
        return {
            "ok": True,
            "changed": True,
            "dry_run": False,
            "interpreter": resolved_py,
            "updated_entries": updated,
            "backup_path": str(backup_file),
            "backup_sha256": orig_sha,
        }


class ClaudeCodeAdapter(_MCPConfigAdapter):
    def __init__(self) -> None:
        super().__init__(
            integration_id="claude-code",
            display_name="Claude Code",
            rel_configs=(".mcp.json", "claude_desktop_config.json"),
        )


class CursorAdapter(_MCPConfigAdapter):
    def __init__(self) -> None:
        super().__init__(
            integration_id="cursor",
            display_name="Cursor",
            rel_configs=(".cursor/mcp.json",),
        )


def verify_live_interception(
    *,
    engine_url: str,
    auth_token: str,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Probe a running Security Engine to prove default-deny interception is active."""
    client = ProxyClient(base_url=engine_url, auth_token=auth_token, timeout=timeout)
    try:
        health = client.health()
    except Exception as exc:
        return {"verified": False, "health_ok": False, "error": type(exc).__name__}

    if health.get("status") != "ok":
        return {"verified": False, "health_ok": False, "error": "engine_not_healthy"}

    probe = client.evaluate(
        server_id="afw-integration-probe",
        call=ToolCall("probe_integ_1", "__unregistered_integration_probe__", {}),
        segments=[{"text": "integration-probe", "label": "untrusted", "source": "probe"}],
    )
    blocked = (
        probe.decision.verdict.value == "BLOCK"
        and probe.decision.rule_id == "mcp_unregistered_tool"
    )
    return {
        "verified": blocked,
        "health_ok": True,
        "unregistered_tool_blocked": blocked,
        "verdict": probe.decision.verdict.value,
        "rule_id": probe.decision.rule_id,
    }


class IntegrationManager:
    """Registry and safe manager across supported agent integrations."""

    def __init__(self, adapters: list[IntegrationAdapter] | None = None) -> None:
        self._adapters: list[IntegrationAdapter] = (
            list(adapters)
            if adapters is not None
            else [AntigravityAdapter(), ClaudeCodeAdapter(), CursorAdapter()]
        )

    def register(self, adapter: IntegrationAdapter) -> None:
        self._adapters.append(adapter)

    def list_adapters(self) -> list[str]:
        return [a.integration_id for a in self._adapters]

    def get_report(
        self,
        *,
        user_home: Path | None = None,
        project_dir: Path | None = None,
        repo_root: Path | None = None,
        integration_id: str | None = None,
    ) -> dict[str, Any]:
        u_home = (user_home or Path.home()).resolve()
        p_dir = (project_dir or Path.cwd()).resolve()
        r_root = repo_root.resolve() if repo_root is not None else None
        items: list[dict[str, Any]] = []
        for adapter in self._adapters:
            if integration_id and adapter.integration_id != integration_id:
                continue
            items.append(
                adapter.inspect(user_home=u_home, project_dir=p_dir, repo_root=r_root).to_dict()
            )
        return {
            "count": len(items),
            "integrations": items,
            "note": (
                "Integration inspection is read-only. "
                "Disabled plugins are never auto-enabled and native agent permissions are preserved."
            ),
        }

    def configure_antigravity_hooks(
        self,
        *,
        user_home: Path | None = None,
        backup_root: Path,
        python_executable: str | Path | None = None,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Configure the registered AntigravityAdapter's hooks via the single manager path."""
        for adapter in self._adapters:
            if isinstance(adapter, AntigravityAdapter):
                return adapter.configure_hooks(
                    user_home=(user_home or Path.home()).resolve(),
                    backup_root=backup_root,
                    python_executable=python_executable,
                    confirm=confirm,
                )
        return {"ok": False, "error": "No AntigravityAdapter registered in IntegrationManager."}

    def repair_antigravity_scripts(
        self,
        *,
        repo_root: Path,
        backup_root: Path,
        user_home: Path | None = None,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Synchronize Antigravity hook/launcher scripts via the hardened adapter path."""
        resolved_repo = Path(repo_root).expanduser()
        if resolved_repo.is_symlink():
            return {"ok": False, "error": f"Refusing symlinked repository root: {resolved_repo}"}
        resolved_repo = resolved_repo.resolve()
        src_scripts = resolved_repo / "integrations" / "antigravity" / "scripts"
        if src_scripts.is_symlink() or not src_scripts.is_dir():
            return {
                "ok": False,
                "error": f"Authoritative Antigravity scripts directory not found: {src_scripts}",
            }
        for adapter in self._adapters:
            if isinstance(adapter, AntigravityAdapter):
                return adapter.repair_scripts(
                    user_home=(user_home or Path.home()).resolve(),
                    repo_root=resolved_repo,
                    backup_root=backup_root,
                    confirm=confirm,
                )
        return {"ok": False, "error": "No AntigravityAdapter registered in IntegrationManager."}
