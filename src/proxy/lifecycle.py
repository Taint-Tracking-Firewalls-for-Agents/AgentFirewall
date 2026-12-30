"""Supervised local Security Engine lifecycle management (Windows & Linux/WSL2).

Provides explicit start, stop, restart, status, and health operations with:
- Loopback-only binding by default (refuses accidental public exposure).
- Atomic PID/state tracking under <home>/run/engine.json.
- Process ownership verification via OS creation timestamp (prevents PID-reuse spoofing).
- Atomic lifecycle lockfile (<home>/run/engine.lock) preventing concurrent start races.
- Symlink rejection on state, lock, and log paths.
- Frozen-executable support (PyInstaller agentfirewall.exe) as well as Python `-m proxy.cli`.
- Honest lifecycle states: not_installed | stopped | running | healthy | degraded.
- Zero secret exposure in state files, logs, or returned status payloads.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any, Iterator

from proxy.client import ProxyClient
from proxy.onboarding import (
    _apply_restrictive_permissions,
    _atomic_write_text,
    default_home_dir,
    parse_env_file,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _state_path(home: Path) -> Path:
    return home / "run" / "engine.json"


def _runtime_config_path(home: Path) -> Path:
    return home / "run" / "runtime.json"


def _parse_port(raw: Any, default: int | None = None) -> int | None:
    """Strictly parse a TCP port in 1..65535 (rejects booleans, floats, and out-of-range values)."""
    if raw is None or isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip()
        if not s.isdigit():
            return default
        val = int(s)
    else:
        return default
    if 1 <= val <= 65535:
        return val
    return default


def _read_runtime_config(home: Path) -> dict[str, Any]:
    """Read durable non-secret runtime defaults (host, port, policy, allow_public_bind)."""
    p = _runtime_config_path(home)
    _reject_symlink(p)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def _write_runtime_config(home: Path, *, host: str, port: int, policy: str | None, allow_public_bind: bool) -> None:
    """Persist durable non-secret runtime settings so restart/status preserve custom ports and policy."""
    p = _runtime_config_path(home)
    p.parent.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(p.parent, is_dir=True)
    _reject_symlink(p)
    payload: dict[str, Any] = {
        "host": host,
        "port": int(port),
        "policy": policy,
        "allow_public_bind": bool(allow_public_bind),
        "updated_at": _utc_now_iso(),
    }
    _atomic_write_text(p, json.dumps(payload, indent=2) + "\n", mode=0o600)


def _format_url_host(host: str) -> str:
    h = str(host).strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def get_effective_engine_url(
    home_dir: Path | str | None = None,
    *,
    default_host: str = "127.0.0.1",
    default_port: int = 8080,
) -> str:
    """Resolve the effective loopback/configured engine URL using active state -> runtime.json -> config.env."""
    home = Path(home_dir).expanduser().resolve() if home_dir else default_home_dir()
    cfg_path = home / "config.env"
    cfg = parse_env_file(cfg_path) if cfg_path.is_file() else {}
    state_rec, _corrupt = _read_state_detailed(home)
    rt_cfg = _read_runtime_config(home)
    host = (
        (state_rec or {}).get("host")
        or rt_cfg.get("host")
        or cfg.get("AGENTFIREWALL_HOST")
        or default_host
    )
    port = (
        _parse_port((state_rec or {}).get("port"))
        or _parse_port(rt_cfg.get("port"))
        or _parse_port(cfg.get("AGENTFIREWALL_PORT"))
        or default_port
    )
    return f"http://{_format_url_host(host)}:{port}"


def _lock_path(home: Path) -> Path:
    return home / "run" / "engine.lock"


def _log_path(home: Path) -> Path:
    return home / "logs" / "engine.log"


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise PermissionError(f"Refusing to operate on symlinked runtime file: {path}")
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc) and is_junc():
        raise PermissionError(f"Refusing to operate on junction/reparse runtime path: {path}")


@contextmanager
def _lifecycle_lock(home: Path, *, timeout: float = 10.0) -> Iterator[None]:
    """Acquire an exclusive atomic lockfile to serialize concurrent start/stop/restart."""
    lp = _lock_path(home)
    lp.parent.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(lp.parent, is_dir=True)
    _reject_symlink(lp)
    deadline = time.monotonic() + max(0.5, timeout)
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
            # Recover stale lockfile if owner PID is gone or lock is older than 60s
            try:
                _reject_symlink(lp)
                raw = lp.read_text(encoding="ascii", errors="ignore").strip()
                parts = raw.split(":", 1)
                owner_pid = int(parts[0]) if parts and parts[0].isdigit() else None
                age = time.time() - lp.stat().st_mtime
                if age > 60.0 or (owner_pid is not None and not is_pid_alive(owner_pid)):
                    lp.unlink(missing_ok=True)
                    continue
            except Exception:
                pass
            time.sleep(0.05)
    if not acquired:
        raise TimeoutError(f"Could not acquire lifecycle lock at {lp} within {timeout}s")
    try:
        yield
    finally:
        try:
            if not lp.is_symlink():
                lp.unlink(missing_ok=True)
        except OSError:
            pass


def _get_process_create_time(pid: int) -> int | None:
    """Return an OS-level process creation timestamp used to verify PID ownership."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            creation = wintypes.FILETIME()
            exit_t = wintypes.FILETIME()
            kernel_t = wintypes.FILETIME()
            user_t = wintypes.FILETIME()
            ok = kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            )
            if not ok:
                return None
            return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
        finally:
            kernel32.CloseHandle(handle)
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            raw = stat_path.read_text(encoding="utf-8", errors="ignore")
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 2:].split()
                if len(fields) > 19:
                    return int(fields[19])
        except Exception:
            return None
    return None


def _pid_matches_state(pid: int, state_rec: dict[str, Any]) -> bool:
    """Verify the running PID matches the recorded creation timestamp (anti PID-reuse spoofing)."""
    if not is_pid_alive(pid):
        return False
    expected_ct = state_rec.get("process_create_time")
    if expected_ct is None:
        return True
    actual_ct = _get_process_create_time(pid)
    if actual_ct is None:
        return False
    return int(actual_ct) == int(expected_ct)


def _read_state_detailed(home: Path) -> tuple[dict[str, Any] | None, bool]:
    """Read engine PID state, distinguishing missing state from corrupted state."""
    p = _state_path(home)
    _reject_symlink(p)
    if not p.is_file():
        return None, False
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("pid"), int) and not isinstance(data.get("pid"), bool):
            return data, False
    except Exception:
        pass
    return None, True


def _read_state(home: Path) -> dict[str, Any] | None:
    rec, _corrupt = _read_state_detailed(home)
    return rec


def _write_state(home: Path, state: dict[str, Any]) -> None:
    p = _state_path(home)
    p.parent.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(p.parent, is_dir=True)
    _reject_symlink(p)
    _atomic_write_text(p, json.dumps(state, indent=2) + "\n", mode=0o600)


def _remove_state(home: Path) -> None:
    p = _state_path(home)
    try:
        if not p.is_symlink():
            p.unlink(missing_ok=True)
    except OSError:
        pass


def is_pid_alive(pid: int) -> bool:
    """Check whether a process ID is currently running without killing it."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    # On Linux, os.kill(pid, 0) returns True for unreaped zombie processes ('Z').
    # Treat zombies as exited so stop_engine() does not report a terminated child as running.
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            raw = stat_path.read_text(encoding="utf-8", errors="ignore")
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 2:].split()
                if fields and fields[0] == "Z":
                    return False
        except OSError:
            pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _windows_terminate_pid(pid: int) -> bool:
    """Terminate a process directly via Win32 TerminateProcess (no taskkill dependency)."""
    import ctypes
    from ctypes import wintypes

    PROCESS_TERMINATE = 0x0001
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
    if not handle:
        return not is_pid_alive(pid)
    try:
        return bool(kernel32.TerminateProcess(handle, 0))
    finally:
        kernel32.CloseHandle(handle)


def _terminate_pid(pid: int, *, timeout: float = 5.0) -> bool:
    """Attempt graceful termination of a verified managed PID, escalating only if needed."""
    if not is_pid_alive(pid):
        return True
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T"],
                capture_output=True,
                timeout=max(2.0, timeout),
                check=False,
            )
        except Exception:
            pass
    else:
        try:
            # We spawn managed engines with start_new_session=True, so signal the process group
            # when pid is its session leader; fall back cleanly to os.kill(pid, SIGTERM).
            if os.getpgid(pid) == pid:
                os.killpg(pid, signal.SIGTERM)
            else:
                os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return True
        except OSError:
            pass

    deadline = time.monotonic() + min(max(0.5, timeout), 2.5)
    while time.monotonic() < deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.1)

    if os.name == "nt":
        _windows_terminate_pid(pid)
    else:
        try:
            if os.getpgid(pid) == pid:
                os.killpg(pid, signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            pass

    deadline_kill = time.monotonic() + 3.0
    while time.monotonic() < deadline_kill:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.1)
    return not is_pid_alive(pid)


def _build_engine_command(
    *,
    home: Path,
    bind_host: str,
    bind_port: int,
    policy: str | Path | None,
    python_executable: str | None,
) -> list[str]:
    if getattr(sys, "frozen", False) and python_executable is None:
        cmd = [sys.executable, "engine", "--home", str(home), "--host", bind_host, "--port", str(bind_port)]
    else:
        py_exe = python_executable or sys.executable
        cmd = [
            py_exe,
            "-m",
            "proxy.cli",
            "engine",
            "--home",
            str(home),
            "--host",
            bind_host,
            "--port",
            str(bind_port),
        ]
    if policy is not None and str(policy).strip():
        cmd.extend(["--policy", str(policy)])
    return cmd


def _probe_health(url: str, token: str, *, timeout: float = 1.5) -> dict[str, Any]:
    if not token:
        return {"reachable": False, "ok": False, "error": "missing_runtime_token"}
    try:
        data = ProxyClient(base_url=url, auth_token=token, timeout=timeout).health()
        ok = data.get("status") == "ok"
        return {
            "reachable": True,
            "ok": ok,
            "status": data.get("status"),
            "audit_integrity": data.get("audit_integrity"),
            "lockdown_engaged": bool(data.get("lockdown_engaged", False)),
            "registered_tools": int(data.get("registered_tools", 0)),
        }
    except Exception as exc:
        return {"reachable": False, "ok": False, "error": type(exc).__name__}


def get_engine_lifecycle_status(
    *,
    home_dir: Path | str | None = None,
    url_override: str | None = None,
    timeout: float = 1.5,
) -> dict[str, Any]:
    """Return honest engine lifecycle state without exposing credentials."""
    home = Path(home_dir).expanduser().resolve() if home_dir else default_home_dir()
    cfg_path = home / "config.env"
    if not cfg_path.is_file():
        return {
            "state": "not_installed",
            "home": str(home),
            "pid": None,
            "pid_alive": False,
            "engine_url": url_override,
            "health": None,
            "stale_state_detected": False,
            "pid_ownership_mismatch": False,
            "log_path": str(_log_path(home)),
        }

    cfg = parse_env_file(cfg_path)
    state_rec, corrupt_state = _read_state_detailed(home)
    rt_cfg = _read_runtime_config(home)
    host = (
        (state_rec or {}).get("host")
        or rt_cfg.get("host")
        or cfg.get("AGENTFIREWALL_HOST")
        or "127.0.0.1"
    )
    port = (
        _parse_port((state_rec or {}).get("port"))
        or _parse_port(rt_cfg.get("port"))
        or _parse_port(cfg.get("AGENTFIREWALL_PORT"))
        or 8080
    )
    engine_url = (url_override or f"http://{_format_url_host(host)}:{port}").rstrip("/")
    token = os.environ.get("AGENTFIREWALL_TOKEN", "").strip() or cfg.get("AGENTFIREWALL_TOKEN", "").strip()

    pid = int(state_rec["pid"]) if state_rec else None
    raw_alive = is_pid_alive(pid) if pid is not None else False
    mismatch = bool(state_rec is not None and raw_alive and not _pid_matches_state(pid, state_rec))
    alive = raw_alive and not mismatch
    stale = state_rec is not None and not alive
    health = _probe_health(engine_url, token, timeout=timeout)

    if health.get("reachable"):
        if health.get("ok") and not health.get("lockdown_engaged"):
            lifecycle_state = "healthy"
        else:
            lifecycle_state = "degraded"
    elif alive:
        lifecycle_state = "running"
    else:
        lifecycle_state = "stopped"

    return {
        "state": lifecycle_state,
        "home": str(home),
        "pid": pid if alive else None,
        "pid_alive": alive,
        "engine_url": engine_url,
        "health": health,
        "stale_state_detected": stale,
        "corrupted_state_detected": corrupt_state,
        "pid_ownership_mismatch": mismatch,
        "started_at": (state_rec or {}).get("started_at") if alive else None,
        "log_path": str(_log_path(home)),
    }


def _start_engine_locked(
    *,
    home: Path,
    cfg: dict[str, str],
    host: str | None = None,
    port: int | None = None,
    policy: str | Path | None = None,
    allow_public_bind: bool | None = None,
    wait_seconds: float = 8.0,
    python_executable: str | None = None,
    preserve_runtime_defaults: bool = False,
) -> dict[str, Any]:
    rt_cfg = _read_runtime_config(home) if preserve_runtime_defaults else {}
    raw_host = host or rt_cfg.get("host") or cfg.get("AGENTFIREWALL_HOST") or "127.0.0.1"
    bind_host = str(raw_host).strip()

    if port is not None:
        bind_port = _parse_port(port)
        if bind_port is None:
            return {
                "ok": False,
                "state": "stopped",
                "error": f"Invalid port '{port}': must be an integer in 1..65535.",
            }
    else:
        bind_port = (
            _parse_port(rt_cfg.get("port"))
            or _parse_port(cfg.get("AGENTFIREWALL_PORT"))
            or 8080
        )

    eff_policy: str | Path | None = policy if policy is not None else rt_cfg.get("policy")
    eff_allow_public = (
        bool(allow_public_bind)
        if allow_public_bind is not None
        else bool(rt_cfg.get("allow_public_bind", False))
    )

    if not _is_loopback_host(bind_host) and not eff_allow_public:
        return {
            "ok": False,
            "state": "stopped",
            "error": (
                f"Refusing to bind Security Engine to non-loopback host '{bind_host}' "
                "without explicit allow_public_bind=True."
            ),
        }

    existing, corrupt_state = _read_state_detailed(home)
    if corrupt_state:
        return {
            "ok": False,
            "state": "degraded",
            "corrupted_state_detected": True,
            "error": (
                f"Corrupted runtime state file '{_state_path(home)}'; verify no engine process "
                "is running and remove it before starting."
            ),
        }
    if existing and _pid_matches_state(int(existing["pid"]), existing):
        status = get_engine_lifecycle_status(home_dir=home)
        ex_host = str(existing.get("host") or "").strip()
        ex_port = _parse_port(existing.get("port"))
        if (host is not None and bind_host != ex_host) or (port is not None and bind_port != ex_port):
            return {
                "ok": False,
                "already_running": True,
                "error": (
                    f"Engine is already running at http://{ex_host}:{ex_port}; "
                    f"use `agentfirewall restart --host {bind_host} --port {bind_port}` to change bind address."
                ),
                **status,
            }
        return {
            "ok": status["state"] in ("healthy", "running"),
            "already_running": True,
            **status,
        }
    if existing:
        _remove_state(home)

    log_file = _log_path(home)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    _apply_restrictive_permissions(log_file.parent, is_dir=True)
    _reject_symlink(log_file)

    cmd = _build_engine_command(
        home=home,
        bind_host=bind_host,
        bind_port=bind_port,
        policy=eff_policy,
        python_executable=python_executable,
    )

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
        "cwd": str(home),
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
    else:
        popen_kwargs["start_new_session"] = True

    with open(log_file, "ab") as log_fh:
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT, **popen_kwargs)

    try:
        _apply_restrictive_permissions(log_file, is_dir=False)
        state_rec = {
            "pid": proc.pid,
            "process_create_time": _get_process_create_time(proc.pid),
            "host": bind_host,
            "port": bind_port,
            "home": str(home),
            "policy": str(eff_policy) if eff_policy else None,
            "allow_public_bind": eff_allow_public,
            "started_at": _utc_now_iso(),
            "log_path": str(log_file),
        }
        _write_state(home, state_rec)
        _write_runtime_config(
            home,
            host=bind_host,
            port=bind_port,
            policy=str(eff_policy) if eff_policy else None,
            allow_public_bind=eff_allow_public,
        )
    except Exception:
        _terminate_pid(proc.pid, timeout=3.0)
        _remove_state(home)
        raise

    engine_url = f"http://{_format_url_host(bind_host)}:{bind_port}"
    token = os.environ.get("AGENTFIREWALL_TOKEN", "").strip() or cfg.get("AGENTFIREWALL_TOKEN", "").strip()
    deadline = time.monotonic() + max(0.5, wait_seconds)
    last_health: dict[str, Any] = {"reachable": False, "ok": False}

    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _remove_state(home)
            return {
                "ok": False,
                "state": "stopped",
                "pid": None,
                "engine_url": engine_url,
                "returncode": proc.returncode,
                "log_path": str(log_file),
                "error": f"Engine exited early with code {proc.returncode}; inspect {log_file}.",
            }
        last_health = _probe_health(engine_url, token, timeout=1.0)
        if last_health.get("reachable"):
            break
        time.sleep(0.15)

    final_state = (
        "healthy"
        if last_health.get("ok") and not last_health.get("lockdown_engaged")
        else ("degraded" if last_health.get("reachable") else "running")
    )
    return {
        "ok": last_health.get("ok", False),
        "already_running": False,
        "state": final_state,
        "pid": proc.pid,
        "home": str(home),
        "engine_url": engine_url,
        "health": last_health,
        "log_path": str(log_file),
    }


def _stop_engine_locked(*, home: Path, timeout: float = 5.0) -> dict[str, Any]:
    state_rec, corrupt_state = _read_state_detailed(home)
    if corrupt_state:
        return {
            "ok": False,
            "state": "degraded",
            "was_running": False,
            "corrupted_state_detected": True,
            "pid": None,
            "home": str(home),
            "error": (
                f"Corrupted runtime state file '{_state_path(home)}'; verify no engine process "
                "is running and remove it manually before stopping/restarting."
            ),
        }
    if state_rec is None:
        return {
            "ok": True,
            "state": "stopped",
            "was_running": False,
            "pid": None,
            "home": str(home),
        }

    pid = int(state_rec["pid"])
    if not is_pid_alive(pid):
        _remove_state(home)
        return {
            "ok": True,
            "state": "stopped",
            "was_running": False,
            "stale_state_cleaned": True,
            "pid": pid,
            "home": str(home),
        }

    if not _pid_matches_state(pid, state_rec):
        # Refuse to terminate an unrelated process whose PID was reused or spoofed.
        _remove_state(home)
        return {
            "ok": False,
            "state": "stopped",
            "was_running": False,
            "pid_ownership_mismatch": True,
            "stale_state_cleaned": True,
            "pid": pid,
            "home": str(home),
            "error": (
                f"Refused to terminate PID {pid}: process creation timestamp does not match "
                "managed engine state (PID reuse or spoofing detected)."
            ),
        }

    stopped = _terminate_pid(pid, timeout=timeout)
    if stopped:
        _remove_state(home)
    return {
        "ok": stopped,
        "state": "stopped" if stopped else "running",
        "was_running": True,
        "pid": pid,
        "home": str(home),
        "error": None if stopped else f"Process {pid} did not terminate within {timeout}s.",
    }


def start_engine(
    *,
    home_dir: Path | str | None = None,
    host: str | None = None,
    port: int | None = None,
    policy: str | Path | None = None,
    allow_public_bind: bool = False,
    wait_seconds: float = 8.0,
    python_executable: str | None = None,
) -> dict[str, Any]:
    """Start the local Security Engine as a supervised background process."""
    home = Path(home_dir).expanduser().resolve() if home_dir else default_home_dir()
    cfg_path = home / "config.env"
    if not cfg_path.is_file():
        return {
            "ok": False,
            "state": "not_installed",
            "error": "config.env not found; run `agentfirewall init` first.",
        }
    cfg = parse_env_file(cfg_path)
    with _lifecycle_lock(home):
        return _start_engine_locked(
            home=home,
            cfg=cfg,
            host=host,
            port=port,
            policy=policy,
            allow_public_bind=True if allow_public_bind else None,
            wait_seconds=wait_seconds,
            python_executable=python_executable,
            preserve_runtime_defaults=True,
        )


def stop_engine(
    *,
    home_dir: Path | str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Gracefully stop the managed Security Engine process after verifying PID ownership."""
    home = Path(home_dir).expanduser().resolve() if home_dir else default_home_dir()
    with _lifecycle_lock(home):
        return _stop_engine_locked(home=home, timeout=timeout)


def restart_engine(
    *,
    home_dir: Path | str | None = None,
    host: str | None = None,
    port: int | None = None,
    policy: str | Path | None = None,
    allow_public_bind: bool = False,
    wait_seconds: float = 8.0,
) -> dict[str, Any]:
    """Atomically stop then start the managed Security Engine, preserving active/saved runtime config."""
    home = Path(home_dir).expanduser().resolve() if home_dir else default_home_dir()
    cfg_path = home / "config.env"
    if not cfg_path.is_file():
        return {
            "ok": False,
            "phase": "start",
            "state": "not_installed",
            "error": "config.env not found; run `agentfirewall init` first.",
        }
    cfg = parse_env_file(cfg_path)
    with _lifecycle_lock(home):
        prev_state, _corrupt = _read_state_detailed(home)
        rt_cfg = _read_runtime_config(home)
        eff_host = host or (prev_state or {}).get("host") or rt_cfg.get("host")
        eff_port = (
            port
            if port is not None
            else (_parse_port((prev_state or {}).get("port")) or _parse_port(rt_cfg.get("port")))
        )
        eff_policy = (
            policy
            if policy is not None
            else ((prev_state or {}).get("policy") if prev_state and prev_state.get("policy") else rt_cfg.get("policy"))
        )
        eff_allow_public: bool | None
        if allow_public_bind:
            eff_allow_public = True
        elif eff_host and _is_loopback_host(str(eff_host)):
            eff_allow_public = False
        elif prev_state and "allow_public_bind" in prev_state:
            eff_allow_public = bool(prev_state["allow_public_bind"])
        elif "allow_public_bind" in rt_cfg:
            eff_allow_public = bool(rt_cfg["allow_public_bind"])
        else:
            eff_allow_public = None

        stop_res = _stop_engine_locked(home=home)
        if not stop_res.get("ok"):
            return {
                "ok": False,
                "phase": "stop",
                **stop_res,
            }
        start_res = _start_engine_locked(
            home=home,
            cfg=cfg,
            host=str(eff_host) if eff_host else None,
            port=eff_port,
            policy=eff_policy,
            allow_public_bind=eff_allow_public,
            wait_seconds=wait_seconds,
            preserve_runtime_defaults=True,
        )
        return {
            "restarted": bool(start_res.get("ok")),
            **start_res,
        }
