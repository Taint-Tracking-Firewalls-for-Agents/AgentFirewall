"""Subprocess and container execution isolation with resource, FS, and network controls."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping
import uuid

from proxy.os_device_isolation import (
    DEVICE_ENV_VARS_TO_STRIP,
    apply_linux_landlock_device_policy,
    apply_linux_seccomp_anti_snoop_bpf,
    build_windows_privacy_job,
    close_windows_private_desktop,
    create_windows_private_desktop,
    infer_command_ro_paths,
    probe_linux_landlock_abi,
    probe_os_device_isolation,
    resume_windows_process,
)

_DOCKER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_DOCKER_UID_GID_RE = re.compile(r"^\d+:\d+$")
_DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")

_SAFE_PASSTHROUGH_KEYS = frozenset({
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "PYTHONIOENCODING",
})

_SENSITIVE_SUBSTRINGS = (
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "AUTH",
    "CREDENTIAL",
    "COOKIE",
    "PRIVATE",
)


@dataclass(frozen=True)
class ExecutionLimits:
    """Explicit execution-boundary constraints for wrapped tool subprocesses/containers."""

    max_wall_seconds: float = 15.0
    max_memory_mb: int = 256
    max_cpu_seconds: int = 10
    max_pids: int = 64
    network_mode: str = "none"
    allowed_cwd: str | None = None
    read_only_rootfs: bool = True
    run_as_uid_gid: str = "65534:65534"
    block_device_access: bool = True
    block_clipboard_write: bool = True
    isolate_desktop: bool = False
    require_device_isolation: bool = False


@dataclass(frozen=True)
class IsolatedRunResult:
    """Outcome of executing a subprocess under documented host isolation capabilities."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    enforced_controls: tuple[str, ...]
    unavailable_host_controls: tuple[str, ...]
    enforcement_level: str = "ENV_RESTRICTED"  # "OS_ENFORCED" | "PROXY_CONFIGURED" | "ENV_RESTRICTED" | "UNENFORCED"
    container_name: str | None = None
    backend: str = "host_subprocess"
    control_states: dict[str, str] | None = None  # control -> REQUESTED | APPLIED | VERIFIED | UNAVAILABLE | FAILED


def host_isolation_capabilities(dev_status: Any = None) -> dict[str, bool | int]:
    """Report honestly which OS-level isolation primitives are active on this host."""
    is_posix = os.name == "posix"
    is_windows = os.name == "nt"
    import shutil

    status = dev_status if dev_status is not None else probe_os_device_isolation()

    return {
        "env_secret_stripping": True,
        "device_env_stripping": True,
        "wall_clock_timeout": True,
        "cwd_confinement": True,
        "posix_rlimits": is_posix,
        "windows_job_object": is_windows,
        "windows_job_ui_restrictions": status.windows_job_ui_restrictions,
        "windows_private_desktop_available": status.windows_private_desktop_available,
        "windows_appcontainer_api_present": status.windows_appcontainer_api_present,
        "linux_landlock_abi": status.linux_landlock_abi,
        "linux_seccomp_bpf_supported": status.linux_seccomp_bpf_supported,
        "linux_no_new_privs_supported": status.linux_no_new_privs_supported,
        "docker_cli_available": shutil.which("docker") is not None,
        "linux_seccomp_or_namespaces": sys.platform.startswith("linux"),
        "docker_rootless_required_for_full_sandbox": not sys.platform.startswith("linux"),
    }


def _apply_windows_job_object(pid: int, limits: ExecutionLimits) -> tuple[bool, int | None]:
    """Attach a Windows Job Object enforcing KILL_ON_JOB_CLOSE, process count, and memory limits."""
    if os.name != "nt":
        return False, None
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    JobObjectExtendedLimitInformation = 9
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return False, None

    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
    )
    info.BasicLimitInformation.ActiveProcessLimit = max(1, int(limits.max_pids))
    info.ProcessMemoryLimit = max(32, int(limits.max_memory_mb)) * 1024 * 1024

    ok = kernel32.SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not ok:
        kernel32.CloseHandle(job)
        return False, None

    proc_handle = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
    if not proc_handle:
        kernel32.CloseHandle(job)
        return False, None

    try:
        assigned = bool(kernel32.AssignProcessToJobObject(job, proc_handle))
    finally:
        kernel32.CloseHandle(proc_handle)

    if not assigned:
        kernel32.CloseHandle(job)
        return False, None
    return True, int(job)


def _close_windows_handle(handle: int | None) -> None:
    if os.name == "nt" and handle:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(handle))


def _validate_cwd_confinement(cwd: str | None, allowed_root: str | None) -> str | None:
    if cwd is None and allowed_root is None:
        return None
    if allowed_root is None:
        return str(Path(cwd).resolve()) if cwd else None
    root_path = Path(allowed_root).resolve()
    target_path = Path(cwd).resolve() if cwd else root_path
    try:
        target_path.relative_to(root_path)
    except ValueError as exc:
        raise PermissionError(
            f"Filesystem confinement violation: cwd {target_path} escapes allowed root {root_path}"
        ) from exc
    return str(target_path)


def _posix_preexec(
    limits: ExecutionLimits,
    *,
    resolved_cwd: str | None = None,
    allowed_ro_paths: tuple[str, ...] = (),
):
    def _apply() -> None:
        import ctypes
        import resource  # POSIX-only

        mem_bytes = max(16, int(limits.max_memory_mb)) * 1024 * 1024
        cpu_s = max(1, int(limits.max_cpu_seconds))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        if hasattr(resource, "RLIMIT_CORE"):
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if hasattr(resource, "RLIMIT_NPROC"):
            pids = max(1, int(limits.max_pids))
            resource.setrlimit(resource.RLIMIT_NPROC, (pids, pids))
        if limits.block_device_access and sys.platform.startswith("linux"):
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            if libc.prctl(38, 1, 0, 0, 0) != 0 and limits.require_device_isolation:
                os._exit(126)  # PR_SET_NO_NEW_PRIVS failed under mandatory isolation
            if resolved_cwd is not None:
                ll_ok, _ll_abi, _ll_msg = apply_linux_landlock_device_policy(
                    allowed_rw_paths=(resolved_cwd,),
                    allowed_ro_paths=allowed_ro_paths,
                )
                if not ll_ok and limits.require_device_isolation:
                    os._exit(126)
            sc_ok, _sc_msg = apply_linux_seccomp_anti_snoop_bpf()
            if not sc_ok and limits.require_device_isolation:
                os._exit(126)

    return _apply


def run_isolated_subprocess(
    command: list[str],
    *,
    limits: ExecutionLimits | None = None,
    cwd: str | None = None,
    input_text: str | None = None,
    base_env: Mapping[str, str] | None = None,
    extra_safe_env: Mapping[str, str] | None = None,
    proxy_url: str | None = None,
    require_os_isolation: bool = False,
) -> IsolatedRunResult:
    """Execute a subprocess with stripped env, cwd confinement, timeout, and POSIX rlimits.

    When require_os_isolation=True, fails closed with PermissionError if the current host
    lacks OS-level namespace/seccomp/network isolation.
    """
    if not command:
        raise ValueError("command must not be empty")
    lim = limits or ExecutionLimits()
    if require_os_isolation and os.name != "posix":
        raise PermissionError(
            "Mandatory OS-level isolation unavailable on this host; use hardened Docker/container runtime."
        )
    if require_os_isolation and not sys.platform.startswith("linux"):
        raise PermissionError(
            "Mandatory Linux namespace/seccomp isolation unavailable on this host; refusing unrestricted execution."
        )
    if lim.require_device_isolation and not lim.block_device_access:
        raise PermissionError(
            "Mandatory device isolation requires block_device_access=True; refusing inconsistent configuration."
        )
    resolved_cwd = _validate_cwd_confinement(cwd, lim.allowed_cwd)
    if lim.require_device_isolation and sys.platform.startswith("linux"):
        if resolved_cwd is None:
            raise PermissionError(
                "Mandatory Linux Landlock device isolation requires an explicit confined cwd/allowed_cwd."
            )
        if probe_linux_landlock_abi() < 1:
            raise PermissionError(
                "Mandatory Linux Landlock device isolation unavailable on this kernel; refusing unrestricted execution."
            )
        import platform as _plat

        if _plat.machine().lower() not in ("x86_64", "amd64"):
            raise PermissionError(
                "Mandatory Linux seccomp-BPF anti-snoop filter unavailable on this CPU architecture."
            )
    merged_extra: dict[str, str] = dict(extra_safe_env or {})
    enforced = ["env_secret_stripping", "device_env_stripping", "wall_clock_timeout"]
    unavailable: list[str] = []
    states: dict[str, str] = {
        "env_secret_stripping": "APPLIED",
        "device_env_stripping": "APPLIED",
        "wall_clock_timeout": "APPLIED",
    }
    if proxy_url:
        cleaned_proxy = proxy_url.strip()
        merged_extra["HTTP_PROXY"] = cleaned_proxy
        merged_extra["HTTPS_PROXY"] = cleaned_proxy
        merged_extra["ALL_PROXY"] = cleaned_proxy
        merged_extra["NO_PROXY"] = "127.0.0.1,localhost"
        enforced.append("proxy_env_routing")
        states["proxy_env_routing"] = "APPLIED"
        unavailable.append("direct_socket_bypass_requires_os_network_namespace")
        states["os_network_namespace"] = "UNAVAILABLE"
    clean_env = build_isolated_subprocess_env(base_env, extra_safe=merged_extra or None)
    if lim.allowed_cwd is not None:
        enforced.append("cwd_confinement")
        states["cwd_confinement"] = "APPLIED"

    preexec_fn = None
    if os.name == "posix":
        exec_ro_paths = infer_command_ro_paths(command) if (lim.block_device_access and sys.platform.startswith("linux")) else ()
        preexec_fn = _posix_preexec(lim, resolved_cwd=resolved_cwd, allowed_ro_paths=exec_ro_paths)
        enforced.append("posix_rlimits")
        states["posix_rlimits"] = "APPLIED"
        if lim.block_device_access and sys.platform.startswith("linux"):
            import platform as _plat

            enforced.append("linux_no_new_privs")
            states["linux_no_new_privs"] = "REQUESTED"
            states["linux_rlimit_core_zero"] = "REQUESTED"
            if probe_linux_landlock_abi() >= 1 and resolved_cwd is not None:
                enforced.append("linux_landlock_device_policy")
                states["linux_landlock_device_policy"] = "REQUESTED"
            else:
                unavailable.append("linux_landlock_unavailable_or_no_cwd")
                states["linux_landlock_device_policy"] = "UNAVAILABLE"
            if _plat.machine().lower() in ("x86_64", "amd64"):
                enforced.append("linux_seccomp_anti_snoop_bpf")
                states["linux_seccomp_anti_snoop_bpf"] = "REQUESTED"
            else:
                unavailable.append("linux_seccomp_unsupported_arch")
                states["linux_seccomp_anti_snoop_bpf"] = "UNAVAILABLE"
        if not sys.platform.startswith("linux"):
            unavailable.append("linux_seccomp_or_namespaces_unavailable")
            states["linux_seccomp_or_namespaces"] = "UNAVAILABLE"
    else:
        unavailable.append("posix_rlimits_unavailable_on_windows")
        unavailable.append("network_namespace_requires_container_runtime")
        states["posix_rlimits"] = "UNAVAILABLE"
        states["os_network_namespace"] = "UNAVAILABLE"

    level = "PROXY_CONFIGURED" if proxy_url else "ENV_RESTRICTED"
    if sys.platform.startswith("linux") and lim.network_mode == "none":
        unavailable.append("host_subprocess_network_namespace_not_entered_use_docker")

    try:
        if os.name == "nt":
            CREATE_SUSPENDED = 0x00000004
            desk_handle: int | None = None
            desk_name: str | None = None
            if lim.isolate_desktop:
                desk_name, desk_handle, desk_err = create_windows_private_desktop()
                if desk_name is None:
                    unavailable.append(f"windows_private_desktop_unavailable_err_{desk_err}")
                    states["windows_private_desktop"] = "UNAVAILABLE"
                    if lim.require_device_isolation:
                        raise PermissionError(
                            f"Mandatory private Windows desktop isolation unavailable (Win32 error {desk_err})."
                        )
                else:
                    enforced.append("windows_private_desktop")
                    states["windows_private_desktop"] = "APPLIED"

            job_handle: int | None = None
            ui_verified = False
            job_ok = False
            try:
                job_handle, ui_verified, _applied_ui = build_windows_privacy_job(
                    max_memory_mb=lim.max_memory_mb,
                    max_pids=lim.max_pids,
                    block_clipboard_read=lim.block_device_access,
                    block_clipboard_write=lim.block_device_access and lim.block_clipboard_write,
                    isolate_handles_and_desktop=lim.block_device_access,
                )
                if job_handle is not None:
                    if lim.block_device_access and ui_verified:
                        enforced.append("windows_job_ui_restrictions")
                        states["windows_job_ui_restrictions"] = "VERIFIED"
                    elif lim.block_device_access:
                        unavailable.append("windows_job_ui_restrictions_failed")
                        states["windows_job_ui_restrictions"] = "FAILED"
                        if lim.require_device_isolation:
                            raise PermissionError(
                                "Mandatory Windows Job Object UI privacy restrictions failed kernel readback verification."
                            )

                startupinfo = None
                if desk_name is not None:
                    startupinfo = subprocess.STARTUPINFO()
                    startupinfo.lpDesktop = desk_name

                # Spawn suspended so Job Object + UI limits attach BEFORE first child instruction runs.
                proc_obj = subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE if input_text is not None else None,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    env=clean_env,
                    cwd=resolved_cwd,
                    creationflags=CREATE_SUSPENDED,
                    startupinfo=startupinfo,
                )
                if job_handle is not None:
                    import ctypes
                    from ctypes import wintypes

                    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                    _k32.OpenProcess.restype = wintypes.HANDLE
                    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
                    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
                    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
                    _k32.CloseHandle.restype = wintypes.BOOL
                    _ph = _k32.OpenProcess(0x0100 | 0x0001, False, int(proc_obj.pid))
                    if _ph:
                        try:
                            job_ok = bool(_k32.AssignProcessToJobObject(wintypes.HANDLE(job_handle), _ph))
                        finally:
                            _k32.CloseHandle(_ph)
                if job_ok:
                    enforced.append("windows_job_object")
                    enforced.append("windows_create_suspended_attach")
                    states["windows_job_object"] = "APPLIED"
                    states["windows_create_suspended_attach"] = "APPLIED"
                    unavailable = [u for u in unavailable if u != "posix_rlimits_unavailable_on_windows"]
                else:
                    unavailable.append("windows_job_object_assign_failed")
                    states["windows_job_object"] = "FAILED"
                    if lim.require_device_isolation:
                        proc_obj.kill()
                        proc_obj.communicate()
                        raise PermissionError(
                            "Mandatory Windows Job Object assignment failed; refusing unrestricted child execution."
                        )

                if not resume_windows_process(proc_obj.pid):
                    proc_obj.kill()
                    proc_obj.communicate()
                    raise RuntimeError("Failed to resume suspended isolated child process")

                try:
                    stdout, stderr = proc_obj.communicate(
                        input=input_text,
                        timeout=max(0.2, float(lim.max_wall_seconds)),
                    )
                    return IsolatedRunResult(
                        returncode=proc_obj.returncode,
                        stdout=stdout,
                        stderr=stderr,
                        timed_out=False,
                        enforced_controls=tuple(enforced),
                        unavailable_host_controls=tuple(unavailable),
                        enforcement_level=level,
                        backend="windows_job_object" if job_ok else "host_subprocess",
                        control_states=states,
                    )
                except subprocess.TimeoutExpired:
                    if job_handle:
                        import ctypes
                        from ctypes import wintypes

                        _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                        _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
                        _k32.TerminateJobObject.restype = wintypes.BOOL
                        _k32.TerminateJobObject(wintypes.HANDLE(job_handle), 1)
                    proc_obj.kill()
                    stdout, stderr = proc_obj.communicate()
                    states["wall_clock_timeout"] = "VERIFIED"
                    return IsolatedRunResult(
                        returncode=-1,
                        stdout=str(stdout or ""),
                        stderr="Execution exceeded max_wall_seconds limit",
                        timed_out=True,
                        enforced_controls=tuple(enforced),
                        unavailable_host_controls=tuple(unavailable),
                        enforcement_level=level,
                        backend="windows_job_object" if job_ok else "host_subprocess",
                        control_states=states,
                    )
            finally:
                _close_windows_handle(job_handle)
                close_windows_private_desktop(desk_handle)

        proc = subprocess.run(
            command,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=clean_env,
            cwd=resolved_cwd,
            timeout=max(0.2, float(lim.max_wall_seconds)),
            check=False,
            preexec_fn=preexec_fn,
        )
        return IsolatedRunResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            timed_out=False,
            enforced_controls=tuple(enforced),
            unavailable_host_controls=tuple(unavailable),
            enforcement_level=level,
            backend="posix_rlimits" if os.name == "posix" else "host_subprocess",
            control_states=states,
        )
    except subprocess.TimeoutExpired as exc:
        states["wall_clock_timeout"] = "VERIFIED"
        return IsolatedRunResult(
            returncode=-1,
            stdout=str(exc.stdout or ""),
            stderr="Execution exceeded max_wall_seconds limit",
            timed_out=True,
            enforced_controls=tuple(enforced),
            unavailable_host_controls=tuple(unavailable),
            enforcement_level=level,
            backend="posix_rlimits" if os.name == "posix" else "host_subprocess",
            control_states=states,
        )


def _cleanup_docker_container(
    container_name: str,
    *,
    docker_binary: str,
    clean_env: dict[str, str],
    timeout: float = 5.0,
) -> tuple[bool, str | None]:
    """Force-remove a single exact container created by the current invocation."""
    if not _DOCKER_NAME_RE.fullmatch(container_name):
        return False, "invalid_container_name"
    try:
        rm_proc = subprocess.run(
            [docker_binary, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=clean_env,
            timeout=timeout,
            check=False,
        )
        if rm_proc.returncode == 0:
            return True, None
        stderr_lower = (rm_proc.stderr or "").lower()
        if "no such container" in stderr_lower:
            return True, None
        return False, f"rm_exit_{rm_proc.returncode}"
    except Exception as exc:
        return False, f"rm_{type(exc).__name__}"


def run_docker_isolated(
    image: str,
    command: list[str],
    *,
    limits: ExecutionLimits | None = None,
    seccomp_profile: str | None = None,
    input_text: str | None = None,
    base_env: Mapping[str, str] | None = None,
    docker_binary: str = "docker",
    container_name: str | None = None,
    cleanup_on_exit: bool = True,
    require_digest_pin: bool = False,
) -> IsolatedRunResult:
    """Execute a workload inside a hardened Docker container with guaranteed exact-name cleanup."""
    lim = limits or ExecutionLimits()
    cid = container_name or f"af-sbx-{uuid.uuid4().hex[:16]}"
    args = build_docker_run_args(
        image,
        command,
        limits=lim,
        seccomp_profile=seccomp_profile,
        container_name=cid,
        require_digest_pin=require_digest_pin,
    )
    args[0] = docker_binary
    # Preserve non-secret Docker CLI endpoint selectors (CLI-only; never passed into the container).
    docker_cli_extra: dict[str, str] = {}
    src_env = os.environ if base_env is None else base_env
    for dk in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"):
        if dk in src_env and src_env[dk]:
            docker_cli_extra[dk] = str(src_env[dk])
    clean_env = build_isolated_subprocess_env(base_env, extra_safe=docker_cli_extra or None)
    enforced = [
        "container_init_reaping",
        "container_non_root_uid_gid",
        "container_cap_drop_all",
        "container_no_new_privileges",
        "container_memory_limit",
        "container_memory_swap_locked",
        "container_pids_limit",
        "container_no_video_audio_input_devices",
        "container_no_display_socket",
        "docker_cli_env_scrubbed",
        "wall_clock_timeout",
        "seccomp_profile" if seccomp_profile else "docker_default_seccomp",
    ]
    if lim.network_mode == "none":
        enforced.append("os_network_none_isolated")
    if lim.read_only_rootfs:
        enforced.append("read_only_rootfs")

    unavailable: list[str] = []
    states: dict[str, str] = {c: "REQUESTED" for c in enforced}
    timed_out = False
    returncode = -1
    stdout = ""
    stderr = ""
    needs_forced_cleanup = False
    daemon_failed = False

    try:
        proc = subprocess.run(
            args,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=clean_env,
            timeout=max(1.0, float(lim.max_wall_seconds)),
            check=False,
        )
        returncode = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
        if returncode in (125, 126, 127):
            # Docker daemon/runtime setup failures must never be reported as OS_ENFORCED.
            daemon_failed = True
            unavailable.append(f"docker_runtime_error_{returncode}")
            for c in enforced:
                states[c] = "FAILED"
        else:
            for c in enforced:
                states[c] = "APPLIED"
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        needs_forced_cleanup = True
        stdout = str(exc.stdout or "")
        stderr = "Container execution exceeded max_wall_seconds limit"
        for c in enforced:
            states[c] = "APPLIED"
        states["wall_clock_timeout"] = "VERIFIED"
    except FileNotFoundError:
        daemon_failed = True
        returncode = -1
        stderr = f"Docker binary not found: {docker_binary}"
        unavailable.append("docker_daemon_unavailable")
        for c in enforced:
            states[c] = "UNAVAILABLE"
    except Exception as exc:
        daemon_failed = True
        needs_forced_cleanup = True
        returncode = -1
        stderr = f"Container execution failed: {type(exc).__name__}"
        unavailable.append("container_execution_exception")
        for c in enforced:
            states[c] = "FAILED"
    finally:
        if needs_forced_cleanup and cleanup_on_exit:
            ok_rm, rm_err = _cleanup_docker_container(
                cid,
                docker_binary=docker_binary,
                clean_env=clean_env,
            )
            if ok_rm:
                enforced.append("container_timeout_cleanup_verified")
                states["container_timeout_cleanup_verified"] = "VERIFIED"
            else:
                unavailable.append(f"container_cleanup_failed:{rm_err or 'unknown'}")
                states["container_timeout_cleanup"] = "FAILED"

    if daemon_failed:
        eff_level = "UNENFORCED"
    elif lim.network_mode == "none":
        eff_level = "OS_ENFORCED"
    else:
        eff_level = "PROXY_CONFIGURED"

    return IsolatedRunResult(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        enforced_controls=tuple(enforced),
        unavailable_host_controls=tuple(unavailable),
        enforcement_level=eff_level,
        container_name=cid,
        backend="docker",
        control_states=states,
    )


def build_docker_run_args(
    image: str,
    command: list[str],
    *,
    limits: ExecutionLimits | None = None,
    seccomp_profile: str | None = None,
    container_name: str | None = None,
    require_digest_pin: bool = False,
) -> list[str]:
    """Generate hardened rootless container execution flags with option-injection validation."""
    if not image or not _DOCKER_IMAGE_RE.fullmatch(image):
        raise ValueError(f"Invalid or unsafe container image reference: {image!r}")
    if require_digest_pin and not _DOCKER_DIGEST_RE.search(image):
        raise ValueError(f"Image must be pinned to an immutable @sha256 digest: {image!r}")
    if not command or not all(isinstance(c, str) for c in command):
        raise ValueError("Container command must be a non-empty list of strings.")

    lim = limits or ExecutionLimits()
    if not _DOCKER_UID_GID_RE.fullmatch(lim.run_as_uid_gid) or lim.run_as_uid_gid == "0:0":
        raise ValueError(f"Refusing insecure or root UID:GID for sandbox container: {lim.run_as_uid_gid!r}")
    net = str(lim.network_mode or "").strip().lower()
    if not net or net.startswith("-") or net in ("host", "container") or net.startswith("container:"):
        raise ValueError(f"Refusing unsafe container network mode: {lim.network_mode!r}")
    if seccomp_profile is not None:
        sec_clean = str(seccomp_profile).strip()
        if not sec_clean or sec_clean.lower() == "unconfined" or sec_clean.startswith("-"):
            raise ValueError(f"Refusing unsafe seccomp profile: {seccomp_profile!r}")
    if container_name is not None and not _DOCKER_NAME_RE.fullmatch(container_name):
        raise ValueError(f"Invalid container name: {container_name!r}")

    mem_mb = max(32, int(lim.max_memory_mb))
    args = [
        "docker",
        "run",
        "--rm",
        "--init",
    ]
    if container_name:
        args.append(f"--name={container_name}")
    args.extend([
        f"--user={lim.run_as_uid_gid}",
        f"--network={net}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--memory={mem_mb}m",
        f"--memory-swap={mem_mb}m",
        f"--pids-limit={max(8, int(lim.max_pids))}",
        "--cpus=1.0",
    ])
    if lim.read_only_rootfs:
        args.extend([
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
        ])
    if seccomp_profile:
        args.append(f"--security-opt=seccomp={seccomp_profile}")
    args.append(image)
    args.extend(command)
    return args


def build_isolated_subprocess_env(
    base_env: Mapping[str, str] | None = None,
    *,
    extra_safe: Mapping[str, str] | None = None,
    strip_device_env: bool = True,
) -> dict[str, str]:
    """Build a minimal subprocess environment stripping ambient secrets and device IPC vars."""
    source = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}

    for key, val in source.items():
        upper = key.upper()
        if any(marker in upper for marker in _SENSITIVE_SUBSTRINGS):
            continue
        if strip_device_env and upper in DEVICE_ENV_VARS_TO_STRIP:
            continue
        if upper in _SAFE_PASSTHROUGH_KEYS:
            clean[key] = str(val)

    if extra_safe:
        for key, val in extra_safe.items():
            upper = key.upper()
            if any(marker in upper for marker in _SENSITIVE_SUBSTRINGS):
                raise ValueError(f"Refusing to place sensitive env key into isolated child: {key}")
            if strip_device_env and upper in DEVICE_ENV_VARS_TO_STRIP:
                raise ValueError(f"Refusing to expose device/display IPC env key into isolated child: {key}")
            clean[key] = str(val)

    return clean
