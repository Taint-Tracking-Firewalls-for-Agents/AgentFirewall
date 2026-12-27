"""OS-level device privacy isolation primitives for Windows 10/11 x64 and Linux/WSL2.

Implements unprivileged, zero-persistence, child-inherited OS boundaries using only the
Python standard library (no kernel driver, no administrator elevation, no OS-wide hooks,
no system privacy setting changes):

Windows 10/11 x64:
- Job Object UI Restrictions (`JobObjectBasicUIRestrictions`, class 4):
  * JOB_OBJECT_UILIMIT_HANDLES (0x01) — isolates USER handles from external processes.
  * JOB_OBJECT_UILIMIT_READCLIPBOARD (0x02) — kernel denies clipboard reads (ERROR_ACCESS_DENIED).
  * JOB_OBJECT_UILIMIT_WRITECLIPBOARD (0x04) — kernel denies clipboard writes (when enabled).
  * JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS (0x08) — blocks altering system UI parameters.
  * JOB_OBJECT_UILIMIT_DISPLAYSETTINGS (0x10) — blocks altering display settings.
  * JOB_OBJECT_UILIMIT_GLOBALATOMS (0x20) — isolates global atom table.
  * JOB_OBJECT_UILIMIT_DESKTOP (0x40) — blocks CreateDesktop / SwitchDesktop.
  * JOB_OBJECT_UILIMIT_EXITWINDOWS (0x80) — blocks logoff / shutdown.
  Verified via `QueryInformationJobObject` readback immediately after assignment.
  Inherited by ALL child and grandchild processes; breakaway flags intentionally omitted.
- Race-free process startup: `CREATE_SUSPENDED` -> assign Job Object -> `NtResumeProcess`.
- Optional private non-interactive desktop (`CreateDesktopW`) when permitted by host session.

Linux / Ubuntu 24.04 / WSL2:
- Device/display/audio/IPC env stripping (DISPLAY, WAYLAND_DISPLAY, XAUTHORITY,
  PULSE_SERVER, PIPEWIRE_REMOTE, DBUS_SESSION_BUS_ADDRESS, XDG_RUNTIME_DIR, etc.).
- `PR_SET_NO_NEW_PRIVS` + `RLIMIT_CORE=0` (prevents escalation & core-dump secret leaks).
- Unprivileged Landlock LSM (ABI v1+ via syscalls 444/445/446) allowlisting safe system
  and workspace paths while omitting `/dev/video*`, `/dev/snd/*`, `/dev/input/*`,
  `/dev/dri/*`, `/run/user/*`, `/tmp/.X11-unix`, and user credential directories.
- Unprivileged classic seccomp-BPF (x86_64) blocking `ptrace`, `process_vm_readv`, and
  `process_vm_writev` with EPERM to prevent cross-process snooping/hook injection.

Every primitive reports its honest state (VERIFIED | APPLIED | UNAVAILABLE | FAILED).
When an operation requires admin elevation, a kernel driver, a privileged service, or
system privacy changes, this module reports the exact boundary honestly instead of
claiming OS-level enforcement it does not have.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import platform
import secrets
import shutil
import struct
import sys
from typing import Any

# Windows Job Object UI restriction flags (winnt.h)
JOB_OBJECT_UILIMIT_HANDLES = 0x00000001
JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020
JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080

ALL_JOB_UI_LIMITS = (
    JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
)

JOB_OBJECT_INFO_BASIC_UI_RESTRICTIONS = 4
JOB_OBJECT_INFO_EXTENDED_LIMIT = 9

# Environment variables that expose display, audio, input, or desktop session IPC on Linux/WSL2.
DEVICE_ENV_VARS_TO_STRIP: frozenset[str] = frozenset({
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "PULSE_SERVER",
    "PULSE_COOKIE",
    "PIPEWIRE_REMOTE",
    "PIPEWIRE_LATENCY",
    "ALSA_CONFIG_PATH",
    "VDPAU_DRIVER",
    "LIBVA_DRIVER_NAME",
    "MIR_SOCKET",
    "WSLG_RUNTIME_DIR",
})

# Linux syscall constants (x86_64)
_SYS_LANDLOCK_CREATE_RULESET_X86_64 = 444
_SYS_LANDLOCK_ADD_RULE_X86_64 = 445
_SYS_LANDLOCK_RESTRICT_SELF_X86_64 = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1

# Landlock FS access rights (ABI v1)
_LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
_LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
_LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
_LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
_LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
_LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
_LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
_LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
_LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
_LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
_LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
_LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
_LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
_LANDLOCK_ACCESS_FS_REFER = 1 << 13  # ABI v2
_LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14  # ABI v3

_LANDLOCK_RO_EXEC_RIGHTS = (
    _LANDLOCK_ACCESS_FS_EXECUTE
    | _LANDLOCK_ACCESS_FS_READ_FILE
    | _LANDLOCK_ACCESS_FS_READ_DIR
)
_LANDLOCK_RW_RIGHTS_V1 = (
    _LANDLOCK_ACCESS_FS_EXECUTE
    | _LANDLOCK_ACCESS_FS_WRITE_FILE
    | _LANDLOCK_ACCESS_FS_READ_FILE
    | _LANDLOCK_ACCESS_FS_READ_DIR
    | _LANDLOCK_ACCESS_FS_REMOVE_DIR
    | _LANDLOCK_ACCESS_FS_REMOVE_FILE
    | _LANDLOCK_ACCESS_FS_MAKE_DIR
    | _LANDLOCK_ACCESS_FS_MAKE_REG
    | _LANDLOCK_ACCESS_FS_MAKE_SYM
)

# Linux prctl & seccomp constants
_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_AUDIT_ARCH_X86_64 = 0xC000003E
_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO_EPERM = 0x00050001  # SECCOMP_RET_ERRNO | EPERM(1)
_X32_SYSCALL_BIT = 0x40000000
_SECCOMP_DENIED_SYSCALLS_X86_64 = (
    101,  # ptrace
    310,  # process_vm_readv
    311,  # process_vm_writev
)

# Minimal non-switching desktop rights: READOBJECTS(0x01) | CREATEWINDOW(0x02) |
# CREATEMENU(0x04) | ENUMERATE(0x40) | WRITEOBJECTS(0x80).
# Excludes SWITCHDESKTOP(0x100), HOOKCONTROL(0x08), JOURNALRECORD(0x10), JOURNALPLAYBACK(0x20).
_MINIMAL_PRIVATE_DESKTOP_ACCESS = 0x00C7

# Honest device privacy enforcement matrix covering OS-level vs proxy vs outside-boundary.
OS_DEVICE_ENFORCEMENT_MATRIX: tuple[dict[str, str], ...] = (
    {
        "capability": "clipboard_reads",
        "default_policy": "BLOCK",
        "windows_label": "PREVENTED",
        "linux_wsl2_label": "BLOCKED_PRE_EXECUTION",
        "windows_mechanism": "JobObjectBasicUIRestrictions (JOB_OBJECT_UILIMIT_READCLIPBOARD) verified via QueryInformationJobObject; inherited by all child/grandchild processes.",
        "linux_wsl2_mechanism": "Stripped DISPLAY/WAYLAND_DISPLAY/XAUTHORITY/XDG_RUNTIME_DIR + DevicePrivacyGuard pre-execution block; Landlock omits /run/user and /tmp/.X11-unix.",
        "limitation": "Unproxied apps outside AgentFirewall Job/sandbox are OUTSIDE_BOUNDARY; on Linux without Landlock, direct X11 socket access requires manual owner container isolation.",
    },
    {
        "capability": "clipboard_writes",
        "default_policy": "BLOCK (in isolated subprocesses)",
        "windows_label": "PREVENTED",
        "linux_wsl2_label": "BEST_EFFORT",
        "windows_mechanism": "JobObjectBasicUIRestrictions (JOB_OBJECT_UILIMIT_WRITECLIPBOARD) inherited by child/grandchild processes.",
        "linux_wsl2_mechanism": "Stripped display/clipboard IPC env vars; Landlock omits display sockets when ABI >= 1.",
        "limitation": "Applies to wrapped subprocesses/MCP transports, not unproxied native apps.",
    },
    {
        "capability": "screenshots_and_screen_capture",
        "default_policy": "ASK",
        "windows_label": "BLOCKED_PRE_EXECUTION",
        "linux_wsl2_label": "BLOCKED_PRE_EXECUTION",
        "windows_mechanism": "DevicePrivacyGuard (incl. CommandLine, raw_input, -EncodedCommand) + optional private desktop (CreateDesktopW) when host permits. Note: Job UI limits alone do NOT block GetDC(0).",
        "linux_wsl2_mechanism": "DevicePrivacyGuard + stripped DISPLAY/WAYLAND_DISPLAY/XAUTHORITY + Landlock omits /dev/dri and /run/user; Docker omits display sockets.",
        "limitation": "Blocking unproxied native BitBlt/DXGI/PrintWindow on Windows requires CreateDesktopW (non-interactive desktop), AppContainer, or privileged OS controls (owner approval required).",
    },
    {
        "capability": "background_continuous_screen_recording",
        "default_policy": "ASK",
        "windows_label": "BLOCKED_PRE_EXECUTION",
        "linux_wsl2_label": "BLOCKED_PRE_EXECUTION",
        "windows_mechanism": "DevicePrivacyGuard blocks ffmpeg gdigrab/ddagrab/dshow, wf-recorder, screenrecord, schtasks/crontab capture commands unless scoped grant exists; Job Object KILL_ON_JOB_CLOSE terminates orphaned recorders.",
        "linux_wsl2_mechanism": "DevicePrivacyGuard + stripped display/audio env + Landlock omits /dev/dri, /dev/snd, /run/user + Docker omits --device.",
        "limitation": "Unproxied native recording binaries are OUTSIDE_BOUNDARY without OS privacy settings or container isolation.",
    },
    {
        "capability": "camera_and_microphone_access",
        "default_policy": "ASK",
        "windows_label": "BLOCKED_PRE_EXECUTION",
        "linux_wsl2_label": "BLOCKED_PRE_EXECUTION",
        "windows_mechanism": "DevicePrivacyGuard intercepts recognized camera/mic tools and commands; unproxied hardware access relies on Windows Privacy Settings.",
        "linux_wsl2_mechanism": "Stripped PULSE_SERVER/PIPEWIRE_REMOTE/ALSA_CONFIG_PATH + Landlock omits /dev/video* and /dev/snd/* when ABI >= 1 + Docker omits --device.",
        "limitation": "Kernel hardware permissions (Windows Camera/Mic Privacy Settings, PipeWire/Pulse) remain final boundary for unproxied binaries.",
    },
    {
        "capability": "keylogging_and_input_monitoring",
        "default_policy": "BLOCK",
        "windows_label": "BLOCKED_PRE_EXECUTION",
        "linux_wsl2_label": "BLOCKED_PRE_EXECUTION",
        "windows_mechanism": "DevicePrivacyGuard deterministically blocks SetWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, GetAsyncKeyState, GetKeyboardState, RegisterHotKey, pynput; Job UI limits block desktop switching & cross-process USER handles.",
        "linux_wsl2_mechanism": "DevicePrivacyGuard + Landlock omits /dev/input/* and display sockets + seccomp-BPF blocks ptrace/process_vm_readv/process_vm_writev.",
        "limitation": "Global OS-wide input hooks from unproxied native processes cannot be blocked without a kernel filter/privileged service (owner approval required).",
    },
    {
        "capability": "cross_process_memory_and_hook_injection",
        "default_policy": "BLOCK",
        "windows_label": "BEST_EFFORT",
        "linux_wsl2_label": "PREVENTED",
        "windows_mechanism": "JobObjectBasicUIRestrictions (UILIMIT_HANDLES, UILIMIT_GLOBALATOMS, UILIMIT_DESKTOP) + KILL_ON_JOB_CLOSE + ACTIVE_PROCESS/MEMORY limits + CREATE_SUSPENDED race-free attach.",
        "linux_wsl2_mechanism": "PR_SET_NO_NEW_PRIVS + RLIMIT_CORE=0 + seccomp-BPF (x86_64) returning EPERM on ptrace, process_vm_readv, process_vm_writev.",
        "limitation": "Windows unprivileged processes retain same-user OpenProcess rights unless AppContainer/restricted token is granted.",
    },
    {
        "capability": "credential_access_and_exfiltration",
        "default_policy": "BLOCK",
        "windows_label": "BLOCKED_PRE_EXECUTION",
        "linux_wsl2_label": "BLOCKED_PRE_EXECUTION",
        "windows_mechanism": "Sensitive-path blocks (.env, config.env, *.pem, .ssh, .aws, audit/grant DBs), env secret stripping, taint-tracking outbound blocks, SSRF peer-IP guard, audit secret redaction.",
        "linux_wsl2_mechanism": "Same policy/taint/env protections + Landlock omits ~/.ssh, ~/.aws, ~/.gnupg when ABI >= 1 + Docker network=none.",
        "limitation": "Encrypted egress from an unproxied arbitrary binary outside AgentFirewall is OUTSIDE_BOUNDARY.",
    },
    {
        "capability": "unproxied_native_os_applications",
        "default_policy": "Outside AgentFirewall boundary",
        "windows_label": "OUTSIDE_BOUNDARY",
        "linux_wsl2_label": "OUTSIDE_BOUNDARY",
        "windows_mechanism": "No kernel driver, privileged service, or system-wide hook is installed.",
        "linux_wsl2_mechanism": "No root daemon, eBPF/LSM kernel module, or system-wide hook is installed.",
        "limitation": "Requires explicit owner approval to introduce elevated OS-level components.",
    },
)


@dataclass(frozen=True)
class DeviceIsolationStatus:
    """Honest runtime probe of unprivileged OS-level device privacy primitives."""

    platform: str
    windows_job_ui_restrictions: bool
    windows_private_desktop_available: bool
    windows_appcontainer_api_present: bool
    linux_landlock_abi: int
    linux_seccomp_bpf_supported: bool
    linux_no_new_privs_supported: bool
    docker_cli_available: bool
    owner_approval_required_for: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "windows_job_ui_restrictions": self.windows_job_ui_restrictions,
            "windows_private_desktop_available": self.windows_private_desktop_available,
            "windows_appcontainer_api_present": self.windows_appcontainer_api_present,
            "linux_landlock_abi": self.linux_landlock_abi,
            "linux_seccomp_bpf_supported": self.linux_seccomp_bpf_supported,
            "linux_no_new_privs_supported": self.linux_no_new_privs_supported,
            "docker_cli_available": self.docker_cli_available,
            "owner_approval_required_for": list(self.owner_approval_required_for),
            "enforcement_matrix": list(OS_DEVICE_ENFORCEMENT_MATRIX),
        }


def compute_windows_ui_limit_flags(
    *,
    block_clipboard_read: bool = True,
    block_clipboard_write: bool = True,
    isolate_handles_and_desktop: bool = True,
) -> int:
    """Compute exact JOBOBJECT_BASIC_UI_RESTRICTIONS bitmask."""
    flags = 0
    if block_clipboard_read:
        flags |= JOB_OBJECT_UILIMIT_READCLIPBOARD
    if block_clipboard_write:
        flags |= JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    if isolate_handles_and_desktop:
        flags |= (
            JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
        )
    return flags


def apply_and_verify_windows_ui_restrictions(
    job_handle: int,
    *,
    flags: int = ALL_JOB_UI_LIMITS,
) -> tuple[bool, int, int]:
    """Apply JobObjectBasicUIRestrictions and verify exact bitmask via QueryInformationJobObject.

    Returns (verified_ok, applied_flags, win32_last_error).
    """
    if os.name != "nt" or not job_handle:
        return False, 0, -1
    from ctypes import wintypes

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryInformationJobObject.restype = wintypes.BOOL

    req = JOBOBJECT_BASIC_UI_RESTRICTIONS(int(flags))
    ctypes.set_last_error(0)
    ok_set = bool(
        k32.SetInformationJobObject(
            wintypes.HANDLE(job_handle),
            JOB_OBJECT_INFO_BASIC_UI_RESTRICTIONS,
            ctypes.byref(req),
            ctypes.sizeof(req),
        )
    )
    if not ok_set:
        return False, 0, int(ctypes.get_last_error())

    actual = JOBOBJECT_BASIC_UI_RESTRICTIONS(0)
    ret_len = wintypes.DWORD(0)
    ctypes.set_last_error(0)
    ok_q = bool(
        k32.QueryInformationJobObject(
            wintypes.HANDLE(job_handle),
            JOB_OBJECT_INFO_BASIC_UI_RESTRICTIONS,
            ctypes.byref(actual),
            ctypes.sizeof(actual),
            ctypes.byref(ret_len),
        )
    )
    if not ok_q:
        return False, 0, int(ctypes.get_last_error())
    actual_flags = int(actual.UIRestrictionsClass)
    return (actual_flags & int(flags)) == int(flags), actual_flags, 0


def query_windows_job_ui_restrictions(job_handle: int) -> int | None:
    """Read back JOBOBJECT_BASIC_UI_RESTRICTIONS flags from a live Windows Job Object."""
    if os.name != "nt" or not job_handle:
        return None
    from ctypes import wintypes

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryInformationJobObject.restype = wintypes.BOOL
    actual = JOBOBJECT_BASIC_UI_RESTRICTIONS(0)
    ret_len = wintypes.DWORD(0)
    if not k32.QueryInformationJobObject(
        wintypes.HANDLE(job_handle),
        JOB_OBJECT_INFO_BASIC_UI_RESTRICTIONS,
        ctypes.byref(actual),
        ctypes.sizeof(actual),
        ctypes.byref(ret_len),
    ):
        return None
    return int(actual.UIRestrictionsClass)


def resume_windows_process(pid: int) -> bool:
    """Resume a process spawned with CREATE_SUSPENDED using ntdll.NtResumeProcess."""
    if os.name != "nt":
        return False
    from ctypes import wintypes

    PROCESS_SUSPEND_RESUME = 0x0800
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    ntdll.NtResumeProcess.restype = ctypes.c_long

    ph = k32.OpenProcess(PROCESS_SUSPEND_RESUME, False, int(pid))
    if not ph:
        return False
    try:
        return int(ntdll.NtResumeProcess(ph)) == 0
    finally:
        k32.CloseHandle(ph)


def probe_windows_private_desktop() -> bool:
    """Test whether the current Windows session permits creating a private isolated desktop."""
    if os.name != "nt":
        return False
    from ctypes import wintypes

    u32 = ctypes.WinDLL("user32", use_last_error=True)
    u32.CreateDesktopW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    u32.CreateDesktopW.restype = wintypes.HANDLE
    u32.CloseDesktop.argtypes = [wintypes.HANDLE]
    u32.CloseDesktop.restype = wintypes.BOOL

    name = f"afw_probe_{secrets.token_hex(6)}"
    hdesk = u32.CreateDesktopW(name, None, None, 0, _MINIMAL_PRIVATE_DESKTOP_ACCESS, None)
    if not hdesk:
        return False
    u32.CloseDesktop(hdesk)
    return True


def create_windows_private_desktop() -> tuple[str | None, int | None, int]:
    """Create a temporary private non-interactive Windows desktop (returns name, handle, err)."""
    if os.name != "nt":
        return None, None, -1
    from ctypes import wintypes

    u32 = ctypes.WinDLL("user32", use_last_error=True)
    u32.CreateDesktopW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    u32.CreateDesktopW.restype = wintypes.HANDLE

    name = f"afw_iso_{secrets.token_hex(8)}"
    ctypes.set_last_error(0)
    hdesk = u32.CreateDesktopW(name, None, None, 0, _MINIMAL_PRIVATE_DESKTOP_ACCESS, None)
    if not hdesk:
        return None, None, int(ctypes.get_last_error())
    return name, int(hdesk), 0


def close_windows_private_desktop(handle: int | None) -> None:
    if os.name == "nt" and handle:
        from ctypes import wintypes

        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.CloseDesktop.argtypes = [wintypes.HANDLE]
        u32.CloseDesktop.restype = wintypes.BOOL
        u32.CloseDesktop(wintypes.HANDLE(handle))


def infer_command_ro_paths(command: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Infer minimal read-only runtime directory(ies) needed to execute a binary/venv interpreter.

    For example, if `command[0]` is `~/.venvs/foo/bin/python`, returns the venv root
    `~/.venvs/foo` so Python can read `pyvenv.cfg` and `lib/python*/site-packages` under Landlock
    without granting access to `~`, `~/.ssh`, `~/.aws`, `~/.gnupg`, or device nodes.
    """
    if not command:
        return ()
    raw = str(command[0] or "").strip()
    if not raw:
        return ()
    resolved = Path(raw)
    if not resolved.is_absolute():
        found = shutil.which(raw)
        if not found:
            return ()
        resolved = Path(found)
    try:
        real_exe = resolved.resolve(strict=False)
    except OSError:
        return ()
    out: list[str] = []
    # Check both unresolved venv path (symlinks like bin/python -> /usr/bin/python3)
    # and resolved executable parent.
    for cand in (resolved, real_exe):
        parent = cand.parent
        parent_str = str(parent)
        if parent.name == "bin" and not parent_str.startswith(("/usr/", "/bin", "/sbin", "/lib")):
            prefix = parent.parent
            if (prefix / "pyvenv.cfg").is_file():
                venv_root = str(prefix)
                if venv_root not in out:
                    out.append(venv_root)
            else:
                # Non-venv prefixed runtimes (e.g. GitHub Actions hostedtoolcache, pyenv, conda)
                # load shared libs and stdlib from sibling <prefix>/lib (or lib64) via RPATH/RUNPATH.
                for lib_name in ("lib", "lib64"):
                    lib_dir = prefix / lib_name
                    if lib_dir.is_dir():
                        lib_str = str(lib_dir)
                        if lib_str not in out:
                            out.append(lib_str)
    parent_str = str(real_exe.parent)
    if parent_str not in out and not parent_str.startswith(("/usr/", "/bin", "/sbin", "/lib")):
        out.append(parent_str)
    return tuple(out)


def probe_linux_landlock_abi() -> int:
    """Return supported Linux Landlock ABI version (0 if unavailable or non-Linux)."""
    if not sys.platform.startswith("linux"):
        return 0
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return 0
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        abi = int(libc.syscall(_SYS_LANDLOCK_CREATE_RULESET_X86_64, None, 0, _LANDLOCK_CREATE_RULESET_VERSION))
        return abi if abi > 0 else 0
    except Exception:
        return 0


def apply_linux_landlock_device_policy(
    *,
    allowed_rw_paths: tuple[str, ...] = (),
    allowed_ro_paths: tuple[str, ...] = (),
) -> tuple[bool, int, str]:
    """Apply unprivileged Linux Landlock ruleset omitting capture/audio/input/display devices.

    Explicitly omits `/dev/video*`, `/dev/snd/*`, `/dev/input/*`, `/dev/dri/*`,
    `/run/user/*`, `/tmp/.X11-unix`, and user credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`).
    NOTE: Must only be called in the child process (e.g. `preexec_fn`) because Landlock is
    irreversible for the calling thread/process and inherited by all descendants.
    """
    abi = probe_linux_landlock_abi()
    if abi < 1:
        return False, 0, "landlock_unavailable"
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        handled = _LANDLOCK_RW_RIGHTS_V1
        if abi >= 2:
            handled |= _LANDLOCK_ACCESS_FS_REFER
        if abi >= 3:
            handled |= _LANDLOCK_ACCESS_FS_TRUNCATE

        class _RulesetAttr(ctypes.Structure):
            _fields_ = [("handled_access_fs", ctypes.c_uint64)]

        class _PathBeneathAttr(ctypes.Structure):
            _pack_ = 1
            _fields_ = [
                ("allowed_access", ctypes.c_uint64),
                ("parent_fd", ctypes.c_int32),
            ]

        attr = _RulesetAttr(handled)
        ruleset_fd = int(libc.syscall(_SYS_LANDLOCK_CREATE_RULESET_X86_64, ctypes.byref(attr), ctypes.sizeof(attr), 0))
        if ruleset_fd < 0:
            return False, abi, f"landlock_create_failed_{ctypes.get_errno()}"

        try:
            default_ro = (
                "/usr",
                "/lib",
                "/lib64",
                "/bin",
                "/sbin",
                "/etc",
                "/proc/self",
            )
            default_rw_files = (
                "/dev/null",
                "/dev/zero",
                "/dev/urandom",
                "/dev/random",
                "/dev/tty",
            )
            rw_rights = handled
            ro_rights = _LANDLOCK_RO_EXEC_RIGHTS

            def _is_unsafe_landlock_path(norm: str) -> bool:
                """Reject sensitive device/socket/credential paths AND broad ancestors containing them."""
                home_resolved = os.path.realpath(str(Path.home()))
                blocked_exact_ancestors = {"/", "/dev", "/run", "/tmp", home_resolved}
                if norm in blocked_exact_ancestors:
                    return True
                sensitive_roots = (
                    "/dev/video",
                    "/dev/snd",
                    "/dev/input",
                    "/dev/dri",
                    "/run/user",
                    "/tmp/.X11-unix",
                    os.path.join(home_resolved, ".ssh"),
                    os.path.join(home_resolved, ".aws"),
                    os.path.join(home_resolved, ".gnupg"),
                    os.path.join(home_resolved, ".agentfirewall"),
                )
                norm_p = Path(norm)
                for sroot in sensitive_roots:
                    if norm.startswith(sroot):
                        return True
                    try:
                        s_p = Path(sroot)
                        if s_p.is_relative_to(norm_p) or norm_p.is_relative_to(s_p):
                            return True
                    except ValueError:
                        continue
                return False

            def _add_path(p: str, rights: int, *, allow_system_ro: bool = False) -> None:
                if not p or not os.path.exists(p):
                    return
                norm = os.path.realpath(p)
                if not allow_system_ro and _is_unsafe_landlock_path(norm):
                    return
                if norm.startswith(("/dev/video", "/dev/snd", "/dev/input", "/dev/dri", "/run/user", "/tmp/.X11-unix")):
                    return
                flags = os.O_PATH | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(norm, flags)
                try:
                    pb = _PathBeneathAttr(rights if os.path.isdir(norm) else (rights & (_LANDLOCK_ACCESS_FS_READ_FILE | _LANDLOCK_ACCESS_FS_WRITE_FILE | _LANDLOCK_ACCESS_FS_EXECUTE | _LANDLOCK_ACCESS_FS_TRUNCATE)), fd)
                    rc_add = int(libc.syscall(_SYS_LANDLOCK_ADD_RULE_X86_64, ruleset_fd, _LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(pb), 0))
                    if rc_add != 0:
                        raise OSError(ctypes.get_errno(), f"landlock_add_rule failed for {norm}")
                finally:
                    os.close(fd)

            for p in default_ro:
                _add_path(p, ro_rights, allow_system_ro=True)
            for p in allowed_ro_paths:
                _add_path(p, ro_rights)
            for p in default_rw_files:
                _add_path(p, _LANDLOCK_ACCESS_FS_READ_FILE | _LANDLOCK_ACCESS_FS_WRITE_FILE, allow_system_ro=True)
            for p in allowed_rw_paths:
                _add_path(p, rw_rights)

            if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                return False, abi, "prctl_no_new_privs_failed"
            rc = int(libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF_X86_64, ruleset_fd, 0))
            if rc != 0:
                return False, abi, f"landlock_restrict_failed_{ctypes.get_errno()}"
            return True, abi, "applied"
        finally:
            os.close(ruleset_fd)
    except Exception as exc:
        return False, abi, f"landlock_error_{type(exc).__name__}"


def apply_linux_seccomp_anti_snoop_bpf() -> tuple[bool, str]:
    """Install unprivileged x86_64 seccomp-BPF filter blocking ptrace & process_vm_{read,write}v."""
    if not sys.platform.startswith("linux"):
        return False, "not_linux"
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return False, "unsupported_arch"
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        # struct sock_filter { __u16 code; __u8 jt; __u8 jf; __u32 k; }
        def _stmt(code: int, k: int) -> bytes:
            return struct.pack("HBBI", code, 0, 0, k)

        def _jump(code: int, k: int, jt: int, jf: int) -> bytes:
            return struct.pack("HBBI", code, jt, jf, k)

        # BPF_LD|BPF_W|BPF_ABS=0x20, BPF_JMP|BPF_JEQ|BPF_K=0x15, BPF_JMP|BPF_JGE|BPF_K=0x35, BPF_RET|BPF_K=0x06
        # Layout for n_deny = 3:
        #   0: LD arch
        #   1: JEQ _AUDIT_ARCH_X86_64 -> jt=1 (to 3), jf=0 (to 2)
        #   2: RET SECCOMP_RET_KILL_PROCESS   (blocks IA-32 compat / foreign arch bypass!)
        #   3: LD nr
        #   4: JGE _X32_SYSCALL_BIT -> jt=(n_deny + 1) (to EPERM), jf=0 (to 5)
        #   5..5+n_deny-1: JEQ denied_nr -> jt=(n_deny - i) (to EPERM), jf=0
        #   5+n_deny: RET ALLOW
        #   6+n_deny: RET EPERM
        n_deny = len(_SECCOMP_DENIED_SYSCALLS_X86_64)
        insns: list[bytes] = [
            _stmt(0x20, 4),  # 0: arch
            _jump(0x15, _AUDIT_ARCH_X86_64, 1, 0),  # 1: x86_64?
            _stmt(0x06, _SECCOMP_RET_KILL_PROCESS),  # 2: kill foreign/compat arch (prevents int 0x80 bypass)
            _stmt(0x20, 0),  # 3: syscall nr
            _jump(0x35, _X32_SYSCALL_BIT, n_deny + 1, 0),  # 4: block x32 ABI syscalls (nr >= 0x40000000)
        ]
        for i, nr in enumerate(_SECCOMP_DENIED_SYSCALLS_X86_64):
            jt_deny = n_deny - i
            insns.append(_jump(0x15, nr, jt_deny, 0))
        insns.append(_stmt(0x06, _SECCOMP_RET_ALLOW))
        insns.append(_stmt(0x06, _SECCOMP_RET_ERRNO_EPERM))

        bpf_bytes = b"".join(insns)
        bpf_buf = ctypes.create_string_buffer(bpf_bytes, len(bpf_bytes))

        class _SockFprog(ctypes.Structure):
            _fields_ = [
                ("len", ctypes.c_ushort),
                ("filter", ctypes.c_void_p),
            ]

        prog = _SockFprog(len(insns), ctypes.cast(bpf_buf, ctypes.c_void_p))
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return False, "prctl_no_new_privs_failed"
        rc = int(libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0))
        if rc != 0:
            return False, f"seccomp_install_failed_{ctypes.get_errno()}"
        return True, "applied"
    except Exception as exc:
        return False, f"seccomp_error_{type(exc).__name__}"


def probe_os_device_isolation() -> DeviceIsolationStatus:
    """Honest runtime probe of available unprivileged OS-level device privacy controls."""
    win_ui = False
    win_desk = False
    win_appc = False
    if os.name == "nt":
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        job = k32.CreateJobObjectW(None, None)
        if job:
            try:
                ok, _applied, _err = apply_and_verify_windows_ui_restrictions(int(job))
                win_ui = ok
            finally:
                k32.CloseHandle(job)
        win_desk = probe_windows_private_desktop()
        try:
            userenv = ctypes.WinDLL("userenv", use_last_error=True)
            win_appc = hasattr(userenv, "CreateAppContainerProfile") and hasattr(userenv, "DeleteAppContainerProfile")
        except Exception:
            win_appc = False

    landlock_abi = probe_linux_landlock_abi()
    seccomp_ok = sys.platform.startswith("linux") and platform.machine().lower() in ("x86_64", "amd64")
    no_new_privs_ok = sys.platform.startswith("linux")

    approvals_needed: list[str] = []
    if os.name == "nt":
        if not win_desk:
            approvals_needed.append("Private non-interactive Windows desktop (CreateDesktopW) blocked by current session")
        approvals_needed.extend([
            "AppContainer profile ACL configuration (requires profile creation / capability opt-in)",
            "OS-wide capture/hook blocking for unproxied native apps requires kernel filter or privileged service",
            "Windows Camera/Microphone Privacy Settings changes require explicit owner approval",
        ])
    elif sys.platform.startswith("linux"):
        if landlock_abi < 1:
            approvals_needed.append("Linux kernel Landlock LSM unavailable on this kernel; use hardened rootless Docker")
        approvals_needed.append("OS-wide blocking of unproxied native X11/Wayland/PipeWire apps requires privileged/system-level policy")

    return DeviceIsolationStatus(
        platform=sys.platform,
        windows_job_ui_restrictions=win_ui,
        windows_private_desktop_available=win_desk,
        windows_appcontainer_api_present=win_appc,
        linux_landlock_abi=landlock_abi,
        linux_seccomp_bpf_supported=seccomp_ok,
        linux_no_new_privs_supported=no_new_privs_ok,
        docker_cli_available=shutil.which("docker") is not None,
        owner_approval_required_for=tuple(approvals_needed),
    )


def build_windows_privacy_job(
    *,
    max_memory_mb: int = 256,
    max_pids: int = 64,
    block_clipboard_read: bool = True,
    block_clipboard_write: bool = True,
    isolate_handles_and_desktop: bool = True,
) -> tuple[int | None, bool, int]:
    """Create a Windows Job Object with resource limits + verified UI/clipboard restrictions.

    Returns (job_handle_or_None, ui_verified, applied_ui_flags).
    """
    if os.name != "nt":
        return None, False, 0
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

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

    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None, False, 0

    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
    )
    info.BasicLimitInformation.ActiveProcessLimit = max(1, int(max_pids))
    info.ProcessMemoryLimit = max(32, int(max_memory_mb)) * 1024 * 1024
    if not k32.SetInformationJobObject(job, JOB_OBJECT_INFO_EXTENDED_LIMIT, ctypes.byref(info), ctypes.sizeof(info)):
        k32.CloseHandle(job)
        return None, False, 0

    ui_flags = compute_windows_ui_limit_flags(
        block_clipboard_read=block_clipboard_read,
        block_clipboard_write=block_clipboard_write,
        isolate_handles_and_desktop=isolate_handles_and_desktop,
    )
    if ui_flags:
        ok_ui, applied_flags, _err = apply_and_verify_windows_ui_restrictions(int(job), flags=ui_flags)
        return int(job), ok_ui, applied_flags
    return int(job), True, 0
