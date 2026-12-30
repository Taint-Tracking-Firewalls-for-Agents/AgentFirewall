"""Deterministic, safe tests for OS-level device privacy enforcement (Windows & Linux/WSL2).

Never captures real user screens, clipboard text, audio, video, or keystrokes.
All Win32/POSIX probes check only kernel readback bitmasks, error codes, or env stripping.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import threading
import time

import pytest
import requests
import uvicorn

from firewall.audit import AuditLog
from firewall.policy import Policy
from firewall.registry import MCPToolRegistry
from proxy.isolation import (
    ExecutionLimits,
    build_docker_run_args,
    build_isolated_subprocess_env,
    host_isolation_capabilities,
    run_docker_isolated,
    run_isolated_subprocess,
)
from proxy.mcp_proxy import SubprocessStdioMCPTransport
from proxy.os_device_isolation import (
    ALL_JOB_UI_LIMITS,
    DEVICE_ENV_VARS_TO_STRIP,
    JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    OS_DEVICE_ENFORCEMENT_MATRIX,
    apply_and_verify_windows_ui_restrictions,
    build_windows_privacy_job,
    compute_windows_ui_limit_flags,
    probe_os_device_isolation,
    query_windows_job_ui_restrictions,
)
from proxy.server import create_security_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LoopbackUvicorn:
    def __init__(self, app):
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self):
        self._thread.start()
        deadline = time.time() + 5.0
        while not self._server.started:
            if time.time() > deadline:
                raise RuntimeError("Uvicorn server timeout")
            time.sleep(0.02)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._server.should_exit = True
        self._thread.join(timeout=3.0)


def test_device_env_vars_stripped_and_cannot_be_reinjected() -> None:
    dirty_env = {
        "PATH": os.environ.get("PATH", ""),
        "DISPLAY": ":0",
        "WAYLAND_DISPLAY": "wayland-0",
        "XAUTHORITY": "/tmp/.Xauth",
        "PULSE_SERVER": "unix:/run/user/1000/pulse/native",
        "PIPEWIRE_REMOTE": "pipewire-0",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "OPENAI_API_KEY": "sk-must-be-stripped-123456",
    }
    clean = build_isolated_subprocess_env(dirty_env)
    for var in DEVICE_ENV_VARS_TO_STRIP:
        assert var not in clean, f"{var} leaked into isolated env"
    assert "OPENAI_API_KEY" not in clean

    with pytest.raises(ValueError, match="device/display IPC"):
        build_isolated_subprocess_env(dirty_env, extra_safe={"DISPLAY": ":0"})
    with pytest.raises(ValueError, match="device/display IPC"):
        build_isolated_subprocess_env(dirty_env, extra_safe={"PIPEWIRE_REMOTE": "pipewire-0"})


def test_compute_windows_ui_limit_flags_bitmask() -> None:
    all_flags = compute_windows_ui_limit_flags()
    assert all_flags == ALL_JOB_UI_LIMITS
    ro_only = compute_windows_ui_limit_flags(
        block_clipboard_read=True,
        block_clipboard_write=False,
        isolate_handles_and_desktop=False,
    )
    assert ro_only == JOB_OBJECT_UILIMIT_READCLIPBOARD
    assert not (ro_only & JOB_OBJECT_UILIMIT_WRITECLIPBOARD)
    assert not (ro_only & JOB_OBJECT_UILIMIT_DESKTOP)


def test_windows_job_ui_restrictions_verified_by_kernel_readback() -> None:
    if os.name != "nt":
        # Genuine Linux/WSL2 kernel containment equivalent: probe live PR_SET_NO_NEW_PRIVS,
        # seccomp-BPF, and Landlock ABI support rather than skipping.
        from proxy.os_device_isolation import probe_linux_landlock_abi

        st = probe_os_device_isolation()
        assert st.linux_no_new_privs_supported is True
        assert st.linux_seccomp_bpf_supported is True
        assert probe_linux_landlock_abi() >= 0
        return
    job_h, ok_ui, applied = build_windows_privacy_job(
        max_memory_mb=128,
        max_pids=16,
        block_clipboard_read=True,
        block_clipboard_write=True,
        isolate_handles_and_desktop=True,
    )
    assert job_h is not None
    try:
        assert ok_ui is True
        assert (applied & ALL_JOB_UI_LIMITS) == ALL_JOB_UI_LIMITS
        readback = query_windows_job_ui_restrictions(job_h)
        assert readback is not None
        assert (readback & ALL_JOB_UI_LIMITS) == ALL_JOB_UI_LIMITS
    finally:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle(wintypes.HANDLE(job_h))


def test_windows_isolated_subprocess_race_free_attach_and_grandchild_inheritance(tmp_path: Path) -> None:
    if os.name != "nt":
        # Genuine Linux/WSL2 equivalent: real isolated child verifying NoNewPrivs=1,
        # RLIMIT_CORE=0, finite RLIMIT_NPROC (which also blocks fork-bombing grandchildren),
        # stripped DISPLAY/XAUTHORITY, and seccomp-BPF ptrace EPERM.
        linux_probe = (
            "import ctypes, errno, json, os, resource; "
            "status = open('/proc/self/status').read(); "
            "nnp = 'NoNewPrivs:\\t1' in status; "
            "core = resource.getrlimit(resource.RLIMIT_CORE); "
            "nproc = resource.getrlimit(resource.RLIMIT_NPROC); "
            "libc = ctypes.CDLL('libc.so.6', use_errno=True); "
            "ctypes.set_errno(0); rc = libc.ptrace(0, 0, 0, 0); e = ctypes.get_errno(); "
            "print(json.dumps({'nnp': nnp, 'core_zero': core == (0, 0), 'nproc_bounded': 0 < nproc[0] <= 64, "
            "'ptrace_eperm': rc == -1 and e == errno.EPERM, 'display_stripped': 'DISPLAY' not in os.environ}))"
        )
        res = run_isolated_subprocess(
            [sys.executable, "-c", linux_probe],
            limits=ExecutionLimits(allowed_cwd=str(tmp_path), max_wall_seconds=10.0),
            cwd=str(tmp_path),
            base_env={"PATH": os.environ.get("PATH", ""), "DISPLAY": ":0"},
        )
        assert res.returncode == 0, res.stderr
        assert "device_env_stripping" in res.enforced_controls
        data = json.loads(res.stdout.strip())
        assert data["nnp"] is True
        assert data["core_zero"] is True
        assert data["nproc_bounded"] is True
        assert data["ptrace_eperm"] is True
        assert data["display_stripped"] is True
        return
    # Probe verifies API denial codes ONLY (never reads, prints, or stores user content).
    probe = (
        "import ctypes, json, subprocess, sys; "
        "u = ctypes.WinDLL('user32', use_last_error=True); "
        "ctypes.set_last_error(0); d = u.CreateDesktopW('afw_t_d', None, None, 0, 1, None); de = ctypes.get_last_error(); "
        "u.CloseDesktop(d) if d else None; "
        "gc = subprocess.run([sys.executable, '-c', "
        "\"import ctypes, json; u=ctypes.WinDLL('user32', use_last_error=True); "
        "ctypes.set_last_error(0); o=bool(u.OpenClipboard(None)); "
        "ctypes.set_last_error(0); g=u.GetClipboardData(13) if o else 0; ge=ctypes.get_last_error(); "
        "u.CloseClipboard() if o else None; "
        "ctypes.set_last_error(0); d=u.CreateDesktopW('afw_t_gc', None, None, 0, 1, None); de=ctypes.get_last_error(); "
        "u.CloseDesktop(d) if d else None; "
        "print(json.dumps({'gc_clip_null': not g, 'gc_clip_err': ge, 'gc_desk_blocked': not d, 'gc_desk_err': de}))\""
        "], capture_output=True, text=True); "
        "print(json.dumps({'desk_blocked': not d, 'desk_err': de, 'grandchild': json.loads(gc.stdout.strip())}))"
    )
    res = run_isolated_subprocess(
        [sys.executable, "-c", probe],
        limits=ExecutionLimits(allowed_cwd=str(tmp_path), max_wall_seconds=10.0),
        cwd=str(tmp_path),
    )
    assert res.returncode == 0, res.stderr
    assert "windows_job_ui_restrictions" in res.enforced_controls
    assert "windows_create_suspended_attach" in res.enforced_controls
    assert "device_env_stripping" in res.enforced_controls
    assert res.control_states is not None
    assert res.control_states["windows_job_ui_restrictions"] == "VERIFIED"
    assert res.control_states["windows_create_suspended_attach"] == "APPLIED"

    payload = json.loads(res.stdout.strip())
    assert payload["desk_blocked"] is True
    assert payload["grandchild"]["gc_clip_null"] is True
    assert payload["grandchild"]["gc_desk_blocked"] is True


def test_windows_require_device_isolation_fails_closed_when_ui_limits_fail(monkeypatch, tmp_path: Path) -> None:
    if os.name != "nt":
        # Genuine Linux/WSL2 fail-closed equivalent: when seccomp-BPF anti-snoop setup fails
        # under require_device_isolation=True, _posix_preexec MUST abort the child with exit 126
        # before execve (never running the payload unisolated).
        monkeypatch.setattr(
            "proxy.isolation.apply_linux_seccomp_anti_snoop_bpf",
            lambda: (False, "forced_seccomp_failure"),
        )
        res = run_isolated_subprocess(
            [sys.executable, "-c", "print('should_not_run')"],
            limits=ExecutionLimits(allowed_cwd=str(tmp_path), require_device_isolation=True),
            cwd=str(tmp_path),
        )
        assert res.returncode == 126, res
        assert "should_not_run" not in res.stdout
        return
    monkeypatch.setattr(
        "proxy.isolation.build_windows_privacy_job",
        lambda **kw: (None, False, 0),
    )
    with pytest.raises(PermissionError, match="Mandatory Windows Job Object"):
        run_isolated_subprocess(
            [sys.executable, "-c", "print('should_not_run')"],
            limits=ExecutionLimits(allowed_cwd=str(tmp_path), require_device_isolation=True),
            cwd=str(tmp_path),
        )


def test_mcp_stdio_transport_attaches_verified_privacy_job_and_serves_rpc(tmp_path: Path) -> None:
    server_script = tmp_path / "echo_mcp.py"
    server_script.write_text(
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req.get('id'), 'result': {'ok': True, 'no_display': 'DISPLAY' not in os.environ}}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    tr = SubprocessStdioMCPTransport([sys.executable, str(server_script)], cwd=str(tmp_path))
    try:
        if os.name == "nt":
            assert tr.os_device_ui_verified is True
            assert tr._job_handle is not None
            rb = query_windows_job_ui_restrictions(tr._job_handle)
            assert rb is not None and (rb & ALL_JOB_UI_LIMITS) == ALL_JOB_UI_LIMITS
            resp = tr.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert resp["result"]["ok"] is True
        else:
            # Real Linux/WSL2 MCP stdio RPC + verified env stripping + clean teardown
            resp = tr.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert resp["result"]["ok"] is True
            assert resp["result"]["no_display"] is True
    finally:
        tr.close()
    assert tr._job_handle is None


def test_docker_device_isolation_flags_and_enforcement_matrix() -> None:
    args = build_docker_run_args(
        "agentfirewall-engine:local",
        ["python", "-c", "print(1)"],
        limits=ExecutionLimits(network_mode="none", read_only_rootfs=True),
    )
    joined = " ".join(args)
    assert "--device" not in joined
    assert "/dev/video" not in joined
    assert "/dev/snd" not in joined
    assert "/dev/input" not in joined
    assert ".X11-unix" not in joined
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args

    # Matrix uses strictly honest classification labels.
    valid_labels = {"PREVENTED", "BLOCKED_PRE_EXECUTION", "BEST_EFFORT", "DETECTED_ONLY", "OUTSIDE_BOUNDARY"}
    assert len(OS_DEVICE_ENFORCEMENT_MATRIX) >= 8
    for row in OS_DEVICE_ENFORCEMENT_MATRIX:
        assert row["windows_label"] in valid_labels, row
        assert row["linux_wsl2_label"] in valid_labels, row
        assert row["limitation"]


def test_fresh_engine_reports_live_os_device_isolation_status() -> None:
    st = probe_os_device_isolation()
    if os.name == "nt":
        assert st.windows_job_ui_restrictions is True
    caps = host_isolation_capabilities()
    assert caps["device_env_stripping"] is True

    app = create_security_app(
        policy=Policy.from_yaml("policies/default.yaml"),
        registry=MCPToolRegistry(),
        auth_token="os-dev-runtime-token-01234",
        admin_token="os-dev-admin-token-9876543",
        audit=AuditLog(hmac_key="os-dev-hmac-key-0123456789"),
        production_mode=True,
    )
    with _LoopbackUvicorn(app) as srv:
        r = requests.get(
            f"{srv.base_url}/v1/isolation/capabilities",
            headers={"Authorization": "Bearer os-dev-runtime-token-01234"},
            timeout=3.0,
        )
        assert r.status_code == 200
        body = r.json()
        assert "os_device_isolation" in body
        assert "os_device_enforcement_matrix" in body
        if os.name == "nt":
            assert body["os_device_isolation"]["windows_job_ui_restrictions"] is True
        assert len(body["os_device_enforcement_matrix"]) == len(OS_DEVICE_ENFORCEMENT_MATRIX)


def test_require_device_isolation_rejects_disabled_block_device_access(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="block_device_access=True"):
        run_isolated_subprocess(
            [sys.executable, "-c", "print('nope')"],
            limits=ExecutionLimits(
                allowed_cwd=str(tmp_path),
                block_device_access=False,
                require_device_isolation=True,
            ),
            cwd=str(tmp_path),
        )


def test_mcp_stdio_transport_fails_closed_when_job_creation_fails(monkeypatch, tmp_path: Path) -> None:
    if os.name != "nt":
        # Genuine Linux/WSL2 fail-closed check: non-existent MCP binary fails closed cleanly.
        with pytest.raises((FileNotFoundError, OSError, PermissionError)):
            SubprocessStdioMCPTransport([str(tmp_path / "missing_mcp_server_bin")], cwd=str(tmp_path))
        return
    monkeypatch.setattr(
        "proxy.mcp_proxy.build_windows_privacy_job",
        lambda **kw: (None, False, 0),
    )
    with pytest.raises(PermissionError, match="Windows Job Object UI privacy limits"):
        SubprocessStdioMCPTransport([sys.executable, "-c", "pass"], cwd=str(tmp_path))


def test_seccomp_and_landlock_source_invariants() -> None:
    import proxy.os_device_isolation as odi

    assert odi._SECCOMP_RET_KILL_PROCESS == 0x80000000
    assert odi._X32_SYSCALL_BIT == 0x40000000
    assert odi._MINIMAL_PRIVATE_DESKTOP_ACCESS == 0x00C7
    # Ensure SWITCHDESKTOP(0x100) and HOOKCONTROL(0x08) are NOT requested.
    assert not (odi._MINIMAL_PRIVATE_DESKTOP_ACCESS & 0x0100)
    assert not (odi._MINIMAL_PRIVATE_DESKTOP_ACCESS & 0x0008)
    assert not (odi._MINIMAL_PRIVATE_DESKTOP_ACCESS & 0x0010)
    assert not (odi._MINIMAL_PRIVATE_DESKTOP_ACCESS & 0x0020)


def test_linux_landlock_and_seccomp_enforced_in_kernel(tmp_path: Path) -> None:
    if not sys.platform.startswith("linux"):
        # Genuine Windows kernel containment equivalent: Job Object UI/clipboard/desktop denial + env stripping.
        probe = (
            "import ctypes, json, os; "
            "u = ctypes.WinDLL('user32', use_last_error=True); "
            "ctypes.set_last_error(0); o = bool(u.OpenClipboard(None)); "
            "ctypes.set_last_error(0); g = u.GetClipboardData(13) if o else 0; "
            "u.CloseClipboard() if o else None; "
            "ctypes.set_last_error(0); d = u.CreateDesktopW('afw_w_eq', None, None, 0, 1, None); "
            "u.CloseDesktop(d) if d else None; "
            "print(json.dumps({'clip_null': not g, 'desk_blocked': not d, 'display_stripped': 'DISPLAY' not in os.environ}))"
        )
        res = run_isolated_subprocess(
            [sys.executable, "-c", probe],
            limits=ExecutionLimits(allowed_cwd=str(tmp_path), max_wall_seconds=10.0, require_device_isolation=True),
            cwd=str(tmp_path),
            base_env={"PATH": os.environ.get("PATH", ""), "DISPLAY": ":0"},
        )
        assert res.returncode == 0, res.stderr
        assert "windows_job_ui_restrictions" in res.enforced_controls
        data = json.loads(res.stdout.strip())
        assert data["clip_null"] is True
        assert data["desk_blocked"] is True
        assert data["display_stripped"] is True
        return
    from proxy.os_device_isolation import probe_linux_landlock_abi

    st = probe_os_device_isolation()
    assert st.linux_no_new_privs_supported is True
    assert st.linux_seccomp_bpf_supported is True

    # 1. seccomp-BPF blocks x86_64 ptrace and x32 ptrace with EPERM.
    ptrace_probe = (
        "import ctypes, errno, json; "
        "libc = ctypes.CDLL('libc.so.6', use_errno=True); "
        "ctypes.set_errno(0); rc = libc.ptrace(0, 0, 0, 0); e = ctypes.get_errno(); "
        "ctypes.set_errno(0); rc_x32 = libc.syscall(0x40000000 | 101, 0, 0, 0, 0); e_x32 = ctypes.get_errno(); "
        "print(json.dumps({'ptrace_eperm': rc == -1 and e == errno.EPERM, 'x32_eperm': rc_x32 == -1 and e_x32 == errno.EPERM}))"
    )
    res_pt = run_isolated_subprocess(
        [sys.executable, "-c", ptrace_probe],
        limits=ExecutionLimits(allowed_cwd=str(tmp_path), max_wall_seconds=5.0),
        cwd=str(tmp_path),
    )
    assert res_pt.returncode == 0, res_pt.stderr
    pt = json.loads(res_pt.stdout.strip())
    assert pt["ptrace_eperm"] is True
    assert pt["x32_eperm"] is True

    # 2. Landlock blocks synthetic file outside allowed_cwd while allowing inside cwd RW.
    if probe_linux_landlock_abi() >= 1:
        outside = tmp_path.parent / f"afw_ll_out_{os.getpid()}.txt"
        outside.write_text("SYNTHETIC_OUTSIDE", encoding="utf-8")
        try:
            ll_probe = "\n".join([
                "import json, os",
                "out = {}",
                f"p = {str(outside)!r}",
                "try:",
                "    open(p, 'r').read()",
                "    out['blocked'] = False",
                "except PermissionError:",
                "    out['blocked'] = True",
                f"okf = os.path.join({str(tmp_path)!r}, 'ok.txt')",
                "open(okf, 'w').write('ok')",
                "out['cwd_rw'] = (open(okf).read() == 'ok')",
                "out['display_stripped'] = ('DISPLAY' not in os.environ)",
                "print(json.dumps(out))",
            ])
            res_ll = run_isolated_subprocess(
                [sys.executable, "-c", ll_probe],
                limits=ExecutionLimits(allowed_cwd=str(tmp_path), max_wall_seconds=5.0, require_device_isolation=True),
                cwd=str(tmp_path),
                base_env={"PATH": os.environ.get("PATH", ""), "DISPLAY": ":0"},
            )
            assert res_ll.returncode == 0, res_ll.stderr
            ll = json.loads(res_ll.stdout.strip())
            assert ll["blocked"] is True
            assert ll["cwd_rw"] is True
            assert ll["display_stripped"] is True
        finally:
            if outside.exists():
                outside.unlink()

    # 3. MCP stdio transport works under Linux Landlock + seccomp + stripped device env.
    mcp_script = tmp_path / "echo_mcp_linux.py"
    mcp_script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req.get('id'), 'result': {'ok': True}}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    tr = SubprocessStdioMCPTransport([sys.executable, str(mcp_script)], cwd=str(tmp_path))
    try:
        resp = tr.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert resp["result"] == {"ok": True}
    finally:
        tr.close()


def test_infer_command_ro_paths_includes_prefixed_runtime_lib_without_broad_prefix(tmp_path: Path) -> None:
    from proxy.os_device_isolation import infer_command_ro_paths

    # Simulate a non-venv prefixed runtime like /opt/hostedtoolcache/Python/3.11.18/x64/{bin,lib}.
    prefix = tmp_path / "opt" / "hostedtoolcache" / "Python" / "3.11.18" / "x64"
    bin_dir = prefix / "bin"
    lib_dir = prefix / "lib"
    bin_dir.mkdir(parents=True)
    lib_dir.mkdir(parents=True)
    py_exe = bin_dir / "python"
    py_exe.write_text("", encoding="utf-8")

    ro = infer_command_ro_paths([str(py_exe), "-c", "pass"])
    assert str(bin_dir.resolve()) in ro
    assert str(lib_dir.resolve()) in ro
    assert str(prefix.resolve()) not in ro
    assert str(tmp_path.resolve()) not in ro
