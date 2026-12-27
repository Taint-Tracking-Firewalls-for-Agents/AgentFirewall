"""Campaign 2: Adversarial Docker sandbox lifecycle, option-injection, CLI env, and cleanup tests."""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from proxy.isolation import ExecutionLimits, build_docker_run_args, run_docker_isolated


def test_build_docker_run_args_blocks_unsafe_options_and_enforces_hardening():
    args = build_docker_run_args(
        "agentfirewall-engine:local",
        ["python", "-c", "print(1)"],
        limits=ExecutionLimits(max_memory_mb=128, max_pids=32, network_mode="none"),
        container_name="af-sbx-test1234",
    )
    assert "--init" in args
    assert "--name=af-sbx-test1234" in args
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args
    assert "--network=none" in args
    assert "--read-only" in args
    assert "--memory=128m" in args
    assert "--memory-swap=128m" in args
    assert "--pids-limit=32" in args
    joined = " ".join(args)
    assert "docker.sock" not in joined
    assert "--privileged" not in joined
    assert " -v " not in joined
    assert "--mount" not in joined

    # Reject option injection, host networking, root UID, and unconfined seccomp.
    for bad_image in ("--privileged", "-v", "alpine;rm -rf /", ""):
        with pytest.raises(ValueError):
            build_docker_run_args(bad_image, ["echo", "hi"])
    with pytest.raises(ValueError, match="network mode"):
        build_docker_run_args("alpine:3.20", ["echo"], limits=ExecutionLimits(network_mode="host"))
    with pytest.raises(ValueError, match="root"):
        build_docker_run_args("alpine:3.20", ["echo"], limits=ExecutionLimits(run_as_uid_gid="0:0"))
    with pytest.raises(ValueError, match="seccomp"):
        build_docker_run_args("alpine:3.20", ["echo"], seccomp_profile="unconfined")


def test_run_docker_isolated_timeout_cleans_exact_container_and_scrubs_env(monkeypatch):
    calls: list[tuple[list[str], dict | None]] = []

    def fake_run(args, **kw):
        calls.append((list(args), kw.get("env")))
        if args[1] == "run":
            raise subprocess.TimeoutExpired(cmd=args, timeout=1.0, output="partial")
        assert args[1] == "rm" and args[2] == "-f"
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("proxy.isolation.subprocess.run", fake_run)
    res = run_docker_isolated(
        "agentfirewall-engine:local",
        ["sleep", "60"],
        limits=ExecutionLimits(max_wall_seconds=1.0),
        base_env={"OPENAI_API_KEY": "sk-must-not-leak", "PATH": "/usr/bin"},
    )
    assert res.timed_out is True
    assert res.container_name and res.container_name.startswith("af-sbx-")
    assert "docker_default_seccomp" in res.enforced_controls
    assert "docker_cli_env_scrubbed" in res.enforced_controls
    assert "container_timeout_cleanup_verified" in res.enforced_controls
    assert res.enforcement_level == "OS_ENFORCED"
    assert len(calls) == 2
    assert calls[1][0] == ["docker", "rm", "-f", res.container_name]
    assert calls[0][1] is not None and "OPENAI_API_KEY" not in calls[0][1]
    assert calls[1][1] is not None and "OPENAI_API_KEY" not in calls[1][1]


def test_run_docker_isolated_reports_cleanup_failure_and_missing_daemon(monkeypatch):
    def fail_timeout_and_rm(args, **kw):
        if args[1] == "run":
            raise subprocess.TimeoutExpired(cmd=args, timeout=1.0)
        return SimpleNamespace(returncode=1, stdout="", stderr="daemon error")

    monkeypatch.setattr("proxy.isolation.subprocess.run", fail_timeout_and_rm)
    res = run_docker_isolated("agentfirewall-engine:local", ["sleep", "60"])
    assert res.timed_out is True
    assert any(u.startswith("container_cleanup_failed:") for u in res.unavailable_host_controls)

    def missing_docker(args, **kw):
        raise FileNotFoundError("docker")

    monkeypatch.setattr("proxy.isolation.subprocess.run", missing_docker)
    res2 = run_docker_isolated("agentfirewall-engine:local", ["echo", "hi"])
    assert res2.returncode == -1
    assert "docker_daemon_unavailable" in res2.unavailable_host_controls
