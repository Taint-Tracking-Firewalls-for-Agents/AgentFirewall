"""v1.0.0 campaign tests: REQUESTED/APPLIED/VERIFIED control states, Docker failure UNENFORCED level,
negative seccomp rejection, and backend attribution."""
from __future__ import annotations

import os
import sys

import pytest

from proxy.isolation import ExecutionLimits, build_docker_run_args, run_docker_isolated, run_isolated_subprocess


def test_run_isolated_subprocess_reports_honest_control_states():
    res = run_isolated_subprocess(
        [sys.executable, "-c", "print('ok')"],
        limits=ExecutionLimits(max_wall_seconds=5.0, max_memory_mb=128, max_pids=8),
    )
    assert res.returncode == 0
    assert res.control_states is not None
    assert res.control_states["env_secret_stripping"] == "APPLIED"
    assert res.control_states["wall_clock_timeout"] == "APPLIED"
    if os.name == "nt":
        assert res.backend == "windows_job_object"
        assert res.control_states["windows_job_object"] == "APPLIED"
        assert res.control_states["os_network_namespace"] == "UNAVAILABLE"


def test_run_docker_isolated_missing_daemon_is_unenforced(monkeypatch):
    def missing(*a, **kw):
        raise FileNotFoundError("docker")

    monkeypatch.setattr("proxy.isolation.subprocess.run", missing)
    res = run_docker_isolated("agentfirewall-engine:local", ["echo", "hi"])
    assert res.backend == "docker"
    assert res.enforcement_level == "UNENFORCED"
    assert res.control_states is not None
    assert res.control_states["os_network_none_isolated"] == "UNAVAILABLE"


def test_negative_seccomp_configuration_rejected():
    for bad in ("unconfined", "UNCONFINED", "", "--privileged"):
        with pytest.raises(ValueError, match="seccomp"):
            build_docker_run_args("agentfirewall-engine:local", ["echo", "hi"], seccomp_profile=bad)
