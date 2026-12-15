"""Tests for dependency version pinning and scoped secrets/config reading."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from agent.config import get_config_value


REPO_ROOT = Path(__file__).resolve().parents[1]


def test_requirements_txt_uses_exact_pins() -> None:
    lines = [
        line.strip()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lines) >= 6
    for line in lines:
        assert "==" in line, f"Expected exact '==' pin in requirements.txt, got: {line}"


def test_get_config_value_reads_secrets_without_mutating_os_environ(monkeypatch) -> None:
    monkeypatch.delenv("EMAIL_APP_PASSWORD", raising=False)
    fake_secrets = {"EMAIL_APP_PASSWORD": "demo-app-password-123"}

    with patch("agent.config._read_streamlit_secrets", return_value=fake_secrets):
        val = get_config_value("EMAIL_APP_PASSWORD", "")

    assert val == "demo-app-password-123"
    assert "EMAIL_APP_PASSWORD" not in os.environ
