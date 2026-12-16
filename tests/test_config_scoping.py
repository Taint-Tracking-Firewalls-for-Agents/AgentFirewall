"""Tests for dependency version pinning and scoped secrets/config reading."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from agent.config import get_config_value, has_live_llm_config, is_placeholder_secret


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


def test_placeholder_api_key_treated_as_unconfigured(monkeypatch) -> None:
    monkeypatch.setattr("agent.config._read_streamlit_secrets", lambda: {})
    for sample in (
        "",
        "PASTE_YOUR_NEW_OPENROUTER_API_KEY_HERE",
        "your-openrouter-api-key-here",
        "<your-api-key>",
    ):
        assert is_placeholder_secret(sample) is True
        monkeypatch.setenv("LLM_API_KEY", sample)
        assert has_live_llm_config() is False

    monkeypatch.setenv("LLM_API_KEY", "sk-or-v1-validkeyexample123")
    assert has_live_llm_config() is True
