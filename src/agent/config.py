"""Scoped runtime configuration loader without leaking secrets into process os.environ."""
from __future__ import annotations

import os
from typing import Mapping


def _read_streamlit_secrets() -> Mapping[str, object]:
    """Safely return st.secrets if running inside Streamlit, else empty mapping."""
    try:
        import streamlit as st

        if hasattr(st, "secrets"):
            return st.secrets
    except Exception:
        pass
    return {}


def get_config_value(key: str, default: str = "") -> str:
    """Read config/secret value from environment first, then scoped Streamlit secrets."""
    env_val = os.getenv(key)
    if env_val:
        return env_val

    secrets_map = _read_streamlit_secrets()
    try:
        if key in secrets_map and secrets_map[key] is not None:
            return str(secrets_map[key])
    except Exception:
        pass

    return default


def is_placeholder_secret(value: str) -> bool:
    """Detect unfilled template placeholders without rejecting mock test tokens."""
    stripped = (value or "").strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if lowered.startswith("<") and lowered.endswith(">"):
        return True
    if lowered.startswith("paste_your_") or lowered.startswith("your-"):
        return True
    return False


def has_live_llm_config() -> bool:
    """Return True when LLM base URL, model, and a non-placeholder API key are set."""
    base_url = get_config_value("LLM_BASE_URL", "https://openrouter.ai/api/v1")
    model = get_config_value("LLM_MODEL", "nvidia/nemotron-3.5-super-vl:free")
    api_key = get_config_value("LLM_API_KEY")
    return bool(base_url and model and not is_placeholder_secret(api_key))
