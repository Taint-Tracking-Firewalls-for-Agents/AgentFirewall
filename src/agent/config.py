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
