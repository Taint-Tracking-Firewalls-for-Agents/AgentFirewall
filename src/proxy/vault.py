"""Proxy-side credential vault keeping tool secrets isolated from agent workloads."""
from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Mapping


class VaultAccessDeniedError(PermissionError):
    """Raised when unapproved or unconfigured credential injection is requested."""


@dataclass
class _VaultEntry:
    value: str
    allowed_tools: frozenset[tuple[str, str]]
    revoked: bool = False


class ProxySecretVault:
    """Stores actual tool credentials strictly outside agent containers/environments."""

    def __init__(self) -> None:
        self._secrets: dict[str, _VaultEntry] = {}
        self._lock = threading.Lock()

    def set_secret(
        self,
        name: str,
        value: str,
        *,
        allowed_tools: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
        allow_all_tools: bool = False,
    ) -> None:
        if not name or not isinstance(value, str) or not value:
            raise ValueError("Secret name and non-empty value are required")
        scoped = frozenset(allowed_tools)
        if not scoped and not allow_all_tools:
            raise ValueError("Non-empty allowed_tools is required (fail-closed least privilege)")
        with self._lock:
            self._secrets[name] = _VaultEntry(
                value=value,
                allowed_tools=scoped,
                revoked=False,
            )

    def rotate_secret(self, name: str, new_value: str) -> None:
        if not new_value:
            raise ValueError("New secret value must not be empty")
        with self._lock:
            if name not in self._secrets:
                raise KeyError(f"Unknown secret: {name}")
            entry = self._secrets[name]
            entry.value = new_value

    def revoke_secret(self, name: str) -> None:
        with self._lock:
            if name in self._secrets:
                self._secrets[name].revoked = True

    def inject_for_authorized_call(
        self,
        secret_name: str,
        *,
        server_id: str,
        tool_name: str,
        authorized: bool,
    ) -> str:
        """Supply secret authority strictly at proxy dispatch after ALLOW verification."""
        if not authorized:
            raise VaultAccessDeniedError("Credential injection denied: tool call not authorized")
        with self._lock:
            entry = self._secrets.get(secret_name)
            if entry is None or entry.revoked:
                raise VaultAccessDeniedError(f"Secret {secret_name!r} unavailable or revoked")
            if entry.allowed_tools and (server_id, tool_name) not in entry.allowed_tools:
                raise VaultAccessDeniedError(
                    f"Secret {secret_name!r} not scoped for {server_id}:{tool_name}"
                )
            return entry.value

    def public_metadata(self) -> dict[str, dict[str, object]]:
        """Return safe non-secret inventory of configured credential scopes."""
        with self._lock:
            return {
                name: {
                    "revoked": entry.revoked,
                    "scoped_tools": sorted(f"{s}:{t}" for s, t in entry.allowed_tools),
                }
                for name, entry in sorted(self._secrets.items())
            }


def assert_env_secret_free(env: Mapping[str, str], forbidden_values: list[str] | tuple[str, ...]) -> None:
    """Verify no vault secrets are leaked inside an agent or subprocess environment map."""
    for secret in forbidden_values:
        if not secret:
            continue
        for k, v in env.items():
            if secret in v:
                raise AssertionError(f"Secret leaked into environment variable {k}")
