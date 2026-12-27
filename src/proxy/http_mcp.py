"""P12: SSRF-safe remote HTTP JSON-RPC MCP transport for MCPReverseProxy."""
from __future__ import annotations

import json
import time
from typing import Any
import urllib.parse

import requests

from proxy.egress import EgressGuard
from proxy.ssrf import (
    SSRFBlockedError,
    _extract_peer_ip,
    resolve_and_validate_destination,
    validate_url_syntax,
    verify_connected_peer,
)

_MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB


class StreamableHTTPMCPTransport:
    """Remote HTTPS JSON-RPC 2.0 MCP transport enforcing SSRF, egress, and size bounds."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        egress_guard: EgressGuard | None = None,
        timeout: float = 5.0,
        allow_insecure_loopback: bool = False,
        session: requests.Session | None = None,
    ) -> None:
        cleaned = endpoint_url.strip()
        parsed = urllib.parse.urlparse(cleaned)
        host_lower = (parsed.hostname or "").lower().rstrip(".")
        is_loopback = host_lower in ("127.0.0.1", "localhost", "::1") or host_lower.endswith(".localhost")
        if is_loopback:
            if not allow_insecure_loopback:
                raise SSRFBlockedError("Loopback remote MCP transport requires explicit allow_insecure_loopback=True")
            if parsed.scheme not in ("http", "https"):
                raise SSRFBlockedError("Unsupported URL scheme for loopback MCP transport")
            if parsed.username is not None or parsed.password is not None:
                raise SSRFBlockedError("Embedded URL credentials are prohibited")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
                raise SSRFBlockedError("Control characters in URL rejected")
        else:
            if parsed.scheme != "https":
                raise SSRFBlockedError("Remote MCP HTTP transport requires https:// (insecure loopback disabled)")
            validate_url_syntax(cleaned, allowed_schemes=frozenset({"https"}))
            resolve_and_validate_destination(cleaned, allowed_schemes=frozenset({"https"}))
        self.endpoint_url = cleaned
        self._is_loopback = is_loopback
        self.egress_guard = egress_guard
        self.timeout = max(0.5, float(timeout))
        self.allow_insecure_loopback = allow_insecure_loopback
        self._session = session or requests.Session()

    def send(self, request: dict[str, Any]) -> dict[str, Any]:
        dest = None
        if not self._is_loopback:
            dest = resolve_and_validate_destination(self.endpoint_url, allowed_schemes=frozenset({"https"}))
        if self.egress_guard is not None:
            dec = self.egress_guard.check_request(
                self.endpoint_url,
                body=request,
                principal_id="mcp-http-transport",
            )
            if not dec.allowed:
                raise PermissionError(f"Egress blocked ({dec.rule_id}): {dec.reason}")
        deadline = time.monotonic() + self.timeout
        with self._session.post(
            self.endpoint_url,
            json=request,
            timeout=self.timeout,
            allow_redirects=False,
            stream=True,
        ) as resp:
            if dest is not None:
                connected_ip = _extract_peer_ip(resp)
                if connected_ip is None:
                    raise SSRFBlockedError("Unable to verify remote MCP peer IP (failing closed)")
                verify_connected_peer(dest, connected_ip)
            if resp.status_code != 200:
                raise RuntimeError(f"Remote MCP HTTP {resp.status_code}")
            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=16384):
                if time.monotonic() > deadline:
                    raise TimeoutError("Remote MCP response read exceeded total deadline")
                buf.extend(chunk)
                if len(buf) > _MAX_RESPONSE_BYTES:
                    raise RuntimeError("Remote MCP response exceeds 1 MiB limit")
        data = json.loads(buf.decode("utf-8"))
        if not isinstance(data, dict):
            raise RuntimeError("Remote MCP response must be a JSON object")
        return data

    def close(self) -> None:
        self._session.close()
