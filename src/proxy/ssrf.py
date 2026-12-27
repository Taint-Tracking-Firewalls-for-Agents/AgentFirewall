"""DNS-rebinding resistant SSRF guard with alternate-IP, connection-time, and redirect checks."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
import socket
from typing import Any, Callable
import urllib.parse
import requests

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_DEFAULT_ALLOWED_PORTS = frozenset({80, 443})
_DIGITS_ONLY_RE = re.compile(r"^\d+$")
_ALT_IP_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)


class SSRFBlockedError(ValueError):
    """Raised whenever a target URL, resolved IP, or redirect violates SSRF policy."""


@dataclass(frozen=True)
class VerifiedDestination:
    """Validated outbound destination bound to resolved public IPs."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    pinned_ip: str


def is_prohibited_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IPv4 or IPv6 address belongs to any non-public or prohibited range."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and is_prohibited_ip(ip_obj.ipv4_mapped):
            return True
        # NAT64 Well-Known Prefix (64:ff9b::/96) embeds an IPv4 address in the low 32 bits.
        if ip_obj in ipaddress.IPv6Network("64:ff9b::/96"):
            embedded = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            if is_prohibited_ip(embedded):
                return True
        # Block local-use NAT64, Teredo, 6to4, discard-only, and deprecated IPv4-compatible IPv6 prefixes.
        for v6_cidr in ("64:ff9b:1::/48", "2001::/32", "2002::/16", "100::/64", "::/96"):
            if ip_obj in ipaddress.IPv6Network(v6_cidr):
                return True
        if ip_obj.is_site_local:
            return True

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True

    if isinstance(ip_obj, ipaddress.IPv4Address):
        # Explicitly reject "this network" (0.0.0.0/8), CGNAT (100.64.0.0/10), and benchmark (198.18.0.0/15)
        for net_cidr in ("0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15"):
            if ip_obj in ipaddress.IPv4Network(net_cidr):
                return True

    return False


def _reject_alternate_ip_host(hostname: str) -> None:
    """Reject integer, octal, hex, or shorthand IPv4 encodings such as 2130706433 or 0177.0.0.1."""
    clean_host = hostname.strip().rstrip(".")
    if not clean_host:
        raise SSRFBlockedError("Empty target hostname")

    # Strip IPv6 brackets when testing
    if clean_host.startswith("[") and clean_host.endswith("]"):
        return

    if _DIGITS_ONLY_RE.match(clean_host):
        raise SSRFBlockedError(f"Decimal integer IP host blocked: {hostname}")

    labels = clean_host.split(".")
    if len(labels) in (2, 3) and all(_ALT_IP_LABEL_RE.match(lbl) for lbl in labels):
        raise SSRFBlockedError(f"Shorthand IP encoding blocked: {hostname}")

    if len(labels) == 4 and any(
        lbl.lower().startswith("0x") or (len(lbl) > 1 and lbl.startswith("0") and lbl.isdigit())
        for lbl in labels
    ):
        raise SSRFBlockedError(f"Hex/octal IP encoding blocked: {hostname}")

    if clean_host.lower().startswith("0x") and all(c in "0123456789abcdefABCDEFx" for c in clean_host):
        raise SSRFBlockedError(f"Hexadecimal IP host blocked: {hostname}")


def validate_ip_literal(ip_text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse and validate a literal IP string against all prohibited ranges."""
    clean = ip_text.strip().strip("[]").rstrip(".").split("%", 1)[0]
    ip_obj = ipaddress.ip_address(clean)
    if is_prohibited_ip(ip_obj):
        raise SSRFBlockedError(f"Prohibited target IP address: {ip_obj}")
    return ip_obj


def validate_url_syntax(
    url: str,
    *,
    allowed_schemes: frozenset[str] = _ALLOWED_SCHEMES,
    allowed_ports: frozenset[int] = _DEFAULT_ALLOWED_PORTS,
) -> tuple[str, str, int]:
    """Validate URL scheme, credentials absence, host encoding, and port allowlist."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("Empty URL rejected")

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise SSRFBlockedError("Control characters in URL rejected")

    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except ValueError as exc:
        raise SSRFBlockedError(f"Malformed URL rejected: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise SSRFBlockedError(f"Unsupported URL scheme: {scheme!r}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Embedded URL credentials are prohibited")

    hostname = (parsed.hostname or "").strip()
    if not hostname:
        raise SSRFBlockedError("URL missing hostname")

    lower_host = hostname.lower().rstrip(".")
    if lower_host == "localhost" or lower_host.endswith(".localhost"):
        raise SSRFBlockedError(f"Localhost target blocked: {hostname}")

    _reject_alternate_ip_host(hostname)

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL port rejected: {exc}") from exc
    if port not in allowed_ports:
        raise SSRFBlockedError(f"Prohibited target port: {port}")

    # Validate literal IP directly if host is an IP address
    try:
        validate_ip_literal(hostname)
    except SSRFBlockedError:
        raise
    except ValueError:
        pass

    return scheme, hostname, port


def resolve_and_validate_destination(
    url: str,
    *,
    allowed_schemes: frozenset[str] = _ALLOWED_SCHEMES,
    allowed_ports: frozenset[int] = _DEFAULT_ALLOWED_PORTS,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> VerifiedDestination:
    """Resolve all IPv4/IPv6 addresses for URL host and fail closed if any address is unsafe."""
    scheme, hostname, port = validate_url_syntax(
        url,
        allowed_schemes=allowed_schemes,
        allowed_ports=allowed_ports,
    )

    try:
        records = resolver(hostname, port, type=socket.SOCK_STREAM)
    except SSRFBlockedError:
        raise
    except Exception as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {hostname}: {exc}") from exc

    resolved_ips: list[str] = []
    for rec in records:
        sockaddr = rec[4]
        raw_ip = sockaddr[0]
        try:
            ip_obj = validate_ip_literal(raw_ip)
        except SSRFBlockedError:
            raise
        except ValueError as exc:
            raise SSRFBlockedError(f"Malformed resolved IP for {hostname}: {exc}") from exc
        norm_ip = str(ip_obj)
        if norm_ip not in resolved_ips:
            resolved_ips.append(norm_ip)

    if not resolved_ips:
        raise SSRFBlockedError(f"No valid public IPs resolved for host: {hostname}")

    return VerifiedDestination(
        url=url.strip(),
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=tuple(resolved_ips),
        pinned_ip=resolved_ips[0],
    )


def verify_connected_peer(
    dest: VerifiedDestination,
    peer_ip: str,
) -> None:
    """Verify connection-time peer IP is non-prohibited and matches approved resolved IPs."""
    ip_obj = validate_ip_literal(peer_ip)
    if str(ip_obj) not in dest.resolved_ips:
        raise SSRFBlockedError(
            f"DNS rebinding / peer mismatch: connected to {ip_obj}, expected one of {dest.resolved_ips}"
        )


def safe_http_get(
    url: str,
    *,
    session: requests.Session | None = None,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    peer_ip_getter: Callable[[requests.Response, VerifiedDestination], str | None] | None = None,
    require_peer_ip: bool = True,
    allowed_ports: frozenset[int] = _DEFAULT_ALLOWED_PORTS,
    max_redirects: int = 3,
    timeout: float = 5.0,
) -> requests.Response:
    """Fetch URL with DNS validation, connection-time verification, and per-hop redirect validation."""
    owns_session = session is None
    http = session or requests.Session()
    current_url = url

    try:
        for _hop in range(max_redirects + 1):
            dest = resolve_and_validate_destination(
                current_url,
                allowed_ports=allowed_ports,
                resolver=resolver,
            )
            resp = http.get(
                current_url,
                allow_redirects=False,
                timeout=timeout,
                stream=True,
            )

            # Connection-time destination check: fail closed if peer address is unverified or mismatched.
            connected_ip = (
                peer_ip_getter(resp, dest)
                if peer_ip_getter is not None
                else _extract_peer_ip(resp)
            )
            if connected_ip is None:
                if require_peer_ip:
                    if hasattr(resp, "close"):
                        resp.close()
                    raise SSRFBlockedError("Unable to verify connected peer IP (failing closed)")
            else:
                try:
                    verify_connected_peer(dest, connected_ip)
                except Exception:
                    if hasattr(resp, "close"):
                        resp.close()
                    raise

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                if hasattr(resp, "close"):
                    resp.close()
                if not location:
                    raise SSRFBlockedError("Redirect missing Location header")
                next_url = urllib.parse.urljoin(current_url, location)
                if dest.scheme == "https" and next_url.lower().startswith("http://"):
                    raise SSRFBlockedError("HTTPS-to-HTTP redirect downgrade blocked")
                current_url = next_url
                continue

            return resp

        raise SSRFBlockedError(f"Exceeded maximum redirects ({max_redirects})")
    except Exception:
        if owns_session:
            http.close()
        raise


def _extract_peer_ip(resp: requests.Response) -> str | None:
    """Best-effort inspection of connected socket peer IP from urllib3 raw connection."""
    try:
        sock = getattr(getattr(resp.raw, "_connection", None), "sock", None)
        if sock is not None and hasattr(sock, "getpeername"):
            peer = sock.getpeername()
            if isinstance(peer, tuple) and peer:
                return str(peer[0])
    except Exception:
        pass
    return None
