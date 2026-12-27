"""P8: Bounded proxy-observed network egress monitoring and explainable risk scoring."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import threading
from typing import Any
import urllib.parse


@dataclass(frozen=True)
class EgressEvent:
    event_id: str
    timestamp: str
    principal_id: str
    destination: str
    host: str
    scheme: str
    verdict: str  # "ALLOW" | "ASK" | "BLOCK"
    reason: str
    indicators: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.event_id,
            "timestamp": self.timestamp,
            "agent_id": self.principal_id,
            "destination": self.destination,
            "host": self.host,
            "protocol": self.scheme.upper(),
            "verdict": self.verdict,
            "reason": self.reason,
            "indicators": list(self.indicators),
        }


def analyze_destination_indicators(destination: str) -> tuple[str, ...]:
    """Identify deterministic SSRF / suspicious egress indicators (advisory)."""
    indicators: list[str] = []
    try:
        parsed = urllib.parse.urlparse(destination.strip())
    except Exception:
        return ("malformed_url",)

    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme not in ("http", "https"):
        indicators.append(f"unusual_scheme:{parsed.scheme or 'none'}")
    if host in ("localhost", "metadata.google.internal"):
        indicators.append("internal_hostname")
    if parsed.port and parsed.port not in (80, 443):
        indicators.append(f"nonstandard_port:{parsed.port}")
    try:
        ip = ipaddress.ip_address(host)
        mapped = getattr(ip, "ipv4_mapped", None)
        check_ip = mapped if mapped is not None else ip
        if check_ip.is_loopback:
            indicators.append("ip_loopback")
        if check_ip.is_link_local:
            indicators.append("ip_link_local_metadata")
        if check_ip.is_private:
            indicators.append("ip_private_rfc1918")
    except ValueError:
        pass
    return tuple(indicators)


class NetworkEgressMonitor:
    """Thread-safe bounded ring buffer of proxy-observed network egress events."""

    def __init__(self, *, max_events: int = 500) -> None:
        self._lock = threading.Lock()
        self._events: deque[EgressEvent] = deque(maxlen=max(10, int(max_events)))
        self._seq = 0

    def record(
        self,
        *,
        principal_id: str,
        destination: str,
        verdict: str,
        reason: str,
    ) -> EgressEvent:
        parsed = urllib.parse.urlparse(destination.strip())
        indicators = analyze_destination_indicators(destination)
        with self._lock:
            self._seq += 1
            ev = EgressEvent(
                event_id=f"eg-{self._seq}",
                timestamp=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                principal_id=principal_id,
                destination=destination.strip()[:300],
                host=(parsed.hostname or "unknown").lower(),
                scheme=(parsed.scheme or "unknown").lower(),
                verdict=verdict.upper(),
                reason=reason[:200],
                indicators=indicators,
            )
            self._events.append(ev)
            return ev

    def list_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            items = list(self._events)[-lim:]
        return [e.to_dict() for e in reversed(items)]


def compute_explainable_risk_score(
    *,
    blocked_calls: int = 0,
    ask_calls: int = 0,
    tainted_external_attempts: int = 0,
    blocked_egress: int = 0,
    privilege_escalation_attempts: int = 0,
    injection_signals: int = 0,
) -> dict[str, Any]:
    """Deterministic, explainable advisory risk score (0-100). Never grants permissions."""
    factors: list[dict[str, Any]] = []
    score = 0

    def _add(name: str, count: int, weight: int, cap: int) -> None:
        nonlocal score
        if count <= 0:
            return
        pts = min(cap, count * weight)
        score += pts
        factors.append({"factor": name, "count": count, "points": pts})

    _add("tainted_external_attempts", tainted_external_attempts, 25, 50)
    _add("privilege_escalation_attempts", privilege_escalation_attempts, 25, 50)
    _add("blocked_egress", blocked_egress, 20, 40)
    _add("injection_signals", injection_signals, 15, 30)
    _add("blocked_calls", blocked_calls, 10, 30)
    _add("ask_calls", ask_calls, 5, 15)

    score = min(100, score)
    if score >= 75:
        level, rec = "CRITICAL", "recommend_suspend"
    elif score >= 50:
        level, rec = "HIGH", "tighten_to_ask"
    elif score >= 25:
        level, rec = "MEDIUM", "monitor_closely"
    else:
        level, rec = "LOW", "normal_policy"

    return {
        "risk_score": score,
        "risk_level": level,
        "recommendation": rec,
        "factors": factors,
        "advisory_only": True,
        "can_authorize": False,
        "observed_only": True,
        "unobserved_surfaces": ["os_syscalls", "unproxied_sockets", "unwrapped_subprocesses"],
    }
