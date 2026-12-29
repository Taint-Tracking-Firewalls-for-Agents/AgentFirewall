"""Consumer AI Web Protection registry & sanitized telemetry store.

Tracks metadata-only protection status and sanitized security events reported by
the AgentFirewall Manifest V3 browser extension across supported consumer AI web
interfaces (ChatGPT, Claude, Google Gemini, Microsoft Copilot).

Security invariants:
- Structurally refuses raw prompt text, secrets, files, or conversation content
  (Pydantic extra="forbid" with explicit metadata-only fields).
- Zero external network calls and zero provider API keys/subscriptions required.
- Does not claim visibility into provider-side inference or closed mobile apps.
- Bounded in-memory event ring buffer (oldest evicted).
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from threading import RLock
import time
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from firewall.audit import scrub_secret_text

SUPPORTED_CONSUMER_PROVIDERS: tuple[dict[str, Any], ...] = (
    {
        "id": "chatgpt",
        "name": "ChatGPT",
        "origins": ["https://chatgpt.com", "https://chat.openai.com"],
        "tier_support": "Free & paid consumer accounts (no API key required)",
        "surface": "Browser web UI (MV3 extension)",
        "limitations": "Web UI only; native desktop/mobile apps and server-side inference are outside browser boundary.",
    },
    {
        "id": "claude",
        "name": "Claude",
        "origins": ["https://claude.ai"],
        "tier_support": "Free & paid consumer accounts (no Claude Code or API key required)",
        "surface": "Browser web UI (MV3 extension)",
        "limitations": "Web UI only; native desktop/mobile apps and server-side inference are outside browser boundary.",
    },
    {
        "id": "gemini",
        "name": "Google Gemini",
        "origins": ["https://gemini.google.com"],
        "tier_support": "Free & paid consumer accounts (no API key required)",
        "surface": "Browser web UI (MV3 extension)",
        "limitations": "Web UI only; native mobile apps and server-side inference are outside browser boundary.",
    },
    {
        "id": "copilot",
        "name": "Microsoft Copilot",
        "origins": ["https://copilot.microsoft.com", "https://copilot.com"],
        "tier_support": "Consumer Microsoft Copilot web UI (no paid API key required)",
        "surface": "Browser web UI (MV3 extension)",
        "limitations": (
            "Covers consumer copilot.microsoft.com / copilot.com web UI only; "
            "enterprise Microsoft 365 Copilot, GitHub Copilot IDE extensions, and mobile apps are separate surfaces."
        ),
    },
)

PROVIDER_IDS: frozenset[str] = frozenset(p["id"] for p in SUPPORTED_CONSUMER_PROVIDERS)

CONSUMER_AI_SCOPE_MATRIX: tuple[dict[str, str], ...] = (
    {
        "surface": "Supported web UIs (ChatGPT, Claude, Gemini, Consumer Copilot)",
        "classification": "SUPPORTED (LOCAL-FIRST MV3)",
        "notes": "Pre-submission prompt, paste, URL, encoding, and browser-accessible file inspection.",
    },
    {
        "surface": "Provider-side model execution / backend inference",
        "classification": "UNSUPPORTED",
        "notes": "AgentFirewall never claims visibility into or control over external AI provider backends.",
    },
    {
        "surface": "Native consumer mobile apps (iOS / Android)",
        "classification": "UNSUPPORTED",
        "notes": "Closed mobile sandboxes and TLS pinning prohibit third-party browser extension hooks.",
    },
    {
        "surface": "Universal prompt-injection elimination",
        "classification": "PARTIAL (HEURISTIC + DETERMINISTIC)",
        "notes": "Catches known directives, role spoofing, obfuscation, and encodings; cannot guarantee 100% NL detection.",
    },
)


class ConsumerAIEventIn(BaseModel):
    """Strict metadata-only schema. Raw prompts/secrets/files are rejected."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=64)
    timestamp: str | None = Field(default=None, max_length=64)
    provider_id: Literal["chatgpt", "claude", "gemini", "copilot"]
    surface: Literal["paste", "keydown", "submit", "click", "attachment", "drop", "heartbeat"] = "submit"
    verdict: Literal["ALLOW", "ASK", "BLOCK"] = "ALLOW"
    action: str = Field(default="flagged", min_length=1, max_length=32)
    rule_ids: list[Annotated[str, Field(max_length=80)]] = Field(default_factory=list, max_length=12)
    categories: list[Annotated[str, Field(max_length=32)]] = Field(default_factory=list, max_length=8)
    finding_count: int = Field(default=0, ge=0, le=500)
    summary: str = Field(default="", max_length=160)
    enabled: bool | None = None
    compatible: bool | None = None
    composer_found: bool | None = None
    send_button_found: bool | None = None
    file_input_found: bool | None = None
    extension_version: str | None = Field(default=None, max_length=24)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ConsumerAIRegistry:
    """Thread-safe metadata-only registry for consumer AI web protection."""

    def __init__(self, max_events: int = 200, max_events_per_minute: int = 60) -> None:
        self._lock = RLock()
        self._events: deque[dict[str, Any]] = deque(maxlen=max(10, int(max_events)))
        self._max_per_min = max(1, int(max_events_per_minute))
        self._rate_windows: dict[str, deque[float]] = {}
        self._state: dict[str, dict[str, Any]] = {
            p["id"]: {
                "enabled": True,
                "extension_connected": False,
                "compatible": None,
                "composer_found": None,
                "send_button_found": None,
                "file_input_found": None,
                "last_seen": None,
                "extension_version": None,
                "blocks": 0,
                "asks": 0,
                "allows": 0,
                "attachments_checked": 0,
            }
            for p in SUPPORTED_CONSUMER_PROVIDERS
        }

    def allow_principal(self, principal_id: str) -> bool:
        """Sliding-window 60s rate limit to prevent audit-log/ring-buffer flooding."""
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            win = self._rate_windows.setdefault(principal_id, deque())
            while win and win[0] < cutoff:
                win.popleft()
            if len(win) >= self._max_per_min:
                return False
            win.append(now)
            return True

    def record_event(self, payload: ConsumerAIEventIn) -> dict[str, Any]:
        ts = payload.timestamp or _now_iso()
        clean_rules = [scrub_secret_text(str(r))[:80] for r in payload.rule_ids[:12]]
        clean_cats = [scrub_secret_text(str(c))[:32] for c in payload.categories[:8]]
        clean_summary = scrub_secret_text(payload.summary)[:160]
        record = {
            "event_id": payload.event_id,
            "timestamp": ts,
            "provider_id": payload.provider_id,
            "surface": payload.surface,
            "verdict": payload.verdict,
            "action": scrub_secret_text(payload.action)[:32],
            "rule_ids": clean_rules,
            "categories": clean_cats,
            "finding_count": int(payload.finding_count),
            "summary": clean_summary,
            "local_only_source": True,
        }
        with self._lock:
            st = self._state[payload.provider_id]
            st["extension_connected"] = True
            st["last_seen"] = ts
            if payload.enabled is not None:
                st["enabled"] = bool(payload.enabled)
            if payload.compatible is not None:
                st["compatible"] = bool(payload.compatible)
            if payload.composer_found is not None:
                st["composer_found"] = bool(payload.composer_found)
            if payload.send_button_found is not None:
                st["send_button_found"] = bool(payload.send_button_found)
            if payload.file_input_found is not None:
                st["file_input_found"] = bool(payload.file_input_found)
            if payload.extension_version:
                st["extension_version"] = payload.extension_version[:24]

            if payload.surface != "heartbeat":
                if payload.verdict == "BLOCK":
                    st["blocks"] += 1
                elif payload.verdict == "ASK":
                    st["asks"] += 1
                else:
                    st["allows"] += 1
                if payload.surface in ("attachment", "drop"):
                    st["attachments_checked"] += 1
                self._events.appendleft(record)
        return record

    def status(self, limit: int = 25) -> dict[str, Any]:
        capped = max(1, min(int(limit), 100))
        with self._lock:
            providers_out = []
            any_connected = False
            total_blocks = 0
            total_asks = 0
            for spec in SUPPORTED_CONSUMER_PROVIDERS:
                pid = spec["id"]
                st = dict(self._state[pid])
                if st["extension_connected"]:
                    any_connected = True
                total_blocks += int(st["blocks"])
                total_asks += int(st["asks"])
                if not st["extension_connected"]:
                    protection_state = "extension_ready"
                elif not st["enabled"]:
                    protection_state = "paused"
                elif st["compatible"] is False:
                    protection_state = "check_ui"
                else:
                    protection_state = "protected"
                providers_out.append({
                    **spec,
                    **st,
                    "protection_state": protection_state,
                })
            recent = list(self._events)[:capped]

        return {
            "extension_connected": any_connected,
            "requires_api_key": False,
            "requires_paid_subscription": False,
            "raw_prompts_stored": False,
            "providers": providers_out,
            "totals": {
                "providers_supported": len(SUPPORTED_CONSUMER_PROVIDERS),
                "blocks": total_blocks,
                "asks": total_asks,
                "events_buffered": len(recent),
            },
            "recent_events": recent,
            "scope_matrix": list(CONSUMER_AI_SCOPE_MATRIX),
        }
