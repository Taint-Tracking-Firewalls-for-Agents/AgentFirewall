"""Audit logging, allowlisted secret redaction, and HMAC chaining."""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import threading
from typing import Any

from agent.config import get_config_value
from firewall.labels import Decision, Verdict

_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bnvapi-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}"),
    re.compile(r"\bAIza[A-Za-z0-9_\-]{16,}"),
    re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"),
    re.compile(r'(?i)(password|api[_-]?key|secret|token)\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|\S+)'),
)
_PAYLOAD_HASH_KEYS = frozenset({"body", "text", "cmd", "data", "content"})
_GENESIS_HASH = "0" * 64


def _scrub_secret_text(value: str) -> str:
    """Replace embedded API keys, URL userinfo, or credentials inside text values."""
    scrubbed = value.replace("\r", " ").replace("\n", " ")
    for idx, pat in enumerate(_SECRET_PATTERNS):
        if idx == 6:
            scrubbed = pat.sub(r"\1[REDACTED_SECRET]@", scrubbed)
        elif idx == 7:
            scrubbed = pat.sub(r"\1=[REDACTED_SECRET]", scrubbed)
        else:
            scrubbed = pat.sub("[REDACTED_SECRET]", scrubbed)
    return scrubbed


def _scrub_value(key: str, val: Any) -> Any:
    """Recursively redact sensitive keys, nested dicts/lists, and secret patterns."""
    if key.lower() in _PAYLOAD_HASH_KEYS:
        s_val = "" if val is None else str(val)
        return {
            "redacted": True,
            "length": len(s_val),
            "sha256": hashlib.sha256(s_val.encode("utf-8")).hexdigest(),
        }
    if isinstance(val, dict):
        return {_scrub_secret_text(str(k)): _scrub_value(str(k), v) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_value("", item) for item in val]
    if val is None or isinstance(val, (bool, int, float)):
        return val
    return _scrub_secret_text(str(val))


def _scrub_args(args: dict[str, Any]) -> dict[str, Any]:
    """Redact free-text payload fields and secret patterns for persisted audit logs."""
    if not args:
        return {}
    return {_scrub_secret_text(str(k)): _scrub_value(str(k), v) for k, v in args.items()}


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class AuditLog:
    """Records firewall decisions in memory and tamper-evident redacted JSONL files."""

    def __init__(self, path: str | Path | None = None, hmac_key: bytes | str | None = None) -> None:
        self.path = Path(path) if path else None
        self.entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = _GENESIS_HASH

        if hmac_key is not None:
            key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
            if not key_bytes:
                raise ValueError("hmac_key must not be empty")
            self._hmac_key = key_bytes
        else:
            env_key = get_config_value("AUDIT_HMAC_KEY")
            self._hmac_key = env_key.encode("utf-8") if env_key else secrets.token_bytes(32)

        if self.path and self.path.is_file():
            self._resume_chain_state()

    def _resume_chain_state(self) -> None:
        """Continue sequence number and prev_hash when appending to an existing log."""
        if not self.path:
            return
        last_line: str | None = None
        last_seq = 0
        with open(self.path, "r", encoding="utf-8") as f:
            for raw in f:
                stripped = raw.strip()
                if not stripped:
                    continue
                last_line = stripped
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed.get("seq"), int):
                        last_seq = parsed["seq"]
                except json.JSONDecodeError:
                    pass
        if last_line is not None:
            self._seq = last_seq
            self._prev_hash = hashlib.sha256(last_line.encode("utf-8")).hexdigest()

    def record(self, decision: Decision) -> None:
        """Record redacted decision in memory and append HMAC-chained JSONL if configured."""
        scrubbed_args = _scrub_args(decision.call.args)
        scrubbed_reason = _scrub_secret_text(decision.reason)

        with self._lock:
            self._seq += 1
            body = {
                "seq": self._seq,
                "verdict": decision.verdict.value,
                "tool": _scrub_secret_text(decision.call.name),
                "args": scrubbed_args,
                "rule_id": _scrub_secret_text(decision.rule_id),
                "reason": scrubbed_reason,
                "tainted_by": list(decision.tainted_by),
                "prev_hash": self._prev_hash,
            }
            tag = hmac.new(
                self._hmac_key,
                _canonical_json(body).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            entry = {**body, "hmac": tag}
            line = json.dumps(entry, ensure_ascii=True)
            self._prev_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
            self.entries.append(entry)

            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
                    f.flush()

    @staticmethod
    def verify_chain(path: str | Path, hmac_key: bytes | str) -> bool:
        """Verify sequential order, SHA-256 hash links, and HMAC tags line-by-line."""
        key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
        if not key_bytes:
            return False
        log_path = Path(path)
        if not log_path.is_file():
            return False

        expected_prev = _GENESIS_HASH
        expected_seq = 0
        count = 0

        with open(log_path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                count += 1
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return False

                expected_seq += 1
                if entry.get("seq") != expected_seq or entry.get("prev_hash") != expected_prev:
                    return False

                tag = entry.get("hmac")
                if not isinstance(tag, str):
                    return False

                body = {k: v for k, v in entry.items() if k != "hmac"}
                computed = hmac.new(
                    key_bytes,
                    _canonical_json(body).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(tag, computed):
                    return False

                expected_prev = hashlib.sha256(line.encode("utf-8")).hexdigest()

        return count > 0

    @staticmethod
    def explain(decision: Decision) -> str:
        """Return a redacted plain sentence explaining the decision."""
        tool = decision.call.name
        clean_reason = _scrub_secret_text(decision.reason)
        if decision.verdict == Verdict.ALLOW:
            return f"ALLOWED {tool}: {clean_reason}."

        args_parts: list[str] = []
        for k, v in (decision.call.args or {}).items():
            if k.lower() in _PAYLOAD_HASH_KEYS:
                s_val = "" if v is None else str(v)
                digest = hashlib.sha256(s_val.encode("utf-8")).hexdigest()[:8]
                args_parts.append(f"{k}=[REDACTED:{len(s_val)}B:{digest}]")
            else:
                s = _scrub_secret_text(str(v))
                if len(s) > 40:
                    s = s[:37] + "..."
                args_parts.append(f"{k}={s}")
        short_args = ", ".join(args_parts)

        return (
            f"{decision.verdict.value} {tool} ({short_args}) by rule "
            f"{decision.rule_id}: {clean_reason}."
        )
