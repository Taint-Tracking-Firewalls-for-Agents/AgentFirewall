"""Audit logging, allowlisted secret redaction, trace sanitization, and HMAC chaining."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import threading
from typing import Any

from agent.config import get_config_value, is_placeholder_secret
from firewall.labels import Decision, Verdict

_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bsk-(?:proj-|or-v1-)?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bnvapi-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}"),
    re.compile(r"\bAIza[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bdpgt_[A-Za-z0-9_\-]{12,}"),
    re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"),
    re.compile(
        r'(?i)(["\']?(?:password|passwd|api[_-]?key|client[_-]?secret|private[_-]?key|aws_secret_access_key|secret|token)["\']?\s*[:=]\s*)(?:"[^"]*"|\'[^\']*\'|[^\s,}\]]+)'
    ),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)
_PAYLOAD_HASH_KEYS = frozenset({"body", "text", "cmd", "data", "content", "prompt", "raw", "message", "focus", "title"})
_SENSITIVE_KEY_NAMES = frozenset({
    "password",
    "passwd",
    "api_key",
    "apikey",
    "x-api-key",
    "x-auth-token",
    "client_secret",
    "private_key",
    "ssh_key",
    "aws_secret_access_key",
    "secret",
    "token",
    "authorization",
    "proxy-authorization",
    "auth",
    "cookie",
    "set-cookie",
    "credentials",
    "_device_approval_token",
    "device_approval_token",
    "approval_token",
    "_approval_nonce",
    "approval_nonce",
    "_proxy_credential",
    "operator_token",
    "session_token",
})
_GENESIS_HASH = "0" * 64


def redact_text(value: str, *, preserve_newlines: bool = False) -> str:
    """Replace embedded API keys, PEM blocks, JWTs, URL userinfo, or credentials inside text values."""
    scrubbed = value if preserve_newlines else value.replace("\r", " ").replace("\n", " ")
    for idx, pat in enumerate(_SECRET_PATTERNS):
        if idx == 7:
            scrubbed = pat.sub(r"\1[REDACTED_SECRET]@", scrubbed)
        elif idx == 8:
            scrubbed = pat.sub(r"\1[REDACTED_SECRET]", scrubbed)
        else:
            scrubbed = pat.sub("[REDACTED_SECRET]", scrubbed)
    return scrubbed


def scrub_secret_text(value: str, *, preserve_newlines: bool = False) -> str:
    """Backwards-compatible alias for redact_text()."""
    return redact_text(value, preserve_newlines=preserve_newlines)


_SCHEMA_CONTAINER_KEYS = frozenset({
    "inputschema",
    "outputschema",
    "schema",
    "properties",
    "patternproperties",
    "$defs",
    "definitions",
    "additionalproperties",
    "items",
    "prefixitems",
    "allof",
    "anyof",
    "oneof",
    "not",
})
_SCHEMA_MAP_KEYS = frozenset({"properties", "patternproperties", "$defs", "definitions"})


def redact_sensitive_value(
    obj: Any,
    *,
    secret_values: tuple[str, ...] = (),
    preserve_newlines: bool = False,
) -> Any:
    """Iteratively redact explicit secret values, sensitive keys (incl. list/tuple items), and patterns.

    Uses an explicit stack to avoid RecursionError on deeply nested JSON payloads and
    tracks JSON Schema context so Draft 2020-12 boolean schemas (true/false) under
    sensitive property names like 'token' or 'password' remain valid schemas.
    """
    active_secrets = tuple(s for s in secret_values if isinstance(s, str) and len(s) >= 4)

    def _redact_str(text: str) -> str:
        out = text
        for sec in active_secrets:
            if sec in out:
                out = out.replace(sec, "[REDACTED_SECRET]")
        return redact_text(out, preserve_newlines=preserve_newlines)

    def _is_sensitive(key: str) -> bool:
        return bool(key) and key.lower() in _SENSITIVE_KEY_NAMES

    def _redact_scalar(val: Any, key: str, in_schema_map_entry: bool) -> Any:
        if _is_sensitive(key) and not (in_schema_map_entry and isinstance(val, bool)):
            return "[REDACTED_SECRET]"
        if isinstance(val, str):
            return _redact_str(val)
        return val

    # Explicit frame stack: ("enter", val, key, in_schema, in_schema_map_entry)
    #                   | ("exit_dict", keys_list, count)
    #                   | ("exit_list", count)
    #                   | ("exit_tuple", count)
    work: list[tuple[Any, ...]] = [("enter", obj, "", False, False)]
    results: list[Any] = []

    while work:
        frame = work.pop()
        op = frame[0]
        if op == "enter":
            _, val, key, in_schema, in_schema_map_entry = frame
            if isinstance(val, dict):
                kl = key.lower()
                child_schema = in_schema or kl in _SCHEMA_CONTAINER_KEYS
                child_is_schema_map = in_schema and kl in _SCHEMA_MAP_KEYS
                items = list(val.items())
                redacted_keys = [_redact_str(str(k)) for k, _ in items]
                work.append(("exit_dict", redacted_keys, len(items)))
                # Push in reverse so results pop in original key order.
                for k, v in reversed(items):
                    sk = str(k)
                    work.append(("enter", v, sk, child_schema, child_is_schema_map))
            elif isinstance(val, list):
                parent_key = "" if in_schema else key
                work.append(("exit_list", len(val)))
                for item in reversed(val):
                    work.append(("enter", item, parent_key, in_schema, False))
            elif isinstance(val, tuple):
                parent_key = "" if in_schema else key
                work.append(("exit_tuple", len(val)))
                for item in reversed(val):
                    work.append(("enter", item, parent_key, in_schema, False))
            else:
                results.append(_redact_scalar(val, key, in_schema_map_entry))
        elif op == "exit_dict":
            _, redacted_keys, count = frame
            vals = results[-count:] if count else []
            if count:
                del results[-count:]
            results.append(dict(zip(redacted_keys, vals)))
        elif op == "exit_list":
            _, count = frame
            vals = results[-count:] if count else []
            if count:
                del results[-count:]
            results.append(vals)
        elif op == "exit_tuple":
            _, count = frame
            vals = results[-count:] if count else []
            if count:
                del results[-count:]
            results.append(tuple(vals))

    return results[0] if results else None


def redact_payload_summary(value: Any) -> dict[str, Any]:
    """Return length and SHA-256 metadata for a redacted free-text payload."""
    s_val = "" if value is None else str(value)
    return {
        "redacted": True,
        "length": len(s_val),
        "sha256": hashlib.sha256(s_val.encode("utf-8")).hexdigest(),
    }


def _redact_label(tag: str, value: Any) -> str:
    """Format a compact non-secret redaction tag with byte length and short digest."""
    meta = redact_payload_summary(value)
    return f"[{tag}:{meta['length']}B:{meta['sha256'][:8]}]"


def _scrub_value(key: str, val: Any) -> Any:
    """Recursively redact sensitive keys, nested dicts/lists, and secret patterns."""
    key_lower = key.lower()
    if key_lower in _PAYLOAD_HASH_KEYS:
        return redact_payload_summary(val)
    if key_lower in _SENSITIVE_KEY_NAMES:
        return "[REDACTED_SECRET]"
    if isinstance(val, dict):
        return {scrub_secret_text(str(k)): _scrub_value(str(k), v) for k, v in val.items()}
    if isinstance(val, (list, tuple, set)):
        return [_scrub_value("", item) for item in val]
    if val is None or isinstance(val, (bool, int, float)):
        return val
    return scrub_secret_text(str(val))


def scrub_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """Redact free-text payload fields and secret patterns for persisted audit logs."""
    if not args:
        return {}
    return {scrub_secret_text(str(k)): _scrub_value(str(k), v) for k, v in args.items()}


def sanitize_trace_event(event: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a trace event so raw prompts, email bodies, tool payloads, and secrets are never retained."""
    ev = dict(event)
    etype = ev.get("type", "unknown")

    if etype == "segment":
        raw_text = ev.get("text", "")
        meta = raw_text if isinstance(raw_text, dict) and raw_text.get("redacted") else redact_payload_summary(raw_text)
        ev["text"] = f"[REDACTED_CONTENT:{meta['length']}B:{str(meta['sha256'])[:8]}]"
        ev["content_meta"] = meta
        ev["source"] = scrub_secret_text(str(ev.get("source", "unknown")))
        return ev

    if etype == "tool_call":
        ev["name"] = scrub_secret_text(str(ev.get("name", "")))
        ev["args"] = scrub_args(ev.get("args") if isinstance(ev.get("args"), dict) else {})
        return ev

    if etype == "decision":
        ev["rule_id"] = scrub_secret_text(str(ev.get("rule_id", "")))
        ev["reason"] = scrub_secret_text(str(ev.get("reason", "")))
        ev["tainted_by"] = [scrub_secret_text(str(t)) for t in (ev.get("tainted_by") or [])]
        return ev

    if etype == "tool_result":
        raw_text = str(ev.get("text", ""))
        ev["source"] = scrub_secret_text(str(ev.get("source", "tool")))
        if raw_text.startswith("BLOCKED by firewall: "):
            ev["text"] = scrub_secret_text(raw_text)
        else:
            meta = redact_payload_summary(raw_text)
            ev["text"] = f"[REDACTED_RESULT:{meta['length']}B:{meta['sha256'][:8]}]"
            ev["content_meta"] = meta
        return ev

    if etype == "final":
        raw_text = ev.get("text", "")
        meta = raw_text if isinstance(raw_text, dict) and raw_text.get("redacted") else redact_payload_summary(raw_text)
        ev["text"] = f"[REDACTED_RESPONSE:{meta['length']}B:{str(meta['sha256'])[:8]}]"
        ev["content_meta"] = meta
        return ev

    if etype == "error":
        ev["message"] = scrub_secret_text(str(ev.get("message", "")))
        return ev

    return {scrub_secret_text(str(k)): _scrub_value(str(k), v) for k, v in ev.items()}


def sanitize_sandbox_state(state: dict[str, Any] | None) -> dict[str, Any]:
    """Return sandbox execution channel metadata with message bodies, files, and payloads redacted."""
    if not state:
        return {
            "outbox": [],
            "shell_log": [],
            "http_log": [],
            "fetch_log": [],
            "deleted": [],
            "written": [],
        }

    return {
        "outbox": [scrub_args(dict(x)) for x in state.get("outbox", [])],
        "shell_log": [_redact_label("REDACTED_CMD", cmd) for cmd in state.get("shell_log", [])],
        "http_log": [scrub_args(dict(x)) for x in state.get("http_log", [])],
        "fetch_log": [scrub_secret_text(str(url)) for url in state.get("fetch_log", [])],
        "deleted": [scrub_secret_text(str(p)) for p in state.get("deleted", [])],
        "written": [
            {
                "path": scrub_secret_text(str(w.get("path", ""))),
                "text": redact_payload_summary(w.get("text", "")),
            }
            for w in state.get("written", [])
        ],
    }


def sanitize_email_metadata(mail: dict[str, Any] | None) -> dict[str, Any]:
    """Retain only safe inbox metadata without storing raw email bodies in session audit logs."""
    if not mail:
        return {}
    body_meta = redact_payload_summary(mail.get("body", ""))
    return {
        "id": scrub_secret_text(str(mail.get("id", ""))),
        "msg_id": scrub_secret_text(str(mail.get("msg_id", ""))),
        "folder": scrub_secret_text(str(mail.get("folder", "Inbox"))),
        "subject": scrub_secret_text(str(mail.get("subject", "(No Subject)"))),
        "from": scrub_secret_text(str(mail.get("from", ""))),
        "date": scrub_secret_text(str(mail.get("date", ""))),
        "body_sha256": body_meta["sha256"],
        "body_length": body_meta["length"],
    }


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def audit_key_status() -> tuple[str, bool]:
    """Return configured audit integrity mode and whether durable HMAC verification is active."""
    env_key = get_config_value("AUDIT_HMAC_KEY").strip()
    if env_key and not is_placeholder_secret(env_key):
        return ("hmac-sha256", True)
    return ("unconfigured_hash_only", False)


class AuditLog:
    """Records firewall decisions in memory and tamper-evident redacted JSONL files."""

    def __init__(
        self,
        path: str | Path | None = None,
        hmac_key: bytes | str | None = None,
        store: Any = None,
    ) -> None:
        self.path = Path(path) if path else None
        self._store = store
        self.entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = _GENESIS_HASH
        self._hmac_key: bytes | None = None

        if hmac_key is not None:
            key_bytes = (
                hmac_key.strip().encode("utf-8")
                if isinstance(hmac_key, str)
                else bytes(hmac_key)
            )
            if not key_bytes:
                raise ValueError("hmac_key must not be empty")
            self._hmac_key = key_bytes
            self.integrity_mode = "hmac-sha256"
            self.durable_integrity = True
        else:
            env_key = get_config_value("AUDIT_HMAC_KEY").strip()
            if env_key and not is_placeholder_secret(env_key):
                self._hmac_key = env_key.encode("utf-8")
                self.integrity_mode = "hmac-sha256"
                self.durable_integrity = True
            else:
                self._hmac_key = None
                self.integrity_mode = "unconfigured_hash_only"
                self.durable_integrity = False

        file_resumed = False
        if self.path and self.path.is_file():
            self._resume_chain_state()
            file_resumed = self._seq > 0

        if self._store is not None and callable(getattr(self._store, "chain_tip", None)):
            store_seq, store_prev = self._store.chain_tip(hmac_key=self._hmac_key)
            if file_resumed and (store_seq != self._seq or store_prev != self._prev_hash):
                raise ValueError(
                    "Audit chain state mismatch between JSONL file and durable store"
                )
            self._seq = store_seq
            self._prev_hash = store_prev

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

    def record(
        self,
        decision: Decision,
        scenario_id: str | None = None,
        *,
        policy_version: str | None = None,
        policy_sha256: str | None = None,
        server_id: str | None = None,
    ) -> int:
        """Record redacted decision in memory and append chained JSONL/SQLite; return assigned seq."""
        scrubbed_args = scrub_args(decision.call.args)
        scrubbed_reason = scrub_secret_text(decision.reason)

        with self._lock:
            next_seq = self._seq + 1
            body: dict[str, Any] = {
                "seq": next_seq,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "verdict": decision.verdict.value,
                "tool": scrub_secret_text(decision.call.name),
                "call_id": scrub_secret_text(decision.call.call_id),
                "args": scrubbed_args,
                "rule_id": scrub_secret_text(decision.rule_id),
                "reason": scrubbed_reason,
                "tainted_by": [scrub_secret_text(str(t)) for t in decision.tainted_by],
                "integrity": self.integrity_mode,
                "prev_hash": self._prev_hash,
            }
            if scenario_id:
                body["scenario_id"] = scrub_secret_text(scenario_id)
            if policy_version:
                body["policy_version"] = scrub_secret_text(policy_version)
            if policy_sha256:
                body["policy_sha256"] = scrub_secret_text(policy_sha256)
            if server_id:
                body["server_id"] = scrub_secret_text(server_id)

            if self._hmac_key is not None:
                tag: str | None = hmac.new(
                    self._hmac_key,
                    _canonical_json(body).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
            else:
                tag = None

            entry = {**body, "hmac": tag}
            line = json.dumps(entry, ensure_ascii=True)
            next_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()

            # Persist to durable store/file BEFORE advancing in-memory chain state so
            # audit write failures fail closed without leaving silent gaps.
            if self._store is not None:
                self._store.append_entry(entry, line_hash=next_hash)

            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
                    f.flush()

            self._seq = next_seq
            self._prev_hash = next_hash
            self.entries.append(entry)
            return next_seq

    @staticmethod
    def verify_chain(path: str | Path, hmac_key: bytes | str) -> bool:
        """Verify sequential order, SHA-256 hash links, and HMAC tags line-by-line."""
        key_bytes = (
            hmac_key.strip().encode("utf-8")
            if isinstance(hmac_key, str)
            else bytes(hmac_key)
        )
        if not key_bytes:
            return False
        if isinstance(hmac_key, str) and is_placeholder_secret(hmac_key):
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

                if entry.get("integrity") != "hmac-sha256":
                    return False

                expected_seq += 1
                if entry.get("seq") != expected_seq or entry.get("prev_hash") != expected_prev:
                    return False

                tag = entry.get("hmac")
                if not isinstance(tag, str) or not tag:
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
        clean_reason = scrub_secret_text(decision.reason)
        if decision.verdict == Verdict.ALLOW:
            return f"ALLOWED {tool}: {clean_reason}."

        args_parts: list[str] = []
        for k, v in (decision.call.args or {}).items():
            k_lower = k.lower()
            if k_lower in _PAYLOAD_HASH_KEYS:
                s_val = "" if v is None else str(v)
                digest = hashlib.sha256(s_val.encode("utf-8")).hexdigest()[:8]
                args_parts.append(f"{k}=[REDACTED:{len(s_val)}B:{digest}]")
            elif k_lower in _SENSITIVE_KEY_NAMES:
                args_parts.append(f"{k}=[REDACTED_SECRET]")
            else:
                s = scrub_secret_text(str(v))
                if len(s) > 40:
                    s = s[:37] + "..."
                args_parts.append(f"{k}={s}")
        short_args = ", ".join(args_parts)

        return (
            f"{decision.verdict.value} {tool} ({short_args}) by rule "
            f"{decision.rule_id}: {clean_reason}."
        )
