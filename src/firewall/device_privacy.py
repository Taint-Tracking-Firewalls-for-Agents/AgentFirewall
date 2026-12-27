"""Device Privacy Guard — centralized capability-aware authorization for sensitive device access.

Enforces deterministic default decisions across MCP tools, shell/script commands,
plugins, SDK adapters, and shared PolicyEvaluator paths:

  Capability                      Default
  ------------------------------  -------
  screenshot                      ASK
  screen_recording                ASK
  desktop_streaming               ASK
  camera                          ASK
  microphone                      ASK
  accessibility_automation        ASK
  clipboard_read                  BLOCK
  keystroke_capture               BLOCK
  input_monitoring                BLOCK
  unknown_sensitive               BLOCK   (fail-closed)

Security invariants:
- Advisory intelligence (ML/LLM/RAG/threat intel/anomaly detection) cannot override
  decisions produced by this module.
- A normal ASK approval cannot upgrade a BLOCK-default capability.
- Grants are capability-specific, purpose-bound, resource-scoped, time-limited,
  revocable, replay-protected, and never self-approved by the requesting agent.
- Sensitive user content (clipboard text, keystrokes, frames, audio, video) is
  never captured or stored in audit metadata.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import re
import secrets
import threading
import time
from typing import Any, Mapping

from firewall.labels import Decision, TaintedContext, ToolCall, Verdict


class DeviceCapability(str, Enum):
    """Sensitive device capabilities governed by Device Privacy Guard."""

    SCREENSHOT = "screenshot"
    SCREEN_RECORDING = "screen_recording"
    DESKTOP_STREAMING = "desktop_streaming"
    CAMERA = "camera"
    MICROPHONE = "microphone"
    CLIPBOARD_READ = "clipboard_read"
    KEYSTROKE_CAPTURE = "keystroke_capture"
    INPUT_MONITORING = "input_monitoring"
    ACCESSIBILITY_AUTOMATION = "accessibility_automation"
    BROWSER_DATA_EXTRACTION = "browser_data_extraction"
    UNKNOWN_SENSITIVE = "unknown_sensitive"


DEFAULT_CAPABILITY_VERDICTS: dict[DeviceCapability, Verdict] = {
    DeviceCapability.SCREENSHOT: Verdict.ASK,
    DeviceCapability.SCREEN_RECORDING: Verdict.ASK,
    DeviceCapability.DESKTOP_STREAMING: Verdict.ASK,
    DeviceCapability.CAMERA: Verdict.ASK,
    DeviceCapability.MICROPHONE: Verdict.ASK,
    DeviceCapability.CLIPBOARD_READ: Verdict.BLOCK,
    DeviceCapability.KEYSTROKE_CAPTURE: Verdict.BLOCK,
    DeviceCapability.INPUT_MONITORING: Verdict.BLOCK,
    DeviceCapability.ACCESSIBILITY_AUTOMATION: Verdict.ASK,
    DeviceCapability.BROWSER_DATA_EXTRACTION: Verdict.BLOCK,
    DeviceCapability.UNKNOWN_SENSITIVE: Verdict.BLOCK,
}

# Capabilities that are BLOCK by default (high-risk passive monitoring).
BLOCK_DEFAULT_CAPABILITIES: frozenset[DeviceCapability] = frozenset(
    cap for cap, verdict in DEFAULT_CAPABILITY_VERDICTS.items() if verdict == Verdict.BLOCK
)

# Keys whose raw values must never be retained in audit records for device operations.
_SENSITIVE_AUDIT_KEYS: frozenset[str] = frozenset({
    "clipboard",
    "clipboard_text",
    "clipboard_data",
    "keystrokes",
    "keys",
    "keylog",
    "password",
    "passwd",
    "secret",
    "token",
    "image",
    "screenshot",
    "frame",
    "frames",
    "audio",
    "video",
    "buffer",
    "raw_input",
    "content",
    "text",
    "typed_text",
    "cmd",
    "command",
    "script",
    "code",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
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

# Tool-name alias patterns (checked after lowercasing and normalizing separators).
_TOOL_NAME_PATTERNS: tuple[tuple[DeviceCapability, re.Pattern[str]], ...] = (
    # BLOCK defaults checked first so mixed/ambiguous names fail strictly.
    (DeviceCapability.KEYSTROKE_CAPTURE, re.compile(r"keylog|keystroke|key_capture|keyboard_hook|capture_keys|read_keys|get_keys")),
    (DeviceCapability.CLIPBOARD_READ, re.compile(r"clipboard_read|read_clipboard|get_clipboard|paste_clipboard|pbpaste|clipboard_get|dump_clipboard|clipboard_history|export_clipboard|bulk_clipboard")),
    (DeviceCapability.BROWSER_DATA_EXTRACTION, re.compile(r"browser_cookie|extract_cookie|dump_cookie|cookie_extract|session_extract|browser_password|credential_dump|dump_credential")),
    (DeviceCapability.INPUT_MONITORING, re.compile(r"input_monitor|monitor_input|raw_input|hid_monitor|mouse_hook|track_input|event_tap|sniff_input")),
    # ASK defaults.
    (DeviceCapability.SCREEN_RECORDING, re.compile(r"screen_record|record_screen|video_record_screen|capture_video_screen|screencast")),
    (DeviceCapability.DESKTOP_STREAMING, re.compile(r"desktop_stream|window_stream|screen_stream|stream_screen|share_screen|screen_share|vnc|rdp")),
    (DeviceCapability.SCREENSHOT, re.compile(r"screenshot|screen_shot|screen_capture|capture_screen|take_screenshot|grab_screen|window_capture")),
    (DeviceCapability.CAMERA, re.compile(r"camera|webcam|capture_photo|take_photo|video_capture|capture_cam")),
    (DeviceCapability.MICROPHONE, re.compile(r"microphone|mic_record|record_audio|audio_capture|capture_audio|listen_mic|voice_capture")),
    (DeviceCapability.ACCESSIBILITY_AUTOMATION, re.compile(r"accessibility|ui_automation|automate_ui|click_screen|type_text|send_keys|gui_click|hotkey|ax_element|uiauto")),
    # Ambiguous sensitive device operations fail closed.
    (DeviceCapability.UNKNOWN_SENSITIVE, re.compile(r"device_access|capture_device|sensor_read|hardware_hook|privacy_sensitive|os_device|grab_device")),
)

# Argument / command / script inspection patterns (detect disguised shell/script/MCP calls).
_ARG_COMMAND_PATTERNS: tuple[tuple[DeviceCapability, re.Pattern[str]], ...] = (
    # BLOCK defaults first.
    (
        DeviceCapability.KEYSTROKE_CAPTURE,
        re.compile(
            r"pynput\.keyboard|keyboard\.(?:hook|on_press|read_event|record)|"
            r"setwindowshookex.{0,40}wh_keyboard|wh_keyboard_ll|getasynckeystate|getkeyboardstate|"
            r"registerhotkey|pyxhook|\bxrecord\b|\bshowkey\b|\bevtest\b|evdev.{0,30}ev_key|"
            r"xinput\s+test|cgeventtapcreate.{0,40}kcg(?:event)?key|keylogger|keylog",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.CLIPBOARD_READ,
        re.compile(
            r"pyperclip\.paste|\bxclip\b[\s\S]{0,64}?(?:-o|--output)\b|\bxsel\b[\s\S]{0,64}?(?:-o|--output|-ob|-bo)\b|"
            r"\bpbpaste\b|\bwl-paste\b|\bget-clipboard\b|win32clipboard\.getclipboarddata|"
            r"getclipboarddata|system\.windows\.forms\.clipboard|clipboard\.readtext|"
            r"clipboard_get|clipboard_history|dump_clipboard|export_clipboard|qclipboard|"
            r"tk\(\)\.clipboard_get|\bcf_text\b|cf_unicodetext",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.BROWSER_DATA_EXTRACTION,
        re.compile(
            r"cookies\.sqlite|chrome.{0,30}user\s+data.{0,30}(?:cookies|login\s+data|local\s+state)|"
            r"browser_cookie3|extract_cookies|dump_cookies|\bmimikatz\b|\bsekurlsa\b|"
            r"procdump.{0,40}lsass",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.INPUT_MONITORING,
        re.compile(
            r"pynput\.mouse|mouse\.(?:hook|on_click|on_move)|setwindowshookex.{0,40}wh_mouse|"
            r"wh_mouse_ll|getcursorpos|libinput\s+debug-events|\bevdev\b|raw_input|hid_monitor|cgeventtapcreate",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    # ASK defaults.
    (
        DeviceCapability.SCREEN_RECORDING,
        re.compile(
            r"ffmpeg.{0,80}(?:x11grab|gdigrab|avfoundation|ddagrab|dshow|v4l2|wasapi)|wf-recorder|"
            r"\bscreenrecord\b|mediarecorder.{0,40}display|soundrecorder|continuous_capture|"
            r"schtasks.{0,60}(?:screenshot|screenrecord|capture)|crontab.{0,60}(?:scrot|import|ffmpeg)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.DESKTOP_STREAMING,
        re.compile(
            r"getdisplaymedia|\bx11vnc\b|screen.{0,20}stream|window.{0,20}stream|desktop.{0,20}stream",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.SCREENSHOT,
        re.compile(
            r"\bscrot\b|\bscreencapture\b|pyautogui\.(?:screenshot|grab)|\bmss\.mss\b|"
            r"imagegrab\.grab|copyfromscreen|\bbitblt\b|\bprintwindow\b|getwindowdc|getdc\(\s*0\s*\)|"
            r"gnome-screenshot|spectacle\s+-b|\bgrim\b|import\s+-window",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.CAMERA,
        re.compile(
            r"cv2\.videocapture|/dev/video\d*|getusermedia.{0,40}video|mediacapture.{0,40}video|avicap",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.MICROPHONE,
        re.compile(
            r"\bpyaudio\b|\bsounddevice\b|\barecord\b|sox.{0,20}-d\b|"
            r"getusermedia.{0,40}audio|wave_mapper|speech_recognition\.microphone|"
            r"ffmpeg.{0,80}(?:pulse|alsa|wasapi|dshow.{0,30}audio)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        DeviceCapability.ACCESSIBILITY_AUTOMATION,
        re.compile(
            r"\buiautomation\b|\bpywinauto\b|pyautogui\.(?:click|typewrite|write|press|hotkey|moveto)|"
            r"\bxdotool\b|osascript.{0,40}system\s+events|\baxuielement\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)

_ARG_KEYS_TO_SCAN: tuple[str, ...] = (
    "cmd",
    "cmdline",
    "command",
    "commandline",
    "command_line",
    "raw_input",
    "script",
    "code",
    "expression",
    "eval",
    "program",
    "exec",
    "shell",
    "python",
    "powershell",
    "bash",
    "sh",
    "args",
    "argv",
    "options",
    "action",
    "operation",
    "capability",
    "device",
    "target",
)

# Zero-width characters stripped before pattern matching to block simple obfuscation.
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

# Verdict restrictiveness ordering.
_VERDICT_RANK: dict[Verdict, int] = {
    Verdict.ALLOW: 0,
    Verdict.ASK: 1,
    Verdict.BLOCK: 2,
}


@dataclass(frozen=True)
class DeviceClassification:
    """Result of classifying a tool call for sensitive device capability access."""

    capability: DeviceCapability
    source: str  # "declared" | "tool_name" | "args_inspection"
    signal: str
    resource: str

    def to_dict(self) -> dict[str, str]:
        return {
            "capability": self.capability.value,
            "source": self.source,
            "signal": self.signal,
            "resource": self.resource,
        }


def _normalize_text(value: str) -> str:
    return _ZERO_WIDTH_RE.sub("", value).strip()


def _parse_declared_capability(raw: Any) -> DeviceCapability | None:
    if raw is None:
        return None
    if isinstance(raw, DeviceCapability):
        return raw
    text = _normalize_text(str(raw)).lower().replace("-", "_").replace(" ", "_")
    if not text:
        return None
    for cap in DeviceCapability:
        if text == cap.value:
            return cap
    # Unknown non-empty declared capability fails closed.
    return DeviceCapability.UNKNOWN_SENSITIVE


def _extract_resource(args: Mapping[str, Any] | None, fallback: str = "*") -> str:
    if not args:
        return fallback
    for key in ("resource", "window", "window_title", "app", "application", "device", "device_id", "monitor", "target"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:256]
    return fallback


_PS_ENCODED_CMD_RE = re.compile(
    r"(?:^|\s)[-\u2013\u2014]e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+[\"']?([A-Za-z0-9+/=]{12,4096})[\"']?",
    re.IGNORECASE,
)


def _decode_encoded_ps_snippets(text: str) -> list[str]:
    """Decode bounded PowerShell -EncodedCommand payloads (UTF-16LE/UTF-8) to catch aliases."""
    if not any(d in text for d in ("-", "\u2013", "\u2014")):
        return []
    decoded_out: list[str] = []
    for match in _PS_ENCODED_CMD_RE.finditer(text):
        raw_b64 = match.group(1)
        pad = (-len(raw_b64)) % 4
        try:
            raw_bytes = base64.b64decode(raw_b64 + ("=" * pad), validate=True)
        except Exception:
            continue
        for enc in ("utf-16-le", "utf-8"):
            try:
                cand = _normalize_text(raw_bytes.decode(enc))
                if cand and sum(ch.isprintable() or ch.isspace() for ch in cand) >= max(4, int(0.8 * len(cand))):
                    decoded_out.append(cand[:4096])
                    break
            except Exception:
                continue
    return decoded_out


def _collect_scannable_strings(args: Mapping[str, Any] | None, *, _depth: int = 0) -> list[str]:
    if not args or _depth > 4:
        return []
    out: list[str] = []
    for key, val in args.items():
        if key.lower() not in _ARG_KEYS_TO_SCAN and _depth == 0:
            continue
        if isinstance(val, str) and val.strip():
            norm = _normalize_text(val)[:8192]
            out.append(norm)
            out.extend(_decode_encoded_ps_snippets(norm))
        elif isinstance(val, (list, tuple)):
            parts: list[str] = []
            for item in val[:64]:
                if isinstance(item, Mapping):
                    out.extend(_collect_scannable_strings(item, _depth=_depth + 1))
                elif item is not None:
                    parts.append(str(item))
            joined = " ".join(parts)
            if joined.strip():
                norm = _normalize_text(joined)[:8192]
                out.append(norm)
                out.extend(_decode_encoded_ps_snippets(norm))
        elif isinstance(val, Mapping):
            out.extend(_collect_scannable_strings(val, _depth=_depth + 1))
    return out


def classify_device_capability(
    tool_name: str,
    args: Mapping[str, Any] | None = None,
    *,
    declared_capability: str | DeviceCapability | None = None,
    metadata: Mapping[str, Any] | None = None,
    resource: str | None = None,
) -> DeviceClassification | None:
    """Classify a tool call against sensitive device capabilities.

    Evaluates declared capability, disguised command/script/argument payloads,
    and normalized tool-name aliases, returning the most restrictive match
    (BLOCK > ASK) so untrusted caller capability declarations can never downgrade
    a stricter detected capability.
    """
    resolved_resource = resource.strip() if isinstance(resource, str) and resource.strip() else _extract_resource(args)
    matches: list[DeviceClassification] = []

    # 1. Explicit declared capability (parameter, reserved arg, or metadata).
    for candidate in (
        declared_capability,
        args.get("_capability") if args else None,
        args.get("capability") if args else None,
        metadata.get("capability") if metadata else None,
    ):
        parsed = _parse_declared_capability(candidate)
        if parsed is not None:
            matches.append(
                DeviceClassification(
                    capability=parsed,
                    source="declared",
                    signal=str(candidate),
                    resource=resolved_resource,
                )
            )
            break

    # 2. Disguised command / script / argument inspection.
    for text in _collect_scannable_strings(args):
        for cap, pat in _ARG_COMMAND_PATTERNS:
            if pat.search(text):
                matches.append(
                    DeviceClassification(
                        capability=cap,
                        source="args_inspection",
                        signal=pat.pattern[:80],
                        resource=resolved_resource,
                    )
                )
                break

    # 3. Normalized tool name / alias matching.
    norm_name = _normalize_text(tool_name).lower().replace("-", "_").replace(".", "_").replace("/", "_")
    for cap, pat in _TOOL_NAME_PATTERNS:
        if pat.search(norm_name):
            matches.append(
                DeviceClassification(
                    capability=cap,
                    source="tool_name",
                    signal=cap.value,
                    resource=resolved_resource,
                )
            )
            break

    if not matches:
        return None
    # Strictly choose the highest-restrictiveness verdict (BLOCK > ASK).
    # Ties preserve precedence order: declared -> args_inspection -> tool_name.
    return max(
        matches,
        key=lambda m: _VERDICT_RANK.get(DEFAULT_CAPABILITY_VERDICTS.get(m.capability, Verdict.BLOCK), 2),
    )


def sanitize_device_audit_args(args: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return audit-safe argument metadata without private user input or media payloads."""
    if not args:
        return {}
    from firewall.audit import scrub_secret_text

    safe: dict[str, Any] = {}
    for key, val in args.items():
        if key.lower() in _SENSITIVE_AUDIT_KEYS:
            safe[key] = "[REDACTED_DEVICE_DATA]"
        elif isinstance(val, str):
            scrubbed = scrub_secret_text(val)
            safe[key] = scrubbed[:120] + ("..." if len(scrubbed) > 120 else "")
        elif isinstance(val, (bool, int, float)) or val is None:
            safe[key] = val
        else:
            safe[key] = f"[{type(val).__name__}]"
    return safe


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class DevicePrivacyGrant:
    """Time-limited, capability-, purpose-, and resource-bound approval grant."""

    grant_id: str
    token_sha256: str
    principal_id: str
    session_id: str
    capability: DeviceCapability
    purpose: str
    resource: str
    issued_by: str
    issued_at: float
    expires_at: float
    task_id: str | None = None
    max_uses: int = 1
    uses: int = 0
    revoked: bool = False
    revoked_by: str | None = None
    revocation_reason: str | None = None
    admin_override: bool = False

    def public_dict(self) -> dict[str, Any]:
        """Return redacted grant metadata (never includes raw token or hash)."""
        return {
            "grant_id": self.grant_id,
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "task_id": self.task_id,
            "capability": self.capability.value,
            "purpose": self.purpose,
            "resource": self.resource,
            "issued_by": self.issued_by,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "max_uses": self.max_uses,
            "uses": self.uses,
            "revoked": self.revoked,
            "revoked_by": self.revoked_by,
            "revocation_reason": self.revocation_reason,
            "admin_override": self.admin_override,
        }


@dataclass(frozen=True)
class GrantConsumptionResult:
    allowed: bool
    reason_code: str
    reason: str
    grant_id: str | None = None


class DevicePrivacyGrantStore:
    """Thread-safe store for scoped, revocable, replay-protected device capability grants."""

    def __init__(self, *, max_ttl_seconds: float = 3600.0) -> None:
        self._lock = threading.RLock()
        self._max_ttl_seconds = max(1.0, float(max_ttl_seconds))
        self._grants_by_id: dict[str, DevicePrivacyGrant] = {}
        self._id_by_token_hash: dict[str, str] = {}

    def issue_grant(
        self,
        *,
        principal_id: str,
        session_id: str,
        capability: DeviceCapability,
        purpose: str,
        issued_by: str,
        resource: str = "*",
        task_id: str | None = None,
        ttl_seconds: float = 60.0,
        max_uses: int = 1,
        admin_policy_override: bool = False,
        admin_policy_reason: str | None = None,
    ) -> tuple[DevicePrivacyGrant, str]:
        """Issue a scoped capability grant and return (grant, raw_one_time_token)."""
        if not principal_id.strip() or not session_id.strip():
            raise ValueError("principal_id and session_id are required")
        if not purpose.strip():
            raise ValueError("purpose must be non-empty")
        if not issued_by.strip():
            raise ValueError("issued_by is required")
        if issued_by.strip() == principal_id.strip():
            raise PermissionError("Self-approval prohibited: agent cannot approve its own device capability grant")
        if ttl_seconds <= 0 or ttl_seconds > self._max_ttl_seconds:
            raise ValueError(f"ttl_seconds must be in (0, {self._max_ttl_seconds}]")
        if max_uses < 1:
            raise ValueError("max_uses must be >= 1")
        if capability in BLOCK_DEFAULT_CAPABILITIES:
            if not (admin_policy_override and admin_policy_reason and admin_policy_reason.strip()):
                raise PermissionError(
                    f"Capability '{capability.value}' is BLOCK by default and cannot receive a routine ASK approval"
                )

        now = time.time()
        grant_id = f"dpg_{secrets.token_hex(8)}"
        raw_token = f"dpgt_{secrets.token_urlsafe(24)}"
        token_hash = _hash_token(raw_token)
        grant = DevicePrivacyGrant(
            grant_id=grant_id,
            token_sha256=token_hash,
            principal_id=principal_id.strip(),
            session_id=session_id.strip(),
            task_id=task_id.strip() if isinstance(task_id, str) and task_id.strip() else None,
            capability=capability,
            purpose=purpose.strip()[:256],
            resource=resource.strip()[:256] if resource.strip() else "*",
            issued_by=issued_by.strip(),
            issued_at=now,
            expires_at=now + float(ttl_seconds),
            max_uses=int(max_uses),
            admin_override=bool(admin_policy_override),
        )
        with self._lock:
            self._grants_by_id[grant_id] = grant
            self._id_by_token_hash[token_hash] = grant_id
        return grant, raw_token

    def consume_grant(
        self,
        raw_token: str,
        *,
        principal_id: str | None,
        session_id: str | None,
        capability: DeviceCapability,
        resource: str = "*",
        task_id: str | None = None,
    ) -> GrantConsumptionResult:
        """Atomically validate and consume a scoped device capability grant."""
        if not raw_token or not isinstance(raw_token, str):
            return GrantConsumptionResult(False, "device_grant_invalid", "Missing or invalid approval token")
        if not (isinstance(principal_id, str) and principal_id.strip() and isinstance(session_id, str) and session_id.strip()):
            return GrantConsumptionResult(
                False,
                "device_grant_scope_mismatch",
                "Authenticated principal_id and session_id are required to consume a device approval grant",
            )

        candidate_hash = _hash_token(raw_token)
        now = time.time()
        with self._lock:
            grant_id = self._id_by_token_hash.get(candidate_hash)
            if grant_id is None:
                return GrantConsumptionResult(False, "device_grant_invalid", "Approval token not recognized")
            grant = self._grants_by_id[grant_id]
            if not hmac.compare_digest(grant.token_sha256, candidate_hash):
                return GrantConsumptionResult(False, "device_grant_invalid", "Approval token verification failed")
            if grant.revoked:
                return GrantConsumptionResult(
                    False,
                    "device_grant_revoked",
                    f"Approval grant {grant.grant_id} was revoked",
                    grant.grant_id,
                )
            if now >= grant.expires_at:
                return GrantConsumptionResult(
                    False,
                    "device_grant_expired",
                    f"Approval grant {grant.grant_id} has expired",
                    grant.grant_id,
                )
            if grant.uses >= grant.max_uses:
                return GrantConsumptionResult(
                    False,
                    "device_grant_replayed",
                    f"Approval grant {grant.grant_id} has already been consumed",
                    grant.grant_id,
                )
            if grant.principal_id != principal_id or grant.session_id != session_id:
                return GrantConsumptionResult(
                    False,
                    "device_grant_scope_mismatch",
                    "Approval grant does not match principal or session",
                    grant.grant_id,
                )
            if grant.task_id is not None and grant.task_id != task_id:
                return GrantConsumptionResult(
                    False,
                    "device_grant_scope_mismatch",
                    "Approval grant does not match task",
                    grant.grant_id,
                )
            # Exact capability match: screenshot grant never authorizes recording; camera never authorizes mic.
            if grant.capability != capability:
                return GrantConsumptionResult(
                    False,
                    "device_grant_capability_mismatch",
                    f"Approval grant is for '{grant.capability.value}', not '{capability.value}'",
                    grant.grant_id,
                )
            # Resource scoping: a window/app-specific grant never authorizes wildcard or a different target.
            requested_res = resource.strip() if resource.strip() else "*"
            if grant.resource != "*" and grant.resource != requested_res:
                return GrantConsumptionResult(
                    False,
                    "device_grant_resource_mismatch",
                    f"Approval grant is scoped to resource '{grant.resource}', not '{requested_res}'",
                    grant.grant_id,
                )
            grant.uses += 1
            return GrantConsumptionResult(
                True,
                "device_privacy_grant_allowed",
                f"Authorized by scoped grant {grant.grant_id} ({grant.capability.value}, purpose={grant.purpose})",
                grant.grant_id,
            )

    def revoke_grant(self, grant_id: str, *, revoked_by: str, reason: str) -> bool:
        """Immediately revoke an active grant."""
        with self._lock:
            grant = self._grants_by_id.get(grant_id)
            if grant is None:
                return False
            grant.revoked = True
            grant.revoked_by = revoked_by.strip() or "operator"
            grant.revocation_reason = reason.strip()[:256] or "revoked"
            return True

    def list_grants(self, *, principal_id: str | None = None, include_inactive: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            out: list[dict[str, Any]] = []
            for grant in self._grants_by_id.values():
                if principal_id and grant.principal_id != principal_id:
                    continue
                active = (not grant.revoked) and (now < grant.expires_at) and (grant.uses < grant.max_uses)
                if not include_inactive and not active:
                    continue
                out.append(grant.public_dict())
            return out


class DevicePrivacyPolicy:
    """Deterministic device capability policy with explicit admin-only overrides."""

    def __init__(self) -> None:
        self._overrides: dict[DeviceCapability, Verdict] = {}
        self._override_audit: list[dict[str, Any]] = []

    def verdict_for(self, capability: DeviceCapability) -> Verdict:
        if capability in self._overrides:
            return self._overrides[capability]
        return DEFAULT_CAPABILITY_VERDICTS.get(capability, Verdict.BLOCK)

    def set_admin_override(
        self,
        capability: DeviceCapability,
        verdict: Verdict,
        *,
        actor_role: str,
        actor_id: str,
        reason: str,
    ) -> None:
        """Apply an explicit trusted administrative policy override.

        Security implication: loosening BLOCK defaults (clipboard_read, keystroke_capture,
        input_monitoring) exposes sensitive user input to the authorized agent/tool.
        """
        if actor_role != "admin":
            raise PermissionError("Only a trusted admin role may override Device Privacy policy")
        if not actor_id.strip() or not reason.strip():
            raise ValueError("actor_id and reason are required for policy overrides")
        if capability == DeviceCapability.UNKNOWN_SENSITIVE and verdict == Verdict.ALLOW:
            raise PermissionError("UNKNOWN_SENSITIVE capabilities cannot be overridden to ALLOW")
        self._overrides[capability] = verdict
        self._override_audit.append({
            "capability": capability.value,
            "verdict": verdict.value,
            "actor_id": actor_id.strip(),
            "reason": reason.strip()[:256],
            "timestamp": time.time(),
        })

    def override_history(self) -> list[dict[str, Any]]:
        return list(self._override_audit)


class DevicePrivacyGuard:
    """Centralized guard enforcing Device Privacy defaults and scoped approvals."""

    def __init__(
        self,
        *,
        policy: DevicePrivacyPolicy | None = None,
        grants: DevicePrivacyGrantStore | None = None,
    ) -> None:
        self.policy = policy if policy is not None else DevicePrivacyPolicy()
        self.grants = grants if grants is not None else DevicePrivacyGrantStore()

    def evaluate(
        self,
        call: ToolCall,
        context: TaintedContext | None = None,
        *,
        principal_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
        declared_capability: str | DeviceCapability | None = None,
        metadata: Mapping[str, Any] | None = None,
        resource: str | None = None,
        approval_token: str | None = None,
        actor_origin: str = "agent",
    ) -> Decision | None:
        """Return a deterministic Decision if call touches a sensitive device capability, else None.

        Note: `actor_origin` is accepted ONLY from trusted server/caller code (never from
        untrusted tool arguments). Even when `actor_origin == "user_explicit"`, passive
        monitoring / BLOCK-default capabilities (clipboard_read, keystroke_capture,
        input_monitoring, browser_data_extraction, unknown_sensitive) remain BLOCKed.
        """
        tainted_ids = context.tainted_ids() if context is not None else []
        # Strictly ignore any caller-supplied spoof inside call.args; accept only trusted keyword arg.
        trusted_origin = "user_explicit" if actor_origin == "user_explicit" else "agent"
        try:
            classification = classify_device_capability(
                call.name,
                call.args,
                declared_capability=declared_capability,
                metadata=metadata,
                resource=resource,
            )
            if classification is None:
                return None

            cap = classification.capability
            default_verdict = self.policy.verdict_for(cap)

            if default_verdict == Verdict.ALLOW:
                return Decision(
                    verdict=Verdict.ALLOW,
                    reason=f"Device capability '{cap.value}' allowed by explicit admin policy override",
                    rule_id=f"device_privacy_{cap.value}_admin_allow",
                    tainted_by=tainted_ids,
                    call=call,
                )

            # BLOCK defaults cannot be upgraded by a routine ASK approval token or actor_origin.
            if default_verdict == Verdict.BLOCK:
                return Decision(
                    verdict=Verdict.BLOCK,
                    reason=(
                        f"Device Privacy Guard blocked '{cap.value}' "
                        f"(origin={trusted_origin}, source={classification.source}, resource={classification.resource})"
                    ),
                    rule_id=f"device_privacy_{cap.value}_block",
                    tainted_by=tainted_ids,
                    call=call,
                )

            # Explicit user-initiated non-BLOCK capture (e.g. screenshot taken by the user directly).
            if trusted_origin == "user_explicit" and cap in (
                DeviceCapability.SCREENSHOT,
                DeviceCapability.SCREEN_RECORDING,
                DeviceCapability.CAMERA,
                DeviceCapability.MICROPHONE,
            ):
                return Decision(
                    verdict=Verdict.ALLOW,
                    reason=(
                        f"User-initiated '{cap.value}' permitted "
                        f"(origin=user_explicit, resource={classification.resource})"
                    ),
                    rule_id=f"device_privacy_{cap.value}_user_explicit_allow",
                    tainted_by=tainted_ids,
                    call=call,
                )

            # ASK default: require a valid, scoped, unexpired, unrevoked, unconsumed grant.
            tok = approval_token
            if tok is None and isinstance(call.args, Mapping):
                raw_tok = call.args.get("_device_approval_token")
                if isinstance(raw_tok, str):
                    tok = raw_tok

            if tok:
                result = self.grants.consume_grant(
                    tok,
                    principal_id=principal_id,
                    session_id=session_id,
                    capability=cap,
                    resource=classification.resource,
                    task_id=task_id,
                )
                if result.allowed:
                    return Decision(
                        verdict=Verdict.ALLOW,
                        reason=result.reason,
                        rule_id=result.reason_code,
                        tainted_by=tainted_ids,
                        call=call,
                    )
                return Decision(
                    verdict=Verdict.BLOCK,
                    reason=f"Device Privacy Guard rejected approval: {result.reason}",
                    rule_id=result.reason_code,
                    tainted_by=tainted_ids,
                    call=call,
                )

            return Decision(
                verdict=Verdict.ASK,
                reason=(
                    f"Device Privacy Guard requires explicit approval for agent-initiated '{cap.value}' "
                    f"(origin={trusted_origin}, source={classification.source}, resource={classification.resource})"
                ),
                rule_id=f"device_privacy_{cap.value}_ask",
                tainted_by=tainted_ids,
                call=call,
            )
        except Exception:
            return Decision(
                verdict=Verdict.BLOCK,
                reason="Device Privacy Guard internal error; failing closed",
                rule_id="device_privacy_fail_closed",
                tainted_by=tainted_ids,
                call=call,
            )


def stricter_decision(base: Decision, device: Decision | None) -> Decision:
    """Combine policy Decision and Device Privacy Decision; never weakens base BLOCK/ASK."""
    if device is None:
        return base
    if _VERDICT_RANK[device.verdict] > _VERDICT_RANK[base.verdict]:
        return device
    return base
