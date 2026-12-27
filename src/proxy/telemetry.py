"""Read-only telemetry helper connecting the Streamlit dashboard to a live Security Engine."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
import urllib.parse

import requests

from firewall.audit import scrub_secret_text

_SAFE_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


@dataclass(frozen=True)
class EngineTelemetrySnapshot:
    """Honest, never-fabricated snapshot of live standalone Security Engine enforcement state."""

    coverage_status: str  # "PROTECTED" | "PARTIALLY PROTECTED" | "UNPROTECTED" | "UNVERIFIED"
    connected: bool
    summary: str
    policy_version: str = ""
    policy_sha256: str = ""
    audit_integrity: str = ""
    registered_tools: int = 0
    active_sessions: int = 0
    tainted_sessions: int = 0
    allow_count: int = 0
    ask_count: int = 0
    block_count: int = 0
    events: tuple[dict[str, Any], ...] = ()
    executions: tuple[dict[str, Any], ...] = ()
    unresolved_executions: tuple[dict[str, Any], ...] = ()
    approvals: tuple[dict[str, Any], ...] = ()
    findings: tuple[dict[str, Any], ...] = ()
    inventory: tuple[dict[str, Any], ...] = ()
    containment_history: tuple[dict[str, Any], ...] = ()
    audit_authorized: bool = False


def fetch_engine_telemetry(
    base_url: str | None,
    *,
    admin_token: str | None = None,
    timeout: float = 2.0,
    limit: int = 100,
) -> EngineTelemetrySnapshot:
    """Fetch real engine health and sanitized audit feed without fabricating events or leaking secrets."""
    clean_url = (base_url or "").strip().rstrip("/")
    if not clean_url:
        return EngineTelemetrySnapshot(
            coverage_status="UNVERIFIED",
            connected=False,
            summary="No standalone Security Engine URL configured (local prototype view only).",
        )

    token = (admin_token or "").strip()
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    try:
        health_resp = requests.get(f"{clean_url}/health", headers=headers, timeout=timeout)
    except Exception as exc:
        return EngineTelemetrySnapshot(
            coverage_status="UNPROTECTED",
            connected=False,
            summary=f"Security Engine unreachable ({type(exc).__name__}); protected routes fail closed.",
        )

    if health_resp.status_code in (401, 403):
        return EngineTelemetrySnapshot(
            coverage_status="UNVERIFIED",
            connected=True,
            summary="Engine reachable, but unauthorized (configure valid AGENTFIREWALL_ADMIN_TOKEN).",
        )

    if health_resp.status_code != 200:
        return EngineTelemetrySnapshot(
            coverage_status="UNPROTECTED",
            connected=False,
            summary=f"Security Engine returned HTTP {health_resp.status_code}.",
        )

    try:
        h = health_resp.json()
    except Exception:
        return EngineTelemetrySnapshot(
            coverage_status="UNPROTECTED",
            connected=False,
            summary="Security Engine health response was malformed.",
        )

    audit_integrity = str(h.get("audit_integrity", "unconfigured_hash_only"))
    authoritative_sessions = bool(h.get("authoritative_sessions", False))
    sess = h.get("sessions") if isinstance(h.get("sessions"), dict) else {}

    # Determine honest protection classification
    if authoritative_sessions and audit_integrity == "hmac-sha256":
        coverage = "PROTECTED"
        summary = "Live Security Engine enforcing authoritative sessions with HMAC-verified audit chain."
    elif authoritative_sessions:
        coverage = "PARTIALLY PROTECTED"
        summary = "Live Security Engine enforcing authoritative sessions; audit log is hash-only (no HMAC key)."
    else:
        coverage = "PARTIALLY PROTECTED"
        summary = "Live Security Engine running without strict authoritative session mode."

    events: list[dict[str, Any]] = []
    executions: list[dict[str, Any]] = []
    unresolved_execs: list[dict[str, Any]] = []
    approvals_list: list[dict[str, Any]] = []
    findings_list: list[dict[str, Any]] = []
    inventory_list: list[dict[str, Any]] = []
    containment_list: list[dict[str, Any]] = []
    audit_authorized = False
    allow_n = ask_n = block_n = 0

    try:
        audit_resp = requests.get(
            f"{clean_url}/v1/audit",
            headers=headers,
            params={"limit": max(1, min(500, int(limit)))},
            timeout=timeout,
        )
        if audit_resp.status_code == 200:
            audit_authorized = True
            data = audit_resp.json()
            raw_events = data.get("events", [])
            if isinstance(raw_events, list):
                for ev in raw_events:
                    if not isinstance(ev, dict):
                        continue
                    v = str(ev.get("verdict", "")).upper()
                    if v == "ALLOW":
                        allow_n += 1
                    elif v == "ASK":
                        ask_n += 1
                    elif v == "BLOCK":
                        block_n += 1
                    events.append({
                        **ev,
                        "reason": scrub_secret_text(str(ev.get("reason", ""))),
                    })
            raw_execs = data.get("executions", [])
            if isinstance(raw_execs, list):
                executions = [e for e in raw_execs if isinstance(e, dict)]
            raw_unres = data.get("unresolved_executions", [])
            if isinstance(raw_unres, list):
                unresolved_execs = [u for u in raw_unres if isinstance(u, dict)]
        elif audit_resp.status_code in (401, 403):
            summary += " Audit feed access denied (admin token required)."
    except Exception:
        summary += " Audit feed temporarily unavailable."

    if audit_authorized:
        try:
            app_resp = requests.get(f"{clean_url}/v1/approvals", headers=headers, timeout=timeout)
            if app_resp.status_code == 200:
                raw_apps = app_resp.json().get("approvals", [])
                if isinstance(raw_apps, list):
                    approvals_list = [a for a in raw_apps if isinstance(a, dict)]
        except Exception:
            pass
        try:
            sec_resp = requests.get(f"{clean_url}/v1/secops", headers=headers, timeout=timeout)
            if sec_resp.status_code == 200:
                sec_data = sec_resp.json()
                raw_findings = sec_data.get("findings", [])
                if isinstance(raw_findings, list):
                    findings_list = [f for f in raw_findings if isinstance(f, dict)]
                raw_inv = sec_data.get("inventory", [])
                if isinstance(raw_inv, list):
                    inventory_list = [i for i in raw_inv if isinstance(i, dict)]
                raw_cnt = sec_data.get("containment_history", [])
                if isinstance(raw_cnt, list):
                    containment_list = [c for c in raw_cnt if isinstance(c, dict)]
        except Exception:
            pass

    return EngineTelemetrySnapshot(
        coverage_status=coverage,
        connected=True,
        summary=summary,
        policy_version=str(h.get("policy_version", "")),
        policy_sha256=str(h.get("policy_sha256", "")),
        audit_integrity=audit_integrity,
        registered_tools=int(h.get("registered_tools", 0)),
        active_sessions=int(sess.get("active_sessions", 0)),
        tainted_sessions=int(sess.get("tainted_sessions", 0)),
        allow_count=allow_n,
        ask_count=ask_n,
        block_count=block_n,
        events=tuple(events),
        executions=tuple(executions),
        unresolved_executions=tuple(unresolved_execs),
        approvals=tuple(approvals_list),
        findings=tuple(findings_list),
        inventory=tuple(inventory_list),
        containment_history=tuple(containment_list),
        audit_authorized=audit_authorized,
    )


def operator_login(
    base_url: str,
    *,
    admin_token: str,
    operator_id: str,
    ttl_seconds: int = 900,
    timeout: float = 2.0,
) -> tuple[bool, dict[str, Any]]:
    """Obtain a server-issued expiring operator_token for attributed approval mutations."""
    clean_url = base_url.strip().rstrip("/")
    try:
        resp = requests.post(
            f"{clean_url}/v1/operators/login",
            headers={"Authorization": f"Bearer {admin_token.strip()}"},
            json={"operator_id": operator_id.strip(), "ttl_seconds": ttl_seconds},
            timeout=timeout,
        )
        if resp.status_code == 201:
            return True, resp.json()
        return False, {"error": f"Operator login rejected (HTTP {resp.status_code})"}
    except Exception as exc:
        return False, {"error": f"Engine unreachable ({type(exc).__name__})"}


def submit_approval_action(
    base_url: str,
    *,
    admin_token: str,
    nonce: str,
    action: str,
    operator_token: str,
    timeout: float = 2.0,
) -> tuple[bool, str]:
    """Perform admin Approve or Revoke action authenticated by server-issued operator_token."""
    if action not in ("approve", "revoke"):
        return False, "Invalid approval action"
    if not isinstance(nonce, str) or not _SAFE_NONCE_RE.match(nonce):
        return False, "Invalid approval nonce format"
    clean_url = base_url.strip().rstrip("/")
    safe_nonce = urllib.parse.quote(nonce, safe="")
    try:
        resp = requests.post(
            f"{clean_url}/v1/approvals/{safe_nonce}/{action}",
            headers={"Authorization": f"Bearer {admin_token.strip()}"},
            json={"operator_token": operator_token.strip()},
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code == 200:
            return True, f"Approval {action}d"
        return False, f"Engine rejected {action} (HTTP {resp.status_code})"
    except Exception as exc:
        return False, f"Engine unreachable ({type(exc).__name__})"


def ask_copilot(
    base_url: str,
    *,
    admin_token: str,
    question: str,
    session_id: str | None = None,
    timeout: float = 3.0,
) -> tuple[bool, dict[str, Any]]:
    """Query the read-only evidence-grounded Security Analyst Copilot (admin-only)."""
    clean_url = base_url.strip().rstrip("/")
    payload: dict[str, Any] = {"question": question}
    if session_id:
        payload["session_id"] = session_id
    try:
        resp = requests.post(
            f"{clean_url}/v1/copilot/investigate",
            headers={"Authorization": f"Bearer {admin_token.strip()}"},
            json=payload,
            timeout=timeout,
        )
        if resp.status_code == 200:
            return True, resp.json()
        return False, {"error": f"Copilot rejected request (HTTP {resp.status_code})"}
    except Exception as exc:
        return False, {"error": f"Engine unreachable ({type(exc).__name__})"}


def submit_containment_action(
    base_url: str,
    *,
    admin_token: str,
    action_type: str,
    target: str,
    reason: str,
    tool_name: str | None = None,
    ttl_seconds: int = 3600,
    timeout: float = 2.0,
) -> tuple[bool, str]:
    """Submit an authorized admin containment or recovery action to the Security Engine."""
    clean_url = base_url.strip().rstrip("/")
    payload: dict[str, Any] = {
        "action_type": action_type,
        "target": target,
        "reason": reason,
        "ttl_seconds": ttl_seconds,
    }
    if tool_name:
        payload["tool_name"] = tool_name
    try:
        resp = requests.post(
            f"{clean_url}/v1/containment",
            headers={"Authorization": f"Bearer {admin_token.strip()}"},
            json=payload,
            timeout=timeout,
        )
        if resp.status_code in (200, 201):
            return True, f"Containment applied: {action_type} ({target})"
        return False, f"Engine rejected containment (HTTP {resp.status_code})"
    except Exception as exc:
        return False, f"Engine unreachable ({type(exc).__name__})"
