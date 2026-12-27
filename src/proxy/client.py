"""Fail-closed client for the standalone AgentFirewall Security Engine."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
import urllib.parse
import requests

from firewall.labels import Decision, ToolCall, Verdict

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class FirewallUnavailableError(RuntimeError):
    """Raised when the enforcement engine cannot be reached or fails verification."""

    code = "E_FIREWALL_UNAVAILABLE"


@dataclass(frozen=True)
class RemoteEvaluation:
    """Structured authorization response from the standalone Security Engine."""

    decision: Decision
    policy_version: str
    policy_sha256: str
    audit_seq: int | None = None


class ProxyClient:
    """HTTP client enforcing fail-closed E_FIREWALL_UNAVAILABLE semantics."""

    def __init__(
        self,
        *,
        base_url: str,
        auth_token: str,
        timeout: float = 3.0,
        session: requests.Session | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth_token = auth_token
        self.timeout = max(0.2, float(timeout))
        self._session = session or requests.Session()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.auth_token}",
            "Content-Type": "application/json",
        }

    def health(self) -> dict[str, Any]:
        """Verify security engine reachability and policy metadata; fail closed on any error."""
        try:
            resp = self._session.get(
                f"{self.base_url}/health",
                headers=self._headers(),
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            data = resp.json()
            if data.get("status") != "ok":
                raise FirewallUnavailableError("E_FIREWALL_UNAVAILABLE: unhealthy status")
            return data
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def list_registered_tools(self, *, server_id: str | None = None) -> list[dict[str, Any]]:
        """Fetch registered tool metadata from the authoritative Security Engine registry."""
        params: dict[str, str] = {}
        if server_id is not None:
            params["server_id"] = server_id
        try:
            resp = self._session.get(
                f"{self.base_url}/v1/tools",
                headers=self._headers(),
                params=params,
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            data = resp.json()
            tools = data.get("tools")
            if not isinstance(tools, list):
                raise FirewallUnavailableError("E_FIREWALL_UNAVAILABLE: invalid tools payload")
            return [t for t in tools if isinstance(t, dict)]
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def register_tool(self, registration: dict[str, Any]) -> dict[str, Any]:
        """Register an MCP tool with the remote Security Engine."""
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/tools/register",
                headers=self._headers(),
                json=registration,
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            return resp.json()
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def create_session(self, *, parent_session_id: str | None = None) -> dict[str, Any]:
        """Create an authoritative principal-bound provenance session on the Security Engine."""
        payload: dict[str, Any] = {}
        if parent_session_id:
            payload["parent_session_id"] = parent_session_id
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/sessions",
                headers=self._headers(),
                json=payload,
                timeout=self.timeout,
            )
            if resp.status_code not in (200, 201):
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            return resp.json()
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def record_session_input(
        self,
        session_id: str,
        *,
        text: str,
        source: str = "external",
        trusted_user_input: bool = False,
    ) -> dict[str, Any]:
        """Append content to a server-owned session; trusted_user_input requires admin token."""
        if (
            not isinstance(session_id, str)
            or not _SAFE_SESSION_ID_RE.match(session_id)
            or session_id in (".", "..")
            or set(session_id) == {"."}
        ):
            raise ValueError("Invalid session_id format")
        endpoint = "user-input" if trusted_user_input else "input"
        safe_sid = urllib.parse.quote(session_id, safe="")
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/sessions/{safe_sid}/{endpoint}",
                headers=self._headers(),
                json={"text": text, "source": source},
                timeout=self.timeout,
                allow_redirects=False,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            return resp.json()
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def get_session(self, session_id: str) -> dict[str, Any]:
        """Fetch sanitized metadata for an authorized server-owned provenance session."""
        if (
            not isinstance(session_id, str)
            or not _SAFE_SESSION_ID_RE.match(session_id)
            or session_id in (".", "..")
            or set(session_id) == {"."}
        ):
            raise ValueError("Invalid session_id format")
        safe_sid = urllib.parse.quote(session_id, safe="")
        try:
            resp = self._session.get(
                f"{self.base_url}/v1/sessions/{safe_sid}",
                headers=self._headers(),
                timeout=self.timeout,
                allow_redirects=False,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            return resp.json()
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def get_audit_feed(self, *, limit: int = 100) -> dict[str, Any]:
        """Fetch sanitized live audit events from the Security Engine (requires admin token)."""
        try:
            resp = self._session.get(
                f"{self.base_url}/v1/audit",
                headers=self._headers(),
                params={"limit": max(1, min(500, int(limit)))},
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            return resp.json()
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc

    def record_execution_evidence(
        self,
        *,
        call_id: str,
        server_id: str,
        tool_name: str,
        verdict: str,
        rule_id: str = "",
        forwarded_to_upstream: bool = False,
        outcome: str = "blocked",
        audit_seq: int | None = None,
        detail: str = "",
    ) -> bool:
        """Record separate execution/outcome evidence; returns True only on persisted HTTP 200/201."""
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/evidence/execution",
                headers=self._headers(),
                json={
                    "call_id": call_id,
                    "server_id": server_id,
                    "tool_name": tool_name,
                    "verdict": verdict,
                    "rule_id": rule_id,
                    "forwarded_to_upstream": forwarded_to_upstream,
                    "outcome": outcome,
                    "audit_seq": audit_seq,
                    "detail": detail,
                },
                timeout=self.timeout,
            )
            return resp.status_code in (200, 201)
        except Exception:
            return False

    def consume_approval(
        self,
        *,
        nonce: str,
        server_id: str,
        tool_name: str,
        args: dict[str, Any],
        session_id: str | None = None,
        task_id: str | None = None,
    ) -> tuple[bool, str, str]:
        """Atomically verify & consume a bound ASK approval on the Security Engine."""
        payload: dict[str, Any] = {
            "nonce": nonce,
            "server_id": server_id,
            "tool_name": tool_name,
            "args": args,
        }
        if session_id is not None:
            payload["session_id"] = session_id
        if task_id is not None:
            payload["task_id"] = task_id
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/approvals/consume",
                headers=self._headers(),
                json=payload,
                timeout=self.timeout,
            )
            data = resp.json()
            if resp.status_code == 200 and data.get("status") == "CONSUMED":
                return True, "CONSUMED", "Approval consumed"
            return False, str(data.get("code", "E_APPROVAL_INVALID")), str(data.get("error", "Approval rejected"))
        except Exception as exc:
            return False, "E_FIREWALL_UNAVAILABLE", f"Approval engine error: {type(exc).__name__}"

    def evaluate(
        self,
        *,
        server_id: str,
        call: ToolCall,
        segments: list[dict[str, str]] | None = None,
        session_id: str | None = None,
        expected_version: int | None = None,
        requested_scope: str | None = None,
        stage: int = 2,
        raise_on_unavailable: bool = False,
    ) -> RemoteEvaluation:
        """Evaluate a tool call against the remote engine; returns BLOCK on error unless raise requested."""
        payload: dict[str, Any] = {
            "server_id": server_id,
            "tool_name": call.name,
            "call_id": call.call_id,
            "args": call.args,
            "requested_scope": requested_scope,
            "stage": stage,
            "segments": list(segments or []),
        }
        if session_id is not None:
            payload["session_id"] = session_id
        if expected_version is not None:
            payload["expected_version"] = expected_version
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/guard/evaluate",
                headers=self._headers(),
                json=payload,
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            data = resp.json()
            verdict = Verdict(data["verdict"])
            dec = Decision(
                verdict=verdict,
                reason=str(data.get("reason", "")),
                rule_id=str(data.get("rule_id", "")),
                tainted_by=list(data.get("tainted_by", [])),
                call=call,
            )
            return RemoteEvaluation(
                decision=dec,
                policy_version=str(data.get("policy_version", "")),
                policy_sha256=str(data.get("policy_sha256", "")),
                audit_seq=data.get("audit_seq"),
            )
        except Exception as exc:
            if raise_on_unavailable:
                if isinstance(exc, FirewallUnavailableError):
                    raise
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc
            return RemoteEvaluation(
                decision=Decision(
                    verdict=Verdict.BLOCK,
                    reason=f"E_FIREWALL_UNAVAILABLE ({type(exc).__name__})",
                    rule_id="E_FIREWALL_UNAVAILABLE",
                    tainted_by=[],
                    call=call,
                ),
                policy_version="",
                policy_sha256="",
                audit_seq=None,
            )

    def evaluate_batch(
        self,
        *,
        steps: list[dict[str, Any]],
        segments: list[dict[str, str]] | None = None,
        session_id: str | None = None,
        stage: int = 2,
        max_steps: int = 20,
    ) -> dict[str, Any]:
        """Evaluate sequential batch calls through the Security Engine; fail closed on any fault."""
        payload: dict[str, Any] = {
            "steps": steps,
            "segments": list(segments or []),
            "stage": stage,
            "max_steps": max_steps,
        }
        if session_id is not None:
            payload["session_id"] = session_id
        try:
            resp = self._session.post(
                f"{self.base_url}/v1/guard/evaluate-batch",
                headers=self._headers(),
                json=payload,
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: HTTP {resp.status_code}")
            data = resp.json()
            if "results" not in data:
                raise FirewallUnavailableError("E_FIREWALL_UNAVAILABLE: malformed batch response")
            return data
        except FirewallUnavailableError:
            raise
        except Exception as exc:
            raise FirewallUnavailableError(f"E_FIREWALL_UNAVAILABLE: {type(exc).__name__}") from exc
