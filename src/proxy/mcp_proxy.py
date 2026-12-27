"""Out-of-process MCP JSON-RPC 2.0 Reverse Proxy enforcing fail-closed authorization."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from typing import Any, Protocol

from firewall.approvals import ApprovalError, BoundApprovalStore
from firewall.audit import scrub_secret_text
from firewall.labels import Verdict
from firewall.tool_guard import inspect_tool_output
from proxy.client import FirewallUnavailableError, ProxyClient
from proxy.egress import EgressGuard
from proxy.isolation import _close_windows_handle, build_isolated_subprocess_env
from proxy.os_device_isolation import (
    apply_linux_landlock_device_policy,
    apply_linux_seccomp_anti_snoop_bpf,
    build_windows_privacy_job,
    infer_command_ro_paths,
    resume_windows_process,
)
from proxy.vault import ProxySecretVault

_RESERVED_PROXY_ARG_KEYS = frozenset({
    "_proxy_credential",
    "_approval_nonce",
    "_task_id",
    "_device_approval_token",
    "_capability",
})
_RESERVED_PARAM_KEYS = frozenset({"_approval_nonce", "_task_id", "_device_approval_token", "_capability"})
_MAX_SESSION_SEGMENTS = 256


def _scrub_secret_from_obj(obj: Any, secret_val: str) -> Any:
    """Recursively redact an injected proxy credential and embedded secret patterns."""
    if isinstance(obj, str):
        out = obj.replace(secret_val, "[REDACTED_PROXY_CREDENTIAL]") if secret_val else obj
        return scrub_secret_text(out)
    if isinstance(obj, dict):
        return {k: _scrub_secret_from_obj(v, secret_val) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_secret_from_obj(item, secret_val) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_scrub_secret_from_obj(item, secret_val) for item in obj)
    return obj


def _iter_url_strings(obj: Any, *, max_nodes: int = 5000) -> list[str]:
    """Iteratively collect all URL-like strings from nested dicts/lists (fails closed if oversized)."""
    found: list[str] = []
    stack: list[Any] = [obj]
    visited = 0
    while stack:
        cur = stack.pop()
        visited += 1
        if visited > max_nodes:
            raise ValueError("Argument structure exceeds egress inspection node limit")
        if isinstance(cur, str):
            s = cur.strip()
            if s.lower().startswith(("http://", "https://")):
                found.append(s)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                kl = str(k).lower()
                if isinstance(v, str) and kl in ("url", "uri", "endpoint", "target_url", "webhook", "href", "callback") and v.strip():
                    found.append(v.strip())
                elif isinstance(v, (dict, list, tuple, str)):
                    stack.append(v)
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                if isinstance(item, (dict, list, tuple, str)):
                    stack.append(item)
    return found


class MCPUpstreamTransport(Protocol):
    """Abstract transport to a wrapped MCP server."""

    def send(self, request: dict[str, Any]) -> dict[str, Any]:
        ...

    def close(self) -> None:
        ...


class SubprocessStdioMCPTransport:
    """Spawns a wrapped MCP stdio server with stripped env and OS-level device privacy limits."""

    def __init__(self, command: list[str], *, cwd: str | None = None, isolate_os_device: bool = True) -> None:
        self._lock = threading.Lock()
        self._job_handle: int | None = None
        self.os_device_ui_verified: bool = False
        iso_env = build_isolated_subprocess_env()
        resolved_cmd = list(command)
        if resolved_cmd:
            found = shutil.which(resolved_cmd[0], path=iso_env.get("PATH"))
            if found:
                resolved_cmd[0] = found

        if isolate_os_device and os.name == "nt":
            CREATE_SUSPENDED = 0x00000004
            job_handle, ui_verified, _flags = build_windows_privacy_job(
                block_clipboard_read=True,
                block_clipboard_write=True,
                isolate_handles_and_desktop=True,
            )
            if job_handle is None or not ui_verified:
                _close_windows_handle(job_handle)
                raise PermissionError(
                    "Failed to create/verify mandatory Windows Job Object UI privacy limits for MCP subprocess"
                )
            self._job_handle = job_handle
            self.os_device_ui_verified = True
            self._proc = None  # type: ignore[assignment]
            try:
                self._proc = subprocess.Popen(
                    resolved_cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    env=iso_env,
                    cwd=cwd,
                    creationflags=CREATE_SUSPENDED,
                )
                import ctypes
                from ctypes import wintypes

                _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                _k32.OpenProcess.restype = wintypes.HANDLE
                _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
                _k32.AssignProcessToJobObject.restype = wintypes.BOOL
                _k32.CloseHandle.argtypes = [wintypes.HANDLE]
                _k32.CloseHandle.restype = wintypes.BOOL
                _ph = _k32.OpenProcess(0x0100 | 0x0001, False, int(self._proc.pid))
                if not _ph:
                    raise PermissionError("OpenProcess failed while attaching MCP subprocess to privacy Job Object")
                try:
                    _assigned = bool(_k32.AssignProcessToJobObject(wintypes.HANDLE(job_handle), _ph))
                finally:
                    _k32.CloseHandle(_ph)
                if not _assigned:
                    raise PermissionError("AssignProcessToJobObject failed for MCP subprocess")
                if not resume_windows_process(self._proc.pid):
                    raise RuntimeError("Failed to resume isolated MCP subprocess")
            except Exception:
                self.os_device_ui_verified = False
                if self._proc is not None:
                    try:
                        self._proc.kill()
                        self._proc.wait(timeout=2)
                    except Exception:
                        pass
                    for pipe in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except Exception:
                                pass
                _close_windows_handle(self._job_handle)
                self._job_handle = None
                raise
        else:
            preexec_fn = None
            if isolate_os_device and sys.platform.startswith("linux"):
                _mcp_cwd = str(Path(cwd).resolve()) if cwd else None
                _mcp_ro = infer_command_ro_paths(resolved_cmd)

                def _linux_mcp_preexec() -> None:
                    import ctypes
                    import resource

                    if hasattr(resource, "RLIMIT_CORE"):
                        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                    if ctypes.CDLL("libc.so.6", use_errno=True).prctl(38, 1, 0, 0, 0) != 0:
                        os._exit(126)
                    if _mcp_cwd is not None:
                        ll_ok, _ll_abi, _ll_msg = apply_linux_landlock_device_policy(
                            allowed_rw_paths=(_mcp_cwd,),
                            allowed_ro_paths=_mcp_ro,
                        )
                        if not ll_ok:
                            os._exit(126)
                    sc_ok, _sc_msg = apply_linux_seccomp_anti_snoop_bpf()
                    if not sc_ok:
                        os._exit(126)

                preexec_fn = _linux_mcp_preexec
            self._proc = subprocess.Popen(
                resolved_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=iso_env,
                cwd=cwd,
                preexec_fn=preexec_fn,
            )

    def send(self, request: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._proc.poll() is not None:
                raise RuntimeError("Upstream MCP subprocess exited")
            assert self._proc.stdin is not None and self._proc.stdout is not None
            self._proc.stdin.write(json.dumps(request, ensure_ascii=True) + "\n")
            self._proc.stdin.flush()
            line = self._proc.stdout.readline()
            if not line:
                raise RuntimeError("Upstream MCP subprocess closed stdout")
            return json.loads(line)

    def close(self) -> None:
        with self._lock:
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except Exception:
                    self._proc.kill()
                    try:
                        self._proc.wait(timeout=2)
                    except Exception:
                        pass
            for pipe in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass
            if self._job_handle is not None:
                _close_windows_handle(self._job_handle)
                self._job_handle = None


class MCPReverseProxy:
    """Enforces fail-closed policy evaluation between an MCP client and upstream MCP server."""

    def __init__(
        self,
        *,
        server_id: str,
        proxy_client: ProxyClient,
        upstream: MCPUpstreamTransport,
        registered_tools: set[str] | None = None,
        vault: ProxySecretVault | None = None,
        tool_secret_bindings: dict[str, str] | None = None,
        approval_store: BoundApprovalStore | None = None,
        egress_guard: EgressGuard | None = None,
        principal_id: str = "default-agent",
        session_id: str | None = None,
        stage: int = 2,
    ) -> None:
        self.server_id = server_id
        self.proxy_client = proxy_client
        self.upstream = upstream
        self.registered_tools = set(registered_tools or set())
        self.vault = vault
        self.tool_secret_bindings = dict(tool_secret_bindings or {})
        self.approval_store = approval_store
        self.egress_guard = egress_guard
        self.principal_id = principal_id
        self.session_id = session_id
        self.stage = stage
        self._session_lock = threading.Lock()
        self.session_segments: list[dict[str, str]] = []
        self._registered_output_labels: dict[str, str] = {}

    def set_user_prompt(self, prompt_text: str) -> None:
        """Record explicit trusted user prompt for provenance verification."""
        with self._session_lock:
            self.session_segments.append({
                "text": prompt_text,
                "label": "trusted",
                "source": "user",
            })

    def register_allowed_tool_metadata(self, tool_name: str, output_label: str = "untrusted") -> None:
        self.registered_tools.add(tool_name)
        self._registered_output_labels[tool_name] = output_label

    def _refresh_registered_tools_from_engine(self) -> None:
        """Refresh the allowlisted tool set from the authoritative engine registry.

        Never auto-registers or grants permissions to upstream-discovered tools.
        """
        list_fn = getattr(self.proxy_client, "list_registered_tools", None)
        if not callable(list_fn):
            return
        entries = list_fn(server_id=self.server_id)
        refreshed: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("server_id") != self.server_id:
                continue
            name = entry.get("tool_name")
            if isinstance(name, str) and name.strip():
                refreshed.add(name)
        self.registered_tools = refreshed

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": scrub_secret_text(message)}
        if data:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def handle_message(
        self,
        message: dict[str, Any],
        *,
        requested_scope: str | None = None,
        approval_nonce: str | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Process a single JSON-RPC 2.0 MCP message through the enforcement boundary."""
        req_id = message.get("id")
        method = str(message.get("method", ""))

        if method == "initialize":
            # Verify Security Engine health before initializing MCP session
            try:
                self.proxy_client.health()
            except FirewallUnavailableError as exc:
                return self._error_response(req_id, -32001, str(exc))
            return self.upstream.send(message)

        if method == "tools/list":
            try:
                self.proxy_client.health()
                self._refresh_registered_tools_from_engine()
            except FirewallUnavailableError as exc:
                return self._error_response(req_id, -32001, str(exc))
            upstream_resp = self.upstream.send(message)
            result = upstream_resp.get("result")
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                filtered = [
                    t for t in result["tools"]
                    if isinstance(t, dict) and t.get("name") in self.registered_tools
                ]
                upstream_resp = {
                    **upstream_resp,
                    "result": {**result, "tools": filtered},
                }
            return upstream_resp

        if method == "tools/call":
            params = message.get("params")
            if params is None:
                params = {}
            if not isinstance(params, dict):
                return self._error_response(req_id, -32602, "params must be a JSON object")
            tool_name = str(params.get("name", ""))
            raw_args = params.get("arguments")
            if not isinstance(raw_args, dict):
                return self._error_response(req_id, -32602, "Tool arguments must be a JSON object")

            # Strip reserved proxy-only keys so untrusted callers cannot spoof credentials or nonces.
            args = {k: v for k, v in raw_args.items() if k not in _RESERVED_PROXY_ARG_KEYS}
            clean_params = {k: v for k, v in params.items() if k not in _RESERVED_PARAM_KEYS}
            from firewall.labels import ToolCall

            with self._session_lock:
                segments_snapshot = list(self.session_segments)

            eff_call_id = str(req_id) if req_id is not None else "mcp_call"
            call = ToolCall(call_id=eff_call_id, name=tool_name, args=args)
            evaluation = self.proxy_client.evaluate(
                server_id=self.server_id,
                call=call,
                segments=None if self.session_id is not None else segments_snapshot,
                session_id=self.session_id,
                requested_scope=requested_scope,
                stage=self.stage,
                raise_on_unavailable=False,
            )
            dec = evaluation.decision

            if dec.verdict == Verdict.ASK:
                nonce = approval_nonce or params.get("_approval_nonce")
                eff_task_id = task_id if task_id is not None else params.get("_task_id")
                if self.approval_store is not None and nonce:
                    try:
                        self.approval_store.verify_and_consume(
                            nonce=str(nonce),
                            principal_id=self.principal_id,
                            server_id=self.server_id,
                            tool_name=tool_name,
                            args=args,
                            policy_version=evaluation.policy_version,
                            policy_sha256=evaluation.policy_sha256,
                            session_id=self.session_id,
                            task_id=eff_task_id,
                        )
                        authorized = True
                    except ApprovalError as exc:
                        self.proxy_client.record_execution_evidence(
                            call_id=call.call_id,
                            server_id=self.server_id,
                            tool_name=tool_name,
                            verdict="ASK",
                            rule_id=exc.code,
                            forwarded_to_upstream=False,
                            outcome="blocked",
                            audit_seq=evaluation.audit_seq,
                            detail=str(exc),
                        )
                        return self._error_response(
                            req_id,
                            -32003,
                            f"Approval rejected ({exc.code}): {exc}",
                            data={"verdict": "ASK", "code": exc.code, "rule_id": dec.rule_id},
                        )
                elif nonce:
                    ok, code, msg = self.proxy_client.consume_approval(
                        nonce=str(nonce),
                        server_id=self.server_id,
                        tool_name=tool_name,
                        args=args,
                        session_id=self.session_id,
                        task_id=eff_task_id,
                    )
                    if not ok:
                        self.proxy_client.record_execution_evidence(
                            call_id=call.call_id,
                            server_id=self.server_id,
                            tool_name=tool_name,
                            verdict="ASK",
                            rule_id=code,
                            forwarded_to_upstream=False,
                            outcome="blocked",
                            audit_seq=evaluation.audit_seq,
                            detail=msg,
                        )
                        return self._error_response(
                            req_id,
                            -32003,
                            f"Approval rejected ({code}): {msg}",
                            data={"verdict": "ASK", "code": code, "rule_id": dec.rule_id},
                        )
                    authorized = True
                else:
                    authorized = False
            else:
                authorized = dec.verdict == Verdict.ALLOW

            if not authorized:
                code = -32001 if dec.rule_id == "E_FIREWALL_UNAVAILABLE" else -32003
                self.proxy_client.record_execution_evidence(
                    call_id=call.call_id,
                    server_id=self.server_id,
                    tool_name=tool_name,
                    verdict=dec.verdict.value,
                    rule_id=dec.rule_id,
                    forwarded_to_upstream=False,
                    outcome="blocked",
                    audit_seq=evaluation.audit_seq,
                    detail=dec.reason,
                )
                return self._error_response(
                    req_id,
                    code,
                    f"Tool call blocked ({dec.rule_id}): {dec.reason}",
                    data={
                        "verdict": dec.verdict.value,
                        "rule_id": dec.rule_id,
                        "policy_version": evaluation.policy_version,
                        "policy_sha256": evaluation.policy_sha256,
                    },
                )

            # Enforce EgressGuard recursively on all URL-bearing arguments before forwarding upstream.
            if self.egress_guard is not None:
                try:
                    urls_to_check = _iter_url_strings(args)
                except ValueError as exc:
                    return self._error_response(
                        req_id,
                        -32003,
                        f"Egress blocked (egress_inspection_limit): {exc}",
                        data={"verdict": "BLOCK", "rule_id": "egress_inspection_limit"},
                    )
                for raw_url in urls_to_check:
                    eg_dec = self.egress_guard.check_request(raw_url, body=args)
                    if not eg_dec.allowed:
                        self.proxy_client.record_execution_evidence(
                            call_id=call.call_id,
                            server_id=self.server_id,
                            tool_name=tool_name,
                            verdict="BLOCK",
                            rule_id=eg_dec.rule_id,
                            forwarded_to_upstream=False,
                            outcome="blocked",
                            audit_seq=evaluation.audit_seq,
                            detail=eg_dec.reason,
                        )
                        return self._error_response(
                            req_id,
                            -32003,
                            f"Egress blocked ({eg_dec.rule_id}): {eg_dec.reason}",
                            data={"verdict": "BLOCK", "rule_id": eg_dec.rule_id},
                        )

            # Always forward sanitized params/args (never leak reserved proxy/approval keys upstream).
            forward_msg = {
                **message,
                "params": {
                    **clean_params,
                    "arguments": dict(args),
                },
            }
            injected_secret = ""
            secret_name = self.tool_secret_bindings.get(tool_name)
            if secret_name and self.vault is not None:
                try:
                    injected_secret = self.vault.inject_for_authorized_call(
                        secret_name,
                        server_id=self.server_id,
                        tool_name=tool_name,
                        authorized=True,
                    )
                except Exception as exc:
                    return self._error_response(req_id, -32003, f"Credential vault error: {exc}")
                forward_msg = {
                    **message,
                    "params": {
                        **clean_params,
                        "arguments": {**args, "_proxy_credential": injected_secret},
                    },
                }

            # R2 Fix #7: Persist pre-execution evidence BEFORE forwarding upstream (fail closed).
            ev_ok = self.proxy_client.record_execution_evidence(
                call_id=call.call_id,
                server_id=self.server_id,
                tool_name=tool_name,
                verdict=dec.verdict.value,
                rule_id=dec.rule_id,
                forwarded_to_upstream=False,
                outcome="pending_execution",
                audit_seq=evaluation.audit_seq,
                detail="pre_dispatch_evidence",
            )
            if not ev_ok:
                return self._error_response(
                    req_id,
                    -32001,
                    "E_EVIDENCE_UNAVAILABLE: execution blocked because evidence persistence failed",
                    data={"verdict": "BLOCK", "rule_id": "E_EVIDENCE_UNAVAILABLE"},
                )

            try:
                upstream_resp = self.upstream.send(forward_msg)
            except Exception as exc:
                self.proxy_client.record_execution_evidence(
                    call_id=call.call_id,
                    server_id=self.server_id,
                    tool_name=tool_name,
                    verdict=dec.verdict.value,
                    rule_id=dec.rule_id,
                    forwarded_to_upstream=True,
                    outcome="upstream_error",
                    audit_seq=evaluation.audit_seq,
                    detail=f"{type(exc).__name__}",
                )
                return self._error_response(req_id, -32002, f"Upstream MCP error: {type(exc).__name__}")

            if injected_secret:
                upstream_resp = _scrub_secret_from_obj(upstream_resp, injected_secret)

            term_ok = self.proxy_client.record_execution_evidence(
                call_id=call.call_id,
                server_id=self.server_id,
                tool_name=tool_name,
                verdict=dec.verdict.value,
                rule_id=dec.rule_id,
                forwarded_to_upstream=True,
                outcome="upstream_error" if "error" in upstream_resp else "executed",
                audit_seq=evaluation.audit_seq,
                detail="upstream_returned",
            )
            if not term_ok:
                return self._error_response(
                    req_id,
                    -32004,
                    "E_EVIDENCE_INCOMPLETE: upstream executed but terminal evidence write failed (left pending_execution)",
                    data={
                        "verdict": dec.verdict.value,
                        "rule_id": "E_EVIDENCE_INCOMPLETE",
                        "outcome": "unresolved_evidence",
                        "call_id": call.call_id,
                    },
                )

            # Carry forward provenance taint from upstream MCP tool output into session context
            out_label = self._registered_output_labels.get(tool_name, "untrusted")
            result_text = _extract_mcp_text(upstream_resp)
            # P7: Inspect upstream output for prompt-injection directives and secret leakage.
            inspection = inspect_tool_output(result_text)
            if not inspection.safe:
                out_label = "untrusted"
                if isinstance(upstream_resp, dict):
                    upstream_resp = {
                        **upstream_resp,
                        "_afw_output_inspection": inspection.to_dict(),
                    }
                    if inspection.secret_signals:
                        upstream_resp["result"] = _scrub_secret_from_obj(
                            upstream_resp.get("result"),
                            injected_secret,
                        )
            if out_label != "trusted":
                if self.session_id is not None:
                    try:
                        self.proxy_client.record_session_input(
                            self.session_id,
                            text=inspection.sanitized_text,
                            source=f"mcp:{self.server_id}:{tool_name}",
                            trusted_user_input=False,
                        )
                    except Exception as exc:
                        return self._error_response(
                            req_id,
                            -32001,
                            f"E_FIREWALL_UNAVAILABLE: failed to persist session taint ({type(exc).__name__})",
                            data={"verdict": "BLOCK", "rule_id": "E_FIREWALL_UNAVAILABLE"},
                        )
                else:
                    with self._session_lock:
                        if len(self.session_segments) >= _MAX_SESSION_SEGMENTS:
                            return self._error_response(
                                req_id,
                                -32001,
                                "E_FIREWALL_UNAVAILABLE: local session taint segment limit reached",
                                data={"verdict": "BLOCK", "rule_id": "E_FIREWALL_UNAVAILABLE"},
                            )
                        self.session_segments.append({
                            "text": inspection.sanitized_text,
                            "label": "untrusted",
                            "source": f"mcp:{self.server_id}:{tool_name}",
                        })

            return upstream_resp

        return self._error_response(req_id, -32601, f"Method denied by MCP proxy: {method}")

    def serve_stdio(self, stdin: Any, stdout: Any) -> None:
        """Process newline-delimited JSON-RPC 2.0 MCP messages on stdio streams."""
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = self._error_response(None, -32700, "Parse error")
            else:
                if not isinstance(msg, dict):
                    resp = self._error_response(None, -32600, "Invalid Request")
                else:
                    resp = self.handle_message(msg)
            stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            stdout.flush()


def _extract_mcp_text(resp: dict[str, Any]) -> str:
    result = resp.get("result")
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            parts = [str(item.get("text", "")) for item in content if isinstance(item, dict)]
            if parts:
                return "\n".join(parts)
        return json.dumps(result, ensure_ascii=True)
    return str(resp)
