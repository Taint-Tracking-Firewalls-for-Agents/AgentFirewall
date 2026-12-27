"""P9.1: Real stdio MCP executor adapter attaching SubprocessStdioMCPTransport to task orchestration."""
from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any, Callable

from proxy.mcp_proxy import SubprocessStdioMCPTransport


def load_mcp_server_commands(config_path: str | Path) -> dict[str, list[str]]:
    """Load and validate stdio MCP server commands from a JSON {'mcpServers': ...} config."""
    p = Path(config_path)
    if not p.is_file():
        raise ValueError(f"MCP servers config not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        raise ValueError("MCP servers config must contain a top-level 'mcpServers' object")
    out: dict[str, list[str]] = {}
    for server_id, entry in data["mcpServers"].items():
        if not isinstance(entry, dict):
            continue
        cmd = entry.get("command")
        args = entry.get("args", [])
        if not isinstance(cmd, str) or not cmd.strip():
            # Remote HTTP/SSE servers are intentionally skipped (unsupported by stdio executor).
            continue
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ValueError(f"Invalid args list for MCP server {server_id!r}")
        out[str(server_id)] = [cmd, *args]
    return out


class StdioMCPExecutorRegistry:
    """Manages real stdio MCP upstream subprocesses safely for GovernedTaskOrchestrator."""

    def __init__(self, server_commands: dict[str, list[str]]) -> None:
        self._commands = {k: list(v) for k, v in server_commands.items()}
        self._lock = threading.Lock()
        self._transports: dict[str, SubprocessStdioMCPTransport] = {}
        self._initialized: set[str] = set()
        self._req_id = 0

    def _next_id(self) -> int:
        with self._lock:
            self._req_id += 1
            return self._req_id

    def _evict_transport(self, server_id: str) -> None:
        with self._lock:
            tr = self._transports.pop(server_id, None)
            self._initialized.discard(server_id)
        if tr is not None:
            try:
                tr.close()
            except Exception:
                pass

    def _get_transport(self, server_id: str) -> SubprocessStdioMCPTransport:
        need_init = False
        with self._lock:
            tr = self._transports.get(server_id)
            if tr is not None and getattr(tr, "_proc", None) is not None and tr._proc.poll() is not None:
                self._transports.pop(server_id, None)
                self._initialized.discard(server_id)
                try:
                    tr.close()
                except Exception:
                    pass
                tr = None
            if tr is None:
                cmd = self._commands.get(server_id)
                if not cmd:
                    raise KeyError(f"No stdio command configured for MCP server {server_id!r}")
                tr = SubprocessStdioMCPTransport(cmd)
                self._transports[server_id] = tr
            if server_id not in self._initialized:
                need_init = True
        if need_init:
            try:
                resp = tr.send({
                    "jsonrpc": "2.0",
                    "id": self._next_id(),
                    "method": "initialize",
                    "params": {},
                })
                if not isinstance(resp, dict):
                    raise RuntimeError(f"MCP initialize returned non-object for {server_id}")
                if "error" in resp:
                    raise RuntimeError(f"MCP initialize failed for {server_id}: {resp['error']}")
                with self._lock:
                    self._initialized.add(server_id)
            except Exception:
                self._evict_transport(server_id)
                raise
        return tr

    def list_tools(self, server_id: str) -> list[dict[str, Any]]:
        tr = self._get_transport(server_id)
        try:
            resp = tr.send({
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "tools/list",
                "params": {},
            })
        except Exception:
            self._evict_transport(server_id)
            raise
        if not isinstance(resp, dict):
            raise RuntimeError("MCP tools/list returned non-object response")
        if "error" in resp:
            raise RuntimeError(f"MCP tools/list failed: {resp['error']}")
        result = resp.get("result") or {}
        tools = result.get("tools") or []
        return [t for t in tools if isinstance(t, dict)]

    def call_tool(self, server_id: str, tool_name: str, args: dict[str, Any]) -> Any:
        tr = self._get_transport(server_id)
        try:
            resp = tr.send({
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": dict(args)},
            })
        except Exception:
            self._evict_transport(server_id)
            raise
        if not isinstance(resp, dict):
            raise RuntimeError("MCP tools/call returned non-object response")
        if "error" in resp:
            raise RuntimeError(f"MCP upstream error: {resp['error']}")
        return resp.get("result")

    def as_executor_map(self) -> dict[str, Callable[[str, dict[str, Any]], Any]]:
        """Return `{server_id: (tool_name, args) -> result}` mapping for create_security_app."""
        return {
            sid: (lambda tool_name, args, _sid=sid: self.call_tool(_sid, tool_name, args))
            for sid in self._commands
        }

    def close(self) -> None:
        with self._lock:
            for tr in self._transports.values():
                try:
                    tr.close()
                except Exception:
                    pass
            self._transports.clear()
            self._initialized.clear()
