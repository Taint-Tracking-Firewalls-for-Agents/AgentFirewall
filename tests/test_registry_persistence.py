"""Regression & adversarial tests for integrity-protected persistent MCPToolRegistry."""
from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from firewall.registry import MCPToolRegistry


def test_registry_persistence_revocation_and_tamper_fail_closed(tmp_path: Path):
    db_file = tmp_path / "registry.db"
    reg1 = MCPToolRegistry(db_path=db_file)
    entry = reg1.register(
        server_id="mail-mcp",
        tool_name="read_inbox",
        input_schema={"type": "object", "properties": {"folder": {"type": "string"}}, "required": ["folder"]},
        risk_tier="read_only",
        permitted_scopes=["inbox.read"],
        output_label="untrusted",
    )
    assert entry.revoked is False
    assert reg1.validate_call(
        server_id="mail-mcp",
        tool_name="read_inbox",
        args={"folder": "INBOX"},
        requested_scope="inbox.read",
    ).allowed is True
    reg1.close()

    # Restart -> registration persists cleanly
    reg2 = MCPToolRegistry(db_path=db_file)
    assert reg2.validate_call(
        server_id="mail-mcp",
        tool_name="read_inbox",
        args={"folder": "INBOX"},
        requested_scope="inbox.read",
    ).allowed is True

    # Revoke persists across restart and blocks calls with mcp_tool_revoked
    assert reg2.revoke("mail-mcp", "read_inbox", reason="compromised upstream") is True
    reg2.close()

    reg3 = MCPToolRegistry(db_path=db_file)
    v_rev = reg3.validate_call(
        server_id="mail-mcp",
        tool_name="read_inbox",
        args={"folder": "INBOX"},
        requested_scope="inbox.read",
    )
    assert v_rev.allowed is False
    assert v_rev.rule_id == "mcp_tool_revoked"
    reg3.close()

    # Direct SQLite tamper (attempting to un-revoke or alter risk_tier) fails closed!
    conn = sqlite3.connect(str(db_file))
    conn.execute(
        "UPDATE registered_mcp_tools SET payload_json = replace(payload_json, '\"revoked\":true', '\"revoked\":false')"
    )
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="integrity check failed"):
        MCPToolRegistry(db_path=db_file)
