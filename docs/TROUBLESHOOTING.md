# AgentFirewall — Beta Troubleshooting & Security Reporting

## Common Issues
- **`agentfirewall` not found:** Activate the virtual environment where you ran `pip install -e .` (or `pip install .`).
- **`proxy-stdio` fails with `No module named proxy`:** Install `agentfirewall` into the exact Python environment referenced by the wrapped MCP client config.
- **`tools/list` returns `[]`:** Confirm the Security Engine is running and tools are registered for that exact `server_id`. Restart the wrapped MCP session after registering new tools.
- **Dashboard shows `Engine offline` / `UNVERIFIED`:** Ensure `dashboard/.env.local` defines `AGENTFIREWALL_ENGINE_URL`, `AGENTFIREWALL_TOKEN`, and `AGENTFIREWALL_ADMIN_TOKEN`, and that `agentfirewall engine --production` is running on `127.0.0.1:8080`.
- **Approval mutation returns `401`:** Sign in on `/approvals` with an individual `operator_id` (generic `admin` is rejected). Sessions expire automatically and clear on Next.js restart.
- **`update-verify` reports missing backend:** Install optional signing support: `pip install "agentfirewall[signing]"`.

## Security Reporting & Beta Feedback
- **Vulnerabilities:** Report privately via GitHub Security Advisories at `https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/security`. Never share tokens, `config.env`, or private email/tool contents.
- **Beta Feedback Checklist:**
  1. OS + Python version + `agentfirewall doctor` output (sanitized — zero secrets).
  2. Whether using standard local mode or Docker isolation.
  3. Exact steps to reproduce and expected vs. observed verdict (`ALLOW` / `ASK` / `BLOCK`).
