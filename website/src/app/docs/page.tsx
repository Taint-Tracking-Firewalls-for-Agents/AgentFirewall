export default function DocsPage() {
  return (
    <div className="space-y-8 max-w-4xl">
      <div>
        <h1 className="font-display font-black text-4xl lg:text-5xl uppercase">Documentation</h1>
        <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
          Local installation, first-run setup, MCP wrapping, policies, approvals, and troubleshooting.
        </p>
      </div>

      {[
        {
          title: "1. Installation & First-Run Setup",
          code: `pip install -e .\nagentfirewall init\nagentfirewall doctor`,
          body: "Creates ~/.agentfirewall/ with distinct cryptographically generated secrets (config.env), default policy.yaml, and SQLite databases. Existing secrets are never overwritten without --force-rotate-secrets.",
        },
        {
          title: "2. Starting the Security Engine",
          code: `agentfirewall engine --production`,
          body: "Runs the authenticated Starlette engine bound to 127.0.0.1:8080 by default. Distinct strong runtime/admin tokens are required in production mode.",
        },
        {
          title: "3. MCP Integration & Rollback",
          code: `agentfirewall wrap --dry-run\nagentfirewall wrap --config .mcp.json --yes\nagentfirewall wrap --config .mcp.json --rollback`,
          body: "Safely wraps supported stdio MCP client configs ('mcpServers' JSON format) after creating a timestamped backup. Install agentfirewall in the Python environment referenced by the generated proxy-stdio command. Remote HTTP/SSE servers are flagged and left untouched.",
        },
        {
          title: "4. Local Command Center Dashboard",
          code: `cd dashboard\ncp .env.example .env.local\nnpm install && npm run dev`,
          body: "Connects to the local engine exclusively through server-side Next.js BFF API routes. Engine bearer tokens never reach browser JavaScript or localStorage.",
        },
        {
          title: "5. Honest Limitations",
          body: "Direct unwrapped SDK calls and OS sockets outside proxy/container egress rules are not intercepted. Installing AgentFirewall alone does not protect an agent until traffic is routed through the proxy and verified via `agentfirewall status`.",
        },
      ].map((sec) => (
        <section key={sec.title} className="afw-card p-5 space-y-2.5 text-[12px]">
          <h2 className="font-display font-bold text-2xl uppercase">{sec.title}</h2>
          <p style={{ color: "var(--muted)" }}>{sec.body}</p>
          {sec.code && (
            <pre className="afw-alt p-3 overflow-x-auto text-[11px]">{sec.code}</pre>
          )}
        </section>
      ))}
    </div>
  );
}
