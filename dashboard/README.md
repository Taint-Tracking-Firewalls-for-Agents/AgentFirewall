# AgentFirewall Command Center (Next.js)

Local-first AI-agent security Command Center built with **Next.js (App Router)**, **TypeScript**, and **Tailwind CSS v4**. Preserves the existing AgentFirewall brand identity (**Light: Mint & Navy** and **Dark: Ink & Lime**) with consistent security semantics (`ALLOW/PROTECTED` green, `ASK/WARNING` amber, `BLOCK/DENIED` red, `TRUSTED` blue).

## Quick Start

1. Configure server-only BFF environment variables (never use `NEXT_PUBLIC_` for secrets):

```bash
cp .env.example .env.local
# Populate AGENTFIREWALL_TOKEN and AGENTFIREWALL_ADMIN_TOKEN from ~/.agentfirewall/config.env
```

2. Install dependencies and start locally (bound to `127.0.0.1:3000`):

```bash
npm install
npm run dev
```

3. Production build & checks:

```bash
npm run typecheck
npm test
npm run build
npm start
```

## Security Architecture (BFF)

- Browser JavaScript **never** receives `AGENTFIREWALL_TOKEN`, `AGENTFIREWALL_ADMIN_TOKEN`, or the engine `operator_token`.
- Operator login (`POST /api/auth/login`) exchanges an individual `operator_id` with the engine (`/v1/operators/login`) and stores the resulting `operator_token` strictly inside a bounded server-side session map keyed by a signed `HttpOnly; SameSite=Strict` cookie.
- Every state-changing BFF route enforces `X-AFW-CSRF: 1`, `Origin` host matching, and `Sec-Fetch-Site` checks.
- The UI is strictly an observation and interaction layer. Deterministic `ALLOW / ASK / BLOCK` policy enforcement lives exclusively in the Python Security Engine and `MCPReverseProxy`.

## Live vs. Preview Capabilities

| Capability | Status | Engine Contract |
| :--- | :--- | :--- |
| Health & Policy Metadata | Live | `GET /health` |
| Registered MCP Tool Matrix | Live | `GET /v1/tools` |
| Sanitized Audit Feed | Live (admin token) | `GET /v1/audit` |
| Approval Queue & Mutations | Live (operator login) | `GET /v1/approvals`, `POST /v1/approvals/{nonce}/approve\|revoke` |
| SecOps Inventory & Containment | Live (admin token / operator) | `GET /v1/secops`, `POST /v1/containment` |
| Session Provenance Graph | Live (on-demand lookup) | `GET /v1/provenance/{session_id}` |
| Autonomous Task Scheduler | Planned (preview UI only) | Not yet implemented on engine |
| Live Network Egress Stream | Missing backend endpoint (preview UI only) | Not yet exposed by engine |

When the Security Engine is offline or unconfigured, the Command Center honestly displays **`Engine offline`** / **`UNVERIFIED`** or **`UNPROTECTED`**. Developers can explicitly toggle **Preview** in the top bar to inspect illustrative fixtures; mutations are always disabled in Preview mode.
