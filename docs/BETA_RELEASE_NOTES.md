# AgentFirewall — Controlled Beta Release Notes (RC `0.1.0-beta.1`)

> **Status:** Release Candidate prepared locally. Public distribution, Git tagging, and Vercel production deployment require explicit repository-owner approval.

## Highlights
- **Python Packaging (P1):** Proper `src/` layout in `pyproject.toml` exposing the `agentfirewall` CLI entrypoint (`proxy.cli:main`).
- **First-Run Onboarding & MCP Integration (P2):**
  - `agentfirewall init` creates `~/.agentfirewall/` with distinct cryptographically generated secrets and initialized SQLite stores.
  - `agentfirewall wrap` backs up supported stdio MCP JSON configs (`mcpServers`), wraps them via `proxy-stdio` without leaking secrets, supports `--dry-run` and byte-exact `--rollback`, and explicitly flags unsupported HTTP/SSE configs.
  - `proxy-stdio` now queries authenticated `GET /v1/tools` so `tools/list` exposes only registered tools for that `server_id` (failing safely to empty when discovery fails).
  - Lifecycle commands: `status`, `doctor`, `upgrade`, `uninstall --confirm` (preserves user data by default).
- **Local-First Next.js Command Center (P3):**
  - 8 App Router pages (`/`, `/tasks`, `/agents`, `/provenance`, `/approvals`, `/policies`, `/security`, `/settings`) in **Mint & Navy** (Light) and **Ink & Lime** (Dark) with consistent security color semantics.
  - Server-side BFF with signed `HttpOnly; SameSite=Strict` operator cookies, CSRF + Origin validation, zero browser-exposed engine tokens, and explicit Preview mode.
- **Public Website & Synthetic Demo (P4):**
  - Isolated static Next.js site under `website/` (`output: "export"`, `vercel.json` security headers).
  - Zero local engine connections, zero secrets, and zero mutations.
- **Signed Release Verification & Rollback (P5):**
  - `src/proxy/updates.py` enforces Ed25519 public-key manifest verification (via optional `agentfirewall[signing]` / `cryptography>=42.0`), HTTPS-only URLs, SHA-256 package checks, active-session protection, pre-update backups, interrupted-update detection, and user-data-preserving rollback.
  - CLI commands: `agentfirewall update-verify`, `agentfirewall update-rollback`.

## Known Limitations
- **Autonomous Task Orchestration:** Not yet implemented on the engine; Command Center derives observed tasks from audit events.
- **Live Network Egress Streaming:** Dedicated streaming egress endpoint is not yet exposed by the engine.
- **Interactive `ASK` Approval Delivery via `proxy-stdio`:** Blocking without approval is verified; passing live `_approval_nonce` interactively via `proxy-stdio` remains a future integration test.
- **Platform Testing:** Verified on Windows native Python 3.14 and Docker Desktop WSL2 Linux containers. macOS and native POSIX `0700`/`0600` chmod behavior are untested.
- **Release Signing Key:** No production Ed25519 private key exists in the repository; the owner must provision the keypair offline before publishing signed beta releases.
