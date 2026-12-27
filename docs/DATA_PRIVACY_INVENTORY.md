# AgentFirewall — Factual Data Inventory, Retention & Third-Party Disclosure

> **Status:** Code-verified engineering inventory for version `1.0.0` (`beta/agentfirewall-first-release`). Legal documents in `docs/legal/` are drafts requiring qualified legal review before public launch.

## 1. Data Inventory & Data Flows

| Component | Data Processed | Purpose | Local vs. External | Storage Location | Access | Retention / Deletion | Security Controls & Limits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Security Engine & Policy Evaluator** (`src/proxy/server.py`, `src/firewall/evaluator.py`) | Tool name, server ID, sanitized arguments, verdict (`ALLOW`/`ASK`/`BLOCK`), rule ID, principal/session/task IDs | Deterministic policy enforcement | Local (`127.0.0.1` by default) | In-memory sessions + `sessions_engine.db` | Authenticated runtime/admin token holders | Sessions bounded & expire; local DB deletable via `--purge-data` | Distinct CSPRNG runtime/admin tokens; fails closed on error |
| **Provenance & Taint Tracking** (`src/firewall/provenance_graph.py`) | Segment IDs, trust labels (`TRUSTED`/`UNTRUSTED`), lineage edges, source identifiers | Track untrusted influence across tool calls | Local | `provenance_engine.db` | Security Engine & authorized API callers | Persists until local DB deletion | Bounded memory/segment caps; integrity checks |
| **Device Privacy Guard** (`src/firewall/device_privacy.py`) | Capability class, resource label (e.g., window/device name), grant ID, SHA-256 hash of grant token, purpose, expiry | Enforce `ASK`/`BLOCK` defaults for sensitive device capabilities | Local | **In-memory only** (ephemeral grants) | Requesting principal/session + operator | Invalidated immediately on expiry, revocation, or restart | `clipboard`, `keystrokes`, `password`, `image`, `audio`, `video`, `buffer`, `content`, `text` redacted to `[REDACTED_DEVICE_DATA]` |
| **Approvals & Identity** (`src/firewall/approvals.py`, `src/firewall/identity.py`) | Operator/agent IDs, bound action hashes, expiry, single-use nonces, revocation state | Action-bound human approval & least-privilege auth | Local | `ops_engine.db`, `capabilities_engine.db`, `crl_engine.db` | Engine & authenticated admin/operator | CRL persists across restarts; operator sessions expire & bounded | SHA-256 token hashing; replay rejected; no self-approval |
| **Audit System** (`src/firewall/audit.py`, `src/firewall/storage.py`) | Timestamp, verdict, rule ID, server/tool ID, scrubbed args, chain hash / HMAC-SHA256 | Tamper-evident security evidence | Local | `audit_engine.db` | Engine & authenticated admin token | Persists until explicitly deleted by owner | Secret scrubbing (`scrub_secret_text`); SHA-256 + optional HMAC-SHA256 chain. **Do not auto-delete without policy.** |
| **Emergency Lockdown** (`src/firewall/self_protect.py`) | Phase, `incident_id`, actor ID, transition reason, server integrity check booleans | Fail-secure compromise containment & verified recovery | Local | `lockdown_state.json` | Engine & authenticated admin token | Persists across restarts | Caller `integrity_verified` Boolean ignored; incident replay rejected |
| **WS4 Threat Intelligence** (`src/firewall/intel_*.py`) | Public advisories (NVD, OSV POST, CISA KEV, CWE, MITRE ATT&CK, MITRE ATLAS, OWASP GenAI) | Advisory vulnerability & threat RAG | **Local KB; external HTTPS only when explicitly enabled** (`--fetch`/opt-in) | `intel_engine.db` | Engine & read-only `/v1/intel/rag` | Refreshable/deletable local SQLite KB | Disabled by default at startup; bounded retries/size/SSRF checks; never sends private prompts (OSV POST sends package ecosystem/name/version only) |
| **LLM Agent / Optional Planner** (`src/agent/llm_agent.py`, `src/firewall/planner.py`) | Task goal / prompt sent only to user-configured LLM provider | Optional task planning or agent execution | **External when configured** (user's own API key/provider) | Not retained by AgentFirewall beyond task state in `tasks_engine.db` | User's chosen LLM provider | Governed by provider's retention policy | Routed through `ModelGatewayGuard` (HTTPS, destination, secret checks) |
| **Dashboard & BFF** (`dashboard/`) | Engine health, audit summaries, approvals, lockdown status, **necessary** operator session cookie | Local operator UI & CSRF-protected BFF | Local (`127.0.0.1:3000`) | Browser memory + `HttpOnly` session cookie (no analytics/ad cookies) | Authenticated operator | Session expiry & logout | CSRF header (`X-AFW-CSRF: "1"`); never exposes server admin token to viewers |
| **CLI & Installer** (`src/proxy/cli.py`, `src/proxy/onboarding.py`) | CSPRNG tokens (`config.env`), policy copy (`policy.yaml`), backup copies (`backups/`), MCP wrap manifest | Local setup, diagnostics, upgrade, repair, rollback | Local | `~/.agentfirewall/` | Local OS user | Preserved on default `uninstall --confirm`; removed on `--purge-data` | Restrictive permissions where supported; secrets never echoed |
| **Updates** (`src/proxy/updates.py`) | Signed manifest JSON & wheel SHA-256 | Verify release integrity | Local / HTTPS when invoked | Local temp/backup | Local OS user | Cleaned after apply/rollback | Ed25519 signature verification; revoked key rejection |

## 2. Retention, Deletion & Backups (Local Installations)
AgentFirewall does **not** operate a hosted cloud account or central user-data service.
- **Default uninstall (preserves user data & audit evidence):**
  ```bash
  agentfirewall uninstall --confirm
  ```
  Removes `config.env` and `install.json` while preserving `data/`, `backups/`, and `policy.yaml`.
- **Full local deletion (irreversible):**
  ```bash
  agentfirewall uninstall --confirm --purge-data
  ```
  Removes `~/.agentfirewall/` including local SQLite databases, audit history, policies, and upgrade/repair backups.
- **Manual backups:** Any snapshots copied outside `~/.agentfirewall/` (for example, MCP config backups or WSL2 sync backups under `~/afw-backups/`) must be deleted separately by the user.
- **Security evidence note:** Audit logs are never automatically purged to avoid destroying incident evidence.

## 3. Third-Party Dependencies Inventory

### Python Core (`pyproject.toml` — authoritative)
| Package | Constraint | Purpose | External Network? | Notes |
| --- | --- | --- | --- | --- |
| `PyYAML` | `>=6.0` | Policy YAML parsing | No | Required |
| `requests` | `>=2.31` | Engine HTTP client & opt-in WS4 feeds | Only when invoked | Required |
| `pydantic` | `>=2.0` | Request/schema validation | No | Required |
| `jsonschema` | `>=4.18` | MCP tool input schema validation | No | Required |
| `starlette` | `>=0.37` | Security Engine HTTP/ASGI framework | Server bind only | Required |
| `uvicorn` | `>=0.29` | Local ASGI server | Server bind only | Required |
| `python-dotenv` | `>=1.0` | Local env file loading | No | Required |
| `openai` | `>=1.0` | Optional LLM provider client | Only when user configures API key | Governed by `ModelGatewayGuard` |
| `cryptography` | `>=42.0` (optional `signing`) | Ed25519 update manifest verification | No | Optional |
| `streamlit` / `matplotlib` | Optional `dashboard` | Legacy dashboard views | No | Optional |
| `pytest` | `>=8.0` (optional `dev`) | Test suite | Opt-in live intel test only | Dev-only |

### Dashboard (`dashboard/package.json`)
| Package | Constraint | Purpose | External Network? |
| --- | --- | --- | --- |
| `next` | `^15.3.0` | Next.js Command Center & BFF | No telemetry enabled in app config |
| `react` / `react-dom` | `^19.1.0` | UI rendering | No |
| `lucide-react` | `^0.511.0` | UI icons (ISC license) | No |
| `tailwindcss` / `@tailwindcss/postcss` | `^4.1.0` | Styling | No |
| `typescript` / `vitest` / `@types/*` | Dev | Typecheck & tests | No |

*(Exact license audit of transitive dependencies requires running a license-scanner tool before commercial redistribution. Do not assume unverified transitive packages share the MIT license.)*

## 4. Cookies, Forms, Email & Children's Privacy Applicability
- **Cookies / tracking:** No advertising, analytics, or cross-site tracking cookies are used in `dashboard/`. Only necessary operator session state is used. No decorative consent banner is added.
- **Forms & marketing emails:** No registration forms, newsletter subscriptions, or marketing email pipelines exist in this repository.
- **Refund Policy:** Not applicable — no paid billing, checkout, or subscription system exists in this repository.
- **Children's privacy:** AgentFirewall is a general-purpose developer security tool not directed toward children under 13. No age-verification gate is implemented, and no COPPA compliance is claimed without formal legal review.
