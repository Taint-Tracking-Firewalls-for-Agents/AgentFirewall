# AgentFirewall v1.0.0 Release Checklist

Authoritative status tracker. Updated with observed evidence only.

| Area | Status | Evidence / Remaining Limits |
|---|---|---|
| P0: Enforcement reporting (`REQUESTED`/`APPLIED`/`VERIFIED`) | **VERIFIED** | `control_states` + `backend` + `UNENFORCED` on Docker failure in `src/proxy/isolation.py`; `tests/test_v1_campaign.py` |
| P0: Authorization & approvals (`ALLOW`/`ASK`/`BLOCK`) | **VERIFIED** | Policy verifier (`2048` seq / `4096` steps, `0` violations), lockdown approval suspension, single-use bound nonces, replay/TOCTOU tests |
| P0: Audit integrity | **VERIFIED** | SHA-256 chain + optional HMAC-SHA256 (`storage.py`), tamper/truncation tests, redacted storage |
| P0: Sandbox & OS enforcement (Linux Docker / Windows) | **VERIFIED** | Live Docker WSL2 (`Seccomp: 2`, `CapEff: 0`, `NoNewPrivs: 1`, `uid=65534`, `ro_blocked`, `/tmp noexec`, `cgroup` mem limit, `--network=none`, timeout cleanup); Windows Job Object attachment tested (stress limits not runtime-tested) |
| P0: Self-protection & recovery | **VERIFIED** | Persistent `CredentialRevocationList` + `LockdownController` (`incident_id`-bound, server-side `audit_chain_intact` / `policy_loaded` / `registry_available` / `lockdown_state_not_corrupt` checks; caller `integrity_verified` Boolean ignored; replay rejected `409`; revoked credentials preserved); `tests/test_emergency_lockdown_e2e.py` |
| P0: Dashboard lockdown/recovery UI | **VERIFIED (build + tests + live unauth)** | BFF `GET`/`POST /api/lockdown` (CSRF + operator session + never forwards `integrity_verified`) and `<LockdownPanel />` on `/security`; `tsc`, Vitest `17/17`, `next build` `16/16`, live browser `401` check on `/security` |
| P1: Agent-managed installation & lifecycle | **VERIFIED (CLI)** | `init`, `wrap`, `proxy-stdio`, `status`, `doctor`, `upgrade`, `uninstall`, clean wheel install (`agentfirewall 0.1.0`) in isolated venv; `_is_already_wrapped` recognizes `launch_mcp_proxy.py`; autonomous third-party desktop client UI install not yet live-verified |
| P1: Native platform plugins (`claude-code`, `cursor`, `antigravity`) | **VERIFIED (package + live hook)** | All 3 packages aligned on `--url` and `AGENTFIREWALL_TOKEN`; Antigravity global plugin synced (backup `agentfirewall-20261224T053754Z`, SHA-256 `10/10` match, UTF-8 no BOM, `"disabled": true`); controlled live engine test of synced `pre_tool_guard.py` passed (`allow`/`deny`/401/missing-token/engine-down/audit); `claude plugin validate` passed with 0 warnings; interactive Antigravity/Claude Code/Cursor desktop UI turns still pending |
| P1: MCP & plugin security | **VERIFIED** | Real `mcp 2.4.1`, `langchain-core 1.9.6`, `llama-index-core 1.14.26` tested in isolated venv; drift/rug-pull, output inspection (role-delimiter, bidi, zero-width de-obfuscation), and `read_only` tier-mismatch risk scoring (`advisory_only=True`, `can_authorize=False`) |
| P1: Behavioral monitoring | **VERIFIED** | Persistent SQLite `BehaviorDetector` baselines, poisoning resistance, bounded memory, `can_authorize=False` |
| P1: Threat intelligence (WS4) | **VERIFIED** | All 7 live feeds verified (`nvd`, `osv` POST, `cisa_kev`, `cwe`, `mitre_attack`, `mitre_atlas` multi-hop symlink, `owasp_genai`), SQLite KB restart, resume invalidation; Windows & Linux WSL2 full suite parity **`241 passed, 0 failed, 0 skipped`** |
| P1: Dashboard & public docs | **VERIFIED** | Next.js `dashboard/` (`tsc`, Vitest `17/17`, `next build` `16/16`), `approvals/page.tsx` sanitized (`operator-01`), `docs/PRODUCT_READINESS.md` UTF-8 clean |
| P1: Packaging & CI | **VERIFIED (local)** | `pyproject.toml` authoritative in `ci.yml` & `Dockerfile.engine`; `agentfirewall-engine:ci` built & smoke-tested; GitHub Actions matrix not yet pushed |
| P1: Production Ed25519 signing keys | **BLOCKED (owner-only)** | Code & ephemeral Ed25519 tests verified; production private keys intentionally not generated |
| P1: macOS validation | **DEFERRED** | **NOT YET VALIDATED** (explicitly deferred; GitHub Actions `macos-latest` matrix configured) |
| P1: Public PyPI / Vercel release | **BLOCKED (owner-only)** | Not published or deployed without explicit owner authorization |

## Known Limitations
- Containers/seccomp do not guarantee escape-proof isolation against host-kernel bugs; use VM isolation for highly hostile workloads.
- Unwrapped direct SDK/HTTP/subprocess calls bypass AgentFirewall unless routed through proxies/adapters.
- `deploy/nginx-mtls.conf.example` is a reference configuration only (not integrated or runtime-verified).
- `deploy/docker-compose.yml` uses `afw_internal` (`internal: true`) and does not publish port `8080`.
