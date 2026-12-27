# AgentFirewall Beta Product Readiness & Onboarding

> **Release stage:** Controlled Beta. Unverified features and optional integrations are called out explicitly below; do not treat reference configurations as production-ready deployments.

## 1. Prerequisites & Installation
- **Core package requirement:** Python 3.11+.
- **Authoritative metadata & runtime dependencies:** Declared in `pyproject.toml` (including `PyYAML`, `requests`, `pydantic`, `jsonschema`, `starlette`, `uvicorn`, `python-dotenv`, and `openai`). `requirements.txt` is retained only for legacy reference and is **not** the authoritative dependency source.
- **Core installation:**
  ```bash
  pip install -e .
  ```
- **Optional Streamlit dashboard:**
  ```bash
  pip install -e ".[dashboard]"
  ```
- **Development, test, and signing extras:**
  ```bash
  pip install -e ".[dev,signing]"
  ```
- **Containerized engine runtime:** Linux host or Docker Desktop WSL2 (`deploy/Dockerfile.engine`, `deploy/docker-compose.yml`, `deploy/seccomp-agentfirewall.json`).

## 2. Deployment Profiles

### Standard Local Profile (Beta Dev / Demo)
Install the package first, then run self-test, onboarding, and (optionally) the dashboard:
```powershell
pip install -e ".[dashboard]"
agentfirewall self-test --policy policies/default.yaml
agentfirewall onboard --path .
streamlit run app/app.py
```
- **Windows limitation:** Native Windows execution supports environment stripping, working-directory confinement, timeouts, and Windows Job Objects (configured for `KILL_ON_JOB_CLOSE`, active-process count, and per-process memory limits in `src/proxy/isolation.py`; attachment verified in `tests/test_gaps_closure.py`, though exhaustion/stress limits are not runtime-tested). It does **not** provide Linux namespaces, seccomp, `RLIMIT_*`, or kernel-enforced outbound socket blocking.

### Hardened Docker Profile (Engine Only — Not a Complete Production Deployment)
```bash
export AGENTFIREWALL_TOKEN="$(openssl rand -hex 24)"
export AGENTFIREWALL_ADMIN_TOKEN="$(openssl rand -hex 24)"
export AUDIT_HMAC_KEY="$(openssl rand -hex 24)"
python -m proxy.cli config-check --policy policies/default.yaml
docker compose -f deploy/docker-compose.yml up -d
```
What `deploy/docker-compose.yml` configures:
- **Engine only:** Runs `agentfirewall-engine` built from `deploy/Dockerfile.engine` (`pip install --no-cache-dir .`, no dev/signing extras).
- **Hardening flags:** Non-root user (`65534:65534`), read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, custom seccomp profile (`deploy/seccomp-agentfirewall.json`), `tmpfs` `/tmp:rw,noexec,nosuid,size=64m`, resource limits (`mem_limit: 512m`, `pids_limit: 64`, `cpus: 1.0`), and persistent volume `afw_state` mounted at `/var/lib/agentfirewall`.
- **Network isolation:** Attached only to the internal Docker network `afw_internal` (`internal: true`). Port `8080` is **not** published to the host.
- **Client connectivity:** This Compose configuration does **not**, by itself, provide a host-accessible client connection. Clients must use a separately configured, secured path into `afw_internal`. Do **not** expose port `8080` publicly or weaken the network simply to gain host access.
- **Scope note:** This Compose file is **not** a complete production deployment (it lacks a verified TLS/mTLS ingress service, secret manager integration, and external monitoring).

### Nginx mTLS Reference Configuration (Not Verified)
- `deploy/nginx-mtls.conf.example` is a **reference configuration only**.
- It is **not** integrated into `deploy/docker-compose.yml` and has **not** been runtime-verified as an end-to-end mTLS feature.
- Production use requires a separately deployed and hardened ingress service attached to `afw_internal`, lifecycle-managed TLS/client certificates, and explicit verification that the engine authenticates and authorizes the forwarded client identity.

## 3. Persistent Storage & Integrity Guarantees
`deploy/docker-compose.yml` persists six SQLite stores inside `/var/lib/agentfirewall`:

| Store | File | Integrity Verification Status |
|---|---|---|
| Audit log | `audit_engine.db` | SHA-256 hash chain + optional HMAC-SHA256 via `verify_integrity()` |
| MCP tool registry | `registry_engine.db` | Per-record `record_sha256` verified on load (fails closed on tampering) |
| Capabilities | `capabilities_engine.db` | Per-record `record_sha256` verified on load (fails closed on tampering) |
| Provenance graph | `provenance_engine.db` | Per-node `record_sha256` + `verify_integrity()` |
| Sessions | `sessions_engine.db` | Persistent SQLite storage (not uniformly claimed as SHA-256 verified on load) |
| Operations | `ops_engine.db` | Persistent SQLite storage (not uniformly claimed as SHA-256 verified on load) |

Distinguish persistence from tamper protection: storing data in SQLite across restarts does **not** by itself prevent offline disk modification unless verified with integrity tags and external trust anchors.

## 4. Architecture & Honest Security Limits
- **Dashboard (`app/`):** Display, Copilot investigation, and administrator approval review only — never enforces policy directly.
- **Security Engine (`proxy.server`):** Authoritative deterministic `ALLOW`/`ASK`/`BLOCK`, principal-bound sessions, provenance DAG, scoped capabilities, persistent registry, behavioral detection, containment, and advisory threat intelligence (`can_authorize=False`).
- **MCP Reverse Proxy (`proxy.mcp_proxy`):** Out-of-process JSON-RPC enforcement, credential vault injection + echo scrubbing, URL egress checks, and fail-closed `E_FIREWALL_UNAVAILABLE`.
- **Non-Goals & Honest Limits:**
  - Containers and seccomp reduce attack surface but do **not** eliminate all kernel or container-escape risks; highly hostile workloads require a stronger VM boundary.
  - Rootless container daemon (`name=rootless`) has **not** been verified on Docker Desktop WSL2 (containers run non-root `65534:65534`).
  - Native Windows lacks Linux namespaces, seccomp, and `RLIMIT_*`.
  - Direct third-party LLM or HTTP SDK calls bypass protection unless explicitly routed through `MCPReverseProxy`, `GuardedToolkit`, `ModelGatewayGuard`, or `EgressGuard`.
  - Public demos use synthetic data; never commit real secrets, API keys, or private inbox payloads.
