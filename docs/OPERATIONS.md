# AgentFirewall Operations Guide

## 1. Architecture Boundaries
- **Dashboard (Streamlit `app/`)**: Display and admin approval review only. Never enforces policy.
- **Security Engine (`proxy.cli engine`)**: Authoritative deterministic `ALLOW` / `ASK` / `BLOCK` engine, principal-bound sessions, provenance graph, audit chain, containment, and advisory intel correlation.
- **MCP Reverse Proxy (`proxy.mcp_proxy`)**: Enforces policy outside the agent process before forwarding JSON-RPC `tools/call` to upstream MCP servers.

## 2. Production Configuration Check
Required distinct non-placeholder secrets (>= 16 chars each):
- `AGENTFIREWALL_TOKEN` (runtime evaluation principal)
- `AGENTFIREWALL_ADMIN_TOKEN` (admin registration, approvals, containment, telemetry)
- `AUDIT_HMAC_KEY` (tamper-evident HMAC-SHA256 audit chain)

Validate before startup (secrets are never echoed):
```powershell
python -m proxy.cli config-check --policy policies/default.yaml
```

## 3. Reproducible Local Demo & Verification
```powershell
# 1. Discover MCP configs, frameworks, and OS isolation support
python -m proxy.cli discover --path .

# 2. Assess honest coverage (PROTECTED / PARTIALLY PROTECTED / UNPROTECTED / UNVERIFIED)
python -m proxy.cli coverage --path .

# 3. Dry-run validate a policy YAML without modifying live state
python -m proxy.cli dry-run --policy policies/default.yaml

# 4. Run full engine in production mode (distinct tokens required)
python -m proxy.cli engine --host 127.0.0.1 --port 8080 --production

# 5. Verify live engine auth and default-deny probe
python -m proxy.cli verify --url http://127.0.0.1:8080

# 6. Verify SQLite audit integrity
python -m proxy.cli audit-verify --db audit_engine.db
```

## 4. Hardened Linux / Rootless Container Deployment
```bash
export AGENTFIREWALL_TOKEN="$(openssl rand -hex 24)"
export AGENTFIREWALL_ADMIN_TOKEN="$(openssl rand -hex 24)"
export AUDIT_HMAC_KEY="$(openssl rand -hex 24)"
docker compose -f deploy/docker-compose.yml up -d
```
Container runs as `65534:65534`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, custom seccomp profile (`deploy/seccomp-agentfirewall.json`), `mem_limit: 512m`, `pids_limit: 64`, and kernel-isolated `afw_internal` (`internal: true`) blocking all outbound internet traffic. All 5 SQLite stores (`audit`, `sessions`, `ops`, `provenance`, `registry`) persist inside `/var/lib/agentfirewall`.

### Runtime-Verified vs Unverified Controls (Docker Desktop WSL2)
- **RUNTIME VERIFIED:** Non-root `65534:65534`, `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2` (`unshare`/`mount`/`ptrace` -> `EPERM`), `ReadonlyRootfs=true`, `/tmp` `noexec,nosuid`, `Memory=512m`/`PidsLimit=64`/`NanoCpus=1.0`, kernel outbound block (`1.1.1.1:443` -> `ENETUNREACH`), durable session & `MCPToolRegistry` persistence across `docker compose restart`.
- **NOT TESTED:** Rootless container daemon (`SecurityOptions` on Docker Desktop WSL2 reported `[name=seccomp,profile=builtin name=cgroupns]`, not `name=rootless`); container escape resistance against kernel 0-days is not claimed. Production external ingress MUST sit behind a TLS/mTLS-terminating reverse proxy bridging into `afw_internal`.
- **Host Limitation (Windows):** Native Windows processes do not enforce Linux namespaces, seccomp, or POSIX `RLIMIT_*`. Use Linux/Docker for OS-level execution isolation.

## 5. Policy Rollback
```powershell
python -m proxy.cli policy-rollback --db audit_engine.db --sha256 <target_policy_sha256> --updated-by secops
```

## 6. Governance & SIEM Exports (Admin-Only, Read-Only)
- `GET /v1/agbom` — Agent Bill of Materials (`bomFormat: AgentFirewall-AgBOM`)
- `GET /v1/compliance` — OWASP LLM Top 10 / NIST AI RMF / MITRE ATLAS control report
- `GET /v1/export/otlp` — Sanitized OpenTelemetry OTLP/JSON log payload
- `GET /v1/export/stix` — STIX 2.1 bundle with ATT&CK/ATLAS indicator references
- `GET /v1/provenance/{session_id}` — Integrity-verified provenance DAG nodes
