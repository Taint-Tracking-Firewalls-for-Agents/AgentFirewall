# AgentFirewall — Compatibility Matrix

| Component | Windows (Native) | Linux / Docker WSL2 | macOS | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Python Engine (`agentfirewall engine`) | **Tested** (Py 3.14) | **Tested** (Docker Compose) | Untested | Requires Python >= 3.11 |
| CLI (`init`, `wrap`, `status`, `doctor`, `upgrade`, `uninstall`) | **Tested** | Partial (container runtime) | Untested | Windows uses NTFS ACLs; POSIX enforces `0700`/`0600` |
| MCP Stdio Wrapper (`proxy-stdio` + `GET /v1/tools`) | **Tested** | Compatible | Untested | Package must be installed in wrapper's Python env |
| Remote HTTP/SSE MCP Servers | **Unsupported** | **Unsupported** | **Unsupported** | Flagged and skipped by `agentfirewall wrap` |
| Next.js Command Center (`dashboard/`) | **Tested** (build + live BFF) | Compatible | Untested | Node 22+; binds `127.0.0.1:3000` |
| Public Website (`website/`, static export) | **Tested** (`next build`) | Compatible | Untested | Ready for Vercel (`outputDirectory: out`) |
| Rootless Container Isolation (ROFS, seccomp, egress block) | Requires WSL2/Docker | **Tested** | Untested | Full namespace/seccomp isolation requires Linux |
| Ed25519 Release Signing (`agentfirewall[signing]`) | Verified (mock verifier) | Compatible | Untested | Requires optional `cryptography>=42.0` |
