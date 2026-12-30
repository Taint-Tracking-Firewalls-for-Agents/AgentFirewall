# AgentFirewall — Zero-Skip, Zero-Failure Cross-Platform Test Acceptance Report

> **Date:** 2026-12-29  
> **Gate Target:** `477/477` executed and passing with **`0` failed, `0` skipped, `0` xfailed, `0` deselected, `0` warnings** on **both** Windows and Ubuntu 24.04/WSL2, plus all extension, dashboard, website, SBOM, and policy verification suites.  
> **Result:** **AUTOMATED TEST ACCEPTANCE: `PASS` (`0` failures, `0` skips, `0` xfails, `0` deselections, `0` warnings across all suites on both operating systems).**  
> **Honesty & Release Note:** This certifies **automated engineering test acceptance only**. Manual owner acceptance (unpacked Chrome interactive checklist & Windows Narrator re-listen), unsigned `agentfirewall.exe` (SignPath), Chrome Web Store listing, external penetration testing, and legal counsel review remain open external items (see `AGENTFIREWALL_OWNER_ACCEPTANCE_AND_RELEASE_GATE.md`). Zero files were staged, committed, pushed, merged, retagged, published, or deployed (`v1.0.0` and `v2.0.0` remain untouched).

---

## 1. Complete Suite-by-Suite Execution Summary

| Suite | Collected | Executed | Passed | Failed | Skipped | XFailed | Deselected | Warnings | Duration | Exact Command |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Windows Python (incl. 9 live intel)** | **`477`** | **`477`** | **`477`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `272.21s` | `$env:PYTHONPATH="<repo>\src"; $env:LLM_API_KEY="mock-key"; $env:AGENTFIREWALL_RUN_LIVE_INTEL="1"; .venv\Scripts\python.exe -m pytest -rs -rx -q --tb=short` |
| **Ubuntu 24.04 / WSL2 Python (incl. 9 live intel)** | **`477`** | **`477`** | **`477`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `250.15s` | `wsl -d Ubuntu-24.04 -- bash -lc 'cd /mnt/c/.../Taint-Tracking-Firewalls-for-Agents && PYTHONPATH=/mnt/c/.../src LLM_API_KEY=mock-key AGENTFIREWALL_RUN_LIVE_INTEL=1 ~/.venvs/agentfirewall-native-linux/bin/python -m pytest -rs -rx -q --tb=short'` |
| **MV3 Browser Extension** | **`21`** | **`21`** | **`21`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `533.78 ms` | `foreach ($f in @("scanner.js","providers.js","content.js","popup.js","service_worker.js")) { node --check $f }; node --test scanner.test.mjs` |
| **Dashboard (`dashboard/`)** | **`24`** (+`19` routes) | **`24`** | **`24`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `1.16s` Vitest | `npm run typecheck; npm test; npm run build` *(Vitest re-run cleanly after `vitest.config.mts` fix)* |
| **Website (`website/`)** | **`6`** routes | **`6`** | **`6`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `21s` | `npm run typecheck; npm run build` |
| **SBOM Freshness (`scripts/generate_sboms.py`)** | **`3`** SBOMs | **`3`** | **`3`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `<1s` | `.venv\Scripts\python.exe scripts\generate_sboms.py --check` |
| **Bounded Policy Verifier (`k=2`)** | **`3`** invariants | **`3`** | **`3`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | — | `.venv\Scripts\python.exe benchmarks\verify_policy.py --k 2` |

*(No assertions were deleted, weakened, or bypassed, and no skipped test was converted into an unconditional pass.)*

---

## 2. How All 8 Platform-Specific Skips Were Legitimately Resolved

| Test Location | Previous Skip Reason | Real OS Verification Implemented (Zero Mocks of OS Behavior) |
| :--- | :--- | :--- |
| `tests/test_lifecycle_adversarial.py:109` | Unprivileged Windows lacked `SeCreateSymbolicLinkPrivilege` | **Hardened `src/proxy/lifecycle.py` `_reject_symlink()`** to also reject Windows NTFS directory junctions (`is_junction()`). Test uses real OS `symlink_to()` on Linux/privileged Windows, and real unprivileged OS NTFS junction (`_winapi.CreateJunction`) on Windows. |
| `tests/test_repair_scripts_security.py:120` | Unprivileged Windows lacked `SeCreateSymbolicLinkPrivilege` | **Hardened `src/proxy/integrations.py`** (`_is_symlink_or_junction()` across ancestor checks, leaf checks, `src_scripts`, `dst_scripts`, `backup_root`). Test verifies real OS symlink on Linux/privileged Windows and real OS NTFS junction on Windows leaves `outside` untouched. |
| `tests/test_os_device_privacy_isolation.py` (`test_windows_job_ui_restrictions_verified_by_kernel_readback`) | Windows-only Job Object | Windows: real Job Object kernel readback. Linux/WSL2: real `probe_os_device_isolation()` verifying `PR_SET_NO_NEW_PRIVS`, `seccomp-BPF`, and `probe_linux_landlock_abi()`. |
| `tests/test_os_device_privacy_isolation.py` (`test_windows_isolated_subprocess_race_free_attach_and_grandchild_inheritance`) | Windows-only Job Object | Windows: real Job Object child + grandchild clipboard/desktop denial. Linux/WSL2: real isolated child verifying `NoNewPrivs: 1` (`/proc/self/status`), `RLIMIT_CORE=(0,0)`, finite `RLIMIT_NPROC <= 64`, `ptrace` `EPERM`, and `DISPLAY` stripping. |
| `tests/test_os_device_privacy_isolation.py` (`test_windows_require_device_isolation_fails_closed_when_ui_limits_fail`) | Windows-only Job Object | Windows: real `PermissionError` fail-closed. Linux/WSL2: real `_posix_preexec` fail-closed abort (`returncode == 126`, payload never executed) when `apply_linux_seccomp_anti_snoop_bpf()` fails. |
| `tests/test_os_device_privacy_isolation.py` (`test_mcp_stdio_transport_attaches_verified_privacy_job_and_serves_rpc`) | Windows-only Job Object | Windows: real Job Object handle readback + echo RPC. Linux/WSL2: real `SubprocessStdioMCPTransport` echo RPC verifying `DISPLAY` stripped + clean teardown. |
| `tests/test_os_device_privacy_isolation.py` (`test_mcp_stdio_transport_fails_closed_when_job_creation_fails`) | Windows-only Job Object | Windows: real `PermissionError` when Job creation fails. Linux/WSL2: real fail-closed exception on missing MCP binary. |
| `tests/test_os_device_privacy_isolation.py` (`test_linux_landlock_and_seccomp_enforced_in_kernel`) | Linux-only Landlock/seccomp | Linux/WSL2: real Landlock + seccomp `ptrace`/`x32` kernel test. Windows: real Windows Job Object child clipboard/desktop denial + `DISPLAY` stripping. |

---

## 3. All 6 Owner-Acceptance Audit Weaknesses Fixed (`NEW-01`–`NEW-06`) + Vitest Warning

| ID | File(s) | Fix Applied | Verified By |
| :--- | :--- | :--- | :--- |
| **NEW-01** | `integrations/browser_extension/scanner.js` | `decodeXmlEntities()` strips inline Word run tags (`<w:rPr>...</w:rPr>`, `w:t`, `w:r`, etc.) **without spaces** so split secrets (`<w:t>sk-</w:t><w:t>proj-...</w:t>`) remain concatenated and `BLOCK`. | `scanner.test.mjs` (`split.docx` test, `21/21` pass) |
| **NEW-02** | `integrations/browser_extension/{scanner.js,content.js}` | `extractDocxText()` returns explicit `reason` (`archive_too_large`, `zip64_unsupported`, `too_many_entries`, `corrupt_central_directory`, `inflate_error`); `content.js` surfaces amber `ASK` warning instead of silent swallow. | `scanner.test.mjs` (`reason` assertions) |
| **NEW-03** | `src/proxy/server.py` | `_SecurityGuardsMiddleware` normalizes trailing slashes (`path.rstrip("/")`), rate-limits **unauthenticated** `/health` probes (authenticated `/health` remains exempt), and applies a tighter `64 KiB` pre-auth body cap on unauthenticated requests. | `test_excellence_v2_1_hardening.py` (trailing-slash `/v1/operators/login/` + unauth `/health` slot + `429` + `413`) |
| **NEW-04** | `src/firewall/intel_vectors.py` | Validates `expected_model_sha256` is 64 lowercase hex chars (`model_sha256_invalid_format`), tightens `.onnx` lookup to parent directory segments, removes unreachable duplicate check. | `test_excellence_v2_1_hardening.py` |
| **NEW-05** | `src/firewall/pqc_keystore.py` | Extended optional `metadata_hmac_key` integrity protection (`trust_anchors.json.hmac`, fail-closed `hmac.compare_digest`) across `pin_trust_anchor`, `get_trust_anchor`, `export_backup`, and `restore_backup` (legacy-compatible when unset). | `test_excellence_v2_1_hardening.py` |
| **NEW-06** | `integrations/browser_extension/content.js` | Reduced rolling `attachWindow` from `1500ms` → `750ms` to minimize stale-banner lag. | `scanner.test.mjs` |
| **WARN-01** | `dashboard/vitest.config.mts` | Renamed `vitest.config.ts` → `vitest.config.mts` and switched `__dirname` → `import.meta.dirname`. | `dashboard` Vitest `24/24`, **`0` warnings** |

---

## 4. Remaining Non-Automated / External Items (Honest Status)
- **Manual owner acceptance still pending:** Unpacked Chrome 4-provider interactive checklist & Windows Narrator re-listen (not claimed passed).
- **External trust/release milestones still open:** SignPath Foundation Authenticode signing (`agentfirewall.exe` remains `NotSigned`), Chrome Web Store publication, hash-pinned `uv.lock`/SLSA provenance, independent external penetration test, and counsel review of `docs/legal/` drafts.
- **Release state:** `v1.0.0` (`d3d811c1`), `v2.0.0` (`5a7fbf5c`), and `origin/main` (`dc247c5`) remain untouched; all work is local and unstaged (`STAGED_COUNT=0`).
