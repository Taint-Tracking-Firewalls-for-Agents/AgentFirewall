# SignPath Foundation — Free Open-Source Authenticode Signing Plan

> **Status:** Planning document only. **No SignPath account has been created, no application has been submitted, and no signing keys have been generated or modified.** Owner approval is required before initiating any external account setup.

## Why SignPath Foundation?
- Current `v2.0.0` `agentfirewall.exe` builds are **`NotSigned`** (no Microsoft Authenticode certificate), causing Windows SmartScreen / AV reputation warnings for everyday users.
- `SHA256SUMS.txt` and Ed25519 manifests (`agentfirewall update-verify`) verify **byte integrity against the project's hash/key**, **not** OS publisher identity.
- **SignPath Foundation** offers free Authenticode code signing for qualifying public MIT open-source projects (separate from paid EV/OV certificates).

## Eligibility Check (AgentFirewall)
| Requirement | Current State |
| :--- | :--- |
| Public repository | Yes (`Taint-Tracking-Firewalls-for-Agents/AgentFirewall`) |
| OSI-approved open-source license | Yes (`MIT`, `LICENSE`) |
| Active maintained project with real releases | Yes (`v1.0.0`, `v2.0.0`) |
| Builds executed strictly on hosted CI (no local uploads) | **Needed** — add a GitHub Actions `build-windows-exe` job uploading unsigned EXE artifact for SignPath review |
| Clear security/origin policies | Yes (`SECURITY.md`, `protect-main` 12/12 checks) |

## Recommended Workflow Once Owner Approves
1. Add a GitHub Actions job building `agentfirewall.exe` strictly from tagged commits via PyInstaller (pinned Python 3.12 + hash-locked deps) and uploading it as a workflow artifact.
2. Owner applies to **SignPath Foundation** using `@mohanmallempudi` (sole org owner; review policy requires manual approval by a maintainer before signing).
3. Configure SignPath GitHub connector with **manual release-tag approval** (`v*.*.*` only — never auto-sign PRs or untrusted forks).
4. Verify signed output on Windows:
   ```powershell
   Get-AuthenticodeSignature .\agentfirewall.exe
   # Expect: Status = Valid
   ```
5. Publish signed `agentfirewall.exe` alongside `SHA256SUMS.txt` and CycloneDX SBOMs in GitHub Releases (leaving `v1.0.0` and `v2.0.0` immutable).

## Alternative Until Approved
Continue shipping **unsigned** `agentfirewall.exe` with transparent SmartScreen disclosure, `SHA256SUMS.txt`, and Python wheel/source alternatives. **Never** use a self-signed certificate for public distribution.
