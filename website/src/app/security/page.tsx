export default function SecurityPage() {
  const BOUNDARIES = [
    { surface: "Wrapped stdio MCP servers (proxy-stdio)", status: "Enforced", note: "Default-deny registry, schema pinning, taint tracking, HMAC audit." },
    { surface: "Remote HTTP MCP transport (StreamableHTTPMCPTransport)", status: "Enforced", note: "SSRF filtering + pre-connect DNS IP pinning preserving TLS SNI/Host." },
    { surface: "Antigravity / Cursor / Claude Code hooks", status: "Partial / Host-dependent", note: "Subject to host enablement, reload, and timeout behavior." },
    { surface: "Device Privacy Guard", status: "Partial (OS-dependent)", note: "Strongest in wrapped subprocesses (Windows Job Objects / Linux Landlock+seccomp)." },
    { surface: "Threat Intelligence & Hybrid Neural RAG", status: "Advisory Only (9 feeds)", note: "NVD, OSV, CISA KEV, CWE, CAPEC, ATT&CK, ATLAS, OWASP GenAI & Top 10:2025; FTS5/BM25 + local ONNX neural BGE-small (384d) RRF (offline fallback + opt-in external /embeddings); never authorizes." },
    { surface: "Hybrid Post-Quantum Crypto (pqc.py & pqc_keystore.py)", status: "Library Ready (Interop Verified)", note: "IETF X-Wing (ML-KEM-768+X25519+SHA3-256), Ed25519+ML-DSA-65 (FIPS 204 native context), encrypted PKCS#8/SPKI keystore; interop verified vs independent pqcrypto 1.0.0; SLH-DSA (FIPS 205) unavailable in cryptography 51.0.1." },
    { surface: "Consumer AI web UIs (MV3 extension)", status: "Client-side Guard", note: "Local paste/submit/attachment scanning & secret redaction for ChatGPT, Claude, Google Gemini, and consumer Microsoft Copilot (copilot.microsoft.com / copilot.com); mobile apps, M365 Copilot, GitHub Copilot IDE & provider inference out of scope." },
    { surface: "macOS", status: "Not Supported", note: "Excluded; no Mac build/test environment available." },
  ];

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="font-display font-extrabold text-4xl tracking-tight">
          Security &amp; Privacy Boundary
        </h1>
        <p className="text-[14px] mt-1" style={{ color: "var(--muted)" }}>
          Transparent disclosure of what AgentFirewall enforces, what is advisory, and what is out of scope.
        </p>
      </div>

      <section className="afw-card p-6 space-y-2 text-[13px]">
        <h2 className="text-xl font-bold">Public Site vs. Local Engine</h2>
        <p style={{ color: "var(--muted)" }}>
          This public website, documentation, and synthetic demo contain zero credentials, zero private audit logs, and zero connections to any local AgentFirewall engine.
        </p>
        <p style={{ color: "var(--muted)" }}>
          Your Python Security Engine, enforcement policies, operator credentials, and HMAC-SHA256 audit history remain strictly local on your machine or inside your own isolated Linux/Docker deployment.
        </p>
      </section>

      <section className="afw-card p-6 space-y-3 text-[13px]">
        <h2 className="text-xl font-bold">Unsigned Windows Executable &amp; Platform Scope</h2>
        <p style={{ color: "var(--muted)" }}>
          The published <code>agentfirewall.exe</code> (<strong>v2.0.0</strong>, as well as historical v1.0.0) is <strong>unsigned</strong>. It does not carry a Microsoft Authenticode certificate and does not guarantee Windows SmartScreen or antivirus approval. Note the distinction: <strong>SHA-256 checksums (<code>SHA256SUMS.txt</code>) and Ed25519 release manifests verify integrity against the published hash/key</strong>; they are <strong>not</strong> Windows Authenticode executable code signatures.
        </p>
        <p style={{ color: "var(--muted)" }}>
          Install Python packages strictly from <a href="https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases" target="_blank" rel="noreferrer" className="underline font-semibold" style={{ color: "var(--sec-trust)" }}>GitHub Releases</a> or source — do <strong>not</strong> run bare <code>pip install agentfirewall</code> (not published on PyPI by this project).
        </p>
        <p style={{ color: "var(--muted)" }}>
          Supported platforms: <strong>Windows 10/11 x64</strong> and <strong>Ubuntu 24.04 / WSL2</strong>. <strong>macOS is explicitly excluded</strong> because no Mac build/test environment is available.
        </p>
      </section>

      <section className="afw-card p-5 sm:p-6 space-y-3">
        <h2 className="text-xl font-bold">Enforcement Boundary Matrix</h2>

        {/* Mobile stacked cards */}
        <div className="space-y-3 md:hidden">
          {BOUNDARIES.map((b) => (
            <div key={b.surface} className="afw-alt p-3.5 space-y-1.5 text-[12px]">
              <div className="font-semibold leading-snug">{b.surface}</div>
              <span
                className="inline-block font-mono text-[11px] px-2 py-0.5 rounded border"
                style={{ borderColor: "var(--line-strong)", color: "var(--ink)", backgroundColor: "var(--panel)" }}
              >
                {b.status}
              </span>
              <p className="leading-relaxed" style={{ color: "var(--muted)" }}>{b.note}</p>
            </div>
          ))}
        </div>

        {/* Desktop table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left text-[12px] border-collapse">
            <thead>
              <tr className="border-b text-[11px] uppercase tracking-wider" style={{ borderColor: "var(--line)", color: "var(--muted)" }}>
                <th className="py-2 pr-4 w-[30%]">Surface</th>
                <th className="py-2 pr-4 w-[24%]">Classification</th>
                <th className="py-2">Notes</th>
              </tr>
            </thead>
            <tbody>
              {BOUNDARIES.map((b) => (
                <tr key={b.surface} className="border-b last:border-b-0 align-top" style={{ borderColor: "var(--line)" }}>
                  <td className="py-3 pr-4 font-medium">{b.surface}</td>
                  <td className="py-3 pr-4">
                    <span
                      className="inline-block font-mono text-[11px] px-2 py-0.5 rounded border"
                      style={{ borderColor: "var(--line-strong)", color: "var(--ink)", backgroundColor: "var(--panel-alt)" }}
                    >
                      {b.status}
                    </span>
                  </td>
                  <td className="py-3 leading-relaxed" style={{ color: "var(--muted)" }}>{b.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="afw-card p-6 space-y-2 text-[13px]">
        <h2 className="text-xl font-bold">Reporting Vulnerabilities</h2>
        <p style={{ color: "var(--muted)" }}>
          Report security vulnerabilities privately to{" "}
          <a href="mailto:security.agentfirewall@gmail.com" className="underline font-semibold" style={{ color: "var(--sec-trust)" }}>
            security.agentfirewall@gmail.com
          </a>{" "}
          or via GitHub Security Advisories on{" "}
          <a
            className="underline"
            style={{ color: "var(--sec-trust)" }}
            href="https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/security"
            target="_blank"
            rel="noreferrer"
          >
            Taint-Tracking-Firewalls-for-Agents/AgentFirewall
          </a>
          . For general support, email{" "}
          <a href="mailto:support.agentfirewall@gmail.com" className="underline" style={{ color: "var(--sec-trust)" }}>
            support.agentfirewall@gmail.com
          </a>
          . Never share real tokens or private data in public issues.
        </p>
      </section>
    </div>
  );
}
