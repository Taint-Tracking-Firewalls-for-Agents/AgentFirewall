import Link from "next/link";

const RELEASE_URL =
  "https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/tag/v2.0.0";

export default function DocsPage() {
  return (
    <div className="space-y-8 max-w-4xl">
      <div className="space-y-2 afw-rise">
        <h1 className="font-display font-extrabold text-4xl tracking-tight">Quick Setup Guide</h1>
        <p className="text-[14px]" style={{ color: "var(--muted)" }}>
          Pick the option that fits you — everyday AI chats, developer MCP agents, or the standalone Windows app.
        </p>
      </div>

      {/* Quick jump pills */}
      <div className="flex flex-wrap gap-2 text-[12px] afw-rise afw-delay-1">
        <a href="#browser-extension" className="px-3 py-1.5 rounded-full border font-semibold hover:opacity-90" style={{ borderColor: "var(--accent)", color: "var(--accent)", backgroundColor: "var(--panel)" }}>
          Option 1 · Browser Extension (Easiest)
        </a>
        <a href="#python-cli" className="px-3 py-1.5 rounded-full border hover:opacity-90" style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel)" }}>
          Option 2 · Python CLI &amp; MCP
        </a>
        <a href="#windows-exe" className="px-3 py-1.5 rounded-full border hover:opacity-90" style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel)" }}>
          Option 3 · Windows EXE
        </a>
        <a href="#limits" className="px-3 py-1.5 rounded-full border hover:opacity-90" style={{ borderColor: "var(--line-strong)", backgroundColor: "var(--panel)" }}>
          Limits &amp; Privacy
        </a>
      </div>

      {/* Option 1: Browser Extension */}
      <section id="browser-extension" className="afw-card p-6 space-y-4 text-[13px] scroll-mt-24">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xl font-bold">Option 1 — Browser Extension (Chrome &amp; Microsoft Edge)</h2>
          <span className="text-[11px] font-semibold px-2.5 py-0.5 rounded-full border" style={{ borderColor: "var(--sec-allow)", color: "var(--sec-allow)", backgroundColor: "var(--sec-allow-soft)" }}>
            No coding · No API keys
          </span>
        </div>
        <p style={{ color: "var(--muted)" }}>
          Protects free and paid web accounts on <strong>ChatGPT</strong>, <strong>Claude</strong>, <strong>Google Gemini</strong>, and consumer <strong>Microsoft Copilot</strong> (<code>copilot.com</code>). Everything runs 100% locally in your browser.
        </p>

        <div className="afw-alt p-3.5 text-[13px]">
          <strong style={{ color: "var(--ink)" }}>One-click install (recommended for Chrome &amp; Edge):</strong>{" "}
          <a
            href="https://chromewebstore.google.com/detail/agentfirewall-guard-for-c/jcldobkfcieedfigjmpafenaachfjlei"
            target="_blank"
            rel="noreferrer"
            className="underline font-medium"
            style={{ color: "var(--accent)" }}
          >
            Install AgentFirewall from the Chrome Web Store →
          </a>
        </div>

        <div className="font-semibold text-[12px] uppercase tracking-wider pt-2" style={{ color: "var(--muted)" }}>
          Manual / Developer install (optional)
        </div>
        <ol className="space-y-3 list-decimal list-inside">
          <li>
            <strong>Open Extensions Manager:</strong>
            <div className="mt-1.5 flex flex-wrap gap-2 text-[12px]">
              <code className="afw-alt px-2.5 py-1">chrome://extensions/</code>
              <span style={{ color: "var(--muted)" }}>or in Edge:</span>
              <code className="afw-alt px-2.5 py-1">edge://extensions/</code>
            </div>
          </li>
          <li>
            <strong>Turn on Developer mode</strong> (top-right in Chrome, left sidebar in Edge).
          </li>
          <li>
            <strong>Click Load unpacked</strong> and choose the folder:
            <pre className="afw-alt mt-1.5 p-3 whitespace-pre-wrap break-all text-[12px]">integrations/browser_extension</pre>
          </li>
          <li>
            <strong>Open any supported AI chat.</strong> Click the AgentFirewall icon — it shows <strong>Protected</strong>. No sign-in or API key required.
          </li>
        </ol>

        <div className="afw-alt p-3.5 text-[12px] space-y-1" style={{ color: "var(--muted)" }}>
          <div><strong style={{ color: "var(--ink)" }}>What it catches:</strong> API keys, private keys, Luhn payment cards, SSNs, risky URLs, prompt injections, and credential files (<code>.env</code>, <code>.pem</code>, <code>.key</code>).</div>
          <div><strong style={{ color: "var(--ink)" }}>Honest limits:</strong> Tested live on Chrome <code>159.0.8154.113</code> (Edge supported via Chrome Web Store). Local <code>.docx</code> and uncompressed/<code>FlateDecode</code> <code>.pdf</code> text streams are scanned up to 256 KiB decompressed; <code>.pptx</code>, <code>.xlsx</code>, scanned image-only PDFs, and images are not parsed in-browser (encrypted/unreadable files trigger an honest <code>ASK</code> warning), and Microsoft Copilot&apos;s rich-text editor requires pressing <code>Ctrl+A</code> → <code>Backspace</code> for manual removal.</div>
        </div>
      </section>

      {/* Option 2: Python CLI & MCP Proxy */}
      <section id="python-cli" className="afw-card p-6 space-y-4 text-[13px] scroll-mt-24">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xl font-bold">Option 2 — Python CLI &amp; MCP Proxy (Developers)</h2>
          <span className="text-[11px] font-semibold px-2.5 py-0.5 rounded-full border" style={{ borderColor: "var(--sec-trust)", color: "var(--sec-trust)", backgroundColor: "var(--sec-trust-soft)" }}>
            Python 3.11+ · Win &amp; Linux
          </span>
        </div>

        <div className="space-y-3">
          <div>
            <div className="font-semibold mb-1">1. Install from GitHub Releases (not yet on PyPI) &amp; initialize</div>
            <pre className="afw-alt p-3 whitespace-pre-wrap break-all text-[12px]">{`# Option A: verified v2.0.0 wheel from GitHub Releases
pip install https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall/releases/download/v2.0.0/agentfirewall-2.0.0-py3-none-any.whl

# Option B: install from source
git clone https://github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall.git
cd AgentFirewall && pip install -e .

agentfirewall init
agentfirewall doctor`}</pre>
            <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
              Do <strong>not</strong> run bare <code>pip install agentfirewall</code> — this project is not published on PyPI under that name (unrelated packages exist on PyPI).
            </p>
          </div>
          <div>
            <div className="font-semibold mb-1">2. Start the Security Engine (localhost only)</div>
            <pre className="afw-alt p-3 whitespace-pre-wrap break-all text-[12px]">{`agentfirewall engine --production`}</pre>
          </div>
          <div>
            <div className="font-semibold mb-1">3. Wrap your stdio MCP server config</div>
            <pre className="afw-alt p-3 whitespace-pre-wrap break-all text-[12px]">{`agentfirewall wrap --dry-run
agentfirewall wrap --config .mcp.json --yes
agentfirewall status`}</pre>
            <p className="text-[12px] mt-1" style={{ color: "var(--muted)" }}>
              Want to undo? Run <code>agentfirewall wrap --config .mcp.json --rollback</code>.
            </p>
          </div>
        </div>
      </section>

      {/* Option 3: Windows EXE */}
      <section id="windows-exe" className="afw-card p-6 space-y-3 text-[13px] scroll-mt-24">
        <h2 className="text-xl font-bold">Option 3 — Standalone Windows App</h2>
        <p style={{ color: "var(--muted)" }}>
          Download <code>agentfirewall.exe</code>, Python wheel, sdist, and <code>SHA256SUMS.txt</code> from{" "}
          <a href={RELEASE_URL} target="_blank" rel="noreferrer" className="underline font-semibold" style={{ color: "var(--sec-trust)" }}>
            GitHub Releases v2.0.0
          </a>
          . The EXE is currently <strong>unsigned</strong> (no Microsoft Authenticode publisher signature yet — SHA-256 checksums and Ed25519 release manifests verify file integrity only, not OS publisher identity). Verify its checksum before running:
        </p>
        <pre className="afw-alt p-3 whitespace-pre-wrap break-all text-[12px]">{`Get-FileHash -Algorithm SHA256 agentfirewall.exe
.\\agentfirewall.exe self-test`}</pre>
      </section>

      {/* Optional extras */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <section className="afw-card p-5 space-y-2.5 text-[12px]">
          <h3 className="text-[15px] font-bold">Local Command Center Dashboard</h3>
          <p style={{ color: "var(--muted)" }}>Connects to the engine strictly through server-side Next.js API routes (no tokens in browser JS).</p>
          <pre className="afw-alt p-3 whitespace-pre-wrap break-all">{`cd dashboard
cp .env.example .env.local
npm install && npm run dev`}</pre>
        </section>

        <section className="afw-card p-5 space-y-2.5 text-[12px]">
          <h3 className="text-[15px] font-bold">Optional Threat Intel (9 Feeds)</h3>
          <p style={{ color: "var(--muted)" }}>Offline-first and advisory-only — never overrides deterministic <strong>ALLOW / ASK / BLOCK</strong>.</p>
          <pre className="afw-alt p-3 whitespace-pre-wrap break-all">{`agentfirewall intel-sync --dry-run
agentfirewall intel-health`}</pre>
        </section>
      </div>

      {/* Honest limits */}
      <section id="limits" className="afw-card p-6 space-y-2 text-[13px] scroll-mt-24">
        <h2 className="text-xl font-bold">Honest Boundaries &amp; Limits</h2>
        <ul className="list-disc list-inside space-y-1 text-[12px]" style={{ color: "var(--muted)" }}>
          <li>Installing alone does <strong>not</strong> protect an agent — route traffic through the proxy and verify with <code>agentfirewall status</code>.</li>
          <li>Unwrapped SDK calls, native mobile apps, enterprise M365 Copilot, GitHub Copilot IDE extensions, and provider backend inference are outside scope.</li>
          <li>Supported platforms: <strong>Windows 10/11 x64</strong> and <strong>Ubuntu 24.04 / WSL2</strong>. macOS is not supported.</li>
        </ul>
        <p className="text-[12px] pt-1" style={{ color: "var(--muted)" }}>
          Want to see how taint tracking blocks attacks safely? <Link href="/demo" className="underline font-semibold" style={{ color: "var(--sec-trust)" }}>Try the Interactive Demo →</Link>
        </p>
      </section>
    </div>
  );
}
