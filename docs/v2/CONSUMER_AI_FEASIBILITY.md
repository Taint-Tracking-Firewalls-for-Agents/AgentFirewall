# AgentFirewall — Consumer AI Application Protection & Boundaries

> **Honesty Boundary:** AgentFirewall provides **local-first browser web UI protection** via its Manifest V3 extension (`integrations/browser_extension/`) for ordinary **free and paid consumer accounts** — **no paid APIs, API keys, Claude Code, or Cursor Pro required**. It does **not** protect native mobile apps, enterprise Microsoft 365 Copilot, GitHub Copilot IDE extensions, or provider backend inference.

| Target | Approach | What Can Be Intercepted | Verification Status (2026-12-29) | Out of Scope |
|---|---|---|---|---|
| **ChatGPT Web** (`chatgpt.com`, `chat.openai.com`) | Shared MV3 extension (`scanner.js` + `providers.js`) | Pre-submit prompts, pastes, URLs, encodings, browser-accessible attachments | **PASS (unit + Chrome DOM harness);** non-headless composer verified; headless hit Cloudflare; **signed-in manual check pending** | Native mobile/desktop apps, OpenAI backend inference |
| **Claude Web** (`claude.ai`) | Shared MV3 extension | Same shared engine | **PASS (unit + Chrome DOM harness);** login wall honest state verified (`compatible: false`); **signed-in manual check pending** | Native apps, Anthropic backend inference (Claude Code optional/separate) |
| **Google Gemini Web** (`gemini.google.com`) | Shared MV3 extension | Same shared engine | **PASS (unit + Chrome DOM harness + LIVE unauthenticated Chrome 159 Enter-BLOCK verified)**; **signed-in Send/upload check pending** | Native mobile apps, Google backend inference |
| **Microsoft Copilot Web** (`copilot.microsoft.com`, `copilot.com`) | Shared MV3 extension | Same shared engine | **PASS (unit + Chrome DOM harness);** `copilot.com` redirect & login-screen fix verified live (`compatible: false, sendButtonFound: false`); **signed-in manual check pending** | Enterprise **Microsoft 365 Copilot**, **GitHub Copilot IDE**, mobile apps |
| **Developer MCP Clients** (Antigravity verified; Cursor/Claude Code optional) | `proxy-stdio` reverse proxy + host hooks | All wrapped `tools/call`, schemas, args, outputs | **Antigravity verified live**; Cursor/Claude Code kept aside (optional) | Unwrapped native tools / direct SDK calls |
| **Consumer Mobile Apps** (iOS / Android) | None | None | **UNSUPPORTED** (OS sandboxing & TLS pinning) | Entire mobile app surface |
| **Provider Backend Inference** | None | None | **UNSUPPORTED** (external closed vendor servers) | Server-side tool execution & model weights |
