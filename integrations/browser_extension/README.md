# AgentFirewall Guard for Consumer AI (MV3 Browser Extension)

Local-first Manifest V3 browser extension protecting ordinary **free and paid consumer accounts** on:

1. **ChatGPT** — `https://chatgpt.com/`, `https://chat.openai.com/` *(live composer DOM verified 2026-12-29)*
2. **Claude** — `https://claude.ai/` *(unauthenticated visit redirects to `/login`; sign in to activate composer)*
3. **Google Gemini** — `https://gemini.google.com/` *(live composer DOM verified 2026-12-29)*
4. **Microsoft Copilot** — `https://copilot.microsoft.com/` and `https://copilot.com/` *(live cross-origin redirect to `copilot.com` login wall observed 2026-12-29)*

**Zero paid subscriptions, zero API keys, zero developer accounts, and no Claude Code or Cursor required.**

---

## Microsoft Copilot Distinction
- **Protected here:** Consumer Microsoft Copilot web UI (`copilot.microsoft.com` / `copilot.com`).
- **Separate surfaces (not covered by this consumer web extension):** Enterprise **Microsoft 365 Copilot**, **GitHub Copilot** IDE extensions, and mobile Copilot apps.

---

## Install in Google Chrome or Microsoft Edge

1. Open `chrome://extensions` (Chrome) or `edge://extensions` (Edge).
2. Enable **Developer mode** (top-right / left toggle).
3. Click **Load unpacked**.
4. Select this directory: `integrations/browser_extension`.
5. Pin **AgentFirewall Guard** in the toolbar to view providers, sanitized events, privacy preferences, and the onboarding guide.

---

## What Is Inspected (100% Locally)
One shared security engine (`scanner.js`) runs across all four provider adapters (`providers.js`):
- **Secrets & credentials (always on when a provider is enabled):** Private keys, OpenAI/Anthropic/Stripe/Google/AWS/GitHub/Slack/Azure keys, database URIs with passwords, hardcoded env assignments, Bearer tokens, JWTs, and sensitive local paths.
- **Personal data (configurable):** Luhn-verified payment card numbers (`BLOCK`) and US SSNs (`ASK`). Contact PII (emails/phones) is **off by default** to minimize noise.
- **Suspicious URLs & exfiltration:** Single/double URL-decoded credential params, direct IP URLs (excluding loopback), punycode (`xn--`), `javascript:`/`vbscript:`/`data:text/html`, and markdown image beacons.
- **Prompt-injection & encoding bypasses:** Directives, role delimiters (`<|im_start|>system`, `<<SYS>>`), zero-width/BiDi stripping, NFKC + Cyrillic/Greek homoglyph folding, and bounded base64 decoding.
- **File attachments (where browser access permits):** Blocks key/credential files (`.env`, `.pem`, `.key`, `id_rsa`, `credentials.json`), warns on risky executables/archives, and locally scans small text files (`<=256 KiB`).

---

## What Is Stored & Permissions
- **Mandatory permissions:** `["storage"]` only (no `history`, no `tabs`, no `cookies`, no `<all_urls>`).
- **Optional loopback permissions:** `http://127.0.0.1/*` and `http://localhost/*`, requested **only** if you explicitly enable **Sync with Local Engine** in the Privacy tab.
- **Stored locally:** Toggles, privacy preferences, counters, DOM compatibility health, and sanitized metadata events (provider ID, verdict, rule IDs, timestamp). **Never raw prompts, secrets, files, or browsing history.**
- **Offline behavior:** If the local AgentFirewall engine is off or unreachable, local scanning, redaction, `ASK` confirmation, and `BLOCK` enforcement continue working unchanged.

---

## Honest Scope Limits
- Protects supported **browser web UIs only**.
- Does **not** intercept native consumer mobile apps (iOS/Android) or unproxied desktop apps.
- Does **not** see or control external provider backend inference.
- Does **not** guarantee detection of every natural-language prompt injection.

---

## Automated Tests

```bash
cd integrations/browser_extension
node --test scanner.test.mjs
```

All tests validate provider routing, anti-spoofing, simulated DOM adapters across all four providers, shared scanner rules, encoding/Unicode bypasses, attachment checks, sanitized metadata guarantees, MV3 least-privilege boundaries, and `content.js`/`popup.js`/`service_worker.js` safety invariants. Note: **simulated DOM tests do not replace signed-in live browser verification** on login-walled composers (`claude.ai`, `copilot.com`).
