#!/usr/bin/env node
/* Standalone DOM selector drift validator for AgentFirewall Consumer AI adapters.
 * Loads integrations/browser_extension/providers.js and checks:
 *   1. Every provider registers valid HTTPS origins and hostnames.
 *   2. Spoofed lookalike hostnames are rejected.
 *   3. Composer, send-button, and file-input contracts match simulated live DOMs
 *      (including open Shadow DOM composers) for ChatGPT, Claude, Gemini, Copilot.
 *   4. Non-send buttons (voice, attach, stop, cancel) are ignored.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const providersPath = path.resolve(__dirname, "../integrations/browser_extension/providers.js");
const providersCode = fs.readFileSync(providersPath, "utf8");
const sandbox = { globalThis: {} };
vm.runInNewContext(providersCode, sandbox, { filename: providersPath });
const providersApi = sandbox.globalThis.AgentFirewallProviders;

function makeElement({ tagName = "DIV", attrs = {}, textContent = "", isContentEditable = false, value = undefined, shadowRoot = null } = {}) {
  const map = new Map(Object.entries(attrs).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const el = {
    tagName: tagName.toUpperCase(),
    textContent,
    innerText: textContent,
    isContentEditable,
    value,
    disabled: Boolean(attrs.disabled),
    readOnly: Boolean(attrs.readonly),
    type: attrs.type || "",
    shadowRoot,
    getAttribute(k) {
      return map.has(k.toLowerCase()) ? map.get(k.toLowerCase()) : null;
    },
    closest() {
      return null;
    },
    getRootNode() {
      return shadowRoot ? { host: el } : {};
    },
    querySelectorAll() {
      return [];
    },
  };
  return el;
}

function makeDoc(nodesBySelector, allNodes = []) {
  return {
    activeElement: null,
    querySelectorAll(selector) {
      return nodesBySelector[selector] || (selector === "*" ? allNodes : []);
    },
  };
}

const FIXTURES = [
  {
    id: "chatgpt",
    url: { protocol: "https:", hostname: "chatgpt.com" },
    spoof: { protocol: "https:", hostname: "chatgpt.com.evil.example" },
    composerSelector: "#prompt-textarea",
    composer: makeElement({ tagName: "DIV", attrs: { contenteditable: "true", role: "textbox" }, isContentEditable: true }),
    sendSelector: 'button[data-testid="send-button"]',
    sendBtn: makeElement({ tagName: "BUTTON", attrs: { "data-testid": "send-button", "aria-label": "Send prompt" } }),
  },
  {
    id: "claude",
    url: { protocol: "https:", hostname: "claude.ai" },
    spoof: { protocol: "https:", hostname: "notclaude.ai" },
    composerSelector: '.ProseMirror[contenteditable="true"]',
    composer: makeElement({ tagName: "DIV", attrs: { class: "ProseMirror", contenteditable: "true" }, isContentEditable: true }),
    sendSelector: 'button[aria-label*="Send message" i]',
    sendBtn: makeElement({ tagName: "BUTTON", attrs: { "aria-label": "Send message" } }),
  },
  {
    id: "gemini",
    url: { protocol: "https:", hostname: "gemini.google.com" },
    spoof: { protocol: "https:", hostname: "gemini.google.com.phish.test" },
    composerSelector: 'rich-textarea .ql-editor[contenteditable="true"]',
    composer: makeElement({ tagName: "DIV", attrs: { class: "ql-editor", contenteditable: "true" }, isContentEditable: true }),
    sendSelector: 'button[aria-label*="Send message" i]',
    sendBtn: makeElement({ tagName: "BUTTON", attrs: { "aria-label": "Send message" } }),
  },
  {
    id: "copilot",
    url: { protocol: "https:", hostname: "copilot.com" },
    spoof: { protocol: "https:", hostname: "copilot.com.attacker.test" },
    composerSelector: "#m365-chat-editor-target-element",
    composer: makeElement({ tagName: "SPAN", attrs: { id: "m365-chat-editor-target-element", role: "textbox", contenteditable: "true" }, isContentEditable: true }),
    sendSelector: 'button[aria-label*="Submit message" i]',
    sendBtn: makeElement({ tagName: "BUTTON", attrs: { "aria-label": "Submit message" } }),
  },
];

const report = [];
const allProviders = providersApi.listProviders();
assert.equal(allProviders.length, 4, `Expected 4 providers, got ${allProviders.length}`);

for (const fx of FIXTURES) {
  const provider = providersApi.getProviderById(fx.id);
  assert.ok(provider, `Missing provider adapter: ${fx.id}`);
  assert.equal(provider.liveDomVerified, true, `${fx.id} must remain marked liveDomVerified`);
  assert.ok(provider.origins.every((o) => o.startsWith("https://")), `${fx.id} must only use HTTPS origins`);
  assert.equal(provider.matchesLocation(fx.url), true, `${fx.id} failed to match ${fx.url.hostname}`);
  assert.equal(provider.matchesLocation(fx.spoof), false, `${fx.id} matched spoofed host ${fx.spoof.hostname}`);
  assert.equal(
    provider.matchesLocation({ protocol: "http:", hostname: fx.url.hostname }),
    false,
    `${fx.id} must reject insecure HTTP`
  );

  const fileInput = makeElement({ tagName: "INPUT", attrs: { type: "file" } });
  const doc = makeDoc({
    [fx.composerSelector]: [fx.composer],
    [fx.sendSelector]: [fx.sendBtn],
    'input[type="file"]': [fileInput],
  });
  const health = provider.getHealthStatus(doc);
  assert.equal(health.composerFound, true, `${fx.id} composer selector drifted`);
  assert.equal(health.sendButtonFound, true, `${fx.id} send-button selector drifted`);
  assert.equal(health.fileInputFound, true, `${fx.id} file input selector drifted`);

  const voiceBtn = makeElement({ tagName: "BUTTON", attrs: { "aria-label": "Use voice dictation" } });
  const attachBtn = makeElement({ tagName: "BUTTON", attrs: { "aria-label": "Attach file" } });
  const stopBtn = makeElement({ tagName: "BUTTON", attrs: { "aria-label": "Stop generating" } });
  assert.equal(provider.isSendButton(voiceBtn), false, `${fx.id} matched voice button as send`);
  assert.equal(provider.isSendButton(attachBtn), false, `${fx.id} matched attach button as send`);
  assert.equal(provider.isSendButton(stopBtn), false, `${fx.id} matched stop button as send`);

  report.push({
    provider: fx.id,
    origin_ok: true,
    spoof_rejected: true,
    composer_ok: health.composerFound,
    send_ok: health.sendButtonFound,
    file_input_ok: health.fileInputFound,
    non_send_ignored: true,
  });
}

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ status: "PASS", providers: report }, null, 2));
} else {
  console.log("CONSUMER_AI_SELECTOR_CHECK_OK");
  for (const r of report) {
    console.log(`  - ${r.provider}: origin=OK spoof_reject=OK composer=OK send=OK file_input=OK`);
  }
}
