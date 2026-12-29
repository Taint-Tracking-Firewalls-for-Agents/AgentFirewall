/* AgentFirewall Guard — hardened loopback-only MV3 service worker.
 *
 * Security invariants:
 * - Never sends any network request unless the user explicitly enables
 *   syncLocalEngine AND grants optional loopback host permission.
 * - Strictly canonicalizes destination URL to http://127.0.0.1:<port> or
 *   http://localhost:<port> with root path only (no path/query/fragment/creds).
 * - Stores optional bearer token ONLY in chrome.storage.session restricted to
 *   TRUSTED_CONTEXTS (never accessible to content scripts in AI web renderers).
 * - Validates message sender.id and cross-checks event.provider_id against the
 *   actual tab origin for AFW_REPORT_EVENT.
 * - Never transmits raw prompt text, secrets, files, or URL query strings.
 */
importScripts("scanner.js", "providers.js");

const scanner = globalThis.AgentFirewallScanner;
const providers = globalThis.AgentFirewallProviders;

// Restrict session storage strictly to trusted extension contexts (popup + service worker).
if (chrome.storage && chrome.storage.session && chrome.storage.session.setAccessLevel) {
  chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
}
// Purge any legacy token key if present in chrome.storage.local.
if (chrome.storage && chrome.storage.local && chrome.storage.local.remove) {
  chrome.storage.local.remove("afw_engine_token", () => {
    void chrome.runtime.lastError;
  });
}

async function getSessionToken() {
  if (!chrome.storage || !chrome.storage.session) return "";
  return new Promise((resolve) => {
    chrome.storage.session.get({ afw_engine_token: "" }, (res) => {
      resolve(typeof res.afw_engine_token === "string" ? res.afw_engine_token : "");
    });
  });
}

async function setSessionToken(tok) {
  if (!chrome.storage || !chrome.storage.session) return;
  const clean = typeof tok === "string" ? tok.trim() : "";
  await chrome.storage.session.set({ afw_engine_token: clean });
}

async function getConfig() {
  const localCfg = await new Promise((resolve) => {
    chrome.storage.local.get(
      {
        afw_prefs: scanner.DEFAULT_PREFS,
        afw_engine_status: "local_only",
      },
      resolve
    );
  });
  const token = await getSessionToken();
  return Object.assign({}, localCfg, { afw_engine_token: token });
}

async function hasLoopbackPermission(engineUrl) {
  try {
    const u = new URL(engineUrl);
    const originPattern = `${u.protocol}//${u.hostname}/*`;
    return await chrome.permissions.contains({ origins: [originPattern] });
  } catch {
    return false;
  }
}

async function sendToLocalEngine(path, payload) {
  const cfg = await getConfig();
  const prefs = scanner.normalizePrefs(cfg.afw_prefs);
  if (!prefs.syncLocalEngine) {
    return { ok: false, status: "local_only", reason: "Local engine sync is disabled" };
  }
  if (!scanner.isStrictLoopbackEngineUrl(prefs.engineUrl)) {
    return { ok: false, status: "invalid_url", reason: "Only http://127.0.0.1:<port> or http://localhost:<port> is permitted" };
  }
  const baseUrl = new URL(prefs.engineUrl).origin;
  const permitted = await hasLoopbackPermission(baseUrl);
  if (!permitted) {
    return { ok: false, status: "permission_needed", reason: "Optional loopback permission not granted" };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1800);
  try {
    const headers = { "Content-Type": "application/json" };
    if (cfg.afw_engine_token) {
      headers.Authorization = `Bearer ${String(cfg.afw_engine_token)}`;
    }
    const resp = await fetch(`${baseUrl}${path}`, {
      method: payload ? "POST" : "GET",
      headers,
      body: payload ? JSON.stringify(payload) : undefined,
      signal: controller.signal,
    });
    if (!resp.ok) {
      const nextStatus = resp.status === 401 ? "auth_required" : "offline";
      await chrome.storage.local.set({ afw_engine_status: nextStatus });
      return { ok: false, status: nextStatus, httpStatus: resp.status };
    }
    const data = await resp.json().catch(() => ({}));
    await chrome.storage.local.set({ afw_engine_status: "connected" });
    return { ok: true, status: "connected", data };
  } catch {
    await chrome.storage.local.set({ afw_engine_status: "offline" });
    return { ok: false, status: "offline", reason: "Engine unreachable — running local-only guard" };
  } finally {
    clearTimeout(timer);
  }
}

function sanitizeOutboundEvent(raw, senderProviderId) {
  if (!raw || typeof raw !== "object") return null;
  const allowedProviders = new Set(["chatgpt", "claude", "gemini", "copilot"]);
  const allowedSurfaces = new Set(["paste", "keydown", "submit", "click", "attachment", "drop", "heartbeat"]);
  const allowedVerdicts = new Set(["ALLOW", "ASK", "BLOCK"]);
  if (!allowedProviders.has(raw.provider_id)) return null;
  if (senderProviderId && raw.provider_id !== senderProviderId) return null;

  const out = {
    event_id: String(raw.event_id || `cai-${Date.now()}`).slice(0, 64),
    timestamp: typeof raw.timestamp === "string" ? raw.timestamp.slice(0, 64) : new Date().toISOString(),
    provider_id: raw.provider_id,
    surface: allowedSurfaces.has(raw.surface) ? raw.surface : "submit",
    verdict: allowedVerdicts.has(raw.verdict) ? raw.verdict : "ALLOW",
    action: String(raw.action || "flagged").slice(0, 32),
    rule_ids: Array.isArray(raw.rule_ids) ? raw.rule_ids.slice(0, 12).map((r) => String(r).slice(0, 80)) : [],
    categories: Array.isArray(raw.categories) ? raw.categories.slice(0, 8).map((c) => String(c).slice(0, 32)) : [],
    finding_count: Math.max(0, Math.min(500, Number(raw.finding_count || 0))),
    summary: String(raw.summary || "").slice(0, 160),
    extension_version: chrome.runtime.getManifest().version,
  };
  if (typeof raw.enabled === "boolean") out.enabled = raw.enabled;
  if (typeof raw.compatible === "boolean") out.compatible = raw.compatible;
  if (typeof raw.composer_found === "boolean") out.composer_found = raw.composer_found;
  if (typeof raw.send_button_found === "boolean") out.send_button_found = raw.send_button_found;
  if (typeof raw.file_input_found === "boolean") out.file_input_found = raw.file_input_found;
  return out;
}

function providerIdFromSender(sender) {
  if (!sender || !sender.tab || !sender.tab.url || !providers) return null;
  try {
    const u = new URL(sender.tab.url);
    const p = providers.detectProvider(u);
    return p ? p.id : null;
  } catch {
    return null;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, status: "rejected", reason: "Untrusted sender" });
    return false;
  }

  // Privileged popup-only messages (must NOT originate from a content-script tab)
  if (message.type === "AFW_PING_ENGINE") {
    if (sender.tab) {
      sendResponse({ ok: false, status: "rejected", reason: "Popup context required" });
      return false;
    }
    sendToLocalEngine("/health", null).then(sendResponse);
    return true;
  }
  if (message.type === "AFW_SET_TOKEN") {
    if (sender.tab) {
      sendResponse({ ok: false, status: "rejected", reason: "Popup context required" });
      return false;
    }
    setSessionToken(message.token).then(() => sendResponse({ ok: true, hasToken: Boolean(String(message.token || "").trim()) }));
    return true;
  }
  if (message.type === "AFW_GET_TOKEN_STATE") {
    if (sender.tab) {
      sendResponse({ ok: false, status: "rejected", reason: "Popup context required" });
      return false;
    }
    getSessionToken().then((tok) => sendResponse({ ok: true, hasToken: Boolean(tok) }));
    return true;
  }

  if (message.type === "AFW_REPORT_EVENT") {
    const senderProvider = sender.tab ? providerIdFromSender(sender) : null;
    if (sender.tab && !senderProvider) {
      sendResponse({ ok: false, status: "rejected", reason: "Origin not in consumer AI allowlist" });
      return false;
    }
    const clean = sanitizeOutboundEvent(message.event, senderProvider);
    if (!clean) {
      sendResponse({ ok: false, status: "rejected", reason: "Invalid or mismatched event metadata" });
      return false;
    }
    sendToLocalEngine("/v1/consumer-ai/events", clean).then(sendResponse);
    return true;
  }
  return false;
});
