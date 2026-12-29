/* AgentFirewall Guard — shared Consumer AI provider adapter architecture.
 *
 * Every supported provider (ChatGPT, Claude, Google Gemini, Microsoft Copilot)
 * implements one common interface while delegating 100% of security detection,
 * policy decisions, redaction, and attachment inspection to AgentFirewallScanner.
 *
 * Zero private provider APIs, zero backend injection, zero API keys required.
 * Live-verified selectors are annotated explicitly; login-walled composers fall
 * back to resilient semantic/ARIA/role selectors and report live DOM health.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.AgentFirewallProviders = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const MAX_SHADOW_DEPTH = 4;

  function queryAllDeep(doc, selector) {
    const results = [];
    const seen = new Set();
    function walk(node, depth) {
      if (!node || depth > MAX_SHADOW_DEPTH || typeof node.querySelectorAll !== "function") return;
      let matched = [];
      try {
        matched = node.querySelectorAll(selector);
      } catch {
        return;
      }
      for (const el of matched) {
        if (!seen.has(el)) {
          seen.add(el);
          results.push(el);
        }
      }
      if (depth >= MAX_SHADOW_DEPTH) return;
      let all = [];
      try {
        all = node.querySelectorAll("*");
      } catch {
        return;
      }
      for (const el of all) {
        if (el.shadowRoot && el.shadowRoot.mode === "open") {
          walk(el.shadowRoot, depth + 1);
        }
      }
    }
    walk(doc, 0);
    return results;
  }

  function isLikelyEditable(el) {
    if (!el) return false;
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "TEXTAREA") return !el.disabled && !el.readOnly;
    if (el.isContentEditable) return true;
    const ce = typeof el.getAttribute === "function" ? el.getAttribute("contenteditable") : null;
    return ce === "true" || ce === "";
  }

  function extractPromptText(el) {
    if (!el) return "";
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "TEXTAREA" || ("value" in el && typeof el.value === "string" && !el.isContentEditable)) {
      return el.value || "";
    }
    // Rich editors (Lexical, Quill, ProseMirror) expose innerText/textContent.
    if (typeof el.innerText === "string" && el.innerText.length > 0) {
      return el.innerText;
    }
    return el.textContent || "";
  }

  function setNativeTextareaValue(el, nextValue) {
    const proto = typeof HTMLTextAreaElement !== "undefined" ? HTMLTextAreaElement.prototype : null;
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (desc && typeof desc.set === "function") {
      try {
        desc.set.call(el, nextValue);
      } catch {
        el.value = nextValue;
      }
    } else {
      el.value = nextValue;
    }
    if (typeof Event === "function" && typeof el.dispatchEvent === "function") {
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    }
  }

  function normalizeComparableText(text) {
    return String(text || "").replace(/\s+/g, " ").trim();
  }

  function clearEditableSelection(el) {
    // Only returns true once the editor's visible text is actually empty.
    const isEmpty = () => normalizeComparableText(extractPromptText(el)) === "";
    const hasExec = typeof document !== "undefined" && typeof document.execCommand === "function";

    // Attempt 1: execCommand selectAll + delete (works on ProseMirror/TipTap/Quill)
    if (hasExec) {
      document.execCommand("selectAll", false, null);
      document.execCommand("delete", false, null);
      if (isEmpty()) return true;
    }

    // Attempt 2: explicit DOM Range selection + beforeinput delete (works on Fluent/Lexical spans)
    const sel = typeof globalThis.getSelection === "function" ? globalThis.getSelection() : null;
    if (sel && typeof document !== "undefined" && typeof document.createRange === "function") {
      const range = document.createRange();
      range.selectNodeContents(el);
      sel.removeAllRanges();
      sel.addRange(range);
      if (typeof InputEvent === "function" && typeof el.dispatchEvent === "function") {
        // Dispatching a real KeyboardEvent + beforeinput lets Fluent/Lexical clear synchronously when supported.
        if (typeof KeyboardEvent === "function") {
          el.dispatchEvent(new KeyboardEvent("keydown", { key: "Backspace", code: "Backspace", keyCode: 8, bubbles: true, cancelable: true }));
        }
        el.dispatchEvent(
          new InputEvent("beforeinput", {
            bubbles: true,
            cancelable: true,
            inputType: "deleteContentBackward",
          })
        );
        if (isEmpty()) return true;
      }
      if (hasExec) {
        document.execCommand("delete", false, null);
        if (isEmpty()) return true;
      }
    }

    return false;
  }

  function replacePromptText(el, nextValue) {
    if (!el) return false;
    const targetNorm = normalizeComparableText(nextValue);
    const tag = String(el.tagName || "").toUpperCase();
    if (tag === "TEXTAREA" || ("value" in el && typeof el.value === "string" && !el.isContentEditable)) {
      // Try native setter first (React controlled inputs), then single execCommand fallback if reverted.
      setNativeTextareaValue(el, nextValue);
      if (normalizeComparableText(extractPromptText(el)) === targetNorm) {
        return true;
      }
      try {
        if (typeof el.focus === "function") el.focus();
        if (typeof el.select === "function") el.select();
        if (typeof document !== "undefined" && typeof document.execCommand === "function") {
          document.execCommand("insertText", false, nextValue);
        }
      } catch {
        // Fall through to verification
      }
      return normalizeComparableText(extractPromptText(el)) === targetNorm;
    }
    if (el.isContentEditable || (typeof el.getAttribute === "function" && el.getAttribute("contenteditable") === "true")) {
      // Clear first and ONLY call insertText once the editor is actually empty.
      // This prevents duplicate [REDACTED_API_KEY] prepends in editors like Microsoft Fluent/Lexical.
      try {
        if (typeof el.focus === "function") el.focus();
        const cleared = clearEditableSelection(el);
        const hasExec = typeof document !== "undefined" && typeof document.execCommand === "function";
        if (cleared && hasExec) {
          // On Microsoft Fluent/Lexical editors (#m365-chat-editor-target-element), verify after
          // deletion without calling insertText blindly when the editor rejects selection deletes.
          document.execCommand("insertText", false, nextValue);
          if (normalizeComparableText(extractPromptText(el)) === targetNorm) {
            return true;
          }
          return false;
        }
        if (!cleared && hasExec) {
          // Real browser editor refused deletion — do NOT insert duplicate redaction markers.
          return false;
        }
      } catch {
        return false;
      }
      try {
        if (typeof el.replaceChildren === "function" && typeof document !== "undefined" && typeof document.createTextNode === "function") {
          el.replaceChildren(document.createTextNode(nextValue));
        } else {
          el.textContent = nextValue;
        }
        if (typeof InputEvent === "function" && typeof el.dispatchEvent === "function") {
          el.dispatchEvent(
            new InputEvent("input", {
              bubbles: true,
              inputType: "insertReplacementText",
              data: nextValue,
            })
          );
        } else if (typeof Event === "function" && typeof el.dispatchEvent === "function") {
          el.dispatchEvent(new Event("input", { bubbles: true }));
        }
      } catch {
        return false;
      }
      return normalizeComparableText(extractPromptText(el)) === targetNorm;
    }
    return false;
  }

  function matchesHostname(hostname, allowedHosts) {
    const h = String(hostname || "").toLowerCase().trim().replace(/\.$/, "");
    return allowedHosts.includes(h);
  }

  function defaultIsSendButton(btn, extraKeywords) {
    if (!btn || typeof btn.getAttribute !== "function") return false;
    const tag = String(btn.tagName || "").toUpperCase();
    if (tag !== "BUTTON" && btn.getAttribute("role") !== "button") return false;
    if (btn.disabled || btn.getAttribute("aria-disabled") === "true") return false;

    const aria = String(btn.getAttribute("aria-label") || "").toLowerCase();
    const testId = String(btn.getAttribute("data-testid") || "").toLowerCase();
    const title = String(btn.getAttribute("title") || "").toLowerCase();
    const text = String(btn.textContent || "").toLowerCase().trim();
    const type = String(btn.getAttribute("type") || btn.type || "").toLowerCase();

    // Exclude non-send controls common in consumer AI composers.
    const combined = `${aria} ${testId} ${title}`;
    if (/(?:voice|dictat|microph|attach|upload|add file|stop|cancel|close|copy|like|dislike|share|menu|settings)/.test(combined)) {
      return false;
    }
    if (type === "submit") return true;
    const keywords = ["send", "submit"].concat(extraKeywords || []);
    return keywords.some((kw) => combined.includes(kw) || text === kw);
  }

  function createProviderAdapter(spec) {
    const hostList = spec.hostnames.map((h) => h.toLowerCase());
    return {
      id: spec.id,
      name: spec.name,
      origins: spec.origins,
      hostnames: hostList,
      homepage: spec.homepage,
      tierNote: spec.tierNote,
      limitations: spec.limitations,
      liveDomVerified: spec.liveDomVerified,
      capabilities: Object.freeze({
        promptCapture: true,
        preSubmitBlock: true,
        redaction: true,
        pasteGuard: true,
        fileInspect: true,
        shadowDom: true,
      }),

      matchesLocation(loc) {
        if (!loc || !loc.hostname) return false;
        if (loc.protocol && String(loc.protocol).toLowerCase() !== "https:") return false;
        return matchesHostname(loc.hostname, hostList);
      },

      getComposerElements(doc) {
        if (!doc) return [];
        const found = [];
        const seen = new Set();
        for (const sel of spec.composerSelectors) {
          for (const el of queryAllDeep(doc, sel)) {
            if (!seen.has(el) && isLikelyEditable(el)) {
              seen.add(el);
              found.push(el);
            }
          }
        }
        return found;
      },

      getPrimaryComposer(doc, hintEl) {
        if (hintEl && isLikelyEditable(hintEl)) return hintEl;
        const scope = hintEl && typeof hintEl.closest === "function"
          ? hintEl.closest(spec.containerSelector || "form") || doc
          : doc;
        const scoped = this.getComposerElements(scope);
        if (scoped.length > 0) return scoped[0];
        const all = this.getComposerElements(doc);
        if (all.length > 0) return all[0];
        return doc && doc.activeElement && isLikelyEditable(doc.activeElement)
          ? doc.activeElement
          : null;
      },

      getSendButtons(doc, scopeEl) {
        const scope = scopeEl && typeof scopeEl.closest === "function"
          ? scopeEl.closest(spec.containerSelector || "form") || doc
          : doc;
        const found = [];
        const seen = new Set();
        for (const sel of spec.sendButtonSelectors) {
          for (const btn of queryAllDeep(scope, sel)) {
            if (!seen.has(btn)) {
              seen.add(btn);
              found.push(btn);
            }
          }
        }
        if (found.length > 0) return found;
        const candidates = queryAllDeep(scope, 'button, [role="button"]');
        return candidates.filter((btn) => this.isSendButton(btn));
      },

      isSendButton(btn) {
        return defaultIsSendButton(btn, spec.sendKeywords);
      },

      getFileInputs(doc) {
        if (!doc) return [];
        return queryAllDeep(doc, 'input[type="file"]');
      },

      extractPrompt(el) {
        return extractPromptText(el);
      },

      replacePrompt(el, nextValue) {
        return replacePromptText(el, nextValue);
      },

      getHealthStatus(doc) {
        const composers = this.getComposerElements(doc);
        const composerFound = composers.length > 0;
        // Avoid matching unrelated login/marketing submit buttons when no composer exists.
        const sendButtons = composerFound ? this.getSendButtons(doc, composers[0]) : [];
        const fileInputs = this.getFileInputs(doc);
        let shadowRootUsed = false;
        if (composerFound && typeof composers[0].getRootNode === "function") {
          const rootNode = composers[0].getRootNode();
          shadowRootUsed = Boolean(rootNode && rootNode.host);
        }
        return {
          providerId: this.id,
          compatible: composerFound,
          composerFound,
          sendButtonFound: sendButtons.length > 0,
          fileInputFound: fileInputs.length > 0,
          shadowRootUsed,
          liveDomVerified: this.liveDomVerified,
          details: composerFound
            ? `Composer detected (${composers[0].tagName || "element"})${sendButtons.length ? "; send control visible" : "; send button renders on input"}`
            : "Composer not visible yet (sign-in screen or dynamic loading)",
        };
      },
    };
  }

  const PROVIDERS = [
    createProviderAdapter({
      id: "chatgpt",
      name: "ChatGPT",
      origins: ["https://chatgpt.com", "https://chat.openai.com"],
      hostnames: ["chatgpt.com", "chat.openai.com"],
      homepage: "https://chatgpt.com/",
      tierNote: "Free & paid consumer accounts — no API key required",
      limitations: "Web UI only; desktop/mobile apps and OpenAI backend inference are outside browser boundary.",
      liveDomVerified: true, // Live composer verified 2026-12-29 at https://chatgpt.com/
      containerSelector: "form",
      composerSelectors: [
        "#prompt-textarea",
        "#mobile-composer-prompt",
        'textarea[name="prompt"]',
        'textarea[aria-label*="ChatGPT" i]',
        '[data-octane-lexical-host] [contenteditable="true"]',
        'form [contenteditable="true"][role="textbox"]',
        "form textarea",
        '[role="textbox"][contenteditable="true"]',
      ],
      sendButtonSelectors: [
        'button[data-testid="send-button"]',
        'button[aria-label*="Send prompt" i]',
        'button[aria-label*="Send message" i]',
        'button[aria-label="Send" i]',
        'form button[type="submit"]',
      ],
      sendKeywords: ["send prompt", "send message"],
    }),
    createProviderAdapter({
      id: "claude",
      name: "Claude",
      origins: ["https://claude.ai"],
      hostnames: ["claude.ai"],
      homepage: "https://claude.ai/",
      tierNote: "Free & paid consumer accounts — no Claude Code or API key required",
      limitations: "Web UI only; unauthenticated visit redirects to /login (sign-in required to test live composer); native apps outside boundary.",
      liveDomVerified: true, // Live composer verified 2026-12-29 in signed-in Chrome at https://claude.ai/
      containerSelector: "form, fieldset, [data-testid*='composer' i]",
      composerSelectors: [
        '.ProseMirror[contenteditable="true"]',
        'div[contenteditable="true"][enterkeyhint="enter"]',
        '[role="textbox"][contenteditable="true"]',
        'textarea[aria-label*="Claude" i]',
        'textarea[placeholder*="help you" i]',
        "form textarea",
      ],
      sendButtonSelectors: [
        'button[aria-label*="Send message" i]',
        'button[aria-label*="Send Message" i]',
        'button[data-testid*="send" i]',
        'button[aria-label="Send" i]',
        'form button[type="submit"]',
      ],
      sendKeywords: ["send message"],
    }),
    createProviderAdapter({
      id: "gemini",
      name: "Google Gemini",
      origins: ["https://gemini.google.com"],
      hostnames: ["gemini.google.com"],
      homepage: "https://gemini.google.com/app",
      tierNote: "Free & paid consumer accounts — no API key required",
      limitations: "Web UI only; native mobile apps and Google backend inference are outside browser boundary.",
      liveDomVerified: true, // Live composer verified 2026-12-29 at https://gemini.google.com/app
      containerSelector: "input-area-v2, fieldset, form",
      composerSelectors: [
        'rich-textarea .ql-editor[contenteditable="true"]',
        'div[contenteditable="true"][aria-label*="prompt for Gemini" i]',
        'input-area-v2 [contenteditable="true"][role="textbox"]',
        '.ql-editor[contenteditable="true"][role="textbox"]',
        '[role="textbox"][contenteditable="true"]',
        "textarea",
      ],
      sendButtonSelectors: [
        'button[aria-label*="Send message" i]',
        'button[aria-label="Send" i]',
        'button.send-button',
        'input-area-v2 button[type="submit"]',
      ],
      sendKeywords: ["send message", "ask gemini"],
    }),
    createProviderAdapter({
      id: "copilot",
      name: "Microsoft Copilot",
      origins: ["https://copilot.microsoft.com", "https://copilot.com"],
      hostnames: ["copilot.microsoft.com", "copilot.com"],
      homepage: "https://copilot.microsoft.com/",
      tierNote: "Consumer Microsoft Copilot web UI — no paid API key required",
      limitations: "Covers consumer copilot.microsoft.com / copilot.com only (redirect observed live); enterprise Microsoft 365 Copilot & GitHub Copilot IDE extensions are separate surfaces.",
      liveDomVerified: true, // Live composer verified 2026-12-29 in signed-in Chrome at https://copilot.com/
      containerSelector: 'form, [data-testid*="composer" i], [role="region"]',
      composerSelectors: [
        "#m365-chat-editor-target-element",
        "#userInput",
        'span[role="textbox"][contenteditable="true"][aria-label*="Copilot" i]',
        'textarea[aria-label*="Copilot" i]',
        'textarea[placeholder*="Message Copilot" i]',
        'textarea[data-testid*="composer" i]',
        'div[contenteditable="true"][aria-label*="Copilot" i]',
        '[role="textbox"][contenteditable="true"]',
        "textarea",
      ],
      sendButtonSelectors: [
        'button[aria-label*="Submit message" i]',
        'button[aria-label*="Send message" i]',
        'button[data-testid*="submit" i]',
        'button[aria-label="Submit" i]',
        'button[aria-label="Send" i]',
        'button[type="submit"]',
      ],
      sendKeywords: ["submit message", "send message"],
    }),
  ];

  function listProviders() {
    return PROVIDERS.slice();
  }

  function getProviderById(id) {
    return PROVIDERS.find((p) => p.id === id) || null;
  }

  function detectProvider(loc) {
    if (!loc || !loc.hostname) return null;
    return PROVIDERS.find((p) => p.matchesLocation(loc)) || null;
  }

  return {
    PROVIDERS,
    listProviders,
    getProviderById,
    detectProvider,
    matchesHostname,
    extractPromptText,
    replacePromptText,
    defaultIsSendButton,
    queryAllDeep,
  };
});
