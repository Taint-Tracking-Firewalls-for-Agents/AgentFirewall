/* AgentFirewall Guard — hardened universal consumer AI content script.
 *
 * - Runs in MV3 isolated content-script world (scanner/provider globals hidden from page JS).
 * - Uses shared AgentFirewallProviders adapter + single AgentFirewallScanner engine.
 * - Closed Shadow DOM protects warning/confirmation banners from hostile page CSS/JS.
 * - Intercepts paste, Enter submission, form submit, Send button click, file input change,
 *   and file drop events.
 * - ASK verdicts pause submission with Cancel / Redact / single-use Send-once (15s, text-bound).
 * - BLOCK verdicts hard-stop submission with Redact & Review (never auto-sends after redaction).
 * - Strictly DOM textContent APIs — zero raw HTML injection or dynamic code execution. Zero silent external network calls.
 */
(function () {
  const scanner = globalThis.AgentFirewallScanner;
  const providers = globalThis.AgentFirewallProviders;
  if (!scanner || !providers) return;

  const provider = providers.detectProvider(globalThis.location);
  if (!provider) return;

  const MAX_LOCAL_EVENTS = 60;
  const CONFIRM_TTL_MS = 15_000;

  let masterEnabled = true;
  let providerMap = { chatgpt: true, claude: true, gemini: true, copilot: true };
  let prefs = scanner.normalizePrefs(scanner.DEFAULT_PREFS);
  let hostEl = null;
  let liveAnnouncerEl = null; // Persistent light-DOM live region so Windows Narrator reliably announces alerts.
  let pendingOnceBypass = null; // { exactText, targetEl, expiresAt }
  let lastHealthKey = "";
  let healthTimer = null;
  // Rolling attachment finding window (merges per-file SPA change events so multi-blocked lists aren't dropped).
  let attachWindow = { expiresAt: 0, verdict: "ALLOW", findings: [], seen: new Set(), note: "" };
  // Fail-closed latch: keeps Send/Enter blocked even if an SPA uploader already attached a blocked file asynchronously.
  let blockedAttachmentNames = new Set();

  function isActive() {
    return Boolean(masterEnabled && providerMap[provider.id] !== false);
  }

  function hasChromeStorage() {
    return typeof chrome !== "undefined" && Boolean(chrome.storage && chrome.storage.local);
  }

  function loadSettings() {
    if (!hasChromeStorage()) return;
    chrome.storage.local.get(
      {
        afw_enabled: true,
        afw_providers: { chatgpt: true, claude: true, gemini: true, copilot: true },
        afw_prefs: scanner.DEFAULT_PREFS,
      },
      (res) => {
        masterEnabled = Boolean(res.afw_enabled);
        providerMap = Object.assign(
          { chatgpt: true, claude: true, gemini: true, copilot: true },
          res.afw_providers || {}
        );
        prefs = scanner.normalizePrefs(res.afw_prefs);
        if (!isActive()) removeBanner();
        scheduleHealthReport(true);
      }
    );
  }

  if (hasChromeStorage()) {
    loadSettings();
    chrome.storage.onChanged.addListener((changes) => {
      if (changes.afw_enabled) masterEnabled = Boolean(changes.afw_enabled.newValue);
      if (changes.afw_providers && changes.afw_providers.newValue) {
        providerMap = Object.assign(
          { chatgpt: true, claude: true, gemini: true, copilot: true },
          changes.afw_providers.newValue
        );
      }
      if (changes.afw_prefs && changes.afw_prefs.newValue) {
        prefs = scanner.normalizePrefs(changes.afw_prefs.newValue);
        pendingOnceBypass = null;
      }
      if (!isActive()) {
        pendingOnceBypass = null;
        removeBanner();
      }
      scheduleHealthReport(true);
    });
  }

  function removeBanner() {
    if (hostEl && hostEl.parentNode) {
      hostEl.parentNode.removeChild(hostEl);
    }
    hostEl = null;
  }

  function announceForScreenReader(message) {
    try {
      if (!document || !document.documentElement) return;
      if (!liveAnnouncerEl || !liveAnnouncerEl.isConnected) {
        liveAnnouncerEl = document.createElement("div");
        liveAnnouncerEl.setAttribute("role", "alert");
        liveAnnouncerEl.setAttribute("aria-live", "assertive");
        liveAnnouncerEl.setAttribute("aria-atomic", "true");
        liveAnnouncerEl.style.cssText =
          "position:fixed;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0;";
        document.documentElement.appendChild(liveAnnouncerEl);
      }
      liveAnnouncerEl.textContent = "";
      const text = String(message || "").trim();
      if (!text) return;
      // Slight defer lets Chromium/UIA register the mutation on an existing live region.
      window.setTimeout(() => {
        try {
          if (liveAnnouncerEl) liveAnnouncerEl.textContent = text;
        } catch {
          // Screen-reader announcer failure must never break banner display
        }
      }, 60);
    } catch {
      // Safe ignore
    }
  }

  function recordLocalEvent(result, action, surface) {
    const evt = scanner.toSanitizedEvent(provider.id, result, action, surface);
    if (hasChromeStorage()) {
      try {
        chrome.storage.local.get(
          { afw_blocks: 0, afw_asks: 0, afw_provider_stats: {}, afw_events: [] },
          (res) => {
            try {
              const stats = Object.assign({}, (res && res.afw_provider_stats) || {});
              const pStat = Object.assign({ blocks: 0, asks: 0 }, stats[provider.id] || {});
              let blocks = Number((res && res.afw_blocks) || 0);
              let asks = Number((res && res.afw_asks) || 0);
              if (result.verdict === "BLOCK") {
                blocks += 1;
                pStat.blocks += 1;
              } else if (result.verdict === "ASK") {
                asks += 1;
                pStat.asks += 1;
              }
              stats[provider.id] = pStat;
              const events = Array.isArray(res && res.afw_events) ? res.afw_events.slice(0, MAX_LOCAL_EVENTS - 1) : [];
              events.unshift(evt);
              chrome.storage.local.set({
                afw_blocks: blocks,
                afw_asks: asks,
                afw_provider_stats: stats,
                afw_events: events,
              });
            } catch {
              // Storage callback safe on invalidated extension context
            }
          }
        );
      } catch {
        // Invalidated extension context after reload must NEVER block visual warning banners
      }
    }

    if (prefs.syncLocalEngine && typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      try {
        chrome.runtime.sendMessage({ type: "AFW_REPORT_EVENT", event: evt }, () => {
          void chrome.runtime.lastError;
        });
      } catch {
        // Offline / extension reload safe
      }
    }
  }

  function reportHealth(force) {
    if (!hasChromeStorage()) return;
    let health;
    try {
      health = provider.getHealthStatus(document);
    } catch {
      health = {
        providerId: provider.id,
        compatible: false,
        composerFound: false,
        sendButtonFound: false,
        fileInputFound: false,
        shadowRootUsed: false,
        liveDomVerified: provider.liveDomVerified,
        details: "DOM health check failed safely",
      };
    }
    const key = `${isActive()}|${health.compatible}|${health.composerFound}|${health.sendButtonFound}|${health.fileInputFound}`;
    if (!force && key === lastHealthKey) return;
    lastHealthKey = key;

    const entry = Object.assign({}, health, {
      enabled: isActive(),
      checkedAt: new Date().toISOString(),
    });
    try {
      chrome.storage.local.get({ afw_health: {} }, (res) => {
        try {
          const map = Object.assign({}, (res && res.afw_health) || {});
          map[provider.id] = entry;
          chrome.storage.local.set({ afw_health: map });
        } catch {
          // Ignore invalidated extension context after reload/update.
        }
      });
    } catch {
      // Ignore invalidated extension context after reload/update.
    }

    if (prefs.syncLocalEngine && typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      try {
        chrome.runtime.sendMessage(
          {
            type: "AFW_REPORT_EVENT",
            event: {
              event_id: `hb-${provider.id}-${Date.now().toString(36)}`,
              timestamp: entry.checkedAt,
              provider_id: provider.id,
              surface: "heartbeat",
              verdict: "ALLOW",
              action: isActive() ? "active" : "paused",
              rule_ids: [],
              categories: [],
              finding_count: 0,
              summary: health.details,
              enabled: isActive(),
              compatible: health.compatible,
              composer_found: health.composerFound,
              send_button_found: health.sendButtonFound,
              file_input_found: health.fileInputFound,
            },
          },
          () => {
            void chrome.runtime.lastError;
          }
        );
      } catch {
        // Offline safe
      }
    }
  }

  function scheduleHealthReport(force) {
    if (healthTimer) clearTimeout(healthTimer);
    healthTimer = setTimeout(() => reportHealth(Boolean(force)), force ? 120 : 600);
  }

  function showBanner(result, targetEl, options) {
    removeBanner();
    const opts = options || {};
    const isBlock = result.verdict === "BLOCK";
    hostEl = document.createElement("div");
    hostEl.setAttribute("data-afw-guard", "1");
    hostEl.style.cssText =
      "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";

    // Closed Shadow DOM prevents page JS/CSS from querying or hiding banner internals.
    const root = hostEl.attachShadow ? hostEl.attachShadow({ mode: "closed" }) : hostEl;

    const card = document.createElement("div");
    card.setAttribute("role", "alert");
    card.setAttribute("aria-live", "assertive");
    card.style.cssText = [
      "max-width:min(390px,calc(100vw - 32px))",
      "padding:14px 16px",
      "border-radius:12px",
      "font-family:system-ui,-apple-system,Segoe UI,sans-serif",
      "font-size:13px",
      "line-height:1.45",
      "color:#f8fafc",
      `background:${isBlock ? "#260b14" : "#221807"}`,
      `border:1px solid ${isBlock ? "#fb7185" : "#fbbf24"}`,
      "box-shadow:0 14px 36px rgba(0,0,0,0.52)",
    ].join(";");

    const header = document.createElement("div");
    header.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;";

    const title = document.createElement("div");
    title.style.cssText = "font-weight:700;";
    title.textContent = isBlock
      ? `AgentFirewall (${provider.name}): Submission blocked`
      : `AgentFirewall (${provider.name}): Review before sending`;
    header.appendChild(title);

    const badge = document.createElement("span");
    badge.style.cssText = [
      "font-size:10px",
      "font-weight:700",
      "padding:2px 6px",
      "border-radius:999px",
      `color:${isBlock ? "#fecdd3" : "#fde68a"}`,
      `border:1px solid ${isBlock ? "#fb7185" : "#fbbf24"}`,
    ].join(";");
    badge.textContent = result.verdict;
    header.appendChild(badge);
    card.appendChild(header);

    const list = document.createElement("ul");
    list.style.cssText = "margin:0 0 10px 18px;padding:0;font-size:12px;";
    for (const f of (result.findings || []).slice(0, 6)) {
      const li = document.createElement("li");
      li.style.cssText = "margin-bottom:2px;";
      li.textContent = String(f.label || "Sensitive content detected");
      list.appendChild(li);
    }
    card.appendChild(list);

    const note = document.createElement("div");
    note.style.cssText = "font-size:11px;color:#cbd5e1;margin-bottom:10px;";
    note.textContent = opts.note
      ? opts.note
      : isBlock
        ? "Inspected locally in your browser. Nothing was sent to the provider."
        : opts.allowSendOnce
          ? "Choose Redact to remove matched values, or click Allow next send (15s) and press Enter / Send again."
          : "Choose Redact to remove matched values, or press Enter / Send to review single-use approval.";
    card.appendChild(note);

    const actions = document.createElement("div");
    actions.style.cssText = "display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;";

    if (result.canRedact && targetEl && !opts.isAttachment) {
      const redactBtn = document.createElement("button");
      redactBtn.type = "button";
      redactBtn.textContent = isBlock ? "Redact & review" : "Redact matches";
      redactBtn.style.cssText =
        "padding:6px 10px;border-radius:7px;border:1px solid #a3e635;background:#1a2e05;color:#bef264;cursor:pointer;font-weight:600;font-size:12px;";
      redactBtn.addEventListener("click", () => {
        const cur = provider.extractPrompt(targetEl);
        const cleaned = scanner.redactSecrets(cur, prefs);
        const isFluentEditor =
          targetEl.id === "m365-chat-editor-target-element" ||
          (targetEl.classList && targetEl.classList.contains("fai-EditorInput__input"));

        const finishVerify = () => {
          const verifyText = provider.extractPrompt(targetEl);
          const verifyRes = scanner.scanText(verifyText, prefs);
          if (verifyRes.verdict === "ALLOW") {
            recordLocalEvent(result, "redacted", opts.surface || "banner");
            removeBanner();
            return;
          }
          // Best-effort selectAll for convenience before prompting manual deletion.
          try {
            if (typeof targetEl.focus === "function") targetEl.focus();
            if (typeof document.execCommand === "function") {
              document.execCommand("selectAll", false, null);
            }
          } catch {
            // Safe ignore
          }
          recordLocalEvent(verifyRes, "redact_incomplete", opts.surface || "banner");
          showBanner(
            Object.assign({}, verifyRes, { canRedact: false }),
            targetEl,
            {
              surface: opts.surface || "banner",
              note: "This editor blocked automatic removal. Select all (Ctrl+A) and press Backspace/Delete before sending.",
            }
          );
        };

        if (isFluentEditor) {
          // Microsoft Fluent/Lexical reconciles selection deletes asynchronously.
          // Delete first, wait one frame/tick, and only insert [REDACTED_API_KEY] if truly empty.
          try {
            if (typeof targetEl.focus === "function") targetEl.focus();
            if (typeof document.execCommand === "function") {
              document.execCommand("selectAll", false, null);
              document.execCommand("delete", false, null);
            }
          } catch {
            // Fall through to async check
          }
          window.setTimeout(() => {
            const afterDelete = provider.extractPrompt(targetEl).trim();
            if (!afterDelete) {
              try {
                if (typeof targetEl.focus === "function") targetEl.focus();
                if (typeof document.execCommand === "function") {
                  document.execCommand("insertText", false, cleaned);
                }
              } catch {
                // Verify below
              }
            }
            window.setTimeout(finishVerify, 30);
          }, 40);
          return;
        }

        provider.replacePrompt(targetEl, cleaned);
        finishVerify();
      });
      actions.appendChild(redactBtn);
    }

    if (!isBlock && opts.allowSendOnce && typeof opts.exactText === "string") {
      const onceBtn = document.createElement("button");
      onceBtn.type = "button";
      onceBtn.textContent = "Allow next send (15s)";
      onceBtn.style.cssText =
        "padding:6px 10px;border-radius:7px;border:1px solid #fbbf24;background:#451a03;color:#fde68a;cursor:pointer;font-weight:600;font-size:12px;";
      onceBtn.addEventListener("click", () => {
        pendingOnceBypass = {
          exactText: opts.exactText,
          targetEl: targetEl || null,
          expiresAt: Date.now() + CONFIRM_TTL_MS,
        };
        recordLocalEvent(result, "approved_once", opts.surface || "submit");
        removeBanner();
      });
      actions.appendChild(onceBtn);
    }

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.textContent = isBlock ? "Keep editing" : "Cancel";
    dismissBtn.style.cssText =
      "padding:6px 10px;border-radius:7px;border:1px solid #64748b;background:#0f172a;color:#e2e8f0;cursor:pointer;font-size:12px;";
    dismissBtn.addEventListener("click", removeBanner);
    actions.appendChild(dismissBtn);

    if (isBlock && blockedAttachmentNames.size > 0) {
      const clearAttachBtn = document.createElement("button");
      clearAttachBtn.type = "button";
      clearAttachBtn.textContent = "I removed the file";
      clearAttachBtn.style.cssText =
        "padding:6px 10px;border-radius:7px;border:1px solid #f87171;background:#7f1d1d;color:#fecaca;cursor:pointer;font-size:12px;font-weight:600;";
      clearAttachBtn.addEventListener("click", () => {
        blockedAttachmentNames.clear();
        removeBanner();
      });
      actions.appendChild(clearAttachBtn);
    }

    card.appendChild(actions);
    root.appendChild(card);
    (document.documentElement || document.body).appendChild(hostEl);

    const findingText = (result.findings || [])
      .slice(0, 6)
      .map((f) => String(f.label || "Sensitive content detected"))
      .join(". ");
    announceForScreenReader(`${title.textContent}. ${findingText}. ${note.textContent}`);
  }

  function consumeOnceBypass(text, field) {
    if (!pendingOnceBypass) return false;
    const now = Date.now();
    const saved = pendingOnceBypass;
    pendingOnceBypass = null; // Single-use: always clear on first evaluation after arming
    if (now > saved.expiresAt) return false;
    if (saved.targetEl && field && saved.targetEl !== field) return false;
    return saved.exactText === text;
  }

  function haltEvent(event) {
    if (typeof event.preventDefault === "function") event.preventDefault();
    if (typeof event.stopPropagation === "function") event.stopPropagation();
    if (typeof event.stopImmediatePropagation === "function") event.stopImmediatePropagation();
  }

  function evaluateSubmission(event, targetEl, surface) {
    if (!isActive()) return;
    const field = provider.getPrimaryComposer(document, targetEl);

    // Fail-closed: block Send/Enter unconditionally while a blocked attachment remains latched,
    // even if the text box is empty or the user previously dismissed the banner with "Keep editing".
    if (blockedAttachmentNames.size > 0) {
      haltEvent(event);
      const names = Array.from(blockedAttachmentNames).slice(0, 4).join(", ");
      const blockRes = {
        verdict: "BLOCK",
        findings: [{
          id: "attachment_still_blocked",
          severity: "BLOCK",
          category: "attachment",
          label: `Blocked attachment (${names}) — remove it from the chat before sending`,
          redactable: false,
        }],
        canRedact: false,
      };
      recordLocalEvent(blockRes, "blocked_attachment_send", surface);
      showBanner(blockRes, field, {
        isAttachment: true,
        surface,
        note: "Sending stays blocked until you remove the flagged file and click 'I removed the file'.",
      });
      return;
    }

    if (!field) return;
    const text = provider.extractPrompt(field);
    if (!text.trim()) return;
    try {
      const res = scanner.scanText(text, prefs);
      if (res.verdict === "BLOCK") {
        haltEvent(event);
        recordLocalEvent(res, "blocked", surface);
        showBanner(res, field, { surface });
      } else if (res.verdict === "ASK") {
        if (consumeOnceBypass(text, field)) {
          return;
        }
        haltEvent(event);
        recordLocalEvent(res, "paused_ask", surface);
        showBanner(res, field, {
          surface,
          allowSendOnce: true,
          exactText: text,
        });
      }
    } catch {
      haltEvent(event);
      showBanner(
        {
          verdict: "ASK",
          findings: [{ label: "Local scanner error — review prompt carefully before sending" }],
          canRedact: false,
        },
        field,
        { surface, note: "Submission paused safely due to a local inspection error." }
      );
    }
  }

  function inspectFileList(files, sourceEl, surface, eventToHalt) {
    if (!isActive() || !prefs.inspectAttachments || !files || files.length === 0) return;
    const allFiles = Array.from(files);
    const MAX_FILES = 25;
    const batch = allFiles.slice(0, MAX_FILES);
    let highestResult = null;

    function mergeBanner(res, note) {
      const now = Date.now();
      if (now > attachWindow.expiresAt) {
        attachWindow = { expiresAt: now + 750, verdict: "ALLOW", findings: [], seen: new Set(), note: "" };
      } else {
        attachWindow.expiresAt = now + 750;
      }
      for (const f of res.findings || []) {
        const key = `${f.id || ""}|${f.label || ""}`;
        if (!attachWindow.seen.has(key)) {
          attachWindow.seen.add(key);
          attachWindow.findings.push(f);
        }
      }
      if (res.verdict === "BLOCK" || attachWindow.verdict !== "BLOCK") {
        attachWindow.verdict = res.verdict;
        attachWindow.note = note;
      }
      highestResult = Object.assign({}, res, {
        verdict: attachWindow.verdict,
        findings: attachWindow.findings.slice(0, 6),
        note: attachWindow.note,
      });
      showBanner(highestResult, null, { isAttachment: true, surface, note: attachWindow.note });
    }

    for (const file of batch) {
      const meta = { name: file.name || "", size: file.size || 0, type: file.type || "" };
      const initial = scanner.inspectAttachment(meta, "", prefs);
      if (initial.verdict === "BLOCK") {
        blockedAttachmentNames.add(meta.name || "attachment");
        if (eventToHalt) haltEvent(eventToHalt);
        if (sourceEl && sourceEl.tagName === "INPUT" && sourceEl.type === "file") {
          try {
            sourceEl.value = "";
          } catch {
            // Browser may disallow clearing programmatically in rare cases
          }
        }
        recordLocalEvent(initial, "blocked_attachment", surface);
        mergeBanner(initial, "Sensitive file attachment blocked locally. Remove this file before continuing.");
        continue;
      }

      if (initial.isDocxType && file.size > 0 && typeof file.arrayBuffer === "function" && typeof scanner.extractDocxText === "function") {
        const warnUnreadableDocx = (reason) => {
          const warnRes = {
            verdict: prefs.blockOnAsk ? "BLOCK" : "ASK",
            findings: [{
              id: "attachment_docx_unreadable",
              severity: "ASK",
              category: "attachment",
              label: `Attached DOCX could not be fully parsed locally (${reason || "unreadable"}) — review before sending`,
              redactable: false,
            }],
            canRedact: false,
          };
          recordLocalEvent(warnRes, "warned_attachment", surface);
          mergeBanner(warnRes, "Review this DOCX manually before uploading — local text extraction failed or hit safety limits.");
        };
        file
          .arrayBuffer()
          .then((buf) => scanner.extractDocxText(buf))
          .then((extracted) => {
            if (!extracted.supported) {
              warnUnreadableDocx(extracted.reason);
              return;
            }
            const deep = scanner.inspectAttachment(meta, extracted.text || "", prefs);
            if (extracted.truncated) {
              deep.findings.push({
                id: "attachment_docx_truncated_warning",
                severity: "ASK",
                category: "attachment",
                label: "DOCX exceeded 256 KiB decompressed limit; only initial XML text was scanned",
                redactable: false,
              });
              if (deep.verdict === "ALLOW") {
                deep.verdict = prefs.blockOnAsk ? "BLOCK" : "ASK";
              }
            }
            if (deep.verdict !== "ALLOW") {
              if (deep.verdict === "BLOCK") {
                blockedAttachmentNames.add(meta.name || "attachment");
                if (sourceEl && sourceEl.tagName === "INPUT" && sourceEl.type === "file") {
                  try {
                    sourceEl.value = "";
                  } catch {
                    // Warn even if browser prevents clearing
                  }
                }
              }
              recordLocalEvent(deep, deep.verdict === "BLOCK" ? "blocked_attachment" : "warned_attachment", surface);
              mergeBanner(
                deep,
                deep.verdict === "BLOCK"
                  ? "Blocked locally because secrets or payment data were detected inside the attached DOCX."
                  : "Review this DOCX carefully before sending it to an external AI provider."
              );
            }
          })
          .catch(() => {
            warnUnreadableDocx("read_error");
          });
      } else if (initial.isPdfType && file.size > 0 && typeof file.arrayBuffer === "function" && typeof scanner.extractPdfText === "function") {
        const warnUnreadablePdf = (reason) => {
          const warnRes = {
            verdict: prefs.blockOnAsk ? "BLOCK" : "ASK",
            findings: [{
              id: "attachment_pdf_unreadable",
              severity: "ASK",
              category: "attachment",
              label: `Attached PDF could not be fully parsed locally (${reason || "unreadable"}) — review before sending`,
              redactable: false,
            }],
            canRedact: false,
          };
          recordLocalEvent(warnRes, "warned_attachment", surface);
          mergeBanner(warnRes, "Review this PDF manually before uploading — it may be scanned, encrypted, or use unsupported compression.");
        };
        file
          .arrayBuffer()
          .then((buf) => scanner.extractPdfText(buf))
          .then((extracted) => {
            if (!extracted.supported) {
              warnUnreadablePdf(extracted.reason);
              return;
            }
            const deep = scanner.inspectAttachment(meta, extracted.text || "", prefs);
            if (extracted.truncated) {
              deep.findings.push({
                id: "attachment_pdf_truncated_warning",
                severity: "ASK",
                category: "attachment",
                label: "PDF exceeded 256 KiB decompressed limit; only initial text streams were scanned",
                redactable: false,
              });
              if (deep.verdict === "ALLOW") {
                deep.verdict = prefs.blockOnAsk ? "BLOCK" : "ASK";
              }
            }
            if (deep.verdict !== "ALLOW") {
              if (deep.verdict === "BLOCK") {
                blockedAttachmentNames.add(meta.name || "attachment");
                if (sourceEl && sourceEl.tagName === "INPUT" && sourceEl.type === "file") {
                  try {
                    sourceEl.value = "";
                  } catch {
                    // Warn even if browser prevents clearing
                  }
                }
              }
              recordLocalEvent(deep, deep.verdict === "BLOCK" ? "blocked_attachment" : "warned_attachment", surface);
              mergeBanner(
                deep,
                deep.verdict === "BLOCK"
                  ? "Blocked locally because secrets or payment data were detected inside the attached PDF."
                  : "Review this PDF carefully before sending it to an external AI provider."
              );
            }
          })
          .catch(() => {
            warnUnreadablePdf("read_error");
          });
      } else if (initial.isTextType && file.size > 0 && typeof file.text === "function") {
        const truncatedFile = file.size > scanner.MAX_ATTACHMENT_BYTES;
        const sliceObj = truncatedFile ? file.slice(0, scanner.MAX_ATTACHMENT_BYTES) : file;
        sliceObj
          .text()
          .then((sample) => {
            const deep = scanner.inspectAttachment(meta, sample, prefs);
            if (truncatedFile) {
              deep.findings.push({
                id: "attachment_truncated_warning",
                severity: "ASK",
                category: "attachment",
                label: "Attached file exceeded 256 KiB; only the first 256 KiB were scanned",
                redactable: false,
              });
              if (deep.verdict === "ALLOW") {
                deep.verdict = prefs.blockOnAsk ? "BLOCK" : "ASK";
              }
            }
            if (deep.verdict !== "ALLOW") {
              if (deep.verdict === "BLOCK") {
                blockedAttachmentNames.add(meta.name || "attachment");
                if (sourceEl && sourceEl.tagName === "INPUT" && sourceEl.type === "file") {
                  try {
                    sourceEl.value = "";
                  } catch {
                    // Warn even if browser prevents clearing
                  }
                }
              }
              recordLocalEvent(deep, deep.verdict === "BLOCK" ? "blocked_attachment" : "warned_attachment", surface);
              mergeBanner(
                deep,
                deep.verdict === "BLOCK"
                  ? "Blocked locally because secrets or payment data were detected inside the attached file."
                  : "Review this file carefully before sending it to an external AI provider."
              );
            }
          })
          .catch(() => {
            // Unreadable file fails safely without breaking chat
          });
      } else if (initial.verdict === "ASK") {
        recordLocalEvent(initial, "warned_attachment", surface);
        mergeBanner(initial, "Review risky attachment type locally before sending.");
      }
    }

    if (allFiles.length > MAX_FILES) {
      const capRes = {
        verdict: prefs.blockOnAsk ? "BLOCK" : "ASK",
        findings: [{ id: "attachment_count_limit", severity: "ASK", category: "attachment", label: `Only first ${MAX_FILES} of ${allFiles.length} attached files were scanned` }],
        canRedact: false,
      };
      recordLocalEvent(capRes, "warned_attachment", surface);
      mergeBanner(capRes, "Review remaining attached files carefully before sending.");
    }
  }

  document.addEventListener(
    "paste",
    (event) => {
      if (!isActive()) return;
      const pasted = event.clipboardData && event.clipboardData.getData("text");
      if (pasted) {
        try {
          const res = scanner.scanText(pasted, prefs);
          if (res.verdict !== "ALLOW") {
            const field = provider.getPrimaryComposer(document, event.target);
            recordLocalEvent(res, res.verdict === "BLOCK" ? "warned_paste_block" : "warned_paste_ask", "paste");
            showBanner(res, field, { surface: "paste" });
          }
        } catch {
          showBanner(
            {
              verdict: "ASK",
              findings: [{ label: "Local scanner error while inspecting pasted content" }],
              canRedact: false,
            },
            event.target,
            { surface: "paste" }
          );
        }
      }
      if (event.clipboardData && event.clipboardData.files && event.clipboardData.files.length > 0) {
        inspectFileList(event.clipboardData.files, null, "paste", event);
      }
    },
    true
  );

  document.addEventListener(
    "keydown",
    (event) => {
      if (event.key !== "Enter" || event.shiftKey || event.isComposing) return;
      evaluateSubmission(event, event.target, "keydown");
    },
    true
  );

  document.addEventListener(
    "submit",
    (event) => {
      evaluateSubmission(event, event.target, "submit");
    },
    true
  );

  document.addEventListener(
    "click",
    (event) => {
      if (!isActive()) return;
      const target = event.target;
      const btn = target && typeof target.closest === "function" ? target.closest('button, [role="button"]') : null;
      if (!btn) return;
      if (hostEl && (btn === hostEl || hostEl.contains(btn))) return;
      if (provider.isSendButton(btn)) {
        evaluateSubmission(event, btn, "click");
      }
    },
    true
  );

  document.addEventListener(
    "change",
    (event) => {
      const target = event.target;
      if (target && target.tagName === "INPUT" && target.type === "file") {
        inspectFileList(target.files, target, "attachment", event);
      }
    },
    true
  );

  document.addEventListener(
    "drop",
    (event) => {
      if (!isActive()) return;
      if (event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files.length > 0) {
        inspectFileList(event.dataTransfer.files, null, "drop", event);
      }
    },
    true
  );

  if (typeof MutationObserver === "function" && document.documentElement) {
    const observer = new MutationObserver(() => scheduleHealthReport(false));
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
  scheduleHealthReport(true);
})();
