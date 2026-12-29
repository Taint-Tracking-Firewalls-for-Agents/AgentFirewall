/* AgentFirewall Guard popup controller — strict DOM textContent rendering only. */
(function () {
  const scanner = globalThis.AgentFirewallScanner;
  const providers = globalThis.AgentFirewallProviders;
  if (!scanner || !providers) return;

  const masterToggle = document.getElementById("masterToggle");
  const enginePill = document.getElementById("enginePill");
  const statProtected = document.getElementById("statProtected");
  const statBlocks = document.getElementById("statBlocks");
  const statAsks = document.getElementById("statAsks");
  const providerList = document.getElementById("providerList");
  const eventList = document.getElementById("eventList");
  const openDashboardBtn = document.getElementById("openDashboardBtn");
  const resetStatsBtn = document.getElementById("resetStatsBtn");
  const clearEventsBtn = document.getElementById("clearEventsBtn");
  const saveEngineBtn = document.getElementById("saveEngineBtn");
  const syncMessage = document.getElementById("syncMessage");
  const versionLabel = document.getElementById("versionLabel");

  const prefEls = {
    detectPii: document.getElementById("prefPii"),
    detectContactPii: document.getElementById("prefContactPii"),
    detectUrls: document.getElementById("prefUrls"),
    detectInjections: document.getElementById("prefInjections"),
    detectBase64: document.getElementById("prefBase64"),
    inspectAttachments: document.getElementById("prefAttachments"),
    blockOnAsk: document.getElementById("prefBlockOnAsk"),
    syncLocalEngine: document.getElementById("prefSyncEngine"),
    engineUrl: document.getElementById("engineUrlInput"),
    engineToken: document.getElementById("engineTokenInput"),
  };

  if (chrome.runtime && chrome.runtime.getManifest) {
    versionLabel.textContent = `v${chrome.runtime.getManifest().version}`;
  }

  // Tabs
  for (const tabBtn of document.querySelectorAll(".tab")) {
    tabBtn.addEventListener("click", () => {
      const target = tabBtn.getAttribute("data-tab");
      for (const b of document.querySelectorAll(".tab")) {
        const active = b === tabBtn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
      for (const panel of document.querySelectorAll(".panel")) {
        panel.classList.toggle("active", panel.id === `tab-${target}`);
      }
    });
  }

  function clearNode(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function renderEnginePill(status, syncEnabled) {
    enginePill.className = "pill";
    if (!syncEnabled) {
      enginePill.classList.add("ok");
      enginePill.textContent = "Local-only";
    } else if (status === "connected") {
      enginePill.classList.add("ok");
      enginePill.textContent = "Engine synced";
    } else if (status === "auth_required" || status === "permission_needed") {
      enginePill.classList.add("warn");
      enginePill.textContent = status === "auth_required" ? "Token needed" : "Grant access";
    } else {
      enginePill.classList.add("warn");
      enginePill.textContent = "Offline guard";
    }
  }

  function renderProviders(state) {
    clearNode(providerList);
    const enabledMap = Object.assign(
      { chatgpt: true, claude: true, gemini: true, copilot: true },
      state.afw_providers || {}
    );
    const statsMap = state.afw_provider_stats || {};
    const healthMap = state.afw_health || {};
    let enabledCount = 0;

    for (const p of providers.listProviders()) {
      const isOn = Boolean(state.afw_enabled) && enabledMap[p.id] !== false;
      if (enabledMap[p.id] !== false) enabledCount++;
      const pStat = statsMap[p.id] || { blocks: 0, asks: 0 };
      const health = healthMap[p.id] || null;

      const card = document.createElement("div");
      card.className = "card";

      const top = document.createElement("div");
      top.className = "row";

      const info = document.createElement("div");
      const nameEl = document.createElement("div");
      nameEl.className = "provider-name";
      nameEl.textContent = p.name;
      info.appendChild(nameEl);

      const meta = document.createElement("div");
      meta.className = "provider-meta";
      const hosts = p.hostnames.join(" · ");
      meta.textContent = `${hosts} · ${pStat.blocks || 0} blocked · ${pStat.asks || 0} reviews`;
      info.appendChild(meta);

      const right = document.createElement("div");
      right.style.cssText = "display:flex;align-items:center;gap:8px;";

      const pill = document.createElement("span");
      pill.className = "pill";
      if (!isOn) {
        pill.classList.add("warn");
        pill.textContent = "Paused";
      } else if (health && health.compatible === true) {
        pill.classList.add("ok");
        pill.textContent = "Protected";
      } else if (health && health.compatible === false) {
        pill.classList.add("warn");
        pill.textContent = "Sign-in / Load";
      } else {
        pill.classList.add("ok");
        pill.textContent = "Ready";
      }
      right.appendChild(pill);

      const toggle = document.createElement("input");
      toggle.type = "checkbox";
      toggle.checked = enabledMap[p.id] !== false;
      toggle.setAttribute("aria-label", `Enable protection for ${p.name}`);
      toggle.addEventListener("change", () => {
        const next = Object.assign({}, enabledMap, { [p.id]: toggle.checked });
        chrome.storage.local.set({ afw_providers: next }, refresh);
      });
      right.appendChild(toggle);

      top.appendChild(info);
      top.appendChild(right);
      card.appendChild(top);

      if (health && health.details) {
        const detail = document.createElement("div");
        detail.className = "provider-meta";
        detail.textContent = health.details;
        card.appendChild(detail);
      }

      providerList.appendChild(card);
    }
    statProtected.textContent = String(state.afw_enabled ? enabledCount : 0);
  }

  function renderEvents(events) {
    clearNode(eventList);
    const list = Array.isArray(events) ? events : [];
    if (list.length === 0) {
      const empty = document.createElement("div");
      empty.className = "notice";
      empty.textContent = "No flagged consumer AI events yet. Benign prompts stay private and are not logged.";
      eventList.appendChild(empty);
      return;
    }
    for (const evt of list.slice(0, 30)) {
      const item = document.createElement("div");
      item.className = "event-item";

      const head = document.createElement("div");
      head.className = "event-head";
      const left = document.createElement("span");
      const timeStr = evt.timestamp ? new Date(evt.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
      left.textContent = `${String(evt.provider_id || "").toUpperCase()} · ${evt.surface || "submit"} · ${timeStr}`;

      const badge = document.createElement("span");
      badge.className = `pill ${evt.verdict === "BLOCK" ? "block" : evt.verdict === "ASK" ? "warn" : "ok"}`;
      badge.textContent = evt.verdict || "ALLOW";

      head.appendChild(left);
      head.appendChild(badge);
      item.appendChild(head);

      const summary = document.createElement("div");
      summary.className = "event-summary";
      summary.textContent = String(evt.summary || "Sensitive content flagged");
      item.appendChild(summary);

      const foot = document.createElement("div");
      foot.className = "provider-meta";
      foot.textContent = `Action: ${evt.action || "flagged"} · Rules: ${(evt.rule_ids || []).join(", ") || "—"}`;
      item.appendChild(foot);

      eventList.appendChild(item);
    }
  }

  function readPrefsFromForm() {
    return scanner.normalizePrefs({
      detectPii: prefEls.detectPii.checked,
      detectContactPii: prefEls.detectContactPii.checked,
      detectUrls: prefEls.detectUrls.checked,
      detectInjections: prefEls.detectInjections.checked,
      detectBase64: prefEls.detectBase64.checked,
      inspectAttachments: prefEls.inspectAttachments.checked,
      blockOnAsk: prefEls.blockOnAsk.checked,
      syncLocalEngine: prefEls.syncLocalEngine.checked,
      engineUrl: prefEls.engineUrl.value.trim() || scanner.DEFAULT_PREFS.engineUrl,
      dashboardUrl: scanner.DEFAULT_PREFS.dashboardUrl,
    });
  }

  function savePrefs() {
    const next = readPrefsFromForm();
    chrome.storage.local.set({ afw_prefs: next });
    renderEnginePill(next.syncLocalEngine ? "offline" : "local_only", next.syncLocalEngine);
  }

  function refresh() {
    chrome.storage.local.get(
      {
        afw_enabled: true,
        afw_providers: { chatgpt: true, claude: true, gemini: true, copilot: true },
        afw_prefs: scanner.DEFAULT_PREFS,
        afw_engine_status: "local_only",
        afw_blocks: 0,
        afw_asks: 0,
        afw_provider_stats: {},
        afw_health: {},
        afw_events: [],
      },
      (res) => {
        const prefs = scanner.normalizePrefs(res.afw_prefs);
        masterToggle.checked = Boolean(res.afw_enabled);
        statBlocks.textContent = String(res.afw_blocks || 0);
        statAsks.textContent = String(res.afw_asks || 0);

        prefEls.detectPii.checked = prefs.detectPii;
        prefEls.detectContactPii.checked = prefs.detectContactPii;
        prefEls.detectUrls.checked = prefs.detectUrls;
        prefEls.detectInjections.checked = prefs.detectInjections;
        prefEls.detectBase64.checked = prefs.detectBase64;
        prefEls.inspectAttachments.checked = prefs.inspectAttachments;
        prefEls.blockOnAsk.checked = prefs.blockOnAsk;
        prefEls.syncLocalEngine.checked = prefs.syncLocalEngine;
        prefEls.engineUrl.value = prefs.engineUrl;
        prefEls.engineToken.value = "";
        if (chrome.runtime && chrome.runtime.sendMessage) {
          chrome.runtime.sendMessage({ type: "AFW_GET_TOKEN_STATE" }, (st) => {
            if (!chrome.runtime.lastError && st && st.hasToken) {
              prefEls.engineToken.placeholder = "Token stored in session memory (enter to replace)";
            } else {
              prefEls.engineToken.placeholder = "Optional least-privilege token (session-only)";
            }
          });
        }

        renderEnginePill(res.afw_engine_status, prefs.syncLocalEngine);
        renderProviders(res);
        renderEvents(res.afw_events);
      }
    );
  }

  masterToggle.addEventListener("change", () => {
    chrome.storage.local.set({ afw_enabled: masterToggle.checked }, refresh);
  });

  for (const key of [
    "detectPii",
    "detectContactPii",
    "detectUrls",
    "detectInjections",
    "detectBase64",
    "inspectAttachments",
    "blockOnAsk",
    "syncLocalEngine",
  ]) {
    prefEls[key].addEventListener("change", savePrefs);
  }

  saveEngineBtn.addEventListener("click", async () => {
    const rawUrl = prefEls.engineUrl.value.trim() || scanner.DEFAULT_PREFS.engineUrl;
    if (!scanner.isStrictLoopbackEngineUrl(rawUrl)) {
      syncMessage.textContent = "Only http://127.0.0.1:<port> or http://localhost:<port> (no path/query) is permitted.";
      return;
    }
    const nextPrefs = readPrefsFromForm();
    const token = prefEls.engineToken.value.trim();

    if (nextPrefs.syncLocalEngine && chrome.permissions && chrome.permissions.request) {
      const u = new URL(nextPrefs.engineUrl);
      const origin = `${u.protocol}//${u.hostname}/*`;
      const granted = await chrome.permissions.request({ origins: [origin] });
      if (!granted) {
        syncMessage.textContent = "Permission denied — staying in local-only mode.";
        nextPrefs.syncLocalEngine = false;
        prefEls.syncLocalEngine.checked = false;
      }
    }

    if (token && chrome.runtime && chrome.runtime.sendMessage) {
      await new Promise((resolve) => {
        chrome.runtime.sendMessage({ type: "AFW_SET_TOKEN", token }, () => resolve());
      });
    }

    chrome.storage.local.set({ afw_prefs: nextPrefs }, () => {
      if (!nextPrefs.syncLocalEngine) {
        syncMessage.textContent = "Saved. Running in local-only mode.";
        refresh();
        return;
      }
      syncMessage.textContent = "Checking local engine...";
      chrome.runtime.sendMessage({ type: "AFW_PING_ENGINE" }, (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          syncMessage.textContent = (resp && resp.reason) || "Engine unreachable — local-only guard remains active.";
        } else {
          syncMessage.textContent = "Connected to local AgentFirewall engine (metadata sync only).";
        }
        refresh();
      });
    });
  });

  openDashboardBtn.addEventListener("click", () => {
    chrome.storage.local.get({ afw_prefs: scanner.DEFAULT_PREFS }, (res) => {
      const prefs = scanner.normalizePrefs(res.afw_prefs);
      const url = scanner.isAllowedLoopbackUrl(prefs.dashboardUrl)
        ? prefs.dashboardUrl
        : scanner.DEFAULT_PREFS.dashboardUrl;
      if (chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url });
      }
    });
  });

  resetStatsBtn.addEventListener("click", () => {
    chrome.storage.local.set({ afw_blocks: 0, afw_asks: 0, afw_provider_stats: {} }, refresh);
  });

  clearEventsBtn.addEventListener("click", () => {
    chrome.storage.local.set({ afw_events: [] }, refresh);
  });

  refresh();
})();
