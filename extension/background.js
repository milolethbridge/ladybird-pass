(() => {
  "use strict";

  const api = typeof browser !== "undefined" ? browser : chrome;
  const HOST_NAME = "com.ladybirdpass.host";
  const DEFAULT_SETTINGS = {
    autoFillSingle: true
  };

  // Persistent Native Messaging port with reqId multiplexing & auto-reconnect
  let nativePort = null;
  let nextReqId = 1;
  const pendingNative = new Map();

  // Per-tab state: pending save/update prompts (survive login redirects) & remembered step-1 usernames
  const pendingPromptsByTab = new Map(); // tabId -> { mode, origin, url, name, username, password, existingId, expiresAt }
  const rememberedUserByTab = new Map(); // tabId -> { origin, regDomain, username, expiresAt }

  let cachedSettings = { ...DEFAULT_SETTINGS };

  function loadSettings() {
    try {
      const p = api.storage.local.get("settings");
      if (p && typeof p.then === "function") {
        p.then((res) => {
          if (res && res.settings) {
            cachedSettings = { ...DEFAULT_SETTINGS, ...res.settings };
          }
        }).catch(() => {});
      } else {
        api.storage.local.get("settings", (res) => {
          if (res && res.settings) {
            cachedSettings = { ...DEFAULT_SETTINGS, ...res.settings };
          }
        });
      }
    } catch (_) {}
  }

  function saveSettings(newSettings) {
    cachedSettings = { ...DEFAULT_SETTINGS, ...cachedSettings, ...newSettings };
    return new Promise((resolve) => {
      try {
        const p = api.storage.local.set({ settings: cachedSettings });
        if (p && typeof p.then === "function") {
          p.then(() => resolve(cachedSettings)).catch(() => resolve(cachedSettings));
        } else {
          api.storage.local.set({ settings: cachedSettings }, () => resolve(cachedSettings));
        }
      } catch (_) {
        resolve(cachedSettings);
      }
    });
  }

  loadSettings();

  function failAllPending(reason) {
    for (const [id, entry] of pendingNative.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      pendingNative.delete(id);
    }
  }

  function ensureNativePort() {
    if (nativePort) return nativePort;
    const port = api.runtime.connectNative(HOST_NAME);
    nativePort = port;

    port.onMessage.addListener((msg) => {
      if (!msg || typeof msg !== "object") return;
      const id = msg.reqId;
      if (id != null && pendingNative.has(id)) {
        const entry = pendingNative.get(id);
        pendingNative.delete(id);
        clearTimeout(entry.timer);
        entry.resolve(msg);
      }
    });

    port.onDisconnect.addListener(() => {
      const errMsg = (api.runtime.lastError && api.runtime.lastError.message) || "Native host disconnected";
      if (nativePort === port) nativePort = null;
      failAllPending(errMsg);
    });

    return port;
  }

  function callNative(payload, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      let port;
      try {
        port = ensureNativePort();
      } catch (err) {
        // Fallback to one-shot sendNativeMessage if connectNative threw
        try {
          const p = api.runtime.sendNativeMessage(HOST_NAME, payload);
          if (p && typeof p.then === "function") {
            p.then(resolve, reject);
            return;
          }
        } catch (e2) {
          reject(e2);
          return;
        }
        reject(err);
        return;
      }

      const reqId = nextReqId++;
      const timer = setTimeout(() => {
        if (pendingNative.has(reqId)) {
          pendingNative.delete(reqId);
          reject(new Error("Native host request timed out"));
        }
      }, timeoutMs);

      pendingNative.set(reqId, { resolve, reject, timer });

      try {
        port.postMessage({ ...payload, reqId });
      } catch (err) {
        clearTimeout(timer);
        pendingNative.delete(reqId);
        nativePort = null;
        reject(err);
      }
    });
  }

  // Sender checks: vault/popup pages (no sender.tab) get the privileged actions;
  // content scripts (sender.tab present, running in web pages) only get the
  // narrow set of messages the page-facing code actually needs.
  const PAGE_ONLY_TYPES = {
    ping: true,
    getSettings: true,
    saveSettings: true,
    listAll: true,
    deleteCredential: true,
    updateCredential: true,
    exportCsv: true,
    importCsv: true,
    removeNeverSave: true
  };

  function isExtensionPageSender(sender) {
    if (!sender) return false;
    try {
      const base = api.runtime.getURL("");
      if (typeof sender.url === "string" && sender.url && base) {
        return sender.url.indexOf(base) === 0;
      }
      if (typeof sender.url === "string" && sender.url) return false;
    } catch (_) {}
    // Engines that do not supply sender.url: only pages without a tab count
    return !sender.tab;
  }

  function originFromUrl(url) {
    try {
      const u = new URL(url);
      if (u.protocol !== "http:" && u.protocol !== "https:") return "";
      return u.origin.toLowerCase();
    } catch (_) {
      return "";
    }
  }

  function regDomainFromHost(host) {
    if (!host) return "";
    try {
      if (typeof __lbRegistrableDomain === "function") return __lbRegistrableDomain(host);
    } catch (_) {}
    return "";
  }

  function cleanExpired() {
    const now = Date.now();
    for (const [k, v] of pendingPromptsByTab.entries()) {
      if (v.expiresAt <= now) pendingPromptsByTab.delete(k);
    }
    for (const [k, v] of rememberedUserByTab.entries()) {
      if (v.expiresAt <= now) rememberedUserByTab.delete(k);
    }
  }

  if (api.tabs && api.tabs.onRemoved) {
    api.tabs.onRemoved.addListener((tabId) => {
      pendingPromptsByTab.delete(tabId);
      rememberedUserByTab.delete(tabId);
    });
  }

  function openVaultTab(hash) {
    const url = api.runtime.getURL("vault.html") + (hash ? "#" + hash : "");
    try {
      const p = api.tabs.create({ url });
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch (_) {}
  }

  async function handleCredentialCandidate(tabId, msg) {
    cleanExpired();
    const url = msg.url || "";
    const origin = originFromUrl(url);
    if (!origin) return { ok: false, ignored: true };

    let username = (msg.username || "").trim();
    const password = msg.password || "";
    if (!password) return { ok: false, ignored: true };

    // If step-2 login had no username input, reuse step-1 username from this tab on the same registrable domain
    if (!username && tabId != null && rememberedUserByTab.has(tabId)) {
      const rem = rememberedUserByTab.get(tabId);
      try {
        const curReg = regDomainFromHost(new URL(url).hostname);
        if (rem && rem.expiresAt > Date.now() && (rem.origin === origin || (rem.regDomain && rem.regDomain === curReg))) {
          username = rem.username;
        }
      } catch (_) {}
    }

    const res = await callNative({ action: "getForUrl", url });
    if (!res || !res.ok) return { ok: false, error: (res && res.error) || "Vault error" };

    const matches = res.matches || [];
    const exactMatches = matches.filter((m) => m.origin && m.origin.toLowerCase() === origin);

    // Check if exact username + password already stored on this origin
    const identical = exactMatches.find(
      (m) => (m.username || "").toLowerCase() === username.toLowerCase() && m.password === password
    );
    if (identical) {
      await callNative({ action: "markUsed", id: identical.id }).catch(() => {});
      if (tabId != null) pendingPromptsByTab.delete(tabId);
      return { ok: true, prompt: null };
    }

    // Check if password-only match exists when username was empty
    if (!username) {
      const passMatch = exactMatches.find((m) => m.password === password);
      if (passMatch) {
        await callNative({ action: "markUsed", id: passMatch.id }).catch(() => {});
        if (tabId != null) pendingPromptsByTab.delete(tabId);
        return { ok: true, prompt: null };
      }
    }

    // Check if same username exists on this origin with a DIFFERENT password -> Update prompt
    const sameUser = exactMatches.find(
      (m) => username && (m.username || "").toLowerCase() === username.toLowerCase()
    );

    if (!sameUser && res.isNeverSave) {
      return { ok: true, prompt: null, neverSave: true };
    }

    const prompt = {
      mode: sameUser ? "update" : "save",
      origin,
      url,
      name: (msg.name || "").trim() || (res.host || origin),
      username,
      password,
      existingId: sameUser ? sameUser.id : null,
      expiresAt: Date.now() + 45000
    };

    if (tabId != null) {
      pendingPromptsByTab.set(tabId, prompt);
    }
    return { ok: true, prompt };
  }

  async function handleMessage(msg, sender) {
    if (!msg || typeof msg !== "object") return { ok: false, error: "Bad message" };
    const tabId = sender && sender.tab ? sender.tab.id : null;
    const fromContentScript = !!(sender && sender.tab);
    const fromExtensionPage = isExtensionPageSender(sender);
    const senderUrl = sender && typeof sender.url === "string" ? sender.url : "";
    // Content scripts may only ask about the frame they actually run in:
    // prefer the browser-supplied sender.url over any URL in the message.
    const contentUrl = senderUrl || (fromContentScript && sender.tab && sender.tab.url) || "";

    if (PAGE_ONLY_TYPES[msg.type] && !fromExtensionPage) {
      return { ok: false, error: "Not permitted from a content script" };
    }

    switch (msg.type) {
      case "ping":
        return await callNative({ action: "ping" });

      case "getSettings":
        return { ok: true, settings: cachedSettings };

      case "saveSettings":
        return { ok: true, settings: await saveSettings(msg.settings || {}) };

      case "getForUrl": {
        const url = fromContentScript ? (contentUrl || msg.url || "") : (msg.url || "");
        const res = await callNative({ action: "getForUrl", url });
        return { ...res, settings: cachedSettings };
      }

      case "rememberUsername": {
        const url = fromContentScript ? (contentUrl || msg.url || "") : (msg.url || "");
        if (tabId != null && msg.username && url) {
          try {
            const u = new URL(url);
            rememberedUserByTab.set(tabId, {
              origin: u.origin.toLowerCase(),
              regDomain: regDomainFromHost(u.hostname),
              username: msg.username.trim(),
              expiresAt: Date.now() + 180000
            });
          } catch (_) {}
        }
        return { ok: true };
      }

      case "credentialSubmitted": {
        const eff = fromContentScript && contentUrl ? { ...msg, url: contentUrl } : msg;
        return await handleCredentialCandidate(tabId, eff);
      }

      case "getPendingPrompt": {
        cleanExpired();
        if (tabId != null && pendingPromptsByTab.has(tabId)) {
          return { ok: true, prompt: pendingPromptsByTab.get(tabId) };
        }
        return { ok: true, prompt: null };
      }

      case "dismissPendingPrompt": {
        if (tabId != null) pendingPromptsByTab.delete(tabId);
        return { ok: true };
      }

      case "saveCredential": {
        if (tabId != null) pendingPromptsByTab.delete(tabId);
        const saveUrl = msg.url || msg.origin || "";
        const saveOrigin = msg.origin || "";
        if (fromContentScript) {
          const parsedOrigin = originFromUrl(saveUrl);
          if (!parsedOrigin) return { ok: false, error: "Invalid URL" };
          if (saveOrigin && saveOrigin.toLowerCase() !== parsedOrigin) {
            return { ok: false, error: "Origin mismatch" };
          }
        }
        return await callNative({
          action: "save",
          url: saveUrl,
          origin: saveOrigin,
          name: msg.name || "",
          username: msg.username || "",
          password: msg.password || "",
          note: msg.note || ""
        });
      }

      case "updateCredential":
        return await callNative({
          action: "update",
          id: msg.id,
          url: msg.url || msg.origin,
          origin: msg.origin || "",
          name: msg.name || "",
          username: msg.username || "",
          password: msg.password || "",
          note: msg.note || ""
        });

      case "deleteCredential":
        return await callNative({ action: "delete", id: msg.id });

      case "markUsed":
        return await callNative({ action: "markUsed", id: msg.id });

      case "listAll":
        return await callNative({ action: "listAll", query: msg.query || "" });

      case "addNeverSave": {
        if (tabId != null) pendingPromptsByTab.delete(tabId);
        return await callNative({ action: "addNeverSave", url: msg.url || msg.origin });
      }

      case "removeNeverSave":
        return await callNative({ action: "removeNeverSave", origin: msg.origin });

      case "importCsv":
        return await callNative({ action: "importCsv", csvText: msg.csvText || "" }, 60000);

      case "exportCsv":
        return await callNative({ action: "exportCsv" }, 30000);

      case "openVault":
        openVaultTab(msg.hash || "");
        return { ok: true };

      default:
        return { ok: false, error: "Unknown message type: " + msg.type };
    }
  }

  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    handleMessage(msg, sender)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: (err && err.message) || String(err) }));
    return true;
  });
})();
