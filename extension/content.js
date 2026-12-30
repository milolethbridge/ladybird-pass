(() => {
  "use strict";

  if (window.__ladybirdPassLoaded) return;
  window.__ladybirdPassLoaded = true;

  const api = typeof browser !== "undefined" ? browser : chrome;

  let cachedMatches = [];
  let cachedSettings = { autoFillSingle: true };
  let isNeverSave = false;
  let lastFetchUrl = "";
  let fetchInFlight = null;

  let activeInput = null;
  let dropdownHost = null;
  let dropdownShadow = null;
  let dropdownItems = [];
  let dropdownIndex = -1;

  let promptHost = null;
  let promptShadow = null;

  let autoFilledForms = new WeakSet();
  let lastTypedCred = null; // { username, password, url, ts }
  let lastSubmittedSig = "";
  let lastSubmittedAt = 0;

  function sendMsg(msg) {
    return new Promise((resolve) => {
      try {
        const p = api.runtime.sendMessage(msg);
        if (p && typeof p.then === "function") {
          p.then((res) => resolve(res || { ok: false })).catch(() => resolve({ ok: false }));
          return;
        }
        api.runtime.sendMessage(msg, (res) => resolve(res || { ok: false }));
      } catch (_) {
        resolve({ ok: false });
      }
    });
  }

  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    if (el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 12 && r.height > 10;
  }

  function isPasswordInput(el) {
    if (!el || el.tagName !== "INPUT") return false;
    return (el.type || "").toLowerCase() === "password";
  }

  function isUsernameCandidate(el) {
    if (!el || el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel", "url"].includes(t)) return false;
    if (!isVisible(el)) return false;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac.includes("one-time-code") || ac.includes("cc-") || ac.includes("search")) return false;
    const hint = `${el.name || ""} ${el.id || ""} ${el.placeholder || ""} ${el.getAttribute("aria-label") || ""} ${ac}`.toLowerCase();
    if (/\b(search|query|captcha|otp|totp|2fa|code|pin|coupon|promo|zip|postal|card|cvv|cvc)\b/.test(hint)) {
      return false;
    }
    return true;
  }

  function isStrongUsernameField(el) {
    if (!isUsernameCandidate(el)) return false;
    const t = (el.type || "text").toLowerCase();
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (t === "email" || ac.includes("username") || ac.includes("email")) return true;
    const hint = `${el.name || ""} ${el.id || ""} ${el.placeholder || ""} ${el.getAttribute("aria-label") || ""}`.toLowerCase();
    return /(user|email|login|account|identifier|handle|member|signin|sign-in|uname)/.test(hint);
  }

  function isNewPasswordInput(el) {
    if (!isPasswordInput(el)) return false;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac.includes("new-password")) return true;
    const hint = `${el.name || ""} ${el.id || ""} ${el.placeholder || ""}`.toLowerCase();
    if (/(new.?pass|confirm|repeat|retype|create.?pass|register|signup)/.test(hint)) return true;
    const scope = el.form || findFormContainer(el);
    if (scope) {
      const pws = Array.from(scope.querySelectorAll('input[type="password"]')).filter(isVisible);
      if (pws.length >= 2) return true;
    }
    return false;
  }

  function findFormContainer(el) {
    if (el.form) return el.form;
    let cur = el.parentElement;
    for (let i = 0; i < 7 && cur && cur !== document.body; i++) {
      const inputs = cur.querySelectorAll("input");
      if (inputs.length >= 2 && inputs.length <= 20) return cur;
      cur = cur.parentElement;
    }
    return document.body || document.documentElement;
  }

  function getLoginFieldsAround(el) {
    const scope = el ? (el.form || findFormContainer(el)) : document;
    const allInputs = Array.from(scope.querySelectorAll("input")).filter(isVisible);
    const pwInputs = allInputs.filter(isPasswordInput);
    let pw = isPasswordInput(el) ? el : (pwInputs[0] || null);
    let user = null;

    if (pw) {
      const pwIdx = allInputs.indexOf(pw);
      // Prefer closest visible username candidate BEFORE password input
      for (let i = pwIdx - 1; i >= 0; i--) {
        if (isStrongUsernameField(allInputs[i])) {
          user = allInputs[i];
          break;
        }
      }
      if (!user) {
        for (let i = pwIdx - 1; i >= 0; i--) {
          if (isUsernameCandidate(allInputs[i])) {
            user = allInputs[i];
            break;
          }
        }
      }
    } else if (el && isStrongUsernameField(el)) {
      user = el;
    }

    return { scope, user, pw, allPw: pwInputs };
  }

  function findAnyLoginForm() {
    const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
    if (pwInputs.length > 0) {
      return getLoginFieldsAround(pwInputs[0]);
    }
    return null;
  }

  function setNativeValue(input, value) {
    if (!input) return;
    try {
      const proto = Object.getPrototypeOf(input);
      const desc = Object.getOwnPropertyDescriptor(proto, "value") ||
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
      if (desc && desc.set) {
        desc.set.call(input, value);
      } else {
        input.value = value;
      }
    } catch (_) {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  function fillCredential(cred, anchorInput) {
    const ctx = getLoginFieldsAround(anchorInput || activeInput || findAnyLoginForm()?.pw);
    if (ctx.user && cred.username) {
      setNativeValue(ctx.user, cred.username);
    }
    if (ctx.pw && cred.password) {
      setNativeValue(ctx.pw, cred.password);
    } else if (!ctx.pw && anchorInput && isUsernameCandidate(anchorInput) && cred.username) {
      setNativeValue(anchorInput, cred.username);
      sendMsg({ type: "rememberUsername", url: location.href, username: cred.username });
    }
    if (cred.id) {
      sendMsg({ type: "markUsed", id: cred.id });
    }
    hideDropdown();
  }

  function generateStrongPassword(len = 20) {
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const digits = "23456789";
    const symbols = "!@#$%^&*()-_=+";
    const all = lower + upper + digits + symbols;
    const rand = (max) => {
      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      return arr[0] % max;
    };
    const chars = [
      lower[rand(lower.length)],
      upper[rand(upper.length)],
      digits[rand(digits.length)],
      symbols[rand(symbols.length)]
    ];
    for (let i = chars.length; i < len; i++) {
      chars.push(all[rand(all.length)]);
    }
    // Fisher-Yates shuffle
    for (let i = chars.length - 1; i > 0; i--) {
      const j = rand(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  }

  async function refreshMatches(force = false) {
    const url = location.href;
    if (!url.startsWith("http://") && !url.startsWith("https://")) return;
    if (!force && lastFetchUrl === url && fetchInFlight) return fetchInFlight;
    lastFetchUrl = url;
    fetchInFlight = sendMsg({ type: "getForUrl", url }).then((res) => {
      if (res && res.ok) {
        cachedMatches = res.matches || [];
        isNeverSave = !!res.isNeverSave;
        if (res.settings) cachedSettings = res.settings;
      }
      return res;
    });
    return fetchInFlight;
  }

  async function tryAutoFillSingle() {
    if (window.top !== window) return;
    if (!cachedSettings.autoFillSingle) return;
    const exact = cachedMatches.filter((m) => m.exactOrigin);
    if (exact.length !== 1) return;
    const cred = exact[0];
    const formCtx = findAnyLoginForm();
    if (!formCtx || !formCtx.pw) return;
    if (isNewPasswordInput(formCtx.pw)) return;
    const keyNode = formCtx.pw.form || formCtx.pw;
    if (autoFilledForms.has(keyNode)) return;
    if ((formCtx.pw.value || "").length > 0) return;
    if (formCtx.user && (formCtx.user.value || "").length > 0 && formCtx.user.value !== cred.username) return;

    autoFilledForms.add(keyNode);
    if (formCtx.user && cred.username) setNativeValue(formCtx.user, cred.username);
    setNativeValue(formCtx.pw, cred.password);
  }

  // =========================================================================
  // Chrome-style Autofill Dropdown (Closed Shadow DOM)
  // =========================================================================
  function ensureDropdown() {
    if (dropdownHost && dropdownHost.isConnected) return;
    dropdownHost = document.createElement("div");
    dropdownHost.setAttribute("data-ladybird-pass-ui", "dropdown");
    dropdownHost.style.cssText = "position:fixed;z-index:2147483647;top:0;left:0;pointer-events:none;";
    dropdownShadow = dropdownHost.attachShadow({ mode: "closed" });
    dropdownShadow.innerHTML = `
      <style>
        :host { all: initial; }
        .box {
          pointer-events: auto;
          position: fixed;
          min-width: 260px;
          max-width: 360px;
          background: #ffffff;
          color: #1f2328;
          border: 1px solid rgba(0,0,0,0.14);
          border-radius: 10px;
          box-shadow: 0 8px 28px rgba(0,0,0,0.18), 0 1px 4px rgba(0,0,0,0.08);
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          font-size: 13px;
          overflow: hidden;
          user-select: none;
        }
        @media (prefers-color-scheme: dark) {
          .box {
            background: #202124;
            color: #e8eaed;
            border-color: rgba(255,255,255,0.14);
            box-shadow: 0 10px 30px rgba(0,0,0,0.55);
          }
          .row:hover, .row.active { background: rgba(138,180,248,0.16); }
          .sub { color: #9aa0a6; }
          .footer { border-top-color: rgba(255,255,255,0.1); color: #9aa0a6; }
          .footer:hover { background: rgba(255,255,255,0.06); color: #e8eaed; }
        }
        .list { max-height: 240px; overflow-y: auto; padding: 4px 0; }
        .row {
          display: flex;
          align-items: center;
          gap: 10px;
          padding: 8px 12px;
          cursor: pointer;
          transition: background 0.08s;
        }
        .row:hover, .row.active { background: #e8f0fe; }
        .icon {
          width: 24px;
          height: 24px;
          border-radius: 6px;
          background: #1a73e8;
          color: #fff;
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 13px;
          flex-shrink: 0;
        }
        .icon.gen { background: #188038; }
        .meta { min-width: 0; flex: 1; }
        .title {
          font-weight: 600;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
          line-height: 1.25;
        }
        .sub {
          font-size: 11.5px;
          color: #5f6368;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
          line-height: 1.25;
        }
        .footer {
          border-top: 1px solid rgba(0,0,0,0.09);
          padding: 7px 12px;
          font-size: 12px;
          color: #5f6368;
          cursor: pointer;
          display: flex;
          align-items: center;
          justify-content: space-between;
        }
        .footer:hover { background: rgba(0,0,0,0.04); color: #1f2328; }
      </style>
      <div class="box" style="display:none;">
        <div class="list"></div>
        <div class="footer"><span>Manage passwords…</span><span style="opacity:0.75;">Ladybird Pass</span></div>
      </div>
    `;
    dropdownShadow.querySelector(".footer").addEventListener("mousedown", (e) => {
      e.preventDefault();
      hideDropdown();
      sendMsg({ type: "openVault" });
    });
    (document.documentElement || document.body).appendChild(dropdownHost);
  }

  function positionDropdown(input) {
    if (!dropdownShadow || !input) return;
    const box = dropdownShadow.querySelector(".box");
    const r = input.getBoundingClientRect();
    const width = Math.max(260, Math.min(360, r.width));
    let left = Math.max(8, Math.min(window.innerWidth - width - 8, r.left));
    let top = r.bottom + 4;
    if (top + 220 > window.innerHeight && r.top > 180) {
      top = Math.max(8, r.top - Math.min(240, box.offsetHeight || 160) - 4);
    }
    box.style.left = `${Math.round(left)}px`;
    box.style.top = `${Math.round(top)}px`;
    box.style.width = `${Math.round(width)}px`;
  }

  function showDropdown(input) {
    const newPwMode = isNewPasswordInput(input);
    const items = [];

    if (newPwMode) {
      const suggestion = generateStrongPassword(20);
      items.push({ kind: "generate", password: suggestion });
    }
    for (const m of cachedMatches) {
      items.push({ kind: "cred", cred: m });
    }

    if (items.length === 0) {
      hideDropdown();
      return;
    }

    ensureDropdown();
    activeInput = input;
    dropdownItems = items;
    dropdownIndex = -1;

    const listEl = dropdownShadow.querySelector(".list");
    listEl.textContent = "";

    items.forEach((item, idx) => {
      const row = document.createElement("div");
      row.className = "row";
      row.dataset.idx = String(idx);

      const icon = document.createElement("div");
      icon.className = item.kind === "generate" ? "icon gen" : "icon";
      icon.textContent = item.kind === "generate" ? "✦" : "🔑";

      const meta = document.createElement("div");
      meta.className = "meta";

      const title = document.createElement("div");
      title.className = "title";
      const sub = document.createElement("div");
      sub.className = "sub";

      if (item.kind === "generate") {
        title.textContent = "Use strong password";
        sub.textContent = item.password;
      } else {
        title.textContent = item.cred.username || "(no username)";
        sub.textContent = `${item.cred.host || item.cred.origin} • ••••••••`;
      }

      meta.appendChild(title);
      meta.appendChild(sub);
      row.appendChild(icon);
      row.appendChild(meta);

      row.addEventListener("mousedown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        applyDropdownItem(item, input);
      });

      listEl.appendChild(row);
    });

    const box = dropdownShadow.querySelector(".box");
    box.style.display = "block";
    positionDropdown(input);
  }

  function applyDropdownItem(item, input) {
    if (item.kind === "generate") {
      const ctx = getLoginFieldsAround(input);
      const targets = ctx.allPw.length > 0 ? ctx.allPw : [input];
      for (const pwEl of targets) {
        setNativeValue(pwEl, item.password);
      }
      lastTypedCred = {
        username: ctx.user ? ctx.user.value.trim() : "",
        password: item.password,
        url: location.href,
        ts: Date.now()
      };
      hideDropdown();
    } else if (item.kind === "cred") {
      fillCredential(item.cred, input);
    }
  }

  function hideDropdown() {
    if (!dropdownShadow) return;
    const box = dropdownShadow.querySelector(".box");
    if (box) box.style.display = "none";
    dropdownItems = [];
    dropdownIndex = -1;
  }

  function highlightDropdownRow() {
    if (!dropdownShadow) return;
    const rows = dropdownShadow.querySelectorAll(".row");
    rows.forEach((r, i) => r.classList.toggle("active", i === dropdownIndex));
  }

  // =========================================================================
  // Chrome-style Save / Update Password Bubble (Top-Right, Closed Shadow DOM)
  // =========================================================================
  function hidePromptBubble() {
    if (promptHost && promptHost.isConnected) {
      promptHost.remove();
    }
    promptHost = null;
    promptShadow = null;
  }

  function showPromptBubble(promptData) {
    if (!promptData || window.top !== window) return;
    hidePromptBubble();

    promptHost = document.createElement("div");
    promptHost.setAttribute("data-ladybird-pass-ui", "prompt");
    promptHost.style.cssText = "position:fixed;top:16px;right:16px;z-index:2147483647;";
    promptShadow = promptHost.attachShadow({ mode: "closed" });

    const isUpdate = promptData.mode === "update";
    const heading = isUpdate ? "Update password?" : "Save password?";
    const primaryLabel = isUpdate ? "Update" : "Save";

    promptShadow.innerHTML = `
      <style>
        :host { all: initial; }
        .card {
          width: 328px;
          background: #ffffff;
          color: #1f2328;
          border: 1px solid rgba(0,0,0,0.14);
          border-radius: 12px;
          box-shadow: 0 12px 34px rgba(0,0,0,0.22), 0 2px 6px rgba(0,0,0,0.08);
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          font-size: 13px;
          padding: 16px;
          box-sizing: border-box;
        }
        @media (prefers-color-scheme: dark) {
          .card { background: #202124; color: #e8eaed; border-color: rgba(255,255,255,0.15); }
          input { background: #2d2f33 !important; color: #e8eaed !important; border-color: rgba(255,255,255,0.2) !important; }
          .site { color: #9aa0a6 !important; }
          .btn-sec { background: transparent !important; color: #8ab4f8 !important; border-color: rgba(255,255,255,0.2) !important; }
          .btn-sec:hover { background: rgba(138,180,248,0.12) !important; }
          .close { color: #9aa0a6 !important; }
        }
        .hdr { display: flex; align-items: center; justify-content: space-between; margin-bottom: 4px; }
        .hdr-left { display: flex; align-items: center; gap: 8px; font-weight: 600; font-size: 15px; }
        .badge { width: 22px; height: 22px; border-radius: 6px; background: #1a73e8; color: #fff; display: flex; align-items: center; justify-content: center; font-size: 12px; }
        .close { background: none; border: none; font-size: 16px; cursor: pointer; color: #5f6368; padding: 2px 6px; border-radius: 4px; }
        .close:hover { background: rgba(128,128,128,0.15); }
        .site { font-size: 12px; color: #5f6368; margin-bottom: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        label { display: block; font-size: 11.5px; font-weight: 500; margin: 8px 0 4px; opacity: 0.85; }
        .pw-wrap { position: relative; display: flex; align-items: center; }
        input {
          width: 100%;
          box-sizing: border-box;
          padding: 7px 10px;
          border: 1px solid #dadce0;
          border-radius: 6px;
          font-size: 13px;
          background: #fff;
          color: #1f2328;
          outline: none;
        }
        input:focus { border-color: #1a73e8; box-shadow: 0 0 0 2px rgba(26,115,232,0.2); }
        .pw-wrap input { padding-right: 36px; }
        .eye {
          position: absolute; right: 6px; background: none; border: none; cursor: pointer;
          font-size: 14px; opacity: 0.7; padding: 4px;
        }
        .eye:hover { opacity: 1; }
        .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }
        .btn {
          padding: 7px 14px; border-radius: 18px; font-size: 12.5px; font-weight: 600;
          cursor: pointer; border: 1px solid transparent;
        }
        .btn-pri { background: #1a73e8; color: #fff; }
        .btn-pri:hover { background: #1557b0; }
        .btn-sec { background: #fff; color: #1a73e8; border-color: #dadce0; }
        .btn-sec:hover { background: #f1f3f4; }
        .btn-never { margin-right: auto; }
      </style>
      <div class="card">
        <div class="hdr">
          <div class="hdr-left"><span class="badge">🔑</span><span>${heading}</span></div>
          <button class="close" title="Close">✕</button>
        </div>
        <div class="site"></div>
        <label>Username</label>
        <input class="u-inp" type="text" autocomplete="off" />
        <label>Password</label>
        <div class="pw-wrap">
          <input class="p-inp" type="password" autocomplete="off" />
          <button class="eye" type="button" title="Show password">👁</button>
        </div>
        <div class="actions">
          ${isUpdate ? "" : '<button class="btn btn-sec btn-never" type="button">Never</button>'}
          <button class="btn btn-sec btn-later" type="button">Not now</button>
          <button class="btn btn-pri btn-save" type="button">${primaryLabel}</button>
        </div>
      </div>
    `;

    promptShadow.querySelector(".site").textContent = promptData.origin + " • Encrypted with Windows DPAPI";
    const uInp = promptShadow.querySelector(".u-inp");
    const pInp = promptShadow.querySelector(".p-inp");
    uInp.value = promptData.username || "";
    pInp.value = promptData.password || "";

    promptShadow.querySelector(".eye").addEventListener("click", () => {
      pInp.type = pInp.type === "password" ? "text" : "password";
    });

    const dismiss = () => {
      hidePromptBubble();
      sendMsg({ type: "dismissPendingPrompt" });
    };
    promptShadow.querySelector(".close").addEventListener("click", dismiss);
    promptShadow.querySelector(".btn-later").addEventListener("click", dismiss);

    const neverBtn = promptShadow.querySelector(".btn-never");
    if (neverBtn) {
      neverBtn.addEventListener("click", async () => {
        await sendMsg({ type: "addNeverSave", url: promptData.url, origin: promptData.origin });
        isNeverSave = true;
        hidePromptBubble();
      });
    }

    promptShadow.querySelector(".btn-save").addEventListener("click", async () => {
      const saveBtn = promptShadow.querySelector(".btn-save");
      saveBtn.disabled = true;
      saveBtn.textContent = "Saving…";
      const res = await sendMsg({
        type: "saveCredential",
        url: promptData.url,
        origin: promptData.origin,
        name: promptData.name,
        username: uInp.value.trim(),
        password: pInp.value
      });
      if (res && res.ok) {
        hidePromptBubble();
        refreshMatches(true);
      } else {
        saveBtn.disabled = false;
        saveBtn.textContent = "Error — retry";
      }
    });

    (document.documentElement || document.body).appendChild(promptHost);
  }

  // =========================================================================
  // Credential Capture (Form Submit, Enter, Login Button Click, SPA Unload)
  // =========================================================================
  async function reportCandidate(username, password) {
    if (!password) return;
    const sig = `${location.origin}|${username}|${password}`;
    if (sig === lastSubmittedSig && Date.now() - lastSubmittedAt < 2500) return;
    lastSubmittedSig = sig;
    lastSubmittedAt = Date.now();
    lastTypedCred = null;

    const res = await sendMsg({
      type: "credentialSubmitted",
      url: location.href,
      name: document.title || location.hostname,
      username: (username || "").trim(),
      password
    });
    if (res && res.ok && res.prompt) {
      showPromptBubble(res.prompt);
    }
  }

  function extractFromScope(anchor) {
    const ctx = getLoginFieldsAround(anchor);
    if (!ctx.pw || !ctx.pw.value) return null;
    return {
      username: ctx.user ? ctx.user.value.trim() : "",
      password: ctx.pw.value
    };
  }

  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!form || form.tagName !== "FORM") return;
    const pw = Array.from(form.querySelectorAll('input[type="password"]')).find((el) => el.value);
    if (pw) {
      const pair = extractFromScope(pw);
      if (pair) reportCandidate(pair.username, pair.password);
    } else {
      const u = Array.from(form.querySelectorAll("input")).find((el) => isStrongUsernameField(el) && el.value.trim());
      if (u) sendMsg({ type: "rememberUsername", url: location.href, username: u.value.trim() });
    }
  }, true);

  document.addEventListener("input", (e) => {
    const el = e.target;
    if (!el || el.tagName !== "INPUT") return;
    if (isPasswordInput(el) && el.value) {
      const ctx = getLoginFieldsAround(el);
      lastTypedCred = {
        username: ctx.user ? ctx.user.value.trim() : "",
        password: el.value,
        url: location.href,
        ts: Date.now()
      };
    } else if (isStrongUsernameField(el) && el.value.trim()) {
      sendMsg({ type: "rememberUsername", url: location.href, username: el.value.trim() });
      if (lastTypedCred) lastTypedCred.username = el.value.trim();
    }
  }, true);

  document.addEventListener("keydown", (e) => {
    if (dropdownShadow && dropdownItems.length > 0 && dropdownShadow.querySelector(".box").style.display === "block") {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        dropdownIndex = (dropdownIndex + 1) % dropdownItems.length;
        highlightDropdownRow();
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        dropdownIndex = (dropdownIndex - 1 + dropdownItems.length) % dropdownItems.length;
        highlightDropdownRow();
        return;
      }
      if (e.key === "Enter" && dropdownIndex >= 0) {
        e.preventDefault();
        applyDropdownItem(dropdownItems[dropdownIndex], activeInput);
        return;
      }
      if (e.key === "Escape") {
        hideDropdown();
        return;
      }
    }

    if (e.key === "Enter" && e.target && e.target.tagName === "INPUT") {
      if (isPasswordInput(e.target) && e.target.value) {
        const pair = extractFromScope(e.target);
        if (pair) setTimeout(() => reportCandidate(pair.username, pair.password), 60);
      } else if (isStrongUsernameField(e.target) && e.target.value.trim()) {
        sendMsg({ type: "rememberUsername", url: location.href, username: e.target.value.trim() });
      }
    }
  }, true);

  document.addEventListener("click", (e) => {
    const btn = e.target && e.target.closest ? e.target.closest('button, input[type="submit"], [role="button"]') : null;
    if (btn && lastTypedCred && Date.now() - lastTypedCred.ts < 120000) {
      const txt = (btn.textContent || btn.value || "").toLowerCase();
      if (btn.type === "submit" || /(log\s*in|sign\s*in|sign\s*up|continue|next|submit|create|save|register)/.test(txt)) {
        const snap = { ...lastTypedCred };
        setTimeout(() => reportCandidate(snap.username, snap.password), 150);
      }
    }
  }, true);

  window.addEventListener("pagehide", () => {
    if (lastTypedCred && lastTypedCred.password && Date.now() - lastTypedCred.ts < 120000) {
      reportCandidate(lastTypedCred.username, lastTypedCred.password);
    }
  });

  // Focus & dropdown lifecycle
  document.addEventListener("focusin", async (e) => {
    const el = e.target;
    if (!el || el.tagName !== "INPUT") return;
    if (!isPasswordInput(el) && !isStrongUsernameField(el)) {
      // Also allow generic username field if paired with a visible password input
      const ctx = getLoginFieldsAround(el);
      if (!ctx.pw || ctx.user !== el) return;
    }
    await refreshMatches();
    showDropdown(el);
  }, true);

  document.addEventListener("mousedown", (e) => {
    if (e.target === activeInput) return;
    if (dropdownHost && e.target === dropdownHost) return;
    hideDropdown();
  }, true);

  window.addEventListener("scroll", () => {
    if (activeInput && dropdownShadow && dropdownShadow.querySelector(".box").style.display === "block") {
      positionDropdown(activeInput);
    }
  }, true);

  window.addEventListener("resize", () => {
    if (activeInput && dropdownShadow && dropdownShadow.querySelector(".box").style.display === "block") {
      positionDropdown(activeInput);
    }
  });

  // Listen for popup "Fill" commands
  api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === "fillFromPopup" && msg.credential) {
      fillCredential(msg.credential, activeInput || findAnyLoginForm()?.pw);
      sendResponse({ ok: true });
      return true;
    }
    return false;
  });

  // Initial page boot: check pending save prompt (post-redirect) + auto-fill if single exact match
  async function boot() {
    if (!location.href.startsWith("http://") && !location.href.startsWith("https://")) return;

    if (window.top === window) {
      const pRes = await sendMsg({ type: "getPendingPrompt" });
      if (pRes && pRes.ok && pRes.prompt) {
        showPromptBubble(pRes.prompt);
      }
      await refreshMatches(true);
      tryAutoFillSingle();
    }

    // Watch for SPA-mounted login forms
    let timer = null;
    const obs = new MutationObserver(() => {
      if (timer) return;
      timer = setTimeout(async () => {
      timer = null;
      if (window.top === window && location.href !== lastFetchUrl) {
        await refreshMatches(true);
      }
      tryAutoFillSingle();
      }, 350);
    });
    if (document.body) {
      obs.observe(document.body, { childList: true, subtree: true });
    }
  }

  boot();
})();
