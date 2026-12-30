(() => {
  "use strict";
  const api = typeof browser !== "undefined" ? browser : chrome;

  let credentials = [];
  let neverSave = [];
  let activeView = "passwords";
  let activeFilter = "all"; // all | web | lan | reused
  let activeSort = "az"; // az | used | newest
  let selectedGroupKey = null;
  let visibleGroups = [];
  let passwordFreq = new Map();
  const revealedIds = new Set();
  const confirmDeleteIds = new Set();

  const AVATAR_COLORS = [
    "#2563eb", "#7c3aed", "#0891b2", "#059669",
    "#d97706", "#db2777", "#4f46e5", "#0d9488",
    "#dc2626", "#ea580c", "#65a30d", "#0284c7"
  ];

  function sendMsg(msg) {
    return new Promise((resolve) => {
      try {
        const p = api.runtime.sendMessage(msg);
        if (p && typeof p.then === "function") {
          p.then((r) => resolve(r || { ok: false })).catch((e) => resolve({ ok: false, error: String(e) }));
          return;
        }
        api.runtime.sendMessage(msg, (r) => resolve(r || { ok: false }));
      } catch (e) {
        resolve({ ok: false, error: String(e) });
      }
    });
  }

  function showToast(text) {
    const el = document.getElementById("toast");
    el.textContent = text;
    el.classList.add("show");
    clearTimeout(showToast._tm);
    showToast._tm = setTimeout(() => el.classList.remove("show"), 2000);
  }

  function showMsg(id, text, isErr = false) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!text) {
      el.className = "msg";
      el.textContent = "";
      return;
    }
    el.textContent = text;
    el.className = "msg " + (isErr ? "err" : "ok");
  }

  async function copyText(str, label) {
    try {
      await navigator.clipboard.writeText(str);
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = str;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    if (label) showToast(label + " copied to clipboard");
  }

  function generateStrong(len = 20) {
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
    for (let i = chars.length; i < len; i++) chars.push(all[rand(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = rand(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join("");
  }

  function isLocalHost(host) {
    if (!host) return false;
    const h = host.toLowerCase().trim();
    if (h === "localhost" || h.endsWith(".local") || h.endsWith(".lan") || h.endsWith(".home") || h.endsWith(".internal")) {
      return true;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
    if (h.startsWith("[") || h.includes(":")) return true;
    return false;
  }

  function parseOriginParts(c) {
    const raw = c.origin || c.url || "";
    try {
      const u = new URL(raw.includes("://") ? raw : "https://" + raw);
      const proto = u.protocol.replace(":", "").toLowerCase();
      const host = u.hostname.toLowerCase();
      const port = u.port || "";
      const hostPort = port ? `${host}:${port}` : host;
      const cleanHost = host.startsWith("www.") ? host.slice(4) : host;
      const cleanHostPort = port ? `${cleanHost}:${port}` : cleanHost;
      return { proto, host, port, hostPort, cleanHost, cleanHostPort, origin: u.origin };
    } catch (_) {
      const fallback = (c.host || raw || "unknown").replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
      return { proto: "https", host: fallback.toLowerCase(), port: "", hostPort: fallback, cleanHost: fallback, cleanHostPort: fallback, origin: raw };
    }
  }

  function getSiteDisplayName(c, parts) {
    const rawName = (c.name || "").trim();
    if (!rawName) return parts.cleanHostPort;
    // If Chrome exported the raw URL/origin as the name, strip scheme & www
    const stripped = rawName
      .replace(/^https?:\/\//i, "")
      .replace(/^www\./i, "")
      .replace(/\/+$/, "");
    if (!stripped) return parts.cleanHostPort;
    return stripped;
  }

  function getGroupKey(c) {
    const parts = parseOriginParts(c);
    return parts.cleanHostPort.toLowerCase();
  }

  function hashString(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }

  function avatarColorFor(key) {
    return AVATAR_COLORS[hashString(key || "x") % AVATAR_COLORS.length];
  }

  function makeAvatar(label, isLan, sizeLg = false) {
    const el = document.createElement("div");
    el.className = sizeLg ? "avatar lg" : "avatar";
    el.style.background = avatarColorFor(label);
    if (isLan) {
      el.appendChild(makeSvgIcon("server", sizeLg ? 20 : 15));
      return el;
    }
    const clean = (label || "?").replace(/^www\./i, "");
    const parts = clean.split(/[.\-_\s]+/).filter(Boolean);
    let initials = "";
    if (parts.length >= 2 && parts[0].length > 0 && parts[1].length > 0 && !/^(com|net|org|co|io|uk|gov|edu|app|dev)$/i.test(parts[1])) {
      initials = (parts[0][0] + parts[1][0]).toUpperCase();
    } else {
      initials = clean.slice(0, 2).toUpperCase();
    }
    el.textContent = initials || "?";
    return el;
  }

  function makeSvgIcon(name, size = 15) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");

    const add = (tag, attrs) => {
      const n = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
      svg.appendChild(n);
    };

    if (name === "copy") {
      add("rect", { x: "9", y: "9", width: "13", height: "13", rx: "2", ry: "2" });
      add("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" });
    } else if (name === "eye") {
      add("path", { d: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" });
      add("circle", { cx: "12", cy: "12", r: "3" });
    } else if (name === "eye-off") {
      add("path", { d: "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" });
      add("path", { d: "M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" });
      add("line", { x1: "1", y1: "1", x2: "23", y2: "23" });
    } else if (name === "edit") {
      add("path", { d: "M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" });
      add("path", { d: "M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" });
    } else if (name === "trash") {
      add("polyline", { points: "3 6 5 6 21 6" });
      add("path", { d: "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" });
    } else if (name === "external") {
      add("path", { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" });
      add("polyline", { points: "15 3 21 3 21 9" });
      add("line", { x1: "10", y1: "14", x2: "21", y2: "3" });
    } else if (name === "server") {
      add("rect", { x: "3", y: "4", width: "18", height: "6", rx: "1.5" });
      add("rect", { x: "3", y: "14", width: "18", height: "6", rx: "1.5" });
      add("line", { x1: "7", y1: "7", x2: "7.01", y2: "7" });
      add("line", { x1: "7", y1: "17", x2: "7.01", y2: "17" });
    } else if (name === "key") {
      add("circle", { cx: "7.5", cy: "15.5", r: "5.5" });
      add("path", { d: "m21 2-9.6 9.6" });
      add("path", { d: "m15.5 7.5 3 3L22 7l-3-3" });
    } else if (name === "plus") {
      add("line", { x1: "12", y1: "5", x2: "12", y2: "19" });
      add("line", { x1: "5", y1: "12", x2: "19", y2: "12" });
    }
    return svg;
  }

  function assessPassword(pw) {
    if (!pw) return { score: 0, label: "Empty", cls: "err", color: "#dc2626", pct: 0 };
    let pts = 0;
    if (pw.length >= 8) pts += 1;
    if (pw.length >= 12) pts += 1;
    if (pw.length >= 16) pts += 1;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) pts += 1;
    if (/\d/.test(pw)) pts += 1;
    if (/[^a-zA-Z0-9]/.test(pw)) pts += 1;

    if (pw.length < 8 || pts <= 2) return { score: 1, label: "Weak", cls: "err", color: "#ef4444", pct: 25 };
    if (pw.length < 10 || pts === 3) return { score: 2, label: "Fair", cls: "warn", color: "#f59e0b", pct: 50 };
    if (pts <= 4) return { score: 3, label: "Good", cls: "ok", color: "#22c55e", pct: 75 };
    return { score: 4, label: "Strong", cls: "ok", color: "#16a34a", pct: 100 };
  }

  function formatDate(ms) {
    if (!ms || ms <= 0) return "";
    try {
      const d = new Date(ms);
      return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
    } catch (_) {
      return "";
    }
  }

  function recomputeStats() {
    passwordFreq = new Map();
    let webCount = 0;
    let lanCount = 0;
    let weakCount = 0;
    const uniqueSites = new Set();

    for (const c of credentials) {
      const pw = c.password || "";
      if (pw) passwordFreq.set(pw, (passwordFreq.get(pw) || 0) + 1);
      const parts = parseOriginParts(c);
      uniqueSites.add(parts.cleanHostPort.toLowerCase());
      if (isLocalHost(parts.host)) lanCount++; else webCount++;
      if (pw.length > 0 && pw.length < 10) weakCount++;
    }

    let reusedCount = 0;
    for (const c of credentials) {
      if (c.password && (passwordFreq.get(c.password) || 0) > 1) reusedCount++;
    }

    document.getElementById("badgeAll").textContent = String(credentials.length);
    document.getElementById("badgeWeb").textContent = String(webCount);
    document.getElementById("badgeLan").textContent = String(lanCount);
    const bReused = document.getElementById("badgeReused");
    bReused.textContent = String(reusedCount);
    bReused.className = reusedCount > 0 ? "nav-badge warn" : "nav-badge";
    document.getElementById("badgeNever").textContent = String(neverSave.length);

    document.getElementById("statTotal").textContent = String(credentials.length);
    document.getElementById("statSites").textContent = String(uniqueSites.size);
    document.getElementById("statReused").textContent = String(reusedCount);
    document.getElementById("statWeak").textContent = String(weakCount);
  }

  function buildGroups() {
    const q = (document.getElementById("search").value || "").trim().toLowerCase();
    const map = new Map();

    for (const c of credentials) {
      const parts = parseOriginParts(c);
      const isLan = isLocalHost(parts.host);
      const isReused = !!(c.password && (passwordFreq.get(c.password) || 0) > 1);

      if (activeFilter === "web" && isLan) continue;
      if (activeFilter === "lan" && !isLan) continue;
      if (activeFilter === "reused" && !isReused) continue;

      if (q) {
        const hay = `${c.name || ""} ${c.host || ""} ${c.origin || ""} ${c.url || ""} ${c.username || ""} ${c.note || ""}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }

      const key = getGroupKey(c);
      if (!map.has(key)) {
        map.set(key, {
          key,
          title: getSiteDisplayName(c, parts),
          host: parts.host,
          cleanHostPort: parts.cleanHostPort,
          origin: parts.origin,
          proto: parts.proto,
          isLan,
          items: [],
          hasReuse: false,
          maxUsed: 0,
          maxCreated: 0
        });
      }
      const g = map.get(key);
      g.items.push(c);
      if (isReused) g.hasReuse = true;
      if ((c.lastUsedAt || 0) > g.maxUsed) g.maxUsed = c.lastUsedAt || 0;
      if ((c.createdAt || 0) > g.maxCreated) g.maxCreated = c.createdAt || 0;
      // Prefer a non-URL friendly name if one exists among grouped items
      const candName = getSiteDisplayName(c, parts);
      if (candName && candName !== parts.cleanHostPort && g.title === parts.cleanHostPort) {
        g.title = candName;
      }
      // Prefer https origin as group header link if any item is https
      if (parts.proto === "https" && g.proto !== "https") {
        g.proto = "https";
        g.origin = parts.origin;
      }
    }

    const groups = Array.from(map.values());
    if (activeSort === "used") {
      groups.sort((a, b) => (b.maxUsed - a.maxUsed) || a.title.localeCompare(b.title, undefined, { numeric: true, sensitivity: "base" }));
    } else if (activeSort === "newest") {
      groups.sort((a, b) => (b.maxCreated - a.maxCreated) || a.title.localeCompare(b.title, undefined, { numeric: true, sensitivity: "base" }));
    } else {
      // A-Z: put websites first in "all" view if desired, or pure natural A-Z
      groups.sort((a, b) => {
        if (activeFilter === "all" && a.isLan !== b.isLan) return a.isLan ? 1 : -1;
        return a.title.localeCompare(b.title, undefined, { numeric: true, sensitivity: "base" });
      });
    }
    return groups;
  }

  function renderSiteList() {
    visibleGroups = buildGroups();
    const listEl = document.getElementById("siteList");
    listEl.textContent = "";

    const totalItems = visibleGroups.reduce((acc, g) => acc + g.items.length, 0);
    document.getElementById("listCount").textContent =
      totalItems === visibleGroups.length
        ? `${totalItems} ${totalItems === 1 ? "login" : "logins"}`
        : `${totalItems} logins · ${visibleGroups.length} sites`;

    if (visibleGroups.length === 0) {
      selectedGroupKey = null;
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.style.padding = "40px 16px";
      const t = document.createElement("div");
      t.className = "empty-title";
      t.textContent = credentials.length === 0 ? "Vault is empty" : "No matching logins";
      const d = document.createElement("div");
      d.className = "empty-desc";
      d.textContent = credentials.length === 0
        ? "Import your Chrome passwords or add a new login to get started."
        : "Try another search term or switch categories on the left.";
      empty.append(t, d);
      listEl.appendChild(empty);
      renderDetailPane();
      return;
    }

    if (!selectedGroupKey || !visibleGroups.some((g) => g.key === selectedGroupKey)) {
      selectedGroupKey = visibleGroups[0].key;
    }

    const frag = document.createDocumentFragment();
    for (const g of visibleGroups) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "site-row" + (g.key === selectedGroupKey ? " active" : "");
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", g.key === selectedGroupKey ? "true" : "false");
      btn.dataset.key = g.key;

      const av = makeAvatar(g.title, g.isLan, false);
      const body = document.createElement("div");
      body.className = "site-row-body";

      const top = document.createElement("div");
      top.className = "site-row-top";

      const title = document.createElement("span");
      title.className = "site-row-title";
      title.textContent = g.title;
      top.appendChild(title);

      if (g.hasReuse && activeFilter === "reused") {
        const dot = document.createElement("span");
        dot.className = "warn-dot";
        dot.title = "Contains a reused password";
        top.appendChild(dot);
      }

      if (g.items.length > 1) {
        const chip = document.createElement("span");
        chip.className = "count-chip";
        chip.textContent = String(g.items.length);
        top.appendChild(chip);
      }

      const sub = document.createElement("div");
      if (g.items.length > 1) {
        const users = g.items.map((x) => x.username).filter(Boolean);
        sub.className = "site-row-sub";
        sub.textContent = users.length > 0 ? users.join(", ") : `${g.items.length} accounts`;
      } else {
        const u = (g.items[0].username || "").trim();
        sub.className = u ? "site-row-sub" : "site-row-sub empty-user";
        sub.textContent = u || "No username";
      }

      body.append(top, sub);
      btn.append(av, body);

      btn.addEventListener("click", () => {
        selectedGroupKey = g.key;
        confirmDeleteIds.clear();
        updateActiveListRow();
        renderDetailPane();
      });

      frag.appendChild(btn);
    }

    listEl.appendChild(frag);
    renderDetailPane();
  }

  function updateActiveListRow() {
    document.querySelectorAll("#siteList .site-row").forEach((el) => {
      const isAct = el.dataset.key === selectedGroupKey;
      el.classList.toggle("active", isAct);
      el.setAttribute("aria-selected", isAct ? "true" : "false");
    });
  }

  function renderDetailPane() {
    const pane = document.getElementById("detailPane");
    pane.textContent = "";

    const group = visibleGroups.find((g) => g.key === selectedGroupKey);
    if (!group) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const iconWrap = document.createElement("div");
      iconWrap.className = "empty-icon";
      iconWrap.appendChild(makeSvgIcon("key", 22));
      const t = document.createElement("div");
      t.className = "empty-title";
      t.textContent = credentials.length === 0 ? "Welcome to Ladybird Pass" : "Select a site";
      const d = document.createElement("div");
      d.className = "empty-desc";
      d.textContent = credentials.length === 0
        ? "Your Windows DPAPI vault is ready. Add a password or import from Chrome."
        : "Pick any site from the list to view, copy, or edit its credentials.";
      empty.append(iconWrap, t, d);
      if (credentials.length === 0) {
        const b = document.createElement("button");
        b.className = "btn pri";
        b.type = "button";
        b.textContent = "Import from Chrome";
        b.addEventListener("click", () => switchView("import"));
        empty.appendChild(b);
      }
      pane.appendChild(empty);
      return;
    }

    const inner = document.createElement("div");
    inner.className = "detail-inner";

    // Header
    const hdr = document.createElement("div");
    hdr.className = "detail-header";

    const titleWrap = document.createElement("div");
    titleWrap.className = "detail-title-wrap";
    titleWrap.appendChild(makeAvatar(group.title, group.isLan, true));

    const titleText = document.createElement("div");
    titleText.className = "detail-title-text";
    const h1 = document.createElement("h1");
    h1.className = "detail-title";
    h1.textContent = group.title;

    const originRow = document.createElement("div");
    originRow.className = "detail-origin-row";

    const proto = document.createElement("span");
    proto.className = "proto-badge " + (group.proto === "https" ? "https" : "http");
    proto.textContent = group.proto.toUpperCase();
    originRow.appendChild(proto);

    const originLinkable = /^https?:\/\//i.test(group.origin || "");
    const link = document.createElement(originLinkable ? "a" : "span");
    link.className = "origin-link";
    if (originLinkable) {
      link.href = group.origin;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
    }
    link.textContent = group.origin;
    link.appendChild(makeSvgIcon("external", 12));
    originRow.appendChild(link);

    titleText.append(h1, originRow);
    titleWrap.appendChild(titleText);

    const addSiteBtn = document.createElement("button");
    addSiteBtn.type = "button";
    addSiteBtn.className = "btn subtle sm";
    addSiteBtn.append(makeSvgIcon("plus", 14), document.createTextNode("Add login"));
    addSiteBtn.addEventListener("click", () => openModal(null, group.origin, group.title));

    hdr.append(titleWrap, addSiteBtn);
    inner.appendChild(hdr);

    // One crisp card per credential in this site group
    group.items.forEach((c, idx) => {
      const card = document.createElement("div");
      card.className = "cred-card";

      const isRev = revealedIds.has(c.id);
      const pw = c.password || "";
      const reuseTotal = pw ? (passwordFreq.get(pw) || 0) : 0;
      const strength = assessPassword(pw);

      // Card header
      const ch = document.createElement("div");
      ch.className = "cred-card-header";
      const clbl = document.createElement("span");
      clbl.className = "cred-card-label";
      clbl.textContent = group.items.length > 1 ? `Account ${idx + 1} of ${group.items.length}` : "Login Credentials";

      const badges = document.createElement("div");
      badges.className = "health-badges";

      const sTag = document.createElement("span");
      sTag.className = "pill-tag " + strength.cls;
      sTag.textContent = strength.label;
      badges.appendChild(sTag);

      if (reuseTotal > 1) {
        const rTag = document.createElement("span");
        rTag.className = "pill-tag warn";
        rTag.textContent = `Reused on ${reuseTotal} logins`;
        badges.appendChild(rTag);
      }

      ch.append(clbl, badges);
      card.appendChild(ch);

      // Field rows
      const rows = document.createElement("div");
      rows.className = "field-rows";

      // Username row
      const uRow = document.createElement("div");
      uRow.className = "field-row";
      const uMain = document.createElement("div");
      uMain.className = "field-main";
      const uKey = document.createElement("div");
      uKey.className = "field-key";
      uKey.textContent = "Username";
      const uVal = document.createElement("div");
      uVal.className = c.username ? "field-val" : "field-val muted-val";
      uVal.textContent = c.username || "No username saved";
      uMain.append(uKey, uVal);

      const uAct = document.createElement("div");
      uAct.className = "field-actions";
      if (c.username) {
        const uCopy = document.createElement("button");
        uCopy.type = "button";
        uCopy.className = "btn subtle sm";
        uCopy.append(makeSvgIcon("copy", 13), document.createTextNode("Copy"));
        uCopy.addEventListener("click", () => copyText(c.username, "Username"));
        uAct.appendChild(uCopy);
      }
      uRow.append(uMain, uAct);
      rows.appendChild(uRow);

      // Password row
      const pRow = document.createElement("div");
      pRow.className = "field-row";
      const pMain = document.createElement("div");
      pMain.className = "field-main";
      const pKey = document.createElement("div");
      pKey.className = "field-key";
      pKey.textContent = "Password";
      const pVal = document.createElement("div");
      pVal.className = "field-val mono";
      pVal.textContent = isRev ? pw : "•".repeat(Math.min(Math.max(pw.length || 12, 10), 18));
      pMain.append(pKey, pVal);

      const pAct = document.createElement("div");
      pAct.className = "field-actions";

      const btnEye = document.createElement("button");
      btnEye.type = "button";
      btnEye.className = "icon-btn";
      btnEye.title = isRev ? "Hide password" : "Reveal password";
      btnEye.appendChild(makeSvgIcon(isRev ? "eye-off" : "eye", 15));
      btnEye.addEventListener("click", () => {
        if (revealedIds.has(c.id)) revealedIds.delete(c.id);
        else revealedIds.add(c.id);
        renderDetailPane();
      });

      const btnCopyPw = document.createElement("button");
      btnCopyPw.type = "button";
      btnCopyPw.className = "btn pri sm";
      btnCopyPw.append(makeSvgIcon("copy", 13), document.createTextNode("Copy password"));
      btnCopyPw.addEventListener("click", () => copyText(pw, "Password"));

      pAct.append(btnEye, btnCopyPw);
      pRow.append(pMain, pAct);
      rows.appendChild(pRow);

      // URL row (only show if full URL adds path beyond origin or differs from group header)
      const fullUrl = c.url || c.origin || "";
      if (fullUrl && fullUrl !== group.origin && fullUrl !== group.origin + "/") {
        const urlRow = document.createElement("div");
        urlRow.className = "field-row";
        const urlMain = document.createElement("div");
        urlMain.className = "field-main";
        const urlKey = document.createElement("div");
        urlKey.className = "field-key";
        urlKey.textContent = "Login URL";
        const urlVal = document.createElement("div");
        urlVal.className = "field-val url-val";
        urlVal.textContent = fullUrl;
        urlMain.append(urlKey, urlVal);
        urlRow.appendChild(urlMain);
        rows.appendChild(urlRow);
      }

      // Note row (only if non-empty)
      if (c.note && c.note.trim()) {
        const nRow = document.createElement("div");
        nRow.className = "field-row";
        const nMain = document.createElement("div");
        nMain.className = "field-main";
        const nKey = document.createElement("div");
        nKey.className = "field-key";
        nKey.textContent = "Note";
        const nVal = document.createElement("div");
        nVal.className = "field-val";
        nVal.style.whiteSpace = "pre-wrap";
        nVal.textContent = c.note;
        nMain.append(nKey, nVal);
        nRow.appendChild(nMain);
        rows.appendChild(nRow);
      }

      card.appendChild(rows);

      // Card footer (metadata + edit/delete)
      const cf = document.createElement("div");
      cf.className = "cred-card-footer";

      const meta = document.createElement("div");
      meta.className = "cred-meta";
      const metaParts = [];
      if (c.updatedAt) metaParts.push("Updated " + formatDate(c.updatedAt));
      else if (c.createdAt) metaParts.push("Added " + formatDate(c.createdAt));
      if (c.lastUsedAt) metaParts.push("Last used " + formatDate(c.lastUsedAt));
      if (c.useCount > 0) metaParts.push(`Used ${c.useCount}×`);
      meta.textContent = metaParts.join("  •  ") || "Stored in Windows DPAPI vault";

      const fAct = document.createElement("div");
      fAct.className = "cred-footer-actions";

      if (confirmDeleteIds.has(c.id)) {
        const ask = document.createElement("span");
        ask.style.fontSize = "12px";
        ask.style.color = "var(--err)";
        ask.style.fontWeight = "600";
        ask.textContent = "Delete this login?";

        const btnConfirm = document.createElement("button");
        btnConfirm.type = "button";
        btnConfirm.className = "btn danger-solid sm";
        btnConfirm.textContent = "Delete";
        btnConfirm.addEventListener("click", async () => {
          const r = await sendMsg({ type: "deleteCredential", id: c.id });
          if (r && r.ok) {
            confirmDeleteIds.delete(c.id);
            revealedIds.delete(c.id);
            showToast("Login deleted");
            await loadAll();
          } else {
            showToast("Delete failed");
          }
        });

        const btnCancel = document.createElement("button");
        btnCancel.type = "button";
        btnCancel.className = "btn sm";
        btnCancel.textContent = "Cancel";
        btnCancel.addEventListener("click", () => {
          confirmDeleteIds.delete(c.id);
          renderDetailPane();
        });

        fAct.append(ask, btnConfirm, btnCancel);
      } else {
        const btnEdit = document.createElement("button");
        btnEdit.type = "button";
        btnEdit.className = "btn subtle sm";
        btnEdit.append(makeSvgIcon("edit", 13), document.createTextNode("Edit"));
        btnEdit.addEventListener("click", () => openModal(c));

        const btnDel = document.createElement("button");
        btnDel.type = "button";
        btnDel.className = "btn danger sm";
        btnDel.append(makeSvgIcon("trash", 13), document.createTextNode("Delete"));
        btnDel.addEventListener("click", () => {
          confirmDeleteIds.add(c.id);
          renderDetailPane();
        });

        fAct.append(btnEdit, btnDel);
      }

      cf.append(meta, fAct);
      card.appendChild(cf);
      inner.appendChild(card);
    });

    pane.appendChild(inner);
  }

  function renderNeverSave() {
    const q = (document.getElementById("neverSearch").value || "").trim().toLowerCase();
    const container = document.getElementById("neverList");
    container.textContent = "";

    const filtered = neverSave.filter((o) => !q || o.toLowerCase().includes(q));
    if (filtered.length === 0) {
      const d = document.createElement("div");
      d.className = "empty-state";
      d.style.padding = "28px 16px";
      d.textContent = neverSave.length === 0 ? "No never-saved sites." : "No matching origins.";
      container.appendChild(d);
      return;
    }

    const frag = document.createDocumentFragment();
    for (const origin of filtered) {
      const row = document.createElement("div");
      row.className = "never-row";

      const left = document.createElement("div");
      left.className = "never-origin";
      const clean = origin.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
      left.appendChild(makeAvatar(clean, isLocalHost(clean.split(":")[0]), false));
      const txt = document.createElement("span");
      txt.className = "never-text";
      txt.textContent = origin;
      left.appendChild(txt);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn danger sm";
      btn.textContent = "Remove";
      btn.addEventListener("click", async () => {
        await sendMsg({ type: "removeNeverSave", origin });
        showToast("Removed from never-saved list");
        await loadAll();
      });

      row.append(left, btn);
      frag.appendChild(row);
    }
    container.appendChild(frag);
  }

  function switchView(viewName, filterName) {
    activeView = viewName;
    if (filterName) activeFilter = filterName;

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const match = btn.dataset.view === activeView &&
        (activeView !== "passwords" || btn.dataset.filter === activeFilter);
      btn.classList.toggle("active", match);
    });

    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === "view-" + activeView);
    });

    if (activeView === "passwords") {
      renderSiteList();
    } else if (activeView === "never") {
      renderNeverSave();
    }
  }

  function updateModalStrength() {
    const pw = document.getElementById("fPass").value || "";
    const fill = document.getElementById("strengthFill");
    const lbl = document.getElementById("strengthLabel");
    if (!pw) {
      fill.style.width = "0%";
      lbl.textContent = "";
      return;
    }
    const s = assessPassword(pw);
    fill.style.width = s.pct + "%";
    fill.style.background = s.color;
    lbl.textContent = `Strength: ${s.label} (${pw.length} characters)`;
  }

  function openModal(cred = null, prefillUrl = "", prefillName = "") {
    showMsg("modalMsg", "");
    document.getElementById("modalTitle").textContent = cred ? "Edit Password" : "Add Password";
    document.getElementById("editId").value = cred ? cred.id : "";
    document.getElementById("fUrl").value = cred ? (cred.url || cred.origin || "") : prefillUrl;
    document.getElementById("fName").value = cred ? (cred.name || "") : prefillName;
    document.getElementById("fUser").value = cred ? (cred.username || "") : "";
    document.getElementById("fPass").value = cred ? (cred.password || "") : "";
    document.getElementById("fPass").type = "password";
    document.getElementById("fNote").value = cred ? (cred.note || "") : "";
    updateModalStrength();

    const bd = document.getElementById("modalBackdrop");
    bd.classList.add("open");
    setTimeout(() => {
      if (cred) document.getElementById("fUser").focus();
      else if (prefillUrl) document.getElementById("fUser").focus();
      else document.getElementById("fUrl").focus();
    }, 20);
  }

  function closeModal() {
    document.getElementById("modalBackdrop").classList.remove("open");
  }

  async function loadAll() {
    const ping = await sendMsg({ type: "ping" });
    const sRow = document.getElementById("statusRow");
    const sTitle = document.getElementById("statusTitle");
    const sMeta = document.getElementById("statusMeta");

    if (ping && ping.ok) {
      sRow.className = "status-row";
      sTitle.textContent = `DPAPI Connected`;
      sMeta.textContent = `${ping.count} passwords · AES-256-CBC`;
      document.getElementById("encInfo").textContent =
        `Encryption: ${ping.encryption} (host v${ping.version})`;
    } else {
      sRow.className = "status-row err";
      sTitle.textContent = "Native host offline";
      sMeta.textContent = (ping && ping.error) || "Check native messaging host";
      document.getElementById("encInfo").textContent = "Native host unreachable.";
      return;
    }

    const res = await sendMsg({ type: "listAll", query: "" });
    if (res && res.ok) {
      credentials = res.credentials || [];
      neverSave = res.neverSave || [];
      recomputeStats();
      renderSiteList();
      renderNeverSave();
    }

    const sRes = await sendMsg({ type: "getSettings" });
    if (sRes && sRes.ok && sRes.settings) {
      document.getElementById("optAutoFill").checked = !!sRes.settings.autoFillSingle;
    }
  }

  async function handleCsvFile(file) {
    if (!file) return;
    const text = await file.text();
    const res = await sendMsg({ type: "importCsv", csvText: text });
    if (res && res.ok) {
      showMsg(
        "importMsg",
        `Imported! Added: ${res.added}, Updated: ${res.updated}, Skipped: ${res.skipped}. Total in DPAPI vault: ${res.total}.`
      );
      showToast(`Imported ${res.added + res.updated} logins`);
      await loadAll();
    } else {
      showMsg("importMsg", "Import failed: " + ((res && res.error) || "unknown error"), true);
    }
  }

  function wireEvents() {
    // Sidebar nav
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchView(btn.dataset.view, btn.dataset.filter || null);
      });
    });

    // Search & clear
    const searchInput = document.getElementById("search");
    const btnClear = document.getElementById("btnClearSearch");
    const searchKbd = document.getElementById("searchKbd");
    const syncSearchAffordance = () => {
      const hasVal = searchInput.value.length > 0;
      btnClear.classList.toggle("visible", hasVal);
      if (searchKbd) searchKbd.classList.toggle("hidden", hasVal);
    };
    searchInput.addEventListener("input", () => {
      syncSearchAffordance();
      renderSiteList();
    });
    btnClear.addEventListener("click", () => {
      searchInput.value = "";
      syncSearchAffordance();
      searchInput.focus();
      renderSiteList();
    });

    // Sort
    document.getElementById("sortSelect").addEventListener("change", (e) => {
      activeSort = e.target.value;
      renderSiteList();
    });

    // Never-saved search
    document.getElementById("neverSearch").addEventListener("input", renderNeverSave);

    // Add modal controls
    document.getElementById("btnAddNew").addEventListener("click", () => openModal(null));
    document.getElementById("btnCloseModal").addEventListener("click", closeModal);
    document.getElementById("btnCancelForm").addEventListener("click", closeModal);
    document.getElementById("modalBackdrop").addEventListener("click", (e) => {
      if (e.target.id === "modalBackdrop") closeModal();
    });
    document.getElementById("fPass").addEventListener("input", updateModalStrength);
    document.getElementById("btnToggleModalPass").addEventListener("click", () => {
      const inp = document.getElementById("fPass");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    document.getElementById("btnGenForm").addEventListener("click", () => {
      const inp = document.getElementById("fPass");
      inp.value = generateStrong(20);
      inp.type = "text";
      updateModalStrength();
    });

    document.getElementById("btnSaveForm").addEventListener("click", async () => {
      const id = document.getElementById("editId").value;
      const url = document.getElementById("fUrl").value.trim();
      const password = document.getElementById("fPass").value;
      if (!url) {
        showMsg("modalMsg", "Please enter a site URL.", true);
        return;
      }
      if (!password) {
        showMsg("modalMsg", "Please enter or generate a password.", true);
        return;
      }
      const payload = {
        type: id ? "updateCredential" : "saveCredential",
        id,
        url,
        name: document.getElementById("fName").value.trim(),
        username: document.getElementById("fUser").value.trim(),
        password,
        note: document.getElementById("fNote").value.trim()
      };
      const res = await sendMsg(payload);
      if (res && res.ok) {
        closeModal();
        // Focus the newly added/updated site
        const parts = parseOriginParts({ url });
        selectedGroupKey = parts.cleanHostPort.toLowerCase();
        showToast(id ? "Password updated in DPAPI vault" : "Password saved to DPAPI vault");
        await loadAll();
      } else {
        showMsg("modalMsg", "Save failed: " + ((res && res.error) || "unknown error"), true);
      }
    });

    // Dropzone & CSV import/export
    const dz = document.getElementById("dropzone");
    const fi = document.getElementById("csvFile");
    dz.addEventListener("click", () => fi.click());
    fi.addEventListener("change", () => {
      handleCsvFile(fi.files[0]);
      fi.value = "";
    });
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("drag"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("drag");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) handleCsvFile(e.dataTransfer.files[0]);
    });

    document.getElementById("btnExport").addEventListener("click", async () => {
      const res = await sendMsg({ type: "exportCsv" });
      if (res && res.ok) {
        const blob = new Blob([res.csvText], { type: "text/csv;charset=utf-8" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "ladybird-passwords-backup.csv";
        a.click();
        URL.revokeObjectURL(a.href);
        showToast("CSV backup downloaded");
      }
    });

    // Settings toggle
    document.getElementById("optAutoFill").addEventListener("change", async (e) => {
      await sendMsg({ type: "saveSettings", settings: { autoFillSingle: e.target.checked } });
      showToast("Settings saved");
    });

    // Keyboard shortcuts
    document.addEventListener("keydown", (e) => {
      const modalOpen = document.getElementById("modalBackdrop").classList.contains("open");
      if (e.key === "Escape") {
        if (modalOpen) {
          closeModal();
          return;
        }
        if (document.activeElement === searchInput && searchInput.value) {
          searchInput.value = "";
          syncSearchAffordance();
          renderSiteList();
          return;
        }
      }
      if (modalOpen) return;

      const tag = (document.activeElement && document.activeElement.tagName) || "";
      const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";

      if (e.key === "/" && !typing && activeView === "passwords") {
        e.preventDefault();
        searchInput.focus();
        searchInput.select();
        return;
      }

      if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !typing && activeView === "passwords" && visibleGroups.length > 0) {
        e.preventDefault();
        const idx = visibleGroups.findIndex((g) => g.key === selectedGroupKey);
        const nextIdx = e.key === "ArrowDown"
          ? Math.min(visibleGroups.length - 1, idx + 1)
          : Math.max(0, idx - 1);
        if (nextIdx !== idx) {
          selectedGroupKey = visibleGroups[nextIdx].key;
          confirmDeleteIds.clear();
          updateActiveListRow();
          renderDetailPane();
          const activeRow = document.querySelector("#siteList .site-row.active");
          if (activeRow) activeRow.scrollIntoView({ block: "nearest" });
        }
      }
    });

    if (location.hash === "#import") switchView("import");
  }

  wireEvents();
  loadAll();
})();
