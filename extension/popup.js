(() => {
  "use strict";
  const api = typeof browser !== "undefined" ? browser : chrome;

  let activeTab = null;
  let siteMatches = [];
  let allCreds = [];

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

  function queryActiveTab() {
    return new Promise((resolve) => {
      try {
        const p = api.tabs.query({ active: true, currentWindow: true });
        if (p && typeof p.then === "function") {
          p.then((tabs) => resolve((tabs && tabs[0]) || null)).catch(() => resolve(null));
          return;
        }
        api.tabs.query({ active: true, currentWindow: true }, (tabs) => resolve((tabs && tabs[0]) || null));
      } catch (_) {
        resolve(null);
      }
    });
  }

  function showToast(text) {
    const t = document.getElementById("toast");
    t.textContent = text;
    t.style.display = "block";
    clearTimeout(showToast._tm);
    showToast._tm = setTimeout(() => { t.style.display = "none"; }, 1800);
  }

  async function copyText(str, label) {
    try {
      await navigator.clipboard.writeText(str);
      showToast(label + " copied");
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = str;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(label + " copied");
    }
  }

  function generateStrongPassword(len = 20) {
    const chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+";
    const arr = new Uint32Array(len);
    crypto.getRandomValues(arr);
    return Array.from(arr, (x) => chars[x % chars.length]).join("");
  }

  function renderList(items, canFill) {
    const list = document.getElementById("list");
    list.textContent = "";
    if (!items || items.length === 0) {
      const d = document.createElement("div");
      d.className = "empty";
      d.textContent = canFill ? "No saved logins for this site." : "No matching passwords.";
      list.appendChild(d);
      return;
    }

    for (const c of items.slice(0, 60)) {
      const row = document.createElement("div");
      row.className = "item";

      const info = document.createElement("div");
      info.className = "info";
      const nm = document.createElement("div");
      nm.className = "name";
      nm.textContent = c.name || c.host || c.origin;
      const us = document.createElement("div");
      us.className = "user";
      us.textContent = c.username || "(no username)";
      info.appendChild(nm);
      info.appendChild(us);

      const btns = document.createElement("div");
      btns.className = "btns";

      if (canFill && activeTab && activeTab.id != null) {
        const fillBtn = document.createElement("button");
        fillBtn.className = "mini pri";
        fillBtn.textContent = "Fill";
        const doFill = () => {
          try {
            api.tabs.sendMessage(activeTab.id, { type: "fillFromPopup", credential: c });
            window.close();
          } catch (_) {
            copyText(c.password, "Password");
          }
        };
        fillBtn.addEventListener("click", doFill);
        info.addEventListener("click", doFill);
        btns.appendChild(fillBtn);
      }

      const uBtn = document.createElement("button");
      uBtn.className = "mini";
      uBtn.textContent = "User";
      uBtn.title = "Copy username";
      uBtn.addEventListener("click", () => copyText(c.username || "", "Username"));

      const pBtn = document.createElement("button");
      pBtn.className = "mini";
      pBtn.textContent = "Pass";
      pBtn.title = "Copy password";
      pBtn.addEventListener("click", () => copyText(c.password || "", "Password"));

      btns.appendChild(uBtn);
      btns.appendChild(pBtn);
      row.appendChild(info);
      row.appendChild(btns);
      list.appendChild(row);
    }
  }

  async function init() {
    const statusEl = document.getElementById("status");
    const ping = await sendMsg({ type: "ping" });
    if (ping && ping.ok) {
      statusEl.textContent = `DPAPI • ${ping.count} saved`;
      statusEl.className = "pill";
    } else {
      statusEl.textContent = "Host offline";
      statusEl.className = "pill err";
    }

    activeTab = await queryActiveTab();
    if (activeTab && activeTab.url && /^https?:\/\//i.test(activeTab.url)) {
      const res = await sendMsg({ type: "getForUrl", url: activeTab.url });
      if (res && res.ok) siteMatches = res.matches || [];
    }
    renderList(siteMatches, true);

    const search = document.getElementById("search");
    search.addEventListener("input", async () => {
      const q = search.value.trim().toLowerCase();
      if (!q) {
        document.getElementById("secTitle").textContent = "This site";
        renderList(siteMatches, true);
        return;
      }
      document.getElementById("secTitle").textContent = "All matching passwords";
      if (allCreds.length === 0) {
        const res = await sendMsg({ type: "listAll", query: "" });
        if (res && res.ok) allCreds = res.credentials || [];
      }
      const filtered = allCreds.filter((c) =>
        (c.name || "").toLowerCase().includes(q) ||
        (c.host || "").toLowerCase().includes(q) ||
        (c.origin || "").toLowerCase().includes(q) ||
        (c.username || "").toLowerCase().includes(q)
      );
      renderList(filtered, false);
    });

    document.getElementById("btnGen").addEventListener("click", () => {
      copyText(generateStrongPassword(20), "Strong password");
    });
    document.getElementById("btnImport").addEventListener("click", () => {
      sendMsg({ type: "openVault", hash: "import" });
      window.close();
    });
    document.getElementById("btnVault").addEventListener("click", () => {
      sendMsg({ type: "openVault" });
      window.close();
    });
  }

  init();
})();
