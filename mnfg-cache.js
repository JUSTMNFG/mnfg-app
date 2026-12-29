/* MNFG One Line: account-scoped, stale-while-revalidate cache. */
(() => {
  "use strict";
  const DB_NAME = "mnfg-one-line-cache";
  const DB_VERSION = 1;
  const STORE = "records";
  let dbPromise = null;
  let accountId = "";
  const inflight = new Map();
  const memory = new Map();
  const updatedAt = new Map();

  function openDb() {
    if (!("indexedDB" in window)) return Promise.resolve(null);
    if (!dbPromise) dbPromise = new Promise(resolve => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "key" });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => resolve(null);
      request.onblocked = () => resolve(null);
    });
    return dbPromise;
  }

  function fullKey(key) {
    if (!accountId) throw new Error("Cache account is not initialized");
    return accountId + "::" + String(key);
  }

  function clean(value) {
    if (Array.isArray(value)) return value.map(clean);
    if (!value || typeof value !== "object") return value;
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = clean(item);
    }
    return out;
  }

  async function get(key) {
    const id = fullKey(key);
    if (memory.has(id)) return memory.get(id);
    const db = await openDb();
    if (!db) {
      try {
        const raw = localStorage.getItem("mnfg-cache:" + id);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        const value = parsed && Object.prototype.hasOwnProperty.call(parsed, "value") ? parsed.value : parsed;
        memory.set(id, value);
        updatedAt.set(id, Number(parsed?.updatedAt) || 0);
        return value;
      } catch (_) { return null; }
    }
    return new Promise(resolve => {
      try {
        const request = db.transaction(STORE, "readonly").objectStore(STORE).get(id);
        request.onsuccess = () => {
          const value = request.result?.value ?? null;
          if (value !== null) { memory.set(id, value); updatedAt.set(id, Number(request.result.updatedAt) || 0); }
          resolve(value);
        };
        request.onerror = () => resolve(null);
      } catch (_) { resolve(null); }
    });
  }

  async function set(key, value) {
    const id = fullKey(key);
    const safe = clean(value);
    memory.set(id, safe);
    updatedAt.set(id, Date.now());
    const db = await openDb();
    if (!db) {
      try { localStorage.setItem("mnfg-cache:" + id, JSON.stringify({ value: safe, updatedAt: Date.now() })); } catch (_) {}
      return;
    }
    await new Promise(resolve => {
      try {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put({ key: id, value: safe, updatedAt: Date.now() });
        tx.oncomplete = tx.onerror = tx.onabort = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  async function remove(key) {
    const id = fullKey(key);
    memory.delete(id);
    const db = await openDb();
    if (!db) {
      try { localStorage.removeItem("mnfg-cache:" + id); } catch (_) {}
      return;
    }
    await new Promise(resolve => {
      try {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).delete(id);
        tx.oncomplete = tx.onerror = tx.onabort = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  function dedupe(key, task) {
    const id = fullKey("request:" + key);
    if (inflight.has(id)) return inflight.get(id);
    const promise = Promise.resolve().then(task).finally(() => inflight.delete(id));
    inflight.set(id, promise);
    return promise;
  }

  async function cacheFirst(key, fetcher, render, onEmpty, ttlMs = 15000) {
    const cached = await get(key);
    if (cached !== null) render(cached, true);
    else if (onEmpty) onEmpty();
    const id = fullKey(key);
    if (cached !== null && Date.now() - (updatedAt.get(id) || 0) < ttlMs) return cached;
    return dedupe("refresh:" + key, async () => {
      const fresh = await fetcher();
      await set(key, fresh);
      render(fresh, false);
      return fresh;
    }).catch(error => {
      if (cached === null) throw error;
      return cached;
    });
  }

  function rememberPage(url = location.pathname + location.search) {
    try { localStorage.setItem("mnfg_last_page", String(url || "home.html")); } catch (_) {}
  }
  function getLastPage(fallback = "home.html") {
    try {
      const saved = localStorage.getItem("mnfg_last_page") || "";
      const parsed = new URL(saved, location.href);
      return parsed.origin === location.origin && !/login|account-complete/.test(parsed.pathname)
        ? parsed.pathname.split("/").pop() + parsed.search : fallback;
    } catch (_) { return fallback; }
  }
  function trackPage() {
    rememberPage();
    document.addEventListener("click", event => {
      const link = event.target.closest?.("a[href]");
      if (!link || link.target === "_blank" || link.hasAttribute("download")) return;
      try {
        const target = new URL(link.href, location.href);
        if (target.origin === location.origin && !/login|account-complete/.test(target.pathname)) rememberPage(target.pathname.split("/").pop() + target.search);
      } catch (_) {}
    }, true);
    window.addEventListener("pagehide", () => rememberPage(), { passive: true });
    let notice = document.getElementById("mnfgOfflineNotice");
    if (!notice) {
      notice = document.createElement("div");
      notice.id = "mnfgOfflineNotice";
      notice.textContent = "ইন্টারনেট সংযোগ নেই";
      notice.style.cssText = "position:fixed;z-index:99999;left:50%;bottom:calc(68px + env(safe-area-inset-bottom));transform:translateX(-50%);padding:6px 11px;border-radius:999px;background:#26352b;color:#fff;font:600 11px/1.3 system-ui,sans-serif;box-shadow:0 3px 12px #0002;pointer-events:none;white-space:nowrap;display:none";
      document.body.append(notice);
    }
    const updateNetworkNotice = () => { notice.style.display = navigator.onLine ? "none" : "block"; };
    window.addEventListener("online", updateNetworkNotice);
    window.addEventListener("offline", updateNetworkNotice);
    updateNetworkNotice();
  }

  window.MNFGCache = {
    init(id) { accountId = String(id || ""); try { if (accountId) localStorage.setItem("mnfg_cache_account", accountId); else accountId = localStorage.getItem("mnfg_cache_account") || ""; } catch (_) {} return !!accountId; },
    get, set, remove, dedupe, cacheFirst, rememberPage, getLastPage, trackPage,
    isFresh: async (key, ttlMs = 15000) => { const id = fullKey(key); await get(key); return Date.now() - (updatedAt.get(id) || 0) < ttlMs; },
    clearAll: async () => {
      memory.clear();
      updatedAt.clear();
      const db = await openDb();
      if (db) await new Promise(resolve => {
        try {
          const tx = db.transaction(STORE, "readwrite");
          tx.objectStore(STORE).clear();
          tx.oncomplete = tx.onerror = tx.onabort = () => resolve();
        } catch (_) { resolve(); }
      });
      try {
        Object.keys(localStorage).filter(key => key.startsWith("mnfg-cache:")).forEach(key => localStorage.removeItem(key));
      } catch (_) {}
      accountId = "";
      try { localStorage.removeItem("mnfg_cache_account"); localStorage.setItem("mnfg_last_page", "home.html"); } catch (_) {}
    },
    clearAccount: async () => {
      if (!accountId) return;
      const prefix = accountId + "::";
      memory.forEach((_, key) => { if (key.startsWith(prefix)) memory.delete(key); });
      const db = await openDb();
      if (db) await new Promise(resolve => {
        try {
          const tx = db.transaction(STORE, "readwrite");
          const request = tx.objectStore(STORE).openCursor();
          request.onsuccess = () => {
            const cursor = request.result;
            if (!cursor) return;
            if (String(cursor.key).startsWith(prefix)) cursor.delete();
            cursor.continue();
          };
          tx.oncomplete = tx.onerror = tx.onabort = () => resolve();
        } catch (_) { resolve(); }
      });
      accountId = "";
      try { localStorage.removeItem("mnfg_cache_account"); } catch (_) {}
    }
  };
  if ("serviceWorker" in navigator && location.protocol === "https:") {
    window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js", { scope: "./" }).catch(() => {}), { once: true });
  }
})();