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
      if (typeof item === "string" && /^data:image\//i.test(item)) continue;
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
        const value = JSON.parse(raw);
        memory.set(id, value);
        return value;
      } catch (_) { return null; }
    }
    return new Promise(resolve => {
      try {
        const request = db.transaction(STORE, "readonly").objectStore(STORE).get(id);
        request.onsuccess = () => {
          const value = request.result?.value ?? null;
          if (value !== null) memory.set(id, value);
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
    const db = await openDb();
    if (!db) {
      try { localStorage.setItem("mnfg-cache:" + id, JSON.stringify(safe)); } catch (_) {}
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

  async function cacheFirst(key, fetcher, render, onEmpty) {
    const cached = await get(key);
    if (cached !== null) render(cached, true);
    else if (onEmpty) onEmpty();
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

  window.MNFGCache = {
    init(id) { accountId = String(id || ""); return !!accountId; },
    get, set, remove, dedupe, cacheFirst,
    clearAll: async () => {
      memory.clear();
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
    }
  };
  if ("serviceWorker" in navigator && location.protocol === "https:") {
    window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js", { scope: "./" }).catch(() => {}), { once: true });
  }
})();