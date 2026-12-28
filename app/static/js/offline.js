const SharePadOffline = (() => {
  const DB_NAME = "sharepad_offline";
  const DB_VERSION = 2;
  const STORE_SAVES = "pending_saves";
  const STORE_CACHE = "cached_pads";

  function openDB() {
    return new Promise((resolve, reject) => {
      if (!window.indexedDB) return reject(new Error("IndexedDB unavailable"));
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_SAVES)) {
          db.createObjectStore(STORE_SAVES, { keyPath: "padId" });
        }
        if (!db.objectStoreNames.contains(STORE_CACHE)) {
          db.createObjectStore(STORE_CACHE, { keyPath: "padId" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function cachePad(padId, data) {
    try {
      const db = await openDB();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_CACHE, "readwrite");
        tx.objectStore(STORE_CACHE).put({ padId, data, cachedAt: Date.now() });
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } catch (_) {}
  }

  async function getCachedPad(padId) {
    try {
      const db = await openDB();
      return await new Promise((resolve) => {
        const tx = db.transaction(STORE_CACHE, "readonly");
        const req = tx.objectStore(STORE_CACHE).get(padId);
        req.onsuccess = () => resolve(req.result ? req.result.data : null);
        req.onerror = () => resolve(null);
      });
    } catch (_) {
      return null;
    }
  }

  async function queueSave(padId, url, payload) {
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_SAVES, "readwrite");
      tx.objectStore(STORE_SAVES).put({ padId, url, payload, queuedAt: Date.now() });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });

    // Also update local encrypted cache so offline reloads keep latest edits
    const cached = await getCachedPad(padId);
    if (cached && cached.pad) {
      cached.pad.ciphertext = payload.ciphertext;
      cached.pad.iv = payload.iv;
      if (payload.title_ciphertext) {
        cached.pad.title_ciphertext = payload.title_ciphertext;
        cached.pad.title_iv = payload.title_iv;
      }
      if (payload.tags_ciphertext) {
        cached.pad.tags_ciphertext = payload.tags_ciphertext;
        cached.pad.tags_iv = payload.tags_iv;
      }
      await cachePad(padId, cached);
    }
  }

  async function flushAll() {
    let db;
    try {
      db = await openDB();
    } catch (_) {
      return 0;
    }
    const items = await new Promise((resolve) => {
      const tx = db.transaction(STORE_SAVES, "readonly");
      const req = tx.objectStore(STORE_SAVES).getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => resolve([]);
    });

    let synced = 0;
    for (const item of items) {
      try {
        const res = await fetch(item.url, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(item.payload),
        });
        if (res.ok || res.status === 409) {
          await new Promise((resolve) => {
            const tx = db.transaction(STORE_SAVES, "readwrite");
            tx.objectStore(STORE_SAVES).delete(item.padId);
            tx.oncomplete = resolve;
            tx.onerror = resolve;
          });
          if (res.ok) synced++;
        }
      } catch (_) {}
    }
    return synced;
  }

  window.addEventListener("online", async () => {
    const count = await flushAll();
    if (count > 0 && window.showToast) {
      showToast(`Synced ${count} offline encrypted pad(s)`);
    }
  });

  return { cachePad, getCachedPad, queueSave, flushAll };
})();
