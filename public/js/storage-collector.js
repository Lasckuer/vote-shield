// Layer 3 collector: localStorage, sessionStorage, IndexedDB, Cache API + partial-clear recovery & quota check.

const KEY = 'vs_client_token_v1';
const IDB_NAME = 'vote_shield_store';
const IDB_STORE = 'tokens';
const CACHE_NAME = 'vote_shield_cache_v1';
const CACHE_URL = '/__vs_token_slot__';

function generateToken() {
  if (globalThis.crypto?.randomUUID) return crypto.randomUUID().replace(/-/g, '').slice(0, 24);
  return `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 14)}`;
}

function readIndexedDb() {
  return new Promise((resolve) => {
    if (!globalThis.indexedDB) return resolve(null);
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        try {
          const tx = db.transaction(IDB_STORE, 'readonly');
          const getReq = tx.objectStore(IDB_STORE).get(KEY);
          getReq.onsuccess = () => {
            db.close();
            resolve(typeof getReq.result === 'string' ? getReq.result : null);
          };
          getReq.onerror = () => {
            db.close();
            resolve(null);
          };
        } catch {
          db.close();
          resolve(null);
        }
      };
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

function writeIndexedDb(token) {
  return new Promise((resolve) => {
    if (!globalThis.indexedDB) return resolve(false);
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        try {
          const tx = db.transaction(IDB_STORE, 'readwrite');
          tx.objectStore(IDB_STORE).put(token, KEY);
          tx.oncomplete = () => {
            db.close();
            resolve(true);
          };
          tx.onerror = () => {
            db.close();
            resolve(false);
          };
        } catch {
          db.close();
          resolve(false);
        }
      };
      req.onerror = () => resolve(false);
    } catch {
      resolve(false);
    }
  });
}

async function readCacheToken() {
  try {
    if (!globalThis.caches) return null;
    const cache = await caches.open(CACHE_NAME);
    const resp = await cache.match(CACHE_URL);
    if (!resp) return null;
    const text = (await resp.text()).trim();
    return text || null;
  } catch {
    return null;
  }
}

async function writeCacheToken(token) {
  try {
    if (!globalThis.caches) return false;
    const cache = await caches.open(CACHE_NAME);
    await cache.put(CACHE_URL, new Response(token, { headers: { 'Content-Type': 'text/plain' } }));
    return true;
  } catch {
    return false;
  }
}

export async function collectStorageSignals() {
  let localStorageId = null;
  let sessionStorageId = null;
  let storageBlocked = false;

  try {
    localStorageId = localStorage.getItem(KEY);
  } catch {
    storageBlocked = true;
  }

  try {
    sessionStorageId = sessionStorage.getItem(KEY);
  } catch {
    storageBlocked = true;
  }

  const [indexedDbId, cacheId] = await Promise.all([readIndexedDb(), readCacheToken()]);

  // Detect partial storage clearing or tampering (e.g. localStorage cleared/modified while IndexedDB/Cache still holds original token)
  let restoredFromBackup = null;
  let canonicalToken = indexedDbId || cacheId || localStorageId || sessionStorageId;

  if (!localStorageId && indexedDbId) {
    restoredFromBackup = 'IndexedDB';
    canonicalToken = indexedDbId;
  } else if (!localStorageId && cacheId) {
    restoredFromBackup = 'Cache API';
    canonicalToken = cacheId;
  } else if (localStorageId && indexedDbId && localStorageId !== indexedDbId) {
    restoredFromBackup = 'IndexedDB (конфликт с localStorage)';
    canonicalToken = indexedDbId;
  } else if (localStorageId && cacheId && localStorageId !== cacheId) {
    restoredFromBackup = 'Cache API (конфликт с localStorage)';
    canonicalToken = cacheId;
  } else if (!indexedDbId && localStorageId && cacheId && cacheId === localStorageId) {
    restoredFromBackup = 'localStorage+Cache (IndexedDB очищен)';
    canonicalToken = localStorageId;
  }

  if (!canonicalToken) {
    canonicalToken = generateToken();
  }

  // Persist unified token across all available client stores for subsequent vote detection
  let wroteLocal = false;
  let wroteSession = false;
  try {
    localStorage.setItem(KEY, canonicalToken);
    wroteLocal = true;
  } catch {
    storageBlocked = true;
  }
  try {
    sessionStorage.setItem(KEY, canonicalToken);
    wroteSession = true;
  } catch {
    storageBlocked = true;
  }
  const [wroteIdb, wroteCache] = await Promise.all([writeIndexedDb(canonicalToken), writeCacheToken(canonicalToken)]);

  // Check storage quota heuristic for private/incognito detection
  let quotaBytes = null;
  let incognitoSuspected = false;
  try {
    if (navigator.storage?.estimate) {
      const est = await navigator.storage.estimate();
      if (typeof est.quota === 'number') {
        quotaBytes = est.quota;
        // Chromium incognito historically caps quota sharply (< 300MB on modern disks)
        if (est.quota > 0 && est.quota < 250 * 1024 * 1024) {
          incognitoSuspected = true;
        }
      }
    }
  } catch {
    // ignore
  }

  return {
    localStorageId: localStorageId || (wroteLocal ? canonicalToken : null),
    sessionStorageId: sessionStorageId || (wroteSession ? canonicalToken : null),
    indexedDbId: indexedDbId || (wroteIdb ? canonicalToken : null),
    cacheId: cacheId || (wroteCache ? canonicalToken : null),
    restoredFromBackup,
    storageBlocked,
    quotaBytes,
    incognitoSuspected,
  };
}
