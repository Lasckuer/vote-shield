import crypto from 'node:crypto';

export function signCookieToken(id, secretKey) {
  const sig = crypto.createHmac('sha256', secretKey).update(id).digest('hex').slice(0, 16);
  return `${id}.${sig}`;
}

export function verifyCookieToken(rawCookie, secretKey) {
  if (!rawCookie || typeof rawCookie !== 'string') return { valid: false, id: null };
  const parts = rawCookie.split('.');
  if (parts.length !== 2) return { valid: false, id: null };
  const [id, sig] = parts;
  if (!id || !sig) return { valid: false, id: null };
  const expected = crypto.createHmac('sha256', secretKey).update(id).digest('hex').slice(0, 16);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, id: null };
  }
  return { valid: true, id };
}

export function generateClientId() {
  return crypto.randomBytes(12).toString('hex');
}

export async function runStorageLayer({ req, body, repo, secretKey, issuedCookieId = null }) {
  const checks = [];
  let rawScore = 0;

  const st = body.storage && typeof body.storage === 'object' ? body.storage : {};
  const rawCookie = req.cookies?.vs_cid || '';
  const parsedCookie = verifyCookieToken(rawCookie, secretKey);

  const localStorageId = typeof st.localStorageId === 'string' && st.localStorageId.trim() ? st.localStorageId.trim() : null;
  const sessionStorageId = typeof st.sessionStorageId === 'string' && st.sessionStorageId.trim() ? st.sessionStorageId.trim() : null;
  const indexedDbId = typeof st.indexedDbId === 'string' && st.indexedDbId.trim() ? st.indexedDbId.trim() : null;
  const cacheId = typeof st.cacheId === 'string' && st.cacheId.trim() ? st.cacheId.trim() : null;
  const cookieId = parsedCookie.valid ? parsedCookie.id : null;

  const clientTokens = [localStorageId, sessionStorageId, indexedDbId, cacheId].filter(Boolean);
  const allTokens = [...new Set([cookieId, ...clientTokens].filter(Boolean))];
  // Prioritize resilient backup stores (IndexedDB / Cache API) over easily tampered localStorage
  let primaryStorageToken = indexedDbId || cacheId || localStorageId || sessionStorageId || cookieId || null;

  // 1. Check if ANY storage token (cookie, localStorage, sessionStorage, IndexedDB, Cache) already voted
  const priorMatches = await repo.findVotesByStorageTokens(allTokens);
  if (priorMatches.length > 0) {
    const pts = 50;
    rawScore += pts;
    const matchedStores = [];
    const seenSet = new Set();
    for (const m of priorMatches) {
      if (m.storage_token) seenSet.add(m.storage_token);
      if (m.cookie_token) seenSet.add(m.cookie_token);
    }
    // Ensure relation graph links to the exact matched persistent token even if another store was tampered
    const matchedClientToken = [indexedDbId, cacheId, localStorageId, sessionStorageId].find((t) => t && seenSet.has(t));
    if (matchedClientToken) {
      primaryStorageToken = matchedClientToken;
    }
    if (cookieId && seenSet.has(cookieId)) matchedStores.push('HttpOnly Cookie');
    if (localStorageId && seenSet.has(localStorageId)) matchedStores.push('localStorage');
    if (sessionStorageId && seenSet.has(sessionStorageId)) matchedStores.push('sessionStorage');
    if (indexedDbId && seenSet.has(indexedDbId)) matchedStores.push('IndexedDB');
    if (cacheId && seenSet.has(cacheId)) matchedStores.push('Cache API');

    checks.push({
      id: 'storage_reuse',
      title: 'Повторное использование токенов хранилищ',
      status: 'fail',
      score: pts,
      detail: `Токен уже использовался для голосования (${matchedStores.join(', ') || 'клиентское хранилище'}), ранее: ${priorMatches[0].raw_email}`,
      evidence: {
        matchedStores,
        priorCount: priorMatches.length,
        priorEmails: priorMatches.slice(0, 5).map((m) => m.raw_email),
      },
    });
  } else if (allTokens.length === 0) {
    checks.push({
      id: 'storage_reuse',
      title: 'Повторное использование токенов хранилищ',
      status: 'unverified',
      score: 0,
      detail: 'Не проверено: нет сохранённых токенов хранилищ для сверки',
      evidence: {
        presentStores: {
          cookie: false,
          localStorage: false,
          sessionStorage: false,
          indexedDb: false,
          cache: false,
        },
      },
    });
  } else {
    checks.push({
      id: 'storage_reuse',
      title: 'Повторное использование токенов хранилищ',
      status: 'pass',
      score: 0,
      detail: 'Токены клиентских хранилищ ранее не встречались',
      evidence: {
        presentStores: {
          cookie: Boolean(cookieId),
          localStorage: Boolean(localStorageId),
          sessionStorage: Boolean(sessionStorageId),
          indexedDb: Boolean(indexedDbId),
          cache: Boolean(cacheId),
        },
      },
    });
  }

  // 2. Cross-storage desynchronization / partial wipe detection
  const uniqueClientTokens = new Set(clientTokens);
  const desyncReasons = [];
  if (uniqueClientTokens.size > 1) {
    desyncReasons.push(`Обнаружено ${uniqueClientTokens.size} разных токена между localStorage / sessionStorage / IndexedDB / Cache (частичная очистка)`);
  }
  if (st.restoredFromBackup) {
    desyncReasons.push(`Обнаружено восстановление токена из резервного хранилища (${st.restoredFromBackup}) после очистки основного`);
  }
  if (rawCookie && !parsedCookie.valid) {
    desyncReasons.push('Подпись HttpOnly-cookie vs_cid повреждена или подделана');
  }

  if (desyncReasons.length > 0) {
    const pts = 35;
    rawScore += pts;
    checks.push({
      id: 'storage_desync',
      title: 'Целостность и синхронизация хранилищ',
      status: 'fail',
      score: pts,
      detail: desyncReasons.join('; '),
      evidence: {
        uniqueClientTokenCount: uniqueClientTokens.size,
        restoredFromBackup: st.restoredFromBackup || null,
        cookieValid: parsedCookie.valid,
      },
    });
  } else if (clientTokens.length === 0 && !rawCookie) {
    checks.push({
      id: 'storage_desync',
      title: 'Целостность и синхронизация хранилищ',
      status: 'unverified',
      score: 0,
      detail: 'Не проверено: клиент не передал токены хранилищ для сверки синхронизации',
      evidence: { uniqueClientTokenCount: 0 },
    });
  } else {
    checks.push({
      id: 'storage_desync',
      title: 'Целостность и синхронизация хранилищ',
      status: 'pass',
      score: 0,
      detail: 'Все клиентские хранилища синхронизированы, следов частичной очистки нет',
      evidence: { uniqueClientTokenCount: uniqueClientTokens.size },
    });
  }

  // 3. Incognito / blocked storage / missing server cookie heuristics
  const envFlags = [];
  if (!cookieId) {
    envFlags.push('Отсутствует серверная HttpOnly-cookie (отключены cookie или прямой скрипт)');
  }
  if (st.storageBlocked) {
    envFlags.push('Клиентские хранилища заблокированы браузером');
  }
  if (st.incognitoSuspected) {
    envFlags.push(`Подозрение на режим инкогнито (квота хранилища: ${Math.round((st.quotaBytes || 0) / (1024 * 1024))} МБ)`);
  }
  if (clientTokens.length === 0) {
    envFlags.push('Не получен ни один токен из localStorage/IndexedDB/Cache');
  }

  if (envFlags.length > 0) {
    const severe = !cookieId && clientTokens.length === 0;
    const pts = severe ? 30 : Math.min(22, envFlags.length * 10);
    rawScore += pts;
    checks.push({
      id: 'storage_availability',
      title: 'Доступность хранилищ и детект инкогнито',
      status: severe ? 'fail' : 'warn',
      score: pts,
      detail: envFlags.join('; '),
      evidence: {
        hasCookie: Boolean(cookieId),
        storageBlocked: Boolean(st.storageBlocked),
        incognitoSuspected: Boolean(st.incognitoSuspected),
        quotaBytes: st.quotaBytes ?? null,
      },
    });
  } else {
    checks.push({
      id: 'storage_availability',
      title: 'Доступность хранилищ и детект инкогнито',
      status: 'pass',
      score: 0,
      detail: 'Cookie, localStorage, IndexedDB и Cache доступны и активны',
      evidence: { quotaBytes: st.quotaBytes ?? null },
    });
  }

  return {
    id: 'storage',
    rawScore: Math.min(100, rawScore),
    checks,
    context: {
      storageToken: primaryStorageToken,
      cookieToken: cookieId || issuedCookieId || null,
      allTokens,
    },
  };
}
