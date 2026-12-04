// Pure email/attempt comparison utility (shared by Admin UI and Node tests)

export function levenshteinDistance(a, b) {
  const s = String(a || '');
  const t = String(b || '');
  if (s === t) return 0;
  if (!s.length) return t.length;
  if (!t.length) return s.length;

  let prev = new Array(t.length + 1);
  let curr = new Array(t.length + 1);
  for (let j = 0; j <= t.length; j++) prev[j] = j;

  for (let i = 1; i <= s.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[t.length];
}

export function formatTimeDelta(msA, msB) {
  if (!Number.isFinite(msA) || !Number.isFinite(msB)) return '—';
  const sec = Math.round(Math.abs(msA - msB) / 1000);
  if (sec < 60) return `${sec} сек`;
  const min = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (min < 60) return remSec ? `${min} мин ${remSec} сек` : `${min} мин`;
  const hrs = Math.floor(min / 60);
  const remMin = min % 60;
  if (hrs < 24) return remMin ? `${hrs} ч ${remMin} мин` : `${hrs} ч`;
  const days = Math.floor(hrs / 24);
  return `${days} дн ${hrs % 24} ч`;
}

function shortHash(val, len = 10) {
  if (!val) return '—';
  const s = String(val);
  return s.length > len ? `${s.slice(0, len)}…` : s;
}

function getHardwareDesc(item) {
  const fp = item?.telemetry?.fingerprintSummary;
  if (!fp) return '—';
  const parts = [];
  if (fp.hardware?.platform) parts.push(fp.hardware.platform);
  if (fp.hardware?.cores) parts.push(`${fp.hardware.cores} ядер`);
  if (fp.hardware?.memory) parts.push(`${fp.hardware.memory} ГБ`);
  if (fp.screen?.width && fp.screen?.height) parts.push(`${fp.screen.width}×${fp.screen.height}`);
  if (fp.webgl?.renderer) {
    const gpu = String(fp.webgl.renderer).replace(/^ANGLE\s*\(/i, '').replace(/\)$/, '').slice(0, 34);
    parts.push(gpu);
  }
  return parts.length ? parts.join(' · ') : '—';
}

function getEnvDesc(item) {
  const geo = item?.telemetry?.geoEnv;
  const parts = [];
  if (geo?.timezone) parts.push(geo.timezone);
  if (geo?.language) parts.push(geo.language);
  return parts.length ? parts.join(' · ') : '—';
}

function getBehaviorDesc(item) {
  const b = item?.telemetry?.behavior;
  if (!b) return '—';
  const sec = Number.isFinite(Number(b.dwellTimeMs)) ? `${(Number(b.dwellTimeMs) / 1000).toFixed(1)}с` : '—';
  const moves = Number.isFinite(Number(b.mouseMoves)) ? `${b.mouseMoves} мышь` : '';
  const keys = Number.isFinite(Number(b.keystrokes)) ? `${b.keystrokes} клавиш` : '';
  return [sec, moves, keys].filter(Boolean).join(' · ') || '—';
}

function getCheckFromAttempt(item, layerId, checkId) {
  const layer = (item?.layerResults || []).find((l) => l.id === layerId);
  return layer?.checks?.find((c) => c.id === checkId) || null;
}

const PUBLIC_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yandex.ru',
  'ya.ru',
  'yandex.com',
  'mail.ru',
  'bk.ru',
  'list.ru',
  'inbox.ru',
  'internet.ru',
  'rambler.ru',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'yahoo.com',
  'icloud.com',
  'me.com',
  'proton.me',
  'protonmail.com',
  'vk.com',
]);

function formatEmailChecksBrief(item) {
  const api = getCheckFromAttempt(item, 'email_graph', 'email_api');
  const qual = getCheckFromAttempt(item, 'email_graph', 'email_authenticity');
  const mx = getCheckFromAttempt(item, 'email_graph', 'dns_mx');
  const tags = [];
  if (qual) tags.push(`Качество: ${qual.status}`);
  if (mx) tags.push(`DNS: ${mx.status}`);
  if (api && api.evidence?.provider && api.evidence.provider !== 'none') {
    tags.push(`API: ${api.status}`);
  }
  return tags.length ? tags.join(' · ') : '—';
}

export function compareAttempts(a, b) {
  if (!a || !b) {
    return {
      matchScore: 0,
      matchLevel: 'low',
      summary: 'Выберите две попытки для сравнения',
      sharedSignals: [],
      rows: [],
    };
  }

  let score = 0;
  const sharedSignals = [];

  // 1. Email & alias similarity
  const sameCanonical = Boolean(a.canonicalEmail && a.canonicalEmail === b.canonicalEmail);
  const sameDomain = Boolean(a.emailDomain && a.emailDomain === b.emailDomain);
  const samePattern = Boolean(a.emailPrefixPattern && a.emailPrefixPattern === b.emailPrefixPattern);
  const localA = String(a.canonicalEmail || a.rawEmail || '').split('@')[0].toLowerCase();
  const localB = String(b.canonicalEmail || b.rawEmail || '').split('@')[0].toLowerCase();
  const maxLocalLen = Math.max(localA.length, localB.length, 1);
  const localSim = 1 - levenshteinDistance(localA, localB) / maxLocalLen;

  if (sameCanonical) {
    score += 45;
    sharedSignals.push({ label: 'Один канонический email', tone: 'danger' });
  } else if (samePattern) {
    score += 14;
    sharedSignals.push({ label: `Серийный паттерн (${a.emailPrefixPattern})`, tone: 'warn' });
  } else if (localSim >= 0.7 && localA.length >= 4 && localB.length >= 4) {
    score += 10;
    sharedSignals.push({ label: `Похожие имена (${Math.round(localSim * 100)}%)`, tone: 'warn' });
  }

  // 2. IP & Subnet
  const sameIp = Boolean(a.ip && a.ip === b.ip);
  const sameSubnet = Boolean(a.subnet && a.subnet === b.subnet);
  if (sameIp) {
    score += 25;
    sharedSignals.push({ label: `Один IP (${a.ip})`, tone: 'danger' });
  } else if (sameSubnet) {
    score += 10;
    sharedSignals.push({ label: `Одна подсеть (${a.subnet})`, tone: 'warn' });
  }

  // 3. Device fingerprint
  const sameDevice = Boolean(a.deviceHash && a.deviceHash === b.deviceHash);
  if (sameDevice) {
    score += 35;
    sharedSignals.push({ label: 'Тот же ПК (deviceHash)', tone: 'danger' });
  }

  // 4. Hardware hashes (Canvas / WebGL / Audio)
  const hwChecks = [
    ['Canvas', a.canvasHash, b.canvasHash],
    ['WebGL', a.webglHash, b.webglHash],
    ['Audio', a.audioHash, b.audioHash],
  ];
  const hwPresent = hwChecks.filter(([, va, vb]) => va && vb);
  const hwMatched = hwPresent.filter(([, va, vb]) => va === vb);
  if (hwMatched.length >= 2) {
    score += 20;
    sharedSignals.push({ label: `Железо ${hwMatched.length}/${hwPresent.length} (${hwMatched.map((x) => x[0]).join(', ')})`, tone: 'danger' });
  } else if (hwMatched.length === 1) {
    score += 8;
    sharedSignals.push({ label: `Совпал ${hwMatched[0][0]}`, tone: 'warn' });
  }

  // 5. Storage & Cookie tokens (including cross-match)
  const tokensA = new Set([a.storageToken, a.cookieToken].filter(Boolean));
  const tokensB = new Set([b.storageToken, b.cookieToken].filter(Boolean));
  const sharedTokens = [...tokensA].filter((t) => tokensB.has(t));
  const sameStorage = Boolean(a.storageToken && a.storageToken === b.storageToken);
  const sameCookie = Boolean(a.cookieToken && a.cookieToken === b.cookieToken);
  if (sharedTokens.length > 0) {
    score += 35;
    const label = sameStorage && sameCookie
      ? 'Те же хранилище и Cookie'
      : sameStorage
        ? 'То же хранилище (localStorage/IDB)'
        : sameCookie
          ? 'Та же HttpOnly Cookie'
          : 'Перекрёстный токен хранилища';
    sharedSignals.push({ label, tone: 'danger' });
  }

  // 6. Hardware summary & Environment
  const hwDescA = getHardwareDesc(a);
  const hwDescB = getHardwareDesc(b);
  const sameHwDesc = hwDescA !== '—' && hwDescA === hwDescB;
  if (sameHwDesc && !sameDevice) {
    score += 10;
    sharedSignals.push({ label: 'Идентичные экран/железо', tone: 'warn' });
  }

  const envA = getEnvDesc(a);
  const envB = getEnvDesc(b);
  const sameEnv = envA !== '—' && envA === envB;

  const uaA = String(a.telemetry?.userAgent || '').trim();
  const uaB = String(b.telemetry?.userAgent || '').trim();
  const sameUa = Boolean(uaA && uaA === uaB);
  if (sameEnv && sameUa) {
    score += 8;
  }

  // 7. Timing closeness (only when both timestamps are valid numbers)
  const hasTimestamps =
    a.createdAtMs != null &&
    b.createdAtMs != null &&
    Number.isFinite(Number(a.createdAtMs)) &&
    Number.isFinite(Number(b.createdAtMs));
  const deltaMs = hasTimestamps ? Math.abs(Number(a.createdAtMs) - Number(b.createdAtMs)) : Infinity;
  const closeInTime = hasTimestamps && deltaMs <= 5 * 60 * 1000;
  if (closeInTime && (sameIp || sameSubnet || sameDevice || sharedTokens.length > 0)) {
    score += 6;
    sharedSignals.push({ label: `Интервал ${formatTimeDelta(Number(a.createdAtMs), Number(b.createdAtMs))}`, tone: 'info' });
  }

  const matchScore = Math.min(100, score);
  let matchLevel = 'low';
  let summary = 'Низкое совпадение — похожи на разных пользователей';
  if (matchScore >= 60) {
    matchLevel = 'high';
    summary = 'Высокое совпадение — вероятно один и тот же пользователь / накрутка';
  } else if (matchScore >= 25) {
    matchLevel = 'medium';
    summary = 'Частичное совпадение — есть общие технические признаки';
  }

  const sameRareDomain = sameDomain && !PUBLIC_EMAIL_DOMAINS.has(String(a.emailDomain || '').toLowerCase());
  const emailMatchStatus = sameCanonical
    ? 'same'
    : samePattern || (localSim >= 0.7 && localA.length >= 4 && localB.length >= 4) || sameRareDomain
      ? 'partial'
      : 'diff';

  const ipMatchStatus = sameIp ? 'same' : sameSubnet ? 'partial' : 'diff';
  const hwHashMatchStatus =
    hwPresent.length === 0 ? 'neutral' : hwMatched.length === hwPresent.length ? 'same' : hwMatched.length > 0 ? 'partial' : 'diff';
  const storageMatchStatus =
    tokensA.size === 0 && tokensB.size === 0
      ? 'neutral'
      : sameStorage && sameCookie
        ? 'same'
        : sharedTokens.length > 0
          ? 'partial'
          : 'diff';

  const rows = [
    {
      key: 'email',
      label: 'Почта (канон.)',
      valA: a.rawEmail !== a.canonicalEmail ? `${a.rawEmail} → ${a.canonicalEmail}` : a.rawEmail || '—',
      valB: b.rawEmail !== b.canonicalEmail ? `${b.rawEmail} → ${b.canonicalEmail}` : b.rawEmail || '—',
      match: emailMatchStatus,
      note: sameCanonical
        ? 'Совпадает канонический email'
        : samePattern
          ? `Общий паттерн ${a.emailPrefixPattern}`
          : localSim >= 0.7 && localA.length >= 4
            ? `Похожесть имени ${Math.round(localSim * 100)}%`
            : sameDomain
              ? `Общий домен @${a.emailDomain}`
              : 'Разные адреса',
    },
    {
      key: 'verdict',
      label: 'Вердикт / Риск',
      valA: `${a.verdict} (${a.riskScore}/${a.riskThreshold})`,
      valB: `${b.verdict} (${b.riskScore}/${b.riskThreshold})`,
      match: 'neutral',
      note: a.verdict === b.verdict ? 'Одинаковый итог' : 'Разный итог',
      isVerdictRow: true,
    },
    {
      key: 'time',
      label: 'Время попытки',
      valA: a.createdAt || '—',
      valB: b.createdAt || '—',
      match: !hasTimestamps ? 'neutral' : closeInTime ? 'partial' : 'diff',
      note: hasTimestamps ? `Разница: ${formatTimeDelta(Number(a.createdAtMs), Number(b.createdAtMs))}` : 'Нет метки времени',
      isTimeRow: true,
    },
    {
      key: 'ip',
      label: 'IP / Подсеть',
      valA: `${a.ip || '—'} (${a.subnet || '—'})`,
      valB: `${b.ip || '—'} (${b.subnet || '—'})`,
      match: ipMatchStatus,
      note: sameIp ? 'Полное совпадение IP' : sameSubnet ? 'Одна подсеть' : 'Разные сети',
    },
    {
      key: 'device',
      label: 'Отпечаток ПК',
      valA: shortHash(a.deviceHash, 14),
      valB: shortHash(b.deviceHash, 14),
      match: !a.deviceHash && !b.deviceHash ? 'neutral' : sameDevice ? 'same' : 'diff',
      note: sameDevice ? 'Один и тот же ПК' : 'Разные deviceHash',
    },
    {
      key: 'hw_hashes',
      label: 'Canvas / WebGL / Audio',
      valA: `${shortHash(a.canvasHash, 6)} / ${shortHash(a.webglHash, 6)} / ${shortHash(a.audioHash, 6)}`,
      valB: `${shortHash(b.canvasHash, 6)} / ${shortHash(b.webglHash, 6)} / ${shortHash(b.audioHash, 6)}`,
      match: hwHashMatchStatus,
      note: hwPresent.length ? `Совпало ${hwMatched.length} из ${hwPresent.length}` : 'Нет данных',
    },
    {
      key: 'storage',
      label: 'Хранилище / Cookie',
      valA: `S:${shortHash(a.storageToken, 8)} · C:${shortHash(a.cookieToken, 8)}`,
      valB: `S:${shortHash(b.storageToken, 8)} · C:${shortHash(b.cookieToken, 8)}`,
      match: storageMatchStatus,
      note: sharedTokens.length > 0 ? 'Общий токен браузера' : 'Разные хранилища',
    },
    {
      key: 'hardware',
      label: 'Железо и экран',
      valA: hwDescA,
      valB: hwDescB,
      match: hwDescA === '—' || hwDescB === '—' ? 'neutral' : sameHwDesc ? 'same' : 'diff',
      note: sameHwDesc ? 'Идентичные характеристики' : 'Различаются',
    },
    {
      key: 'env',
      label: 'Часовой пояс / Язык',
      valA: envA,
      valB: envB,
      match: envA === '—' || envB === '—' ? 'neutral' : sameEnv ? 'same' : 'diff',
      note: sameEnv ? 'Совпадает окружение' : 'Разное окружение',
    },
    {
      key: 'ua',
      label: 'Браузер (UA)',
      valA: uaA ? uaA.slice(0, 62) + (uaA.length > 62 ? '…' : '') : '—',
      valB: uaB ? uaB.slice(0, 62) + (uaB.length > 62 ? '…' : '') : '—',
      match: !uaA || !uaB ? 'neutral' : sameUa ? 'same' : 'diff',
      note: sameUa ? 'Идентичный User-Agent' : 'Разные браузеры',
    },
    {
      key: 'behavior',
      label: 'Поведение',
      valA: getBehaviorDesc(a),
      valB: getBehaviorDesc(b),
      match: 'neutral',
      note: 'Время, мышь, ввод',
    },
    {
      key: 'email_checks',
      label: 'Проверки почты',
      valA: formatEmailChecksBrief(a),
      valB: formatEmailChecksBrief(b),
      match: 'neutral',
      note: 'Качество, DNS, Email-API',
    },
  ];

  return {
    matchScore,
    matchLevel,
    summary,
    sharedSignals,
    rows,
  };
}

export function suggestComparisonTarget(baseAttempt, attemptsList = []) {
  if (!baseAttempt || !Array.isArray(attemptsList)) return null;
  const others = attemptsList.filter((item) => item && item.id !== baseAttempt.id);
  if (others.length === 0) return null;

  let best = others[0];
  let bestScore = -1;
  for (const candidate of others) {
    const cmp = compareAttempts(baseAttempt, candidate);
    if (cmp.matchScore > bestScore) {
      bestScore = cmp.matchScore;
      best = candidate;
    }
  }
  return best;
}
