// Optional external Email Verification API adapter (AbstractAPI, Kickbox, ZeroBounce, or custom JSON endpoint).

const apiCache = new Map();
const CACHE_TTL_MS = 10 * 60 * 1000;

export function clearEmailApiCache() {
  apiCache.clear();
}

export async function verifyEmailExternalApi(email, settings = {}, { fetchFn = globalThis.fetch } = {}) {
  const provider = String(settings.emailApiProvider || 'none').trim().toLowerCase();
  const apiKey = String(settings.emailApiKey || '').trim();
  const customUrl = String(settings.emailApiCustomUrl || '').trim();

  if (provider === 'none' || !provider) {
    return {
      status: 'unverified',
      score: 0,
      provider: 'none',
      detail: 'Внешний Email-API не подключён (опционально настраивается в админке)',
      evidence: { provider: 'none' },
    };
  }

  if (provider !== 'custom' && !apiKey) {
    return {
      status: 'unverified',
      score: 0,
      provider,
      detail: `Внешний Email-API (${provider}) выбран, но API-ключ не задан`,
      evidence: { provider, keyConfigured: false },
    };
  }

  if (provider === 'custom' && !customUrl) {
    return {
      status: 'unverified',
      score: 0,
      provider: 'custom',
      detail: 'Выбран custom Email-API, но URL не указан',
      evidence: { provider: 'custom' },
    };
  }

  const cacheKey = `${provider}:${email.toLowerCase()}`;
  const cached = apiCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now() && fetchFn === globalThis.fetch) {
    return cached.result;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);

  try {
    let url = '';
    const headers = { Accept: 'application/json' };

    if (provider === 'abstract') {
      url = `https://emailvalidation.abstractapi.com/v1/?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
    } else if (provider === 'kickbox') {
      url = `https://api.kickbox.com/v2/verify?email=${encodeURIComponent(email)}&apikey=${encodeURIComponent(apiKey)}`;
    } else if (provider === 'zerobounce') {
      url = `https://api.zerobounce.net/v2/validate?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
    } else if (provider === 'custom') {
      const sep = customUrl.includes('?') ? '&' : '?';
      url = `${customUrl}${sep}email=${encodeURIComponent(email)}`;
      if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    } else {
      return {
        status: 'unverified',
        score: 0,
        provider,
        detail: `Неизвестный провайдер Email-API: ${provider}`,
        evidence: { provider },
      };
    }

    const res = await fetchFn(url, { headers, signal: controller.signal });
    if (!res.ok) {
      return {
        status: 'unverified',
        score: 0,
        provider,
        detail: `Внешний Email-API (${provider}) вернул HTTP ${res.status}`,
        evidence: { provider, httpStatus: res.status },
      };
    }

    const data = await res.json();
    const result = interpretProviderResponse(provider, data);

    if (fetchFn === globalThis.fetch && result.status !== 'unverified') {
      if (apiCache.size > 1000) apiCache.clear();
      apiCache.set(cacheKey, { result, expiresAt: Date.now() + CACHE_TTL_MS });
    }
    return result;
  } catch (err) {
    return {
      status: 'unverified',
      score: 0,
      provider,
      detail: `Внешний Email-API (${provider}) недоступен (${err?.name === 'AbortError' ? 'таймаут' : 'сетевая ошибка'})`,
      evidence: { provider, error: err?.name || 'fetch_error' },
    };
  } finally {
    clearTimeout(timer);
  }
}

function interpretProviderResponse(provider, data) {
  if (!data || typeof data !== 'object') {
    return {
      status: 'unverified',
      score: 0,
      provider,
      detail: `Некорректный ответ внешнего Email-API (${provider})`,
      evidence: { provider },
    };
  }

  let verdict = 'unknown'; // 'deliverable' | 'risky' | 'undeliverable' | 'unknown'
  let reason = '';

  if (provider === 'abstract') {
    const deliv = String(data.deliverability || '').toUpperCase();
    const isDisp = data.is_disposable_email?.value === true;
    const smtpValid = data.is_smtp_valid?.value;
    if (isDisp || deliv === 'UNDELIVERABLE' || smtpValid === false) {
      verdict = 'undeliverable';
      reason = isDisp ? 'одноразовый email' : 'почтовый ящик не существует / недоступен';
    } else if (deliv === 'RISKY' || data.is_catchall_email?.value === true) {
      verdict = 'risky';
      reason = 'catch-all / рискованный домен';
    } else if (deliv === 'DELIVERABLE') {
      verdict = 'deliverable';
      reason = `подтверждён (quality=${data.quality_score ?? 'n/a'})`;
    }
  } else if (provider === 'kickbox') {
    const r = String(data.result || '').toLowerCase();
    if (data.disposable || r === 'undeliverable') {
      verdict = 'undeliverable';
      reason = data.disposable ? 'одноразовый email' : `недоставляемый (${data.reason || 'undeliverable'})`;
    } else if (r === 'risky' || data.accept_all) {
      verdict = 'risky';
      reason = `рискованный (${data.reason || 'accept_all'})`;
    } else if (r === 'deliverable') {
      verdict = 'deliverable';
      reason = `подтверждён (sendex=${data.sendex ?? 'n/a'})`;
    }
  } else if (provider === 'zerobounce') {
    const st = String(data.status || '').toLowerCase();
    if (['invalid', 'spamtrap', 'abuse', 'do_not_mail'].includes(st)) {
      verdict = 'undeliverable';
      reason = `${st}${data.sub_status ? ` (${data.sub_status})` : ''}`;
    } else if (st === 'catch-all') {
      verdict = 'risky';
      reason = 'catch-all домен';
    } else if (st === 'valid') {
      verdict = 'deliverable';
      reason = 'ящик подтверждён ZeroBounce';
    }
  } else if (provider === 'custom') {
    const st = String(data.status || data.result || data.deliverability || '').toLowerCase();
    if (data.valid === false || data.deliverable === false || data.disposable === true || ['invalid', 'undeliverable', 'disposable'].includes(st)) {
      verdict = 'undeliverable';
      reason = data.reason || st || 'отклонён внешним API';
    } else if (st === 'risky' || st === 'catch_all' || st === 'catch-all') {
      verdict = 'risky';
      reason = data.reason || 'рискованный адрес';
    } else if (data.valid === true || data.deliverable === true || ['valid', 'deliverable', 'ok'].includes(st)) {
      verdict = 'deliverable';
      reason = data.reason || 'подтверждён внешним API';
    }
  }

  if (verdict === 'undeliverable') {
    return {
      status: 'fail',
      score: 55,
      provider,
      detail: `Внешний Email-API (${provider}): адрес недействителен — ${reason}`,
      evidence: { provider, verdict, reason },
    };
  }
  if (verdict === 'risky') {
    return {
      status: 'warn',
      score: 18,
      provider,
      detail: `Внешний Email-API (${provider}): рискованный адрес — ${reason}`,
      evidence: { provider, verdict, reason },
    };
  }
  if (verdict === 'deliverable') {
    return {
      status: 'pass',
      score: 0,
      provider,
      detail: `Внешний Email-API (${provider}): ${reason}`,
      evidence: { provider, verdict, reason },
    };
  }
  return {
    status: 'unverified',
    score: 0,
    provider,
    detail: `Внешний Email-API (${provider}): неопределённый результат`,
    evidence: { provider, verdict: 'unknown' },
  };
}
