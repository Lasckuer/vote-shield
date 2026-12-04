// Optional external Email Verification API adapter (AbstractAPI Validation/Reputation, Kickbox, ZeroBounce US/EU, or custom JSON endpoint).
import crypto from 'node:crypto';

const apiCache = new Map();
const providerEndpointHints = new Map(); // `${provider}:${keyHash}` -> 'abstract_reputation' | 'zerobounce_eu'
const CACHE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_TIMEOUT_MS = 8000;

export function clearEmailApiCache() {
  apiCache.clear();
  providerEndpointHints.clear();
}

function hashKey(apiKey) {
  return apiKey ? crypto.createHash('sha256').update(apiKey).digest('hex').slice(0, 12) : 'nokey';
}

function maskSecret(text, secret) {
  let out = String(text || '');
  if (secret && secret.length >= 4) {
    out = out.split(secret).join('***');
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret) {
      out = out.split(encoded).join('***');
    }
  }
  return out.replace(/\s+/g, ' ').trim().slice(0, 180);
}

async function readResponsePayload(res) {
  if (typeof res.text === 'function') {
    const rawText = await res.text();
    const trimmed = String(rawText || '').trim();
    if (!trimmed) return { data: null, text: '' };
    try {
      return { data: JSON.parse(trimmed), text: trimmed };
    } catch {
      return { data: null, text: trimmed };
    }
  }
  if (typeof res.json === 'function') {
    const data = await res.json();
    return { data, text: '' };
  }
  return { data: null, text: '' };
}

function extractApiErrorMessage(data, text, apiKey) {
  const raw =
    (data && typeof data === 'object'
      ? data.error?.message ||
        (typeof data.error === 'string' ? data.error : '') ||
        data.message ||
        data.detail ||
        data.error_description ||
        ''
      : '') || text;
  return maskSecret(raw, apiKey);
}

function makeCacheKey(provider, customUrl, apiKey, email) {
  return `${provider}:${customUrl}:${hashKey(apiKey)}:${email.toLowerCase()}`;
}

function isLikelyZeroBounceRegionOrKeyError(httpStatus, payload) {
  if ([401, 403].includes(Number(httpStatus))) return true;
  const errStr = String(payload?.data?.error || '').toLowerCase();
  if (!errStr) return false;
  if (errStr.includes('credit') || errStr.includes('invalid email')) return false;
  return errStr.includes('invalid') || errStr.includes('api key') || errStr.includes('region') || errStr.includes('unauthorized');
}

export async function verifyEmailExternalApi(
  email,
  settings = {},
  { fetchFn = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS, bypassCache = false } = {}
) {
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

  const keyHash = hashKey(apiKey);
  const hintKey = `${provider}:${keyHash}`;
  const cacheKey = makeCacheKey(provider, customUrl, apiKey, email);
  if (!bypassCache && fetchFn === globalThis.fetch) {
    const cached = apiCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.result;
    }
  }

  const controller = new AbortController();
  const effectiveTimeout = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) >= 500 ? Number(timeoutMs) : DEFAULT_TIMEOUT_MS;
  const timer = setTimeout(() => controller.abort(), effectiveTimeout);

  try {
    let url = '';
    const headers = { Accept: 'application/json' };
    let endpointVariant = provider;
    const savedHint = fetchFn === globalThis.fetch ? providerEndpointHints.get(hintKey) : null;

    if (provider === 'abstract') {
      if (savedHint === 'abstract_reputation') {
        url = `https://emailreputation.abstractapi.com/v1/?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
        endpointVariant = 'abstract_reputation';
      } else {
        url = `https://emailvalidation.abstractapi.com/v1/?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
        endpointVariant = 'abstract_validation';
      }
    } else if (provider === 'abstract_reputation') {
      url = `https://emailreputation.abstractapi.com/v1/?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
      endpointVariant = 'abstract_reputation';
    } else if (provider === 'kickbox') {
      url = `https://api.kickbox.com/v2/verify?email=${encodeURIComponent(email)}&apikey=${encodeURIComponent(apiKey)}`;
    } else if (provider === 'zerobounce') {
      const zbHost = savedHint === 'zerobounce_eu' ? 'api-eu.zerobounce.net' : 'api.zerobounce.net';
      // ZeroBounce v2 requires the ip_address parameter key to be present (even when empty)
      url = `https://${zbHost}/v2/validate?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}&ip_address=`;
      endpointVariant = savedHint === 'zerobounce_eu' ? 'zerobounce_eu' : 'zerobounce';
    } else if (provider === 'custom') {
      const hasEmailToken = customUrl.includes('{email}');
      const hasKeyToken = customUrl.includes('{api_key}');
      url = customUrl
        .replace(/\{email\}/g, encodeURIComponent(email))
        .replace(/\{api_key\}/g, encodeURIComponent(apiKey));
      if (!hasEmailToken) {
        const sep = url.includes('?') ? '&' : '?';
        url = `${url}${sep}email=${encodeURIComponent(email)}`;
      }
      if (apiKey && !hasKeyToken) {
        headers.Authorization = `Bearer ${apiKey}`;
      }
    } else {
      return {
        status: 'unverified',
        score: 0,
        provider,
        detail: `Неизвестный провайдер Email-API: ${provider}`,
        evidence: { provider },
      };
    }

    let res = await fetchFn(url, { headers, signal: controller.signal });
    let payload = await readResponsePayload(res).catch(() => ({ data: null, text: '' }));

    // AbstractAPI issues separate keys for legacy Email Validation vs newer Email Reputation API:
    // if primary endpoint rejects the key (401/403/404), automatically retry the alternate endpoint.
    if (provider === 'abstract' && !res.ok && [401, 403, 404].includes(Number(res.status))) {
      const origStatus = Number(res.status);
      const origErrMsg = extractApiErrorMessage(payload.data, payload.text, apiKey);
      const altVariant = endpointVariant === 'abstract_reputation' ? 'abstract_validation' : 'abstract_reputation';
      const altHost = altVariant === 'abstract_reputation' ? 'emailreputation.abstractapi.com' : 'emailvalidation.abstractapi.com';
      const altUrl = `https://${altHost}/v1/?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}`;
      const altRes = await fetchFn(altUrl, { headers, signal: controller.signal });
      const altPayload = await readResponsePayload(altRes).catch(() => ({ data: null, text: '' }));
      if (altRes.ok) {
        res = altRes;
        payload = altPayload;
        endpointVariant = altVariant;
        if (fetchFn === globalThis.fetch) providerEndpointHints.set(hintKey, altVariant);
      } else {
        // Preserve original 403/422/429 quota/permission error instead of masking it with alternate endpoint's 401
        const altStatus = Number(altRes.status);
        const altErrMsg = extractApiErrorMessage(altPayload.data, altPayload.text, apiKey);
        const keepOrig = origStatus === 403 && altStatus === 401 && origErrMsg;
        const chosenStatus = keepOrig ? origStatus : altStatus;
        const chosenErr = keepOrig ? origErrMsg : altErrMsg || origErrMsg;
        return {
          status: 'unverified',
          score: 0,
          provider,
          detail: `Внешний Email-API (abstract) вернул HTTP ${chosenStatus}${chosenErr ? `: ${chosenErr}` : ''}`,
          evidence: { provider, httpStatus: chosenStatus, error: chosenErr || undefined },
        };
      }
    }

    // ZeroBounce EU data-residency accounts require api-eu.zerobounce.net instead of api.zerobounce.net
    if (
      provider === 'zerobounce' &&
      endpointVariant !== 'zerobounce_eu' &&
      isLikelyZeroBounceRegionOrKeyError(res.status, payload)
    ) {
      const euUrl = `https://api-eu.zerobounce.net/v2/validate?api_key=${encodeURIComponent(apiKey)}&email=${encodeURIComponent(email)}&ip_address=`;
      const euRes = await fetchFn(euUrl, { headers, signal: controller.signal });
      const euPayload = await readResponsePayload(euRes).catch(() => ({ data: null, text: '' }));
      if (euRes.ok && !euPayload.data?.error) {
        res = euRes;
        payload = euPayload;
        endpointVariant = 'zerobounce_eu';
        if (fetchFn === globalThis.fetch) providerEndpointHints.set(hintKey, 'zerobounce_eu');
      }
    }

    if (!res.ok) {
      const errMsg = extractApiErrorMessage(payload.data, payload.text, apiKey);
      return {
        status: 'unverified',
        score: 0,
        provider,
        detail: `Внешний Email-API (${provider}) вернул HTTP ${res.status}${errMsg ? `: ${errMsg}` : ''}`,
        evidence: { provider, httpStatus: res.status, error: errMsg || undefined },
      };
    }

    const result = interpretProviderResponse(provider, payload.data, {
      rawText: payload.text,
      apiKey,
      endpointVariant,
    });

    if (!bypassCache && fetchFn === globalThis.fetch && result.status !== 'unverified') {
      if (apiCache.size > 1000) apiCache.clear();
      apiCache.set(cacheKey, { result, expiresAt: Date.now() + CACHE_TTL_MS });
    }
    return result;
  } catch (err) {
    const isTimeout = err?.name === 'AbortError' || err?.name === 'TimeoutError';
    const errDetail = isTimeout ? `таймаут (${Math.round(effectiveTimeout / 1000)} сек)` : maskSecret(err?.message || 'сетевая ошибка', apiKey);
    return {
      status: 'unverified',
      score: 0,
      provider,
      detail: `Внешний Email-API (${provider}) недоступен (${errDetail})`,
      evidence: { provider, error: err?.name || 'fetch_error' },
    };
  } finally {
    clearTimeout(timer);
  }
}

function interpretProviderResponse(provider, data, { rawText = '', apiKey = '', endpointVariant = provider } = {}) {
  // Handle plain-text responses for custom endpoints (e.g. "ok", "invalid", "disposable")
  if ((!data || typeof data !== 'object') && provider === 'custom' && rawText) {
    const lower = rawText.trim().toLowerCase();
    if (['invalid', 'undeliverable', 'disposable', 'bad', 'false', 'fail'].includes(lower)) {
      return {
        status: 'fail',
        score: 55,
        provider,
        detail: `Внешний Email-API (custom): адрес недействителен — ${lower}`,
        evidence: { provider, verdict: 'undeliverable', reason: lower },
      };
    }
    if (['ok', 'valid', 'deliverable', 'true', 'pass'].includes(lower)) {
      return {
        status: 'pass',
        score: 0,
        provider,
        detail: `Внешний Email-API (custom): подтверждён (${lower})`,
        evidence: { provider, verdict: 'deliverable', reason: lower },
      };
    }
  }

  if (!data || typeof data !== 'object') {
    return {
      status: 'unverified',
      score: 0,
      provider,
      detail: `Некорректный ответ внешнего Email-API (${provider})`,
      evidence: { provider },
    };
  }

  // Surface explicit provider API errors returned with HTTP 200 (e.g. ZeroBounce invalid key / no credits, Kickbox success=false)
  if (data.error || data.success === false) {
    const errMsg = extractApiErrorMessage(data, rawText, apiKey) || 'ошибка API';
    return {
      status: 'unverified',
      score: 0,
      provider,
      detail: `Внешний Email-API (${provider}) вернул ошибку: ${errMsg}`,
      evidence: { provider, error: errMsg },
    };
  }

  let verdict = 'unknown'; // 'deliverable' | 'risky' | 'undeliverable' | 'unknown'
  let reason = '';

  if (provider === 'abstract' || provider === 'abstract_reputation') {
    // Support BOTH AbstractAPI Email Validation v1 AND Email Reputation v1 response formats
    if (data.email_deliverability && typeof data.email_deliverability === 'object') {
      const ed = data.email_deliverability;
      const eq = data.email_quality && typeof data.email_quality === 'object' ? data.email_quality : {};
      const er = data.email_risk && typeof data.email_risk === 'object' ? data.email_risk : {};
      const st = String(ed.status || '').toLowerCase();
      const isDisp = eq.is_disposable === true;
      const isCatchall = eq.is_catchall === true || ed.is_catchall_email === true;
      const smtpValid = ed.is_smtp_valid;
      const formatValid = ed.is_format_valid;
      const mxValid = ed.is_mx_valid;

      if (isDisp || st === 'undeliverable' || formatValid === false || mxValid === false) {
        verdict = 'undeliverable';
        reason = isDisp
          ? 'одноразовый email'
          : ed.status_detail || 'почтовый ящик не существует / недоступен';
      } else if (st === 'risky' || isCatchall || String(er.address_risk_status || '').toLowerCase() === 'high') {
        verdict = 'risky';
        reason = isCatchall ? 'catch-all домен' : `рискованный адрес (${ed.status_detail || er.address_risk_status || 'risky'})`;
      } else if (st === 'deliverable') {
        verdict = 'deliverable';
        reason = `подтверждён${eq.score !== undefined ? ` (score=${eq.score})` : ''}`;
      } else if (!st && smtpValid === false) {
        verdict = 'undeliverable';
        reason = ed.status_detail || 'почтовый ящик не существует / недоступен';
      } else if (st === 'unknown') {
        reason = ed.status_detail || 'unknown';
      }
    } else {
      const deliv = String(data.deliverability || '').toUpperCase();
      const isDisp = data.is_disposable_email?.value === true;
      const isCatchall = data.is_catchall_email?.value === true;
      const smtpValid = data.is_smtp_valid?.value;
      const formatValid = data.is_valid_format?.value;
      const mxValid = data.is_mx_found?.value ?? data.is_mx_valid?.value;

      if (isDisp || deliv === 'UNDELIVERABLE' || formatValid === false || mxValid === false) {
        verdict = 'undeliverable';
        reason = isDisp ? 'одноразовый email' : 'почтовый ящик не существует / недоступен';
      } else if (deliv === 'RISKY' || isCatchall) {
        verdict = 'risky';
        reason = 'catch-all / рискованный домен';
      } else if (deliv === 'DELIVERABLE') {
        verdict = 'deliverable';
        reason = `подтверждён (quality=${data.quality_score ?? 'n/a'})`;
      } else if (!deliv && smtpValid === false) {
        verdict = 'undeliverable';
        reason = 'почтовый ящик не существует / недоступен';
      }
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
    } else if (st === 'unknown' && data.sub_status) {
      reason = `unknown (${data.sub_status})`;
    }
  } else if (provider === 'custom') {
    const root = data.data && typeof data.data === 'object' ? data.data : data;
    const st = String(
      root.status ||
        root.result ||
        root.deliverability ||
        root.email_deliverability?.status ||
        ''
    ).toLowerCase();
    const isDisp = root.disposable === true || root.is_disposable === true || root.is_disposable_email?.value === true;
    const isInvalid =
      root.valid === false ||
      root.is_valid === false ||
      root.deliverable === false ||
      root.smtp_check === false ||
      isDisp ||
      ['invalid', 'undeliverable', 'disposable', 'spamtrap', 'do_not_mail'].includes(st);
    const isRisky =
      root.accept_all === true ||
      root.catch_all === true ||
      ['risky', 'catch_all', 'catch-all', 'accept_all'].includes(st);
    const isDeliverable =
      root.valid === true ||
      root.is_valid === true ||
      root.deliverable === true ||
      root.smtp_check === true ||
      ['valid', 'deliverable', 'ok'].includes(st);

    if (isInvalid) {
      verdict = 'undeliverable';
      reason = root.reason || (isDisp ? 'одноразовый email' : st || 'отклонён внешним API');
    } else if (isRisky) {
      verdict = 'risky';
      reason = root.reason || 'рискованный / catch-all адрес';
    } else if (isDeliverable) {
      verdict = 'deliverable';
      reason = root.reason || 'подтверждён внешним API';
    }
  }

  if (verdict === 'undeliverable') {
    return {
      status: 'fail',
      score: 55,
      provider,
      detail: `Внешний Email-API (${provider}): адрес недействителен — ${reason}`,
      evidence: { provider, endpointVariant, verdict, reason },
    };
  }
  if (verdict === 'risky') {
    return {
      status: 'warn',
      score: 18,
      provider,
      detail: `Внешний Email-API (${provider}): рискованный адрес — ${reason}`,
      evidence: { provider, endpointVariant, verdict, reason },
    };
  }
  if (verdict === 'deliverable') {
    return {
      status: 'pass',
      score: 0,
      provider,
      detail: `Внешний Email-API (${provider}): ${reason}`,
      evidence: { provider, endpointVariant, verdict, reason },
    };
  }
  const unknownLabel = reason || data.email_deliverability?.status || data.status || data.deliverability || data.result || 'unknown';
  return {
    status: 'unverified',
    score: 0,
    provider,
    detail: `Внешний Email-API (${provider}): неопределённый результат (${unknownLabel})`,
    evidence: { provider, endpointVariant, verdict: 'unknown', reason: unknownLabel },
  };
}
