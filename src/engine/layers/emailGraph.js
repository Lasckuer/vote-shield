import dns from 'node:dns/promises';
import { isDisposableDomain } from '../../data/disposable-domains.js';
import { analyzeGraphCluster, extractGraphEntities } from '../graph.js';
import { analyzeEmailQuality } from '../emailQuality.js';
import { verifyEmailExternalApi } from '../emailVerifyApi.js';

const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

const DOT_INSENSITIVE_DOMAINS = new Set(['gmail.com', 'googlemail.com']);

const DOMAIN_ALIASES = {
  'googlemail.com': 'gmail.com',
  'ya.ru': 'yandex.ru',
  'yandex.com': 'yandex.ru',
  'yandex.ua': 'yandex.ru',
  'yandex.by': 'yandex.ru',
  'yandex.kz': 'yandex.ru',
  'narod.ru': 'yandex.ru',
  'live.ru': 'outlook.com',
  'hotmail.ru': 'outlook.com',
};

const SUSPICIOUS_ALIAS_DOMAINS = new Set(['googlemail.com']);

// In-memory DNS MX lookup cache (TTL 10 min)
const mxCache = new Map();

export function normalizeEmail(rawEmail) {
  const trimmed = String(rawEmail || '').trim();
  const invalidResult = {
    valid: false,
    rawEmail: trimmed,
    canonicalEmail: trimmed.toLowerCase(),
    domain: '',
    canonicalDomain: '',
    localPart: '',
    hadAliasTrick: false,
    aliasTrickDetails: [],
    prefixPattern: null,
    suspiciousLocalPattern: false,
  };

  if (!EMAIL_REGEX.test(trimmed) || trimmed.length > 254) {
    return invalidResult;
  }

  const lower = trimmed.toLowerCase();
  const atIdx = lower.lastIndexOf('@');
  const rawLocal = lower.slice(0, atIdx);
  const rawDomain = lower.slice(atIdx + 1);

  // RFC 5321/5322 unquoted local-part constraints: max 64 chars, no leading/trailing/consecutive dots
  if (!rawLocal || rawLocal.length > 64 || rawLocal.startsWith('.') || rawLocal.endsWith('.') || rawLocal.includes('..')) {
    return invalidResult;
  }

  const canonicalDomain = DOMAIN_ALIASES[rawDomain] || rawDomain;

  let canonicalLocal = rawLocal;
  const aliasTrickDetails = [];

  if (canonicalDomain !== rawDomain && SUSPICIOUS_ALIAS_DOMAINS.has(rawDomain)) {
    aliasTrickDetails.push(`домен-алиас ${rawDomain} -> ${canonicalDomain}`);
  }

  // Strip +subaddress (require at least 1 char before '+'; leading '+' like "+foo@gmail.com" is invalid)
  if (canonicalLocal.includes('+')) {
    const plusIdx = canonicalLocal.indexOf('+');
    if (plusIdx === 0) {
      return invalidResult;
    }
    const tag = canonicalLocal.slice(plusIdx);
    canonicalLocal = canonicalLocal.slice(0, plusIdx);
    aliasTrickDetails.push(`удалён plus-алиас "${tag}"`);
  }

  // Yahoo uses '-' for disposable aliases
  if ((rawDomain === 'yahoo.com' || rawDomain.startsWith('yahoo.')) && canonicalLocal.includes('-')) {
    const dashIdx = canonicalLocal.indexOf('-');
    if (dashIdx > 0) {
      aliasTrickDetails.push(`удалён yahoo-алиас "${canonicalLocal.slice(dashIdx)}"`);
      canonicalLocal = canonicalLocal.slice(0, dashIdx);
    }
  }

  // Gmail ignores dots in local part; canonicalize always, flag as suspicious alias trick only if excessive obfuscation (>= 3 dots)
  if (DOT_INSENSITIVE_DOMAINS.has(rawDomain) && canonicalLocal.includes('.')) {
    const dotCount = (canonicalLocal.match(/\./g) || []).length;
    canonicalLocal = canonicalLocal.replace(/\./g, '');
    if (dotCount >= 3) {
      aliasTrickDetails.push(`избыточные точки (${dotCount}) в локальной части Gmail`);
    }
  }

  // Yandex Mail treats dots and hyphens as equivalent aliases (ivan-petrov@yandex.ru === ivan.petrov@yandex.ru)
  if (canonicalDomain === 'yandex.ru' && canonicalLocal.includes('-')) {
    canonicalLocal = canonicalLocal.replace(/-/g, '.');
  }

  if (!canonicalLocal) {
    return invalidResult;
  }

  const canonicalEmail = `${canonicalLocal}@${canonicalDomain}`;

  // Detect sequential numbered prefix pattern like "voter01@...", "ivan_23@..."
  let prefixPattern = null;
  const seqMatch = canonicalLocal.match(/^([a-z]{3,})[._-]?(\d{1,5})$/);
  if (seqMatch) {
    prefixPattern = `${seqMatch[1]}*@${canonicalDomain}`;
  }

  // High digit/entropy bot-generated local part heuristic
  const digits = (canonicalLocal.match(/\d/g) || []).length;
  const suspiciousLocalPattern =
    (canonicalLocal.length >= 10 && digits / canonicalLocal.length >= 0.65) ||
    /^(?:test|bot|fake|spam|user|vote|voter|acc|account)[._-]?\d{2,}$/i.test(canonicalLocal);

  return {
    valid: true,
    rawEmail: trimmed,
    canonicalEmail,
    domain: rawDomain,
    canonicalDomain,
    localPart: canonicalLocal,
    hadAliasTrick: aliasTrickDetails.length > 0,
    aliasTrickDetails,
    prefixPattern,
    suspiciousLocalPattern,
  };
}

export async function checkDomainMx(domain, { dnsResolver, checkAuthTxt = true } = {}) {
  const useCache = !dnsResolver;
  const cacheKey = `${domain}|${checkAuthTxt ? 'auth' : 'mx'}`;
  const now = Date.now();
  if (useCache) {
    const cached = mxCache.get(cacheKey);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }
  }

  const resolveMx = dnsResolver?.resolveMx || ((d) => dns.resolveMx(d));
  const resolve4 = dnsResolver?.resolve4 || ((d) => dns.resolve4(d));
  const resolveTxt = dnsResolver
    ? typeof dnsResolver.resolveTxt === 'function'
      ? dnsResolver.resolveTxt
      : null
    : (d) => dns.resolveTxt(d);

  const withTimeout = (promise, ms = 1500) =>
    Promise.race([
      promise,
      new Promise((_, reject) => setTimeout(() => reject(Object.assign(new Error('DNS_TIMEOUT'), { code: 'ETIMEOUT' })), ms)),
    ]);

  const tryAFallback = async (fallbackCode) => {
    try {
      const aRecs = await withTimeout(resolve4(domain), 1000);
      if (Array.isArray(aRecs) && aRecs.length > 0) {
        return { status: 'a_fallback', records: aRecs.slice(0, 2) };
      }
      return { status: 'no_domain', code: fallbackCode };
    } catch (errA) {
      const codeA = errA?.code || fallbackCode;
      if (codeA === 'ENODATA' || codeA === 'ENOTFOUND' || codeA === 'NXDOMAIN' || codeA === 'NO_MX') {
        return { status: 'no_domain', code: codeA };
      }
      return { status: 'dns_unavailable', code: codeA };
    }
  };

  const lookupTxtSafe = async (host) => {
    if (!resolveTxt) return { status: 'unverified', records: [] };
    try {
      const raw = await withTimeout(resolveTxt(host), 1500);
      const flat = (Array.isArray(raw) ? raw : []).map((chunks) =>
        Array.isArray(chunks) ? chunks.join('') : String(chunks || '')
      );
      return { status: 'ok', records: flat };
    } catch (err) {
      const code = err?.code || '';
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NXDOMAIN') {
        return { status: 'missing', records: [], code };
      }
      return { status: 'unavailable', records: [], code };
    }
  };

  const mxPromise = (async () => {
    try {
      const records = await withTimeout(resolveMx(domain));
      if (Array.isArray(records) && records.length > 0) {
        // RFC 7505 Null MX: single record with exchange "." or "" explicitly states domain accepts NO mail
        const validRecords = records.filter((r) => {
          const ex = String(r?.exchange || '').trim();
          return ex.length > 0 && ex !== '.';
        });
        if (validRecords.length === 0) {
          return { status: 'null_mx', code: 'NULL_MX', records: [] };
        }
        const sorted = [...validRecords].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
        return { status: 'valid_mx', records: sorted.slice(0, 3).map((r) => r.exchange) };
      }
      return tryAFallback('NO_MX');
    } catch (err) {
      const code = err?.code || '';
      if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NXDOMAIN') {
        return tryAFallback(code);
      }
      return { status: 'dns_unavailable', code };
    }
  })();

  const [mxRes, spfTxt, dmarcTxt] = await Promise.all([
    mxPromise,
    checkAuthTxt && resolveTxt ? lookupTxtSafe(domain) : Promise.resolve({ status: 'unverified', records: [] }),
    checkAuthTxt && resolveTxt ? lookupTxtSafe(`_dmarc.${domain}`) : Promise.resolve({ status: 'unverified', records: [] }),
  ]);

  const spfRecord = spfTxt.records.find((r) => /^v=spf1\b/i.test(r.trim())) || null;
  const dmarcRecord = dmarcTxt.records.find((r) => /^v=DMARC1\b/i.test(r.trim())) || null;
  const spfRejectAll = Boolean(spfRecord && /^v=spf1\s+-all$/i.test(spfRecord.trim()));

  const result = {
    ...mxRes,
    auth: {
      checked: Boolean(checkAuthTxt && resolveTxt),
      unavailable: spfTxt.status === 'unavailable' && dmarcTxt.status === 'unavailable',
      hasSpf: Boolean(spfRecord),
      spfRejectAll,
      spfRecord: spfRecord ? spfRecord.slice(0, 140) : null,
      hasDmarc: Boolean(dmarcRecord),
      dmarcRecord: dmarcRecord ? dmarcRecord.slice(0, 140) : null,
    },
  };

  // Do not cache transient DNS outages
  if (useCache && result.status !== 'dns_unavailable') {
    if (mxCache.size > 2000) mxCache.clear();
    mxCache.set(cacheKey, { result, expiresAt: now + 10 * 60 * 1000 });
  }
  return result;
}

export async function runEmailGraphLayer({
  body,
  repo,
  settings,
  networkContext,
  fingerprintContext,
  storageContext,
  dnsResolver,
  fetchFn = globalThis.fetch,
  emailOtpResult = null,
}) {
  const checks = [];
  let rawScore = 0;

  const parsed = normalizeEmail(body.email);

  // 1. Email syntax validation
  if (!parsed.valid) {
    rawScore += 65;
    checks.push({
      id: 'email_syntax',
      title: 'Синтаксис и структура email',
      status: 'fail',
      score: 65,
      detail: `Некорректный формат email: "${parsed.rawEmail || '(пусто)'}"`,
      evidence: { rawEmail: parsed.rawEmail },
    });
    return {
      id: 'email_graph',
      rawScore: Math.min(100, rawScore),
      checks,
      context: { parsed, entities: [], graphAnalysis: null },
    };
  }

  checks.push({
    id: 'email_syntax',
    title: 'Синтаксис и нормализация алиасов',
    status: parsed.hadAliasTrick ? 'warn' : 'pass',
    score: parsed.hadAliasTrick ? 10 : 0,
    detail: parsed.hadAliasTrick
      ? `Обнаружен алиас (${parsed.aliasTrickDetails.join(', ')}) -> канонический: ${parsed.canonicalEmail}`
      : `Корректный email -> канонический: ${parsed.canonicalEmail}`,
    evidence: {
      rawEmail: parsed.rawEmail,
      canonicalEmail: parsed.canonicalEmail,
      aliasTrickDetails: parsed.aliasTrickDetails,
    },
  });
  if (parsed.hadAliasTrick) rawScore += 10;

  // 1b. Random / gibberish / junk / typosquat email detector
  if (settings.enableEmailQualityCheck !== false) {
    const quality = analyzeEmailQuality(parsed);
    if (quality.status === 'fail' || quality.status === 'warn') {
      rawScore += quality.score;
      checks.push({
        id: 'email_authenticity',
        title: 'Проверка реальности адреса (детектор рандомных/мусорных почт)',
        status: quality.status,
        score: quality.score,
        detail: `Подозрительный или случайный адрес: ${quality.reasons.join('; ')}`,
        evidence: { reasons: quality.reasons, localPart: parsed.localPart, domain: parsed.domain },
      });
    } else {
      checks.push({
        id: 'email_authenticity',
        title: 'Проверка реальности адреса (детектор рандомных/мусорных почт)',
        status: 'pass',
        score: 0,
        detail: `Имя и домен почты выглядят реалистично (${parsed.rawEmail})`,
        evidence: { localPart: parsed.localPart, domain: parsed.domain },
      });
    }
  } else {
    checks.push({
      id: 'email_authenticity',
      title: 'Проверка реальности адреса (детектор рандомных/мусорных почт)',
      status: 'unverified',
      score: 0,
      detail: 'Детектор рандомных/мусорных почт отключён в настройках',
      evidence: { enabled: false },
    });
  }

  // 2. Disposable / temporary email domain check
  if (isDisposableDomain(parsed.domain) || isDisposableDomain(parsed.canonicalDomain)) {
    const pts = 55;
    rawScore += pts;
    checks.push({
      id: 'disposable_email',
      title: 'Проверка на одноразовый (временный) почтовый домен',
      status: 'fail',
      score: pts,
      detail: `Домен "${parsed.domain}" находится в базе одноразовых почтовых сервисов`,
      evidence: { domain: parsed.domain },
    });
  } else {
    checks.push({
      id: 'disposable_email',
      title: 'Проверка на одноразовый (временный) почтовый домен',
      status: 'pass',
      score: 0,
      detail: `Домен "${parsed.domain}" не входит в список временных почт`,
      evidence: { domain: parsed.domain },
    });
  }

  // 3. MX / DNS + SPF / DMARC and 3c. Optional external Email Verification API (in parallel to keep Vercel latency low)
  const [mx, apiCheck] = await Promise.all([
    settings.enableDnsMxCheck ? checkDomainMx(parsed.domain, { dnsResolver, checkAuthTxt: true }) : Promise.resolve(null),
    verifyEmailExternalApi(parsed.rawEmail, settings, { fetchFn }),
  ]);

  if (settings.enableDnsMxCheck && mx) {
    if (mx.status === 'null_mx') {
      const pts = 55;
      rawScore += pts;
      checks.push({
        id: 'dns_mx',
        title: 'DNS / MX-записи почтового домена',
        status: 'fail',
        score: pts,
        detail: `Домен "${parsed.domain}" публикует Null MX (RFC 7505) — приём почты явно запрещён`,
        evidence: mx,
      });
    } else if (mx.status === 'no_domain' || mx.status === 'no_mx') {
      const pts = 45;
      rawScore += pts;
      checks.push({
        id: 'dns_mx',
        title: 'DNS / MX-записи почтового домена',
        status: 'fail',
        score: pts,
        detail: `У домена "${parsed.domain}" отсутствуют действующие MX/DNS-записи (${mx.code || mx.status})`,
        evidence: mx,
      });
    } else if (mx.status === 'a_fallback' && settings.strictEmailDns) {
      const pts = 40;
      rawScore += pts;
      checks.push({
        id: 'dns_mx',
        title: 'DNS / MX-записи почтового домена',
        status: 'fail',
        score: pts,
        detail: `Строгий режим DNS: у домена "${parsed.domain}" нет MX-записей (найдена только A-запись ${mx.records.join(', ')})`,
        evidence: mx,
      });
    } else if (mx.status === 'dns_unavailable') {
      checks.push({
        id: 'dns_mx',
        title: 'DNS / MX-записи почтового домена',
        status: 'unverified',
        score: 0,
        detail: `Не проверено: DNS-резолвер недоступен (${mx.code || 'timeout'})`,
        evidence: mx,
      });
    } else {
      checks.push({
        id: 'dns_mx',
        title: 'DNS / MX-записи почтового домена',
        status: 'pass',
        score: 0,
        detail:
          mx.status === 'valid_mx'
            ? `Найдены MX-записи: ${mx.records.join(', ')}`
            : `Подтверждена A-запись домена (${mx.records.join(', ')})`,
        evidence: mx,
      });
    }

    // 3b. SPF / DMARC domain authenticity check
    const auth = mx.auth;
    if (!auth?.checked || auth.unavailable || mx.status === 'dns_unavailable') {
      checks.push({
        id: 'email_dns_auth',
        title: 'Почтовая инфраструктура домена (SPF / DMARC)',
        status: 'unverified',
        score: 0,
        detail: 'Не проверено: TXT-записи SPF/DMARC не удалось запросить',
        evidence: auth || {},
      });
    } else if (mx.status === 'no_domain' || mx.status === 'null_mx') {
      checks.push({
        id: 'email_dns_auth',
        title: 'Почтовая инфраструктура домена (SPF / DMARC)',
        status: 'fail',
        score: 15,
        detail: `Домен "${parsed.domain}" не имеет действующей почтовой инфраструктуры (SPF/DMARC отсутствуют)`,
        evidence: auth,
      });
      rawScore += 15;
    } else if (auth.spfRejectAll) {
      const pts = 35;
      rawScore += pts;
      checks.push({
        id: 'email_dns_auth',
        title: 'Почтовая инфраструктура домена (SPF / DMARC)',
        status: 'fail',
        score: pts,
        detail: `Домен "${parsed.domain}" запрещает отправку почты (запись "v=spf1 -all" — припаркованный или непочтовый домен)`,
        evidence: auth,
      });
    } else if (!auth.hasSpf && !auth.hasDmarc) {
      const pts = settings.strictEmailDns ? 30 : 15;
      rawScore += pts;
      checks.push({
        id: 'email_dns_auth',
        title: 'Почтовая инфраструктура домена (SPF / DMARC)',
        status: settings.strictEmailDns ? 'fail' : 'warn',
        score: pts,
        detail: `У домена "${parsed.domain}" отсутствуют и SPF, и DMARC записи (признак фиктивного или непочтового домена)`,
        evidence: auth,
      });
    } else {
      checks.push({
        id: 'email_dns_auth',
        title: 'Почтовая инфраструктура домена (SPF / DMARC)',
        status: 'pass',
        score: 0,
        detail: `Подтверждены записи домена: SPF=${auth.hasSpf ? 'да' : 'нет'}, DMARC=${auth.hasDmarc ? 'да' : 'нет'}`,
        evidence: auth,
      });
    }
  } else {
    checks.push({
      id: 'dns_mx',
      title: 'DNS / MX-записи почтового домена',
      status: 'unverified',
      score: 0,
      detail: 'Не проверено: MX/DNS-проверка отключена в настройках',
      evidence: { enabled: false },
    });
  }

  // 3c. Optional external Email Verification API (already awaited in parallel with DNS above)
  if (apiCheck.score > 0) rawScore += apiCheck.score;
  checks.push({
    id: 'email_api',
    title: 'Внешний Email-API (проверка существования ящика)',
    status: apiCheck.status,
    score: apiCheck.score,
    detail: apiCheck.detail,
    evidence: apiCheck.evidence,
  });

  // 3d. 6-digit Email OTP ownership verification
  if (settings.requireEmailOtp) {
    if (emailOtpResult && emailOtpResult.status === 'verified') {
      checks.push({
        id: 'email_otp',
        title: 'Подтверждение владения почтой (6-значный код)',
        status: 'pass',
        score: 0,
        detail: emailOtpResult.detail || `Владение почтой ${parsed.canonicalEmail} подтверждено 6-значным кодом`,
        evidence: { verified: true, otpId: emailOtpResult.otpId || null },
      });
    } else {
      const pts = 70;
      rawScore += pts;
      checks.push({
        id: 'email_otp',
        title: 'Подтверждение владения почтой (6-значный код)',
        status: 'fail',
        score: pts,
        detail: emailOtpResult?.reason || 'Отсутствует подтверждение почты 6-значным кодом',
        evidence: { verified: false, code: emailOtpResult?.code || 'missing_otp' },
      });
    }
  } else {
    checks.push({
      id: 'email_otp',
      title: 'Подтверждение владения почтой (6-значный код)',
      status: 'unverified',
      score: 0,
      detail: 'Не проверено: обязательный 6-значный код на почту отключён (включается в настройках SMTP)',
      evidence: { required: false },
    });
  }

  // 4. Canonical email duplicate check & 5. Graph / pattern analysis (in parallel)
  const entities = extractGraphEntities({
    canonicalEmail: parsed.canonicalEmail,
    ip: networkContext?.ip,
    subnet: networkContext?.subnet,
    deviceHash: fingerprintContext?.deviceHash,
    canvasHash: fingerprintContext?.canvasHash,
    storageToken: storageContext?.storageToken,
    cookieToken: storageContext?.cookieToken,
    emailPrefixPattern: parsed.prefixPattern,
  });

  const [duplicateVotes, graphAnalysis, rawPatternMatches] = await Promise.all([
    repo.findVotesByCanonicalEmail(parsed.canonicalEmail),
    analyzeGraphCluster(repo, entities, parsed.canonicalEmail),
    parsed.prefixPattern ? repo.findVotesByPrefixPattern(parsed.prefixPattern) : Promise.resolve([]),
  ]);

  if (duplicateVotes.length > 0) {
    const pts = 65;
    rawScore += pts;
    const isAliasBypass = parsed.rawEmail.toLowerCase() !== duplicateVotes[0].raw_email.toLowerCase();
    checks.push({
      id: 'canonical_duplicate',
      title: 'Уникальность канонического email',
      status: 'fail',
      score: pts,
      detail: isAliasBypass
        ? `Попытка обхода через алиас! "${parsed.rawEmail}" сводится к "${parsed.canonicalEmail}", уже голосовавшему как "${duplicateVotes[0].raw_email}"`
        : `Email "${parsed.canonicalEmail}" уже участвовал в голосовании (${duplicateVotes.length} раз)`,
      evidence: {
        canonicalEmail: parsed.canonicalEmail,
        isAliasBypass,
        priorVotes: duplicateVotes.slice(0, 5).map((v) => ({ id: v.id, rawEmail: v.raw_email })),
      },
    });
  } else {
    checks.push({
      id: 'canonical_duplicate',
      title: 'Уникальность канонического email',
      status: 'pass',
      score: 0,
      detail: `Канонический email "${parsed.canonicalEmail}" ранее не голосовал`,
      evidence: { canonicalEmail: parsed.canonicalEmail },
    });
  }

  // 5. Sequential/bot email pattern + Multi-hop Entity Relation Graph
  const patternMatches = rawPatternMatches.filter((v) => v.canonical_email !== parsed.canonicalEmail);

  const graphIssues = [];
  let graphPts = 0;

  if (graphAnalysis.linkedEmails.length > 0) {
    const linkPts = graphAnalysis.linkedEmails.length >= 2 ? 40 : 25;
    graphPts += linkPts;
    const sharedLabels = graphAnalysis.sharedAttributes.map((a) => `${a.type}:${a.label}`).slice(0, 4).join(', ');
    graphIssues.push(
      `Связь в графе с ${graphAnalysis.linkedEmails.length} др. аккаунт(ами) (${graphAnalysis.linkedEmails.slice(0, 3).join(', ')}) через [${sharedLabels || 'многошаговую цепочку'}]`
    );
  }
  if (patternMatches.length >= 2) {
    graphPts += 25;
    graphIssues.push(`Серийный паттерн почт "${parsed.prefixPattern}" (${patternMatches.length + 1} похожих адресов)`);
  } else if (parsed.suspiciousLocalPattern) {
    graphPts += 12;
    graphIssues.push('Подозрительный сгенерированный шаблон имени почты');
  }

  if (graphIssues.length > 0) {
    rawScore += graphPts;
    checks.push({
      id: 'relation_graph',
      title: 'Граф связей аккаунтов и серийные паттерны',
      status: graphPts >= 25 ? 'fail' : 'warn',
      score: graphPts,
      detail: graphIssues.join('; '),
      evidence: {
        clusterSize: graphAnalysis.clusterSize,
        linkedEmails: graphAnalysis.linkedEmails.slice(0, 8),
        sharedAttributes: graphAnalysis.sharedAttributes.slice(0, 6),
        patternMatchCount: patternMatches.length,
        prefixPattern: parsed.prefixPattern,
      },
    });
  } else {
    checks.push({
      id: 'relation_graph',
      title: 'Граф связей аккаунтов и серийные паттерны',
      status: 'pass',
      score: 0,
      detail: 'Изолированный узел графа: связей с другими аккаунтами не обнаружено',
      evidence: { clusterSize: 1, linkedEmails: [], prefixPattern: parsed.prefixPattern },
    });
  }

  return {
    id: 'email_graph',
    rawScore: Math.min(100, rawScore),
    checks,
    context: {
      parsed,
      entities,
      graphAnalysis,
    },
  };
}
