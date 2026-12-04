import dns from 'node:dns/promises';
import { isDisposableDomain } from '../../data/disposable-domains.js';
import { analyzeGraphCluster, extractGraphEntities } from '../graph.js';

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

async function checkDomainMx(domain, { dnsResolver } = {}) {
  const useCache = !dnsResolver;
  const now = Date.now();
  if (useCache) {
    const cached = mxCache.get(domain);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }
  }

  const resolveMx = dnsResolver?.resolveMx || ((d) => dns.resolveMx(d));
  const resolve4 = dnsResolver?.resolve4 || ((d) => dns.resolve4(d));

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

  let result;
  try {
    const records = await withTimeout(resolveMx(domain));
    if (Array.isArray(records) && records.length > 0) {
      const sorted = [...records].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
      result = { status: 'valid_mx', records: sorted.slice(0, 3).map((r) => r.exchange) };
    } else {
      result = await tryAFallback('NO_MX');
    }
  } catch (err) {
    const code = err?.code || '';
    if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NXDOMAIN') {
      // RFC 5321 fallback: check A record if no MX record
      result = await tryAFallback(code);
    } else {
      result = { status: 'dns_unavailable', code };
    }
  }

  // Do not cache transient DNS outages
  if (useCache && result.status !== 'dns_unavailable') {
    if (mxCache.size > 2000) mxCache.clear();
    mxCache.set(domain, { result, expiresAt: now + 10 * 60 * 1000 });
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

  // 3. MX / DNS verification
  if (settings.enableDnsMxCheck) {
    const mx = await checkDomainMx(parsed.domain, { dnsResolver });
    if (mx.status === 'no_domain' || mx.status === 'no_mx') {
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
    } else if (mx.status === 'dns_unavailable') {
      checks.push({
        id: 'dns_mx',
        title: 'DNS / MX-записи почтового домена',
        status: 'pass',
        score: 0,
        detail: `DNS-проверка пропущена (сеть/резолвер недоступен: ${mx.code || 'timeout'})`,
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
  } else {
    checks.push({
      id: 'dns_mx',
      title: 'DNS / MX-записи почтового домена',
      status: 'pass',
      score: 0,
      detail: 'MX-проверка отключена в настройках',
      evidence: { enabled: false },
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
