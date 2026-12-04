import {
  classifyIpLocal,
  extractSubnet,
  isLoopbackOrPrivate,
  isSuspiciousAsnText,
  normalizeIp,
} from '../../data/vpn-cidrs.js';
import { verifyChallenge } from '../challenge.js';

const BOT_UA_REGEX =
  /headlesschrome|playwright|puppeteer|phantomjs|selenium|webdriver|curl\/|wget\/|python-requests|python-urllib|aiohttp|scrapy|httpclient|go-http-client|axios\/|node-fetch|undici|postman|insomnia|bot\b|crawler|spider/i;

export function extractClientIp(req, trustProxyHeaders = true) {
  const headers = req.headers || {};
  const xff = headers['x-forwarded-for'];
  const cfIp = headers['cf-connecting-ip'];
  const realIp = headers['x-real-ip'];
  const remote = req.socket?.remoteAddress || req.ip || '127.0.0.1';

  let ip = remote;
  let proxyHops = [];

  if (trustProxyHeaders) {
    if (cfIp) {
      ip = String(cfIp).trim();
    } else if (xff) {
      proxyHops = String(xff)
        .split(',')
        .map((s) => normalizeIp(s))
        .filter(Boolean);
      if (proxyHops.length > 0) {
        ip = proxyHops[0];
      }
    } else if (realIp) {
      ip = String(realIp).trim();
    }
  }

  return {
    ip: normalizeIp(ip),
    subnet: extractSubnet(ip),
    proxyHops,
    hasProxyHeaders: Boolean(
      headers['via'] ||
        headers['forwarded'] ||
        headers['proxy-connection'] ||
        headers['x-proxy-id'] ||
        proxyHops.length > 1
    ),
  };
}

async function queryExternalIpIntel(ip, settings) {
  if (!settings.geoApiProvider || settings.geoApiProvider === 'none' || isLoopbackOrPrivate(ip)) {
    return null;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  try {
    if (settings.geoApiProvider === 'ip-api') {
      const url = `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,timezone,isp,org,as,proxy,hosting`;
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) return null;
      const data = await res.json();
      if (data.status !== 'success') return null;
      return {
        provider: 'ip-api',
        countryCode: data.countryCode || null,
        timezone: data.timezone || null,
        isp: data.isp || data.org || '',
        asn: data.as || '',
        isProxy: Boolean(data.proxy),
        isHosting: Boolean(data.hosting),
      };
    }
    if (settings.geoApiProvider === 'ipinfo') {
      const tokenParam = settings.geoApiKey ? `?token=${encodeURIComponent(settings.geoApiKey)}` : '';
      const url = `https://ipinfo.io/${encodeURIComponent(ip)}/json${tokenParam}`;
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) return null;
      const data = await res.json();
      return {
        provider: 'ipinfo',
        countryCode: data.country || null,
        timezone: data.timezone || null,
        isp: data.org || '',
        asn: data.org || '',
        isProxy: Boolean(data.privacy?.vpn || data.privacy?.proxy || data.privacy?.tor),
        isHosting: Boolean(data.privacy?.hosting || isSuspiciousAsnText(data.org)),
      };
    }
    return null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function runNetworkLayer({ req, body, repo, settings, secretKey }) {
  const checks = [];
  let rawScore = 0;

  const net = extractClientIp(req, settings.trustProxyHeaders);
  const headers = req.headers || {};
  const ua = String(headers['user-agent'] || '');

  // 1. Single-use PoW challenge verification
  const challengeResult = await verifyChallenge(repo, {
    challenge: body.challenge,
    ip: net.ip,
    secretKey,
    expectedDifficulty: settings.powDifficulty,
  });

  if (challengeResult.ok) {
    checks.push({
      id: 'pow_challenge',
      title: 'Одноразовый серверный PoW-челлендж',
      status: challengeResult.ipMismatch ? 'warn' : 'pass',
      score: challengeResult.ipMismatch ? 15 : 0,
      detail: challengeResult.ipMismatch
        ? `${challengeResult.detail}, но IP изменился между загрузкой и отправкой`
        : challengeResult.detail,
      evidence: { code: challengeResult.code, ipMismatch: challengeResult.ipMismatch },
    });
    if (challengeResult.ipMismatch) rawScore += 15;
  } else {
    checks.push({
      id: 'pow_challenge',
      title: 'Одноразовый серверный PoW-челлендж',
      status: 'fail',
      score: 45,
      detail: challengeResult.detail,
      evidence: { code: challengeResult.code },
    });
    rawScore += 45;
  }

  // 2. Sliding-window rate limit (IP & Subnet)
  const windowMs = Math.max(10, Number(settings.rateLimitWindowSec || 60)) * 1000;
  const sinceMs = Date.now() - windowMs;
  const [recentIpCount, recentSubnetCount] = await Promise.all([
    repo.countRecentVotesByIp(net.ip, sinceMs),
    repo.countRecentVotesBySubnet(net.subnet, sinceMs),
  ]);

  const ipLimitExceeded = recentIpCount >= Number(settings.rateLimitMaxPerIp || 3);
  const subnetLimitExceeded = recentSubnetCount >= Number(settings.rateLimitMaxPerSubnet || 6);

  if (ipLimitExceeded || subnetLimitExceeded) {
    const pts = ipLimitExceeded ? 35 : 22;
    rawScore += pts;
    checks.push({
      id: 'rate_limit',
      title: 'Лимит частоты запросов (IP / подсеть)',
      status: 'fail',
      score: pts,
      detail: ipLimitExceeded
        ? `Превышен лимит для IP ${net.ip}: ${recentIpCount} попыток за ${settings.rateLimitWindowSec}с (лимит ${settings.rateLimitMaxPerIp})`
        : `Всплеск активности в подсети ${net.subnet}: ${recentSubnetCount} попыток за ${settings.rateLimitWindowSec}с`,
      evidence: { ip: net.ip, subnet: net.subnet, recentIpCount, recentSubnetCount },
    });
  } else if (recentIpCount >= 1) {
    rawScore += 10;
    checks.push({
      id: 'rate_limit',
      title: 'Лимит частоты запросов (IP / подсеть)',
      status: 'warn',
      score: 10,
      detail: `Повторная попытка с того же IP ${net.ip} за последнее окно (${recentIpCount} ранее)`,
      evidence: { ip: net.ip, subnet: net.subnet, recentIpCount, recentSubnetCount },
    });
  } else {
    checks.push({
      id: 'rate_limit',
      title: 'Лимит частоты запросов (IP / подсеть)',
      status: 'pass',
      score: 0,
      detail: `Частота в норме (IP: ${net.ip}, подсеть: ${net.subnet})`,
      evidence: { ip: net.ip, subnet: net.subnet, recentIpCount, recentSubnetCount },
    });
  }

  // 3. VPN / Tor / Datacenter CIDR + optional external IP-intel
  const ipClass = classifyIpLocal(net.ip);
  const externalIntel = await queryExternalIpIntel(net.ip, settings);
  const externalRisk =
    externalIntel && (externalIntel.isProxy || externalIntel.isHosting || isSuspiciousAsnText(externalIntel.asn || externalIntel.isp));

  if (ipClass.category === 'tor') {
    rawScore += 45;
    checks.push({
      id: 'ip_reputation',
      title: 'Репутация IP (VPN / Tor / Datacenter)',
      status: 'fail',
      score: 45,
      detail: `Обнаружен выходной узел Tor: ${ipClass.label} (${ipClass.matchedCidr})`,
      evidence: { ipClass, externalIntel },
    });
  } else if (ipClass.category === 'vpn' || ipClass.category === 'datacenter' || externalRisk) {
    const pts = ipClass.category === 'vpn' || externalIntel?.isProxy ? 35 : 30;
    rawScore += pts;
    checks.push({
      id: 'ip_reputation',
      title: 'Репутация IP (VPN / Tor / Datacenter)',
      status: 'fail',
      score: pts,
      detail: externalRisk
        ? `Внешняя проверка (${externalIntel.provider}): обнаружен VPN/хостинг (${externalIntel.isp || externalIntel.asn})`
        : `IP принадлежит ${ipClass.category === 'vpn' ? 'VPN-провайдеру' : 'дата-центру'}: ${ipClass.label}`,
      evidence: { ipClass, externalIntel },
    });
  } else {
    checks.push({
      id: 'ip_reputation',
      title: 'Репутация IP (VPN / Tor / Datacenter)',
      status: 'pass',
      score: 0,
      detail: ipClass.category === 'local' ? `Локальный адрес (${net.ip})` : `IP не найден в списках VPN/Tor/DC (${net.ip})`,
      evidence: { ipClass, externalIntel },
    });
  }

  // 4. Proxy headers anomaly
  if (net.hasProxyHeaders) {
    rawScore += 18;
    checks.push({
      id: 'proxy_headers',
      title: 'Прокси-заголовки и цепочка пересылки',
      status: 'warn',
      score: 18,
      detail: `Обнаружены признаки проксирования (hops: ${net.proxyHops.length}, Via/Forwarded)`,
      evidence: {
        proxyHops: net.proxyHops,
        via: headers['via'] || null,
        forwarded: headers['forwarded'] || null,
      },
    });
  } else {
    checks.push({
      id: 'proxy_headers',
      title: 'Прокси-заголовки и цепочка пересылки',
      status: 'pass',
      score: 0,
      detail: 'Аномальных прокси-заголовков не обнаружено',
      evidence: { proxyHops: net.proxyHops },
    });
  }

  // 5. HTTP Headers & User-Agent / Client Hints coherence
  const secFetchSite = headers['sec-fetch-site'];
  const secFetchMode = headers['sec-fetch-mode'];
  const secChUa = String(headers['sec-ch-ua'] || '');
  const acceptLang = String(headers['accept-language'] || '');
  const headerIssues = [];

  if (!ua || BOT_UA_REGEX.test(ua)) {
    headerIssues.push(`Подозрительный User-Agent (${ua || 'пустой'})`);
  }
  if (!acceptLang) {
    headerIssues.push('Отсутствует заголовок Accept-Language');
  }
  // Cross-check Client Hints brand vs UA
  if (secChUa && /firefox/i.test(ua) && /chromium|chrome/i.test(secChUa)) {
    headerIssues.push('Несоответствие Sec-CH-UA и User-Agent (подмена UA)');
  }
  if (secChUa && /headless/i.test(secChUa)) {
    headerIssues.push('Sec-CH-UA указывает на Headless-браузер');
  }
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'same-site') {
    headerIssues.push(`Подозрительный Sec-Fetch-Site: ${secFetchSite}`);
  }
  // Modern browsers send Sec-Fetch-* on fetch() requests; missing on Chrome/Firefox UA suggests scripted replay
  const claimsModernBrowser = /(Chrome|Firefox|Edg)\/\d{2,3}/i.test(ua);
  if (claimsModernBrowser && !secFetchSite && !secFetchMode) {
    headerIssues.push('Заявлен современный браузер, но отсутствуют Sec-Fetch-* заголовки');
  }

  if (headerIssues.length > 0) {
    const isHardBot = !ua || BOT_UA_REGEX.test(ua) || /headless/i.test(secChUa);
    const pts = isHardBot ? 35 : Math.min(25, headerIssues.length * 12);
    rawScore += pts;
    checks.push({
      id: 'http_headers',
      title: 'Согласованность HTTP-заголовков и User-Agent',
      status: isHardBot || headerIssues.length >= 2 ? 'fail' : 'warn',
      score: pts,
      detail: headerIssues.join('; '),
      evidence: { ua, secFetchSite: secFetchSite || null, secChUa: secChUa || null, acceptLang: acceptLang || null },
    });
  } else {
    checks.push({
      id: 'http_headers',
      title: 'Согласованность HTTP-заголовков и User-Agent',
      status: 'pass',
      score: 0,
      detail: 'HTTP-заголовки, User-Agent и Sec-Fetch согласованы',
      evidence: { ua: ua.slice(0, 120), secFetchSite: secFetchSite || null },
    });
  }

  return {
    id: 'network',
    rawScore: Math.min(100, rawScore),
    checks,
    context: {
      ip: net.ip,
      subnet: net.subnet,
      ipClass,
      externalIntel,
    },
  };
}
