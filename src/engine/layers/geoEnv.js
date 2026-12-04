import { isLoopbackOrPrivate, normalizeIp } from '../../data/vpn-cidrs.js';

// Map common country codes to plausible IANA timezone prefixes for local GeoIP consistency checking.
const COUNTRY_TZ_PREFIXES = {
  RU: [
    'Europe/Moscow', 'Europe/Samara', 'Europe/Kaliningrad', 'Europe/Volgograd', 'Europe/Saratov',
    'Europe/Kirov', 'Europe/Astrakhan', 'Europe/Ulyanovsk',
    'Asia/Yekaterinburg', 'Asia/Omsk', 'Asia/Novosibirsk', 'Asia/Barnaul', 'Asia/Tomsk',
    'Asia/Novokuznetsk', 'Asia/Krasnoyarsk', 'Asia/Irkutsk', 'Asia/Chita', 'Asia/Yakutsk',
    'Asia/Khandyga', 'Asia/Vladivostok', 'Asia/Ust-Nera', 'Asia/Magadan', 'Asia/Sakhalin',
    'Asia/Srednekolymsk', 'Asia/Kamchatka', 'Asia/Anadyr',
  ],
  US: ['America/', 'Pacific/Honolulu', 'Pacific/Anchorage'],
  CA: ['America/'],
  GB: ['Europe/London'],
  DE: ['Europe/Berlin', 'Europe/Busingen'],
  FR: ['Europe/Paris'],
  NL: ['Europe/Amsterdam'],
  PL: ['Europe/Warsaw'],
  UA: ['Europe/Kyiv', 'Europe/Kiev', 'Europe/Uzhgorod', 'Europe/Zaporozhye'],
  KZ: ['Asia/Almaty', 'Asia/Qyzylorda', 'Asia/Aqtobe', 'Asia/Oral', 'Asia/Atyrau', 'Asia/Qostanay', 'Asia/Aqtau'],
  BY: ['Europe/Minsk'],
  UZ: ['Asia/Tashkent', 'Asia/Samarkand'],
  GE: ['Asia/Tbilisi'],
  AM: ['Asia/Yerevan'],
  AZ: ['Asia/Baku'],
  IT: ['Europe/Rome'],
  ES: ['Europe/Madrid', 'Atlantic/Canary'],
  SE: ['Europe/Stockholm'],
  FI: ['Europe/Helsinki'],
  CZ: ['Europe/Prague'],
  AT: ['Europe/Vienna'],
  CH: ['Europe/Zurich'],
  IL: ['Asia/Jerusalem', 'Asia/Tel_Aviv'],
  AE: ['Asia/Dubai'],
  CN: ['Asia/Shanghai', 'Asia/Urumqi'],
  JP: ['Asia/Tokyo'],
  KR: ['Asia/Seoul'],
  IN: ['Asia/Kolkata', 'Asia/Calcutta'],
  BR: ['America/'],
  AU: ['Australia/'],
  TR: ['Europe/Istanbul', 'Asia/Istanbul'],
  SG: ['Asia/Singapore'],
};

// Compute expected JS getTimezoneOffset() (minutes: UTC - local; e.g. UTC+3 => -180) for an IANA timezone at a given Date.
export function getExpectedJsOffsetMinutes(timeZone, date = new Date()) {
  try {
    const dtf = new Intl.DateTimeFormat('en-US', {
      timeZone,
      timeZoneName: 'shortOffset',
      hour: '2-digit',
    });
    const parts = dtf.formatToParts(date);
    const tzName = parts.find((p) => p.type === 'timeZoneName')?.value || '';
    if (tzName === 'GMT' || tzName === 'UTC') return 0;
    const match = tzName.match(/^(?:GMT|UTC)([+-])(\d{1,2})(?::?(\d{2}))?$/);
    if (!match) return null;
    const sign = match[1] === '+' ? 1 : -1;
    const hours = Number(match[2]);
    const mins = Number(match[3] || 0);
    // JS getTimezoneOffset() has inverted sign: UTC+3 -> -180
    return -(sign * (hours * 60 + mins));
  } catch {
    return null;
  }
}

function parsePrimaryLang(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') return null;
  const first = headerValue.split(',')[0]?.split(';')[0]?.trim().toLowerCase();
  if (!first) return null;
  return first.split('-')[0];
}

function buildGeoTzSignature(geoObj) {
  if (!geoObj || typeof geoObj !== 'object') return null;
  const tz = typeof geoObj.timezone === 'string' ? geoObj.timezone.trim() : '';
  const offset = typeof geoObj.timezoneOffset === 'number' && Number.isFinite(geoObj.timezoneOffset) ? geoObj.timezoneOffset : null;
  if (!tz && offset === null) return null;
  return `${tz}|${offset ?? ''}`;
}

function buildGeoEnvSignature(geoObj, primaryLang) {
  const tzSig = buildGeoTzSignature(geoObj);
  if (!tzSig) return null;
  const lang =
    primaryLang ||
    (Array.isArray(geoObj.languages) && geoObj.languages[0]
      ? String(geoObj.languages[0]).toLowerCase().split('-')[0]
      : geoObj.language
        ? String(geoObj.language).toLowerCase().split('-')[0]
        : '');
  return `${tzSig}|${lang}`;
}

export async function runGeoEnvLayer({
  req,
  body,
  networkContext,
  fingerprintContext = null,
  parsedEmail = null,
  repo = null,
  settings = {},
}) {
  const checks = [];
  let rawScore = 0;

  const geo = body.geoEnv && typeof body.geoEnv === 'object' ? body.geoEnv : {};
  const headers = req.headers || {};
  const httpIp = networkContext?.ip || '127.0.0.1';
  const externalIntel = networkContext?.externalIntel || null;
  const trustProxyHeaders = settings.trustProxyHeaders !== false;

  // 1. Timezone vs Date.getTimezoneOffset() consistency
  const tz = typeof geo.timezone === 'string' ? geo.timezone.trim() : '';
  const reportedOffset = typeof geo.timezoneOffset === 'number' && Number.isFinite(geo.timezoneOffset) ? geo.timezoneOffset : null;

  if (!tz || reportedOffset === null) {
    rawScore += 20;
    checks.push({
      id: 'tz_offset_coherence',
      title: 'Согласованность часового пояса и системного времени',
      status: 'warn',
      score: 20,
      detail: 'Отсутствуют данные о часовом поясе или смещении браузера',
      evidence: { timezone: tz || null, timezoneOffset: reportedOffset },
    });
  } else {
    const expectedOffset = getExpectedJsOffsetMinutes(tz);
    if (expectedOffset === null) {
      rawScore += 25;
      checks.push({
        id: 'tz_offset_coherence',
        title: 'Согласованность часового пояса и системного времени',
        status: 'fail',
        score: 25,
        detail: `Некорректный идентификатор часового пояса: "${tz}"`,
        evidence: { timezone: tz, timezoneOffset: reportedOffset },
      });
    } else if (Math.abs(expectedOffset - reportedOffset) > 60) {
      // Allow 60 min tolerance only for DST boundary edge; anything larger is clear spoofing
      rawScore += 35;
      checks.push({
        id: 'tz_offset_coherence',
        title: 'Согласованность часового пояса и системного времени',
        status: 'fail',
        score: 35,
        detail: `Подмена часового пояса: Intl="${tz}" (ожидается смещение ${expectedOffset} мин), но Date.getTimezoneOffset()=${reportedOffset} мин`,
        evidence: { timezone: tz, expectedOffset, reportedOffset },
      });
    } else {
      checks.push({
        id: 'tz_offset_coherence',
        title: 'Согласованность часового пояса и системного времени',
        status: 'pass',
        score: 0,
        detail: `Часовой пояс ${tz} соответствует смещению (${reportedOffset} мин)`,
        evidence: { timezone: tz, expectedOffset, reportedOffset },
      });
    }
  }

  // 2. Accept-Language HTTP header vs navigator.languages coherence
  const acceptLangHeader = String(headers['accept-language'] || '');
  const headerLangs = acceptLangHeader
    .split(',')
    .map((part) => part.split(';')[0]?.trim().toLowerCase().split('-')[0])
    .filter(Boolean);
  const navLangs = Array.isArray(geo.languages)
    ? geo.languages.map((l) => String(l).toLowerCase().split('-')[0]).filter(Boolean)
    : geo.language
      ? [String(geo.language).toLowerCase().split('-')[0]]
      : [];

  if (headerLangs.length > 0 && navLangs.length > 0) {
    const primaryHeader = headerLangs[0];
    const hasOverlap = navLangs.includes(primaryHeader) || headerLangs.includes(navLangs[0]);
    if (!hasOverlap) {
      rawScore += 22;
      checks.push({
        id: 'locale_coherence',
        title: 'Согласованность языков (HTTP Accept-Language vs браузер)',
        status: 'fail',
        score: 22,
        detail: `Несоответствие локали: HTTP Accept-Language="${acceptLangHeader.slice(0, 40)}", navigator.languages=[${navLangs.join(', ')}]`,
        evidence: { acceptLangHeader, navLangs },
      });
    } else {
      checks.push({
        id: 'locale_coherence',
        title: 'Согласованность языков (HTTP Accept-Language vs браузер)',
        status: 'pass',
        score: 0,
        detail: `Локали согласованы (${navLangs.slice(0, 3).join(', ')})`,
        evidence: { primaryHeader: parsePrimaryLang(acceptLangHeader), navLangs: navLangs.slice(0, 4) },
      });
    }
  } else {
    checks.push({
      id: 'locale_coherence',
      title: 'Согласованность языков (HTTP Accept-Language vs браузер)',
      status: 'unverified',
      score: 0,
      detail: 'Не проверено: недостаточно данных локали (отсутствует Accept-Language или navigator.languages)',
      evidence: { acceptLangHeader: acceptLangHeader || null, navLangs },
    });
  }

  // 3. WebRTC ICE candidate IP leak vs HTTP IP check (compare same IP protocol family to avoid dual-stack IPv4/IPv6 false positives)
  const webrtc = geo.webrtc || {};
  const publicRtcIps = Array.isArray(webrtc.publicIps)
    ? [...new Set(webrtc.publicIps.map(normalizeIp).filter((ip) => ip && !isLoopbackOrPrivate(ip)))]
    : [];
  const httpIsV6 = httpIp.includes(':');
  const sameFamilyRtcIps = publicRtcIps.filter((ip) => ip.includes(':') === httpIsV6);

  if (sameFamilyRtcIps.length > 0 && !isLoopbackOrPrivate(httpIp)) {
    const matchesHttpIp = sameFamilyRtcIps.includes(httpIp);
    if (!matchesHttpIp) {
      rawScore += 40;
      checks.push({
        id: 'webrtc_ip_leak',
        title: 'Сверка WebRTC IP с HTTP IP (детект VPN/прокси)',
        status: 'fail',
        score: 40,
        detail: `Утечка реального IP через WebRTC: HTTP IP=${httpIp}, WebRTC srflx IP=${sameFamilyRtcIps.join(', ')}`,
        evidence: { httpIp, publicRtcIps: sameFamilyRtcIps },
      });
    } else {
      checks.push({
        id: 'webrtc_ip_leak',
        title: 'Сверка WebRTC IP с HTTP IP (детект VPN/прокси)',
        status: 'pass',
        score: 0,
        detail: `WebRTC IP совпадает с HTTP IP (${httpIp})`,
        evidence: { httpIp, publicRtcIps: sameFamilyRtcIps },
      });
    }
  } else {
    const dualStackOnly = publicRtcIps.length > 0 && sameFamilyRtcIps.length === 0 && !isLoopbackOrPrivate(httpIp);
    checks.push({
      id: 'webrtc_ip_leak',
      title: 'Сверка WebRTC IP с HTTP IP (детект VPN/прокси)',
      status: 'unverified',
      score: 0,
      detail: isLoopbackOrPrivate(httpIp)
        ? `Не проверено: локальный адрес (${httpIp}). Включите авто-определение внешнего IP в настройках для сверки WebRTC.`
        : dualStackOnly
          ? `Не проверено: WebRTC вернул только ${httpIsV6 ? 'IPv4' : 'IPv6'}, а HTTP-запрос пришёл по ${httpIsV6 ? 'IPv6' : 'IPv4'} (dual-stack провайдер)`
          : 'Не проверено: браузер скрыл публичный WebRTC IP (mDNS / политика приватности)',
      evidence: { httpIp, publicRtcIps, localCount: Array.isArray(webrtc.localIps) ? webrtc.localIps.length : 0 },
    });
  }

  // 4. GeoIP country/timezone vs browser timezone coherence (from external GeoIP API or trusted reverse-proxy headers)
  const decodeHeaderSafe = (val) => {
    const str = String(val || '').trim();
    if (!str) return '';
    try {
      return decodeURIComponent(str);
    } catch {
      return str;
    }
  };
  const proxyCountry = trustProxyHeaders
    ? headers['x-vercel-ip-country'] || headers['cf-ipcountry'] || headers['x-geo-country'] || ''
    : '';
  const proxyTimezone = trustProxyHeaders
    ? decodeHeaderSafe(headers['x-vercel-ip-timezone'] || headers['x-geo-timezone'] || '')
    : '';
  const geoCountry = (externalIntel?.countryCode || proxyCountry).toString().trim().toUpperCase();
  const geoTimezone = decodeHeaderSafe(externalIntel?.timezone || proxyTimezone);

  const geoOffset = geoTimezone ? getExpectedJsOffsetMinutes(geoTimezone) : null;
  const clientOffset = tz ? getExpectedJsOffsetMinutes(tz) : null;

  if (geoTimezone && tz && geoOffset !== null && clientOffset !== null) {
    if (Math.abs(geoOffset - clientOffset) > 120) {
      const sameCountryAllowed =
        geoCountry &&
        COUNTRY_TZ_PREFIXES[geoCountry] &&
        COUNTRY_TZ_PREFIXES[geoCountry].some((prefix) => tz === prefix || tz.startsWith(prefix));
      if (sameCountryAllowed) {
        // Multi-timezone countries (RU/US/CA/AU/KZ/BR): mobile carrier IPs often geolocate to the capital while staying in the same country
        rawScore += 10;
        checks.push({
          id: 'geo_tz_match',
          title: 'Соответствие GeoIP и часового пояса браузера',
          status: 'warn',
          score: 10,
          detail: `Страна по IP (${geoCountry}) совпадает с часовым поясом (${tz}), но город GeoIP отличается (${geoTimezone}) — возможен мобильный оператор`,
          evidence: { geoCountry, geoTimezone, clientTimezone: tz, geoOffset, clientOffset, sameCountry: true },
        });
      } else {
        rawScore += 32;
        checks.push({
          id: 'geo_tz_match',
          title: 'Соответствие GeoIP и часового пояса браузера',
          status: 'fail',
          score: 32,
          detail: `Разрыв GeoIP и часового пояса: IP-гео=${geoCountry || '?'} (${geoTimezone}), браузер="${tz}"`,
          evidence: { geoCountry, geoTimezone, clientTimezone: tz, geoOffset, clientOffset },
        });
      }
    } else {
      checks.push({
        id: 'geo_tz_match',
        title: 'Соответствие GeoIP и часового пояса браузера',
        status: 'pass',
        score: 0,
        detail: `GeoIP (${geoCountry || geoTimezone}) согласован с часовым поясом браузера (${tz})`,
        evidence: { geoCountry, geoTimezone, clientTimezone: tz },
      });
    }
  } else if (geoCountry && COUNTRY_TZ_PREFIXES[geoCountry] && tz) {
    const allowed = COUNTRY_TZ_PREFIXES[geoCountry];
    const matchesCountry = allowed.some((prefix) => tz === prefix || tz.startsWith(prefix));
    if (!matchesCountry) {
      rawScore += 28;
      checks.push({
        id: 'geo_tz_match',
        title: 'Соответствие GeoIP и часового пояса браузера',
        status: 'fail',
        score: 28,
        detail: `Страна по IP (${geoCountry}) не соответствует часовому поясу браузера (${tz})`,
        evidence: { geoCountry, clientTimezone: tz },
      });
    } else {
      checks.push({
        id: 'geo_tz_match',
        title: 'Соответствие GeoIP и часового пояса браузера',
        status: 'pass',
        score: 0,
        detail: `Страна по IP (${geoCountry}) соответствует часовому поясу (${tz})`,
        evidence: { geoCountry, clientTimezone: tz },
      });
    }
  } else {
    checks.push({
      id: 'geo_tz_match',
      title: 'Соответствие GeoIP и часового пояса браузера',
      status: 'unverified',
      score: 0,
      detail: isLoopbackOrPrivate(httpIp)
        ? `Не проверено: локальный адрес (${httpIp}) без внешнего GeoIP (включите авто-определение внешнего IP или GeoIP API в настройках)`
        : 'Не проверено: нет данных GeoIP (включите GeoIP API в настройках или заголовки прокси)',
      evidence: { geoCountry: geoCountry || null, clientTimezone: tz || null, httpIp },
    });
  }

  // 5. Cross-account Geo + Environment + IP/Device linkage check
  const currentPrimaryLang = navLangs[0] || parsePrimaryLang(acceptLangHeader) || '';
  const currentTzSig = buildGeoTzSignature(geo);
  const currentGeoSig = buildGeoEnvSignature(geo, currentPrimaryLang);

  if (settings.strictCrossChecks !== false && repo && typeof repo.findRecentVotesWithGeoByIpOrDevice === 'function') {
    const currentCanonical = parsedEmail?.canonicalEmail || String(body.email || '').trim().toLowerCase();
    const deviceHash = fingerprintContext?.deviceHash || null;

    if (!currentTzSig) {
      checks.push({
        id: 'geo_env_cross_account',
        title: 'Уникальность связки геолокации и окружения между почтами',
        status: 'unverified',
        score: 0,
        detail: 'Не проверено: клиент не передал часовой пояс/окружение для кросс-сверки',
        evidence: { httpIp, geoSignature: null },
      });
    } else {
      const priorCandidates = await repo.findRecentVotesWithGeoByIpOrDevice({
        ip: httpIp,
        deviceHash,
        excludeCanonicalEmail: currentCanonical,
      });

      const matchedByIpAndGeo = [];
      const matchedByDeviceAndGeo = [];

      for (const row of priorCandidates) {
        if (!row.canonical_email || row.canonical_email.toLowerCase() === currentCanonical) continue;
        let priorTelemetry = null;
        try {
          priorTelemetry = JSON.parse(row.telemetry_json || '{}');
        } catch {
          priorTelemetry = null;
        }
        const priorGeo = priorTelemetry?.geoEnv || null;
        const priorLang = parsePrimaryLang(priorTelemetry?.acceptLanguage);
        const priorTzSig = buildGeoTzSignature(priorGeo);
        const priorSig = buildGeoEnvSignature(priorGeo, priorLang);
        // Match on full (tz+offset+lang) OR same (tz+offset) on the exact same IP/device (prevents browser-language switch bypass)
        const geoMatches = Boolean(
          (currentGeoSig && priorSig && currentGeoSig === priorSig) ||
            (currentTzSig && priorTzSig && currentTzSig === priorTzSig)
        );
        if (!geoMatches) continue;

        if (row.ip === httpIp) {
          matchedByIpAndGeo.push(row.raw_email || row.canonical_email);
        } else if (deviceHash && row.device_hash === deviceHash) {
          matchedByDeviceAndGeo.push(row.raw_email || row.canonical_email);
        }
      }

      const uniqIpGeo = [...new Set(matchedByIpAndGeo)];
      const uniqDevGeo = [...new Set(matchedByDeviceAndGeo)];

      if (uniqIpGeo.length > 0 || uniqDevGeo.length > 0) {
        const pts = uniqIpGeo.length > 0 ? 35 : 30;
        rawScore += pts;
        const sampleEmails = [...new Set([...uniqIpGeo, ...uniqDevGeo])].slice(0, 3).join(', ');
        const matchKind = uniqIpGeo.length > 0 ? `IP (${httpIp})` : 'устройство (deviceHash)';
        checks.push({
          id: 'geo_env_cross_account',
          title: 'Уникальность связки геолокации и окружения между почтами',
          status: 'fail',
          score: pts,
          detail: `Повторная связка ${matchKind} + гео/окружение (${tz || '?'}, локаль ${currentPrimaryLang || '?'}) уже использовалась для другой почты (${sampleEmails})`,
          evidence: {
            httpIp,
            geoSignature: currentGeoSig,
            tzSignature: currentTzSig,
            matchedEmailsByIp: uniqIpGeo.slice(0, 5),
            matchedEmailsByDevice: uniqDevGeo.slice(0, 5),
          },
        });
      } else {
        checks.push({
          id: 'geo_env_cross_account',
          title: 'Уникальность связки геолокации и окружения между почтами',
          status: 'pass',
          score: 0,
          detail: `Уникальная связка IP/устройства и гео-окружения (${tz || 'n/a'}, ${currentPrimaryLang || 'n/a'})`,
          evidence: { httpIp, geoSignature: currentGeoSig, tzSignature: currentTzSig },
        });
      }
    }
  }

  return {
    id: 'geo_env',
    rawScore: Math.min(100, rawScore),
    checks,
    context: { timezone: tz || null, geoCountry: geoCountry || null, geoSignature: currentGeoSig },
  };
}
