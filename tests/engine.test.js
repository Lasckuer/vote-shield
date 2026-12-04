import test from 'node:test';
import assert from 'node:assert/strict';
import { initDatabase } from '../src/db.js';
import { issueChallenge, solvePowSync } from '../src/engine/challenge.js';
import { evaluateVoteAttempt } from '../src/engine/index.js';
import { normalizeEmail } from '../src/engine/layers/emailGraph.js';
import { signCookieToken } from '../src/engine/layers/storage.js';
import { getExpectedJsOffsetMinutes } from '../src/engine/layers/geoEnv.js';

const SECRET = 'test-secret-key-123456';

const mockDnsOk = {
  resolveMx: async () => [{ exchange: 'mx.example.com', priority: 10 }],
  resolve4: async () => ['93.184.216.34'],
};

const mockDnsNotFound = {
  resolveMx: async () => {
    const e = new Error('not found');
    e.code = 'ENOTFOUND';
    throw e;
  },
  resolve4: async () => {
    const e = new Error('not found');
    e.code = 'ENOTFOUND';
    throw e;
  },
};

const mockDnsTimeout = {
  resolveMx: async () => {
    const e = new Error('timeout');
    e.code = 'ETIMEOUT';
    throw e;
  },
  resolve4: async () => {
    const e = new Error('timeout');
    e.code = 'ETIMEOUT';
    throw e;
  },
};

async function makeCleanSubmission(repo, overrides = {}) {
  const ip = overrides.ip || '198.18.0.10';
  const cookieId = overrides.cookieId || `cid_${Math.random().toString(16).slice(2, 12)}`;
  const storageId = overrides.storageId || `st_${Math.random().toString(16).slice(2, 12)}`;
  const tz = overrides.timezone || 'Europe/Moscow';
  const tzOffset = overrides.timezoneOffset ?? getExpectedJsOffsetMinutes(tz);

  const ch = await issueChallenge(repo, { ip, difficulty: 2, secretKey: SECRET });
  const solution = solvePowSync(ch.nonce, 2);

  const req = {
    ip,
    socket: { remoteAddress: ip },
    headers: {
      'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      'accept-language': 'ru-RU,ru;q=0.9,en-US;q=0.8',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'cors',
      ...(overrides.headers || {}),
    },
    cookies: {
      vs_cid: overrides.rawCookie ?? signCookieToken(cookieId, SECRET),
    },
  };

  const uniqueSalt = Math.random().toString(16).slice(2, 10);
  const body = {
    email: overrides.email || `alice.${uniqueSalt}@example.com`,
    website: overrides.website || '',
    challenge: overrides.challenge !== undefined ? overrides.challenge : { nonce: ch.nonce, sig: ch.sig, solution },
    fingerprint:
      overrides.fingerprint !== undefined
        ? overrides.fingerprint
        : {
            canvasHash: overrides.canvasHash || `canvas_${uniqueSalt}`,
            webgl: {
              supported: true,
              vendor: 'Google Inc. (NVIDIA)',
              renderer: overrides.renderer || 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11)',
              hash: overrides.webglHash || `webgl_${uniqueSalt}`,
            },
            audioHash: overrides.audioHash || `audio_${uniqueSalt}`,
            fontsCount: 18,
            fontsHash: `fonts_${uniqueSalt}`,
            hardware: { cores: 12, memory: 16, platform: 'Win32', maxTouchPoints: 0 },
            screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelRatio: 1 },
            automation: {
              webdriver: false,
              botGlobals: [],
              zeroOuterDimensions: false,
              languagesEmpty: false,
              tamperedPrototypes: false,
              ...(overrides.automation || {}),
            },
          },
    storage:
      overrides.storage !== undefined
        ? overrides.storage
        : {
            localStorageId: storageId,
            sessionStorageId: storageId,
            indexedDbId: storageId,
            cacheId: storageId,
            restoredFromBackup: null,
            storageBlocked: false,
            quotaBytes: 5_000_000_000,
            incognitoSuspected: false,
          },
    geoEnv:
      overrides.geoEnv !== undefined
        ? overrides.geoEnv
        : {
            timezone: tz,
            timezoneOffset: tzOffset,
            language: 'ru-RU',
            languages: ['ru-RU', 'ru', 'en-US'],
            webrtc: { supported: true, localIps: ['192.168.1.5'], publicIps: [], candidateTypes: ['host'] },
          },
    behavior:
      overrides.behavior !== undefined
        ? overrides.behavior
        : {
            dwellTimeMs: 5400,
            interactionTimeMs: 3900,
            mouseMoves: 42,
            mousePathLength: 620,
            mouseStraightness: 0.72,
            mouseSpeedStdDev: 0.41,
            touchEvents: 0,
            keystrokes: 18,
            keyDwellMeanMs: 85,
            keyFlightMeanMs: 135,
            keyFlightStdDev: 38.5,
            pasted: false,
            focusCount: 1,
            clickTrusted: true,
            submitTrusted: true,
          },
  };

  return { req, body };
}

function getLayer(result, id) {
  return result.layerResults.find((l) => l.id === id);
}

function getCheck(result, layerId, checkId) {
  return getLayer(result, layerId)?.checks.find((c) => c.id === checkId);
}

test('Clean legitimate human vote passes all 6 layers with 0 risk score', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2 });
    const { req, body } = await makeCleanSubmission(repo);
    const res = await evaluateVoteAttempt({ req, body, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });

    assert.equal(res.verdict, 'accepted');
    assert.equal(res.userVisibleResult, 'accepted');
    assert.equal(res.riskScore, 0);
    assert.equal(res.passedLayers, 6);
    assert.equal(res.failedLayers, 0);
    assert.equal(res.primaryBlockingLayer, null);
  } finally {
    await repo.close();
  }
});

test('Layer 1 (Network): catches missing PoW, replay, Tor/VPN CIDR, bot UA, and rate limit', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2, rateLimitMaxPerIp: 2 });

    // 1. Tor exit IP + curl UA + missing challenge
    const sub1 = await makeCleanSubmission(repo, {
      ip: '185.220.101.42',
      challenge: null,
      headers: { 'user-agent': 'curl/8.4.0', 'accept-language': '', 'sec-fetch-site': '', 'sec-fetch-mode': '' },
    });
    const r1 = await evaluateVoteAttempt({ ...sub1, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(r1.verdict, 'silent_blocked');
    assert.equal(r1.primaryBlockingLayer, 'network');
    assert.equal(getCheck(r1, 'network', 'pow_challenge').status, 'fail');
    assert.equal(getCheck(r1, 'network', 'ip_reputation').status, 'fail');
    assert.equal(getCheck(r1, 'network', 'http_headers').status, 'fail');

    // 2. PoW replay attempt
    const sub2 = await makeCleanSubmission(repo, { ip: '198.18.0.21' });
    const r2a = await evaluateVoteAttempt({ ...sub2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(r2a, 'network', 'pow_challenge').status, 'pass');
    const r2b = await evaluateVoteAttempt({ ...sub2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(r2b, 'network', 'pow_challenge').status, 'fail');
    assert.equal(getCheck(r2b, 'network', 'pow_challenge').evidence.code, 'reused');

    // 3. Rate limit exceeded on 3rd request from same IP
    const sub3 = await makeCleanSubmission(repo, { ip: '198.18.0.21' });
    const r3 = await evaluateVoteAttempt({ ...sub3, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(r3, 'network', 'rate_limit').status, 'fail');
  } finally {
    await repo.close();
  }
});

test('Layer 2 (Fingerprint): catches webdriver/SwiftShader headless and same-PC incognito retry', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2 });

    // 1. Headless Playwright/SwiftShader
    const botSub = await makeCleanSubmission(repo, {
      ip: '198.18.1.1',
      renderer: 'Google SwiftShader',
      automation: { webdriver: true, botGlobals: ['__playwright'], tamperedPrototypes: true },
    });
    const rBot = await evaluateVoteAttempt({ ...botSub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rBot, 'fingerprint', 'automation_headless').status, 'fail');
    assert.equal(getLayer(rBot, 'fingerprint').status, 'failed');

    // 2. Same PC voting again with different IP, cleared storage, different email (incognito evasion!)
    const sharedCanvas = 'canvas_identical_pc';
    const sharedWebgl = 'webgl_identical_pc';
    const sharedAudio = 'audio_identical_pc';

    const first = await makeCleanSubmission(repo, {
      ip: '198.18.2.1',
      email: 'real1@example.com',
      canvasHash: sharedCanvas,
      webglHash: sharedWebgl,
      audioHash: sharedAudio,
    });
    const rFirst = await evaluateVoteAttempt({ ...first, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rFirst.verdict, 'accepted');

    const second = await makeCleanSubmission(repo, {
      ip: '198.18.9.99', // changed IP!
      email: 'real2@example.com', // new email!
      canvasHash: sharedCanvas,
      webglHash: sharedWebgl,
      audioHash: sharedAudio,
      fingerprint: first.body.fingerprint, // same hardware fingerprint!
    });
    const rSecond = await evaluateVoteAttempt({ ...second, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rSecond, 'fingerprint', 'device_reuse').status, 'fail');
    assert.equal(rSecond.verdict, 'silent_blocked');
  } finally {
    await repo.close();
  }
});

test('Layer 3 (Storage): catches reused tokens and partial storage clearing desync', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2 });
    const sharedToken = 'persistent_tok_abc123';

    const first = await makeCleanSubmission(repo, { ip: '198.18.3.1', storageId: sharedToken });
    const r1 = await evaluateVoteAttempt({ ...first, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(r1.verdict, 'accepted');

    // Second vote: attacker cleared localStorage (got new ID), but IndexedDB still has old token -> desync + reuse!
    const second = await makeCleanSubmission(repo, {
      ip: '198.18.3.2',
      storage: {
        localStorageId: 'brand_new_local_tok',
        sessionStorageId: 'brand_new_local_tok',
        indexedDbId: sharedToken,
        cacheId: sharedToken,
        restoredFromBackup: 'IndexedDB',
        storageBlocked: false,
        quotaBytes: 5_000_000_000,
        incognitoSuspected: false,
      },
    });
    const r2 = await evaluateVoteAttempt({ ...second, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(r2, 'storage', 'storage_reuse').status, 'fail');
    assert.equal(getCheck(r2, 'storage', 'storage_desync').status, 'fail');
    assert.equal(r2.verdict, 'silent_blocked');
  } finally {
    await repo.close();
  }
});

test('Layer 4 (Geo/Env): catches spoofed timezone offset, locale mismatch, WebRTC IP leak, and GeoIP mismatch', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2 });

    const sub = await makeCleanSubmission(repo, {
      ip: '93.184.216.10',
      headers: {
        'accept-language': 'ru-RU,ru;q=0.9',
        'cf-ipcountry': 'US',
      },
      geoEnv: {
        timezone: 'Europe/Moscow',
        timezoneOffset: 300, // UTC-5 contradicts Europe/Moscow (-180)!
        language: 'en-US',
        languages: ['en-US', 'en'],
        webrtc: { supported: true, localIps: [], publicIps: ['89.108.100.55'], candidateTypes: ['srflx'] },
      },
    });

    const res = await evaluateVoteAttempt({ ...sub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(res, 'geo_env', 'tz_offset_coherence').status, 'fail');
    assert.equal(getCheck(res, 'geo_env', 'locale_coherence').status, 'fail');
    assert.equal(getCheck(res, 'geo_env', 'webrtc_ip_leak').status, 'fail');
    assert.equal(getCheck(res, 'geo_env', 'geo_tz_match').status, 'fail');
    assert.equal(res.verdict, 'silent_blocked');
    assert.equal(res.primaryBlockingLayer, 'geo_env');
  } finally {
    await repo.close();
  }
});

test('Layer 5 (Behavior): catches honeypot, instant submit, untrusted event, robotic typing, and linear mouse', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2 });

    const sub = await makeCleanSubmission(repo, {
      ip: '198.18.5.1',
      website: 'http://spam-bot.invalid',
      behavior: {
        dwellTimeMs: 350,
        interactionTimeMs: 120,
        mouseMoves: 20,
        mousePathLength: 400,
        mouseStraightness: 0.9999,
        mouseSpeedStdDev: 0.001,
        touchEvents: 0,
        keystrokes: 14,
        keyDwellMeanMs: 50,
        keyFlightMeanMs: 50,
        keyFlightStdDev: 1.1,
        pasted: false,
        focusCount: 1,
        clickTrusted: false,
        submitTrusted: false,
      },
    });

    const res = await evaluateVoteAttempt({ ...sub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(res, 'behavior', 'honeypot_trap').status, 'fail');
    assert.equal(getCheck(res, 'behavior', 'dwell_time').status, 'fail');
    assert.equal(getCheck(res, 'behavior', 'event_trust').status, 'fail');
    assert.equal(getCheck(res, 'behavior', 'keystroke_dynamics').status, 'fail');
    assert.equal(getCheck(res, 'behavior', 'pointer_trajectory').status, 'fail');
    assert.equal(res.verdict, 'silent_blocked');
    assert.equal(res.primaryBlockingLayer, 'behavior');
  } finally {
    await repo.close();
  }
});

test('Layer 6 (Email & Graph): normalizes aliases, catches disposable/NXDOMAIN, alias bypass, and multi-hop graph rings', async () => {
  // Normalization unit checks
  assert.equal(normalizeEmail('J.o.h.n+bot1@googlemail.com').canonicalEmail, 'john@gmail.com');
  assert.equal(normalizeEmail('ivan+promo@ya.ru').canonicalEmail, 'ivan@yandex.ru');
  assert.equal(normalizeEmail('ivan@yandex.com').canonicalEmail, 'ivan@yandex.ru');
  assert.equal(normalizeEmail('not-an-email').valid, false);
  // Reject empty canonical local parts and RFC-invalid dot placement
  assert.equal(normalizeEmail('+foo@gmail.com').valid, false);
  assert.equal(normalizeEmail('...@gmail.com').valid, false);
  assert.equal(normalizeEmail('.leading@example.com').valid, false);
  assert.equal(normalizeEmail('trailing.@example.com').valid, false);
  assert.equal(normalizeEmail('double..dot@example.com').valid, false);

  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2 });

    // 1. Disposable email
    const dispSub = await makeCleanSubmission(repo, { ip: '198.18.6.1', email: 'throwaway@mailinator.com' });
    const rDisp = await evaluateVoteAttempt({ ...dispSub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rDisp, 'email_graph', 'disposable_email').status, 'fail');
    assert.equal(rDisp.verdict, 'silent_blocked');

    // 2. Non-existent DNS domain fails MX check; empty MX falls back to A record; DNS timeout degrades gracefully
    const badMxSub = await makeCleanSubmission(repo, { ip: '198.18.6.2', email: 'nobody@nonexistent-domain-xyz.test' });
    const rBadMx = await evaluateVoteAttempt({ ...badMxSub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsNotFound });
    assert.equal(getCheck(rBadMx, 'email_graph', 'dns_mx').status, 'fail');

    const emptyMxFallbackResolver = {
      resolveMx: async () => [],
      resolve4: async () => ['93.184.216.34'],
    };
    const emptyMxSub = await makeCleanSubmission(repo, { ip: '198.18.6.4', email: 'afallback@example.net' });
    const rEmptyMx = await evaluateVoteAttempt({ ...emptyMxSub, repo, settings, secretKey: SECRET, dnsResolver: emptyMxFallbackResolver });
    assert.equal(getCheck(rEmptyMx, 'email_graph', 'dns_mx').status, 'pass');
    assert.equal(rEmptyMx.riskScore, 0);

    const timeoutSub = await makeCleanSubmission(repo, { ip: '198.18.6.3', email: 'validuser@example.org' });
    const rTimeout = await evaluateVoteAttempt({ ...timeoutSub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsTimeout });
    assert.equal(getCheck(rTimeout, 'email_graph', 'dns_mx').status, 'unverified');
    assert.equal(rTimeout.verdict, 'accepted');

    // 3. Ordinary Gmail dot (ivan.petrov@gmail.com) gets 0 risk on first vote, while alias duplicate bypass is caught
    const g1 = await makeCleanSubmission(repo, { ip: '198.18.6.10', email: 'ivan.petrov@gmail.com' });
    const rG1 = await evaluateVoteAttempt({ ...g1, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rG1.verdict, 'accepted');
    assert.equal(rG1.riskScore, 0);
    assert.equal(rG1.passedLayers, 6);

    const g2 = await makeCleanSubmission(repo, { ip: '198.18.6.11', email: 'i.v.a.npetrov+vote2@googlemail.com' });
    const rG2 = await evaluateVoteAttempt({ ...g2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    const dupCheck = getCheck(rG2, 'email_graph', 'canonical_duplicate');
    assert.equal(dupCheck.status, 'fail');
    assert.equal(dupCheck.evidence.isAliasBypass, true);
    assert.equal(rG2.verdict, 'silent_blocked');

    // 4. Multi-hop graph ring: A(ipA, devA) -> B(ipB, devA) -> C(ipB, devC)
    const ringA = await makeCleanSubmission(repo, { ip: '198.18.7.1', email: 'ring_a@example.com' });
    await evaluateVoteAttempt({ ...ringA, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });

    const ringB = await makeCleanSubmission(repo, {
      ip: '198.18.7.2',
      email: 'ring_b@example.com',
      fingerprint: ringA.body.fingerprint,
    });
    await evaluateVoteAttempt({ ...ringB, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });

    const ringC = await makeCleanSubmission(repo, {
      ip: '198.18.7.2', // shares IP with ringB, which shared device with ringA!
      email: 'ring_c@example.com',
    });
    const rRingC = await evaluateVoteAttempt({ ...ringC, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    const graphChk = getCheck(rRingC, 'email_graph', 'relation_graph');
    assert.equal(graphChk.status, 'fail');
    assert.ok(graphChk.evidence.linkedEmails.includes('ring_a@example.com'));
    assert.ok(graphChk.evidence.linkedEmails.includes('ring_b@example.com'));
  } finally {
    await repo.close();
  }
});

test('Regression: trustProxyHeaders=false blocks geo header spoofing, non-string PoW nonce does not throw, mid-session PoW difficulty increase still accepts issued challenge, and omitted submitTrusted fails', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settingsNoProxy = await repo.saveSettings({ powDifficulty: 2, trustProxyHeaders: false });

    // 1. Spoofed CF-IPCountry ignored when trustProxyHeaders=false (check honestly reports unverified, 0 risk)
    const geoSub = await makeCleanSubmission(repo, {
      ip: '198.18.8.1',
      headers: { 'cf-ipcountry': 'US', 'x-geo-timezone': 'America/New_York' },
    });
    const rGeo = await evaluateVoteAttempt({ ...geoSub, repo, settings: settingsNoProxy, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rGeo, 'geo_env', 'geo_tz_match').status, 'unverified');
    assert.equal(rGeo.riskScore, 0);

    // 2. Non-string PoW nonce/sig handled without throwing TypeError
    const badNonceSub = await makeCleanSubmission(repo, {
      ip: '198.18.8.2',
      challenge: { nonce: 12345, sig: ['bad'], solution: '0' },
    });
    const rBadNonce = await evaluateVoteAttempt({ ...badNonceSub, repo, settings: settingsNoProxy, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rBadNonce, 'network', 'pow_challenge').status, 'fail');

    // 3. Challenge issued at difficulty 2 still passes if admin raises powDifficulty to 4 before submission
    const midSub = await makeCleanSubmission(repo, { ip: '198.18.8.3' });
    const harderSettings = await repo.saveSettings({ powDifficulty: 4 });
    const rMid = await evaluateVoteAttempt({ ...midSub, repo, settings: harderSettings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rMid, 'network', 'pow_challenge').status, 'pass');

    // 4. Omitted submitTrusted fails event_trust check
    const untrustedSub = await makeCleanSubmission(repo, {
      ip: '198.18.8.4',
      behavior: { dwellTimeMs: 4000, mouseMoves: 20, keystrokes: 10 },
    });
    const rUntrusted = await evaluateVoteAttempt({ ...untrustedSub, repo, settings: settingsNoProxy, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rUntrusted, 'behavior', 'event_trust').status, 'fail');
  } finally {
    await repo.close();
  }
});

test('Strict cross-checks fail Layer 1 (IP) & Layer 4 (Geo/Env) for different emails, and localhost honestly reports unverified or auto-detects external IP', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({
      powDifficulty: 2,
      strictCrossChecks: true,
      autoDetectLocalExternalIp: false,
    });

    // 1. Localhost vote #1: unverified GeoIP / WebRTC / local IP reputation (NOT misleading 'pass')
    const local1 = await makeCleanSubmission(repo, {
      ip: '127.0.0.1',
      email: 'ivan.smirnov@example.com',
    });
    const rLocal1 = await evaluateVoteAttempt({ ...local1, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rLocal1.verdict, 'accepted');
    assert.equal(getCheck(rLocal1, 'network', 'ip_reputation').status, 'unverified');
    assert.equal(getCheck(rLocal1, 'geo_env', 'webrtc_ip_leak').status, 'unverified');
    assert.equal(getCheck(rLocal1, 'geo_env', 'geo_tz_match').status, 'unverified');
    assert.equal(getCheck(rLocal1, 'network', 'ip_multi_account').status, 'pass');
    assert.equal(getCheck(rLocal1, 'geo_env', 'geo_env_cross_account').status, 'pass');

    // 2. Localhost vote #2 with DIFFERENT email, fresh fingerprint & fresh storage from same IP + same geo/env:
    // Both Layer 1 (ip_multi_account) AND Layer 4 (geo_env_cross_account) MUST FAIL!
    const local2 = await makeCleanSubmission(repo, {
      ip: '127.0.0.1',
      email: 'elena.kuznetsova@example.com',
    });
    const rLocal2 = await evaluateVoteAttempt({ ...local2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rLocal2, 'network', 'ip_multi_account').status, 'fail');
    assert.equal(getCheck(rLocal2, 'geo_env', 'geo_env_cross_account').status, 'fail');
    assert.equal(getLayer(rLocal2, 'geo_env').status, 'failed');
    assert.equal(rLocal2.verdict, 'silent_blocked');

    // 3. Different IP (e.g. VPN switch) with SAME PC fingerprint + same geo/env + different email -> Layer 4 cross-check ALSO fails!
    const vpnSwitch = await makeCleanSubmission(repo, {
      ip: '198.18.55.1',
      email: 'sergey.volkov@example.com',
      fingerprint: local1.body.fingerprint,
    });
    const rVpn = await evaluateVoteAttempt({ ...vpnSwitch, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rVpn, 'geo_env', 'geo_env_cross_account').status, 'fail');
    assert.equal(getLayer(rVpn, 'geo_env').status, 'failed');

    // 3b. Switching browser UI language (RU -> EN) on same IP + same timezone MUST STILL fail geo_env_cross_account!
    const langSwitch = await makeCleanSubmission(repo, {
      ip: '127.0.0.1',
      email: 'dmitry.novikov@example.com',
      headers: { 'accept-language': 'en-US,en;q=0.9' },
      geoEnv: {
        timezone: 'Europe/Moscow',
        timezoneOffset: getExpectedJsOffsetMinutes('Europe/Moscow'),
        language: 'en-US',
        languages: ['en-US', 'en'],
        webrtc: { supported: true, localIps: [], publicIps: [], candidateTypes: [] },
      },
    });
    const rLangSwitch = await evaluateVoteAttempt({ ...langSwitch, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rLangSwitch, 'geo_env', 'geo_env_cross_account').status, 'fail');

    // 3c. Missing geoEnv & missing storage tokens honestly report 'unverified' (NOT 'pass')
    const missingTelemetry = await makeCleanSubmission(repo, {
      ip: '198.18.55.9',
      email: 'pavel.morozov@example.com',
      geoEnv: null,
      storage: {},
      rawCookie: '',
    });
    const rMissing = await evaluateVoteAttempt({ ...missingTelemetry, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rMissing, 'geo_env', 'geo_env_cross_account').status, 'unverified');
    assert.equal(getCheck(rMissing, 'storage', 'storage_reuse').status, 'unverified');
    assert.equal(getCheck(rMissing, 'storage', 'storage_desync').status, 'unverified');

    // 4. Localhost autoDetectLocalExternalIp resolves external IP & GeoIP via fetchFn and verifies real GeoIP vs timezone
    const autoSettings = await repo.saveSettings({ autoDetectLocalExternalIp: true });
    const mockExternalFetch = async () => ({
      ok: true,
      json: async () => ({
        status: 'success',
        query: '93.184.216.99',
        countryCode: 'US',
        timezone: 'America/New_York',
        isp: 'Residential ISP',
        as: 'AS15133',
        proxy: false,
        hosting: false,
      }),
    });
    const localAuto = await makeCleanSubmission(repo, {
      ip: '127.0.0.1',
      email: 'maria.orlova@example.com',
      timezone: 'Europe/Moscow', // contradicts resolved US / America/New_York!
    });
    const rAuto = await evaluateVoteAttempt({
      ...localAuto,
      repo,
      settings: autoSettings,
      secretKey: SECRET,
      dnsResolver: mockDnsOk,
      fetchFn: mockExternalFetch,
    });
    assert.equal(rAuto.ip, '93.184.216.99');
    assert.equal(getCheck(rAuto, 'network', 'ip_reputation').status, 'pass');
    assert.equal(getCheck(rAuto, 'geo_env', 'geo_tz_match').status, 'fail');
  } finally {
    await repo.close();
  }
});

test('Email authenticity detector catches random/gibberish/junk/typosquat emails while passing real human emails', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2, enableEmailQualityCheck: true });

    const junkEmails = [
      'asdfghjkl@gmail.com',
      'qwertyuiop@yandex.ru',
      'xkqzpvnm@gmail.com',
      'sdfsdfsdf@mail.ru',
      'aaaaa123@gmail.com',
      'test123@gmail.com',
      '123456@gmail.com',
      'abc@gmail.com',
      'ivan.petrov@gamil.com',
      'k9x2m7q4p8w1@gmail.com',
      'someone@domain.invalid',
      // Previously bypassed patterns (dotted gibberish, keyboard mash, prefix+gibberish, dummy combos, 1-edit typosquats)
      'xk.qz.pv@gmail.com',
      'qwe.asd.zxc@gmail.com',
      'a.xkqzpvnm@gmail.com',
      'k9x2.m7q4.p8w1@gmail.com',
      'dfg123hjkl456@gmail.com',
      'asdasd1@gmail.com',
      'qwer7890@gmail.com',
      '91827364a@gmail.com',
      'test_user@gmail.com',
      'fake_account@yandex.ru',
      'random_mail@mail.ru',
      'ivan.petrov@gmaik.com',
      'elena@yandec.ru',
      'sergey@maik.ru',
    ];

    for (let i = 0; i < junkEmails.length; i++) {
      const sub = await makeCleanSubmission(repo, {
        ip: `198.18.${100 + i}.1`,
        email: junkEmails[i],
      });
      const res = await evaluateVoteAttempt({ ...sub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
      const chk = getCheck(res, 'email_graph', 'email_authenticity');
      assert.equal(chk.status, 'fail', `Expected junk email "${junkEmails[i]}" to fail email_authenticity`);
      assert.ok(chk.score >= 40, `Expected high penalty for "${junkEmails[i]}"`);
    }

    const realEmails = [
      'ivan.petrov@gmail.com',
      'elena_smirnova92@yandex.ru',
      'dmitry.krylov@mail.ru',
      'vstrecha.moscow@example.com',
      'olga.sokolova@outlook.com',
      'alex.k@mail.com',
      'support@company.ru',
      'boris.kh@bk.ru',
      'vzglyad@yandex.ru',
      'khrushchev@mail.ru',
      'anna.li@icloud.com',
      '284910375@qq.com',
    ];

    for (let i = 0; i < realEmails.length; i++) {
      const sub = await makeCleanSubmission(repo, {
        ip: `198.18.${150 + i}.1`,
        email: realEmails[i],
      });
      const res = await evaluateVoteAttempt({ ...sub, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
      assert.equal(getCheck(res, 'email_graph', 'email_authenticity').status, 'pass', `False positive on "${realEmails[i]}"`);
      assert.equal(res.riskScore, 0, `Expected 0 risk on real email "${realEmails[i]}"`);
    }
  } finally {
    await repo.close();
  }
});

test('Strict MX / Null MX / SPF / DMARC DNS checks and External Email API integration', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2, strictEmailDns: true });

    // 1. Null MX (RFC 7505) fails immediately
    const nullMxResolver = {
      resolveMx: async () => [{ exchange: '.', priority: 0 }],
      resolve4: async () => ['93.184.216.34'],
      resolveTxt: async () => [['v=spf1 -all']],
    };
    const subNull = await makeCleanSubmission(repo, { ip: '198.18.80.1', email: 'alex.norm@parked-domain.com' });
    const rNull = await evaluateVoteAttempt({ ...subNull, repo, settings, secretKey: SECRET, dnsResolver: nullMxResolver });
    assert.equal(getCheck(rNull, 'email_graph', 'dns_mx').status, 'fail');
    assert.equal(rNull.verdict, 'silent_blocked');

    // 2. strictEmailDns rejects A-record-only domain without MX and rejects missing SPF+DMARC
    const aOnlyNoSpfResolver = {
      resolveMx: async () => [],
      resolve4: async () => ['93.184.216.34'],
      resolveTxt: async () => [],
    };
    const subStrict = await makeCleanSubmission(repo, { ip: '198.18.80.2', email: 'anna.morozova@nomail-site.org' });
    const rStrict = await evaluateVoteAttempt({ ...subStrict, repo, settings, secretKey: SECRET, dnsResolver: aOnlyNoSpfResolver });
    assert.equal(getCheck(rStrict, 'email_graph', 'dns_mx').status, 'fail');
    assert.equal(getCheck(rStrict, 'email_graph', 'email_dns_auth').status, 'fail');
    assert.equal(rStrict.verdict, 'silent_blocked');

    // 3. Valid MX + SPF + DMARC passes cleanly
    const fullDnsOk = {
      resolveMx: async () => [{ exchange: 'mx1.goodmail.org', priority: 10 }],
      resolve4: async () => ['93.184.216.34'],
      resolveTxt: async (host) =>
        host.startsWith('_dmarc.')
          ? [['v=DMARC1; p=quarantine; rua=mailto:dmarc@goodmail.org']]
          : [['v=spf1 include:_spf.goodmail.org ~all']],
    };
    const subGood = await makeCleanSubmission(repo, { ip: '198.18.80.3', email: 'pavel.orlov@goodmail.org' });
    const rGood = await evaluateVoteAttempt({ ...subGood, repo, settings, secretKey: SECRET, dnsResolver: fullDnsOk });
    assert.equal(getCheck(rGood, 'email_graph', 'dns_mx').status, 'pass');
    assert.equal(getCheck(rGood, 'email_graph', 'email_dns_auth').status, 'pass');
    assert.equal(rGood.riskScore, 0);

    // 4. External Email Verification API catches undeliverable address and passes deliverable address
    const apiSettings = await repo.saveSettings({
      strictEmailDns: false,
      emailApiProvider: 'abstract',
      emailApiKey: 'test-key-123',
    });
    const subBadApi = await makeCleanSubmission(repo, { ip: '198.18.80.4', email: 'nonexistent.user@goodmail.org' });
    const rBadApi = await evaluateVoteAttempt({
      ...subBadApi,
      repo,
      settings: apiSettings,
      secretKey: SECRET,
      dnsResolver: fullDnsOk,
      fetchFn: async () => ({
        ok: true,
        json: async () => ({ deliverability: 'UNDELIVERABLE', is_smtp_valid: { value: false } }),
      }),
    });
    assert.equal(getCheck(rBadApi, 'email_graph', 'email_api').status, 'fail');
    assert.equal(rBadApi.verdict, 'silent_blocked');

    const subGoodApi = await makeCleanSubmission(repo, { ip: '198.18.80.5', email: 'real.human@goodmail.org' });
    const rGoodApi = await evaluateVoteAttempt({
      ...subGoodApi,
      repo,
      settings: apiSettings,
      secretKey: SECRET,
      dnsResolver: fullDnsOk,
      fetchFn: async () => ({
        ok: true,
        json: async () => ({ deliverability: 'DELIVERABLE', quality_score: 0.95, is_smtp_valid: { value: true } }),
      }),
    });
    assert.equal(getCheck(rGoodApi, 'email_graph', 'email_api').status, 'pass');
    assert.equal(rGoodApi.riskScore, 0);
  } finally {
    await repo.close();
  }
});

test('Vercel URL-encoded x-vercel-ip-timezone header is decoded for GeoIP mismatch checks', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ trustProxyHeaders: true });

    // Mismatch: Vercel sends URL-encoded America%2FNew_York while browser is in Europe/Moscow
    const subMismatch = await makeCleanSubmission(repo, {
      ip: '198.18.90.1',
      email: 'elena.sokolova@example.com',
      headers: { 'x-vercel-ip-country': 'US', 'x-vercel-ip-timezone': 'America%2FNew_York' },
    });
    const rMismatch = await evaluateVoteAttempt({
      ...subMismatch,
      repo,
      settings,
      secretKey: SECRET,
      dnsResolver: mockDnsOk,
    });
    assert.equal(getCheck(rMismatch, 'geo_env', 'geo_tz_match').status, 'fail');

    // Match: Vercel sends URL-encoded Europe%2FMoscow matching browser Europe/Moscow
    const subMatch = await makeCleanSubmission(repo, {
      ip: '198.18.90.2',
      email: 'dmitry.volkov@example.com',
      headers: { 'x-vercel-ip-country': 'RU', 'x-vercel-ip-timezone': 'Europe%2FMoscow' },
    });
    const rMatch = await evaluateVoteAttempt({
      ...subMatch,
      repo,
      settings,
      secretKey: SECRET,
      dnsResolver: mockDnsOk,
    });
    assert.equal(getCheck(rMatch, 'geo_env', 'geo_tz_match').status, 'pass');
  } finally {
    await repo.close();
  }
});

test('Manual review triggers when defense is not 100% certain (gray zone or single layer fail) and respects settings', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({
      powDifficulty: 2,
      riskThreshold: 50,
      flagThreshold: 25,
      manualReviewEnabled: true,
      blockMode: 'silent_block',
    });

    // 1. Single check fail below flagThreshold (locale_coherence = 22 < 25) -> manual_review!
    const subLocale = await makeCleanSubmission(repo, {
      ip: '198.18.91.1',
      email: 'olga.karpova@example.com',
      headers: { 'accept-language': 'fr-FR,fr;q=0.9' },
    });
    const rLocale = await evaluateVoteAttempt({ ...subLocale, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rLocale.riskScore, 22);
    assert.equal(rLocale.failedLayers, 1);
    assert.equal(rLocale.verdict, 'manual_review');
    assert.equal(rLocale.reviewStatus, 'pending');
    assert.equal(rLocale.originalVerdict, 'manual_review');
    assert.equal(rLocale.userVisibleResult, 'accepted'); // stealthy in silent_block mode
    assert.ok(rLocale.blockingReason);

    // 2. Gray-zone risk (25..49) in hard_block mode -> manual_review with userVisibleResult='pending_review'
    const hardSettings = await repo.saveSettings({ blockMode: 'hard_block' });
    const subGray = await makeCleanSubmission(repo, {
      ip: '198.18.91.2',
      email: 'victor.petrov@example.com',
      headers: { 'x-vercel-ip-country': 'US', 'x-vercel-ip-timezone': 'America%2FNew_York' }, // +32 fail
    });
    const rGray = await evaluateVoteAttempt({ ...subGray, repo, settings: hardSettings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rGray.riskScore, 32);
    assert.equal(rGray.verdict, 'manual_review');
    assert.equal(rGray.reviewStatus, 'pending');
    assert.equal(rGray.userVisibleResult, 'pending_review');

    // 3. Minor warn below flagThreshold (pasted + fast = 15, 0 failedLayers) -> stays accepted
    const subMinorWarn = await makeCleanSubmission(repo, {
      ip: '198.18.91.3',
      email: 'marina.belova@example.com',
      behavior: {
        dwellTimeMs: 2600,
        interactionTimeMs: 1200,
        mouseMoves: 15,
        mousePathLength: 320,
        mouseStraightness: 0.78,
        mouseSpeedStdDev: 0.3,
        touchEvents: 0,
        keystrokes: 0,
        pasted: true,
        focusCount: 1,
        clickTrusted: true,
        submitTrusted: true,
      },
    });
    const rMinor = await evaluateVoteAttempt({ ...subMinorWarn, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rMinor.riskScore, 15);
    assert.equal(rMinor.failedLayers, 0);
    assert.equal(rMinor.verdict, 'accepted');
    assert.equal(rMinor.reviewStatus, null);

    // 4. manualReviewEnabled=false falls back to legacy 'flagged' verdict
    const legacySettings = await repo.saveSettings({ manualReviewEnabled: false, blockMode: 'silent_block' });
    const subLegacy = await makeCleanSubmission(repo, {
      ip: '198.18.91.4',
      email: 'igor.stepanov@example.com',
      headers: { 'x-vercel-ip-country': 'US', 'x-vercel-ip-timezone': 'America%2FNew_York' },
    });
    const rLegacy = await evaluateVoteAttempt({ ...subLegacy, repo, settings: legacySettings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rLegacy.verdict, 'flagged');
    assert.equal(rLegacy.reviewStatus, null);
  } finally {
    await repo.close();
  }
});

test('Audit fixes across all 6 layers: Vercel headers, IPv6 /48, empty-screen FP bypass, Linux UA mismatch, dual-stack WebRTC, same-country TZ drift, and tampered storage graph linkage', async () => {
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2, trustProxyHeaders: true });

    // 1. Layer 1: x-vercel-forwarded-for takes precedence over spoofed X-Forwarded-For, and benign single-hop Vercel Forwarded does not false-positive
    const subVercel = await makeCleanSubmission(repo, {
      ip: '198.18.92.10',
      email: 'svetlana.orlova@example.com',
      headers: {
        'x-vercel-id': 'dub1::abc123',
        'x-vercel-forwarded-for': '198.18.92.10',
        'x-forwarded-for': '198.18.92.10',
        forwarded: 'for=198.18.92.10;proto=https;host=vote.example.com',
      },
    });
    const rVercel = await evaluateVoteAttempt({ ...subVercel, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rVercel.ip, '198.18.92.10');
    assert.equal(getCheck(rVercel, 'network', 'proxy_headers').status, 'pass');
    assert.equal(rVercel.riskScore, 0);

    // Spoofed X-Forwarded-For prepended before real Vercel IP -> uses real x-vercel-forwarded-for AND flags multi-hop proxy_headers
    const subSpoofXff = await makeCleanSubmission(repo, {
      ip: '198.18.92.11',
      email: 'artem.gusev@example.com',
      headers: {
        'x-vercel-id': 'dub1::def456',
        'x-vercel-forwarded-for': '198.18.92.11',
        'x-forwarded-for': '1.2.3.4, 198.18.92.11',
      },
    });
    const rSpoofXff = await evaluateVoteAttempt({ ...subSpoofXff, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rSpoofXff.ip, '198.18.92.11');
    assert.equal(getCheck(rSpoofXff, 'network', 'proxy_headers').status, 'warn');

    // IPv6 normalization and proper /48 subnet expansion
    const subV6a = await makeCleanSubmission(repo, {
      ip: '[2001:DB8::1]:443',
      email: 'ipv6.user1@example.com',
    });
    const rV6a = await evaluateVoteAttempt({ ...subV6a, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rV6a.ip, '2001:db8::1');
    assert.equal(rV6a.subnet, '2001:db8:0::/48');

    const subV6b = await makeCleanSubmission(repo, {
      ip: '2001:db8::2',
      email: 'ipv6.user2@example.com',
    });
    const rV6b = await evaluateVoteAttempt({ ...subV6b, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rV6b.subnet, '2001:db8:0::/48');

    // 2. Layer 2: { screen: {} } bypass is blocked; Linux desktop UA vs Win32 platform is caught
    const subEmptyScreen = await makeCleanSubmission(repo, {
      ip: '198.18.92.20',
      email: 'bypass.screen@example.com',
      fingerprint: { screen: {} },
    });
    const rEmptyScreen = await evaluateVoteAttempt({ ...subEmptyScreen, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rEmptyScreen, 'fingerprint', 'fp_presence').status, 'fail');
    assert.ok(rEmptyScreen.riskScore >= 45);

    const subLinuxMismatch = await makeCleanSubmission(repo, {
      ip: '198.18.92.21',
      email: 'linux.spoof@example.com',
      headers: {
        'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      },
    });
    const rLinuxMismatch = await evaluateVoteAttempt({ ...subLinuxMismatch, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.notEqual(getCheck(rLinuxMismatch, 'fingerprint', 'automation_headless').status, 'pass');

    // 3. Layer 4: Dual-stack IPv4 HTTP + IPv6 WebRTC does NOT false-positive
    const subDualStack = await makeCleanSubmission(repo, {
      ip: '198.18.92.30',
      email: 'dualstack.user@example.com',
      geoEnv: {
        timezone: 'Europe/Moscow',
        timezoneOffset: getExpectedJsOffsetMinutes('Europe/Moscow'),
        language: 'ru-RU',
        languages: ['ru-RU', 'ru'],
        webrtc: { supported: true, localIps: [], publicIps: ['2a00:1450:4001:81a::200e'], candidateTypes: ['srflx'] },
      },
    });
    const rDualStack = await evaluateVoteAttempt({ ...subDualStack, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rDualStack, 'geo_env', 'webrtc_ip_leak').status, 'unverified');
    assert.equal(rDualStack.riskScore, 0);

    // 4. Layer 4: Same-country RU mobile carrier GeoIP city drift (RU/Europe/Moscow IP vs Asia/Novosibirsk browser) -> mild warn (+10), accepted
    const subRuDrift = await makeCleanSubmission(repo, {
      ip: '198.18.92.31',
      email: 'siberia.mobile@example.com',
      timezone: 'Asia/Novosibirsk',
      headers: { 'x-vercel-ip-country': 'RU', 'x-vercel-ip-timezone': 'Europe%2FMoscow' },
    });
    const rRuDrift = await evaluateVoteAttempt({ ...subRuDrift, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rRuDrift, 'geo_env', 'geo_tz_match').status, 'warn');
    assert.equal(getCheck(rRuDrift, 'geo_env', 'geo_tz_match').score, 10);
    assert.equal(rRuDrift.verdict, 'accepted');

    // 5. Layer 3: Tampered localStorage with surviving IndexedDB links graph to original storage token
    const origTok = 'orig_idb_token_777';
    const subStore1 = await makeCleanSubmission(repo, {
      ip: '198.18.92.40',
      email: 'store.orig@example.com',
      storageId: origTok,
    });
    await evaluateVoteAttempt({ ...subStore1, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });

    const subStore2 = await makeCleanSubmission(repo, {
      ip: '198.18.92.41',
      email: 'store.tamper@example.com',
      storage: {
        localStorageId: 'fake_overwritten_local_tok',
        sessionStorageId: 'fake_overwritten_local_tok',
        indexedDbId: origTok,
        cacheId: origTok,
        restoredFromBackup: 'IndexedDB (конфликт с localStorage)',
        storageBlocked: false,
        quotaBytes: 4_000_000_000,
        incognitoSuspected: false,
      },
    });
    const rStore2 = await evaluateVoteAttempt({ ...subStore2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rStore2.storageToken, origTok);
    assert.equal(getCheck(rStore2, 'storage', 'storage_reuse').status, 'fail');
    assert.equal(getCheck(rStore2, 'email_graph', 'relation_graph').status, 'fail');
  } finally {
    await repo.close();
  }
});

test('Security hardening: Vercel edge headers resist CF/X-Geo spoofing, canvas-only collisions do not poison graph, whitespace FP & mobile UA spoofs caught, Yandex hyphen alias & IPv6 ULA accurate', async () => {
  const { buildAdminGraphView } = await import('../src/engine/graph.js');
  const { isLoopbackOrPrivate } = await import('../src/data/vpn-cidrs.js');
  const repo = initDatabase(':memory:');
  try {
    const settings = await repo.saveSettings({ powDifficulty: 2, trustProxyHeaders: true });

    // 1. On Vercel, forged CF-Connecting-IP / CF-IPCountry / X-Geo-Timezone MUST NOT override x-vercel-* headers!
    const subSpoofVercel = await makeCleanSubmission(repo, {
      ip: '198.18.93.10',
      email: 'spoof.vercel@example.com',
      headers: {
        'x-vercel-id': 'dub1::xyz999',
        'x-vercel-forwarded-for': '198.18.93.10',
        'cf-connecting-ip': '8.8.8.8',
        'x-vercel-ip-country': 'US',
        'x-vercel-ip-timezone': 'America%2FNew_York',
        'cf-ipcountry': 'RU',
        'x-geo-timezone': 'Europe/Moscow',
      },
    });
    const rSpoofVercel = await evaluateVoteAttempt({ ...subSpoofVercel, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rSpoofVercel.ip, '198.18.93.10');
    assert.equal(getCheck(rSpoofVercel, 'network', 'proxy_headers').status, 'warn');
    assert.equal(getCheck(rSpoofVercel, 'geo_env', 'geo_tz_match').status, 'fail');

    // 2. Two unrelated voters (e.g. two iPhone 15s) sharing ONLY canvasHash must NOT falsely link in Layer 6 graph or sharedHubs
    const sharedIphoneCanvas = 'iphone15_identical_canvas_hash';
    const subPhone1 = await makeCleanSubmission(repo, {
      ip: '198.18.93.20',
      email: 'iphone.owner1@example.com',
      canvasHash: sharedIphoneCanvas,
    });
    const rPhone1 = await evaluateVoteAttempt({ ...subPhone1, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rPhone1.verdict, 'accepted');

    const subPhone2 = await makeCleanSubmission(repo, {
      ip: '198.18.93.21',
      email: 'iphone.owner2@example.com',
      canvasHash: sharedIphoneCanvas,
    });
    const rPhone2 = await evaluateVoteAttempt({ ...subPhone2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rPhone2, 'email_graph', 'relation_graph').status, 'pass');
    assert.equal(rPhone2.verdict, 'accepted');
    assert.equal(rPhone2.riskScore, 0);

    const graphView = await buildAdminGraphView(repo);
    assert.ok(!graphView.sharedHubs.some((h) => h.type === 'canvas'), 'Canvas nodes must not appear as unfocusable sharedHubs');

    // 3. Whitespace-only canvasHash must NOT bypass Layer 2 fp_presence
    const subBlankFp = await makeCleanSubmission(repo, {
      ip: '198.18.93.30',
      email: 'blank.canvas@example.com',
      fingerprint: {
        canvasHash: '     ',
        webgl: { supported: false, vendor: null, renderer: null, hash: '  ' },
        audioHash: '',
        fontsHash: ' ',
        screen: { width: 1920, height: 1080, colorDepth: 24, pixelRatio: 1 },
        hardware: { cores: 8, memory: 16, platform: 'Win32' },
        automation: { webdriver: false, botGlobals: [] },
      },
    });
    const rBlankFp = await evaluateVoteAttempt({ ...subBlankFp, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rBlankFp, 'fingerprint', 'fp_presence').status, 'fail');
    assert.equal(rBlankFp.canvasHash, null);

    // 4. Spoofed Android & iPhone UAs with desktop Win32 platform are caught
    const subAndroidSpoof = await makeCleanSubmission(repo, {
      ip: '198.18.93.31',
      email: 'android.spoof@example.com',
      headers: {
        'user-agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
      },
    });
    const rAndroidSpoof = await evaluateVoteAttempt({ ...subAndroidSpoof, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.notEqual(getCheck(rAndroidSpoof, 'fingerprint', 'automation_headless').status, 'pass');

    const subIosSpoof = await makeCleanSubmission(repo, {
      ip: '198.18.93.32',
      email: 'iphone.spoof@example.com',
      headers: {
        'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
      },
    });
    const rIosSpoof = await evaluateVoteAttempt({ ...subIosSpoof, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.notEqual(getCheck(rIosSpoof, 'fingerprint', 'automation_headless').status, 'pass');

    // 5. Yandex hyphen/dot alias equivalence catches duplicate vote
    assert.equal(normalizeEmail('ivan-petrov@yandex.ru').canonicalEmail, 'ivan.petrov@yandex.ru');
    assert.equal(normalizeEmail('ivan.petrov@ya.ru').canonicalEmail, 'ivan.petrov@yandex.ru');
    const subYa1 = await makeCleanSubmission(repo, { ip: '198.18.94.40', email: 'sergey.orlov@yandex.ru' });
    const rYa1 = await evaluateVoteAttempt({ ...subYa1, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(rYa1.verdict, 'accepted');
    const subYa2 = await makeCleanSubmission(repo, { ip: '198.18.94.41', email: 'sergey-orlov@ya.ru' });
    const rYa2 = await evaluateVoteAttempt({ ...subYa2, repo, settings, secretKey: SECRET, dnsResolver: mockDnsOk });
    assert.equal(getCheck(rYa2, 'email_graph', 'canonical_duplicate').status, 'fail');
    assert.equal(rYa2.verdict, 'silent_blocked');

    // 6. IPv6 ULA / link-local precision
    assert.equal(isLoopbackOrPrivate('fc00::1'), true);
    assert.equal(isLoopbackOrPrivate('fd12:3456::1'), true);
    assert.equal(isLoopbackOrPrivate('fe80::1'), true);
    assert.equal(isLoopbackOrPrivate('fc0:1234::1'), false); // 0fc0::/16 is NOT fc00::/7
  } finally {
    await repo.close();
  }
});

test('External Email-API adapter: AbstractAPI Reputation fallback, ZeroBounce ip_address param & error surfacing, Kickbox & Custom templates', async () => {
  const { verifyEmailExternalApi, clearEmailApiCache } = await import('../src/engine/emailVerifyApi.js');
  clearEmailApiCache();

  // 1. AbstractAPI falls back to Email Reputation API when Email Validation returns 401
  const abstractUrls = [];
  const abstractRes = await verifyEmailExternalApi(
    'real.user@gmail.com',
    { emailApiProvider: 'abstract', emailApiKey: 'abs-rep-key-secret' },
    {
      fetchFn: async (url) => {
        abstractUrls.push(url);
        if (url.includes('emailvalidation.abstractapi.com')) {
          return {
            ok: false,
            status: 401,
            text: async () => JSON.stringify({ error: { message: 'Invalid API key for Email Validation' } }),
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              email_address: 'real.user@gmail.com',
              email_deliverability: { status: 'deliverable', status_detail: 'valid_email', is_smtp_valid: true },
              email_quality: { is_disposable: false, is_catchall: false, score: 0.92 },
              email_risk: { address_risk_status: 'low' },
            }),
        };
      },
    }
  );
  assert.equal(abstractUrls.length, 2);
  assert.ok(abstractUrls[0].includes('emailvalidation.abstractapi.com'));
  assert.ok(abstractUrls[1].includes('emailreputation.abstractapi.com'));
  assert.equal(abstractRes.status, 'pass');
  assert.equal(abstractRes.evidence.endpointVariant, 'abstract_reputation');

  // AbstractAPI Email Reputation catches undeliverable address
  const abstractBad = await verifyEmailExternalApi(
    'ghost.user@gmail.com',
    { emailApiProvider: 'abstract', emailApiKey: 'abs-rep-key-secret' },
    {
      fetchFn: async (url) => {
        if (url.includes('emailvalidation.abstractapi.com')) {
          return { ok: false, status: 401, text: async () => '{}' };
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              email_deliverability: { status: 'undeliverable', status_detail: 'mailbox_not_found', is_smtp_valid: false },
              email_quality: { is_disposable: false },
            }),
        };
      },
    }
  );
  assert.equal(abstractBad.status, 'fail');
  assert.equal(abstractBad.score, 55);

  // AbstractAPI Email Reputation: unknown/catch-all with is_smtp_valid=false must NOT false-positive as fail/undeliverable
  const abstractUnknown = await verifyEmailExternalApi(
    'corp.user@outlook.com',
    { emailApiProvider: 'abstract_reputation', emailApiKey: 'abs-rep-key-secret' },
    {
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            email_deliverability: { status: 'unknown', status_detail: 'smtp_timeout', is_smtp_valid: false, is_mx_valid: true, is_format_valid: true },
            email_quality: { is_disposable: false, is_catchall: false },
          }),
      }),
    }
  );
  assert.equal(abstractUnknown.status, 'unverified', 'AbstractAPI status=unknown with is_smtp_valid=false must stay unverified, not fail');

  const abstractCatchall = await verifyEmailExternalApi(
    'team@company-catchall.io',
    { emailApiProvider: 'abstract_reputation', emailApiKey: 'abs-rep-key-secret' },
    {
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            email_deliverability: { status: 'risky', status_detail: 'catch_all', is_smtp_valid: false, is_mx_valid: true, is_format_valid: true },
            email_quality: { is_disposable: false, is_catchall: true },
          }),
      }),
    }
  );
  assert.equal(abstractCatchall.status, 'warn', 'AbstractAPI catch-all with is_smtp_valid=false must be warn, not fail');

  // AbstractAPI 403 quota error on Email Validation must NOT be masked as 401 when Reputation fallback returns 401
  const abstractQuota = await verifyEmailExternalApi(
    'quota@example.com',
    { emailApiProvider: 'abstract', emailApiKey: 'abs-quota-key' },
    {
      fetchFn: async (url) => {
        if (url.includes('emailvalidation.abstractapi.com')) {
          return {
            ok: false,
            status: 403,
            text: async () => JSON.stringify({ error: { message: 'Monthly quota reached' } }),
          };
        }
        return {
          ok: false,
          status: 401,
          text: async () => JSON.stringify({ error: { message: 'Invalid API key' } }),
        };
      },
    }
  );
  assert.equal(abstractQuota.status, 'unverified');
  assert.equal(abstractQuota.evidence.httpStatus, 403);
  assert.ok(abstractQuota.detail.includes('Monthly quota reached'));

  // ZeroBounce EU regional fallback: api.zerobounce.net 401 -> automatic retry on api-eu.zerobounce.net succeeds
  const zbUrls = [];
  const zbEuRes = await verifyEmailExternalApi(
    'eu.user@example.de',
    { emailApiProvider: 'zerobounce', emailApiKey: 'zb+eu/key=123' },
    {
      fetchFn: async (url) => {
        zbUrls.push(url);
        if (url.includes('api-eu.zerobounce.net')) {
          return { ok: true, status: 200, text: async () => JSON.stringify({ status: 'valid' }) };
        }
        return { ok: false, status: 401, text: async () => JSON.stringify({ error: 'Invalid API key' }) };
      },
    }
  );
  assert.equal(zbUrls.length, 2);
  assert.ok(zbUrls[1].includes('api-eu.zerobounce.net'));
  assert.equal(zbEuRes.status, 'pass');
  assert.equal(zbEuRes.evidence.endpointVariant, 'zerobounce_eu');

  // 2. ZeroBounce includes required &ip_address= param and surfaces HTTP-200 JSON errors cleanly without leaking API key (including URL-encoded keys)
  let zbUrl = '';
  const zbErr = await verifyEmailExternalApi(
    'check@example.com',
    { emailApiProvider: 'zerobounce', emailApiKey: 'zb+secret/9999=' },
    {
      fetchFn: async (url) => {
        zbUrl = url;
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              error: `Invalid API Key zb+secret/9999= (${encodeURIComponent('zb+secret/9999=')}) or out of credits`,
            }),
        };
      },
    }
  );
  assert.ok(zbUrl.includes('&ip_address='), 'ZeroBounce URL must explicitly include &ip_address=');
  assert.equal(zbErr.status, 'unverified');
  assert.ok(zbErr.detail.includes('out of credits'));
  assert.ok(!zbErr.detail.includes('zb+secret/9999='), 'API key must never be leaked in error details');
  assert.ok(!zbErr.detail.includes(encodeURIComponent('zb+secret/9999=')), 'URL-encoded API key must never be leaked');

  // 3. Kickbox surfaces success:false message
  const kbErr = await verifyEmailExternalApi(
    'check@example.com',
    { emailApiProvider: 'kickbox', emailApiKey: 'kb-key-123' },
    {
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ success: false, message: 'Insufficient balance' }),
      }),
    }
  );
  assert.equal(kbErr.status, 'unverified');
  assert.ok(kbErr.detail.includes('Insufficient balance'));

  // 4. Custom URL supports {email} and {api_key} templates AND plain-text responses
  let customSeenUrl = '';
  let customHeaders = null;
  const customRes = await verifyEmailExternalApi(
    'user+1@example.org',
    {
      emailApiProvider: 'custom',
      emailApiKey: 'my-token',
      emailApiCustomUrl: 'https://verify.example.test/check?key={api_key}&addr={email}',
    },
    {
      fetchFn: async (url, opts) => {
        customSeenUrl = url;
        customHeaders = opts.headers;
        return { ok: true, status: 200, text: async () => 'invalid' };
      },
    }
  );
  assert.equal(customSeenUrl, 'https://verify.example.test/check?key=my-token&addr=user%2B1%40example.org');
  assert.equal(customHeaders.Authorization, undefined);
  assert.equal(customRes.status, 'fail');
});

test('Obsidian graph physics breaks K4,4 bipartite collinear degeneracy and preserves pinned nodes on scatter', async () => {
  const {
    DEFAULT_PHYSICS,
    createNodePhysicsProps,
    recenterHomeAnchors,
    createEdgePhysicsProps,
    scatterNodes,
    stepForcePhysics,
  } = await import('../public/admin/graph-physics.js');

  // Exact K4,4 + pattern topology from the user screenshot
  const rawNodes = [
    { id: 'email:pupka129401285492895290@gmail.com', type: 'email', degree: 4, r: 12 },
    { id: 'email:abobablack09@gmail.com', type: 'email', degree: 5, r: 13 },
    { id: 'email:zalupacom@gmail.com', type: 'email', degree: 4, r: 12 },
    { id: 'email:danildubovoj@gmail.com', type: 'email', degree: 4, r: 12 },
    { id: 'ip:188.134.90.115', type: 'ip', degree: 4, r: 12 },
    { id: 'device:4a31e0f4fe', type: 'device', degree: 4, r: 12 },
    { id: 'storage:4210fb191b', type: 'storage', degree: 4, r: 12 },
    { id: 'cookie:2f503d0fb1', type: 'cookie', degree: 4, r: 12 },
    { id: 'pattern:abobablack*@gmail.com', type: 'pattern', degree: 1, r: 7 },
  ];

  const nodes = rawNodes.map((n, idx) => ({ ...n, ...createNodePhysicsProps(n, rawNodes.length, 0, idx), pinned: false }));
  recenterHomeAnchors(nodes);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const rawEdges = [];
  for (const e of rawNodes.slice(0, 4)) {
    for (const h of rawNodes.slice(4, 8)) {
      rawEdges.push({ source: e.id, target: h.id, relation: `uses_${h.type}`, weight: 1 });
    }
  }
  rawEdges.push({ source: rawNodes[1].id, target: rawNodes[8].id, relation: 'uses_pattern', weight: 1 });
  const edges = rawEdges.map((e) => ({
    ...e,
    ...createEdgePhysicsProps(e),
    sourceNode: byId.get(e.source),
    targetNode: byId.get(e.target),
  }));

  stepForcePhysics(nodes, edges, DEFAULT_PHYSICS, { alpha: 1.0, steps: 800 });

  const spreadRatio = (pts) => {
    const mx = pts.reduce((s, p) => s + p.x, 0) / pts.length;
    const my = pts.reduce((s, p) => s + p.y, 0) / pts.length;
    let sxx = 0;
    let syy = 0;
    let sxy = 0;
    for (const p of pts) {
      const dx = p.x - mx;
      const dy = p.y - my;
      sxx += dx * dx;
      syy += dy * dy;
      sxy += dx * dy;
    }
    const tr = sxx + syy;
    const det = sxx * syy - sxy * sxy;
    const disc = Math.sqrt(Math.max(0, (tr * tr) / 4 - det));
    const l1 = tr / 2 + disc;
    const l2 = Math.max(0, tr / 2 - disc);
    return Math.sqrt(l2 / Math.max(1e-9, l1));
  };

  let minDist = Infinity;
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      minDist = Math.min(minDist, Math.hypot(nodes[i].x - nodes[j].x, nodes[i].y - nodes[j].y));
    }
  }

  assert.ok(spreadRatio(nodes) > 0.5, `Expected organic 2D spread, got ${spreadRatio(nodes)}`);
  assert.ok(spreadRatio(nodes.slice(0, 4)) > 0.3, `Email partition must not collapse onto a line, got ${spreadRatio(nodes.slice(0, 4))}`);
  assert.ok(spreadRatio(nodes.slice(4, 8)) > 0.3, `Shared hubs must not collapse onto a line, got ${spreadRatio(nodes.slice(4, 8))}`);
  assert.ok(minDist >= 40, `Expected minimum spacing >= 40px, got ${minDist}`);

  // Scatter preserves pinned node position while moving unpinned nodes
  nodes[0].pinned = true;
  const pinnedX = nodes[0].x;
  const pinnedY = nodes[0].y;
  const prevX1 = nodes[1].x;
  scatterNodes(nodes, 424242);
  assert.equal(nodes[0].x, pinnedX);
  assert.equal(nodes[0].y, pinnedY);
  assert.notEqual(nodes[1].x, prevX1);
});

test('Email comparison engine detects multi-account links, aliases, distinct users, and suggests closest match', async () => {
  const { compareAttempts, suggestComparisonTarget } = await import('../public/admin/compare-utils.js');

  const now = Date.now();
  const voteA = {
    id: 1,
    createdAt: new Date(now).toISOString(),
    createdAtMs: now,
    rawEmail: 'ivan.petrov@gmail.com',
    canonicalEmail: 'ivanpetrov@gmail.com',
    emailDomain: 'gmail.com',
    emailPrefixPattern: null,
    ip: '188.134.90.115',
    subnet: '188.134.90.0/24',
    deviceHash: 'dev_hash_same_pc',
    canvasHash: 'cnv_1',
    webglHash: 'wgl_1',
    audioHash: 'aud_1',
    storageToken: 'tok_shared_1',
    cookieToken: 'ck_shared_1',
    verdict: 'accepted',
    riskScore: 0,
    riskThreshold: 50,
    layerResults: [],
    telemetry: {
      userAgent: 'Chrome/131',
      geoEnv: { timezone: 'Europe/Moscow', language: 'ru-RU' },
      fingerprintSummary: { screen: { width: 1920, height: 1080 }, hardware: { cores: 8, memory: 16, platform: 'Win32' } },
      behavior: { dwellTimeMs: 4200, mouseMoves: 25, keystrokes: 16 },
    },
  };

  const voteSameUser = {
    ...voteA,
    id: 2,
    createdAtMs: now + 35_000,
    createdAt: new Date(now + 35_000).toISOString(),
    rawEmail: 'ivanpetrov+alt@gmail.com',
    canonicalEmail: 'ivanpetrov@gmail.com',
    verdict: 'silent_blocked',
    riskScore: 95,
  };

  const voteDifferentUser = {
    id: 3,
    createdAt: new Date(now + 3_600_000).toISOString(),
    createdAtMs: now + 3_600_000,
    rawEmail: 'elena.sokolova@yandex.ru',
    canonicalEmail: 'elena.sokolova@yandex.ru',
    emailDomain: 'yandex.ru',
    emailPrefixPattern: null,
    ip: '91.201.44.12',
    subnet: '91.201.44.0/24',
    deviceHash: 'dev_hash_other_mac',
    canvasHash: 'cnv_2',
    webglHash: 'wgl_2',
    audioHash: 'aud_2',
    storageToken: 'tok_other_2',
    cookieToken: 'ck_other_2',
    verdict: 'accepted',
    riskScore: 0,
    riskThreshold: 50,
    layerResults: [],
    telemetry: null,
  };

  const highCmp = compareAttempts(voteA, voteSameUser);
  assert.equal(highCmp.matchLevel, 'high');
  assert.ok(highCmp.matchScore >= 80);
  assert.ok(highCmp.sharedSignals.some((s) => s.label.includes('канонический email')));
  assert.ok(highCmp.sharedSignals.some((s) => s.label.includes('deviceHash')));

  const lowCmp = compareAttempts(voteA, voteDifferentUser);
  assert.equal(lowCmp.matchLevel, 'low');
  assert.ok(lowCmp.matchScore < 25);
  assert.equal(lowCmp.sharedSignals.length, 0);

  // suggestComparisonTarget picks voteSameUser over voteDifferentUser
  const suggested = suggestComparisonTarget(voteA, [voteA, voteDifferentUser, voteSameUser]);
  assert.equal(suggested.id, voteSameUser.id);

  // Missing timestamps must NOT falsely trigger closeInTime, and shared public gmail.com domain must NOT mark email row as partial
  const voteOtherGmailNoTs = {
    ...voteDifferentUser,
    id: 4,
    createdAt: null,
    createdAtMs: null,
    rawEmail: 'maria.kuznetsova@gmail.com',
    canonicalEmail: 'mariakuznetsova@gmail.com',
    emailDomain: 'gmail.com',
  };
  const edgeCmp = compareAttempts({ ...voteA, createdAtMs: null, createdAt: null }, voteOtherGmailNoTs);
  assert.equal(edgeCmp.rows.find((r) => r.key === 'time').match, 'neutral');
  assert.equal(edgeCmp.rows.find((r) => r.key === 'email').match, 'diff');
  assert.ok(!edgeCmp.sharedSignals.some((s) => s.label.includes('Интервал')));
});
