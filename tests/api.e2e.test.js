import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startServer } from '../src/server.js';
import { solvePowSync } from '../src/engine/challenge.js';
import { getExpectedJsOffsetMinutes } from '../src/engine/layers/geoEnv.js';

const mockDnsOk = {
  resolveMx: async () => [{ exchange: 'mx.example.com', priority: 10 }],
  resolve4: async () => ['93.184.216.34'],
};

function extractCookieHeader(res) {
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  return setCookies.map((c) => c.split(';')[0]).join('; ');
}

function makeHumanPayload(challenge, overrides = {}) {
  const salt = Math.random().toString(16).slice(2, 10);
  const tz = 'Europe/Moscow';
  const st = overrides.storageId || `st_${salt}`;
  return {
    email: overrides.email || `human_${salt}@example.com`,
    website: '',
    challenge: {
      nonce: challenge.nonce,
      sig: challenge.sig,
      solution: solvePowSync(challenge.nonce, challenge.difficulty),
    },
    fingerprint: {
      canvasHash: `cnv_${salt}`,
      webgl: { supported: true, vendor: 'NVIDIA', renderer: 'ANGLE (NVIDIA GeForce RTX 3060)', hash: `wgl_${salt}` },
      audioHash: `aud_${salt}`,
      fontsCount: 20,
      fontsHash: `fnt_${salt}`,
      hardware: { cores: 8, memory: 16, platform: 'Win32', maxTouchPoints: 0 },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelRatio: 1 },
      automation: { webdriver: false, botGlobals: [], zeroOuterDimensions: false, languagesEmpty: false, tamperedPrototypes: false },
    },
    storage: {
      localStorageId: st,
      sessionStorageId: st,
      indexedDbId: st,
      cacheId: st,
      restoredFromBackup: null,
      storageBlocked: false,
      quotaBytes: 4_000_000_000,
      incognitoSuspected: false,
    },
    geoEnv: {
      timezone: tz,
      timezoneOffset: getExpectedJsOffsetMinutes(tz),
      language: 'ru-RU',
      languages: ['ru-RU', 'ru'],
      webrtc: { supported: true, localIps: [], publicIps: [], candidateTypes: ['host'] },
    },
    behavior: {
      dwellTimeMs: 4200,
      interactionTimeMs: 2800,
      mouseMoves: 30,
      mousePathLength: 520,
      mouseStraightness: 0.74,
      mouseSpeedStdDev: 0.35,
      touchEvents: 0,
      keystrokes: 16,
      keyDwellMeanMs: 90,
      keyFlightMeanMs: 140,
      keyFlightStdDev: 35,
      pasted: false,
      focusCount: 1,
      clickTrusted: true,
      submitTrusted: true,
    },
    ...overrides,
  };
}

const BROWSER_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Accept-Language': 'ru-RU,ru;q=0.9',
  'Sec-Fetch-Site': 'same-origin',
  'Sec-Fetch-Mode': 'cors',
};

test('Full E2E flow: public voting, silent_block vs hard_block, admin auth, inspection, graph, and reset', async () => {
  const srv = await startServer({
    port: 0,
    dbPath: ':memory:',
    adminPassword: 'secret-test-password',
    autoAdminToken: 'desktop-secret-token',
    dnsResolver: mockDnsOk,
  });

  try {
    // Make PoW fast for tests
    await srv.repo.saveSettings({ powDifficulty: 2 });

    // Health endpoint reports active backend
    const healthRes = await fetch(`${srv.url}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthData = await healthRes.json();
    assert.equal(healthData.ok, true);
    assert.equal(healthData.storage, 'sqlite');

    // 1. Public pages render
    const homeRes = await fetch(`${srv.url}/`);
    assert.equal(homeRes.status, 200);
    const homeHtml = await homeRes.text();
    assert.ok(homeHtml.includes('Голосовать'));

    const adminPageRes = await fetch(`${srv.url}/admin`);
    assert.equal(adminPageRes.status, 200);

    // 2. Empty email returns 400
    const emptyRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: '   ' }),
    });
    assert.equal(emptyRes.status, 400);

    // 3. Clean human vote -> 200 "Ваш голос принят"
    const ch1Res = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, 'X-Forwarded-For': '198.18.10.1' },
    });
    assert.equal(ch1Res.status, 200);
    const ch1Cookie = extractCookieHeader(ch1Res);
    const ch1 = await ch1Res.json();

    const vote1Res = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: {
        ...BROWSER_HEADERS,
        'Content-Type': 'application/json',
        Cookie: ch1Cookie,
        'X-Forwarded-For': '198.18.10.1',
      },
      body: JSON.stringify(makeHumanPayload(ch1, { email: 'clean.voter@example.com' })),
    });
    assert.equal(vote1Res.status, 200);
    const vote1Data = await vote1Res.json();
    assert.equal(vote1Data.accepted, true);
    assert.equal(vote1Data.message, 'Ваш голос принят');

    // 4. Fraud attempt in default silent_block mode: still returns 200 "Ваш голос принят" to attacker!
    const ch2Res = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, 'X-Forwarded-For': '198.18.10.2' },
    });
    const ch2Cookie = extractCookieHeader(ch2Res);
    const ch2 = await ch2Res.json();

    const fraud1Res = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: {
        ...BROWSER_HEADERS,
        'Content-Type': 'application/json',
        Cookie: ch2Cookie,
        'X-Forwarded-For': '198.18.10.2',
      },
      body: JSON.stringify(makeHumanPayload(ch2, { email: 'bot@mailinator.com', website: 'spam-trap' })),
    });
    assert.equal(fraud1Res.status, 200);
    const fraud1Data = await fraud1Res.json();
    assert.equal(fraud1Data.accepted, true);
    assert.equal(fraud1Data.message, 'Ваш голос принят');

    // 5. Admin auth check: unauthenticated -> 401; wrong password -> 401; valid password -> 200
    const unauthStats = await fetch(`${srv.url}/api/admin/stats`);
    assert.equal(unauthStats.status, 401);

    const badLogin = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wrong' }),
    });
    assert.equal(badLogin.status, 401);

    const loginRes = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'secret-test-password' }),
    });
    assert.equal(loginRes.status, 200);
    const adminCookie = extractCookieHeader(loginRes);

    // Desktop token auto-auth also works
    const desktopSession = await fetch(`${srv.url}/api/admin/session`, {
      headers: { 'x-desktop-token': 'desktop-secret-token' },
    });
    const desktopData = await desktopSession.json();
    assert.equal(desktopData.authenticated, true);
    assert.equal(desktopData.desktopAutoAuth, true);

    // 6. Inspect attempts via Admin API: confirm vote 1 accepted and vote 2 silent_blocked
    const attemptsRes = await fetch(`${srv.url}/api/admin/attempts`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(attemptsRes.status, 200);
    const attemptsData = await attemptsRes.json();
    assert.equal(attemptsData.total, 2);

    const silentRow = attemptsData.items.find((i) => i.rawEmail === 'bot@mailinator.com');
    const cleanRow = attemptsData.items.find((i) => i.rawEmail === 'clean.voter@example.com');
    assert.equal(cleanRow.verdict, 'accepted');
    assert.equal(silentRow.verdict, 'silent_blocked');
    assert.equal(silentRow.userVisibleResult, 'accepted');
    assert.ok(silentRow.primaryBlockingLayer);
    assert.ok(silentRow.blockingReason);

    // Detail endpoint
    const detailRes = await fetch(`${srv.url}/api/admin/attempts/${silentRow.id}`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(detailRes.status, 200);
    const detail = await detailRes.json();
    assert.equal(detail.layerResults.length, 6);

    // 7. Switch to hard_block mode via Admin Settings API
    const putSetRes = await fetch(`${srv.url}/api/admin/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ blockMode: 'hard_block' }),
    });
    assert.equal(putSetRes.status, 200);
    const putSetData = await putSetRes.json();
    assert.equal(putSetData.settings.blockMode, 'hard_block');

    // Now a bot attempt returns HTTP 403 and verdict = hard_blocked
    const hardRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'curl/8.0' },
      body: JSON.stringify({ email: 'spammer@yopmail.com' }),
    });
    assert.equal(hardRes.status, 403);
    const hardData = await hardRes.json();
    assert.equal(hardData.accepted, false);

    // 8. Check stats & graph endpoints
    const statsRes = await fetch(`${srv.url}/api/admin/stats`, { headers: { Cookie: adminCookie } });
    const statsData = await statsRes.json();
    assert.equal(statsData.stats.totalAttempts, 3);
    assert.equal(statsData.stats.accepted, 1);
    assert.equal(statsData.stats.silentBlocked, 1);
    assert.equal(statsData.stats.hardBlocked, 1);

    const graphRes = await fetch(`${srv.url}/api/admin/graph`, { headers: { Cookie: adminCookie } });
    const graphData = await graphRes.json();
    assert.ok(graphData.nodes.length >= 3);
    assert.ok(graphData.edges.length >= 3);

    // 9. Reset data
    const resetRes = await fetch(`${srv.url}/api/admin/reset`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    assert.equal(resetRes.status, 200);

    const afterReset = await fetch(`${srv.url}/api/admin/attempts`, { headers: { Cookie: adminCookie } });
    const afterResetData = await afterReset.json();
    assert.equal(afterResetData.total, 0);

    // 10. Regression checks: CSP header, invalid limit/offset NaN handling, non-string nonce fuzz, direct POST cookie persistence, login rate-limiting
    assert.ok(homeRes.headers.get('content-security-policy')?.includes("script-src 'self'"));

    const nanQueryRes = await fetch(`${srv.url}/api/admin/attempts?limit=abc&offset=xyz`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(nanQueryRes.status, 200);

    const fuzzNonceRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'fuzz@example.com', challenge: { nonce: 12345, sig: 'abc', solution: '0' } }),
    });
    assert.notEqual(fuzzNonceRes.status, 500);

    // Direct POST without prior cookie persists issued vs_cid cookie so replay is caught on attempt 2
    await srv.repo.saveSettings({ blockMode: 'silent_block' });
    const directVote1 = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', 'X-Forwarded-For': '198.18.20.1' },
      body: JSON.stringify({ email: 'direct1@example.com' }),
    });
    const issuedCookie = extractCookieHeader(directVote1);
    assert.ok(issuedCookie.startsWith('vs_cid='));

    const chReplayRes = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, Cookie: issuedCookie, 'X-Forwarded-For': '198.18.20.2' },
    });
    const chReplay = await chReplayRes.json();
    await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: {
        ...BROWSER_HEADERS,
        'Content-Type': 'application/json',
        Cookie: issuedCookie,
        'X-Forwarded-For': '198.18.20.2',
      },
      body: JSON.stringify(makeHumanPayload(chReplay, { email: 'direct2@example.com' })),
    });
    const replayList = await (await fetch(`${srv.url}/api/admin/attempts`, { headers: { Cookie: adminCookie } })).json();
    const direct2Row = replayList.items.find((i) => i.rawEmail === 'direct2@example.com');
    const storageLayer = direct2Row.layerResults.find((l) => l.id === 'storage');
    assert.equal(storageLayer.checks.find((c) => c.id === 'storage_reuse').status, 'fail');

    // Admin login brute-force rate limit triggers 429 after 10 failures
    for (let i = 0; i < 10; i++) {
      await fetch(`${srv.url}/api/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 'wrong-password' }),
      });
    }
    const rateLimitedLogin = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'secret-test-password' }),
    });
    assert.equal(rateLimitedLogin.status, 429);
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    await srv.repo.close();
  }
});

test('Client pure-JS sha256Fallback matches Node crypto.createHash(sha256) across block boundaries', () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const voteAppSrc = fs.readFileSync(path.join(dir, '..', 'public', 'js', 'vote-app.js'), 'utf8');
  const match = voteAppSrc.match(/function sha256Fallback[\s\S]*?\n\}/);
  assert.ok(match, 'sha256Fallback function not found');
  const sha256Fallback = new Function(`return ${match[0]}`)();

  const samples = [
    '',
    'a',
    'abc',
    '0123456789abcdef0123456789abcdef:999',
    'x'.repeat(55),
    'x'.repeat(56),
    'x'.repeat(63),
    'x'.repeat(64),
    'x'.repeat(119),
    'x'.repeat(120),
    'x'.repeat(128),
    'Кириллица + emoji 🛡',
  ];
  for (const s of samples) {
    const expected = crypto.createHash('sha256').update(s).digest('hex');
    assert.equal(sha256Fallback(s), expected, `Mismatch for input length ${s.length}`);
  }
});
