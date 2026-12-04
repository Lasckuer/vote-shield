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

test('E2E 6-digit Email OTP flow, SMTP settings masking, test-email, wrong-code retry, replay & bypass blocking', async () => {
  const sentEmails = [];
  const mockMailTransport = {
    sendMail: async (mail) => {
      sentEmails.push(mail);
      return { messageId: `mock-${sentEmails.length}` };
    },
  };

  const srv = await startServer({
    port: 0,
    dbPath: ':memory:',
    adminPassword: 'otp-admin-password',
    dnsResolver: mockDnsOk,
    mailTransport: mockMailTransport,
  });

  try {
    // 1. Admin login & configure SMTP + requireEmailOtp
    const loginRes = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'otp-admin-password' }),
    });
    assert.equal(loginRes.status, 200);
    const adminCookie = extractCookieHeader(loginRes);

    const saveRes = await fetch(`${srv.url}/api/admin/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        powDifficulty: 2,
        requireEmailOtp: true,
        smtpMode: 'smtp',
        smtpHost: 'smtp.example.org',
        smtpPort: 587,
        smtpUser: 'noreply@example.org',
        smtpPass: 'super-secret-smtp-pass',
        smtpFrom: 'VoteShield <noreply@example.org>',
      }),
    });
    assert.equal(saveRes.status, 200);
    const saveData = await saveRes.json();
    // Secret password must NEVER be echoed back in API responses
    assert.equal(saveData.settings.smtpPass, '');
    assert.equal(saveData.settings.smtpPassConfigured, true);

    // Updating another field without smtpPass must preserve stored password
    const save2 = await (
      await fetch(`${srv.url}/api/admin/settings`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
        body: JSON.stringify({ smtpPass: '', rateLimitMaxPerIp: 4 }),
      })
    ).json();
    assert.equal(save2.settings.smtpPassConfigured, true);
    const storedRaw = await srv.repo.getSettings();
    assert.equal(storedRaw.smtpPass, 'super-secret-smtp-pass');

    // 2. Test SMTP endpoint works with saved settings AND with unsaved draft smtpConfig (preserving saved password)
    const smtpTestRes = await fetch(`${srv.url}/api/admin/smtp/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ to: 'admin.verify@example.org' }),
    });
    assert.equal(smtpTestRes.status, 200);
    assert.equal(sentEmails.length, 1);

    const smtpDraftRes = await fetch(`${srv.url}/api/admin/smtp/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        to: 'admin.draft@example.org',
        smtpConfig: {
          smtpMode: 'smtp',
          smtpHost: 'smtp.draft-preview.org',
          smtpPort: 465,
          smtpSecure: true,
          smtpUser: 'draft@example.org',
          smtpPass: '',
          smtpFrom: 'Draft <draft@example.org>',
        },
      }),
    });
    assert.equal(smtpDraftRes.status, 200);
    assert.equal(sentEmails.length, 2);
    assert.ok(sentEmails[1].text.includes('smtp.draft-preview.org:465'));
    assert.equal(sentEmails[1].from, 'Draft <draft@example.org>');

    // 3. Challenge reports requireEmailOtp: true
    const chRes = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, 'X-Forwarded-For': '198.18.90.1' },
    });
    const voteCookie = extractCookieHeader(chRes);
    const ch = await chRes.json();
    assert.equal(ch.requireEmailOtp, true);

    // 4. OTP request rejects disposable & random junk emails BEFORE sending mail
    const dispOtp = await fetch(`${srv.url}/api/email-otp/request`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', 'X-Forwarded-For': '198.18.90.1' },
      body: JSON.stringify({ email: 'throwaway@mailinator.com' }),
    });
    assert.equal(dispOtp.status, 400);

    const junkOtp = await fetch(`${srv.url}/api/email-otp/request`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', 'X-Forwarded-For': '198.18.90.1' },
      body: JSON.stringify({ email: 'asdfghjkl@gmail.com' }),
    });
    assert.equal(junkOtp.status, 400);
    assert.equal(sentEmails.length, 2); // no email sent for junk/disposable!

    // 5. Valid email OTP request sends 6-digit code and does not expose code in HTTP JSON
    const reqOtpRes = await fetch(`${srv.url}/api/email-otp/request`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', Cookie: voteCookie, 'X-Forwarded-For': '198.18.90.1' },
      body: JSON.stringify({ email: 'anna.petrova@example.org' }),
    });
    assert.equal(reqOtpRes.status, 200);
    const otpResp = await reqOtpRes.json();
    assert.equal(otpResp.ok, true);
    assert.ok(otpResp.otpId);
    assert.equal(sentEmails.length, 3);
    const codeMatch = sentEmails[2].text.match(/\b(\d{6})\b/);
    assert.ok(codeMatch, 'Expected 6-digit code in outgoing email');
    const code = codeMatch[1];
    assert.ok(!JSON.stringify(otpResp).includes(code), 'OTP code must never leak in public HTTP response');

    // Immediate resend triggers 429 cooldown
    const cooldownRes = await fetch(`${srv.url}/api/email-otp/request`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', 'X-Forwarded-For': '198.18.90.1' },
      body: JSON.stringify({ email: 'anna.petrova@example.org' }),
    });
    assert.equal(cooldownRes.status, 429);

    // 6. Wrong 6-digit code returns HTTP 400 with remainingAttempts so human can correct typo
    const wrongCode = code === '000000' ? '111111' : '000000';
    const wrongVoteRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', Cookie: voteCookie, 'X-Forwarded-For': '198.18.90.1' },
      body: JSON.stringify(
        makeHumanPayload(ch, {
          email: 'anna.petrova@example.org',
          emailOtp: { otpId: otpResp.otpId, code: wrongCode },
        })
      ),
    });
    assert.equal(wrongVoteRes.status, 400);
    const wrongVoteData = await wrongVoteRes.json();
    assert.equal(wrongVoteData.code, 'wrong_otp_code');
    assert.equal(wrongVoteData.remainingAttempts, 4);

    // 7. Valid 6-digit code succeeds with verdict='accepted' and email_otp='pass'
    const validVoteRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', Cookie: voteCookie, 'X-Forwarded-For': '198.18.90.1' },
      body: JSON.stringify(
        makeHumanPayload(ch, {
          email: 'anna.petrova@example.org',
          emailOtp: { otpId: otpResp.otpId, code },
        })
      ),
    });
    assert.equal(validVoteRes.status, 200);

    // 8. Bypass attempt without emailOtp is blocked by Layer 6 email_otp (+70)
    const chBypassRes = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, 'X-Forwarded-For': '198.18.90.2' },
    });
    const bypassCookie = extractCookieHeader(chBypassRes);
    const chBypass = await chBypassRes.json();
    await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', Cookie: bypassCookie, 'X-Forwarded-For': '198.18.90.2' },
      body: JSON.stringify(makeHumanPayload(chBypass, { email: 'bypass.attempt@example.org' })),
    });

    const attempts = await (await fetch(`${srv.url}/api/admin/attempts`, { headers: { Cookie: adminCookie } })).json();
    const okRow = attempts.items.find((i) => i.rawEmail === 'anna.petrova@example.org');
    const bypassRow = attempts.items.find((i) => i.rawEmail === 'bypass.attempt@example.org');
    assert.equal(okRow.verdict, 'accepted');
    assert.equal(
      okRow.layerResults.find((l) => l.id === 'email_graph').checks.find((c) => c.id === 'email_otp').status,
      'pass'
    );
    assert.equal(bypassRow.verdict, 'silent_blocked');
    assert.equal(
      bypassRow.layerResults.find((l) => l.id === 'email_graph').checks.find((c) => c.id === 'email_otp').status,
      'fail'
    );

    // 9. Unauthenticated dev-otps endpoint returns 401
    const unauthDevOtp = await fetch(`${srv.url}/api/admin/dev-otps`);
    assert.equal(unauthDevOtp.status, 401);
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    await srv.repo.close();
  }
});

test('E2E Manual Review workflow (approve/reject/reset_pending) and Single Vote Deletion with full graph/defense cleanup for re-testing', async () => {
  const sentEmails = [];
  const mockMailTransport = {
    sendMail: async (mail) => {
      sentEmails.push(mail);
      return { messageId: `mock-${sentEmails.length}` };
    },
  };

  const srv = await startServer({
    port: 0,
    dbPath: ':memory:',
    adminPassword: 'review-admin-password',
    dnsResolver: mockDnsOk,
    mailTransport: mockMailTransport,
  });

  try {
    const loginRes = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'review-admin-password' }),
    });
    assert.equal(loginRes.status, 200);
    const adminCookie = extractCookieHeader(loginRes);

    await fetch(`${srv.url}/api/admin/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ powDifficulty: 2, manualReviewEnabled: true, blockMode: 'hard_block' }),
    });

    // 1. Submit an uncertain vote (GeoIP mismatch = 32 -> manual_review) in hard_block mode
    const ch1Res = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, 'X-Forwarded-For': '198.18.95.1' },
    });
    const cookie1 = extractCookieHeader(ch1Res);
    const ch1 = await ch1Res.json();

    const payload1 = makeHumanPayload(ch1, { email: 'review.candidate@example.com' });
    const vote1Res = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: {
        ...BROWSER_HEADERS,
        'Content-Type': 'application/json',
        Cookie: cookie1,
        'X-Forwarded-For': '198.18.95.1',
        'X-Vercel-IP-Country': 'US',
        'X-Vercel-IP-Timezone': 'America%2FNew_York',
      },
      body: JSON.stringify(payload1),
    });
    assert.equal(vote1Res.status, 200);
    const vote1Body = await vote1Res.json();
    assert.equal(vote1Body.pendingReview, true);

    // Verify stats and filter for manual_review
    const stats1 = await (await fetch(`${srv.url}/api/admin/stats`, { headers: { Cookie: adminCookie } })).json();
    assert.equal(stats1.stats.manualReview, 1);

    const queue1 = await (
      await fetch(`${srv.url}/api/admin/attempts?verdict=manual_review`, { headers: { Cookie: adminCookie } })
    ).json();
    assert.equal(queue1.total, 1);
    const voteId = queue1.items[0].id;
    assert.equal(queue1.items[0].reviewStatus, 'pending');

    // 2. Admin approves manually with a note
    const approveRes = await fetch(`${srv.url}/api/admin/attempts/${voteId}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ decision: 'approve', note: 'Подтверждён лично' }),
    });
    assert.equal(approveRes.status, 200);
    const approvedData = await approveRes.json();
    assert.equal(approvedData.attempt.verdict, 'accepted');
    assert.equal(approvedData.attempt.reviewStatus, 'approved');
    assert.equal(approvedData.attempt.originalVerdict, 'manual_review');
    assert.equal(approvedData.attempt.reviewNote, 'Подтверждён лично');

    const manuallyApprovedList = await (
      await fetch(`${srv.url}/api/admin/attempts?verdict=manually_approved`, { headers: { Cookie: adminCookie } })
    ).json();
    assert.equal(manuallyApprovedList.total, 1);

    // 3. Admin rejects manually -> verdict becomes manual_rejected and counts as blocked
    const rejectRes = await fetch(`${srv.url}/api/admin/attempts/${voteId}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ decision: 'reject', note: 'Подозрительный VPN' }),
    });
    assert.equal(rejectRes.status, 200);
    const rejectedData = await rejectRes.json();
    assert.equal(rejectedData.attempt.verdict, 'manual_rejected');
    assert.equal(rejectedData.attempt.reviewStatus, 'rejected');

    const statsAfterReject = await (await fetch(`${srv.url}/api/admin/stats`, { headers: { Cookie: adminCookie } })).json();
    assert.equal(statsAfterReject.stats.manualRejected, 1);
    assert.equal(statsAfterReject.stats.totalBlocked, 1);

    // 4. Admin resets back to pending without passing note -> preserves existing note
    const resetReviewRes = await fetch(`${srv.url}/api/admin/attempts/${voteId}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ decision: 'reset_pending' }),
    });
    assert.equal(resetReviewRes.status, 200);
    const resetReviewData = await resetReviewRes.json();
    assert.equal(resetReviewData.attempt.verdict, 'manual_review');
    assert.equal(resetReviewData.attempt.reviewStatus, 'pending');
    assert.equal(resetReviewData.attempt.reviewNote, 'Подозрительный VPN');

    // Invalid decision returns 400
    const badDecision = await fetch(`${srv.url}/api/admin/attempts/${voteId}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ decision: 'invalid_action' }),
    });
    assert.equal(badDecision.status, 400);

    // 5. Delete single vote and confirm graph + all 6 layers are completely cleared for clean re-testing!
    const delRes = await fetch(`${srv.url}/api/admin/attempts/${voteId}`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    assert.equal(delRes.status, 200);
    const delData = await delRes.json();
    assert.equal(delData.ok, true);
    assert.equal(delData.deletedId, voteId);

    // Deleting again returns 404
    const delAgain = await fetch(`${srv.url}/api/admin/attempts/${voteId}`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    assert.equal(delAgain.status, 404);

    // Graph must have 0 orphan nodes/edges left
    const graphAfterDel = await (await fetch(`${srv.url}/api/admin/graph`, { headers: { Cookie: adminCookie } })).json();
    assert.equal(graphAfterDel.nodes.length, 0);
    assert.equal(graphAfterDel.edges.length, 0);

    // Re-voting with the EXACT same email, IP, fingerprint, storage, and cookie now passes all 6 layers with 0 risk!
    const ch2Res = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, Cookie: cookie1, 'X-Forwarded-For': '198.18.95.1' },
    });
    const ch2 = await ch2Res.json();
    const reVoteRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: {
        ...BROWSER_HEADERS,
        'Content-Type': 'application/json',
        Cookie: cookie1,
        'X-Forwarded-For': '198.18.95.1',
      },
      body: JSON.stringify({
        ...payload1,
        challenge: { nonce: ch2.nonce, sig: ch2.sig, solution: solvePowSync(ch2.nonce, ch2.difficulty) },
      }),
    });
    assert.equal(reVoteRes.status, 200);

    const listAfterReVote = await (await fetch(`${srv.url}/api/admin/attempts`, { headers: { Cookie: adminCookie } })).json();
    assert.equal(listAfterReVote.total, 1);
    assert.equal(listAfterReVote.items[0].verdict, 'accepted');
    assert.equal(listAfterReVote.items[0].riskScore, 0);
    assert.equal(listAfterReVote.items[0].passedLayers, 6);

    // 6. Deleting a vote also clears OTP cooldown for that email so immediate re-verification works
    await fetch(`${srv.url}/api/admin/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ requireEmailOtp: true, smtpMode: 'smtp', smtpHost: 'smtp.example.org' }),
    });
    const otpReq1 = await fetch(`${srv.url}/api/email-otp/request`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', 'X-Forwarded-For': '198.18.95.1' },
      body: JSON.stringify({ email: 'review.candidate@example.com' }),
    });
    assert.equal(otpReq1.status, 200);

    // Delete the vote -> clears email_otps for review.candidate@example.com -> immediate OTP request succeeds!
    const reVoteId = listAfterReVote.items[0].id;
    await fetch(`${srv.url}/api/admin/attempts/${reVoteId}`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    const otpReq2 = await fetch(`${srv.url}/api/email-otp/request`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', 'X-Forwarded-For': '198.18.95.1' },
      body: JSON.stringify({ email: 'review.candidate@example.com' }),
    });
    assert.equal(otpReq2.status, 200);
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    await srv.repo.close();
  }
});

test('E2E External Email-API test endpoint, settings persistence, AbstractAPI fallback, and live vote verification', async () => {
  const seenApiUrls = [];
  const mockFetch = async (url) => {
    seenApiUrls.push(url);
    if (url.includes('emailvalidation.abstractapi.com')) {
      return {
        ok: false,
        status: 401,
        text: async () => JSON.stringify({ error: { message: 'Key belongs to Email Reputation API' } }),
      };
    }
    if (url.includes('emailreputation.abstractapi.com')) {
      const isBad = url.includes('fake.mailbox');
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            email_deliverability: {
              status: isBad ? 'undeliverable' : 'deliverable',
              status_detail: isBad ? 'mailbox_not_found' : 'valid_email',
              is_smtp_valid: !isBad,
            },
            email_quality: { is_disposable: false, score: isBad ? 0.1 : 0.96 },
          }),
      };
    }
    if (url.includes('api.zerobounce.net')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ status: 'valid' }),
      };
    }
    return { ok: false, status: 500, text: async () => 'unexpected url' };
  };

  const srv = await startServer({
    port: 0,
    dbPath: ':memory:',
    adminPassword: 'api-test-password',
    dnsResolver: mockDnsOk,
    fetchFn: mockFetch,
  });

  try {
    // 1. Unauthenticated test endpoint returns 401
    const unauth = await fetch(`${srv.url}/api/admin/email-api/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com' }),
    });
    assert.equal(unauth.status, 401);

    const loginRes = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'api-test-password' }),
    });
    const adminCookie = extractCookieHeader(loginRes);

    // 2. Rejects invalid custom URL without http(s)://
    const badCustomUrl = await fetch(`${srv.url}/api/admin/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ emailApiProvider: 'custom', emailApiCustomUrl: 'ftp://bad.example' }),
    });
    assert.equal(badCustomUrl.status, 400);

    // 3. Save AbstractAPI key and verify it stays masked in response
    const saveRes = await fetch(`${srv.url}/api/admin/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        powDifficulty: 2,
        emailApiProvider: 'abstract',
        emailApiKey: 'secret-abstract-reputation-key',
      }),
    });
    assert.equal(saveRes.status, 200);
    const saveBody = await saveRes.json();
    assert.equal(saveBody.settings.emailApiKey, '');
    assert.equal(saveBody.settings.emailApiKeyConfigured, true);

    // 4. Live admin test endpoint uses saved key + falls back to Email Reputation API
    const testOkRes = await fetch(`${srv.url}/api/admin/email-api/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ email: 'real.person@example.com' }),
    });
    assert.equal(testOkRes.status, 200);
    const testOk = await testOkRes.json();
    assert.equal(testOk.ok, true);
    assert.equal(testOk.status, 'pass');
    assert.equal(testOk.evidence.endpointVariant, 'abstract_reputation');

    // Draft config test with ZeroBounce verifies &ip_address= param
    const testDraftRes = await fetch(`${srv.url}/api/admin/email-api/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        email: 'zb.user@example.com',
        emailApiConfig: { emailApiProvider: 'zerobounce', emailApiKey: 'draft-zb-key' },
      }),
    });
    assert.equal(testDraftRes.status, 200);
    const testDraft = await testDraftRes.json();
    assert.equal(testDraft.ok, true);
    assert.equal(testDraft.status, 'pass');
    assert.ok(seenApiUrls.some((u) => u.includes('api.zerobounce.net') && u.includes('&ip_address=')));

    // 5. Real vote submission triggers external Email-API check and blocks fake.mailbox
    const chRes = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...BROWSER_HEADERS, 'X-Forwarded-For': '198.18.96.1' },
    });
    const cookie = extractCookieHeader(chRes);
    const ch = await chRes.json();
    await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...BROWSER_HEADERS, 'Content-Type': 'application/json', Cookie: cookie, 'X-Forwarded-For': '198.18.96.1' },
      body: JSON.stringify(makeHumanPayload(ch, { email: 'fake.mailbox@example.com' })),
    });

    const attempts = await (await fetch(`${srv.url}/api/admin/attempts`, { headers: { Cookie: adminCookie } })).json();
    const row = attempts.items.find((i) => i.rawEmail === 'fake.mailbox@example.com');
    assert.ok(row);
    const apiCheck = row.layerResults.find((l) => l.id === 'email_graph').checks.find((c) => c.id === 'email_api');
    assert.equal(apiCheck.status, 'fail');
    assert.equal(row.verdict, 'silent_blocked');
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    await srv.repo.close();
  }
});
