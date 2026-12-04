import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createSupabaseRepo } from '../src/db-supabase.js';
import defaultApp, { startServer } from '../src/server.js';
import { solvePowSync } from '../src/engine/challenge.js';
import { getExpectedJsOffsetMinutes } from '../src/engine/layers/geoEnv.js';

// Minimal in-memory PostgREST-compatible mock for @supabase/supabase-js query builder
function createMockSupabaseClient() {
  const tables = {
    settings: [],
    challenges: [],
    votes: [],
    graph_nodes: [],
    graph_edges: [],
    admin_sessions: [],
    email_otps: [],
  };
  const seq = { votes: 0, graph_edges: 0 };

  function parseOrClause(expr) {
    // Split top-level commas outside quotes and parentheses
    const parts = [];
    let buf = '';
    let inQuotes = false;
    let depth = 0;
    for (let i = 0; i < expr.length; i++) {
      const ch = expr[i];
      if (ch === '"' && expr[i - 1] !== '\\') {
        inQuotes = !inQuotes;
        buf += ch;
      } else if (!inQuotes && ch === '(') {
        depth++;
        buf += ch;
      } else if (!inQuotes && ch === ')') {
        depth--;
        buf += ch;
      } else if (!inQuotes && depth === 0 && ch === ',') {
        parts.push(buf.trim());
        buf = '';
      } else {
        buf += ch;
      }
    }
    if (buf.trim()) parts.push(buf.trim());

    return parts.map((part) => {
      const firstDot = part.indexOf('.');
      const col = part.slice(0, firstDot);
      const rest = part.slice(firstDot + 1);
      const secondDot = rest.indexOf('.');
      const op = rest.slice(0, secondDot);
      const rawVal = rest.slice(secondDot + 1);

      const unquote = (s) => {
        const trimmed = s.trim();
        if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
          return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
        }
        return trimmed;
      };

      if (op === 'eq') {
        const expected = unquote(rawVal);
        return (row) => String(row[col] ?? '') === expected;
      }
      if (op === 'in') {
        const inner = rawVal.slice(1, -1);
        const vals = inner.split(',').map(unquote);
        return (row) => row[col] !== null && row[col] !== undefined && vals.includes(String(row[col]));
      }
      if (op === 'ilike') {
        const pattern = unquote(rawVal).replace(/^%|%$/g, '').toLowerCase();
        return (row) => String(row[col] ?? '').toLowerCase().includes(pattern);
      }
      throw new Error(`Unsupported mock .or() op: ${op}`);
    });
  }

  function makeQuery(tableName) {
    const state = {
      op: 'select',
      selectCols: '*',
      selectOpts: {},
      payload: null,
      upsertOpts: null,
      filters: [],
      orderBy: null,
      limitCount: null,
      rangeSpec: null,
      singleMode: null,
    };

    const builder = {
      select(cols = '*', opts = {}) {
        if (state.op === 'select') {
          state.selectCols = cols;
          state.selectOpts = opts;
        } else {
          state.returningCols = cols;
        }
        return builder;
      },
      insert(rows) {
        state.op = 'insert';
        state.payload = Array.isArray(rows) ? rows : [rows];
        return builder;
      },
      upsert(rows, opts = {}) {
        state.op = 'upsert';
        state.payload = Array.isArray(rows) ? rows : [rows];
        state.upsertOpts = opts;
        return builder;
      },
      update(patch) {
        state.op = 'update';
        state.payload = patch;
        return builder;
      },
      delete() {
        state.op = 'delete';
        return builder;
      },
      eq(col, val) {
        state.filters.push((r) => r[col] === val);
        return builder;
      },
      neq(col, val) {
        state.filters.push((r) => r[col] !== val);
        return builder;
      },
      gte(col, val) {
        state.filters.push((r) => r[col] >= val);
        return builder;
      },
      lt(col, val) {
        state.filters.push((r) => r[col] < val);
        return builder;
      },
      is(col, val) {
        state.filters.push((r) => (r[col] ?? null) === val);
        return builder;
      },
      not(col, op, val) {
        if (op === 'is') {
          state.filters.push((r) => (r[col] ?? null) !== val);
        } else if (op === 'eq') {
          state.filters.push((r) => r[col] !== val);
        }
        return builder;
      },
      in(col, vals) {
        state.filters.push((r) => vals.includes(r[col]));
        return builder;
      },
      or(expr) {
        const preds = parseOrClause(expr);
        state.filters.push((r) => preds.some((fn) => fn(r)));
        return builder;
      },
      order(col, { ascending = true } = {}) {
        state.orderBy = { col, ascending };
        return builder;
      },
      limit(n) {
        state.limitCount = n;
        return builder;
      },
      range(from, to) {
        state.rangeSpec = { from, to };
        return builder;
      },
      maybeSingle() {
        state.singleMode = 'maybe';
        return builder;
      },
      single() {
        state.singleMode = 'single';
        return builder;
      },
      then(resolve, reject) {
        try {
          resolve(execute());
        } catch (err) {
          reject(err);
        }
      },
    };

    function matches(row) {
      return state.filters.every((fn) => fn(row));
    }

    function execute() {
      const rows = tables[tableName];
      if (!rows) return { data: null, error: { message: `Unknown table ${tableName}` } };

      if (state.op === 'insert') {
        const inserted = state.payload.map((item) => {
          const clone = { ...item };
          if ((tableName === 'votes' || tableName === 'graph_edges') && clone.id === undefined) {
            seq[tableName] += 1;
            clone.id = seq[tableName];
          }
          rows.push(clone);
          return { ...clone };
        });
        if (state.singleMode === 'single') return { data: inserted[0], error: null };
        return { data: inserted, error: null };
      }

      if (state.op === 'upsert') {
        const conflictKey = state.upsertOpts?.onConflict || 'id';
        const ignoreDuplicates = Boolean(state.upsertOpts?.ignoreDuplicates);
        for (const item of state.payload) {
          const idx = rows.findIndex((r) => r[conflictKey] === item[conflictKey]);
          if (idx >= 0) {
            if (!ignoreDuplicates) rows[idx] = { ...rows[idx], ...item };
          } else {
            rows.push({ ...item });
          }
        }
        return { data: state.payload, error: null };
      }

      if (state.op === 'update') {
        const updated = [];
        for (const r of rows) {
          if (matches(r)) {
            Object.assign(r, state.payload);
            updated.push({ ...r });
          }
        }
        return { data: updated, error: null };
      }

      if (state.op === 'delete') {
        const kept = [];
        const removed = [];
        for (const r of rows) {
          if (matches(r)) removed.push(r);
          else kept.push(r);
        }
        tables[tableName] = kept;
        return { data: removed, error: null };
      }

      // select
      let result = rows.filter(matches).map((r) => ({ ...r }));
      const totalCount = result.length;

      if (state.orderBy) {
        const { col, ascending } = state.orderBy;
        result.sort((a, b) => {
          if (a[col] === b[col]) return 0;
          return (a[col] > b[col] ? 1 : -1) * (ascending ? 1 : -1);
        });
      }
      if (state.rangeSpec) {
        result = result.slice(state.rangeSpec.from, state.rangeSpec.to + 1);
      }
      if (state.limitCount !== null) {
        result = result.slice(0, state.limitCount);
      }

      if (state.selectOpts?.head) {
        return { data: null, count: totalCount, error: null };
      }
      if (state.singleMode === 'maybe') {
        return { data: result[0] || null, error: null };
      }
      if (state.singleMode === 'single') {
        if (!result[0]) return { data: null, error: { message: 'No rows found' } };
        return { data: result[0], error: null };
      }
      return {
        data: result,
        count: state.selectOpts?.count === 'exact' ? totalCount : undefined,
        error: null,
      };
    }

    return builder;
  }

  return {
    tables,
    from: (tableName) => makeQuery(tableName),
  };
}

const mockDnsOk = {
  resolveMx: async () => [{ exchange: 'mx.example.com', priority: 10 }],
  resolve4: async () => ['93.184.216.34'],
};

function extractCookieHeader(res) {
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  return setCookies.map((c) => c.split(';')[0]).join('; ');
}

test('Supabase repository adapter works end-to-end with Express API, graph, search, and reset', async () => {
  const mockClient = createMockSupabaseClient();
  const repo = createSupabaseRepo({ client: mockClient });
  assert.equal(repo.backend, 'supabase');

  const srv = await startServer({
    port: 0,
    repo,
    adminPassword: 'supa-admin-password',
    dnsResolver: mockDnsOk,
  });

  try {
    // 1. Health reports supabase storage
    const health = await (await fetch(`${srv.url}/api/health`)).json();
    assert.deepEqual(health, { ok: true, storage: 'supabase' });

    // 2. Settings read/save
    const saved = await repo.saveSettings({ powDifficulty: 2 });
    assert.equal(saved.powDifficulty, 2);

    // 3. Challenge + valid vote
    const headers = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      'Accept-Language': 'ru-RU,ru;q=0.9',
      'Sec-Fetch-Site': 'same-origin',
      'Sec-Fetch-Mode': 'cors',
      'X-Forwarded-For': '198.18.42.10',
      'X-Vercel-IP-Country': 'RU',
      'X-Vercel-IP-Timezone': 'Europe/Moscow',
    };

    const chRes = await fetch(`${srv.url}/api/challenge`, { headers });
    assert.equal(chRes.status, 200);
    const cookie = extractCookieHeader(chRes);
    const ch = await chRes.json();

    const tz = 'Europe/Moscow';
    const payload = {
      email: 'supa.voter@example.com',
      website: '',
      challenge: { nonce: ch.nonce, sig: ch.sig, solution: solvePowSync(ch.nonce, ch.difficulty) },
      fingerprint: {
        canvasHash: 'supa_canvas_1',
        webgl: { supported: true, vendor: 'NVIDIA', renderer: 'ANGLE (NVIDIA RTX)', hash: 'supa_webgl_1' },
        audioHash: 'supa_audio_1',
        fontsCount: 20,
        fontsHash: 'supa_fonts_1',
        hardware: { cores: 8, memory: 16, platform: 'Win32', maxTouchPoints: 0 },
        screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelRatio: 1 },
        automation: { webdriver: false, botGlobals: [], zeroOuterDimensions: false, languagesEmpty: false, tamperedPrototypes: false },
      },
      storage: {
        localStorageId: 'supa_st_1',
        sessionStorageId: 'supa_st_1',
        indexedDbId: 'supa_st_1',
        cacheId: 'supa_st_1',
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
    };

    const voteRes = await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify(payload),
    });
    assert.equal(voteRes.status, 200);

    // 4. Replay of same device + storage from new email gets caught via Supabase queries
    const ch2Res = await fetch(`${srv.url}/api/challenge`, {
      headers: { ...headers, 'X-Forwarded-For': '198.18.42.11' },
    });
    const ch2 = await ch2Res.json();
    await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...headers, 'X-Forwarded-For': '198.18.42.11', 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        ...payload,
        email: 'supa.voter2@example.com',
        challenge: { nonce: ch2.nonce, sig: ch2.sig, solution: solvePowSync(ch2.nonce, ch2.difficulty) },
      }),
    });

    // 5. Admin login, stats, search with special chars, detail, graph, reset
    const loginRes = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'supa-admin-password' }),
    });
    assert.equal(loginRes.status, 200);
    const adminCookie = extractCookieHeader(loginRes);

    const stats = await (await fetch(`${srv.url}/api/admin/stats`, { headers: { Cookie: adminCookie } })).json();
    assert.equal(stats.stats.totalAttempts, 2);
    assert.equal(stats.stats.accepted, 1);
    assert.equal(stats.stats.silentBlocked, 1);

    const searchRes = await fetch(
      `${srv.url}/api/admin/attempts?search=${encodeURIComponent('supa.voter2,()*"')}`,
      { headers: { Cookie: adminCookie } }
    );
    assert.equal(searchRes.status, 200);
    const searchData = await searchRes.json();
    assert.equal(searchData.total, 1);
    assert.equal(searchData.items[0].rawEmail, 'supa.voter2@example.com');

    const graph = await (await fetch(`${srv.url}/api/admin/graph`, { headers: { Cookie: adminCookie } })).json();
    assert.ok(graph.nodes.length >= 4);
    assert.ok(graph.sharedHubs.length >= 1);

    const resetRes = await fetch(`${srv.url}/api/admin/reset`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    assert.equal(resetRes.status, 200);

    // 6. Email OTP storage methods work through Supabase adapter
    await repo.insertEmailOtp({
      id: 'otp_supa_1',
      canonicalEmail: 'supa.otp@example.com',
      rawEmail: 'supa.otp@example.com',
      codeHash: 'hash123',
      devCode: '654321',
      ip: '198.18.42.99',
      createdAtMs: Date.now(),
      expiresAtMs: Date.now() + 60_000,
    });
    const fetchedOtp = await repo.getEmailOtpById('otp_supa_1');
    assert.equal(fetchedOtp.canonical_email, 'supa.otp@example.com');
    assert.equal(await repo.incrementEmailOtpAttempts('otp_supa_1'), 1);
    assert.equal(await repo.consumeEmailOtp('otp_supa_1'), true);
    assert.equal(await repo.consumeEmailOtp('otp_supa_1'), false);

    // Non-dev OTPs with null dev_code must NOT crowd out real dev_code rows in listRecentDevOtps
    for (let i = 0; i < 12; i++) {
      await repo.insertEmailOtp({
        id: `otp_supa_smtp_${i}`,
        canonicalEmail: `smtp${i}@example.com`,
        rawEmail: `smtp${i}@example.com`,
        codeHash: 'hash',
        devCode: null,
        ip: '198.18.42.99',
        createdAtMs: Date.now() + 100 + i,
        expiresAtMs: Date.now() + 60_000,
      });
    }
    const devOtps = await repo.listRecentDevOtps(5);
    assert.equal(devOtps.length, 1);
    assert.equal(devOtps[0].dev_code, '654321');

    const afterReset = await (await fetch(`${srv.url}/api/admin/attempts`, { headers: { Cookie: adminCookie } })).json();
    assert.equal(afterReset.total, 0);
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    await repo.close();
  }
});

test('Vercel runtime without Supabase env vars returns HTTP 503 JSON instead of crashing on read-only FS', async () => {
  const prevVercel = process.env.VERCEL;
  process.env.VERCEL = '1';
  let srv;
  try {
    srv = await startServer({ port: 0, supabaseUrl: '', supabaseKey: '' });
    const healthRes = await fetch(`${srv.url}/api/health`);
    assert.equal(healthRes.status, 503);
    const healthBody = await healthRes.json();
    assert.equal(healthBody.ok, false);
    assert.equal(healthBody.storage, 'unconfigured');

    const chRes = await fetch(`${srv.url}/api/challenge`);
    assert.equal(chRes.status, 503);
  } finally {
    if (srv) await new Promise((resolve) => srv.server.close(resolve));
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
  }
});

test('Default Express export from src/server.js boots lazily for Vercel zero-config routing', async () => {
  const prevVercel = process.env.VERCEL;
  const prevUrl = process.env.SUPABASE_URL;
  const prevKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  process.env.VERCEL = '1';
  process.env.SUPABASE_URL = 'https://example.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'test-service-role-key';

  const server = http.createServer(defaultApp);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body, { ok: true, storage: 'supabase' });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    if (prevUrl === undefined) delete process.env.SUPABASE_URL;
    else process.env.SUPABASE_URL = prevUrl;
    if (prevKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    else process.env.SUPABASE_SERVICE_ROLE_KEY = prevKey;
  }
});

test('Supabase adapter supports manual review, single vote deletion with graph orphan pruning, and pre-migration schema fallback', async () => {
  const mockClient = createMockSupabaseClient();
  const repo = createSupabaseRepo({ client: mockClient });
  const srv = await startServer({
    port: 0,
    repo,
    adminPassword: 'supa-review-password',
    dnsResolver: mockDnsOk,
  });

  try {
    await repo.saveSettings({ powDifficulty: 2, manualReviewEnabled: true });

    const loginRes = await fetch(`${srv.url}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'supa-review-password' }),
    });
    const adminCookie = extractCookieHeader(loginRes);

    const baseHeaders = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      'Accept-Language': 'ru-RU,ru;q=0.9',
      'Sec-Fetch-Site': 'same-origin',
      'Sec-Fetch-Mode': 'cors',
      'X-Forwarded-For': '198.18.88.10',
    };

    const makeBody = (ch, email, salt) => ({
      email,
      website: '',
      challenge: { nonce: ch.nonce, sig: ch.sig, solution: solvePowSync(ch.nonce, ch.difficulty) },
      fingerprint: {
        canvasHash: `c_${salt}`,
        webgl: { supported: true, vendor: 'NVIDIA', renderer: 'ANGLE (NVIDIA RTX)', hash: `w_${salt}` },
        audioHash: `a_${salt}`,
        fontsCount: 20,
        fontsHash: `f_${salt}`,
        hardware: { cores: 8, memory: 16, platform: 'Win32', maxTouchPoints: 0 },
        screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelRatio: 1 },
        automation: { webdriver: false, botGlobals: [], zeroOuterDimensions: false, languagesEmpty: false, tamperedPrototypes: false },
      },
      storage: {
        localStorageId: `s_${salt}`,
        sessionStorageId: `s_${salt}`,
        indexedDbId: `s_${salt}`,
        cacheId: `s_${salt}`,
        restoredFromBackup: null,
        storageBlocked: false,
        quotaBytes: 4_000_000_000,
        incognitoSuspected: false,
      },
      geoEnv: {
        timezone: 'Europe/Moscow',
        timezoneOffset: getExpectedJsOffsetMinutes('Europe/Moscow'),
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
    });

    // Vote 1: uncertain (GeoIP US vs Moscow -> manual_review)
    const ch1Res = await fetch(`${srv.url}/api/challenge`, { headers: baseHeaders });
    const cookie1 = extractCookieHeader(ch1Res);
    const ch1 = await ch1Res.json();
    await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/json',
        Cookie: cookie1,
        'X-Vercel-IP-Country': 'US',
        'X-Vercel-IP-Timezone': 'America%2FNew_York',
      },
      body: JSON.stringify(makeBody(ch1, 'supa.review1@example.com', 'r1')),
    });

    // Vote 2: shares IP 198.18.88.10 with Vote 1 so IP node must survive when Vote 1 is deleted, while Vote 1's exclusive email/device/storage nodes must be pruned!
    const ch2Res = await fetch(`${srv.url}/api/challenge`, { headers: baseHeaders });
    const cookie2 = extractCookieHeader(ch2Res);
    const ch2 = await ch2Res.json();
    await fetch(`${srv.url}/api/vote`, {
      method: 'POST',
      headers: { ...baseHeaders, 'Content-Type': 'application/json', Cookie: cookie2 },
      body: JSON.stringify(makeBody(ch2, 'supa.review2@example.com', 'r2')),
    });

    const pending = await (
      await fetch(`${srv.url}/api/admin/attempts?verdict=manual_review`, { headers: { Cookie: adminCookie } })
    ).json();
    assert.equal(pending.total, 1);
    const v1Id = pending.items[0].id;

    // Approve & reject via Supabase adapter
    const rev1 = await (
      await fetch(`${srv.url}/api/admin/attempts/${v1Id}/review`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
        body: JSON.stringify({ decision: 'approve', note: 'OK Supabase' }),
      })
    ).json();
    assert.equal(rev1.attempt.verdict, 'accepted');
    assert.equal(rev1.attempt.reviewStatus, 'approved');

    // Delete Vote 1 via Supabase adapter
    const del1 = await fetch(`${srv.url}/api/admin/attempts/${v1Id}`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    assert.equal(del1.status, 200);

    // Exclusive nodes of Vote 1 pruned, shared IP node preserved for Vote 2!
    const remainingNodeIds = mockClient.tables.graph_nodes.map((n) => n.id);
    assert.ok(!remainingNodeIds.includes('email:supa.review1@example.com'));
    assert.ok(remainingNodeIds.includes('email:supa.review2@example.com'));
    assert.ok(remainingNodeIds.includes('ip:198.18.88.10'));

    // Pre-migration schema fallback test: simulate Supabase without review_status column
    const legacyClient = createMockSupabaseClient();
    const origFrom = legacyClient.from.bind(legacyClient);
    const schemaError = { message: "Could not find the 'review_status' column of 'votes' in the schema cache" };
    legacyClient.from = (table) => {
      const q = origFrom(table);
      if (table !== 'votes') return q;
      const origInsert = q.insert.bind(q);
      const origUpdate = q.update.bind(q);
      const origSelect = q.select.bind(q);
      const origEq = q.eq.bind(q);
      let failSchema = false;
      q.insert = (rows) => {
        const arr = Array.isArray(rows) ? rows : [rows];
        if (arr.some((r) => 'review_status' in r)) failSchema = true;
        return origInsert(rows);
      };
      q.update = (patch) => {
        if ('review_status' in patch) failSchema = true;
        return origUpdate(patch);
      };
      q.select = (cols, opts) => {
        if (typeof cols === 'string' && cols.includes('review_status')) failSchema = true;
        return origSelect(cols, opts);
      };
      q.eq = (col, val) => {
        if (col === 'review_status') failSchema = true;
        return origEq(col, val);
      };
      const origThen = q.then.bind(q);
      q.then = (resolve, reject) => {
        if (failSchema) return resolve({ data: null, error: schemaError });
        return origThen(resolve, reject);
      };
      return q;
    };

    const legacyRepo = createSupabaseRepo({ client: legacyClient });
    const legacyId = await legacyRepo.insertVote({
      createdAt: new Date().toISOString(),
      createdAtMs: Date.now(),
      rawEmail: 'legacy.supa@example.com',
      canonicalEmail: 'legacy.supa@example.com',
      emailDomain: 'example.com',
      emailPrefixPattern: null,
      ip: '198.18.88.50',
      subnet: '198.18.88.0/24',
      deviceHash: 'dev_leg',
      canvasHash: null,
      webglHash: null,
      audioHash: null,
      storageToken: 'st_leg',
      cookieToken: 'ck_leg',
      verdict: 'manual_review',
      originalVerdict: 'manual_review',
      reviewStatus: 'pending',
      reviewedAt: null,
      reviewNote: null,
      userVisibleResult: 'accepted',
      riskScore: 30,
      riskThreshold: 50,
      primaryBlockingLayer: null,
      blockingReason: 'test',
      passedLayers: 5,
      failedLayers: 1,
      layerResults: [],
      telemetry: {},
    });
    const reviewedLegacy = await legacyRepo.reviewVote(legacyId, { decision: 'approve', note: 'Fallback works' });
    assert.equal(reviewedLegacy.verdict, 'accepted');
    assert.equal(reviewedLegacy.reviewStatus, 'approved');
    assert.equal(reviewedLegacy.reviewNote, 'Fallback works');

    const legacyApproved = await legacyRepo.listVotes({ verdict: 'manually_approved' });
    assert.equal(legacyApproved.total, 1);

    const legacyStats = await legacyRepo.getStats();
    assert.equal(legacyStats.manuallyApproved, 1);

    // Post-migration reset_pending with explicit empty note must NOT resurrect stale _manualReview.reviewedAt/reviewNote!
    const { hydrateVoteRow } = await import('../src/db-helpers.js');
    const migratedRow = {
      id: 999,
      created_at: new Date().toISOString(),
      created_at_ms: Date.now(),
      raw_email: 'migrated@example.com',
      canonical_email: 'migrated@example.com',
      email_domain: 'example.com',
      email_prefix_pattern: null,
      ip: '198.18.88.55',
      subnet: '198.18.88.0/24',
      device_hash: null,
      canvas_hash: null,
      webgl_hash: null,
      audio_hash: null,
      storage_token: null,
      cookie_token: null,
      verdict: 'manual_review',
      user_visible_result: 'accepted',
      risk_score: 30,
      risk_threshold: 50,
      primary_blocking_layer: null,
      blocking_reason: 'test',
      passed_layers: 5,
      failed_layers: 1,
      layer_results_json: '[]',
      telemetry_json: JSON.stringify({
        _manualReview: {
          reviewStatus: 'approved',
          reviewedAt: '2026-01-01T00:00:00.000Z',
          reviewNote: 'Stale pre-migration note',
          originalVerdict: 'manual_review',
        },
      }),
      review_status: 'pending',
      reviewed_at: null,
      review_note: null,
      original_verdict: 'manual_review',
    };
    const hydrated = hydrateVoteRow(migratedRow);
    assert.equal(hydrated.reviewStatus, 'pending');
    assert.equal(hydrated.reviewedAt, null);
    assert.equal(hydrated.reviewNote, null);

    // High-degree hub (>1000 edges) PostgREST default 1000-row cap regression test for deleteVoteById
    const cappedClient = createMockSupabaseClient();
    const origCappedFrom = cappedClient.from.bind(cappedClient);
    cappedClient.from = (table) => {
      const q = origCappedFrom(table);
      const origThen = q.then.bind(q);
      q.then = (resolve, reject) =>
        origThen((res) => {
          if (table === 'graph_edges' && Array.isArray(res?.data) && res.data.length > 1000) {
            return resolve({ ...res, data: res.data.slice(0, 1000) });
          }
          return resolve(res);
        }, reject);
      return q;
    };
    const cappedRepo = createSupabaseRepo({ client: cappedClient });
    const now = Date.now();
    // Insert 1100 edges on a busy shared IP node so an unpaginated query would miss nodeB at row 1101
    const bulkEdges = [];
    for (let i = 0; i < 1100; i++) {
      bulkEdges.push({ source: `email:bulk${i}@example.com`, target: 'ip:198.18.99.1', relation: 'uses_ip', voteId: 1000 + i, nowMs: now });
    }
    await cappedRepo.insertGraphEdges(bulkEdges);
    await cappedRepo.upsertGraphNodes([
      { id: 'email:victim@example.com', type: 'email', label: 'victim@example.com', nowMs: now },
      { id: 'email:survivor@example.com', type: 'email', label: 'survivor@example.com', nowMs: now },
      { id: 'ip:198.18.99.1', type: 'ip', label: '198.18.99.1', nowMs: now },
      { id: 'device:shared_dev_cap', type: 'device', label: 'PC:shared_dev', nowMs: now },
    ]);
    const vVictim = await cappedRepo.insertVote({
      createdAt: new Date(now).toISOString(),
      createdAtMs: now,
      rawEmail: 'victim@example.com',
      canonicalEmail: 'victim@example.com',
      emailDomain: 'example.com',
      emailPrefixPattern: null,
      ip: '198.18.99.1',
      subnet: '198.18.99.0/24',
      deviceHash: 'shared_dev_cap',
      canvasHash: null,
      webglHash: null,
      audioHash: null,
      storageToken: null,
      cookieToken: null,
      verdict: 'accepted',
      originalVerdict: 'accepted',
      reviewStatus: null,
      reviewedAt: null,
      reviewNote: null,
      userVisibleResult: 'accepted',
      riskScore: 0,
      riskThreshold: 50,
      primaryBlockingLayer: null,
      blockingReason: null,
      passedLayers: 6,
      failedLayers: 0,
      layerResults: [],
      telemetry: {},
    });
    await cappedRepo.insertGraphEdges([
      { source: 'email:victim@example.com', target: 'ip:198.18.99.1', relation: 'uses_ip', voteId: vVictim, nowMs: now },
      { source: 'email:victim@example.com', target: 'device:shared_dev_cap', relation: 'uses_device', voteId: vVictim, nowMs: now },
      // Survivor's edge sits AFTER 1100 bulk IP edges!
      { source: 'email:survivor@example.com', target: 'device:shared_dev_cap', relation: 'uses_device', voteId: vVictim + 1, nowMs: now },
    ]);
    await cappedRepo.deleteVoteById(vVictim);
    const cappedRemainingNodes = cappedClient.tables.graph_nodes.map((n) => n.id);
    assert.ok(!cappedRemainingNodes.includes('email:victim@example.com'), 'Orphaned victim email node should be pruned');
    assert.ok(cappedRemainingNodes.includes('device:shared_dev_cap'), 'Shared device node past row 1000 MUST NOT be deleted');
    assert.ok(cappedRemainingNodes.includes('ip:198.18.99.1'), 'Shared busy IP node MUST NOT be deleted');
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    await repo.close();
  }
});
