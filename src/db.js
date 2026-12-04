import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DEFAULT_SETTINGS } from './config.js';

export function initDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(dbPath);
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA busy_timeout = 5000;');
  }
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS challenges (
      nonce TEXT PRIMARY KEY,
      ip TEXT NOT NULL,
      difficulty INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      used_at INTEGER
    );

    CREATE TABLE IF NOT EXISTS votes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      raw_email TEXT NOT NULL,
      canonical_email TEXT NOT NULL,
      email_domain TEXT NOT NULL,
      email_prefix_pattern TEXT,
      ip TEXT NOT NULL,
      subnet TEXT NOT NULL,
      device_hash TEXT,
      canvas_hash TEXT,
      webgl_hash TEXT,
      audio_hash TEXT,
      storage_token TEXT,
      cookie_token TEXT,
      verdict TEXT NOT NULL,
      user_visible_result TEXT NOT NULL,
      risk_score REAL NOT NULL,
      risk_threshold REAL NOT NULL,
      primary_blocking_layer TEXT,
      blocking_reason TEXT,
      passed_layers INTEGER NOT NULL,
      failed_layers INTEGER NOT NULL,
      layer_results_json TEXT NOT NULL,
      telemetry_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS graph_nodes (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      label TEXT NOT NULL,
      first_seen_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS graph_edges (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL,
      target TEXT NOT NULL,
      relation TEXT NOT NULL,
      vote_id INTEGER NOT NULL,
      created_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS admin_sessions (
      token TEXT PRIMARY KEY,
      created_at_ms INTEGER NOT NULL,
      expires_at_ms INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_votes_canonical_email ON votes(canonical_email);
    CREATE INDEX IF NOT EXISTS idx_votes_ip ON votes(ip);
    CREATE INDEX IF NOT EXISTS idx_votes_subnet ON votes(subnet);
    CREATE INDEX IF NOT EXISTS idx_votes_device_hash ON votes(device_hash);
    CREATE INDEX IF NOT EXISTS idx_votes_storage_token ON votes(storage_token);
    CREATE INDEX IF NOT EXISTS idx_votes_cookie_token ON votes(cookie_token);
    CREATE INDEX IF NOT EXISTS idx_votes_created_at_ms ON votes(created_at_ms);
    CREATE INDEX IF NOT EXISTS idx_votes_prefix ON votes(email_prefix_pattern);
    CREATE INDEX IF NOT EXISTS idx_graph_edges_source ON graph_edges(source);
    CREATE INDEX IF NOT EXISTS idx_graph_edges_target ON graph_edges(target);
    CREATE INDEX IF NOT EXISTS idx_graph_edges_vote_id ON graph_edges(vote_id);
  `);

  const existing = db.prepare('SELECT value FROM settings WHERE key = ?').get('app_settings');
  if (!existing) {
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run(
      'app_settings',
      JSON.stringify(DEFAULT_SETTINGS)
    );
  }

  return createDbRepo(db);
}

function mergeSettings(stored) {
  const merged = {
    ...DEFAULT_SETTINGS,
    ...stored,
    layers: { ...DEFAULT_SETTINGS.layers },
  };
  if (stored && stored.layers) {
    for (const [layerId, defaults] of Object.entries(DEFAULT_SETTINGS.layers)) {
      merged.layers[layerId] = {
        ...defaults,
        ...(stored.layers[layerId] || {}),
      };
    }
  }
  return merged;
}

export function createDbRepo(db) {
  return {
    db,

    close() {
      db.close();
    },

    getSettings() {
      const row = db.prepare('SELECT value FROM settings WHERE key = ?').get('app_settings');
      if (!row) return mergeSettings({});
      try {
        return mergeSettings(JSON.parse(row.value));
      } catch {
        return mergeSettings({});
      }
    },

    saveSettings(partial) {
      const current = this.getSettings();
      const next = mergeSettings({
        ...current,
        ...partial,
        layers: {
          ...current.layers,
          ...(partial.layers || {}),
        },
      });
      db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(
        'app_settings',
        JSON.stringify(next)
      );
      return next;
    },

    insertChallenge({ nonce, ip, difficulty, createdAt, expiresAt }) {
      db.prepare(
        'INSERT INTO challenges (nonce, ip, difficulty, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, NULL)'
      ).run(nonce, ip, difficulty, createdAt, expiresAt);
    },

    consumeChallenge(nonce) {
      const row = db.prepare('SELECT * FROM challenges WHERE nonce = ?').get(nonce);
      if (!row) return { status: 'missing', row: null };
      if (row.used_at !== null) return { status: 'reused', row };
      const now = Date.now();
      if (row.expires_at < now) return { status: 'expired', row };
      db.prepare('UPDATE challenges SET used_at = ? WHERE nonce = ?').run(now, nonce);
      return { status: 'ok', row };
    },

    pruneChallenges() {
      const cutoff = Date.now() - 10 * 60 * 1000;
      db.prepare('DELETE FROM challenges WHERE expires_at < ?').run(cutoff);
    },

    countRecentVotesByIp(ip, sinceMs) {
      const row = db
        .prepare('SELECT COUNT(*) AS cnt FROM votes WHERE ip = ? AND created_at_ms >= ?')
        .get(ip, sinceMs);
      return Number(row?.cnt || 0);
    },

    countRecentVotesBySubnet(subnet, sinceMs) {
      const row = db
        .prepare('SELECT COUNT(*) AS cnt FROM votes WHERE subnet = ? AND created_at_ms >= ?')
        .get(subnet, sinceMs);
      return Number(row?.cnt || 0);
    },

    findVotesByDeviceHash(deviceHash) {
      if (!deviceHash) return [];
      return db
        .prepare('SELECT id, raw_email, canonical_email, ip, verdict, created_at FROM votes WHERE device_hash = ? ORDER BY id DESC LIMIT 20')
        .all(deviceHash);
    },

    findVotesByHardwareSignals({ canvasHash, webglHash, audioHash }) {
      const conditions = [];
      const params = [];
      if (canvasHash) {
        conditions.push('canvas_hash = ?');
        params.push(canvasHash);
      }
      if (webglHash) {
        conditions.push('webgl_hash = ?');
        params.push(webglHash);
      }
      if (audioHash) {
        conditions.push('audio_hash = ?');
        params.push(audioHash);
      }
      if (conditions.length === 0) return [];
      return db
        .prepare(
          `SELECT id, raw_email, canonical_email, ip, canvas_hash, webgl_hash, audio_hash, verdict
           FROM votes WHERE ${conditions.join(' OR ')} ORDER BY id DESC LIMIT 25`
        )
        .all(...params);
    },

    findVotesByStorageTokens(tokens) {
      const unique = [...new Set(tokens.filter(Boolean))];
      if (unique.length === 0) return [];
      const placeholders = unique.map(() => '?').join(', ');
      return db
        .prepare(
          `SELECT id, raw_email, canonical_email, storage_token, cookie_token, verdict, created_at
           FROM votes
           WHERE storage_token IN (${placeholders}) OR cookie_token IN (${placeholders})
           ORDER BY id DESC LIMIT 20`
        )
        .all(...unique, ...unique);
    },

    findVotesByCanonicalEmail(canonicalEmail) {
      if (!canonicalEmail) return [];
      return db
        .prepare('SELECT id, raw_email, canonical_email, ip, verdict, created_at FROM votes WHERE canonical_email = ? ORDER BY id DESC LIMIT 20')
        .all(canonicalEmail);
    },

    findVotesByPrefixPattern(prefixPattern) {
      if (!prefixPattern) return [];
      return db
        .prepare(
          'SELECT id, raw_email, canonical_email, email_domain, ip, verdict FROM votes WHERE email_prefix_pattern = ? ORDER BY id DESC LIMIT 20'
        )
        .all(prefixPattern);
    },

    findVotesByIp(ip) {
      if (!ip) return [];
      return db
        .prepare('SELECT id, raw_email, canonical_email, device_hash, verdict, created_at FROM votes WHERE ip = ? ORDER BY id DESC LIMIT 25')
        .all(ip);
    },

    insertVote(vote) {
      const stmt = db.prepare(`
        INSERT INTO votes (
          created_at, created_at_ms, raw_email, canonical_email, email_domain, email_prefix_pattern,
          ip, subnet, device_hash, canvas_hash, webgl_hash, audio_hash,
          storage_token, cookie_token, verdict, user_visible_result,
          risk_score, risk_threshold, primary_blocking_layer, blocking_reason,
          passed_layers, failed_layers, layer_results_json, telemetry_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const res = stmt.run(
        vote.createdAt,
        vote.createdAtMs,
        vote.rawEmail,
        vote.canonicalEmail,
        vote.emailDomain,
        vote.emailPrefixPattern,
        vote.ip,
        vote.subnet,
        vote.deviceHash,
        vote.canvasHash,
        vote.webglHash,
        vote.audioHash,
        vote.storageToken,
        vote.cookieToken,
        vote.verdict,
        vote.userVisibleResult,
        vote.riskScore,
        vote.riskThreshold,
        vote.primaryBlockingLayer,
        vote.blockingReason,
        vote.passedLayers,
        vote.failedLayers,
        JSON.stringify(vote.layerResults),
        JSON.stringify(vote.telemetry)
      );
      return Number(res.lastInsertRowid);
    },

    upsertGraphNode({ id, type, label, nowMs }) {
      db.prepare(
        'INSERT OR IGNORE INTO graph_nodes (id, type, label, first_seen_ms) VALUES (?, ?, ?, ?)'
      ).run(id, type, label, nowMs);
    },

    insertGraphEdge({ source, target, relation, voteId, nowMs }) {
      db.prepare(
        'INSERT INTO graph_edges (source, target, relation, vote_id, created_at_ms) VALUES (?, ?, ?, ?, ?)'
      ).run(source, target, relation, voteId, nowMs);
    },

    getAllGraphData() {
      const nodes = db.prepare('SELECT id, type, label, first_seen_ms FROM graph_nodes ORDER BY first_seen_ms DESC').all();
      const edges = db
        .prepare('SELECT id, source, target, relation, vote_id, created_at_ms FROM graph_edges ORDER BY id DESC LIMIT 2500')
        .all();
      return { nodes, edges };
    },

    listVotes({ verdict = 'all', layer = 'all', search = '', limit = 100, offset = 0 } = {}) {
      const where = [];
      const params = [];

      if (verdict && verdict !== 'all') {
        if (verdict === 'blocked') {
          where.push("verdict IN ('silent_blocked', 'hard_blocked')");
        } else {
          where.push('verdict = ?');
          params.push(verdict);
        }
      }
      if (layer && layer !== 'all') {
        where.push('primary_blocking_layer = ?');
        params.push(layer);
      }
      if (search && search.trim()) {
        const q = `%${search.trim().toLowerCase()}%`;
        where.push('(LOWER(raw_email) LIKE ? OR LOWER(canonical_email) LIKE ? OR LOWER(ip) LIKE ? OR LOWER(blocking_reason) LIKE ?)');
        params.push(q, q, q, q);
      }

      const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = db
        .prepare(`SELECT * FROM votes ${whereSql} ORDER BY id DESC LIMIT ? OFFSET ?`)
        .all(...params, limit, offset);
      const totalRow = db
        .prepare(`SELECT COUNT(*) AS cnt FROM votes ${whereSql}`)
        .get(...params);

      return {
        total: Number(totalRow?.cnt || 0),
        items: rows.map(hydrateVoteRow),
      };
    },

    getVoteById(id) {
      const row = db.prepare('SELECT * FROM votes WHERE id = ?').get(id);
      return row ? hydrateVoteRow(row) : null;
    },

    getStats() {
      const rows = db.prepare('SELECT verdict, risk_score, primary_blocking_layer, layer_results_json FROM votes').all();
      const summary = {
        totalAttempts: rows.length,
        accepted: 0,
        flagged: 0,
        silentBlocked: 0,
        hardBlocked: 0,
        totalBlocked: 0,
        avgRiskScore: 0,
        blockingLayerCounts: {},
        layerFailCounts: {},
        layerPassCounts: {},
        topFailedChecks: {},
      };

      let riskSum = 0;
      for (const r of rows) {
        riskSum += Number(r.risk_score || 0);
        if (r.verdict === 'accepted') summary.accepted++;
        else if (r.verdict === 'flagged') summary.flagged++;
        else if (r.verdict === 'silent_blocked') {
          summary.silentBlocked++;
          summary.totalBlocked++;
        } else if (r.verdict === 'hard_blocked') {
          summary.hardBlocked++;
          summary.totalBlocked++;
        }

        if (r.primary_blocking_layer) {
          summary.blockingLayerCounts[r.primary_blocking_layer] =
            (summary.blockingLayerCounts[r.primary_blocking_layer] || 0) + 1;
        }

        try {
          const layers = JSON.parse(r.layer_results_json);
          for (const lr of layers) {
            if (lr.status === 'failed') {
              summary.layerFailCounts[lr.id] = (summary.layerFailCounts[lr.id] || 0) + 1;
            } else if (lr.status === 'passed') {
              summary.layerPassCounts[lr.id] = (summary.layerPassCounts[lr.id] || 0) + 1;
            }
            for (const chk of lr.checks || []) {
              if (chk.status === 'fail' || chk.status === 'warn') {
                const key = `${lr.id}:${chk.id}`;
                if (!summary.topFailedChecks[key]) {
                  summary.topFailedChecks[key] = {
                    layerId: lr.id,
                    checkId: chk.id,
                    title: chk.title,
                    count: 0,
                    failCount: 0,
                    warnCount: 0,
                  };
                }
                summary.topFailedChecks[key].count++;
                if (chk.status === 'fail') summary.topFailedChecks[key].failCount++;
                else summary.topFailedChecks[key].warnCount++;
              }
            }
          }
        } catch {
          // ignore malformed historical row
        }
      }

      summary.avgRiskScore = rows.length ? Math.round((riskSum / rows.length) * 10) / 10 : 0;
      summary.topFailedChecksList = Object.values(summary.topFailedChecks)
        .sort((a, b) => b.failCount - a.failCount || b.count - a.count)
        .slice(0, 12);
      delete summary.topFailedChecks;
      return summary;
    },

    createAdminSession(token, ttlMs = 24 * 60 * 60 * 1000) {
      const now = Date.now();
      db.prepare('DELETE FROM admin_sessions WHERE expires_at_ms < ?').run(now);
      db.prepare('INSERT INTO admin_sessions (token, created_at_ms, expires_at_ms) VALUES (?, ?, ?)').run(
        token,
        now,
        now + ttlMs
      );
    },

    verifyAdminSession(token) {
      if (!token) return false;
      const row = db.prepare('SELECT expires_at_ms FROM admin_sessions WHERE token = ?').get(token);
      if (!row) return false;
      if (row.expires_at_ms < Date.now()) {
        db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
        return false;
      }
      return true;
    },

    deleteAdminSession(token) {
      if (!token) return;
      db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
    },

    resetAllVoteData() {
      db.exec('DELETE FROM graph_edges; DELETE FROM graph_nodes; DELETE FROM votes; DELETE FROM challenges;');
    },
  };
}

function hydrateVoteRow(row) {
  let layerResults = [];
  let telemetry = {};
  try {
    layerResults = JSON.parse(row.layer_results_json);
  } catch {
    layerResults = [];
  }
  try {
    telemetry = JSON.parse(row.telemetry_json);
  } catch {
    telemetry = {};
  }
  return {
    id: row.id,
    createdAt: row.created_at,
    createdAtMs: row.created_at_ms,
    rawEmail: row.raw_email,
    canonicalEmail: row.canonical_email,
    emailDomain: row.email_domain,
    emailPrefixPattern: row.email_prefix_pattern,
    ip: row.ip,
    subnet: row.subnet,
    deviceHash: row.device_hash,
    canvasHash: row.canvas_hash,
    webglHash: row.webgl_hash,
    audioHash: row.audio_hash,
    storageToken: row.storage_token,
    cookieToken: row.cookie_token,
    verdict: row.verdict,
    userVisibleResult: row.user_visible_result,
    riskScore: row.risk_score,
    riskThreshold: row.risk_threshold,
    primaryBlockingLayer: row.primary_blocking_layer,
    blockingReason: row.blocking_reason,
    passedLayers: row.passed_layers,
    failedLayers: row.failed_layers,
    layerResults,
    telemetry,
  };
}
