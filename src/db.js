import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { DEFAULT_SETTINGS } from './config.js';
import { hydrateVoteRow, mergeSettings, summarizeVoteStats } from './db-helpers.js';
import { createSupabaseRepo } from './db-supabase.js';

const require = createRequire(import.meta.url);

export { createSupabaseRepo };

export function initDatabase(optionsOrPath) {
  if (optionsOrPath && typeof optionsOrPath === 'object') {
    if (optionsOrPath.supabaseUrl && optionsOrPath.supabaseKey) {
      return createSupabaseRepo({
        supabaseUrl: optionsOrPath.supabaseUrl,
        supabaseKey: optionsOrPath.supabaseKey,
      });
    }
    return initSqliteDatabase(optionsOrPath.dbPath);
  }
  return initSqliteDatabase(optionsOrPath);
}

export function initSqliteDatabase(dbPath) {
  const { DatabaseSync } = require('node:sqlite');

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

export function createDbRepo(db) {
  return {
    backend: 'sqlite',
    db,

    async close() {
      db.close();
    },

    async getSettings() {
      const row = db.prepare('SELECT value FROM settings WHERE key = ?').get('app_settings');
      if (!row) return mergeSettings({});
      try {
        return mergeSettings(JSON.parse(row.value));
      } catch {
        return mergeSettings({});
      }
    },

    async saveSettings(partial) {
      const current = await this.getSettings();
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

    async insertChallenge({ nonce, ip, difficulty, createdAt, expiresAt }) {
      db.prepare(
        'INSERT INTO challenges (nonce, ip, difficulty, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, NULL)'
      ).run(nonce, ip, difficulty, createdAt, expiresAt);
    },

    async consumeChallenge(nonce) {
      const row = db.prepare('SELECT * FROM challenges WHERE nonce = ?').get(nonce);
      if (!row) return { status: 'missing', row: null };
      if (row.used_at !== null) return { status: 'reused', row };
      const now = Date.now();
      if (row.expires_at < now) return { status: 'expired', row };
      db.prepare('UPDATE challenges SET used_at = ? WHERE nonce = ?').run(now, nonce);
      return { status: 'ok', row };
    },

    async pruneChallenges() {
      const cutoff = Date.now() - 10 * 60 * 1000;
      db.prepare('DELETE FROM challenges WHERE expires_at < ?').run(cutoff);
    },

    async countRecentVotesByIp(ip, sinceMs) {
      const row = db
        .prepare('SELECT COUNT(*) AS cnt FROM votes WHERE ip = ? AND created_at_ms >= ?')
        .get(ip, sinceMs);
      return Number(row?.cnt || 0);
    },

    async countRecentVotesBySubnet(subnet, sinceMs) {
      const row = db
        .prepare('SELECT COUNT(*) AS cnt FROM votes WHERE subnet = ? AND created_at_ms >= ?')
        .get(subnet, sinceMs);
      return Number(row?.cnt || 0);
    },

    async findVotesByDeviceHash(deviceHash) {
      if (!deviceHash) return [];
      return db
        .prepare('SELECT id, raw_email, canonical_email, ip, verdict, created_at FROM votes WHERE device_hash = ? ORDER BY id DESC LIMIT 20')
        .all(deviceHash);
    },

    async findVotesByHardwareSignals({ canvasHash, webglHash, audioHash }) {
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

    async findVotesByStorageTokens(tokens) {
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

    async findVotesByCanonicalEmail(canonicalEmail) {
      if (!canonicalEmail) return [];
      return db
        .prepare('SELECT id, raw_email, canonical_email, ip, verdict, created_at FROM votes WHERE canonical_email = ? ORDER BY id DESC LIMIT 20')
        .all(canonicalEmail);
    },

    async findVotesByPrefixPattern(prefixPattern) {
      if (!prefixPattern) return [];
      return db
        .prepare(
          'SELECT id, raw_email, canonical_email, email_domain, ip, verdict FROM votes WHERE email_prefix_pattern = ? ORDER BY id DESC LIMIT 20'
        )
        .all(prefixPattern);
    },

    async findVotesByIp(ip) {
      if (!ip) return [];
      return db
        .prepare('SELECT id, raw_email, canonical_email, device_hash, verdict, created_at FROM votes WHERE ip = ? ORDER BY id DESC LIMIT 25')
        .all(ip);
    },

    async insertVote(vote) {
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

    async upsertGraphNode({ id, type, label, nowMs }) {
      db.prepare(
        'INSERT OR IGNORE INTO graph_nodes (id, type, label, first_seen_ms) VALUES (?, ?, ?, ?)'
      ).run(id, type, label, nowMs);
    },

    async upsertGraphNodes(nodes) {
      const stmt = db.prepare(
        'INSERT OR IGNORE INTO graph_nodes (id, type, label, first_seen_ms) VALUES (?, ?, ?, ?)'
      );
      for (const n of nodes) {
        stmt.run(n.id, n.type, n.label, n.nowMs);
      }
    },

    async insertGraphEdge({ source, target, relation, voteId, nowMs }) {
      db.prepare(
        'INSERT INTO graph_edges (source, target, relation, vote_id, created_at_ms) VALUES (?, ?, ?, ?, ?)'
      ).run(source, target, relation, voteId, nowMs);
    },

    async insertGraphEdges(edges) {
      const stmt = db.prepare(
        'INSERT INTO graph_edges (source, target, relation, vote_id, created_at_ms) VALUES (?, ?, ?, ?, ?)'
      );
      for (const e of edges) {
        stmt.run(e.source, e.target, e.relation, e.voteId, e.nowMs);
      }
    },

    async getAllGraphData() {
      const nodes = db.prepare('SELECT id, type, label, first_seen_ms FROM graph_nodes ORDER BY first_seen_ms DESC').all();
      const edges = db
        .prepare('SELECT id, source, target, relation, vote_id, created_at_ms FROM graph_edges ORDER BY id DESC LIMIT 2500')
        .all();
      return { nodes, edges };
    },

    async listVotes({ verdict = 'all', layer = 'all', search = '', limit = 100, offset = 0 } = {}) {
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

    async getVoteById(id) {
      const row = db.prepare('SELECT * FROM votes WHERE id = ?').get(id);
      return row ? hydrateVoteRow(row) : null;
    },

    async getStats() {
      const rows = db.prepare('SELECT verdict, risk_score, primary_blocking_layer, layer_results_json FROM votes').all();
      return summarizeVoteStats(rows);
    },

    async createAdminSession(token, ttlMs = 24 * 60 * 60 * 1000) {
      const now = Date.now();
      db.prepare('DELETE FROM admin_sessions WHERE expires_at_ms < ?').run(now);
      db.prepare('INSERT INTO admin_sessions (token, created_at_ms, expires_at_ms) VALUES (?, ?, ?)').run(
        token,
        now,
        now + ttlMs
      );
    },

    async verifyAdminSession(token) {
      if (!token) return false;
      const row = db.prepare('SELECT expires_at_ms FROM admin_sessions WHERE token = ?').get(token);
      if (!row) return false;
      if (row.expires_at_ms < Date.now()) {
        db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
        return false;
      }
      return true;
    },

    async deleteAdminSession(token) {
      if (!token) return;
      db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
    },

    async resetAllVoteData() {
      db.exec('DELETE FROM graph_edges; DELETE FROM graph_nodes; DELETE FROM votes; DELETE FROM challenges;');
    },
  };
}
