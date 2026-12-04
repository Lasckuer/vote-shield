import { createClient } from '@supabase/supabase-js';
import { hydrateVoteRow, mergeSettings, summarizeVoteStats } from './db-helpers.js';

function unwrap(res, op) {
  if (res?.error) {
    throw new Error(`[Supabase] ${op}: ${res.error.message}`);
  }
  return res;
}

function quotePostgrest(val) {
  const escaped = String(val).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `"${escaped}"`;
}

function sanitizeIlikePattern(raw) {
  const cleaned = String(raw || '')
    .trim()
    .replace(/["\\%*(),]/g, '');
  return cleaned ? `%${cleaned}%` : '';
}

async function fetchPaginated(buildPageQuery, maxRows = 10000, pageSize = 1000) {
  const all = [];
  for (let from = 0; from < maxRows; from += pageSize) {
    const to = Math.min(from + pageSize - 1, maxRows - 1);
    const { data } = unwrap(await buildPageQuery(from, to), 'paginated select');
    if (!data || data.length === 0) break;
    all.push(...data);
    if (data.length < to - from + 1) break;
  }
  return all;
}

export function createSupabaseRepo({ supabaseUrl, supabaseKey, client } = {}) {
  const supabase =
    client ||
    createClient(supabaseUrl, supabaseKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

  const SETTINGS_CACHE_TTL_MS = 20_000;
  let cachedSettings = null;
  let cachedSettingsAt = 0;

  return {
    backend: 'supabase',
    supabase,

    async close() {
      // Stateless HTTPS client: nothing to close
    },

    async getSettings({ bypassCache = false } = {}) {
      if (!bypassCache && cachedSettings && Date.now() - cachedSettingsAt < SETTINGS_CACHE_TTL_MS) {
        return cachedSettings;
      }
      const { data } = unwrap(
        await supabase.from('settings').select('value').eq('key', 'app_settings').maybeSingle(),
        'getSettings'
      );
      let resolved;
      if (!data) {
        resolved = mergeSettings({});
      } else {
        try {
          resolved = mergeSettings(JSON.parse(data.value));
        } catch {
          resolved = mergeSettings({});
        }
      }
      cachedSettings = resolved;
      cachedSettingsAt = Date.now();
      return resolved;
    },

    async saveSettings(partial) {
      const current = await this.getSettings({ bypassCache: true });
      const next = mergeSettings({
        ...current,
        ...partial,
        layers: {
          ...current.layers,
          ...(partial.layers || {}),
        },
      });
      unwrap(
        await supabase
          .from('settings')
          .upsert({ key: 'app_settings', value: JSON.stringify(next) }, { onConflict: 'key' }),
        'saveSettings'
      );
      cachedSettings = next;
      cachedSettingsAt = Date.now();
      return next;
    },

    async insertChallenge({ nonce, ip, difficulty, createdAt, expiresAt }) {
      unwrap(
        await supabase.from('challenges').insert({
          nonce,
          ip,
          difficulty,
          created_at: createdAt,
          expires_at: expiresAt,
          used_at: null,
        }),
        'insertChallenge'
      );
    },

    async consumeChallenge(nonce) {
      const { data: raw } = unwrap(
        await supabase.from('challenges').select('*').eq('nonce', nonce).maybeSingle(),
        'consumeChallenge.select'
      );
      if (!raw) return { status: 'missing', row: null };
      const row = {
        ...raw,
        difficulty: Number(raw.difficulty),
        created_at: Number(raw.created_at),
        expires_at: Number(raw.expires_at),
        used_at: raw.used_at === null || raw.used_at === undefined ? null : Number(raw.used_at),
      };
      if (row.used_at !== null) return { status: 'reused', row };
      const now = Date.now();
      if (row.expires_at < now) return { status: 'expired', row };

      const { data: updated } = unwrap(
        await supabase
          .from('challenges')
          .update({ used_at: now })
          .eq('nonce', nonce)
          .is('used_at', null)
          .select('nonce'),
        'consumeChallenge.update'
      );
      if (!updated || updated.length === 0) return { status: 'reused', row };
      return { status: 'ok', row };
    },

    async pruneChallenges() {
      const cutoff = Date.now() - 10 * 60 * 1000;
      unwrap(await supabase.from('challenges').delete().lt('expires_at', cutoff), 'pruneChallenges');
    },

    async countRecentVotesByIp(ip, sinceMs) {
      const { count } = unwrap(
        await supabase
          .from('votes')
          .select('id', { count: 'exact', head: true })
          .eq('ip', ip)
          .gte('created_at_ms', sinceMs),
        'countRecentVotesByIp'
      );
      return Number(count || 0);
    },

    async countRecentVotesBySubnet(subnet, sinceMs) {
      const { count } = unwrap(
        await supabase
          .from('votes')
          .select('id', { count: 'exact', head: true })
          .eq('subnet', subnet)
          .gte('created_at_ms', sinceMs),
        'countRecentVotesBySubnet'
      );
      return Number(count || 0);
    },

    async findVotesByDeviceHash(deviceHash) {
      if (!deviceHash) return [];
      const { data } = unwrap(
        await supabase
          .from('votes')
          .select('id, raw_email, canonical_email, ip, verdict, created_at')
          .eq('device_hash', deviceHash)
          .order('id', { ascending: false })
          .limit(20),
        'findVotesByDeviceHash'
      );
      return data || [];
    },

    async findVotesByHardwareSignals({ canvasHash, webglHash, audioHash }) {
      const conditions = [];
      if (canvasHash) conditions.push(`canvas_hash.eq.${quotePostgrest(canvasHash)}`);
      if (webglHash) conditions.push(`webgl_hash.eq.${quotePostgrest(webglHash)}`);
      if (audioHash) conditions.push(`audio_hash.eq.${quotePostgrest(audioHash)}`);
      if (conditions.length === 0) return [];
      const { data } = unwrap(
        await supabase
          .from('votes')
          .select('id, raw_email, canonical_email, ip, canvas_hash, webgl_hash, audio_hash, verdict')
          .or(conditions.join(','))
          .order('id', { ascending: false })
          .limit(25),
        'findVotesByHardwareSignals'
      );
      return data || [];
    },

    async findVotesByStorageTokens(tokens) {
      const unique = [...new Set(tokens.filter(Boolean))];
      if (unique.length === 0) return [];
      const inList = unique.map(quotePostgrest).join(',');
      const { data } = unwrap(
        await supabase
          .from('votes')
          .select('id, raw_email, canonical_email, storage_token, cookie_token, verdict, created_at')
          .or(`storage_token.in.(${inList}),cookie_token.in.(${inList})`)
          .order('id', { ascending: false })
          .limit(20),
        'findVotesByStorageTokens'
      );
      return data || [];
    },

    async findVotesByCanonicalEmail(canonicalEmail) {
      if (!canonicalEmail) return [];
      const { data } = unwrap(
        await supabase
          .from('votes')
          .select('id, raw_email, canonical_email, ip, verdict, created_at')
          .eq('canonical_email', canonicalEmail)
          .order('id', { ascending: false })
          .limit(20),
        'findVotesByCanonicalEmail'
      );
      return data || [];
    },

    async findVotesByPrefixPattern(prefixPattern) {
      if (!prefixPattern) return [];
      const { data } = unwrap(
        await supabase
          .from('votes')
          .select('id, raw_email, canonical_email, email_domain, ip, verdict')
          .eq('email_prefix_pattern', prefixPattern)
          .order('id', { ascending: false })
          .limit(20),
        'findVotesByPrefixPattern'
      );
      return data || [];
    },

    async findVotesByIp(ip) {
      if (!ip) return [];
      const { data } = unwrap(
        await supabase
          .from('votes')
          .select('id, raw_email, canonical_email, device_hash, verdict, created_at')
          .eq('ip', ip)
          .order('id', { ascending: false })
          .limit(25),
        'findVotesByIp'
      );
      return data || [];
    },

    async insertVote(vote) {
      const { data } = unwrap(
        await supabase
          .from('votes')
          .insert({
            created_at: vote.createdAt,
            created_at_ms: vote.createdAtMs,
            raw_email: vote.rawEmail,
            canonical_email: vote.canonicalEmail,
            email_domain: vote.emailDomain,
            email_prefix_pattern: vote.emailPrefixPattern,
            ip: vote.ip,
            subnet: vote.subnet,
            device_hash: vote.deviceHash,
            canvas_hash: vote.canvasHash,
            webgl_hash: vote.webglHash,
            audio_hash: vote.audioHash,
            storage_token: vote.storageToken,
            cookie_token: vote.cookieToken,
            verdict: vote.verdict,
            user_visible_result: vote.userVisibleResult,
            risk_score: vote.riskScore,
            risk_threshold: vote.riskThreshold,
            primary_blocking_layer: vote.primaryBlockingLayer,
            blocking_reason: vote.blockingReason,
            passed_layers: vote.passedLayers,
            failed_layers: vote.failedLayers,
            layer_results_json: JSON.stringify(vote.layerResults),
            telemetry_json: JSON.stringify(vote.telemetry),
          })
          .select('id')
          .single(),
        'insertVote'
      );
      return Number(data.id);
    },

    async upsertGraphNode({ id, type, label, nowMs }) {
      unwrap(
        await supabase
          .from('graph_nodes')
          .upsert({ id, type, label, first_seen_ms: nowMs }, { onConflict: 'id', ignoreDuplicates: true }),
        'upsertGraphNode'
      );
    },

    async upsertGraphNodes(nodes) {
      if (!nodes || nodes.length === 0) return;
      unwrap(
        await supabase
          .from('graph_nodes')
          .upsert(
            nodes.map((n) => ({ id: n.id, type: n.type, label: n.label, first_seen_ms: n.nowMs })),
            { onConflict: 'id', ignoreDuplicates: true }
          ),
        'upsertGraphNodes'
      );
    },

    async insertGraphEdge({ source, target, relation, voteId, nowMs }) {
      unwrap(
        await supabase.from('graph_edges').insert({
          source,
          target,
          relation,
          vote_id: voteId,
          created_at_ms: nowMs,
        }),
        'insertGraphEdge'
      );
    },

    async insertGraphEdges(edges) {
      if (!edges || edges.length === 0) return;
      unwrap(
        await supabase.from('graph_edges').insert(
          edges.map((e) => ({
            source: e.source,
            target: e.target,
            relation: e.relation,
            vote_id: e.voteId,
            created_at_ms: e.nowMs,
          }))
        ),
        'insertGraphEdges'
      );
    },

    async getAllGraphData() {
      const [nodes, edges] = await Promise.all([
        fetchPaginated(
          (from, to) =>
            supabase
              .from('graph_nodes')
              .select('id, type, label, first_seen_ms')
              .order('first_seen_ms', { ascending: false })
              .range(from, to),
          5000
        ),
        fetchPaginated(
          (from, to) =>
            supabase
              .from('graph_edges')
              .select('id, source, target, relation, vote_id, created_at_ms')
              .order('id', { ascending: false })
              .range(from, to),
          2500
        ),
      ]);
      return { nodes, edges };
    },

    async listVotes({ verdict = 'all', layer = 'all', search = '', limit = 100, offset = 0 } = {}) {
      let query = supabase.from('votes').select('*', { count: 'exact' });

      if (verdict && verdict !== 'all') {
        if (verdict === 'blocked') {
          query = query.in('verdict', ['silent_blocked', 'hard_blocked']);
        } else {
          query = query.eq('verdict', verdict);
        }
      }
      if (layer && layer !== 'all') {
        query = query.eq('primary_blocking_layer', layer);
      }
      if (search && search.trim()) {
        const pattern = sanitizeIlikePattern(search);
        if (pattern) {
          const q = quotePostgrest(pattern);
          query = query.or(
            `raw_email.ilike.${q},canonical_email.ilike.${q},ip.ilike.${q},blocking_reason.ilike.${q}`
          );
        }
      }

      const { data, count } = unwrap(
        await query.order('id', { ascending: false }).range(offset, offset + limit - 1),
        'listVotes'
      );

      return {
        total: Number(count || 0),
        items: (data || []).map(hydrateVoteRow),
      };
    },

    async getVoteById(id) {
      const { data } = unwrap(
        await supabase.from('votes').select('*').eq('id', id).maybeSingle(),
        'getVoteById'
      );
      return data ? hydrateVoteRow(data) : null;
    },

    async getStats() {
      const rows = await fetchPaginated(
        (from, to) =>
          supabase
            .from('votes')
            .select('verdict, risk_score, primary_blocking_layer, layer_results_json')
            .order('id', { ascending: false })
            .range(from, to),
        20000
      );
      return summarizeVoteStats(rows);
    },

    async createAdminSession(token, ttlMs = 24 * 60 * 60 * 1000) {
      const now = Date.now();
      unwrap(await supabase.from('admin_sessions').delete().lt('expires_at_ms', now), 'createAdminSession.prune');
      unwrap(
        await supabase.from('admin_sessions').insert({
          token,
          created_at_ms: now,
          expires_at_ms: now + ttlMs,
        }),
        'createAdminSession.insert'
      );
    },

    async verifyAdminSession(token) {
      if (!token) return false;
      const { data } = unwrap(
        await supabase.from('admin_sessions').select('expires_at_ms').eq('token', token).maybeSingle(),
        'verifyAdminSession'
      );
      if (!data) return false;
      if (Number(data.expires_at_ms) < Date.now()) {
        await supabase.from('admin_sessions').delete().eq('token', token);
        return false;
      }
      return true;
    },

    async deleteAdminSession(token) {
      if (!token) return;
      unwrap(await supabase.from('admin_sessions').delete().eq('token', token), 'deleteAdminSession');
    },

    async resetAllVoteData() {
      unwrap(await supabase.from('graph_edges').delete().gte('id', 0), 'resetAllVoteData.graph_edges');
      unwrap(await supabase.from('graph_nodes').delete().neq('id', ''), 'resetAllVoteData.graph_nodes');
      unwrap(await supabase.from('votes').delete().gte('id', 0), 'resetAllVoteData.votes');
      unwrap(await supabase.from('challenges').delete().neq('nonce', ''), 'resetAllVoteData.challenges');
    },
  };
}
