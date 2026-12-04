import crypto from 'node:crypto';
import express from 'express';
import { LAYERS } from '../config.js';
import { buildAdminGraphView } from '../engine/graph.js';
import { clearLocalExternalIpCache, extractClientIp } from '../engine/layers/network.js';
import { clearEmailApiCache, verifyEmailExternalApi } from '../engine/emailVerifyApi.js';
import { resolveEffectiveSmtpConfig, sendTestSmtpEmail } from '../engine/emailOtp.js';
import { normalizeEmail } from '../engine/layers/emailGraph.js';

function safePasswordEquals(input, expected) {
  const a = crypto.createHash('sha256').update(String(input || '')).digest();
  const b = crypto.createHash('sha256').update(String(expected || '')).digest();
  return crypto.timingSafeEqual(a, b);
}

function maskSettingsForAdmin(settings, smtpDefaults = {}) {
  const effSmtp = resolveEffectiveSmtpConfig(settings, smtpDefaults);
  return {
    ...settings,
    smtpPass: '',
    smtpPassConfigured: Boolean(settings.smtpPass || smtpDefaults.smtpPass),
    smtpEffectiveConfigured: effSmtp.configured,
    emailApiKey: '',
    emailApiKeyConfigured: Boolean(settings.emailApiKey),
  };
}

export function createAdminRouter({
  repo,
  adminPassword,
  autoAdminToken,
  smtpDefaults = {},
  mailTransport = null,
  fetchFn = globalThis.fetch,
}) {
  const router = express.Router();
  const loginFailures = new Map(); // ip -> timestamps[]
  const LOGIN_WINDOW_MS = 5 * 60 * 1000;
  const LOGIN_MAX_FAILURES = 10;

  function isHttpsRequest(req) {
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    return Boolean(req.secure || proto === 'https');
  }

  function getClientKey(req) {
    return extractClientIp(req, true).ip || req.socket?.remoteAddress || req.ip || 'unknown';
  }

  function isLoginRateLimited(key) {
    const now = Date.now();
    const list = (loginFailures.get(key) || []).filter((ts) => now - ts < LOGIN_WINDOW_MS);
    if (list.length === 0) loginFailures.delete(key);
    else loginFailures.set(key, list);
    return list.length >= LOGIN_MAX_FAILURES;
  }

  function recordLoginFailure(key) {
    const now = Date.now();
    const list = (loginFailures.get(key) || []).filter((ts) => now - ts < LOGIN_WINDOW_MS);
    list.push(now);
    loginFailures.set(key, list);
  }

  function isDesktopAutoAuth(req) {
    if (!autoAdminToken) return false;
    const headerToken = req.headers['x-desktop-token'];
    if (!headerToken) return false;
    return safePasswordEquals(headerToken, autoAdminToken);
  }

  async function isAuthenticated(req) {
    if (isDesktopAutoAuth(req)) return true;
    const token = req.cookies?.vs_admin;
    return repo.verifyAdminSession(token);
  }

  async function requireAdmin(req, res, next) {
    try {
      if (!(await isAuthenticated(req))) {
        return res.status(401).json({ ok: false, error: 'Требуется авторизация администратора' });
      }
      return next();
    } catch (err) {
      return next(err);
    }
  }

  router.get('/session', async (req, res, next) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        authenticated: await isAuthenticated(req),
        desktopAutoAuth: isDesktopAutoAuth(req),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/login', async (req, res, next) => {
    try {
      const clientKey = getClientKey(req);
      if (isLoginRateLimited(clientKey)) {
        return res.status(429).json({
          ok: false,
          error: 'Слишком много неудачных попыток входа. Повторите через 5 минут.',
        });
      }
      const password = req.body?.password;
      if (!safePasswordEquals(password, adminPassword)) {
        recordLoginFailure(clientKey);
        return res.status(401).json({ ok: false, error: 'Неверный пароль администратора' });
      }
      loginFailures.delete(clientKey);
      const token = crypto.randomBytes(24).toString('hex');
      await repo.createAdminSession(token);
      res.cookie('vs_admin', token, {
        httpOnly: true,
        sameSite: 'strict',
        secure: isHttpsRequest(req),
        maxAge: 24 * 60 * 60 * 1000,
        path: '/',
      });
      return res.json({ ok: true, authenticated: true });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/logout', async (req, res, next) => {
    try {
      const token = req.cookies?.vs_admin;
      if (token) await repo.deleteAdminSession(token);
      res.clearCookie('vs_admin', { path: '/' });
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/stats', requireAdmin, async (req, res, next) => {
    try {
      const [stats, settings] = await Promise.all([
        repo.getStats(),
        repo.getSettings({ bypassCache: true }),
      ]);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        layersMeta: LAYERS,
        stats,
        activeConfig: {
          blockMode: settings.blockMode,
          riskThreshold: settings.riskThreshold,
          flagThreshold: settings.flagThreshold,
          manualReviewEnabled: settings.manualReviewEnabled !== false,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/attempts', requireAdmin, async (req, res, next) => {
    try {
      const verdict = typeof req.query.verdict === 'string' ? req.query.verdict : 'all';
      const layer = typeof req.query.layer === 'string' ? req.query.layer : 'all';
      const search = typeof req.query.search === 'string' ? req.query.search : '';
      const rawLimit = Number(req.query.limit);
      const rawOffset = Number(req.query.offset);
      const limit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(1, Math.trunc(rawLimit))) : 100;
      const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;

      const data = await repo.listVotes({ verdict, layer, search, limit, offset });
      res.setHeader('Cache-Control', 'no-store');
      res.json(data);
    } catch (err) {
      next(err);
    }
  });

  router.get('/attempts/:id', requireAdmin, async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ ok: false, error: 'Некорректный ID попытки' });
      }
      const attempt = await repo.getVoteById(id);
      if (!attempt) {
        return res.status(404).json({ ok: false, error: 'Запись не найдена' });
      }
      res.setHeader('Cache-Control', 'no-store');
      return res.json(attempt);
    } catch (err) {
      return next(err);
    }
  });

  router.post('/attempts/:id/review', requireAdmin, async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ ok: false, error: 'Некорректный ID попытки' });
      }
      const decision = typeof req.body?.decision === 'string' ? req.body.decision.trim() : '';
      if (!['approve', 'reject', 'reset_pending'].includes(decision)) {
        return res.status(400).json({
          ok: false,
          error: 'Укажите корректное решение ручной проверки: approve, reject или reset_pending.',
        });
      }
      const note = typeof req.body?.note === 'string' ? req.body.note : undefined;
      const updated = await repo.reviewVote(id, { decision, note });
      if (!updated) {
        return res.status(404).json({ ok: false, error: 'Запись не найдена' });
      }
      res.setHeader('Cache-Control', 'no-store');
      return res.json({ ok: true, attempt: updated });
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/attempts/:id', requireAdmin, async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ ok: false, error: 'Некорректный ID попытки' });
      }
      const result = await repo.deleteVoteById(id);
      if (!result?.deleted) {
        return res.status(404).json({ ok: false, error: 'Запись не найдена' });
      }
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        ok: true,
        deletedId: result.id,
        rawEmail: result.rawEmail,
        canonicalEmail: result.canonicalEmail,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/graph', requireAdmin, async (req, res, next) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      res.json(await buildAdminGraphView(repo));
    } catch (err) {
      next(err);
    }
  });

  router.get('/settings', requireAdmin, async (req, res, next) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const raw = await repo.getSettings({ bypassCache: true });
      res.json({
        settings: maskSettingsForAdmin(raw, smtpDefaults),
        layersMeta: LAYERS,
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/settings', requireAdmin, async (req, res, next) => {
    try {
      const input = req.body && typeof req.body === 'object' ? req.body : {};
      const sanitized = {};

      if (input.blockMode === 'silent_block' || input.blockMode === 'hard_block') {
        sanitized.blockMode = input.blockMode;
      }
      if (input.riskThreshold !== undefined) {
        const n = Number(input.riskThreshold);
        if (Number.isFinite(n) && n >= 10 && n <= 100) sanitized.riskThreshold = n;
      }
      if (input.flagThreshold !== undefined) {
        const n = Number(input.flagThreshold);
        if (Number.isFinite(n) && n >= 5 && n <= 95) sanitized.flagThreshold = n;
      }
      if (typeof input.manualReviewEnabled === 'boolean') {
        sanitized.manualReviewEnabled = input.manualReviewEnabled;
      }
      if (input.powDifficulty !== undefined) {
        const n = Number(input.powDifficulty);
        if (Number.isInteger(n) && n >= 0 && n <= 5) sanitized.powDifficulty = n;
      }
      if (input.rateLimitWindowSec !== undefined) {
        const n = Number(input.rateLimitWindowSec);
        if (Number.isFinite(n) && n >= 10 && n <= 3600) sanitized.rateLimitWindowSec = Math.round(n);
      }
      if (input.rateLimitMaxPerIp !== undefined) {
        const n = Number(input.rateLimitMaxPerIp);
        if (Number.isFinite(n) && n >= 1 && n <= 100) sanitized.rateLimitMaxPerIp = Math.round(n);
      }
      if (input.rateLimitMaxPerSubnet !== undefined) {
        const n = Number(input.rateLimitMaxPerSubnet);
        if (Number.isFinite(n) && n >= 1 && n <= 500) sanitized.rateLimitMaxPerSubnet = Math.round(n);
      }
      if (typeof input.strictCrossChecks === 'boolean') {
        sanitized.strictCrossChecks = input.strictCrossChecks;
      }
      if (typeof input.autoDetectLocalExternalIp === 'boolean') {
        sanitized.autoDetectLocalExternalIp = input.autoDetectLocalExternalIp;
        clearLocalExternalIpCache();
      }
      if (typeof input.enableDnsMxCheck === 'boolean') {
        sanitized.enableDnsMxCheck = input.enableDnsMxCheck;
      }
      if (typeof input.strictEmailDns === 'boolean') {
        sanitized.strictEmailDns = input.strictEmailDns;
      }
      if (typeof input.enableEmailQualityCheck === 'boolean') {
        sanitized.enableEmailQualityCheck = input.enableEmailQualityCheck;
      }
      if (typeof input.trustProxyHeaders === 'boolean') {
        sanitized.trustProxyHeaders = input.trustProxyHeaders;
      }
      if (['none', 'ip-api', 'ipinfo'].includes(input.geoApiProvider)) {
        sanitized.geoApiProvider = input.geoApiProvider;
        clearLocalExternalIpCache();
      }
      if (typeof input.geoApiKey === 'string') {
        sanitized.geoApiKey = input.geoApiKey.trim().slice(0, 200);
        clearLocalExternalIpCache();
      }
      if (['none', 'abstract', 'abstract_reputation', 'kickbox', 'zerobounce', 'custom'].includes(input.emailApiProvider)) {
        sanitized.emailApiProvider = input.emailApiProvider;
        clearEmailApiCache();
      }
      if (input.clearEmailApiKey === true) {
        sanitized.emailApiKey = '';
        clearEmailApiCache();
      } else if (typeof input.emailApiKey === 'string' && input.emailApiKey.trim()) {
        sanitized.emailApiKey = input.emailApiKey.trim().slice(0, 250);
        clearEmailApiCache();
      }
      if (typeof input.emailApiCustomUrl === 'string') {
        const u = input.emailApiCustomUrl.trim().slice(0, 300);
        if (u && !/^https?:\/\//i.test(u)) {
          return res.status(400).json({
            ok: false,
            error: 'Custom Email-API URL должен начинаться с https:// или http://',
          });
        }
        sanitized.emailApiCustomUrl = u;
        clearEmailApiCache();
      }
      if (typeof input.requireEmailOtp === 'boolean') {
        sanitized.requireEmailOtp = input.requireEmailOtp;
      }
      if (['smtp', 'dev_log'].includes(input.smtpMode)) {
        sanitized.smtpMode = input.smtpMode;
      }
      if (typeof input.smtpHost === 'string') {
        sanitized.smtpHost = input.smtpHost.trim().slice(0, 200);
      }
      if (input.smtpPort !== undefined) {
        const p = Number(input.smtpPort);
        if (Number.isInteger(p) && p >= 1 && p <= 65535) sanitized.smtpPort = p;
      }
      if (typeof input.smtpSecure === 'boolean') {
        sanitized.smtpSecure = input.smtpSecure;
      }
      if (typeof input.smtpUser === 'string') {
        sanitized.smtpUser = input.smtpUser.trim().slice(0, 200);
      }
      if (input.clearSmtpPass === true) {
        sanitized.smtpPass = '';
      } else if (typeof input.smtpPass === 'string' && input.smtpPass.length > 0) {
        sanitized.smtpPass = input.smtpPass.slice(0, 300);
      }
      if (typeof input.smtpFrom === 'string') {
        sanitized.smtpFrom = input.smtpFrom.trim().slice(0, 200);
      }
      if (input.layers && typeof input.layers === 'object') {
        sanitized.layers = {};
        for (const layer of LAYERS) {
          const cfg = input.layers[layer.id];
          if (cfg && typeof cfg === 'object') {
            const weight = Number(cfg.weight);
            sanitized.layers[layer.id] = {
              enabled: cfg.enabled !== false,
              weight: Number.isFinite(weight) ? Math.min(3, Math.max(0, Math.round(weight * 10) / 10)) : 1.0,
            };
          }
        }
      }

      let updated = await repo.saveSettings(sanitized);
      if (updated.flagThreshold >= updated.riskThreshold) {
        updated = await repo.saveSettings({ flagThreshold: Math.max(5, updated.riskThreshold - 5) });
      }
      return res.json({ ok: true, settings: maskSettingsForAdmin(updated, smtpDefaults) });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/smtp/test', requireAdmin, async (req, res, next) => {
    try {
      const to = typeof req.body?.to === 'string' ? req.body.to.trim() : '';
      const parsed = normalizeEmail(to);
      if (!parsed.valid) {
        return res.status(400).json({ ok: false, error: 'Укажите корректный email получателя для тестового письма.' });
      }
      const savedSettings = await repo.getSettings({ bypassCache: true });
      const draft = req.body?.smtpConfig && typeof req.body.smtpConfig === 'object' ? req.body.smtpConfig : null;
      const effectiveSettings = { ...savedSettings };
      if (draft) {
        if (['smtp', 'dev_log'].includes(draft.smtpMode)) effectiveSettings.smtpMode = draft.smtpMode;
        if (typeof draft.smtpHost === 'string') effectiveSettings.smtpHost = draft.smtpHost.trim().slice(0, 200);
        if (draft.smtpPort !== undefined) {
          const p = Number(draft.smtpPort);
          if (Number.isInteger(p) && p >= 1 && p <= 65535) effectiveSettings.smtpPort = p;
        }
        if (typeof draft.smtpSecure === 'boolean') effectiveSettings.smtpSecure = draft.smtpSecure;
        if (typeof draft.smtpUser === 'string') effectiveSettings.smtpUser = draft.smtpUser.trim().slice(0, 200);
        if (typeof draft.smtpPass === 'string' && draft.smtpPass.length > 0) {
          effectiveSettings.smtpPass = draft.smtpPass.slice(0, 300);
        }
        if (typeof draft.smtpFrom === 'string') effectiveSettings.smtpFrom = draft.smtpFrom.trim().slice(0, 200);
      }
      try {
        const result = await sendTestSmtpEmail({
          to: parsed.rawEmail,
          settings: effectiveSettings,
          smtpDefaults,
          mailTransport,
        });
        return res.json({
          ok: true,
          mode: result.mode,
          message:
            result.mode === 'dev_log'
              ? `Локальный режим (dev_log): тестовое сообщение для ${parsed.rawEmail} записано в журнал сервера.`
              : `Тестовое письмо успешно отправлено на ${parsed.rawEmail}!`,
        });
      } catch (err) {
        return res.status(400).json({
          ok: false,
          error: `Ошибка SMTP: ${err?.message || 'не удалось подключиться к серверу'}`,
        });
      }
    } catch (err) {
      return next(err);
    }
  });

  router.post('/email-api/test', requireAdmin, async (req, res, next) => {
    try {
      const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
      const parsed = normalizeEmail(email);
      if (!parsed.valid) {
        return res.status(400).json({ ok: false, error: 'Укажите корректный email для проверки внешнего Email-API.' });
      }
      const savedSettings = await repo.getSettings({ bypassCache: true });
      const draft = req.body?.emailApiConfig && typeof req.body.emailApiConfig === 'object' ? req.body.emailApiConfig : null;
      const effectiveSettings = { ...savedSettings };
      if (draft) {
        if (['none', 'abstract', 'abstract_reputation', 'kickbox', 'zerobounce', 'custom'].includes(draft.emailApiProvider)) {
          effectiveSettings.emailApiProvider = draft.emailApiProvider;
        }
        if (typeof draft.emailApiKey === 'string' && draft.emailApiKey.trim()) {
          effectiveSettings.emailApiKey = draft.emailApiKey.trim().slice(0, 250);
        }
        if (typeof draft.emailApiCustomUrl === 'string') {
          const u = draft.emailApiCustomUrl.trim().slice(0, 300);
          if (u && !/^https?:\/\//i.test(u)) {
            return res.status(400).json({
              ok: false,
              error: 'Custom Email-API URL должен начинаться с https:// или http://',
            });
          }
          effectiveSettings.emailApiCustomUrl = u;
        }
      }
      const started = Date.now();
      const result = await verifyEmailExternalApi(parsed.rawEmail, effectiveSettings, {
        fetchFn,
        bypassCache: true,
      });
      const durationMs = Date.now() - started;
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        ok: result.status !== 'unverified',
        status: result.status,
        score: result.score,
        provider: result.provider,
        detail: result.detail,
        evidence: result.evidence,
        durationMs,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/dev-otps', requireAdmin, async (req, res, next) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const settings = await repo.getSettings({ bypassCache: true });
      if (settings.smtpMode !== 'dev_log' || typeof repo.listRecentDevOtps !== 'function') {
        return res.json({ enabled: false, items: [] });
      }
      const items = await repo.listRecentDevOtps(10);
      return res.json({ enabled: true, items });
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/reset', requireAdmin, async (req, res, next) => {
    try {
      await repo.resetAllVoteData();
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
