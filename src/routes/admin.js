import crypto from 'node:crypto';
import express from 'express';
import { LAYERS } from '../config.js';
import { buildAdminGraphView } from '../engine/graph.js';
import { extractClientIp } from '../engine/layers/network.js';

function safePasswordEquals(input, expected) {
  const a = crypto.createHash('sha256').update(String(input || '')).digest();
  const b = crypto.createHash('sha256').update(String(expected || '')).digest();
  return crypto.timingSafeEqual(a, b);
}

export function createAdminRouter({ repo, adminPassword, autoAdminToken }) {
  const router = express.Router();
  const loginFailures = new Map(); // ip -> timestamps[]
  const LOGIN_WINDOW_MS = 5 * 60 * 1000;
  const LOGIN_MAX_FAILURES = 10;

  function isHttpsRequest(req) {
    return Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https');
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
      const [stats, settings] = await Promise.all([repo.getStats(), repo.getSettings()]);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        layersMeta: LAYERS,
        stats,
        activeConfig: {
          blockMode: settings.blockMode,
          riskThreshold: settings.riskThreshold,
          flagThreshold: settings.flagThreshold,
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
      return res.json(attempt);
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
      res.json({
        settings: await repo.getSettings({ bypassCache: true }),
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
      if (typeof input.enableDnsMxCheck === 'boolean') {
        sanitized.enableDnsMxCheck = input.enableDnsMxCheck;
      }
      if (typeof input.trustProxyHeaders === 'boolean') {
        sanitized.trustProxyHeaders = input.trustProxyHeaders;
      }
      if (['none', 'ip-api', 'ipinfo'].includes(input.geoApiProvider)) {
        sanitized.geoApiProvider = input.geoApiProvider;
      }
      if (typeof input.geoApiKey === 'string') {
        sanitized.geoApiKey = input.geoApiKey.trim().slice(0, 200);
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

      const updated = await repo.saveSettings(sanitized);
      if (updated.flagThreshold >= updated.riskThreshold) {
        const clamped = await repo.saveSettings({ flagThreshold: Math.max(5, updated.riskThreshold - 5) });
        return res.json({ ok: true, settings: clamped });
      }
      return res.json({ ok: true, settings: updated });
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
