import crypto from 'node:crypto';
import express from 'express';
import { LAYERS } from '../config.js';
import { buildAdminGraphView } from '../engine/graph.js';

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

  function getClientKey(req) {
    return req.socket?.remoteAddress || req.ip || 'unknown';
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

  function isAuthenticated(req) {
    if (isDesktopAutoAuth(req)) return true;
    const token = req.cookies?.vs_admin;
    return repo.verifyAdminSession(token);
  }

  function requireAdmin(req, res, next) {
    if (!isAuthenticated(req)) {
      return res.status(401).json({ ok: false, error: 'Требуется авторизация администратора' });
    }
    return next();
  }

  router.get('/session', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ authenticated: isAuthenticated(req), desktopAutoAuth: isDesktopAutoAuth(req) });
  });

  router.post('/login', (req, res) => {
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
    repo.createAdminSession(token);
    res.cookie('vs_admin', token, {
      httpOnly: true,
      sameSite: 'strict',
      maxAge: 24 * 60 * 60 * 1000,
      path: '/',
    });
    return res.json({ ok: true, authenticated: true });
  });

  router.post('/logout', (req, res) => {
    const token = req.cookies?.vs_admin;
    if (token) repo.deleteAdminSession(token);
    res.clearCookie('vs_admin', { path: '/' });
    res.json({ ok: true });
  });

  router.get('/stats', requireAdmin, (req, res) => {
    const stats = repo.getStats();
    const settings = repo.getSettings();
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
  });

  router.get('/attempts', requireAdmin, (req, res) => {
    const verdict = typeof req.query.verdict === 'string' ? req.query.verdict : 'all';
    const layer = typeof req.query.layer === 'string' ? req.query.layer : 'all';
    const search = typeof req.query.search === 'string' ? req.query.search : '';
    const rawLimit = Number(req.query.limit);
    const rawOffset = Number(req.query.offset);
    const limit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(1, Math.trunc(rawLimit))) : 100;
    const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;

    const data = repo.listVotes({ verdict, layer, search, limit, offset });
    res.setHeader('Cache-Control', 'no-store');
    res.json(data);
  });

  router.get('/attempts/:id', requireAdmin, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ ok: false, error: 'Некорректный ID попытки' });
    }
    const attempt = repo.getVoteById(id);
    if (!attempt) {
      return res.status(404).json({ ok: false, error: 'Запись не найдена' });
    }
    return res.json(attempt);
  });

  router.get('/graph', requireAdmin, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(buildAdminGraphView(repo));
  });

  router.get('/settings', requireAdmin, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      settings: repo.getSettings(),
      layersMeta: LAYERS,
    });
  });

  router.put('/settings', requireAdmin, (req, res) => {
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

    const updated = repo.saveSettings(sanitized);
    if (updated.flagThreshold >= updated.riskThreshold) {
      const clamped = repo.saveSettings({ flagThreshold: Math.max(5, updated.riskThreshold - 5) });
      return res.json({ ok: true, settings: clamped });
    }
    return res.json({ ok: true, settings: updated });
  });

  router.delete('/reset', requireAdmin, (req, res) => {
    repo.resetAllVoteData();
    res.json({ ok: true });
  });

  return router;
}
