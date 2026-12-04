import express from 'express';
import { issueChallenge } from '../engine/challenge.js';
import { extractClientIp } from '../engine/layers/network.js';
import { generateClientId, signCookieToken, verifyCookieToken } from '../engine/layers/storage.js';
import { evaluateVoteAttempt } from '../engine/index.js';

export function createVoteRouter({ repo, secretKey, dnsResolver }) {
  const router = express.Router();

  function isHttpsRequest(req) {
    return Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https');
  }

  function ensureClientCookie(req, res) {
    const existing = verifyCookieToken(req.cookies?.vs_cid, secretKey);
    if (existing.valid) return { id: existing.id, isNew: false };
    const newId = generateClientId();
    const signed = signCookieToken(newId, secretKey);
    res.cookie('vs_cid', signed, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isHttpsRequest(req),
      maxAge: 365 * 24 * 60 * 60 * 1000,
      path: '/',
    });
    return { id: newId, isNew: true };
  }

  router.get('/challenge', async (req, res, next) => {
    try {
      const settings = await repo.getSettings();
      const net = extractClientIp(req, settings.trustProxyHeaders);
      ensureClientCookie(req, res);
      const challenge = await issueChallenge(repo, {
        ip: net.ip,
        difficulty: Number(settings.powDifficulty ?? 3),
        secretKey,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        nonce: challenge.nonce,
        sig: challenge.sig,
        difficulty: challenge.difficulty,
        expiresAt: challenge.expiresAt,
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/vote', async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      if (typeof body.email !== 'string' || !body.email.trim()) {
        return res.status(400).json({
          ok: false,
          accepted: false,
          message: 'Введите адрес электронной почты.',
        });
      }

      const settings = await repo.getSettings();
      // Ensure HttpOnly tracking cookie is persisted on the client and linked to this vote record
      const cookieInfo = ensureClientCookie(req, res);

      const result = await evaluateVoteAttempt({
        req,
        body,
        repo,
        settings,
        secretKey,
        dnsResolver,
        issuedCookieId: cookieInfo.id,
      });

      if (result.userVisibleResult === 'rejected') {
        return res.status(403).json({
          ok: false,
          accepted: false,
          message: 'Голос не принят: система защиты зафиксировала подозрительную активность.',
        });
      }

      // Note: In silent_block mode, intentionally return the exact same response as an accepted vote.
      return res.status(200).json({
        ok: true,
        accepted: true,
        message: 'Ваш голос принят',
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
