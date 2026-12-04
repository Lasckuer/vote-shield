import express from 'express';
import { issueChallenge } from '../engine/challenge.js';
import { extractClientIp } from '../engine/layers/network.js';
import { generateClientId, signCookieToken, verifyCookieToken } from '../engine/layers/storage.js';
import { checkDomainMx, normalizeEmail } from '../engine/layers/emailGraph.js';
import { isDisposableDomain } from '../data/disposable-domains.js';
import { analyzeEmailQuality } from '../engine/emailQuality.js';
import { verifyEmailExternalApi } from '../engine/emailVerifyApi.js';
import { issueEmailOtp, verifyAndConsumeEmailOtp } from '../engine/emailOtp.js';
import { evaluateVoteAttempt } from '../engine/index.js';

export function createVoteRouter({
  repo,
  secretKey,
  dnsResolver,
  smtpDefaults = {},
  mailTransport = null,
  fetchFn = globalThis.fetch,
}) {
  const router = express.Router();

  function isHttpsRequest(req) {
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    return Boolean(req.secure || proto === 'https');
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
        requireEmailOtp: Boolean(settings.requireEmailOtp),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/email-otp/request', async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const rawEmail = typeof body.email === 'string' ? body.email.trim() : '';
      if (!rawEmail) {
        return res.status(400).json({ ok: false, message: 'Введите адрес электронной почты.' });
      }

      const settings = await repo.getSettings({ bypassCache: true });
      if (!settings.requireEmailOtp) {
        return res.status(400).json({
          ok: false,
          code: 'otp_not_required',
          message: 'Подтверждение по коду сейчас отключено — можно голосовать сразу.',
        });
      }

      const parsed = normalizeEmail(rawEmail);
      if (!parsed.valid) {
        return res.status(400).json({
          ok: false,
          code: 'invalid_email',
          message: 'Некорректный формат адреса электронной почты.',
        });
      }

      if (isDisposableDomain(parsed.domain) || isDisposableDomain(parsed.canonicalDomain)) {
        return res.status(400).json({
          ok: false,
          code: 'disposable_email',
          message: 'Одноразовые и временные почтовые сервисы не допускаются. Используйте реальную почту.',
        });
      }

      if (settings.enableEmailQualityCheck !== false) {
        const quality = analyzeEmailQuality(parsed);
        if (quality.status === 'fail') {
          return res.status(400).json({
            ok: false,
            code: 'junk_email',
            message: `Пожалуйста, введите реальный адрес электронной почты (${quality.reasons[0] || 'подозрительный адрес'}).`,
          });
        }
      }

      if (settings.enableDnsMxCheck) {
        const mx = await checkDomainMx(parsed.domain, { dnsResolver, checkAuthTxt: false });
        if (
          mx.status === 'no_domain' ||
          mx.status === 'no_mx' ||
          mx.status === 'null_mx' ||
          (mx.status === 'a_fallback' && settings.strictEmailDns)
        ) {
          return res.status(400).json({
            ok: false,
            code: 'invalid_domain_mx',
            message: `Почтовый домен «${parsed.domain}» не существует или не принимает письма.`,
          });
        }
      }

      if (settings.emailApiProvider && settings.emailApiProvider !== 'none') {
        const apiRes = await verifyEmailExternalApi(parsed.rawEmail, settings, { fetchFn });
        if (apiRes.status === 'fail') {
          return res.status(400).json({
            ok: false,
            code: 'undeliverable_email',
            message: 'Указанный почтовый ящик не существует или не принимает письма. Введите реальный email.',
          });
        }
      }

      const net = extractClientIp(req, settings.trustProxyHeaders);
      ensureClientCookie(req, res);

      try {
        const issued = await issueEmailOtp({
          repo,
          rawEmail: parsed.rawEmail,
          canonicalEmail: parsed.canonicalEmail,
          ip: net.ip,
          secretKey,
          settings,
          smtpDefaults,
          mailTransport,
        });

        if (!issued.ok) {
          return res.status(issued.status || 429).json({
            ok: false,
            code: issued.code,
            retryAfterSec: issued.retryAfterSec,
            message: issued.message,
          });
        }

        res.setHeader('Cache-Control', 'no-store');
        return res.json({
          ok: true,
          otpId: issued.otpId,
          expiresAt: issued.expiresAt,
          cooldownSec: issued.cooldownSec,
          message: '6-значный код подтверждения отправлен на указанную почту.',
        });
      } catch (smtpErr) {
        console.error('[VoteShield] Failed to send OTP email:', smtpErr?.message || smtpErr);
        const isConfigErr = smtpErr?.code === 'SMTP_NOT_CONFIGURED';
        return res.status(503).json({
          ok: false,
          code: isConfigErr ? 'smtp_not_configured' : 'smtp_send_failed',
          message: isConfigErr
            ? 'Отправка кодов не настроена администратором (SMTP не задан).'
            : 'Не удалось отправить письмо с кодом. Проверьте адрес почты или попробуйте позже.',
        });
      }
    } catch (err) {
      return next(err);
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

      const settings = await repo.getSettings({ bypassCache: true });
      // Ensure HttpOnly tracking cookie is persisted on the client and linked to this vote record
      const cookieInfo = ensureClientCookie(req, res);

      let emailOtpResult = null;
      if (settings.requireEmailOtp) {
        const parsed = normalizeEmail(body.email);
        emailOtpResult = await verifyAndConsumeEmailOtp({
          repo,
          emailOtp: body.emailOtp,
          canonicalEmail: parsed.canonicalEmail,
          secretKey,
        });

        // Allow human to retry mistyped 6-digit code without recording a permanent fraud block
        if (emailOtpResult.status === 'retryable_wrong_code') {
          return res.status(400).json({
            ok: false,
            accepted: false,
            code: emailOtpResult.code,
            remainingAttempts: emailOtpResult.remainingAttempts,
            message: emailOtpResult.message,
          });
        }
      }

      const result = await evaluateVoteAttempt({
        req,
        body,
        repo,
        settings,
        secretKey,
        dnsResolver,
        fetchFn,
        issuedCookieId: cookieInfo.id,
        emailOtpResult,
      });

      if (result.userVisibleResult === 'rejected') {
        return res.status(403).json({
          ok: false,
          accepted: false,
          message: 'Голос не принят: система защиты зафиксировала подозрительную активность.',
        });
      }

      if (result.userVisibleResult === 'pending_review') {
        return res.status(200).json({
          ok: true,
          accepted: true,
          pendingReview: true,
          message: 'Голос отправлен на проверку',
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
