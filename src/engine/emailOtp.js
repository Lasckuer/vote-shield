// 6-digit Email OTP generation, HMAC hashing, verification, rate-limiting, and SMTP delivery via nodemailer.
import crypto from 'node:crypto';
import nodemailer from 'nodemailer';

export const OTP_TTL_MS = 10 * 60 * 1000;
export const OTP_RESEND_COOLDOWN_MS = 30 * 1000;
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_MAX_PER_EMAIL_WINDOW = 5;
export const OTP_MAX_PER_IP_WINDOW = 10;

export function generateOtpCode() {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
}

export function hashOtpCode(otpId, code, secretKey) {
  return crypto
    .createHmac('sha256', String(secretKey))
    .update(`${String(otpId)}:${String(code).trim()}`)
    .digest('hex');
}

export function safeHashEquals(aHex, bHex) {
  const a = Buffer.from(String(aHex || ''), 'utf8');
  const b = Buffer.from(String(bHex || ''), 'utf8');
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

export function resolveEffectiveSmtpConfig(settings = {}, smtpDefaults = {}) {
  const host = String(settings.smtpHost || smtpDefaults.smtpHost || '').trim();
  const port = Number(settings.smtpPort || smtpDefaults.smtpPort || 587) || 587;
  const secure =
    settings.smtpHost
      ? Boolean(settings.smtpSecure)
      : Boolean(smtpDefaults.smtpSecure);
  const user = String(settings.smtpUser || smtpDefaults.smtpUser || '').trim();
  const pass = String(settings.smtpPass || smtpDefaults.smtpPass || '');
  const from = String(settings.smtpFrom || smtpDefaults.smtpFrom || user || 'no-reply@voteshield.local').trim();
  const mode = settings.smtpMode === 'dev_log' ? 'dev_log' : 'smtp';

  return {
    mode,
    host,
    port,
    secure,
    user,
    pass,
    from,
    configured: mode === 'dev_log' || Boolean(host),
  };
}

function createSmtpTransporter(smtpCfg) {
  const transportOpts = {
    host: smtpCfg.host,
    port: smtpCfg.port,
    secure: smtpCfg.secure,
    connectionTimeout: 8000,
    greetingTimeout: 8000,
    socketTimeout: 10000,
  };
  if (smtpCfg.user || smtpCfg.pass) {
    transportOpts.auth = {
      user: smtpCfg.user,
      pass: smtpCfg.pass,
    };
  }
  return nodemailer.createTransport(transportOpts);
}

export async function sendOtpEmail({ to, code, settings, smtpDefaults, mailTransport = null }) {
  const smtpCfg = resolveEffectiveSmtpConfig(settings, smtpDefaults);
  const subject = `Код подтверждения голосования: ${code}`;
  const text = [
    `Ваш одноразовый код подтверждения для голосования: ${code}`,
    '',
    'Код действителен 10 минут. Никому не сообщайте этот код.',
    'Если вы не запрашивали код, просто проигнорируйте это письмо.',
  ].join('\n');
  const html = `
    <div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:460px;margin:0 auto;padding:24px;background:#0f172a;color:#f1f5f9;border-radius:14px;">
      <h2 style="margin:0 0 10px;font-size:18px;color:#e2e8f0;">Подтверждение электронной почты</h2>
      <p style="margin:0 0 18px;color:#94a3b8;font-size:14px;line-height:1.5;">
        Введите этот 6-значный код на странице голосования:
      </p>
      <div style="font-family:ui-monospace,Consolas,monospace;font-size:32px;font-weight:700;letter-spacing:0.3em;text-align:center;padding:14px 18px;background:#1e293b;border-radius:10px;color:#a5b4fc;">
        ${code}
      </div>
      <p style="margin:18px 0 0;color:#64748b;font-size:12px;">
        Код действителен 10 минут и может быть использован только один раз.
      </p>
    </div>
  `;

  if (mailTransport) {
    await mailTransport.sendMail({ from: smtpCfg.from, to, subject, text, html });
    return { delivered: true, mode: 'custom_transport' };
  }

  if (smtpCfg.mode === 'dev_log') {
    console.log(`[VoteShield DEV-OTP] Email=${to} Code=${code} (действует 10 мин)`);
    return { delivered: true, mode: 'dev_log' };
  }

  if (!smtpCfg.host) {
    throw Object.assign(
      new Error('SMTP не настроен. Укажите SMTP-сервер в панели администратора или включите локальный режим dev_log.'),
      { code: 'SMTP_NOT_CONFIGURED' }
    );
  }

  const transporter = createSmtpTransporter(smtpCfg);
  await transporter.sendMail({
    from: smtpCfg.from,
    to,
    subject,
    text,
    html,
  });
  return { delivered: true, mode: 'smtp' };
}

export async function sendTestSmtpEmail({ to, settings, smtpDefaults, mailTransport = null }) {
  const smtpCfg = resolveEffectiveSmtpConfig(settings, smtpDefaults);
  const subject = 'VoteShield — тестовое письмо SMTP';
  const text = `SMTP настроен корректно! Сервер: ${smtpCfg.host || smtpCfg.mode}:${smtpCfg.port}, отправитель: ${smtpCfg.from}`;

  if (mailTransport) {
    await mailTransport.sendMail({ from: smtpCfg.from, to, subject, text });
    return { ok: true, mode: 'custom_transport' };
  }

  if (smtpCfg.mode === 'dev_log') {
    console.log(`[VoteShield DEV-SMTP TEST] To=${to} — ${text}`);
    return { ok: true, mode: 'dev_log' };
  }

  if (!smtpCfg.host) {
    throw Object.assign(new Error('Не указан SMTP-хост.'), { code: 'SMTP_NOT_CONFIGURED' });
  }

  const transporter = createSmtpTransporter(smtpCfg);
  await transporter.verify();
  await transporter.sendMail({
    from: smtpCfg.from,
    to,
    subject,
    text,
  });
  return { ok: true, mode: 'smtp' };
}

export async function issueEmailOtp({
  repo,
  rawEmail,
  canonicalEmail,
  ip,
  secretKey,
  settings,
  smtpDefaults,
  mailTransport = null,
}) {
  const now = Date.now();
  const windowSince = now - 10 * 60 * 1000;
  const counts = await repo.countRecentEmailOtps({ canonicalEmail, ip, sinceMs: windowSince });

  if (counts.latestEmailAtMs && now - counts.latestEmailAtMs < OTP_RESEND_COOLDOWN_MS) {
    const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - (now - counts.latestEmailAtMs)) / 1000);
    return {
      ok: false,
      status: 429,
      code: 'cooldown',
      retryAfterSec: waitSec,
      message: `Повторная отправка кода возможна через ${waitSec} сек.`,
    };
  }
  if (counts.byEmail >= OTP_MAX_PER_EMAIL_WINDOW) {
    return {
      ok: false,
      status: 429,
      code: 'email_rate_limit',
      message: 'Слишком много запросов кода для этого адреса. Повторите через 10 минут.',
    };
  }
  if (counts.byIp >= OTP_MAX_PER_IP_WINDOW) {
    return {
      ok: false,
      status: 429,
      code: 'ip_rate_limit',
      message: 'Превышен лимит запросов кодов подтверждения с вашего IP.',
    };
  }

  const otpId = crypto.randomBytes(16).toString('hex');
  const code = generateOtpCode();
  const codeHash = hashOtpCode(otpId, code, secretKey);
  const expiresAtMs = now + OTP_TTL_MS;
  const smtpCfg = resolveEffectiveSmtpConfig(settings, smtpDefaults);
  const devCode = smtpCfg.mode === 'dev_log' ? code : null;

  // Send email BEFORE storing? Store first only if send succeeds, OR send first so failed SMTP doesn't consume cooldown!
  const delivery = await sendOtpEmail({
    to: rawEmail,
    code,
    settings,
    smtpDefaults,
    mailTransport,
  });

  await repo.insertEmailOtp({
    id: otpId,
    canonicalEmail,
    rawEmail,
    codeHash,
    devCode,
    ip,
    createdAtMs: now,
    expiresAtMs,
  });
  repo.pruneEmailOtps?.().catch(() => {});

  return {
    ok: true,
    otpId,
    expiresAt: expiresAtMs,
    cooldownSec: Math.round(OTP_RESEND_COOLDOWN_MS / 1000),
    deliveryMode: delivery.mode,
  };
}

/**
 * Verify & consume 6-digit OTP for a vote submission.
 * Returns:
 * - { status: 'verified', otpId } -> valid and consumed!
 * - { status: 'retryable_wrong_code', remainingAttempts, message } -> human typo, return 400 without consuming!
 * - { status: 'failed', reason, code } -> missing / expired / consumed / email_mismatch / attempts_exceeded -> anti-fraud Layer 6 fail!
 */
export async function verifyAndConsumeEmailOtp({ repo, emailOtp, canonicalEmail, secretKey }) {
  if (
    !emailOtp ||
    typeof emailOtp !== 'object' ||
    typeof emailOtp.otpId !== 'string' ||
    !emailOtp.otpId.trim() ||
    typeof emailOtp.code !== 'string' ||
    !emailOtp.code.trim()
  ) {
    return {
      status: 'failed',
      code: 'missing_otp',
      reason: 'Отсутствует 6-значный код подтверждения почты (обход этапа подтверждения email)',
    };
  }

  const otpId = emailOtp.otpId.trim();
  const cleanCode = emailOtp.code.replace(/\s+/g, '');
  const row = await repo.getEmailOtpById(otpId);

  if (!row) {
    return {
      status: 'failed',
      code: 'otp_not_found',
      reason: 'Указанный идентификатор кода подтверждения не найден на сервере',
    };
  }
  if (row.consumed_at_ms !== null && row.consumed_at_ms !== undefined) {
    return {
      status: 'failed',
      code: 'otp_reused',
      reason: 'Повторное использование уже применённого кода подтверждения email',
    };
  }
  if (Date.now() > Number(row.expires_at_ms)) {
    return {
      status: 'failed',
      code: 'otp_expired',
      reason: 'Срок действия кода подтверждения истёк (10 минут)',
    };
  }
  if (String(row.canonical_email).toLowerCase() !== String(canonicalEmail).toLowerCase()) {
    return {
      status: 'failed',
      code: 'otp_email_mismatch',
      reason: `Код выдан для другого email (${row.canonical_email}), попытка подмены адреса на ${canonicalEmail}`,
    };
  }
  if (Number(row.attempts || 0) >= OTP_MAX_ATTEMPTS) {
    return {
      status: 'failed',
      code: 'otp_attempts_exceeded',
      reason: `Исчерпано максимальное число попыток ввода кода (${OTP_MAX_ATTEMPTS})`,
    };
  }

  const expectedHash = hashOtpCode(otpId, cleanCode, secretKey);
  if (!safeHashEquals(expectedHash, row.code_hash)) {
    const newAttempts = await repo.incrementEmailOtpAttempts(otpId);
    const remaining = Math.max(0, OTP_MAX_ATTEMPTS - newAttempts);
    if (remaining > 0) {
      return {
        status: 'retryable_wrong_code',
        code: 'wrong_otp_code',
        remainingAttempts: remaining,
        message: `Неверный код подтверждения. Осталось попыток: ${remaining}.`,
      };
    }
    return {
      status: 'failed',
      code: 'otp_attempts_exceeded',
      reason: `Неверный код подтверждения; исчерпано ${OTP_MAX_ATTEMPTS} попыток (возможный подбор кода)`,
    };
  }

  const consumed = await repo.consumeEmailOtp(otpId, Date.now());
  if (!consumed) {
    return {
      status: 'failed',
      code: 'otp_reused',
      reason: 'Повторное использование кода подтверждения (гонка запросов)',
    };
  }

  return {
    status: 'verified',
    code: 'ok',
    otpId,
    detail: `Email ${canonicalEmail} подтверждён одноразовым 6-значным кодом`,
  };
}
