import { collectFingerprint } from './fingerprint-collector.js';
import { collectStorageSignals } from './storage-collector.js';
import { collectGeoEnvSignals } from './geo-env-collector.js';
import { createBehaviorTracker } from './behavior-collector.js';

const form = document.getElementById('vote-form');
const emailInput = document.getElementById('email');
const honeypotInput = document.getElementById('website');
const voteBtn = document.getElementById('vote-btn');
const voteBtnLabel = document.getElementById('vote-btn-label');
const feedbackEl = document.getElementById('form-feedback');
const successPanel = document.getElementById('success-panel');
const resultTitle = document.getElementById('result-title');
const resultDesc = document.getElementById('result-desc');
const otpStepEl = document.getElementById('otp-step');
const otpCodeInput = document.getElementById('otp-code');
const otpTargetEmailEl = document.getElementById('otp-target-email');
const resendOtpBtn = document.getElementById('resend-otp-btn');
const changeEmailBtn = document.getElementById('change-email-btn');

let requireEmailOtp = false;
let activeOtpId = null;
let activeOtpEmail = '';
let resendCountdownTimer = null;

// --- Accessible :user-invalid + ARIA sync (modern-web-guidance: validate-input-after-interaction) ---
const linkError = (el, shown) => {
  const errorId = el.dataset.error;
  if (!errorId) return;
  const ids = (el.getAttribute('aria-describedby') || '').split(/\s+/).filter((id) => id && id !== errorId);
  if (shown) ids.push(errorId);
  if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
  else el.removeAttribute('aria-describedby');
};

const announcer = document.createElement('div');
announcer.setAttribute('aria-live', 'polite');
announcer.classList.add('visually-hidden');
document.body.append(announcer);
let announceTimer;

const spokenText = (node) => {
  const copy = node.cloneNode(true);
  copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
  copy.querySelectorAll('[role="img"][aria-label]').forEach((n) => n.replaceWith(`${n.getAttribute('aria-label')}: `));
  return copy.textContent.replace(/\s+/g, ' ').trim();
};

const syncEmailAria = (announce = false) => {
  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const invalid = supportsUserInvalid
    ? emailInput.matches(':user-invalid')
    : emailInput.classList.contains('user-invalid-fallback');
  if (invalid) {
    emailInput.setAttribute('aria-invalid', 'true');
    linkError(emailInput, true);
    if (announce) {
      const errEl = document.getElementById(emailInput.dataset.error);
      if (errEl) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
        announceTimer = setTimeout(() => {
          announcer.textContent = spokenText(errEl);
        }, 450);
      }
    }
  } else {
    emailInput.setAttribute('aria-invalid', 'false');
    linkError(emailInput, false);
    clearTimeout(announceTimer);
    announcer.textContent = '';
  }
};

emailInput.setAttribute('aria-invalid', 'false');

let hasInteracted = false;
let hasBlurred = false;
const supportsUserInvalid = CSS.supports('selector(:user-invalid)');

emailInput.addEventListener('input', () => {
  hasInteracted = true;
  if (!supportsUserInvalid && hasBlurred) {
    const valid = emailInput.validity.valid;
    emailInput.classList.toggle('user-invalid-fallback', !valid);
    emailInput.classList.toggle('user-valid-fallback', valid);
  }
  syncEmailAria(false);
});

emailInput.addEventListener('blur', () => {
  hasBlurred = true;
  if (!supportsUserInvalid && hasInteracted) {
    const valid = emailInput.validity.valid;
    emailInput.classList.toggle('user-invalid-fallback', !valid);
    emailInput.classList.toggle('user-valid-fallback', valid);
  }
  syncEmailAria(true);
});

emailInput.addEventListener('invalid', () => {
  if (!supportsUserInvalid) {
    emailInput.classList.add('user-invalid-fallback');
    emailInput.classList.remove('user-valid-fallback');
  }
  syncEmailAria(false);
});

// --- Passive telemetry setup ---
const behaviorTracker = createBehaviorTracker({
  formEl: form,
  emailInputEl: emailInput,
  otpInputEl: otpCodeInput,
  submitBtnEl: voteBtn,
});

let cachedChallenge = null;
let cachedPow = null; // { nonce, promise }
let cachedFingerprintPromise = null;
let cachedStoragePromise = null;
let cachedGeoPromise = null;

async function fetchChallenge() {
  const res = await fetch('/api/challenge', { credentials: 'same-origin', cache: 'no-store' });
  if (!res.ok) throw new Error('Не удалось получить защитный токен');
  cachedChallenge = await res.json();
  requireEmailOtp = Boolean(cachedChallenge.requireEmailOtp);
  syncSubmitButtonLabel();
  // Pre-solve PoW in the background while the user fills the email field
  cachedPow = {
    nonce: cachedChallenge.nonce,
    promise: solvePow(cachedChallenge.nonce, cachedChallenge.difficulty),
  };
  return cachedChallenge;
}

function syncSubmitButtonLabel() {
  if (!voteBtnLabel) return;
  if (!requireEmailOtp) {
    voteBtnLabel.textContent = 'Голосовать';
  } else if (activeOtpId) {
    voteBtnLabel.textContent = 'Подтвердить код и проголосовать';
  } else {
    voteBtnLabel.textContent = 'Получить код на почту';
  }
}

function startResendCooldown(seconds = 30) {
  clearInterval(resendCountdownTimer);
  let left = Math.max(1, Number(seconds) || 30);
  if (!resendOtpBtn) return;
  resendOtpBtn.disabled = true;
  resendOtpBtn.textContent = `Повторно через ${left} с`;
  resendCountdownTimer = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      clearInterval(resendCountdownTimer);
      resendCountdownTimer = null;
      resendOtpBtn.disabled = false;
      resendOtpBtn.textContent = 'Отправить код повторно';
    } else {
      resendOtpBtn.textContent = `Повторно через ${left} с`;
    }
  }, 1000);
}

function resetOtpStep() {
  activeOtpId = null;
  activeOtpEmail = '';
  clearInterval(resendCountdownTimer);
  resendCountdownTimer = null;
  if (otpStepEl) otpStepEl.hidden = true;
  if (otpCodeInput) {
    otpCodeInput.value = '';
    otpCodeInput.required = false;
    otpCodeInput.classList.remove('user-invalid-fallback');
    otpCodeInput.setAttribute('aria-invalid', 'false');
    linkError(otpCodeInput, false);
  }
  emailInput.readOnly = false;
  syncSubmitButtonLabel();
}

function enterOtpStep(otpId, email, cooldownSec) {
  activeOtpId = otpId;
  activeOtpEmail = email;
  if (otpTargetEmailEl) otpTargetEmailEl.textContent = email;
  if (otpStepEl) otpStepEl.hidden = false;
  if (otpCodeInput) {
    otpCodeInput.value = '';
    otpCodeInput.required = true;
    otpCodeInput.focus();
  }
  emailInput.readOnly = true;
  syncSubmitButtonLabel();
  startResendCooldown(cooldownSec || 30);
}

function showFeedbackInfo(msg) {
  feedbackEl.textContent = msg;
  feedbackEl.className = 'feedback info';
  feedbackEl.hidden = false;
}

function syncOtpAria() {
  if (!otpCodeInput) return;
  const invalid = supportsUserInvalid
    ? otpCodeInput.matches(':user-invalid') || otpCodeInput.classList.contains('user-invalid-fallback')
    : otpCodeInput.classList.contains('user-invalid-fallback');
  otpCodeInput.setAttribute('aria-invalid', invalid ? 'true' : 'false');
  linkError(otpCodeInput, invalid);
}

if (otpCodeInput) {
  otpCodeInput.setAttribute('aria-invalid', 'false');
  otpCodeInput.addEventListener('input', () => {
    const cleaned = otpCodeInput.value.replace(/\D+/g, '').slice(0, 6);
    if (otpCodeInput.value !== cleaned) otpCodeInput.value = cleaned;
    if (otpCodeInput.validity.valid) {
      otpCodeInput.classList.remove('user-invalid-fallback');
    }
    syncOtpAria();
  });
  otpCodeInput.addEventListener('blur', () => {
    if (otpCodeInput.required && !otpCodeInput.validity.valid) {
      otpCodeInput.classList.add('user-invalid-fallback');
    }
    syncOtpAria();
  });
}

if (changeEmailBtn) {
  changeEmailBtn.addEventListener('click', () => {
    feedbackEl.hidden = true;
    resetOtpStep();
    emailInput.focus();
  });
}

async function requestEmailOtpCode(email) {
  const res = await fetch('/api/email-otp/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ email }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw Object.assign(new Error(data.message || 'Не удалось отправить код подтверждения.'), { data });
  }
  return data;
}

if (resendOtpBtn) {
  resendOtpBtn.addEventListener('click', async () => {
    const email = (activeOtpEmail || emailInput.value).trim();
    if (!email) return;
    resendOtpBtn.disabled = true;
    feedbackEl.hidden = true;
    try {
      const data = await requestEmailOtpCode(email);
      activeOtpId = data.otpId;
      showFeedbackInfo('Новый 6-значный код отправлен на вашу почту.');
      startResendCooldown(data.cooldownSec || 30);
      otpCodeInput?.focus();
    } catch (err) {
      showFeedbackError(err.message || 'Не удалось повторно отправить код.');
      if (err.data?.retryAfterSec) startResendCooldown(err.data.retryAfterSec);
      else resendOtpBtn.disabled = false;
    }
  });
}

function sha256Fallback(ascii) {
  const rightRotate = (v, a) => (v >>> a) | (v << (32 - a));
  const maxWord = 2 ** 32;
  const words = [];
  const bytes = new TextEncoder().encode(ascii);
  const bitLen = bytes.length * 8;
  for (let i = 0; i < bytes.length; i++) words[i >> 2] |= bytes[i] << ((3 - (i % 4)) * 8);
  words[bytes.length >> 2] |= 0x80 << ((3 - (bytes.length % 4)) * 8);
  words[(((bytes.length + 8) >> 6) << 4) + 15] = bitLen;
  const hash = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const w = new Array(64);
  for (let j = 0; j < words.length; j += 16) {
    let [a, b, c, d, e, f, g, h] = hash;
    for (let i = 0; i < 64; i++) {
      if (i < 16) w[i] = words[j + i] | 0;
      else {
        const s0 = rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      const t1 = (h + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i]) | 0;
      const t2 = ((rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    const vals = [a, b, c, d, e, f, g, h];
    for (let i = 0; i < 8; i++) hash[i] = (hash[i] + vals[i]) % maxWord;
  }
  return hash.map((v) => (v >>> 0).toString(16).padStart(8, '0')).join('');
}

async function sha256Hex(str) {
  if (globalThis.crypto?.subtle) {
    const bytes = new TextEncoder().encode(str);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return sha256Fallback(str);
}

async function solvePow(nonce, difficulty) {
  if (!difficulty || difficulty <= 0) return '0';
  const prefix = '0'.repeat(difficulty);
  for (let i = 0; i < 2_000_000; i++) {
    const hash = await sha256Hex(`${nonce}:${i}`);
    if (hash.startsWith(prefix)) return String(i);
    if (i > 0 && i % 250 === 0) {
      await new Promise((r) => setTimeout(r, 0));
    }
  }
  return '0';
}

// Kick off passive collectors + server challenge on page load
function bootstrapTelemetry() {
  fetchChallenge().catch(() => {});
  cachedFingerprintPromise = collectFingerprint();
  cachedStoragePromise = collectStorageSignals();
  cachedGeoPromise = collectGeoEnvSignals();
}

bootstrapTelemetry();

function showFeedbackError(msg) {
  feedbackEl.textContent = msg;
  feedbackEl.className = 'feedback error';
  feedbackEl.hidden = false;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  behaviorTracker.recordSubmitEvent(event);

  // Trigger native validation & :user-invalid styling
  if (!form.checkValidity()) {
    if (!emailInput.validity.valid) {
      if (!supportsUserInvalid) emailInput.classList.add('user-invalid-fallback');
      syncEmailAria(false);
      emailInput.focus();
    } else if (otpCodeInput && !otpStepEl?.hidden && !otpCodeInput.validity.valid) {
      otpCodeInput.classList.add('user-invalid-fallback');
      syncOtpAria();
      otpCodeInput.focus();
    }
    return;
  }

  feedbackEl.hidden = true;
  voteBtn.disabled = true;
  voteBtn.classList.add('loading');

  try {
    // Ensure fresh challenge (and up-to-date requireEmailOtp flag)
    let ch = cachedChallenge;
    let powPromise = cachedPow && ch && cachedPow.nonce === ch.nonce ? cachedPow.promise : null;
    if (!ch || Date.now() >= ch.expiresAt - 5000) {
      ch = await fetchChallenge();
      powPromise = cachedPow?.nonce === ch.nonce ? cachedPow.promise : null;
    }

    const emailVal = emailInput.value.trim();

    // Step 1 when 6-digit email OTP is required: send verification code first
    if (requireEmailOtp && !activeOtpId) {
      const otpResp = await requestEmailOtpCode(emailVal);
      enterOtpStep(otpResp.otpId, emailVal, otpResp.cooldownSec);
      showFeedbackInfo(otpResp.message || '6-значный код отправлен на вашу почту.');
      return;
    }

    cachedChallenge = null;
    cachedPow = null;

    const [solution, fingerprint, storage, geoEnv] = await Promise.all([
      powPromise || solvePow(ch.nonce, ch.difficulty),
      cachedFingerprintPromise || collectFingerprint(),
      cachedStoragePromise || collectStorageSignals(),
      cachedGeoPromise || collectGeoEnvSignals(),
    ]);

    const behavior = behaviorTracker.snapshot();

    const payload = {
      email: emailVal,
      website: honeypotInput.value,
      challenge: {
        nonce: ch.nonce,
        sig: ch.sig,
        solution,
      },
      fingerprint,
      storage,
      geoEnv,
      behavior,
    };

    if (requireEmailOtp && activeOtpId) {
      payload.emailOtp = {
        otpId: activeOtpId,
        code: (otpCodeInput?.value || '').trim(),
      };
    }

    const res = await fetch('/api/vote', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(payload),
    });

    const data = await res.json().catch(() => ({}));

    if (res.ok && data.accepted) {
      form.hidden = true;
      resultTitle.textContent = data.message || 'Ваш голос принят';
      if (resultDesc) {
        resultDesc.textContent = data.pendingReview
          ? 'Голос отправлен на дополнительную проверку администратором и будет учтён после подтверждения.'
          : 'Спасибо за участие в голосовании.';
      }
      successPanel.hidden = false;
    } else if (data.code === 'wrong_otp_code') {
      // Allow user to retry entering the 6-digit code with a fresh challenge
      showFeedbackError(data.message || 'Неверный код подтверждения.');
      otpCodeInput?.focus();
      otpCodeInput?.select();
      fetchChallenge().catch(() => {});
    } else {
      showFeedbackError(data.message || 'Не удалось принять голос. Попробуйте позже.');
      if (requireEmailOtp) resetOtpStep();
      // Pre-fetch a new challenge in case user retries
      fetchChallenge().catch(() => {});
    }
  } catch (err) {
    showFeedbackError(err?.message || 'Ошибка соединения с сервером. Попробуйте ещё раз.');
    fetchChallenge().catch(() => {});
  } finally {
    voteBtn.disabled = false;
    voteBtn.classList.remove('loading');
  }
});
