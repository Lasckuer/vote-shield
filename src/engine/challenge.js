import crypto from 'node:crypto';

export function signNonce(nonce, secretKey) {
  return crypto.createHmac('sha256', secretKey).update(String(nonce)).digest('hex').slice(0, 32);
}

let lastPruneAt = 0;
const PRUNE_INTERVAL_MS = 60 * 1000;

export async function issueChallenge(repo, { ip, difficulty = 3, secretKey, ttlMs = 5 * 60 * 1000 }) {
  const nonce = crypto.randomBytes(16).toString('hex');
  const createdAt = Date.now();
  const expiresAt = createdAt + ttlMs;
  const shouldPrune = createdAt - lastPruneAt >= PRUNE_INTERVAL_MS;
  if (shouldPrune) {
    lastPruneAt = createdAt;
    await Promise.all([
      repo.insertChallenge({ nonce, ip, difficulty, createdAt, expiresAt }),
      repo.pruneChallenges().catch(() => {}),
    ]);
  } else {
    await repo.insertChallenge({ nonce, ip, difficulty, createdAt, expiresAt });
  }
  return {
    nonce,
    sig: signNonce(nonce, secretKey),
    difficulty,
    issuedAt: createdAt,
    expiresAt,
  };
}

export function verifyPowHash(nonce, solution, difficulty) {
  if (!nonce || solution === undefined || solution === null) return false;
  if (difficulty <= 0) return true;
  const hash = crypto.createHash('sha256').update(`${nonce}:${String(solution)}`).digest('hex');
  return hash.startsWith('0'.repeat(difficulty));
}

export async function verifyChallenge(repo, { challenge, ip, secretKey }) {
  if (
    !challenge ||
    typeof challenge !== 'object' ||
    typeof challenge.nonce !== 'string' ||
    !challenge.nonce ||
    typeof challenge.sig !== 'string' ||
    !challenge.sig
  ) {
    return {
      ok: false,
      code: 'missing_challenge',
      detail: 'Отсутствует или некорректен одноразовый серверный PoW-челлендж (вероятна прямая HTTP-отправка мимо страницы)',
      ipMismatch: false,
    };
  }

  const expectedSig = signNonce(challenge.nonce, secretKey);
  const sigBuf = Buffer.from(String(challenge.sig));
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return {
      ok: false,
      code: 'invalid_signature',
      detail: 'Подпись PoW-челленджа недействительна',
      ipMismatch: false,
    };
  }

  const consumed = await repo.consumeChallenge(challenge.nonce);
  if (consumed.status !== 'ok') {
    const messages = {
      missing: 'Челлендж не найден на сервере',
      reused: 'Повторное использование (replay) одноразового челленджа',
      expired: 'Срок действия челленджа истёк',
    };
    return {
      ok: false,
      code: consumed.status,
      detail: messages[consumed.status] || 'Челлендж отклонён',
      ipMismatch: false,
    };
  }

  const difficulty = Number(consumed.row.difficulty || 0);
  if (!verifyPowHash(challenge.nonce, challenge.solution, difficulty)) {
    return {
      ok: false,
      code: 'invalid_pow',
      detail: `Неверное решение Proof-of-Work (требуется сложность ${difficulty})`,
      ipMismatch: consumed.row.ip !== ip,
    };
  }

  const solveTimeMs = Date.now() - consumed.row.created_at;
  return {
    ok: true,
    code: 'ok',
    detail: `PoW-челлендж подтверждён (сложность ${difficulty}, время ${solveTimeMs} мс)`,
    ipMismatch: consumed.row.ip !== ip,
    solveTimeMs,
  };
}

export function solvePowSync(nonce, difficulty = 3) {
  const prefix = '0'.repeat(difficulty);
  for (let i = 0; i < 5_000_000; i++) {
    const hash = crypto.createHash('sha256').update(`${nonce}:${i}`).digest('hex');
    if (hash.startsWith(prefix)) {
      return String(i);
    }
  }
  throw new Error('Failed to solve PoW within iteration limit');
}
