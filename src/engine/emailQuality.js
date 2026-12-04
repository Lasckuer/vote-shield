// Email authenticity & random/gibberish/junk/typosquat address detector.

const DUMMY_LOCAL_PARTS = new Set([
  'test',
  'testing',
  'fake',
  'spam',
  'junk',
  'trash',
  'temp',
  'tmp',
  'random',
  'asdf',
  'asdfg',
  'asdfgh',
  'qwer',
  'qwert',
  'qwerty',
  'zxcv',
  'zxcvb',
  'zxcvbn',
  'qwe',
  'asd',
  'zxc',
  'abc',
  'abcd',
  'abcde',
  'abcdef',
  '123',
  '1234',
  '12345',
  '123456',
  '1234567',
  '12345678',
  '123456789',
  '0000',
  '1111',
  'aaaa',
  'bbbb',
  'xxxx',
  'zzzz',
  'none',
  'null',
  'nil',
  'noreply',
  'no-reply',
  'donotreply',
  'nobody',
  'anonymous',
  'anon',
  'dummy',
  'foobar',
  'foo',
  'bar',
  'baz',
  'example',
  'sample',
  'email',
  'mail',
  'bot',
  'user',
  'voter',
  'account',
  'admin123',
  'user123',
  'test123',
  'fake123',
  'qwerty123',
  'asdf123',
  'sdf',
  'dfg',
  'fgh',
  'ghj',
  'hjk',
  'jkl',
]);

const DUMMY_PREFIX_REGEX = /^(?:test|fake|spam|junk|trash|temp|random|dummy|bot|qwerty|asdf|zxcv|qaz|wsx|abc|xyz|anon)[._-]?\d+$/i;

const KEYBOARD_SEQUENCES = [
  'qwertyuiop',
  'poiuytrewq',
  'asdfghjkl',
  'lkjhgfdsa',
  'zxcvbnm',
  'mnbvcxz',
  'qazwsxedcrfvtgbyhnujmikolp',
  '1234567890',
  '0987654321',
  'йцукенгшщзхъ',
  'фывапролджэ',
  'ячсмитьбю',
];

const RESERVED_BOGUS_TLDS = new Set([
  'invalid',
  'localhost',
  'local',
  'internal',
  'lan',
  'home',
  'corp',
  'arpa',
  'test',
  'fake',
  'example',
]);

const TYPOSQUAT_DOMAINS = {
  'gamil.com': 'gmail.com',
  'gmial.com': 'gmail.com',
  'gmal.com': 'gmail.com',
  'gmaill.com': 'gmail.com',
  'gmai.com': 'gmail.com',
  'gnail.com': 'gmail.com',
  'gmail.con': 'gmail.com',
  'gmail.cm': 'gmail.com',
  'gmail.co': 'gmail.com',
  'gmail.om': 'gmail.com',
  'gmail.ru': 'gmail.com',
  'yadnex.ru': 'yandex.ru',
  'yandx.ru': 'yandex.ru',
  'yande.ru': 'yandex.ru',
  'yandeks.ru': 'yandex.ru',
  'yandex.con': 'yandex.ru',
  'mal.ru': 'mail.ru',
  'mial.ru': 'mail.ru',
  'maul.ru': 'mail.ru',
  'mail.con': 'mail.ru',
  'outlok.com': 'outlook.com',
  'outllok.com': 'outlook.com',
  'hotmal.com': 'hotmail.com',
  'hotmial.com': 'hotmail.com',
  'yaho.com': 'yahoo.com',
  'yahooo.com': 'yahoo.com',
  'iclod.com': 'icloud.com',
  'icoud.com': 'icloud.com',
  'protonmial.com': 'protonmail.com',
};

const MAJOR_PROVIDERS_NO_ALL_DIGITS = new Set([
  'gmail.com',
  'yandex.ru',
  'mail.ru',
  'bk.ru',
  'inbox.ru',
  'list.ru',
  'outlook.com',
  'hotmail.com',
  'icloud.com',
  'yahoo.com',
  'proton.me',
  'protonmail.com',
]);

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let ent = 0;
  for (const cnt of counts.values()) {
    const p = cnt / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function hasKeyboardWalk(str) {
  const lower = str.toLowerCase();
  for (const seq of KEYBOARD_SEQUENCES) {
    for (let i = 0; i <= seq.length - 5; i++) {
      const sub = seq.slice(i, i + 5);
      if (lower.includes(sub)) return sub;
    }
  }
  return null;
}

function hasRepeatingChunk(str) {
  if (str.length < 6) return false;
  for (let len = 2; len <= 4; len++) {
    const chunk = str.slice(0, len);
    let repeated = '';
    while (repeated.length < str.length) repeated += chunk;
    if (repeated.slice(0, str.length) === str) {
      return chunk;
    }
  }
  return false;
}

// Check whether an alphabetic-only segment looks like unpronounceable random gibberish
function detectAlphabeticGibberish(alphaStr) {
  if (alphaStr.length < 5) return null;
  // Treat y as vowel to avoid false positives on names like dmitry, klymov, krylov
  const vowels = (alphaStr.match(/[aeiouy]/gi) || []).length;
  const vowelRatio = vowels / alphaStr.length;

  // 5+ consecutive consonants (e.g., xkqzpv, sdfghj, bcdfg, prstvw)
  const consCluster = alphaStr.match(/[bcdfghjklmnpqrstvwxz]{5,}/i);
  if (consCluster) {
    return `непроизносимый набор согласных («${consCluster[0]}»)`;
  }

  // Zero vowels at all in >= 5 letter word (e.g., bcdfg, xzqwk, sdfgh)
  if (vowels === 0 && alphaStr.length >= 5) {
    return `отсутствуют гласные в имени «${alphaStr}»`;
  }

  // Very low vowel ratio in >= 7 letter word (e.g., xkzpqwrmn, dfghjklp)
  if (alphaStr.length >= 7 && vowelRatio < 0.14) {
    return `аномально низкая доля гласных (${Math.round(vowelRatio * 100)}%)`;
  }

  // Very high vowel ratio with no real consonants in >= 6 letter word (e.g., aeiouae)
  if (alphaStr.length >= 6 && vowels === alphaStr.length) {
    return `имя состоит только из гласных («${alphaStr}»)`;
  }

  return null;
}

// Detect interleaved random alphanumeric token like "k9x2m7q4p8w1" (digits scattered throughout, not trailing year/number)
function hasScatteredRandomAlnum(str) {
  if (str.length < 10) return false;
  // Count transitions between letter and digit
  let transitions = 0;
  for (let i = 1; i < str.length; i++) {
    const prevIsDigit = /\d/.test(str[i - 1]);
    const currIsDigit = /\d/.test(str[i]);
    if (prevIsDigit !== currIsDigit) transitions++;
  }
  // Normal emails like "ivan1995" have 1 transition; "k9x2m7q4p8" has 5+ transitions
  return transitions >= 4 && shannonEntropy(str) >= 3.0;
}

export function analyzeEmailQuality(parsed) {
  if (!parsed || !parsed.valid) {
    return { score: 0, status: 'pass', reasons: [], severity: 'none' };
  }

  const rawLocal = (parsed.rawEmail.split('@')[0] || '').toLowerCase();
  const local = parsed.localPart.toLowerCase();
  const domain = parsed.domain.toLowerCase();
  const canonicalDomain = parsed.canonicalDomain.toLowerCase();
  const tld = domain.split('.').pop() || '';

  const reasons = [];
  let score = 0;

  // 1. Reserved / bogus TLD (RFC 2606/6761)
  if (RESERVED_BOGUS_TLDS.has(tld)) {
    score += 45;
    reasons.push(`фиктивная или служебная доменная зона (.${tld})`);
  }

  // 2. Domain typosquatting of popular providers
  if (TYPOSQUAT_DOMAINS[domain]) {
    score += 45;
    reasons.push(`подозрительный домен с опечаткой «${domain}» (вероятно имелся в виду ${TYPOSQUAT_DOMAINS[domain]})`);
  }

  // 3. Explicit dummy / placeholder local parts
  const strippedLocal = local.replace(/[._-]/g, '');
  if (DUMMY_LOCAL_PARTS.has(local) || DUMMY_LOCAL_PARTS.has(strippedLocal) || DUMMY_PREFIX_REGEX.test(local)) {
    score += 45;
    reasons.push(`фиктивное/тестовое имя почтового ящика («${rawLocal}»)`);
  }

  // 4. All-numeric local part on consumer providers (e.g. 123456@gmail.com)
  if (/^\d+$/.test(strippedLocal) && (MAJOR_PROVIDERS_NO_ALL_DIGITS.has(canonicalDomain) || strippedLocal.length >= 3)) {
    score += 45;
    reasons.push(`имя почты состоит только из цифр («${rawLocal}»)`);
  }

  // 5. Gmail official minimum username length is 6 characters
  if (canonicalDomain === 'gmail.com' && local.length < 6) {
    score += 45;
    reasons.push(`недопустимо короткое имя для Gmail (${local.length} симв., минимум Gmail — 6)`);
  }

  // 6. Keyboard walk / mash (qwerty, asdfg, zxcvb, 12345, etc.)
  const walk = hasKeyboardWalk(strippedLocal);
  if (walk) {
    score += 45;
    reasons.push(`случайный набор с клавиатуры («${walk}»)`);
  }

  // 7. Excessive character repetition (aaaa, zzzzz, 11111) or repeating short chunk (asdasd, sdfsdf, qweqwe)
  if (/(.)\1{3,}/.test(strippedLocal)) {
    score += 40;
    reasons.push('повторение одного символа 4+ раз подряд');
  } else {
    const repChunk = hasRepeatingChunk(strippedLocal);
    if (repChunk) {
      score += 45;
      reasons.push(`повторяющийся мусорный шаблон («${repChunk}...»)`);
    }
  }

  // 8. Very low unique character diversity (e.g. aabbaba@gmail.com)
  const uniqueChars = new Set(strippedLocal).size;
  if (strippedLocal.length >= 6 && uniqueChars <= 2) {
    score += 40;
    reasons.push(`слишком мало уникальных символов (${uniqueChars} из ${strippedLocal.length})`);
  }

  // 9. Unpronounceable consonant-cluster / no-vowel gibberish on primary alphabetic tokens
  const tokens = rawLocal.split(/[._+-]+/).filter(Boolean);
  const alphaTokens = tokens.filter((t) => /^[a-z]+$/i.test(t));
  // Check if all alphabetic tokens (or the single main alphabetic token) look like gibberish
  const gibberishHits = [];
  for (const tok of alphaTokens) {
    const hit = detectAlphabeticGibberish(tok);
    if (hit) gibberishHits.push(hit);
  }
  if (gibberishHits.length > 0 && gibberishHits.length === alphaTokens.length) {
    score += 45;
    reasons.push(`признаки случайного набора букв: ${gibberishHits[0]}`);
  } else if (tokens.length === 1 && /^[a-z]+\d+$/.test(tokens[0])) {
    // e.g. "xkqzpv123@gmail.com" -> check alpha prefix
    const alphaPart = tokens[0].replace(/\d+$/, '');
    const hit = detectAlphabeticGibberish(alphaPart);
    if (hit) {
      score += 45;
      reasons.push(`признаки случайного набора букв: ${hit}`);
    }
  }

  // 10. Interleaved random alphanumeric string (e.g. k9x2m7q4p8@gmail.com)
  if (tokens.length === 1 && hasScatteredRandomAlnum(tokens[0])) {
    score += 45;
    reasons.push('случайно сгенерированная строка из букв и цифр (высокая энтропия)');
  }

  // 11. Suspicious high-digit ratio without clear readable name (only when single token, spares "alice.3f8a1b2c")
  const digits = (strippedLocal.match(/\d/g) || []).length;
  if (tokens.length === 1 && strippedLocal.length >= 10 && digits / strippedLocal.length >= 0.65 && score === 0) {
    score += 25;
    reasons.push(`аномально высокая доля цифр в имени почты (${digits} из ${strippedLocal.length})`);
  }

  const cappedScore = Math.min(60, score);
  const status = cappedScore >= 35 ? 'fail' : cappedScore > 0 ? 'warn' : 'pass';

  return {
    score: cappedScore,
    status,
    reasons,
    severity: status,
  };
}
