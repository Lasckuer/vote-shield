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

const DUMMY_WORDS = new Set([
  'test',
  'testing',
  'fake',
  'spam',
  'junk',
  'trash',
  'temp',
  'tmp',
  'random',
  'dummy',
  'bot',
  'qwerty',
  'qwer',
  'asdf',
  'zxcv',
  'qwe',
  'asd',
  'zxc',
  'anon',
  'anonymous',
  'nobody',
  'noreply',
  'donotreply',
  'example',
  'sample',
  'foobar',
  'foo',
  'bar',
  'baz',
]);

const GENERIC_COMBO_WORDS = new Set([
  'user',
  'voter',
  'vote',
  'account',
  'acc',
  'mail',
  'email',
  'person',
  'human',
  'admin',
  'guest',
  'demo',
  'login',
  'name',
  'box',
  'inbox',
  'address',
  'addr',
  'profile',
  'member',
]);

const DUMMY_PREFIX_REGEX = /^(?:test|fake|spam|junk|trash|temp|random|dummy|bot|qwerty|qwer|qwe|asdf|asd|zxcv|zxc|qaz|wsx|abc|xyz|anon)[._-]?\d+$/i;

const KEYBOARD_TRIPLETS = new Set([
  'qwe', 'wer', 'ert', 'rty', 'tyu', 'yui', 'uio', 'iop',
  'asd', 'sdf', 'dfg', 'fgh', 'ghj', 'hjk', 'jkl',
  'zxc', 'xcv', 'cvb', 'vbn', 'bnm',
  'qaz', 'wsx', 'edc', 'rfv', 'tgb', 'yhn', 'ujm',
]);

const KNOWN_REAL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yandex.ru',
  'yandex.com',
  'yandex.by',
  'yandex.kz',
  'yandex.ua',
  'ya.ru',
  'narod.ru',
  'mail.ru',
  'mail.com',
  'bk.ru',
  'inbox.ru',
  'list.ru',
  'internet.ru',
  'outlook.com',
  'hotmail.com',
  'hotmail.ru',
  'live.com',
  'live.ru',
  'msn.com',
  'icloud.com',
  'me.com',
  'mac.com',
  'yahoo.com',
  'proton.me',
  'protonmail.com',
  'rambler.ru',
  'lenta.ru',
  'ro.ru',
  'aol.com',
  'gmx.com',
  'gmx.de',
  'zoho.com',
  'qq.com',
  '163.com',
  '126.com',
]);

const TYPOSQUAT_TARGETS = [
  'gmail.com',
  'yandex.ru',
  'mail.ru',
  'outlook.com',
  'hotmail.com',
  'icloud.com',
  'yahoo.com',
  'protonmail.com',
  'rambler.ru',
];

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

function editDistanceAtMostOne(a, b) {
  if (a === b) return false;
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > 1) return false;
  if (la === lb) {
    let diffs = 0;
    let firstDiff = -1;
    for (let i = 0; i < la; i++) {
      if (a[i] !== b[i]) {
        diffs++;
        if (diffs === 1) firstDiff = i;
        else if (diffs === 2) {
          // Allow single adjacent transposition (e.g. gamil -> gmail)
          if (i === firstDiff + 1 && a[firstDiff] === b[i] && a[i] === b[firstDiff]) continue;
          return false;
        } else {
          return false;
        }
      }
    }
    return diffs === 1 || diffs === 2;
  }
  const [shorter, longer] = la < lb ? [a, b] : [b, a];
  let i = 0;
  let j = 0;
  let skipped = false;
  while (i < shorter.length && j < longer.length) {
    if (shorter[i] === longer[j]) {
      i++;
      j++;
    } else {
      if (skipped) return false;
      skipped = true;
      j++;
    }
  }
  return true;
}

function detectTyposquatDomain(domain) {
  if (TYPOSQUAT_DOMAINS[domain]) return TYPOSQUAT_DOMAINS[domain];
  if (KNOWN_REAL_DOMAINS.has(domain)) return null;
  for (const target of TYPOSQUAT_TARGETS) {
    if (editDistanceAtMostOne(domain, target)) {
      return target;
    }
  }
  return null;
}

function hasKeyboardWalk(str) {
  const lower = str.toLowerCase();
  for (const seq of KEYBOARD_SEQUENCES) {
    for (let i = 0; i <= seq.length - 5; i++) {
      const sub = seq.slice(i, i + 5);
      if (lower.includes(sub)) return sub;
    }
  }
  // Multi-row keyboard mash like "qweasdzxc" / "qwe.asd.zxc" (2+ distinct 3-char keyboard triplets covering >= 65%)
  const alphaOnly = lower.replace(/[^a-z]/g, '');
  if (alphaOnly.length >= 6) {
    const matched = new Set();
    let covered = 0;
    for (let i = 0; i <= alphaOnly.length - 3; ) {
      const tri = alphaOnly.slice(i, i + 3);
      if (KEYBOARD_TRIPLETS.has(tri)) {
        matched.add(tri);
        covered += 3;
        i += 3;
      } else {
        i += 1;
      }
    }
    if (matched.size >= 2 && covered / alphaOnly.length >= 0.65) {
      return [...matched].slice(0, 3).join('+');
    }
  }
  return null;
}

function hasRepeatingChunk(str) {
  const candidate = str.replace(/\d+$/, '').length >= 6 ? str.replace(/\d+$/, '') : str;
  if (candidate.length < 6) return false;
  for (let len = 2; len <= 4; len++) {
    const chunk = candidate.slice(0, len);
    let repeated = '';
    while (repeated.length < candidate.length) repeated += chunk;
    if (repeated.slice(0, candidate.length) === candidate) {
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
  const tokens = rawLocal.split(/[._+-]+/).filter(Boolean);

  const reasons = [];
  let score = 0;

  // 1. Reserved / bogus TLD (RFC 2606/6761)
  if (RESERVED_BOGUS_TLDS.has(tld)) {
    score += 45;
    reasons.push(`фиктивная или служебная доменная зона (.${tld})`);
  }

  // 2. Domain typosquatting of popular providers (dictionary + 1-edit distance)
  const typoTarget = detectTyposquatDomain(domain);
  if (typoTarget) {
    score += 45;
    reasons.push(`подозрительный домен с опечаткой «${domain}» (вероятно имелся в виду ${typoTarget})`);
  }

  // 3. Explicit dummy / placeholder local parts (single token or dummy+generic combo like test_user, fake_account, random_mail)
  const strippedLocal = local.replace(/[._-]/g, '');
  const hasDummyCombo =
    tokens.length >= 2 &&
    tokens.some((t) => DUMMY_WORDS.has(t.replace(/\d+$/, ''))) &&
    tokens.every((t) => {
      const base = t.replace(/\d+$/, '');
      return !base || DUMMY_WORDS.has(base) || GENERIC_COMBO_WORDS.has(base);
    });
  if (
    DUMMY_LOCAL_PARTS.has(local) ||
    DUMMY_LOCAL_PARTS.has(strippedLocal) ||
    DUMMY_PREFIX_REGEX.test(local) ||
    hasDummyCombo
  ) {
    score += 45;
    reasons.push(`фиктивное/тестовое имя почтового ящика («${rawLocal}»)`);
  }

  // 4. All-numeric local part on consumer providers (e.g. 123456@gmail.com; exempt qq.com numeric IDs)
  if (
    /^\d+$/.test(strippedLocal) &&
    canonicalDomain !== 'qq.com' &&
    (MAJOR_PROVIDERS_NO_ALL_DIGITS.has(canonicalDomain) || strippedLocal.length >= 3)
  ) {
    score += 45;
    reasons.push(`имя почты состоит только из цифр («${rawLocal}»)`);
  }

  // 5. Gmail official minimum username length is 6 characters
  if (canonicalDomain === 'gmail.com' && local.length < 6) {
    score += 45;
    reasons.push(`недопустимо короткое имя для Gmail (${local.length} симв., минимум Gmail — 6)`);
  }

  // 6. Keyboard walk / mash (qwerty, asdfg, zxcvb, 12345, qwe.asd.zxc, etc.)
  const walk = hasKeyboardWalk(strippedLocal);
  if (walk) {
    score += 45;
    reasons.push(`случайный набор с клавиатуры («${walk}»)`);
  }

  // 7. Excessive character repetition (aaaa, zzzzz, 11111) or repeating short chunk (asdasd, sdfsdf, asdasd1)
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

  // 9. Unpronounceable consonant-cluster / no-vowel gibberish across tokens, prefixed segments, dotted short chunks, or mixed alnum
  const alphaTokens = tokens.filter((t) => /^[a-z]+$/i.test(t));
  let gibberishHit = null;

  // 9a. Any substantial alphabetic token (>= 6 chars) that is pure gibberish (catches "a.xkqzpvnm@gmail.com")
  for (const tok of alphaTokens) {
    if (tok.length >= 6) {
      const hit = detectAlphabeticGibberish(tok);
      if (hit) {
        gibberishHit = hit;
        break;
      }
    }
  }

  // 9b. All alphabetic tokens look like gibberish (e.g. 5-char single token "xkqzp@yandex.ru")
  if (!gibberishHit && alphaTokens.length > 0) {
    const hits = alphaTokens.map((t) => detectAlphabeticGibberish(t)).filter(Boolean);
    if (hits.length === alphaTokens.length) {
      gibberishHit = hits[0];
    }
  }

  // 9c. Dotted short gibberish chunks like "xk.qz.pv@gmail.com" (tokens all <= 4 chars, combined letters >= 6)
  if (!gibberishHit && tokens.length >= 2 && tokens.every((t) => /^[a-z]{1,4}$/i.test(t))) {
    const joined = tokens.join('');
    if (joined.length >= 6) {
      gibberishHit = detectAlphabeticGibberish(joined);
    }
  }

  // 9d. Alphanumeric token(s) containing unpronounceable letter clusters (e.g. "xkqzpv123" or "dfg123hjkl456")
  if (!gibberishHit) {
    const lettersOnly = strippedLocal.replace(/[^a-z]/g, '');
    if (lettersOnly.length >= 6 && tokens.length === 1 && /\d/.test(tokens[0])) {
      gibberishHit = detectAlphabeticGibberish(lettersOnly);
    }
  }

  if (gibberishHit) {
    score += 45;
    reasons.push(`признаки случайного набора букв: ${gibberishHit}`);
  }

  // 10. Interleaved random alphanumeric string (works across dots too, e.g. k9x2.m7q4.p8w1@gmail.com)
  // Guard: skip if first token is a normal readable name >= 4 letters (e.g. "alice.3f8a1b2c")
  const hasReadableNamePrefix =
    tokens.length >= 2 &&
    /^[a-z]{4,}$/i.test(tokens[0]) &&
    !detectAlphabeticGibberish(tokens[0]) &&
    !DUMMY_WORDS.has(tokens[0]);
  if (!hasReadableNamePrefix && hasScatteredRandomAlnum(strippedLocal)) {
    score += 45;
    reasons.push('случайно сгенерированная строка из букв и цифр (высокая энтропия)');
  }

  // 11. Suspicious high-digit ratio without clear readable name (catches "91827364a@gmail.com" while sparing "alice.3f8a1b2c" and "elena_smirnova92")
  const digits = (strippedLocal.match(/\d/g) || []).length;
  if (!hasReadableNamePrefix && canonicalDomain !== 'qq.com' && score === 0) {
    if (strippedLocal.length >= 8 && digits / strippedLocal.length >= 0.75) {
      score += 40;
      reasons.push(`аномально высокая доля цифр в имени почты (${digits} из ${strippedLocal.length})`);
    } else if (tokens.length === 1 && strippedLocal.length >= 10 && digits / strippedLocal.length >= 0.65) {
      score += 25;
      reasons.push(`аномально высокая доля цифр в имени почты (${digits} из ${strippedLocal.length})`);
    }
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
