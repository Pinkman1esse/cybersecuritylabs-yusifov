/*
 * analyzer.js - ядро аналізатора паролів (ЛР1, Захист інформації)
 *
 * Програма перевіряє, наскільки пароль пов'язаний з особистими даними
 * користувача (ПІБ, дата народження, номер студентського, e-mail),
 * оцінює його складність і формує рекомендації.
 * Усі обчислення виконуються локально в браузері, дані нікуди не надсилаються.
 */

// ---------------------------------------------------------------------------
// 1. Довідкові дані
// ---------------------------------------------------------------------------

// Транслітерація українських літер. Для кожної літери кілька варіантів,
// бо люди пишуть своє ім'я латиницею по-різному (Aikhan / Aykhan / Ayhan).
const TRANSLIT = {
  'а': ['a'], 'б': ['b'], 'в': ['v', 'w'], 'г': ['h', 'g'], 'ґ': ['g'],
  'д': ['d'], 'е': ['e'], 'є': ['ye', 'ie', 'e'], 'ж': ['zh', 'j'], 'з': ['z'],
  'и': ['y', 'i'], 'і': ['i'], 'ї': ['yi', 'i'], 'й': ['i', 'y', 'j'],
  'к': ['k'], 'л': ['l'], 'м': ['m'], 'н': ['n'], 'о': ['o'], 'п': ['p'],
  'р': ['r'], 'с': ['s'], 'т': ['t'], 'у': ['u'], 'ф': ['f'],
  'х': ['kh', 'h', 'x'], 'ц': ['ts', 'c'], 'ч': ['ch'], 'ш': ['sh'],
  'щ': ['shch', 'sch'], 'ь': [''], 'ю': ['yu', 'iu', 'u'], 'я': ['ya', 'ia'],
  'ы': ['y'], 'э': ['e'], 'ё': ['yo'], "'": [''], '’': [''], 'ʼ': ['']
};

// Українська розкладка -> англійська (та сама клавіша). Слово "Айхан",
// набране без перемикання мови, перетворюється на "fq[fy".
const UA_TO_EN_LAYOUT = {
  'й': 'q', 'ц': 'w', 'у': 'e', 'к': 'r', 'е': 't', 'н': 'y', 'г': 'u',
  'ш': 'i', 'щ': 'o', 'з': 'p', 'х': '[', 'ї': ']', 'ф': 'a', 'і': 's',
  'в': 'd', 'а': 'f', 'п': 'g', 'р': 'h', 'о': 'j', 'л': 'k', 'д': 'l',
  'ж': ';', 'є': "'", 'я': 'z', 'ч': 'x', 'с': 'c', 'м': 'v', 'и': 'b',
  'т': 'n', 'ь': 'm', 'б': ',', 'ю': '.', 'ы': 's', 'э': "'"
};

// "Leet"-заміни, якими часто маскують слова (p@ssw0rd). Перед пошуком
// слів пароль "розшифровується" назад у звичайні літери.
const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i', '|': 'l', '+': 't' };

// Невеликий словник: найпоширеніші паролі та слова, з яких їх складають.
const COMMON_PASSWORDS = [
  '123456', '123456789', '12345678', '12345', '1234567', '111111', '123123',
  'qwerty', 'qwerty123', 'password', 'password1', 'iloveyou', '000000',
  'abc123', '1q2w3e4r', '1qaz2wsx', 'qwertyuiop', 'zxcvbnm', 'admin',
  'letmein', 'welcome', 'monkey', 'dragon', 'football', 'baseball',
  'sunshine', 'princess', 'master', 'superman', 'batman', 'shadow',
  'michael', 'parol', 'parol123', 'ukraine', 'kharkiv', 'kharkov', 'kiev'
];
const DICTIONARY = [
  'password', 'pass', 'parol', 'admin', 'login', 'user', 'love', 'qwerty',
  'hello', 'welcome', 'secret', 'dragon', 'monkey', 'master', 'shadow',
  'sunshine', 'princess', 'football', 'soccer', 'hockey', 'killer', 'lover',
  'angel', 'summer', 'winter', 'spring', 'autumn', 'family', 'friend',
  'freedom', 'flower', 'money', 'baby', 'game', 'gamer', 'test', 'student',
  'ukraine', 'kharkiv', 'kiev', 'kyiv', 'lviv', 'odesa', 'mama', 'papa',
  'cat', 'dog', 'kot', 'kotik', 'sonce', 'nebo', 'lyubov', 'pryvit', 'privet',
  'hneu', 'university', 'google', 'apple', 'samsung', 'instagram', 'telegram'
];

// Рядки клавіатури для пошуку "доріжок" на кшталт qwerty або asdf.
const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', 'йцукенгшщзхї', 'фівапролджє', 'ячсмитьбю'];

// Популярні поштові домени не вважаються особистими даними.
const PUBLIC_MAIL_DOMAINS = ['gmail', 'ukr', 'mail', 'yahoo', 'outlook', 'hotmail', 'icloud', 'proton', 'protonmail', 'i'];

// ---------------------------------------------------------------------------
// 2. Допоміжні функції
// ---------------------------------------------------------------------------

/** Усі латинські варіанти слова (не більше `limit`, щоб не було вибуху комбінацій). */
function transliterateVariants(word, limit = 48) {
  let variants = [''];
  for (const ch of word.toLowerCase()) {
    const options = TRANSLIT[ch] || [ch];
    const next = [];
    for (const v of variants) {
      for (const o of options) next.push(v + o);
    }
    variants = [...new Set(next)].slice(0, limit);
  }
  return variants;
}

/** Слово, набране в англійській розкладці замість української. */
function toEnglishLayout(word) {
  return [...word.toLowerCase()].map(ch => UA_TO_EN_LAYOUT[ch] ?? ch).join('');
}

/** Прибирає leet-заміни і роздільники: "A1kh@n_" -> "aikhan". */
function deLeet(password) {
  return [...password.toLowerCase()].map(ch => LEET[ch] ?? ch).join('');
}

/** Залишає тільки літери (латиниця + кирилиця). */
function lettersOnly(s) {
  return s.replace(/[^a-zа-яіїєґё]/gi, '');
}

/** Позначає в масиві покриття символи пароля, які входять у знахідку. */
function markCoverage(coverage, password, fragment, kind) {
  if (!fragment) return false;
  const lower = password.toLowerCase();
  const idx = lower.indexOf(fragment.toLowerCase());
  if (idx < 0) return false;
  for (let i = idx; i < idx + fragment.length; i++) coverage[i] = coverage[i] || kind;
  return true;
}

/** Шукає фрагмент у паролі з урахуванням leet-замін. Повертає [start, end] або null. */
function findWithLeet(password, fragment) {
  const plain = password.toLowerCase();
  let idx = plain.indexOf(fragment);
  if (idx >= 0) return { start: idx, end: idx + fragment.length, leet: false };
  const unleet = deLeet(password);      // довжина зберігається, тому індекси збігаються
  idx = unleet.indexOf(fragment);
  if (idx >= 0) return { start: idx, end: idx + fragment.length, leet: true };
  return null;
}

/** Розбирає дату ДД.ММ.РРРР і повертає набір цифрових фрагментів. */
function dateFragments(dateStr) {
  const m = /^(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{4})$/.exec((dateStr || '').trim());
  if (!m) return null;
  const dd = m[1].padStart(2, '0');
  const mm = m[2].padStart(2, '0');
  const yyyy = m[3];
  const yy = yyyy.slice(2);
  return {
    // сильні збіги - повні комбінації дати, рік
    strong: [dd + mm + yyyy, yyyy + mm + dd, dd + mm + yy, yy + mm + dd, mm + dd + yyyy, dd + mm, mm + dd, yyyy],
    // слабкі - коли окремий блок цифр дорівнює дню, місяцю або двом цифрам року
    weak: [dd, mm, yy, String(+dd), String(+mm)],
    yyyy, dd, mm, yy
  };
}

// ---------------------------------------------------------------------------
// 3. Перевірки
// ---------------------------------------------------------------------------

/** Пошук особистих даних у паролі. */
function checkPersonalData(password, person, coverage) {
  const findings = [];
  const cyrPassword = password.toLowerCase();
  const digitRuns = password.match(/\d+/g) || [];

  // 3.1 ПІБ: кирилиця, транслітерація, leet, англійська розкладка, частини слова
  // складені частини ("Аділ огли") розбиваємо на окремі слова
  const nameParts = [person.lastName, person.firstName, person.patronymic]
    .flatMap(s => (s || '').split(/[\s\-]+/))
    .concat(person.extraWords || [])
    .map(s => s.trim()).filter(s => s.length >= 3);
  const nameVariants = new Set(nameParts.flatMap(p => [p.toLowerCase(), ...transliterateVariants(p)]));

  for (const part of nameParts) {
    const isExtra = (person.extraWords || []).includes(part);
    const label = isExtra ? 'особисте слово' : 'ім\'я / прізвище / по батькові';
    let found = false;

    // a) як є (кирилицею або латиницею, якщо користувач так ввів)
    if (cyrPassword.includes(part.toLowerCase())) {
      markCoverage(coverage, password, part, 'personal');
      findings.push({ group: isExtra ? 'extra' : 'name', severity: 'high', text: `Пароль містить «${part}» (${label})` });
      found = true;
    }

    // b) транслітерація, у тому числі з leet-замінами
    if (!found) {
      for (const v of transliterateVariants(part)) {
        if (v.length < 3) continue;
        const hit = findWithLeet(password, v);
        if (hit) {
          for (let i = hit.start; i < hit.end; i++) coverage[i] = coverage[i] || 'personal';
          findings.push({
            group: isExtra ? 'extra' : 'name', severity: 'high', leet: hit.leet,
            text: `Знайдено «${password.slice(hit.start, hit.end)}» - це «${part}» латиницею${hit.leet ? ' з заміною символів (leet)' : ''}`
          });
          found = true;
          break;
        }
      }
    }

    // c) слово, набране без перемикання розкладки
    if (!found) {
      const layout = toEnglishLayout(part);
      if (layout.length >= 3 && cyrPassword.includes(layout)) {
        markCoverage(coverage, password, layout, 'personal');
        findings.push({ group: isExtra ? 'extra' : 'name', severity: 'high', text: `Знайдено «${layout}» - це «${part}», набране в англійській розкладці` });
        found = true;
      }
    }

    // d) початок слова (перші 4+ літери), наприклад "Yusi" або "Aikh"
    if (!found && part.length >= 5) {
      for (const v of transliterateVariants(part, 12)) {
        const prefix = v.slice(0, 4);
        const hit = findWithLeet(password, prefix);
        if (hit) {
          for (let i = hit.start; i < hit.end; i++) coverage[i] = coverage[i] || 'personal';
          findings.push({ group: isExtra ? 'extra' : 'name', severity: 'medium', text: `Знайдено початок слова «${part}»: «${password.slice(hit.start, hit.end)}»` });
          break;
        }
      }
    }
  }

  // 3.2 Дата народження
  const date = dateFragments(person.birthDate);
  if (date) {
    let strongHit = false;
    for (const frag of date.strong) {
      if (password.includes(frag)) {
        markCoverage(coverage, password, frag, 'date');
        findings.push({ group: 'date', severity: 'high', text: `Пароль містить фрагмент дати народження «${frag}»` });
        strongHit = true;
        break;
      }
    }
    if (!strongHit) {
      const run = digitRuns.find(r => date.weak.includes(r));
      if (run) {
        markCoverage(coverage, password, run, 'date');
        findings.push({ group: 'date', severity: 'medium', text: `Блок цифр «${run}» збігається з днем, місяцем або роком народження` });
      }
    }
  }

  // 3.3 Номер студентського квитка (будь-які 4+ цифри поспіль)
  const idDigits = (person.studentId || '').replace(/\D/g, '');
  if (idDigits.length >= 4) {
    outer:
    for (let len = idDigits.length; len >= 4; len--) {
      for (let i = 0; i + len <= idDigits.length; i++) {
        const frag = idDigits.slice(i, i + len);
        if (password.includes(frag)) {
          markCoverage(coverage, password, frag, 'personal');
          findings.push({ group: 'id', severity: 'high', text: `Пароль містить цифри студентського квитка «${frag}»` });
          break outer;
        }
      }
    }
  }

  // 3.4 E-mail: логін та домен (крім загальних поштових сервісів)
  const email = (person.email || '').toLowerCase().trim();
  if (email.includes('@')) {
    const [local, domain] = email.split('@');
    const tokens = [local, ...local.split(/[._\-+0-9]+/), domain.split('.')[0]]
      .filter(t => t && t.length >= 4 && !PUBLIC_MAIL_DOMAINS.includes(t));
    for (const t of [...new Set(tokens)]) {
      // ім'я з пошти вже перевірене як ПІБ - тоді не дублюємо
      if (nameVariants.has(t)) continue;
      const hit = findWithLeet(password, t);
      if (hit) {
        for (let i = hit.start; i < hit.end; i++) coverage[i] = coverage[i] || 'personal';
        findings.push({ group: 'email', severity: 'high', text: `Пароль містить частину e-mail «${t}»` });
        break;
      }
    }
  }

  return findings;
}

/** Словникові слова і поширені паролі. */
function checkDictionary(password, coverage) {
  const findings = [];
  const unleet = deLeet(password);
  const lettersLower = lettersOnly(unleet);

  if (COMMON_PASSWORDS.includes(password.toLowerCase()) || COMMON_PASSWORDS.includes(unleet)) {
    findings.push({ group: 'common', severity: 'critical', text: 'Пароль є в списку найпоширеніших паролів - його підберуть за секунди' });
    for (let i = 0; i < password.length; i++) coverage[i] = 'dict';
    return findings;
  }
  const words = DICTIONARY.filter(w => w.length >= 4 && (unleet.includes(w) || lettersLower.includes(w)))
    .sort((a, b) => b.length - a.length);
  if (words.length) {
    const w = words[0];
    const hit = findWithLeet(password, w);
    if (hit) for (let i = hit.start; i < hit.end; i++) coverage[i] = coverage[i] || 'dict';
    findings.push({ group: 'dict', severity: 'medium', text: `Містить словникове слово «${w}»` });
  }
  return findings;
}

/** Послідовності (abc, 123, qwerty) і повтори (aaa, abcabc). */
function checkPatterns(password, coverage) {
  const findings = [];
  const lower = password.toLowerCase();

  // послідовності кодів символів: abc, 123, 987
  for (let i = 0; i + 2 < lower.length; i++) {
    const a = lower.charCodeAt(i), b = lower.charCodeAt(i + 1), c = lower.charCodeAt(i + 2);
    if ((b - a === 1 && c - b === 1) || (a - b === 1 && b - c === 1)) {
      if (/[a-z0-9а-я]/.test(lower[i])) {
        markCoverage(coverage, password, lower.slice(i, i + 3), 'pattern');
        findings.push({ group: 'sequence', severity: 'low', text: `Послідовність символів «${password.slice(i, i + 3)}»` });
        break;
      }
    }
  }

  // доріжки по клавіатурі довжиною 4+
  outer:
  for (const row of KEYBOARD_ROWS) {
    for (let len = row.length; len >= 4; len--) {
      for (let i = 0; i + len <= row.length; i++) {
        const frag = row.slice(i, i + len);
        if (lower.includes(frag)) {
          markCoverage(coverage, password, frag, 'pattern');
          findings.push({ group: 'keyboard', severity: 'medium', text: `Клавіатурна послідовність «${frag}»` });
          break outer;
        }
      }
    }
  }

  // один символ 3+ рази поспіль
  const rep = /(.)\1{2,}/.exec(password);
  if (rep) {
    markCoverage(coverage, password, rep[0], 'pattern');
    findings.push({ group: 'repeat', severity: 'low', text: `Повтор символу «${rep[0]}»` });
  }
  // повтор блоку: abcabc, 1212
  const block = /(.{2,})\1/.exec(password);
  if (block && !rep) {
    markCoverage(coverage, password, block[0], 'pattern');
    findings.push({ group: 'repeat', severity: 'low', text: `Повторюваний блок «${block[0]}»` });
  }
  return findings;
}

/** Класи символів і розмір алфавіту для ентропії. */
function charClasses(password) {
  const hasLowerLat = /[a-z]/.test(password);
  const hasUpperLat = /[A-Z]/.test(password);
  const hasLowerCyr = /[а-яіїєґё]/.test(password);
  const hasUpperCyr = /[А-ЯІЇЄҐЁ]/.test(password);
  const classes = {
    lower: hasLowerLat || hasLowerCyr,
    upper: hasUpperLat || hasUpperCyr,
    digit: /\d/.test(password),
    symbol: /[^A-Za-zА-Яа-яІіЇїЄєҐґЁё0-9]/.test(password)
  };
  let pool = 0;
  if (hasLowerLat) pool += 26;
  if (hasUpperLat) pool += 26;
  if (hasLowerCyr) pool += 33;
  if (hasUpperCyr) pool += 33;
  if (classes.digit) pool += 10;
  if (classes.symbol) pool += 33;
  return { classes, count: Object.values(classes).filter(Boolean).length, pool };
}

/** Українська форма множини: 1 рік, 2 роки, 5 років. */
function plural(n, one, few, many) {
  const n10 = n % 10, n100 = n % 100;
  if (n10 === 1 && n100 !== 11) return one;
  if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) return few;
  return many;
}

/** Переводить секунди в зрозумілий текст. */
function humanTime(seconds) {
  if (seconds < 1) return 'менше секунди';
  const units = [
    [31557600, 'рік', 'роки', 'років'], [86400, 'день', 'дні', 'днів'],
    [3600, 'година', 'години', 'годин'], [60, 'хвилина', 'хвилини', 'хвилин'], [1, 'секунда', 'секунди', 'секунд']
  ];
  for (const [size, one, few, many] of units) {
    if (seconds >= size) {
      const v = seconds / size;
      if (size === 31557600 && v >= 1e9) return 'понад мільярд років';
      if (size === 31557600 && v >= 1e6) return `${Math.round(v / 1e6)} млн років`;
      if (size === 31557600 && v >= 1e3) return `${Math.round(v / 1e3)} тис. років`;
      const r = Math.round(v);
      return `${r} ${plural(r, one, few, many)}`;
    }
  }
  return 'менше секунди';
}

// ---------------------------------------------------------------------------
// 4. Головна функція аналізу
// ---------------------------------------------------------------------------

/**
 * Аналізує пароль.
 * @param {string} password - пароль для перевірки
 * @param {object} person   - { lastName, firstName, patronymic, birthDate, studentId, email, extraWords[] }
 * @returns {object} результат: оцінка 1-10, рівень, метрики, знахідки, рекомендації, покриття символів
 */
function analyzePassword(password, person) {
  const coverage = new Array(password.length).fill(null);   // що "закриває" кожен символ
  const personal = checkPersonalData(password, person, coverage);
  const dictionary = checkDictionary(password, coverage);
  const patterns = checkPatterns(password, coverage);
  const { classes, count: classCount, pool } = charClasses(password);
  const len = [...password].length;

  // --- бали за складність ---
  let lengthPts = len >= 16 ? 4 : len >= 12 ? 3 : len >= 8 ? 2 : len >= 6 ? 1 : 0;
  let classPts = classCount;                        // 0..4
  const allFindings = [...personal, ...dictionary, ...patterns];
  let bonus = 0;
  if (allFindings.length === 0) bonus = 2;
  else if (allFindings.every(f => f.severity === 'low')) bonus = 1;

  // --- штрафи ---
  let penalty = 0;
  const personalGroups = new Set(personal.filter(f => f.severity === 'high').map(f => f.group));
  let k = 0;
  for (const g of personalGroups) { penalty += k === 0 ? 3 : 2; k++; }   // перша група -3, кожна наступна -2
  penalty += personal.filter(f => f.severity === 'medium' && !personalGroups.has(f.group)).length * 1;
  penalty += dictionary.filter(f => f.severity === 'medium').length * 2;
  penalty += patterns.filter(f => f.severity === 'medium').length * 1.5;
  penalty += patterns.filter(f => f.severity === 'low').length * 0.5;

  let score = Math.round(lengthPts + classPts + bonus - penalty);
  if (dictionary.some(f => f.severity === 'critical')) score = 1;
  if (len < 6) score = Math.min(score, 2);
  score = Math.max(1, Math.min(10, score));

  // --- ентропія та час підбору ---
  const entropy = len * Math.log2(Math.max(pool, 1));
  // символи, що входять у знахідки, атакувальник вгадує по словнику, а не перебором:
  // для них беремо ~1 біт на символ замість log2(pool)
  const covered = coverage.filter(Boolean).length;
  const effective = Math.max(0, (len - covered) * Math.log2(Math.max(pool, 1)) + covered * 1);
  const guessesPerSecond = 1e10;                     // офлайн-атака на GPU, швидкий хеш
  const crackSeconds = Math.pow(2, effective - 1) / guessesPerSecond;

  // --- рекомендації ---
  const recs = [];
  if (personalGroups.has('name') || personal.some(f => f.group === 'name'))
    recs.push('Приберіть з пароля ім\'я та прізвище в будь-якому написанні: латиниця і заміни на кшталт a→@, i→1 атаку не ускладнюють.');
  if (personal.some(f => f.group === 'date'))
    recs.push('Не використовуйте дату народження, навіть частину (рік, день і місяць): її видно в соцмережах і документах.');
  if (personal.some(f => f.group === 'id'))
    recs.push('Номер студентського або інших документів у паролі - погана ідея: його бачать одногрупники, деканат, сканери документів.');
  if (personal.some(f => f.group === 'email'))
    recs.push('Пароль не повинен містити частину вашого логіна або e-mail - це перше, що перевіряє атакувальник.');
  if (personal.some(f => f.group === 'extra'))
    recs.push('Слова, пов\'язані з вами (нікнейм, кличка тварини, місто), легко знайти у відкритих профілях - краще замініть їх випадковими.');
  if (personal.some(f => f.leet))
    recs.push('Leet-заміни (A1kh@n) не захищають: словники атак містять їх автоматично.');
  if (dictionary.length) recs.push('Уникайте відомих слів і популярних паролів або поєднуйте 4-5 випадкових слів, не пов\'язаних між собою.');
  if (patterns.some(f => f.group === 'sequence' || f.group === 'keyboard')) recs.push('Приберіть послідовності на кшталт 123, abc, qwerty.');
  if (patterns.some(f => f.group === 'repeat')) recs.push('Приберіть повтори символів і блоків.');
  if (len < 12) recs.push(`Збільште довжину: зараз ${len} симв., рекомендовано щонайменше 12, краще 16+.`);
  const missing = [];
  if (!classes.upper) missing.push('великі літери');
  if (!classes.lower) missing.push('малі літери');
  if (!classes.digit) missing.push('цифри');
  if (!classes.symbol) missing.push('спецсимволи');
  if (missing.length && len < 20) recs.push(`Додайте: ${missing.join(', ')}.`);
  if (score >= 8 && recs.length === 0) recs.push('Пароль надійний. Використовуйте його лише на одному сервісі та зберігайте в менеджері паролів.');
  recs.push('Увімкніть двофакторну автентифікацію (2FA) там, де це можливо.');

  const level =
    score <= 2 ? { name: 'Дуже слабкий', color: '#E63B2E' } :
    score <= 4 ? { name: 'Слабкий', color: '#F28C28' } :
    score <= 6 ? { name: 'Середній', color: '#D9A400' } :
    score <= 8 ? { name: 'Надійний', color: '#2F9E44' } :
                 { name: 'Дуже надійний', color: '#1B7A36' };

  return {
    score, level, length: len, classes, classCount, pool,
    entropy: Math.round(entropy), effectiveEntropy: Math.round(effective),
    crackTime: humanTime(crackSeconds),
    findings: allFindings, recommendations: recs, coverage,
    points: { lengthPts, classPts, bonus, penalty }
  };
}

/** Генератор випадкового пароля (криптографічно стійкий ГПВЧ браузера). */
function generatePassword(length = 16) {
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*-_=+?'];
  const all = sets.join('');
  const rnd = n => { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % n; };
  // по одному символу з кожного набору, решта - з усього алфавіту
  const chars = sets.map(s => s[rnd(s.length)]);
  while (chars.length < length) chars.push(all[rnd(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) { const j = rnd(i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return chars.join('');
}

/** Генератор парольної фрази з випадкових слів. */
const PASSPHRASE_WORDS = ['kavun', 'tramvai', 'dzerkalo', 'hora', 'lystok', 'parasol', 'vulkan', 'sova', 'kompas',
  'mayak', 'olivets', 'vyshnia', 'raketa', 'kryha', 'barvinok', 'shalasch',
  'pirat', 'lymon', 'kosmos', 'veselka', 'tuman', 'zirka', 'kaktus', 'bubon', 'hlobus', 'shyfr', 'kava', 'piano', 'robot', 'mlyn'];
function generatePassphrase(words = 4) {
  const rnd = n => { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % n; };
  const parts = [];
  for (let i = 0; i < words; i++) {
    const w = PASSPHRASE_WORDS[rnd(PASSPHRASE_WORDS.length)];
    parts.push(w[0].toUpperCase() + w.slice(1));
  }
  return parts.join('-') + '-' + (10 + rnd(90));
}

/**
 * Перевірка пароля у базі витоків Have I Been Pwned (k-анонімність):
 * на сервер іде лише перші 5 символів SHA-1, сам пароль не передається.
 */
async function checkPwned(password) {
  const data = new TextEncoder().encode(password);
  const hashBuf = await crypto.subtle.digest('SHA-1', data);
  const hash = [...new Uint8Array(hashBuf)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  const text = await resp.text();
  const line = text.split('\n').find(l => l.startsWith(suffix));
  return line ? parseInt(line.split(':')[1], 10) : 0;
}

// Експорт для Node.js (тести), у браузері функції доступні глобально
if (typeof module !== 'undefined') {
  module.exports = { analyzePassword, transliterateVariants, toEnglishLayout, deLeet, dateFragments, generatePassword };
}
