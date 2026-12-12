/*
 * ciphers.js - класичні шифри та криптоаналіз (ЛР2, Захист інформації)
 *
 * Шифри: Цезар, Віженер, афінний.
 * Кожен шифр працює і з українською (33 літери), і з англійською (26 літер) абеткою:
 * абетка обирається для кожної літери окремо, регістр зберігається,
 * пробіли, цифри та розділові знаки не змінюються.
 */

const ALPHABETS = {
  ua: 'абвгґдеєжзиіїйклмнопрстуфхцчшщьюя',
  en: 'abcdefghijklmnopqrstuvwxyz'
};

// Частоти літер, %. Українські пораховані мною на навчальному тексті
// обсягом ~20 тис. літер, англійські - загальновідомі.
const FREQ = {
  ua: { 'а': 8.24, 'б': 1.52, 'в': 4.79, 'г': 1.31, 'ґ': 0.01, 'д': 2.78, 'е': 4.82, 'є': 0.28, 'ж': 0.42, 'з': 2.93,
        'и': 7.08, 'і': 5.57, 'ї': 0.55, 'й': 0.93, 'к': 3.08, 'л': 3.09, 'м': 2.92, 'н': 8.41, 'о': 8.94, 'п': 3.12,
        'р': 5.92, 'с': 3.96, 'т': 6.64, 'у': 2.96, 'ф': 0.95, 'х': 1.45, 'ц': 1.25, 'ч': 0.96, 'ш': 0.66, 'щ': 0.33,
        'ь': 1.09, 'ю': 0.61, 'я': 2.45 },
  en: { a: 8.2, b: 1.5, c: 2.8, d: 4.3, e: 12.7, f: 2.2, g: 2.0, h: 6.1, i: 7.0, j: 0.15, k: 0.8, l: 4.0, m: 2.4,
        n: 6.7, o: 7.5, p: 1.9, q: 0.1, r: 6.0, s: 6.3, t: 9.1, u: 2.8, v: 1.0, w: 2.4, x: 0.15, y: 2.0, z: 0.07 }
};

// ---------------------------------------------------------------------------
// Допоміжні функції
// ---------------------------------------------------------------------------

const mod = (n, m) => ((n % m) + m) % m;
const gcd = (a, b) => (b === 0 ? Math.abs(a) : gcd(b, a % b));

/** Обернене за модулем: a * x ≡ 1 (mod m). Розширений алгоритм Евкліда. */
function modInverse(a, m) {
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1, 0];
  while (r !== 0) {
    const q = Math.floor(oldR / r);
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1) return null;           // оберненого немає, якщо НСД(a, m) ≠ 1
  return mod(oldS, m);
}

/** Визначає абетку для символу: { name, alphabet, index, upper } або null. */
function locate(ch) {
  const lower = ch.toLowerCase();
  for (const [name, alphabet] of Object.entries(ALPHABETS)) {
    const index = alphabet.indexOf(lower);
    if (index >= 0) return { name, alphabet, index, upper: ch !== lower };
  }
  return null;
}

/** Застосовує функцію f(index, m, name, letterNo) до кожної літери тексту. */
function mapLetters(text, f) {
  let letterNo = 0;
  return [...text].map(ch => {
    const loc = locate(ch);
    if (!loc) return ch;                 // не літера - без змін
    const m = loc.alphabet.length;
    const out = loc.alphabet[mod(f(loc.index, m, loc.name, letterNo++), m)];
    return loc.upper ? out.toUpperCase() : out;
  }).join('');
}

// ---------------------------------------------------------------------------
// Шифр Цезаря: y = (x + k) mod m
// ---------------------------------------------------------------------------

function caesarEncrypt(text, shift) {
  return mapLetters(text, (x) => x + shift);
}
function caesarDecrypt(text, shift) {
  return mapLetters(text, (x) => x - shift);
}

// ---------------------------------------------------------------------------
// Шифр Віженера: y_i = (x_i + k_(i mod L)) mod m
// Ключ - слово; кожна його літера дає зсув (номер у своїй абетці).
// Ключ "крокує" тільки по літерах тексту, пробіли його не зсувають.
// ---------------------------------------------------------------------------

function keyShifts(key) {
  return [...key].map(locate).filter(Boolean).map(l => l.index);
}
function vigenereEncrypt(text, key) {
  const k = keyShifts(key);
  if (!k.length) return text;
  return mapLetters(text, (x, m, name, i) => x + k[i % k.length]);
}
function vigenereDecrypt(text, key) {
  const k = keyShifts(key);
  if (!k.length) return text;
  return mapLetters(text, (x, m, name, i) => x - k[i % k.length]);
}

// ---------------------------------------------------------------------------
// Афінний шифр: y = (a·x + b) mod m,  x = a⁻¹·(y − b) mod m
// a має бути взаємно простим з m (26 і 33), інакше розшифрувати неможливо.
// ---------------------------------------------------------------------------

function affineEncrypt(text, a, b) {
  return mapLetters(text, (x) => a * x + b);
}
function affineDecrypt(text, a, b) {
  return mapLetters(text, (y, m) => {
    const inv = modInverse(a, m);
    if (inv === null) throw new Error(`a = ${a} не взаємно просте з ${m}`);
    return inv * (y - b);
  });
}

// ---------------------------------------------------------------------------
// Ключі з особистих даних
// ---------------------------------------------------------------------------

/**
 * person = { lastName, firstName, birthDate: 'ДД.ММ.РРРР' }
 * Цезар:   зсув = сума цифр дати народження (17.10.2005 -> 1+7+1+0+2+0+0+5 = 16)
 * Віженер: ключ = прізвище
 * Афінний: a = день народження (якщо не взаємно просте з 26 і 33 - наступне підхоже), b = місяць
 */
function keysFromPerson(person) {
  const digits = (person.birthDate || '').replace(/\D/g, '');
  const [dd, mm] = (person.birthDate || '').split(/[.\-/]/).map(Number);
  let a = dd || 1;
  while (gcd(a, 26) !== 1 || gcd(a, 33) !== 1) a++;
  return {
    caesarShift: [...digits].reduce((s, d) => s + Number(d), 0) || 3,
    vigenereKey: (person.lastName || 'ключ').trim(),
    affineA: a,
    affineB: mm || 1
  };
}

// ---------------------------------------------------------------------------
// Аналіз
// ---------------------------------------------------------------------------

/** Основна абетка тексту - та, літер якої більше. */
function mainAlphabet(text) {
  let ua = 0, en = 0;
  for (const ch of text) { const l = locate(ch); if (l) l.name === 'ua' ? ua++ : en++; }
  return ua >= en ? 'ua' : 'en';
}

/** Частоти літер у відсотках для обраної абетки. */
function frequencies(text, name = mainAlphabet(text)) {
  const alphabet = ALPHABETS[name];
  const counts = Object.fromEntries([...alphabet].map(c => [c, 0]));
  let total = 0;
  for (const ch of text.toLowerCase()) if (ch in counts) { counts[ch]++; total++; }
  const pct = {};
  for (const c of alphabet) pct[c] = total ? (100 * counts[c]) / total : 0;
  return { counts, pct, total, name };
}

/**
 * Індекс збігу (IC): імовірність, що дві випадкові літери тексту однакові.
 * Для звичайного тексту ~0.055-0.065, для "рівномірного" шуму 1/m (0.030 для 33 літер).
 */
function indexOfCoincidence(text, name = mainAlphabet(text)) {
  const { counts, total } = frequencies(text, name);
  if (total < 2) return 0;
  let sum = 0;
  for (const c in counts) sum += counts[c] * (counts[c] - 1);
  return sum / (total * (total - 1));
}

/** Хі-квадрат: наскільки частоти тексту схожі на мову. Менше - схожіше. */
function chiSquared(text, name = mainAlphabet(text)) {
  const { counts, total } = frequencies(text, name);
  if (!total) return Infinity;
  let chi = 0;
  for (const c of ALPHABETS[name]) {
    const expected = (FREQ[name][c] / 100) * total;
    chi += (counts[c] - expected) ** 2 / Math.max(expected, 0.01);
  }
  return chi;
}

/** Злам Цезаря перебором: усі зсуви, найкращий за хі-квадратом позначено. */
function bruteForceCaesar(cipherText) {
  const name = mainAlphabet(cipherText);
  const m = ALPHABETS[name].length;
  const rows = [];
  for (let k = 1; k < m; k++) {
    const plain = caesarDecrypt(cipherText, k);
    rows.push({ shift: k, text: plain, chi: chiSquared(plain, name) });
  }
  const best = rows.reduce((b, r) => (r.chi < b.chi ? r : b), rows[0]);
  rows.forEach(r => { r.best = r === best; });
  return { rows, best };
}

/** Злам афінного шифру перебором усіх допустимих пар (a, b). */
function bruteForceAffine(cipherText) {
  const name = mainAlphabet(cipherText);
  const m = ALPHABETS[name].length;
  let best = null, tried = 0;
  for (let a = 1; a < m; a++) {
    if (gcd(a, m) !== 1) continue;
    for (let b = 0; b < m; b++) {
      tried++;
      const plain = affineDecrypt(cipherText, a, b);
      const chi = chiSquared(plain, name);
      if (!best || chi < best.chi) best = { a, b, text: plain, chi };
    }
  }
  return { best, tried };
}

/**
 * Спроба зламати Віженера: для кожної можливої довжини ключа ділимо текст на стовпці,
 * рахуємо середній IC, а потім підбираємо зсув кожного стовпця за хі-квадратом.
 * На коротких текстах статистики мало, тому результат часто хибний - це теж висновок.
 */
function attackVigenere(cipherText, maxLen = 10) {
  const name = mainAlphabet(cipherText);
  const alphabet = ALPHABETS[name];
  const m = alphabet.length;
  const letters = [...cipherText.toLowerCase()].filter(c => alphabet.includes(c)).join('');
  const lengths = [];
  // у кожному стовпці має бути хоча б 5 літер, інакше IC не має сенсу
  for (let L = 1; L <= Math.min(maxLen, Math.max(1, Math.floor(letters.length / 5))); L++) {
    let icSum = 0;
    for (let col = 0; col < L; col++) {
      const column = [...letters].filter((_, i) => i % L === col).join('');
      icSum += indexOfCoincidence(column, name);
    }
    lengths.push({ L, ic: icSum / L });
  }
  // найбільший IC означає, що в стовпцях "звичайна мова", тобто довжина вгадана.
  // Кратні довжини (6, 12, 18...) дають такий самий IC, тому беремо найменшу,
  // що майже дотягує до максимуму.
  const maxIc = Math.max(...lengths.map(r => r.ic));
  const bestLen = lengths.find(r => r.ic >= 0.9 * maxIc);
  let key = '';
  for (let col = 0; col < bestLen.L; col++) {
    const column = [...letters].filter((_, i) => i % bestLen.L === col).join('');
    let bestShift = 0, bestChi = Infinity;
    for (let k = 0; k < m; k++) {
      const chi = chiSquared(caesarDecrypt(column, k), name);
      if (chi < bestChi) { bestChi = chi; bestShift = k; }
    }
    key += alphabet[bestShift];
  }
  return { lengths, guessedLength: bestLen.L, guessedKey: key, text: vigenereDecrypt(cipherText, key) };
}

/** Частка літер, що змінились після шифрування. */
function changedShare(plain, cipher) {
  let letters = 0, changed = 0;
  [...plain].forEach((ch, i) => { if (locate(ch)) { letters++; if (ch !== cipher[i]) changed++; } });
  return letters ? changed / letters : 0;
}

/**
 * Порівняння шифрів на одному тексті.
 * keySpace - скільки варіантів ключа треба перебрати для обраної абетки.
 */
function compareCiphers(plain, keys) {
  const name = mainAlphabet(plain);
  const m = ALPHABETS[name].length;
  let phi = 0;
  for (let a = 1; a < m; a++) if (gcd(a, m) === 1) phi++;
  const L = keyShifts(keys.vigenereKey).length;
  const variants = [
    { id: 'caesar', name: 'Цезар', key: `зсув ${keys.caesarShift}`, cipher: caesarEncrypt(plain, keys.caesarShift), keySpace: m - 1 },
    { id: 'vigenere', name: 'Віженер', key: `«${keys.vigenereKey}»`, cipher: vigenereEncrypt(plain, keys.vigenereKey), keySpace: Math.pow(m, L) },
    { id: 'affine', name: 'Афінний', key: `a=${keys.affineA}, b=${keys.affineB}`, cipher: affineEncrypt(plain, keys.affineA, keys.affineB), keySpace: phi * m }
  ];
  return variants.map(v => ({
    ...v,
    length: [...v.cipher].length,
    changed: changedShare(plain, v.cipher),
    ic: indexOfCoincidence(v.cipher, name),
    chi: chiSquared(v.cipher, name)
  }));
}

/**
 * Словникова атака на Віженера: люди зазвичай беруть ключем звичайне слово,
 * тому пробуємо поширені слова і обираємо той результат, що найбільше схожий на мову.
 * Працює навіть на коротких текстах, де статистична атака безсила.
 */
const KEY_DICTIONARY = [
  // пори року та місяці
  'весна', 'літо', 'осінь', 'зима', 'січень', 'лютий', 'березень', 'квітень', 'травень', 'червень',
  'липень', 'серпень', 'вересень', 'жовтень', 'листопад', 'грудень',
  // міста і країни
  'київ', 'харків', 'львів', 'одеса', 'дніпро', 'полтава', 'суми', 'чернігів', 'україна', 'європа',
  // дім і люди
  'мама', 'тато', 'брат', 'сестра', 'друг', 'подруга', 'сім\'я', 'дім', 'хата', 'кімната',
  'олена', 'іван', 'андрій', 'марія', 'анна', 'максим', 'софія', 'дмитро', 'олег', 'наталія',
  // природа
  'сонце', 'небо', 'море', 'річка', 'ліс', 'поле', 'гора', 'зоря', 'місяць', 'вітер',
  'дощ', 'сніг', 'квітка', 'роза', 'дерево', 'трава', 'хмара', 'вода', 'вогонь', 'земля',
  // тварини
  'кіт', 'кішка', 'пес', 'собака', 'кінь', 'птах', 'риба', 'вовк', 'лисиця', 'ведмідь',
  // їжа
  'кава', 'чай', 'хліб', 'борщ', 'сало', 'яблуко', 'вишня', 'мед', 'цукор', 'молоко',
  // навчання та техніка
  'школа', 'книга', 'зошит', 'урок', 'пара', 'студент', 'лекція', 'іспит', 'диплом', 'університет',
  'пароль', 'ключ', 'шифр', 'код', 'секрет', 'таємниця', 'захист', 'сервер', 'мережа', 'комп\'ютер',
  // інше
  'місто', 'вулиця', 'метро', 'парк', 'музика', 'гра', 'футбол', 'свобода', 'любов', 'щастя',
  'мрія', 'життя', 'світ', 'час', 'день', 'ніч', 'ранок', 'вечір', 'тиждень', 'рік',
  'червоний', 'синій', 'жовтий', 'зелений', 'білий', 'чорний', 'золото', 'срібло', 'зірка', 'серце'
];

function dictionaryAttackVigenere(cipherText, words = KEY_DICTIONARY) {
  const name = mainAlphabet(cipherText);
  const results = words.map(w => {
    const text = vigenereDecrypt(cipherText, w);
    return { key: w, text, chi: chiSquared(text, name) };
  }).sort((a, b) => a.chi - b.chi);
  return { best: results[0], top: results.slice(0, 5), tried: words.length };
}

// ---------------------------------------------------------------------------
// Сліпий тест: програма сама обирає текст, шифр і ключ і не показує їх
// ---------------------------------------------------------------------------

const CHALLENGE_TEXTS = [
  'Не забудь завтра принести конспект з економіки на першу пару',
  'Пароль від вайфаю в бібліотеці змінили сьогодні вранці',
  'Зустрінемось у суботу біля фонтану на площі Свободи о другій',
  'Контрольну перенесли на четвер тому що викладач захворів',
  'Купи хліба молока і яблук коли будеш повертатися додому',
  'Лабораторну з веб програмування треба здати до кінця тижня',
  'Квитки на потяг до Києва вже куплені вагон номер сім',
  'Скинь мені будь ласка фото розкладу на наступний тиждень'
];
const CHALLENGE_KEYS = ['весна', 'кава', 'харків', 'зима', 'місто', 'ключ'];

function randomInt(n) {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0] % n;
}

/** Повертає { cipherText, secret: { cipher, key, text } }. */
function makeChallenge() {
  const text = CHALLENGE_TEXTS[randomInt(CHALLENGE_TEXTS.length)];
  const m = ALPHABETS.ua.length;
  const type = ['caesar', 'affine', 'vigenere'][randomInt(3)];
  let cipherText, key;
  if (type === 'caesar') {
    const k = 1 + randomInt(m - 1);
    cipherText = caesarEncrypt(text, k); key = `зсув ${k}`;
  } else if (type === 'affine') {
    let a;
    do { a = 2 + randomInt(m - 2); } while (gcd(a, 26) !== 1 || gcd(a, 33) !== 1);
    const b = randomInt(m);
    cipherText = affineEncrypt(text, a, b); key = `a = ${a}, b = ${b}`;
  } else {
    const w = CHALLENGE_KEYS[randomInt(CHALLENGE_KEYS.length)];
    cipherText = vigenereEncrypt(text, w); key = `«${w}»`;
  }
  const names = { caesar: 'Цезар', affine: 'афінний', vigenere: 'Віженер' };
  return { cipherText, secret: { cipher: names[type], key, text } };
}

if (typeof module !== 'undefined') {
  module.exports = {
    ALPHABETS, FREQ, mod, gcd, modInverse, caesarEncrypt, caesarDecrypt, vigenereEncrypt, vigenereDecrypt,
    affineEncrypt, affineDecrypt, keysFromPerson, frequencies, indexOfCoincidence, chiSquared,
    bruteForceCaesar, bruteForceAffine, attackVigenere, compareCiphers, mainAlphabet, makeChallenge, dictionaryAttackVigenere, KEY_DICTIONARY
  };
}
