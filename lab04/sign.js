/*
 * sign.js - спрощена система цифрових підписів (навчальний RSA) без готових бібліотек підпису.
 *
 * Хешування - стандартне (Web Crypto: SHA-1, SHA-256, SHA-384, SHA-512), як дозволяє завдання.
 * Усе інше написане самостійно: генерація простих чисел (тест Міллера - Рабіна),
 * модульна арифметика на BigInt, підпис і перевірка, формати файлів ключів і підписів.
 *
 * Ті самі функції працюють і в браузері (app.js), і в Node (test.js).
 */

const HASH_ALGS = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];
const E = 65537n;                          // публічна експонента, як у справжньому RSA
const SIMPLE_MOD = 1000007n;               // модуль із прикладу в методичці

// ---------------------------------------------------------------------------
// Байти, hex, числа
// ---------------------------------------------------------------------------

const utf8 = s => new TextEncoder().encode(s);
const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const fromHex = hex => {
  const h = hex.length % 2 ? '0' + hex : hex;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
};
const bytesToBig = bytes => bytes.length ? BigInt('0x' + toHex(bytes)) : 0n;
const bigToHex = (n, bytes) => { const h = n.toString(16); return bytes ? h.padStart(bytes * 2, '0') : h; };
const bitLength = n => n === 0n ? 0 : n.toString(2).length;

/** Хеш документа: Uint8Array. */
async function digest(alg, bytes) {
  return new Uint8Array(await crypto.subtle.digest(alg, bytes));
}

// ---------------------------------------------------------------------------
// Модульна арифметика
// ---------------------------------------------------------------------------

/** a^b mod m методом "квадрат і множення". */
function modPow(a, b, m) {
  let r = 1n;
  a %= m;
  while (b > 0n) {
    if (b & 1n) r = r * a % m;
    a = a * a % m;
    b >>= 1n;
  }
  return r;
}

/** Розширений алгоритм Евкліда: обернене до a за модулем m (або null). */
function modInverse(a, m) {
  let [oldR, r] = [((a % m) + m) % m, m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return oldR === 1n ? ((oldS % m) + m) % m : null;
}

const gcd = (a, b) => { while (b) [a, b] = [b, a % b]; return a; };

// ---------------------------------------------------------------------------
// Прості числа
// ---------------------------------------------------------------------------

const SMALL_PRIMES = (() => {
  const out = [], sieve = new Uint8Array(2000);
  for (let i = 2; i < 2000; i++) if (!sieve[i]) { out.push(BigInt(i)); for (let j = i * i; j < 2000; j += i) sieve[j] = 1; }
  return out;
})();

/** Тест Міллера - Рабіна. Для випадкових 256-1024-бітних чисел 24 основи дають похибку менше 4^-24. */
function isProbablePrime(n, rounds = 24) {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n, s = 0;
  while ((d & 1n) === 0n) { d >>= 1n; s++; }
  // основи беремо з початку списку простих - результат детермінований для однакового ключа
  for (let i = 0; i < rounds; i++) {
    const a = SMALL_PRIMES[i];
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let composite = true;
    for (let r = 1; r < s; r++) {
      x = x * x % n;
      if (x === n - 1n) { composite = false; break; }
    }
    if (composite) return false;
  }
  return true;
}

/**
 * Детермінований генератор байтів із зерна: SHA-256(зерно || лічильник).
 * Однакові персональні дані завжди дають однакові ключі.
 */
class SeedStream {
  constructor(seed) { this.seed = seed; this.counter = 0; }
  async next(nBytes) {
    const out = new Uint8Array(nBytes);
    let filled = 0;
    while (filled < nBytes) {
      const block = new Uint8Array(this.seed.length + 4);
      block.set(this.seed);
      new DataView(block.buffer).setUint32(this.seed.length, this.counter++);
      const h = await digest('SHA-256', block);
      out.set(h.slice(0, Math.min(32, nBytes - filled)), filled);
      filled += 32;
    }
    return out;
  }
}

/** Просте число заданої довжини: випадкове непарне з двома старшими бітами = 1, далі +2 до першого простого. */
async function generatePrime(stream, bits) {
  const bytes = await stream.next(bits / 8);
  let n = bytesToBig(bytes);
  n |= (1n << BigInt(bits - 1)) | (1n << BigInt(bits - 2)) | 1n;
  let tested = 0;
  while (!isProbablePrime(n)) { n += 2n; tested++; }
  return { prime: n, tested };
}

// ---------------------------------------------------------------------------
// Ключі з персональних даних
// ---------------------------------------------------------------------------

/**
 * person: { surname, birth, secret }  (birth - рядок ДДММРРРР, як у методичці)
 * bits: довжина модуля n (512, 1024 або 2048)
 *
 * 1. зерно = SHA-256(прізвище + дата + секретне слово) - "приватний ключ" з методички;
 * 2. із зерна детерміновано виростають прості p і q;
 * 3. n = p·q, φ = (p-1)(q-1), e = 65537, d = e^-1 mod φ.
 * Приватний ключ - (n, d), публічний - (n, e).
 */
async function makeKeys(person, bits = 1024) {
  const seedText = person.surname + person.birth + person.secret;
  const seed = await digest('SHA-256', utf8(seedText));
  const stream = new SeedStream(seed);
  const half = bits / 2;
  let p, q, phi, tested = 0;
  do {
    const a = await generatePrime(stream, half);
    const b = await generatePrime(stream, half);
    p = a.prime; q = b.prime; tested += a.tested + b.tested;
    phi = (p - 1n) * (q - 1n);
  } while (p === q || gcd(E, phi) !== 1n);
  const n = p * q;
  const d = modInverse(E, phi);
  const fingerprint = await keyFingerprint(n, E);
  return { owner: person.surname, seedHex: toHex(seed), p, q, n, phi, e: E, d, bits: bitLength(n), tested, fingerprint };
}

/** Відбиток ключа: перші 16 байт SHA-256 від n і e, групами по 4 hex. */
async function keyFingerprint(n, e) {
  const h = await digest('SHA-256', utf8(n.toString(16) + ':' + e.toString(16)));
  return toHex(h.slice(0, 16)).toUpperCase().match(/.{4}/g).join(' ');
}

// ---------------------------------------------------------------------------
// Підпис і перевірка
// ---------------------------------------------------------------------------

/**
 * Підпис = хеш^d mod n ("шифрування хешу приватним ключем").
 * Повертає об'єкт, який зберігається у файлі .sig.
 */
async function signDocument(bytes, name, key, alg = 'SHA-256') {
  const h = await digest(alg, bytes);
  const m = bytesToBig(h);
  if (m >= key.n) throw new Error(`Хеш ${alg} довший за модуль ключа - візьміть довший ключ або коротший хеш.`);
  const s = modPow(m, key.d, key.n);
  return {
    format: 'ZI4-SIGNATURE',
    document: name,
    size: bytes.length,
    hash_alg: alg,
    hash: toHex(h),
    signature: bigToHex(s, Math.ceil(bitLength(key.n) / 8)),
    signer: key.owner,
    key_fingerprint: key.fingerprint,
    signed_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z')
  };
}

/**
 * Перевірка: розшифрувати підпис публічним ключем (s^e mod n) і порівняти з хешем документа зараз.
 * Хеш, записаний у файлі .sig, для рішення не використовується - лише щоб пояснити, що саме не так.
 */
async function verifyDocument(bytes, sig, pub) {
  const alg = sig.hash_alg || 'SHA-256';
  const hNow = await digest(alg, bytes);
  const mNow = bytesToBig(hNow);
  const s = BigInt('0x' + sig.signature);
  const recovered = s < pub.n ? modPow(s, pub.e, pub.n) : -1n;
  const hashLen = hNow.length;
  const valid = recovered === mNow;
  let reason;
  if (valid) reason = 'Хеш, розшифрований із підпису публічним ключем, збігається з хешем документа.';
  else if (sig.hash && sig.hash !== toHex(hNow)) reason = 'Документ змінено після підпису: його хеш уже не той, що був підписаний.';
  else reason = 'Документ той самий, але підпис не розшифровується цим публічним ключем - його зроблено іншим ключем або підроблено.';
  return {
    valid, reason, alg,
    hashNow: toHex(hNow),
    hashSigned: sig.hash || '',
    recovered: recovered >= 0n && bitLength(recovered) <= hashLen * 8 ? bigToHex(recovered, hashLen) : (recovered >= 0n ? recovered.toString(16) : 'підпис більший за модуль'),
    fingerprint: pub.fingerprint
  };
}

/** Скільки бітів відрізняються у двох хешах (лавинний ефект). */
function bitDiff(hexA, hexB) {
  const a = fromHex(hexA), b = fromHex(hexB);
  let d = 0;
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    let x = a[i] ^ b[i];
    while (x) { d += x & 1; x >>= 1; }
  }
  return d;
}

// ---------------------------------------------------------------------------
// Файли ключів
// ---------------------------------------------------------------------------

function publicKeyFile(key) {
  return {
    format: 'ZI4-PUBLIC-KEY', owner: key.owner, algorithm: `RSA-${key.bits} (навчальний)`,
    n: key.n.toString(16), e: key.e.toString(16), fingerprint: key.fingerprint
  };
}

function privateKeyFile(key) {
  return {
    format: 'ZI4-PRIVATE-KEY', owner: key.owner, warning: 'Нікому не передавати і не публікувати.',
    n: key.n.toString(16), d: key.d.toString(16), p: key.p.toString(16), q: key.q.toString(16),
    e: key.e.toString(16), fingerprint: key.fingerprint
  };
}

/** Читає ключ із файлу (публічний або приватний) у числа. */
function parseKeyFile(obj) {
  if (!obj || !/^ZI4-(PUBLIC|PRIVATE)-KEY$/.test(obj.format)) throw new Error('Це не файл ключа ZI4.');
  const k = { owner: obj.owner, n: BigInt('0x' + obj.n), e: BigInt('0x' + obj.e), fingerprint: obj.fingerprint };
  if (obj.d) { k.d = BigInt('0x' + obj.d); k.p = BigInt('0x' + obj.p); k.q = BigInt('0x' + obj.q); }
  k.bits = bitLength(k.n);
  return k;
}

// ---------------------------------------------------------------------------
// Схема з методички (для порівняння) і атака на неї
// ---------------------------------------------------------------------------
// приватний = hash(прізвище + дата + слово), публічний = приватний·7 mod 1000007,
// підпис = хеш документа XOR приватний, перевірка: підпис XOR приватний == хеш документа.

async function simpleKeys(person) {
  const priv = bytesToBig(await digest('SHA-256', utf8(person.surname + person.birth + person.secret)));
  return { priv, pub: priv * 7n % SIMPLE_MOD };
}

async function simpleSign(bytes, priv) {
  return bytesToBig(await digest('SHA-256', bytes)) ^ priv;
}

async function simpleVerify(bytes, sig, priv) {
  return (sig ^ priv) === bytesToBig(await digest('SHA-256', bytes));
}

/**
 * Атака: досить одного підписаного документа. приватний = підпис XOR хеш(документа).
 * Потім підробляємо підпис для будь-якого іншого документа.
 */
async function attackSimple(signedBytes, sig, pub, forgedBytes) {
  const h = bytesToBig(await digest('SHA-256', signedBytes));
  const recoveredPriv = sig ^ h;
  const forgedSig = await simpleSign(forgedBytes, recoveredPriv);
  // публічний ключ теж видає частину приватного: приватний mod 1000007 = публічний · 7^-1
  const privModP = pub * modInverse(7n, SIMPLE_MOD) % SIMPLE_MOD;
  return { recoveredPriv, forgedSig, privModP, matchesPub: recoveredPriv * 7n % SIMPLE_MOD === pub };
}


// ---------------------------------------------------------------------------
// Атака на секретне слово
// ---------------------------------------------------------------------------
// Прізвище і дату народження легко знайти (соцмережі, документи). Якщо секретне слово
// звичайне, ключ можна відтворити перебором слів: для кожного кандидата будуємо перше
// просте p і перевіряємо, чи ділить воно публічний модуль n.

const DICTIONARY = [
  'password', 'qwerty', '123456', 'secret', 'secret_word', 'admin', 'love', 'iloveyou', 'dragon', 'monkey',
  'пароль', 'секрет', 'кохання', 'любов', 'мама', 'тато', 'сонце', 'небо', 'море', 'зима', 'весна', 'літо', 'осінь',
  'кава', 'чай', 'кіт', 'котик', 'собака', 'пес', 'футбол', 'музика', 'гітара', 'книга', 'школа', 'університет',
  'студент', 'друг', 'дім', 'родина', 'щастя', 'мрія', 'свобода', 'воля', 'перемога', 'україна', 'Україна',
  'слава', 'героям', 'зірка', 'місяць', 'квітка', 'роза', 'тюльпан', 'яблуко', 'вишня', 'калина', 'дуб',
  'Олександр', 'Андрій', 'Дмитро', 'Максим', 'Іван', 'Марія', 'Анна', 'Олена', 'Наталія', 'Ірина',
  'Айхан', 'Аділ', 'Юсіфов', 'хнеу', 'ХНЕУ', 'кібербезпека', 'захист', 'інформація', 'ключ', 'підпис',
  'Вінниця', 'Дніпро', 'Донецьк', 'Житомир', 'Запоріжжя', 'Івано-Франківськ', 'Київ', 'Кропивницький',
  'Луганськ', 'Луцьк', 'Львів', 'Миколаїв', 'Одеса', 'Полтава', 'Рівне', 'Суми', 'Тернопіль', 'Ужгород',
  'Харків', 'Херсон', 'Хмельницький', 'Черкаси', 'Чернівці', 'Чернігів', 'Сімферополь', 'Маріуполь',
  'Баку', 'Гянджа', 'Варшава', 'Берлін', 'Париж', 'Лондон', 'Рим', 'Прага', 'Відень', 'Стамбул',
  'київ', 'харків', 'львів', 'одеса', 'дніпро', 'kharkiv', 'kyiv', 'lviv', 'odesa', 'ukraine', 'baku'
];

async function crackSecret(surname, birth, pub, words = DICTIONARY) {
  const half = pub.bits / 2;
  const t0 = Date.now();
  for (let i = 0; i < words.length; i++) {
    const seed = await digest('SHA-256', utf8(surname + birth + words[i]));
    const { prime } = await generatePrime(new SeedStream(seed), half);
    if (pub.n % prime === 0n) return { found: true, word: words[i], tries: i + 1, ms: Date.now() - t0 };
  }
  return { found: false, tries: words.length, ms: Date.now() - t0 };
}

const S = {
  HASH_ALGS, E, SIMPLE_MOD, utf8, toHex, fromHex, bytesToBig, bigToHex, bitLength, digest, modPow, modInverse, gcd,
  isProbablePrime, SeedStream, generatePrime, makeKeys, keyFingerprint, signDocument, verifyDocument, bitDiff,
  publicKeyFile, privateKeyFile, parseKeyFile, simpleKeys, simpleSign, simpleVerify, attackSimple,
  DICTIONARY, crackSecret
};
if (typeof module !== 'undefined') module.exports = S;
