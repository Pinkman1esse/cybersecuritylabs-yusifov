/*
 * mail-crypto.js - шифрування листів для ЛР5.
 *
 * Що тут є:
 *   - SHA-256 і HMAC-SHA256, написані вручну (звіряються з Web Crypto в тестах);
 *   - ключ із персональних даних: PBKDF2-HMAC-SHA256 (як «хеш від IvanPetrenko2024» у методичці, але з сіллю й повторами);
 *   - власний симетричний шифр ZI5-CTR: потік байтів SHA-256(ключ || nonce || лічильник), XOR з текстом,
 *     а для цілісності - HMAC-SHA256 від усього зашифрованого (encrypt-then-MAC);
 *   - стандартний AES-256-GCM (Web Crypto) для порівняння;
 *   - обмін ключами Діффі - Геллмана (група 2048 біт з RFC 3526), щоб двом людям не треба було
 *     передавати спільний пароль;
 *   - формат «конверта» для вставки в лист: -----BEGIN ZI5 MESSAGE----- ... base64 ... -----END ZI5 MESSAGE-----;
 *   - розбір заголовків листа (.eml) для кроку 3.
 *
 * Працює і в браузері (app.js), і в Node (test.js).
 */

// ---------------------------------------------------------------------------
// Байти і кодування
// ---------------------------------------------------------------------------

const utf8 = s => new TextEncoder().encode(s);
const fromUtf8 = b => new TextDecoder().decode(b);
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const fromHex = h => Uint8Array.from(h.match(/.{2}/g) || [], x => parseInt(x, 16));

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const fromB64 = s => Uint8Array.from(atob(s.replace(/\s+/g, '')), c => c.charCodeAt(0));

const randomBytes = n => crypto.getRandomValues(new Uint8Array(n));

/** Порівняння без раннього виходу - щоб за часом не можна було вгадати, скільки байтів збіглося. */
function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), написаний вручну
// ---------------------------------------------------------------------------

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function sha256(msg) {
  const len = msg.length;
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(msg); padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
  dv.setUint32(padded.length - 4, (len << 3) >>> 0);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let t = 0; t < 16; t++) W[t] = dv.getUint32(off + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[t] + W[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32), odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
  return out;
}

/** HMAC-SHA256 (RFC 2104): H((K xor opad) || H((K xor ipad) || m)). */
function hmac(key, msg) {
  let k = key.length > 64 ? sha256(key) : key;
  const kp = new Uint8Array(64); kp.set(k);
  const ipad = kp.map(b => b ^ 0x36), opad = kp.map(b => b ^ 0x5c);
  return sha256(concat(opad, sha256(concat(ipad, msg))));
}

/** PBKDF2-HMAC-SHA256 (RFC 8018), 32 байти ключа. */
function pbkdf2(password, salt, iterations) {
  let u = hmac(password, concat(salt, new Uint8Array([0, 0, 0, 1])));
  const t = u.slice();
  for (let i = 1; i < iterations; i++) {
    u = hmac(password, u);
    for (let j = 0; j < 32; j++) t[j] ^= u[j];
  }
  return t;
}

// ---------------------------------------------------------------------------
// Ключі
// ---------------------------------------------------------------------------

const PBKDF2_ITER = 20000;

/**
 * Спільний ключ із персональних даних (режим «пароль»).
 * Пароль = ім'я + прізвище + рік, як у методичці («IvanPetrenko2024»), плюс секретне слово.
 * Сіль = e-mail, тому однакові дані для різних адрес дають різні ключі.
 */
function personalKey(person, iterations = PBKDF2_ITER) {
  const pass = utf8(person.name + person.surname + person.year + (person.secret || ''));
  const salt = utf8((person.email || '').trim().toLowerCase());
  return pbkdf2(pass, salt, iterations);
}

const fingerprint = bytes => toHex(sha256(bytes).slice(0, 8)).toUpperCase().match(/.{4}/g).join(' ');

// --- Діффі - Геллман, група 14 з RFC 3526 (2048 біт), генератор 2 ---
const DH_P = BigInt('0x' +
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
  '15728E5A8AACAA68FFFFFFFFFFFFFFFF');
const DH_G = 2n;

function modPow(a, b, m) {
  let r = 1n; a %= m;
  while (b > 0n) { if (b & 1n) r = r * a % m; a = a * a % m; b >>= 1n; }
  return r;
}
const bigToBytes = (n, len) => fromHex(n.toString(16).padStart(len * 2, '0'));
const bytesToBig = b => BigInt('0x' + (toHex(b) || '0'));

/**
 * Пара Діффі - Геллмана. Приватне число a (256 біт) виводиться з персональних даних і секретного слова,
 * публічне A = g^a mod p можна відкрито надіслати поштою.
 */
function dhKeys(person) {
  const seed = pbkdf2(utf8(person.name + person.surname + person.year + (person.secret || '')),
                      utf8('dh:' + (person.email || '').trim().toLowerCase()), PBKDF2_ITER);
  const a = bytesToBig(seed) | (1n << 255n);
  const A = modPow(DH_G, a, DH_P);
  const pub = bigToBytes(A, 256);
  return { email: person.email, a, pub, fingerprint: fingerprint(pub) };
}

/** Спільний ключ: SHA-256(B^a mod p). У відправника і отримувача він однаковий. */
function dhShared(mine, theirPub) {
  const B = bytesToBig(theirPub);
  if (B <= 1n || B >= DH_P - 1n) throw new Error('Некоректний публічний ключ.');
  const s = modPow(B, mine.a, DH_P);
  return sha256(bigToBytes(s, 256));
}

function armorPublic(keys) {
  const mail = new Uint8Array(64); mail.set(utf8(keys.email).slice(0, 64));
  const body = toB64(concat(utf8('ZI5K'), mail, keys.pub));
  return `-----BEGIN ZI5 PUBLIC KEY-----\nOwner: ${keys.email}\nFingerprint: ${keys.fingerprint}\n\n${wrap(body)}\n-----END ZI5 PUBLIC KEY-----`;
}

function parsePublic(text) {
  const m = text.match(/-----BEGIN ZI5 PUBLIC KEY-----([\s\S]*?)-----END ZI5 PUBLIC KEY-----/);
  if (!m) throw new Error('Не знайдено блок «BEGIN ZI5 PUBLIC KEY».');
  const body = m[1].split(/\n\s*\n/).pop();
  const raw = fromB64(body);
  if (fromUtf8(raw.slice(0, 4)) !== 'ZI5K') throw new Error('Це не публічний ключ ZI5.');
  const email = fromUtf8(raw.slice(4, 68)).replace(/\0+$/, '');
  const pub = raw.slice(68);
  return { email, pub, fingerprint: fingerprint(pub) };
}

const wrap = s => s.match(/.{1,64}/g).join('\n');

// ---------------------------------------------------------------------------
// Шифри
// ---------------------------------------------------------------------------

const ALG = { CTR: 1, GCM: 2 };
const MODE = { PASSWORD: 1, DH: 2 };

/** Підключі для шифру і для HMAC - щоб один ключ не використовувався для двох різних задач. */
const subkeys = key => ({ enc: sha256(concat(key, utf8('enc'))), mac: sha256(concat(key, utf8('mac'))) });

/** Потік ключа ZI5-CTR: блок i = SHA-256(enc || nonce || i), 32 байти на блок. */
function keystreamXor(enc, nonce, data) {
  const out = new Uint8Array(data.length);
  const block = new Uint8Array(enc.length + nonce.length + 4);
  block.set(enc); block.set(nonce, enc.length);
  const dv = new DataView(block.buffer);
  for (let i = 0, ctr = 0; i < data.length; i += 32, ctr++) {
    dv.setUint32(enc.length + nonce.length, ctr);
    const ks = sha256(block);
    for (let j = 0; j < 32 && i + j < data.length; j++) out[i + j] = data[i + j] ^ ks[j];
  }
  return out;
}

async function aesGcm(key, nonce, data, decrypt, aad) {
  const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, [decrypt ? 'decrypt' : 'encrypt']);
  const p = { name: 'AES-GCM', iv: nonce, additionalData: aad };
  return new Uint8Array(await crypto.subtle[decrypt ? 'decrypt' : 'encrypt'](p, k, data));
}

/**
 * Шифрує «вміст листа» (текст і вкладення) і повертає байти конверта:
 *   'ZI5' | версія | алгоритм | режим ключа | nonce (12) | шифротекст | тег (16, лише для CTR)
 * Заголовок (перші 18 байтів) теж захищений: він входить у HMAC / додаткові дані GCM.
 */
async function sealBytes(plain, key, alg = ALG.CTR, mode = MODE.PASSWORD, nonce = randomBytes(12)) {
  const header = concat(utf8('ZI5'), new Uint8Array([1, alg, mode]), nonce);
  if (alg === ALG.GCM) return concat(header, await aesGcm(key, nonce, plain, false, header));
  const { enc, mac } = subkeys(key);
  const ct = keystreamXor(enc, nonce, plain);
  const tag = hmac(mac, concat(header, ct)).slice(0, 16);
  return concat(header, ct, tag);
}

async function openBytes(box, key) {
  if (box.length < 18 || fromUtf8(box.slice(0, 3)) !== 'ZI5') throw new Error('Це не конверт ZI5.');
  const alg = box[4], header = box.slice(0, 18), nonce = box.slice(6, 18);
  if (alg === ALG.GCM) {
    try { return await aesGcm(key, nonce, box.slice(18), true, header); }
    catch (e) { throw new Error('Перевірка цілісності не пройшла: неправильний ключ або лист змінено.'); }
  }
  const ct = box.slice(18, box.length - 16), tag = box.slice(box.length - 16);
  const { enc, mac } = subkeys(key);
  if (!equalBytes(hmac(mac, concat(header, ct)).slice(0, 16), tag)) {
    throw new Error('Перевірка цілісності не пройшла: неправильний ключ або лист змінено.');
  }
  return keystreamXor(enc, nonce, ct);
}

const envelopeInfo = box => ({ alg: box[4] === ALG.GCM ? 'AES-256-GCM' : 'ZI5-CTR (SHA-256 + HMAC)', mode: box[5] === MODE.DH ? 'dh' : 'password', nonce: toHex(box.slice(6, 18)) });

/**
 * Лист: { text, files: [{ name, type, data: Uint8Array }] } -> JSON -> байти.
 * Назви вкладень теж шифруються - поштовий сервер їх не побачить.
 */
function packLetter(letter) {
  return utf8(JSON.stringify({ v: 1, text: letter.text || '', files: (letter.files || []).map(f => ({ name: f.name, type: f.type || '', data: toB64(f.data) })) }));
}
function unpackLetter(bytes) {
  const o = JSON.parse(fromUtf8(bytes));
  return { text: o.text, files: (o.files || []).map(f => ({ name: f.name, type: f.type, data: fromB64(f.data) })) };
}

function armorMessage(box, from) {
  const info = envelopeInfo(box);
  return `-----BEGIN ZI5 MESSAGE-----\nCipher: ${info.alg}\nKey: ${info.mode === 'dh' ? 'Diffie-Hellman' : 'password'}${from ? '\nFrom-Key: ' + from : ''}\n\n${wrap(toB64(box))}\n-----END ZI5 MESSAGE-----`;
}

function parseMessage(text) {
  const m = text.match(/-----BEGIN ZI5 MESSAGE-----([\s\S]*?)-----END ZI5 MESSAGE-----/);
  if (!m) throw new Error('Не знайдено блок «BEGIN ZI5 MESSAGE».');
  const parts = m[1].trim().split(/\n\s*\n/);
  const headers = {};
  if (parts.length > 1) parts[0].split('\n').forEach(l => { const i = l.indexOf(':'); if (i > 0) headers[l.slice(0, i).trim()] = l.slice(i + 1).trim(); });
  return { box: fromB64(parts[parts.length - 1]), headers };
}

async function encryptLetter(letter, key, alg, mode, from) {
  const box = await sealBytes(packLetter(letter), key, alg, mode);
  return armorMessage(box, from);
}
async function decryptLetter(armored, key) {
  const { box, headers } = parseMessage(armored);
  return { letter: unpackLetter(await openBytes(box, key)), info: envelopeInfo(box), headers };
}

// ---------------------------------------------------------------------------
// Заголовки листа (.eml) - крок 3
// ---------------------------------------------------------------------------

/** Розгортає =?utf-8?B?...?= і =?utf-8?Q?...?= у звичайний текст. */
function decodeWords(s) {
  return s.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (m, cs, enc, data) => {
    try {
      const bytes = enc.toUpperCase() === 'B' ? fromB64(data)
        : Uint8Array.from(data.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, (x, h) => String.fromCharCode(parseInt(h, 16))), c => c.charCodeAt(0));
      return new TextDecoder(cs).decode(bytes);
    } catch (e) { return m; }
  }).replace(/\?=\s+=\?/g, '?==?');
}

/** Список заголовків листа в порядку появи: [{ name, value }]. */
function parseEml(text) {
  const raw = text.replace(/\r\n/g, '\n');
  const end = raw.indexOf('\n\n');
  const head = end >= 0 ? raw.slice(0, end) : raw;
  const body = end >= 0 ? raw.slice(end + 2) : '';
  const headers = [];
  for (const line of head.split('\n')) {
    if (/^[ \t]/.test(line) && headers.length) headers[headers.length - 1].value += ' ' + line.trim();
    else { const i = line.indexOf(':'); if (i > 0) headers.push({ name: line.slice(0, i), value: line.slice(i + 1).trim() }); }
  }
  headers.forEach(h => { h.value = decodeWords(h.value); });
  return { headers, body };
}


/** Розкодовує тіло частини листа за Content-Transfer-Encoding і charset. */
function decodePart(body, cte, charset) {
  let bytes;
  if (/base64/i.test(cte)) { try { bytes = fromB64(body); } catch (e) { bytes = utf8(body); } }
  else if (/quoted-printable/i.test(cte)) {
    const t = body.replace(/=\r?\n/g, '');
    bytes = Uint8Array.from(t.replace(/=([0-9A-Fa-f]{2})/g, (x, h) => String.fromCharCode(parseInt(h, 16))), c => c.charCodeAt(0) & 255);
  } else return body; // 7bit / 8bit: файл уже прочитано як UTF-8
  try { return new TextDecoder(charset || 'utf-8').decode(bytes); } catch (e) { return fromUtf8(bytes); }
}

const hdr = (headers, name) => (headers.find(h => h.name.toLowerCase() === name.toLowerCase()) || {}).value || '';

/**
 * Розбирає MIME-структуру листа: повертає список частин { type, filename, text } -
 * текстові частини розкодовано, для вкладень лишається тільки назва і тип.
 */
function mimeParts(headers, body, depth = 0) {
  const ct = hdr(headers, 'Content-Type') || 'text/plain';
  const type = ct.split(';')[0].trim().toLowerCase();
  const b = ct.match(/boundary="?([^";]+)"?/i);
  if (type.startsWith('multipart/') && b && depth < 5) {
    const parts = body.split('--' + b[1]).slice(1);
    const out = [];
    for (const part of parts) {
      if (part.startsWith('--')) break;
      const sub = parseEml(part.replace(/^\r?\n/, ''));
      out.push(...mimeParts(sub.headers, sub.body, depth + 1));
    }
    return out;
  }
  const cd = hdr(headers, 'Content-Disposition');
  const fn = (cd.match(/filename\*?="?([^";]+)"?/i) || ct.match(/name="?([^";]+)"?/i) || [])[1];
  const charset = (ct.match(/charset="?([^";]+)"?/i) || [])[1];
  const isText = type.startsWith('text/') || type === 'application/pgp-encrypted' || /\.asc$/i.test(fn || '');
  return [{ type, filename: fn ? decodeWords(fn) : '', text: isText ? decodePart(body, hdr(headers, 'Content-Transfer-Encoding'), charset) : '', size: body.length }];
}

/**
 * Що видно в зашифрованому PGP-повідомленні без ключа: розбір пакетів OpenPGP (RFC 9580).
 * Повертає ID ключів отримувачів (пакет 1) і алгоритм шифрування даних (пакети 18 / 20).
 */
const PGP_CIPHERS = { 7: 'AES-128', 8: 'AES-192', 9: 'AES-256', 10: 'Twofish', 11: 'Camellia-128', 13: 'Camellia-256' };
const PGP_AEAD = { 1: 'EAX', 2: 'OCB', 3: 'GCM' };
const PGP_PK = { 1: 'RSA', 16: 'ElGamal', 18: 'ECDH', 25: 'X25519', 26: 'X448' };
function pgpPackets(text) {
  const m = text.match(/-----BEGIN PGP MESSAGE-----([\s\S]*?)-----END PGP MESSAGE-----/);
  if (!m) return null;
  const lines = m[1].replace(/\r/g, '').split('\n').map(l => l.trim()).filter(l => l && !/^[\w-]+:/.test(l) && !/^=/.test(l));
  const b = fromB64(lines.join(''));
  const out = { recipients: [], data: null, bytes: b.length };
  let i = 0;
  while (i < b.length) {
    const h = b[i++]; if (!(h & 0x80)) break;
    let tag, len, partial = false;
    if (h & 0x40) {                     // новий формат заголовка
      tag = h & 0x3f;
      const l1 = b[i++];
      if (l1 < 192) len = l1;
      else if (l1 < 224) len = ((l1 - 192) << 8) + b[i++] + 192;
      else if (l1 === 255) { len = (b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]) >>> 0; i += 4; }
      else { len = 1 << (l1 & 0x1f); partial = true; }
    } else {                            // старий формат
      tag = (h >> 2) & 0x0f;
      const lt = h & 3;
      len = lt === 0 ? b[i] : lt === 1 ? (b[i] << 8 | b[i + 1]) : lt === 2 ? (b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]) >>> 0 : b.length - i;
      i += [1, 2, 4, 0][lt];
    }
    const body = b.subarray(i, i + len);
    if (tag === 1) out.recipients.push({ keyId: toHex(body.slice(1, 9)).toUpperCase().match(/.{4}/g).join(' '), alg: PGP_PK[body[9]] || 'алгоритм ' + body[9], bits: (body[10] << 8 | body[11]) });
    else if (tag === 20) { out.data = { packet: 'AEAD (20)', cipher: PGP_CIPHERS[body[1]] || body[1], mode: PGP_AEAD[body[2]] || body[2] }; break; }
    else if (tag === 18) { out.data = { packet: 'SEIPD (18)', version: body[0], cipher: body[0] === 2 ? (PGP_CIPHERS[body[1]] || body[1]) : 'видно лише після розшифрування', mode: body[0] === 2 ? (PGP_AEAD[body[2]] || body[2]) : 'CFB + MDC' }; break; }
    else if (tag === 9) { out.data = { packet: 'SED (9)', cipher: 'невідомо', mode: 'CFB без перевірки цілісності' }; break; }
    if (partial) break;
    i += len;
  }
  return out;
}

/** Які заголовки що розкривають - для таблиці «видно попри шифрування». */
const HEADER_NOTES = {
  'From': 'відправник', 'To': 'отримувач', 'Cc': 'копія', 'Subject': 'тема - НЕ шифрується PGP',
  'Date': 'час відправлення до секунди', 'Message-ID': 'унікальний ID і домен сервера', 'Received': 'шлях листа через сервери, час на кожному',
  'Return-Path': 'адреса для повернення', 'DKIM-Signature': 'підпис домену відправника', 'Authentication-Results': 'результати SPF, DKIM, DMARC',
  'ARC-Authentication-Results': 'ланцюжок перевірок', 'MIME-Version': 'версія формату', 'Content-Type': 'тип вмісту і кодування',
  'X-Google-Smtp-Source': 'службовий ідентифікатор Google', 'X-Received': 'внутрішній шлях у Google', 'Reply-To': 'адреса для відповіді',
  'User-Agent': 'програма відправника', 'X-Mailer': 'програма відправника', 'Received-SPF': 'перевірка SPF'
};

const MC = {
  utf8, fromUtf8, toHex, fromHex, toB64, fromB64, concat, randomBytes, equalBytes,
  sha256, hmac, pbkdf2, PBKDF2_ITER, personalKey, fingerprint,
  DH_P, DH_G, modPow, dhKeys, dhShared, armorPublic, parsePublic,
  ALG, MODE, keystreamXor, sealBytes, openBytes, envelopeInfo, packLetter, unpackLetter,
  armorMessage, parseMessage, encryptLetter, decryptLetter, parseEml, decodeWords, mimeParts, pgpPackets, HEADER_NOTES
};
if (typeof module !== 'undefined') module.exports = MC;
