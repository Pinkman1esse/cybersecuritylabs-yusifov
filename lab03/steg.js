/*
 * steg.js - LSB-стеганографія без готових бібліотек стеганографії.
 *
 * Працює з будь-яким об'єктом виду { width, height, data }, де data - масив
 * RGBA-байтів (як ImageData у браузері). Тому ці ж функції можна перевірити
 * і в Node (test.js), і в браузері (app.js).
 *
 * Формат того, що записується в пікселі:
 *
 *   ЗАГОЛОВОК (завжди 1 молодший біт каналів R, G, B перших 22 пікселів)
 *     'Z' 'I' '3'      - маркер початку (3 байти)
 *     config           - 1 байт: канали, кількість бітів, шифрування
 *     length           - 4 байти: довжина даних у байтах
 *   ДАНІ (у вибраних каналах і бітах, починаючи з 23-го пікселя)
 *     data             - текст у UTF-8 (або зашифрований)
 *     crc32            - 4 байти: контрольна сума для перевірки цілісності
 *     '#' 'E' 'N' 'D'  - маркер кінця (4 байти)
 */

const MAGIC = [0x5A, 0x49, 0x33];          // "ZI3"
const END_MARK = [0x23, 0x45, 0x4E, 0x44];  // "#END"
const HEADER_BYTES = 8;
const HEADER_PIXELS = Math.ceil(HEADER_BYTES * 8 / 3); // 22 пікселі
const CHANNEL_NAMES = ['R', 'G', 'B'];

// ---------------------------------------------------------------------------
// Текст <-> байти <-> біти
// ---------------------------------------------------------------------------

/** Текст у байти UTF-8 (кирилиця займає 2 байти на літеру). */
function textToBytes(text) {
  return Array.from(new TextEncoder().encode(text));
}

/** Байти UTF-8 назад у текст. Якщо байти зіпсовані - повертає null. */
function bytesToText(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
  } catch (e) {
    return null;
  }
}

/** Байти в послідовність бітів, старший біт байта першим: 0xD0 -> 1,1,0,1,0,0,0,0 */
function bytesToBits(bytes) {
  const bits = [];
  for (const b of bytes) {
    for (let i = 7; i >= 0; i--) bits.push((b >> i) & 1);
  }
  return bits;
}

/** Біти назад у байти (по 8 штук). */
function bitsToBytes(bits) {
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    bytes.push(b);
  }
  return bytes;
}

const toBin = (v, n = 8) => v.toString(2).padStart(n, '0');
const toHex = v => v.toString(16).toUpperCase().padStart(2, '0');

/** Покроковий розбір: кожен символ тексту, його байти та біти. */
function explainText(text) {
  return [...text].map(ch => {
    const bytes = textToBytes(ch);
    return { ch, bytes, hex: bytes.map(toHex).join(' '), bin: bytes.map(b => toBin(b)).join(' ') };
  });
}

// ---------------------------------------------------------------------------
// CRC-32 (той самий, що в ZIP і PNG) - щоб перевірити, що повідомлення ціле
// ---------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xFFFFFFFF;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

const u32ToBytes = v => [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
const bytesToU32 = b => ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;

// ---------------------------------------------------------------------------
// Шифрування перед приховуванням: шифр Віженера з ЛР2, але над байтами.
// y_i = (x_i + k_(i mod L)) mod 256. Так шифруються і літери, і цифри дати,
// і пробіли - звичайний Віженер з ЛР2 залишив би дату відкритою.
// ---------------------------------------------------------------------------

function vigenereBytes(bytes, key, decrypt = false) {
  const k = textToBytes(key);
  if (!k.length) return bytes.slice();
  return bytes.map((b, i) => (b + (decrypt ? 256 - k[i % k.length] : k[i % k.length])) & 255);
}

// ---------------------------------------------------------------------------
// Налаштування запису
// ---------------------------------------------------------------------------

/**
 * options:
 *   channels  - рядок з літер 'R', 'G', 'B' (наприклад 'RGB' або 'B')
 *   bits      - скільки молодших бітів кожного каналу використати (1..4)
 *   key       - пароль для шифрування (порожній - без шифрування)
 *   highBit   - true: писати в СТАРШИЙ біт (лише для демонстрації, чому так не можна)
 */
function normalizeOptions(o = {}) {
  const wanted = [].concat(o.channels || 'RGB').join('').toUpperCase();
  const channels = CHANNEL_NAMES.filter(c => wanted.includes(c));
  return {
    channels: channels.length ? channels : ['R', 'G', 'B'],
    bits: Math.min(4, Math.max(1, o.bits | 0 || 1)),
    key: o.key || '',
    highBit: !!o.highBit
  };
}

function packConfig(o) {
  let mask = 0;
  o.channels.forEach(c => { mask |= 1 << CHANNEL_NAMES.indexOf(c); });
  return mask | ((o.bits - 1) << 3) | ((o.key ? 1 : 0) << 5) | ((o.highBit ? 1 : 0) << 6);
}

function unpackConfig(c) {
  return {
    channels: CHANNEL_NAMES.filter((_, i) => c & (1 << i)),
    bits: ((c >> 3) & 3) + 1,
    encrypted: !!(c & 32),
    highBit: !!(c & 64)
  };
}

/**
 * Список "гнізд" для запису: [індекс байта в data, номер біта].
 * Обхід - піксель за пікселем, зліва направо і згори вниз; у пікселі - канали R, G, B.
 * Генератор, щоб не будувати величезний масив для великих фото.
 */
function* slots(img, o, startPixel) {
  const chIdx = o.channels.map(c => CHANNEL_NAMES.indexOf(c));
  const bitList = o.highBit ? [7] : Array.from({ length: o.bits }, (_, i) => i);
  const total = img.width * img.height;
  for (let p = startPixel; p < total; p++) {
    for (const ch of chIdx) {
      for (const bit of bitList) yield [p * 4 + ch, bit];
    }
  }
}

/** Скільки байтів тексту вміщує зображення з такими налаштуваннями. */
function capacity(width, height, options) {
  const o = normalizeOptions(options);
  const perPixel = o.channels.length * (o.highBit ? 1 : o.bits);
  const bits = Math.max(0, width * height - HEADER_PIXELS) * perPixel;
  return Math.max(0, Math.floor(bits / 8) - 4 - END_MARK.length);
}

// ---------------------------------------------------------------------------
// hide_message / extract_message
// ---------------------------------------------------------------------------

/**
 * Ховає текст у копії зображення.
 * Повертає { image, frame, stats, trace }:
 *   image - нове зображення (оригінал не змінюється)
 *   trace - перші записані значення для покрокової демонстрації
 */
function hide_message(img, text, options) {
  const o = normalizeOptions(options);
  const plainBytes = textToBytes(text);
  const data = o.key ? vigenereBytes(plainBytes, o.key) : plainBytes;
  const r = hideBytes(img, data, o);
  r.frame.plainBytes = plainBytes.length;
  return r;
}

/**
 * Заповнює весь вільний простір випадковими байтами - так виглядає контейнер,
 * повністю заповнений зашифрованими даними. Потрібно для перевірки атаки хі-квадрат.
 */
function fill_random(img, options, share = 1) {
  const o = normalizeOptions(options);
  const n = Math.floor(capacity(img.width, img.height, o) * share);
  const data = new Array(n);
  for (let i = 0; i < n; i++) data[i] = (Math.random() * 256) | 0;
  return hideBytes(img, data, Object.assign({}, o, { key: 'random' }));
}

function hideBytes(img, data, o) {
  if (img.width * img.height <= HEADER_PIXELS) throw new Error('Зображення замале.');
  const cap = capacity(img.width, img.height, o);
  if (data.length > cap) {
    throw new Error(`Повідомлення не вміщується: ${data.length} байт, а місця ${cap} байт.`);
  }

  const header = [...MAGIC, packConfig(o), ...u32ToBytes(data.length)];
  const body = [...data, ...u32ToBytes(crc32(data)), ...END_MARK];

  const out = { width: img.width, height: img.height, data: new Uint8ClampedArray(img.data) };
  // повністю непрозорі пікселі: інакше браузер при збереженні може "з'їсти" молодші біти
  for (let i = 3; i < out.data.length; i += 4) out.data[i] = 255;

  const trace = [];
  let changed = 0, written = 0;
  const write = (bits, iter) => {
    for (const bit of bits) {
      const [idx, pos] = iter.next().value;
      const before = out.data[idx];
      const after = (before & ~(1 << pos)) | (bit << pos);
      out.data[idx] = after;
      written++;
      if (before !== after) changed++;
      if (trace.length < 48) {
        const p = idx >> 2;
        trace.push({ x: p % img.width, y: Math.floor(p / img.width), channel: CHANNEL_NAMES[idx & 3], pos, before, bit, after });
      }
    }
  };

  // заголовок - завжди 1 молодший біт R, G, B, щоб його можна було прочитати без налаштувань
  write(bytesToBits(header), slots(out, { channels: ['R', 'G', 'B'], bits: 1 }, 0));
  write(bytesToBits(body), slots(out, o, HEADER_PIXELS));

  const perPixel = o.channels.length * (o.highBit ? 1 : o.bits);
  return {
    image: out,
    frame: { header, body, dataBytes: data.length, plainBytes: data.length },
    stats: {
      bitsWritten: written,
      valuesChanged: changed,
      pixelsUsed: HEADER_PIXELS + Math.ceil(body.length * 8 / perPixel),
      capacityBytes: cap,
      usedShare: data.length / cap
    },
    trace
  };
}

/**
 * Витягує текст із зображення. Налаштування читаються із заголовка,
 * тому потрібен лише пароль (якщо повідомлення шифрувалось).
 */
function extract_message(img, key = '') {
  const read = (iter, nBytes) => {
    const bits = [];
    for (let i = 0; i < nBytes * 8; i++) {
      const n = iter.next();
      if (n.done) return null;
      const [idx, pos] = n.value;
      bits.push((img.data[idx] >> pos) & 1);
    }
    return bitsToBytes(bits);
  };

  const header = read(slots(img, { channels: ['R', 'G', 'B'], bits: 1 }, 0), HEADER_BYTES);
  if (!header || header[0] !== MAGIC[0] || header[1] !== MAGIC[1] || header[2] !== MAGIC[2]) {
    return { found: false, reason: 'Маркер початку «ZI3» не знайдено - прихованого повідомлення цією програмою немає.' };
  }
  const config = unpackConfig(header[3]);
  const length = bytesToU32(header.slice(4, 8));
  const cap = capacity(img.width, img.height, config);
  if (length > cap) return { found: false, reason: 'Заголовок пошкоджений: довжина більша за місткість.', config };

  const body = read(slots(img, config, HEADER_PIXELS), length + 4 + END_MARK.length);
  const data = body.slice(0, length);
  const crcStored = bytesToU32(body.slice(length, length + 4));
  const endOk = END_MARK.every((b, i) => body[length + 4 + i] === b);
  const crcOk = crc32(data) === crcStored;

  let bytes = data, keyUsed = false;
  if (config.encrypted && key) { bytes = vigenereBytes(data, key, true); keyUsed = true; }
  const text = bytesToText(bytes);

  return {
    found: true, config, length, crcOk, endOk, keyUsed,
    needKey: config.encrypted && !key,
    text,                 // null, якщо байти не складаються в текст (наприклад, неправильний пароль)
    rawHex: data.slice(0, 64).map(toHex).join(' '),
    header
  };
}

// ---------------------------------------------------------------------------
// Порівняння оригіналу і стегоконтейнера
// ---------------------------------------------------------------------------

function compareImages(a, b) {
  if (a.width !== b.width || a.height !== b.height) throw new Error('Різні розміри зображень.');
  const n = a.width * a.height;
  const perChannel = [0, 0, 0];
  let pixels = 0, maxDiff = 0, sq = 0;
  let minX = Infinity, minY = Infinity, maxX = -1, maxY = -1;
  for (let p = 0; p < n; p++) {
    let any = false;
    for (let c = 0; c < 3; c++) {
      const d = Math.abs(a.data[p * 4 + c] - b.data[p * 4 + c]);
      if (d) {
        perChannel[c]++; any = true; sq += d * d;
        if (d > maxDiff) maxDiff = d;
      }
    }
    if (any) {
      pixels++;
      const x = p % a.width, y = (p / a.width) | 0;
      if (x < minX) minX = x; if (x > maxX) maxX = x;
      if (y < minY) minY = y; if (y > maxY) maxY = y;
    }
  }
  const mse = sq / (n * 3);
  return {
    total: n, pixels, share: pixels / n, perChannel, maxDiff, mse,
    psnr: mse === 0 ? Infinity : 10 * Math.log10(255 * 255 / mse),
    box: pixels ? { x0: minX, y0: minY, x1: maxX, y1: maxY } : null
  };
}

// ---------------------------------------------------------------------------
// Пошук прихованого: бітові площини, гістограми, атака хі-квадрат
// ---------------------------------------------------------------------------

/** Бітова площина: білий піксель - біт 1, чорний - біт 0. channel: 0,1,2 або -1 (усі три як колір). */
function bitPlane(img, channel, bit) {
  const out = new Uint8ClampedArray(img.width * img.height * 4);
  for (let i = 0; i < img.data.length; i += 4) {
    if (channel < 0) {
      for (let c = 0; c < 3; c++) out[i + c] = ((img.data[i + c] >> bit) & 1) * 255;
    } else {
      const v = ((img.data[i + channel] >> bit) & 1) * 255;
      out[i] = out[i + 1] = out[i + 2] = v;
    }
    out[i + 3] = 255;
  }
  return { width: img.width, height: img.height, data: out };
}

function histograms(img) {
  const h = [new Array(256).fill(0), new Array(256).fill(0), new Array(256).fill(0)];
  for (let i = 0; i < img.data.length; i += 4) {
    h[0][img.data[i]]++; h[1][img.data[i + 1]]++; h[2][img.data[i + 2]]++;
  }
  return h;
}

// Регуляризована неповна гамма-функція P(a, x) - потрібна для розподілу хі-квадрат
function gammaP(a, x) {
  if (x <= 0) return 0;
  const lnGamma = z => {
    const g = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
    let y = z, t = z + 5.5; t -= (z + 0.5) * Math.log(t);
    let s = 1.000000000190015;
    for (const c of g) s += c / ++y;
    return -t + Math.log(2.5066282746310005 * s / z);
  };
  if (x < a + 1) { // ряд
    let ap = a, sum = 1 / a, del = sum;
    for (let n = 0; n < 500; n++) { ap++; del *= x / ap; sum += del; if (Math.abs(del) < Math.abs(sum) * 1e-12) break; }
    return sum * Math.exp(-x + a * Math.log(x) - lnGamma(a));
  }
  // ланцюговий дріб
  let b = x + 1 - a, c = 1 / 1e-300, d = 1 / b, h = d;
  for (let i = 1; i < 500; i++) {
    const an = -i * (i - a); b += 2;
    d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300;
    c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300;
    d = 1 / d; const del = d * c; h *= del;
    if (Math.abs(del - 1) < 1e-12) break;
  }
  return 1 - Math.exp(-x + a * Math.log(x) - lnGamma(a)) * h;
}

/**
 * Атака хі-квадрат (Westfeld, Pfitzmann, 1999).
 * Запис у молодший біт вирівнює кількість значень у парах (2k, 2k+1).
 * Зображення ділиться на смуги в тому порядку, в якому йде запис (рядок за рядком),
 * і для кожної смуги рахуємо, наскільки пари "підозріло рівні":
 * p близько 1 - схоже на LSB-вбудовування, p близько 0 - звичайне фото.
 * steps - на скільки смуг ділити зображення.
 */
function chiSquareAttack(img, steps = 100) {
  const n = img.width * img.height;
  const curve = [];
  let p0 = 0;
  for (let s = 1; s <= steps; s++) {
    const p1 = Math.round(n * s / steps);
    const counts = new Array(768).fill(0);
    for (let p = p0; p < p1; p++) {
      counts[img.data[p * 4]]++; counts[256 + img.data[p * 4 + 1]]++; counts[512 + img.data[p * 4 + 2]]++;
    }
    p0 = p1;
    let chi = 0, k = 0;
    for (let i = 0; i < 768; i += 2) {
      const expected = (counts[i] + counts[i + 1]) / 2;
      if (expected < 5) continue;            // замало даних у парі
      chi += (counts[i] - expected) ** 2 / expected;
      k++;
    }
    const prob = k > 1 ? 1 - gammaP((k - 1) / 2, chi / 2) : 0;
    curve.push({ share: s / steps, p: prob });
  }
  return curve;
}

/** Частка одиниць у молодшому біті кожного каналу (для звичайних фото ~0.5). */
function lsbOnes(img) {
  const ones = [0, 0, 0];
  for (let i = 0; i < img.data.length; i += 4) for (let c = 0; c < 3; c++) ones[c] += img.data[i + c] & 1;
  const n = img.width * img.height;
  return ones.map(v => v / n);
}

// ---------------------------------------------------------------------------
// EXIF: читання з JPEG і очищення без перекодування
// ---------------------------------------------------------------------------

const EXIF_TAGS = {
  0x010F: 'Make', 0x0110: 'Model', 0x0112: 'Orientation', 0x0131: 'Software', 0x0132: 'DateTime',
  0x013B: 'Artist', 0x013C: 'HostComputer', 0x8298: 'Copyright', 0x8769: 'ExifIFD', 0x8825: 'GPSIFD',
  0x829A: 'ExposureTime', 0x829D: 'FNumber', 0x8827: 'ISO', 0x9003: 'DateTimeOriginal',
  0x9004: 'DateTimeDigitized', 0x9010: 'OffsetTime', 0x9011: 'OffsetTimeOriginal', 0x920A: 'FocalLength',
  0xA002: 'PixelXDimension', 0xA003: 'PixelYDimension', 0xA433: 'LensMake', 0xA434: 'LensModel',
  0xA420: 'ImageUniqueID', 0xA431: 'BodySerialNumber', 0x9209: 'Flash', 0xA405: 'FocalLength35mm'
};
const GPS_TAGS = {
  0x0001: 'GPSLatitudeRef', 0x0002: 'GPSLatitude', 0x0003: 'GPSLongitudeRef', 0x0004: 'GPSLongitude',
  0x0005: 'GPSAltitudeRef', 0x0006: 'GPSAltitude', 0x0007: 'GPSTimeStamp', 0x001D: 'GPSDateStamp',
  0x0010: 'GPSImgDirectionRef', 0x0011: 'GPSImgDirection', 0x001B: 'GPSProcessingMethod'
};

/** Розбирає EXIF з JPEG (Uint8Array). Повертає { tags, gps, segments } або { tags: null }. */
function parseExif(buf) {
  const segments = [];
  if (buf[0] !== 0xFF || buf[1] !== 0xD8) return { tags: null, segments, notJpeg: true };
  let pos = 2, tiff = null;
  while (pos + 4 <= buf.length && buf[pos] === 0xFF) {
    const marker = buf[pos + 1];
    if (marker === 0xDA || marker === 0xD9) break; // далі йдуть самі дані зображення
    const len = (buf[pos + 2] << 8) | buf[pos + 3];
    const name = marker >= 0xE0 && marker <= 0xEF ? 'APP' + (marker - 0xE0) : marker === 0xFE ? 'COM' : 'FF' + toHex(marker);
    let kind = '';
    if (marker === 0xE1) {
      const sig = String.fromCharCode(...buf.slice(pos + 4, pos + 10));
      if (sig.startsWith('Exif')) { kind = 'EXIF'; tiff = pos + 10; }
      else if (String.fromCharCode(...buf.slice(pos + 4, pos + 33)).includes('ns.adobe.com/xap')) kind = 'XMP';
    } else if (marker === 0xE2) kind = 'ICC/MPF';
    else if (marker === 0xED) kind = 'IPTC';
    else if (marker === 0xE0) kind = 'JFIF';
    segments.push({ name, kind, offset: pos, length: len + 2 });
    pos += 2 + len;
  }
  if (tiff === null) return { tags: null, segments };

  const le = buf[tiff] === 0x49; // "II" - little endian, "MM" - big endian
  const u16 = o => le ? buf[o] | (buf[o + 1] << 8) : (buf[o] << 8) | buf[o + 1];
  const u32 = o => le ? (buf[o] | (buf[o + 1] << 8) | (buf[o + 2] << 16) | (buf[o + 3] << 24)) >>> 0
                      : ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]) >>> 0;
  const SIZES = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };

  const readValue = (type, count, valOff) => {
    const size = SIZES[type] || 1;
    const off = size * count > 4 ? tiff + u32(valOff) : valOff;
    if (off + size * count > buf.length) return null;
    if (type === 2) return String.fromCharCode(...buf.slice(off, off + count)).replace(/\0+$/, '').trim();
    const vals = [];
    for (let i = 0; i < Math.min(count, 16); i++) {
      const o = off + i * size;
      if (type === 3) vals.push(u16(o));
      else if (type === 4 || type === 9) vals.push(u32(o));
      else if (type === 5 || type === 10) { const d = u32(o + 4); vals.push(d ? u32(o) / d : 0); }
      else vals.push(buf[o]);
    }
    if (type === 7) return vals.every(v => v >= 32 && v < 127) ? String.fromCharCode(...vals) : vals.length + ' байт';
    return count === 1 ? vals[0] : vals;
  };

  const readIfd = (start, dict, into) => {
    if (start < tiff || start + 2 > buf.length) return;
    const n = u16(start);
    for (let i = 0; i < n; i++) {
      const e = start + 2 + i * 12;
      if (e + 12 > buf.length) break;
      const tag = u16(e), type = u16(e + 2), count = u32(e + 4);
      const name = dict[tag];
      if (!name) continue;
      into[name] = readValue(type, count, e + 8);
      if (name === 'ExifIFD' || name === 'GPSIFD') into[name] = tiff + u32(e + 8);
    }
  };

  const tags = {};
  readIfd(tiff + u32(tiff + 4), EXIF_TAGS, tags);
  if (tags.ExifIFD) readIfd(tags.ExifIFD, EXIF_TAGS, tags);
  const gps = {};
  if (tags.GPSIFD) readIfd(tags.GPSIFD, GPS_TAGS, gps);
  delete tags.ExifIFD; delete tags.GPSIFD;

  const dms = v => Array.isArray(v) ? v[0] + v[1] / 60 + v[2] / 3600 : null;
  if (gps.GPSLatitude && gps.GPSLongitude) {
    gps.lat = dms(gps.GPSLatitude) * (gps.GPSLatitudeRef === 'S' ? -1 : 1);
    gps.lon = dms(gps.GPSLongitude) * (gps.GPSLongitudeRef === 'W' ? -1 : 1);
  }
  return { tags, gps, segments };
}

/**
 * Прибирає з JPEG сегменти з метаданими (EXIF, XMP, IPTC, коментарі),
 * не чіпаючи стиснених даних зображення - тобто якість не втрачається.
 * Профіль кольору (APP2 ICC) і JFIF (APP0) залишаються.
 */
function stripJpegMetadata(buf) {
  const { segments, notJpeg } = parseExif(buf);
  if (notJpeg) return null;
  const drop = segments.filter(s => s.name === 'APP1' || s.name === 'APP13' || s.name === 'COM' ||
    (s.name.startsWith('APP') && !['APP0', 'APP2', 'APP14'].includes(s.name)));
  const parts = [];
  let pos = 0;
  for (const s of drop) { parts.push(buf.slice(pos, s.offset)); pos = s.offset + s.length; }
  parts.push(buf.slice(pos));
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return { bytes: out, removed: drop };
}

if (typeof module !== 'undefined') {
  module.exports = {
    MAGIC, END_MARK, HEADER_PIXELS, textToBytes, bytesToText, bytesToBits, bitsToBytes, toBin, toHex,
    explainText, crc32, vigenereBytes, capacity, hide_message, fill_random, extract_message, compareImages,
    bitPlane, histograms, chiSquareAttack, gammaP, lsbOnes, parseExif, stripJpegMetadata, normalizeOptions
  };
}
