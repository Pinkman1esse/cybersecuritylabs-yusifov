/*
 * test.js - перевірка steg.js без браузера: node test.js
 * Зображення тут штучне (градієнт із шумом), але функції ті самі, що й у застосунку.
 */
const S = require('./steg.js');

let passed = 0, failed = 0;
// відмінювання після числа: 53 байти, 171 піксель
function plural(n, one, few, many) {
  const a = n % 100, b = a % 10;
  return n + ' ' + (a > 10 && a < 20 ? many : b === 1 ? one : b >= 2 && b <= 4 ? few : many);
}
function check(name, cond) {
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name); }
}

// псевдовипадкові числа з фіксованим зерном, щоб тест завжди давав той самий результат
let seed = 17102005;
const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;

function makeImage(w, h) {
  const data = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const i = (y * w + x) * 4;
    data[i] = 40 + x * 150 / w + rnd() * 12;
    data[i + 1] = 90 + y * 100 / h + rnd() * 12;
    data[i + 2] = 160 - x * 60 / w + rnd() * 12;
    data[i + 3] = 255;
  }
  return { width: w, height: h, data };
}

const img = makeImage(320, 240);
const secret = 'Юсіфов Айхан Аділ огли, 17.10.2005';

console.log('1. Текст -> біти -> текст');
const bytes = S.textToBytes(secret);
check(`"${secret}" = ${plural(bytes.length, 'байт', 'байти', 'байтів')} UTF-8`, bytes.length === 53);
check('біти назад у той самий текст', S.bytesToText(S.bitsToBytes(S.bytesToBits(bytes))) === secret);
check('літера «Ю» = D0 AE = 11010000 10101110', S.explainText('Ю')[0].bin === '11010000 10101110');

console.log('2. hide_message / extract_message');
const r = S.hide_message(img, secret, { channels: 'RGB', bits: 1 });
const ex = S.extract_message(r.image);
check('текст витягнуто без змін', ex.found && ex.text === secret);
check('CRC-32 і маркер кінця збігаються', ex.crcOk && ex.endOk);
check('оригінал не змінено', S.extract_message(img).found === false);
const cmp = S.compareImages(img, r.image);
check(`змінено ${plural(cmp.pixels, 'піксель', 'пікселі', 'пікселів')} з ${cmp.total}, max різниця ${cmp.maxDiff}`, cmp.maxDiff === 1 && cmp.pixels < 200);
check(`PSNR = ${cmp.psnr.toFixed(1)} дБ (> 60)`, cmp.psnr > 60);

console.log('3. Шифрування паролем');
const enc = S.hide_message(img, secret, { channels: 'RGB', bits: 1, key: 'кава' });
check('з правильним паролем', S.extract_message(enc.image, 'кава').text === secret);
const wrong = S.extract_message(enc.image, 'чай');
check('з неправильним паролем тексту не видно', wrong.text !== secret);
check('без пароля програма просить ключ', S.extract_message(enc.image).needKey === true);
check('дата теж зашифрована (байти в контейнері не містять "2005")', !S.bytesToText(S.vigenereBytes(S.textToBytes(secret), 'кава'))?.includes('2005'));

console.log('4. Інші канали і кількість бітів');
for (const [ch, bits] of [['B', 1], ['RG', 2], ['RGB', 4]]) {
  const t = S.hide_message(img, secret, { channels: ch, bits });
  const e = S.extract_message(t.image);
  check(`канали ${ch}, бітів ${bits}: витягнуто, max різниця ${S.compareImages(img, t.image).maxDiff}`, e.text === secret);
}
const hi = S.hide_message(img, secret, { highBit: true });
check(`старший біт: max різниця ${S.compareImages(img, hi.image).maxDiff} (помітно)`, S.compareImages(img, hi.image).maxDiff === 128);

console.log('5. Місткість');
const cap = S.capacity(img.width, img.height, { channels: 'RGB', bits: 1 });
check(`320×240, RGB, 1 біт: ${plural(cap, 'байт', 'байти', 'байтів')}`, cap === Math.floor((320 * 240 - S.HEADER_PIXELS) * 3 / 8) - 8);
let err = '';
try { S.hide_message(img, 'x'.repeat(cap + 1)); } catch (e) { err = e.message; }
check('завеликий текст відхиляється', err.startsWith('Повідомлення не вміщується'));

console.log('6. Атака хі-квадрат');
check('P(1/2, 3.84/2) ≈ 0.95 (таблиця хі-квадрат, 1 ступінь)', Math.abs(S.gammaP(0.5, 1.92) - 0.95) < 0.001);
const clean = S.chiSquareAttack(img, 10);
const full = S.fill_random(img, { channels: 'RGB', bits: 1 });
const half = S.chiSquareAttack(S.fill_random(img, { channels: 'RGB', bits: 1 }, 0.5).image, 10);
const attacked = S.chiSquareAttack(full.image, 10);
check(`чисте зображення: p = ${clean[9].p.toFixed(3)}`, clean[9].p < 0.5);
check(`заповнене на 100%: p = ${attacked[9].p.toFixed(3)}`, attacked[9].p > 0.9);
check(`заповнене на 50%: на 40% зображення p = ${half[3].p.toFixed(3)}, на 100% p = ${half[9].p.toFixed(3)}`, half[3].p > 0.9 && half[9].p < 0.5);

console.log(`\nУсього: ${passed} пройдено, ${failed} не пройдено`);
process.exit(failed ? 1 : 0);
