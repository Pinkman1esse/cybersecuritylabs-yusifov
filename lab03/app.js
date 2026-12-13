/*
 * app.js - інтерфейс "Тайника": завантаження фото, приховування, витягування,
 * порівняння, пошук тайників і метадані. Уся логіка стеганографії - у steg.js.
 */

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const kb = n => n < 1024 ? n + ' Б' : n < 1048576 ? (n / 1024).toFixed(1) + ' КБ' : (n / 1048576).toFixed(2) + ' МБ';
const fmt = n => n.toLocaleString('uk-UA');
/** Відмінювання після числа: plural(53, 'байт', 'байти', 'байтів') -> '53 байти' */
function plural(n, one, few, many) {
  const a = Math.abs(n) % 100, b = a % 10;
  const w = a > 10 && a < 20 ? many : b === 1 ? one : b >= 2 && b <= 4 ? few : many;
  return fmt(n) + ' ' + w;
}
const BYTES = n => plural(n, 'байт', 'байти', 'байтів');
const BITS = n => plural(n, 'біт', 'біти', 'бітів');
const PIXELS = n => plural(n, 'піксель', 'пікселі', 'пікселів');

const state = {
  orig: null, origName: '', origFile: null, origPngBlob: null,
  stego: null, stegoBlob: null, stegoResult: null,
  cmpA: null, cmpB: null, cmpNames: ['', ''], cmpSizes: [0, 0],
  searchImg: null, plane: { c: -1, b: 0 },
  metaFile: null, metaBytes: null
};

// ---------------------------------------------------------------------------
// Робота із зображеннями
// ---------------------------------------------------------------------------

/** Читає файл у пікселі. Без перетворення кольорів, щоб значення були точні. */
async function loadImage(file) {
  const bmp = await createImageBitmap(file, { imageOrientation: 'from-image', premultiplyAlpha: 'none', colorSpaceConversion: 'none' });
  const c = document.createElement('canvas');
  c.width = bmp.width; c.height = bmp.height;
  const ctx = c.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bmp, 0, 0);
  const d = ctx.getImageData(0, 0, c.width, c.height);
  return { width: d.width, height: d.height, data: d.data };
}

function draw(canvas, img) {
  canvas.width = img.width; canvas.height = img.height;
  canvas.getContext('2d').putImageData(new ImageData(new Uint8ClampedArray(img.data), img.width, img.height), 0, 0);
}

/** Зображення в PNG (без втрат - інакше молодші біти зникнуть). */
function toPng(img) {
  const c = document.createElement('canvas');
  draw(c, img);
  return new Promise(res => c.toBlob(res, 'image/png'));
}

function download(blob, name) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

const baseName = n => n.replace(/\.[^.]+$/, '');

/** Підключає поле вибору файлу і перетягування до однієї функції. */
function bindDrop(dropId, inputId, handler) {
  const drop = $(dropId), input = $(inputId);
  input.addEventListener('change', () => input.files[0] && handler(input.files[0]));
  if (!drop) return;
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); e.dataTransfer.files[0] && handler(e.dataTransfer.files[0]); });
}

// ---------------------------------------------------------------------------
// Налаштування з лівої колонки
// ---------------------------------------------------------------------------

function readOptions() {
  return {
    channels: [...document.querySelectorAll('#chPick .active')].map(b => b.dataset.ch).join(''),
    bits: +document.querySelector('#bitPick .active').dataset.bits,
    key: $('password').value,
    highBit: $('highBit').checked
  };
}

function updateCapacity() {
  if (!state.orig) return;
  const o = readOptions();
  const cap = capacity(state.orig.width, state.orig.height, o);
  const need = textToBytes($('message').value).length;
  const share = cap ? need / cap : 1;
  $('capFill').style.width = Math.min(100, Math.max(share * 100, need ? 0.6 : 0)) + '%';
  $('capFill').classList.toggle('over', need > cap);
  $('capText').innerHTML = `Місткість: <b>${BYTES(cap)}</b><br>Повідомлення: <b>${BYTES(need)}</b> (${(share * 100).toFixed(share < 0.01 ? 4 : 1)}%)`;
}

// ---------------------------------------------------------------------------
// Вкладка «Сховати»
// ---------------------------------------------------------------------------

async function onHideFile(file) {
  $('errHide').classList.add('hidden');
  try {
    state.orig = await loadImage(file);
  } catch (e) {
    $('infoHide').textContent = 'Не вдалося відкрити файл як зображення.'; return;
  }
  state.origName = file.name; state.origFile = file;
  state.origPngBlob = await toPng(state.orig);
  state.stego = null; state.stegoBlob = null;
  draw($('cvOrig'), state.orig);
  const s = $('cvStego'); s.width = 1; s.height = 1;
  $('stampSame').classList.add('hidden');
  $('steps').classList.add('hidden');
  $('infoHide').textContent = `${file.name} · ${state.orig.width}×${state.orig.height} · ${kb(file.size)} · ${file.type || 'невідомий тип'}`;
  ['doHide', 'doFill', 'saveOrig'].forEach(id => $(id).disabled = false);
  $('saveStego').disabled = true;
  updateCapacity();
}

async function afterHide(result) {
  state.stegoResult = result;
  state.stego = result.image;
  draw($('cvStego'), state.stego);
  state.stegoBlob = await toPng(state.stego);
  $('saveStego').disabled = false; $('useStego').disabled = false;
  const cmp = compareImages(state.orig, state.stego);
  const stamp = $('stampSame');
  stamp.classList.remove('hidden');
  stamp.textContent = cmp.psnr > 45 ? 'на око те саме' : 'різницю видно!';
  stamp.style.color = stamp.style.borderColor = cmp.psnr > 45 ? '' : 'var(--red)';
  setCompare(state.orig, state.stego, ['оригінал', 'стегоконтейнер'], [state.origFile.size, state.stegoBlob.size]);
}

async function doHide() {
  $('errHide').classList.add('hidden');
  const text = $('message').value;
  if (!text) { showErr('Введіть текст у полі «Текст, який сховати».'); return; }
  try {
    const r = hide_message(state.orig, text, readOptions());
    await afterHide(r);
    renderSteps(text, r);
  } catch (e) { showErr(e.message); }
}

async function doFill() {
  $('errHide').classList.add('hidden');
  try {
    const r = fill_random(state.orig, readOptions());
    await afterHide(r);
    $('steps').classList.add('hidden');
    $('infoHide').textContent += ` · заповнено ${BYTES(r.frame.dataBytes)} випадкових даних`;
  } catch (e) { showErr(e.message); }
}

function showErr(m) { $('errHide').textContent = m; $('errHide').classList.remove('hidden'); }

function renderSteps(text, r) {
  $('steps').classList.remove('hidden');
  const chars = explainText(text);
  const shown = chars.slice(0, 10);
  $('s1table').querySelector('tbody').innerHTML = shown.map(c =>
    `<tr><td class="mono">${c.ch === ' ' ? '␣' : esc(c.ch)}</td><td class="mono">${c.hex}</td><td class="mono">${c.bin}</td></tr>`).join('') +
    (chars.length > shown.length ? `<tr><td colspan="3" class="muted">… ще ${chars.length - shown.length} символів</td></tr>` : '');
  const nBytes = r.frame.plainBytes;
  $('s1sum').textContent = `${plural(chars.length, 'символ', 'символи', 'символів')} = ${BYTES(nBytes)} = ${BITS(nBytes * 8)}. Кирилиця займає 2 байти, цифри та пробіли - 1.`;

  const h = r.frame.header.map(toHex);
  const d = r.frame.body.slice(0, r.frame.dataBytes);
  const crc = r.frame.body.slice(r.frame.dataBytes, r.frame.dataBytes + 4).map(toHex).join(' ');
  const enc = readOptions().key ? ', зашифровано паролем' : '';
  $('s2frame').innerHTML = `
    <div class="f-mark">ZI3<small>${h.slice(0, 3).join(' ')}</small></div>
    <div>налашт.<small>${h[3]}</small></div>
    <div>довжина<small>${h.slice(4).join(' ')} = ${r.frame.dataBytes}</small></div>
    <div class="f-data">дані${enc}<small>${d.slice(0, 10).map(toHex).join(' ')}${d.length > 10 ? ' …' : ''}</small></div>
    <div class="f-crc">CRC-32<small>${crc}</small></div>
    <div class="f-mark">#END<small>23 45 4E 44</small></div>`;

  $('s3table').querySelector('tbody').innerHTML = r.trace.slice(0, 12).map(t => {
    const binBefore = toBin(t.before), binAfter = toBin(t.after), i = 7 - t.pos;
    const mark = (s, flip) => s.slice(0, i) + `<b class="${flip ? 'flip' : ''}">${s[i]}</b>` + s.slice(i + 1);
    const ch = t.before !== t.after;
    return `<tr><td class="mono">(${t.x}, ${t.y})</td><td class="mono">${t.channel}</td>
      <td class="mono bin">${mark(binBefore, false)} = ${t.before}</td><td class="mono">${t.bit}</td>
      <td class="mono bin">${mark(binAfter, ch)} = ${t.after}</td><td>${ch ? '<span class="bad">±1</span>' : '<span class="muted">без змін</span>'}</td></tr>`;
  }).join('');
  const s = r.stats;
  $('s3sum').innerHTML = `Записано <b>${BITS(s.bitsWritten)}</b> у <b>${PIXELS(s.pixelsUsed)}</b>. Змінилось лише <b>${fmt(s.valuesChanged)}</b> значень (${(s.valuesChanged / s.bitsWritten * 100).toFixed(0)}%) - в інших молодший біт уже збігався з потрібним.`;

  // піксель із середини фото: що буде, якщо змінити молодший і старший біт червоного каналу
  const img = state.orig, p = ((img.height >> 1) * img.width + (img.width >> 1)) * 4;
  const [R, G, B] = [img.data[p], img.data[p + 1], img.data[p + 2]];
  const lo = R ^ 1, hi = R ^ 128;
  const sw = r => `<i style="background: rgb(${r},${G},${B})"></i>`;
  $('s4why').innerHTML = `
    <div><b>Молодший біт (біт 0)</b>
      <div class="swatches">${sw(R)} → ${sw(lo)}</div>
      <span class="mono">R: ${toBin(R)} = ${R} → ${toBin(lo)} = ${lo}</span><br>
      <span class="muted">Зміна на 1 з 255 (≈0,4%). Око такого не розрізняє, а в шумі фото це губиться.</span></div>
    <div><b>Старший біт (біт 7)</b>
      <div class="swatches">${sw(R)} → ${sw(hi)}</div>
      <span class="mono">R: ${toBin(R)} = ${R} → ${toBin(hi)} = ${hi}</span><br>
      <span class="muted">Зміна на 128 (50% діапазону) - колір пікселя стає зовсім іншим.</span></div>`;
}

// ---------------------------------------------------------------------------
// Вкладка «Витягти»
// ---------------------------------------------------------------------------

let extractImg = null, extractName = '';
async function onExtractFile(file) {
  try { extractImg = await loadImage(file); } catch (e) { $('infoExtract').textContent = 'Не вдалося відкрити файл.'; return; }
  extractName = file.name;
  $('infoExtract').textContent = `${file.name} · ${extractImg.width}×${extractImg.height} · ${kb(file.size)}`;
  $('doExtract').disabled = false;
  $('extractOut').innerHTML = '';
}

function doExtract() {
  if (!extractImg) return;
  const r = extract_message(extractImg, $('password').value);
  if (!r.found) {
    $('extractOut').innerHTML = `<div class="verdict-box"><b>Нічого не знайдено.</b><br>${esc(r.reason)}</div>`;
    return;
  }
  const c = r.config;
  const rows = [
    ['Маркер початку', '<span class="ok">ZI3 ✓</span>'],
    ['Налаштування', `канали ${c.channels.join('')}, ${c.highBit ? 'старший біт' : c.bits + ' молодш. біт(и)'}, ${c.encrypted ? 'зашифровано' : 'без шифрування'}`],
    ['Довжина', BYTES(r.length)],
    ['CRC-32', r.crcOk ? '<span class="ok">збігається ✓</span>' : '<span class="bad">не збігається ✗</span>'],
    ['Маркер кінця', r.endOk ? '<span class="ok">#END ✓</span>' : '<span class="bad">не знайдено ✗</span>'],
    ['Перші байти', `<span class="mono">${r.rawHex}</span>`]
  ];
  let body;
  if (r.needKey) body = `<p class="bad">Повідомлення зашифроване. Введіть пароль у лівій колонці і натисніть «Витягти» ще раз.</p>`;
  else if (r.text === null) body = `<p class="bad">Байти не складаються в текст - пароль неправильний.</p>`;
  else body = `<div class="secret">${esc(r.text)}</div>`;
  $('extractOut').innerHTML = `
    <div class="verdict-box"><b>${r.text !== null && !r.needKey && r.crcOk ? 'Повідомлення витягнуто, воно ціле.' : 'Тайник знайдено.'}</b> <span class="muted">${esc(extractName)}</span></div>
    ${body}
    <table class="facts"><tbody>${rows.map(([a, b]) => `<tr><td>${a}</td><td>${b}</td></tr>`).join('')}</tbody></table>`;
}

// ---------------------------------------------------------------------------
// Вкладка «Порівняти»
// ---------------------------------------------------------------------------

function setCompare(a, b, names, sizes) {
  state.cmpA = a; state.cmpB = b; state.cmpNames = names; state.cmpSizes = sizes;
  renderCompare();
}

async function onCmpFile(which, file) {
  try {
    const img = await loadImage(file);
    if (which === 'A') { state.cmpA = img; state.cmpNames[0] = file.name; state.cmpSizes[0] = file.size; }
    else { state.cmpB = img; state.cmpNames[1] = file.name; state.cmpSizes[1] = file.size; }
    renderCompare();
  } catch (e) { $('compareOut').innerHTML = `<p class="err">Не вдалося відкрити ${esc(file.name)}.</p>`; }
}

function renderCompare() {
  const { cmpA: a, cmpB: b } = state;
  $('cmpNames').textContent = state.cmpNames.filter(Boolean).join(' ↔ ');
  if (!a || !b) { $('compareOut').innerHTML = '<p class="muted">Потрібні два зображення.</p>'; return; }
  if (a.width !== b.width || a.height !== b.height) {
    $('compareOut').innerHTML = `<p class="err">Різні розміри: ${a.width}×${a.height} і ${b.width}×${b.height}.</p>`; return;
  }
  const r = compareImages(a, b);
  const pngNote = state.origPngBlob && state.cmpNames[0] === 'оригінал'
    ? `<br><small class="muted">оригінал, збережений як PNG без тексту: ${kb(state.origPngBlob.size)}</small>` : '';
  const rows = [
    ['Розмір зображення', `${a.width}×${a.height} = ${PIXELS(r.total)}`],
    ['Розмір файлу', `${state.cmpNames[0]}: ${kb(state.cmpSizes[0])} → ${state.cmpNames[1]}: ${kb(state.cmpSizes[1])}${pngNote}`],
    ['Змінено пікселів', `${fmt(r.pixels)} (${(r.share * 100).toFixed(r.share < 0.01 ? 4 : 2)}%)`],
    ['По каналах R / G / B', `<span style="color:var(--c-r)">${fmt(r.perChannel[0])}</span> / <span style="color:var(--c-g)">${fmt(r.perChannel[1])}</span> / <span style="color:var(--c-b)">${fmt(r.perChannel[2])}</span> значень`],
    ['Найбільша різниця', `${r.maxDiff} з 255`],
    ['MSE / PSNR', `${r.mse.toExponential(2)} / ${isFinite(r.psnr) ? r.psnr.toFixed(1) + ' дБ' : '∞ (однакові)'}`],
    ['Де зміни', r.box ? `рядки ${r.box.y0}-${r.box.y1}, стовпці ${r.box.x0}-${r.box.x1}` : 'ніде']
  ];
  $('compareOut').innerHTML = `
    <table class="facts"><tbody>${rows.map(([x, y]) => `<tr><td>${x}</td><td>${y}</td></tr>`).join('')}</tbody></table>
    <div class="diffs">
      <figure><figcaption>Карта змін (червоне - змінено)</figcaption><canvas id="cvMap"></canvas></figure>
      <figure><figcaption>Фрагмент зі змінами, ×12</figcaption><canvas id="cvZoom"></canvas></figure>
      <figure><figcaption>Той самий фрагмент: |різниця| ×80</figcaption><canvas id="cvAmp"></canvas></figure>
    </div>
    <p class="muted">PSNR вище 40 дБ вважають непомітним для ока. Для запису в 1 молодший біт різниця кожного значення не більша за 1.</p>`;
  drawDiffMap($('cvMap'), a, b);
  drawZoom($('cvZoom'), $('cvAmp'), a, b, r.box);
}

/** Зменшена карта: блок стає червоним, якщо в ньому змінився хоча б один піксель. */
function drawDiffMap(canvas, a, b) {
  const W = Math.min(480, a.width), k = a.width / W, H = Math.max(1, Math.round(a.height / k));
  canvas.width = W; canvas.height = H;
  const ctx = canvas.getContext('2d'), out = ctx.createImageData(W, H), hits = [];
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
    const sx = Math.min(a.width - 1, Math.floor(x * k)), sy = Math.min(a.height - 1, Math.floor(y * k));
    const i = (sy * a.width + sx) * 4;
    const g = (a.data[i] * 0.3 + a.data[i + 1] * 0.59 + a.data[i + 2] * 0.11) * 0.35 + 165;
    let hit = false;
    for (let yy = Math.floor(y * k); yy < Math.min(a.height, Math.floor((y + 1) * k) || 1) && !hit; yy++) {
      for (let xx = Math.floor(x * k); xx < Math.min(a.width, Math.ceil((x + 1) * k)) && !hit; xx++) {
        const j = (yy * a.width + xx) * 4;
        if (a.data[j] !== b.data[j] || a.data[j + 1] !== b.data[j + 1] || a.data[j + 2] !== b.data[j + 2]) hit = true;
      }
    }
    const o = (y * W + x) * 4;
    out.data[o] = out.data[o + 1] = out.data[o + 2] = g;
    out.data[o + 3] = 255;
    if (hit) hits.push([x, y]);
  }
  ctx.putImageData(out, 0, 0);
  // змінені місця малюємо крапками 6×6, інакше кілька пікселів на великому фото не видно
  ctx.fillStyle = '#e63b2e';
  for (const [x, y] of hits) ctx.fillRect(Math.min(W - 6, Math.max(0, x - 3)), Math.min(H - 6, Math.max(0, y - 3)), 6, 6);
}

function drawZoom(cz, ca, a, b, box) {
  const cw = Math.min(40, a.width), ch = Math.min(16, a.height);
  const x0 = box ? Math.min(box.x0, a.width - cw) : 0, y0 = box ? Math.min(box.y0, a.height - ch) : 0;
  const S = 12;
  for (const c of [cz, ca]) { c.width = cw * S; c.height = ch * S; }
  const z = cz.getContext('2d'), m = ca.getContext('2d');
  m.fillStyle = '#000'; m.fillRect(0, 0, ca.width, ca.height);
  for (let y = 0; y < ch; y++) for (let x = 0; x < cw; x++) {
    const i = ((y0 + y) * a.width + x0 + x) * 4;
    z.fillStyle = `rgb(${b.data[i]},${b.data[i + 1]},${b.data[i + 2]})`;
    z.fillRect(x * S, y * S, S, S);
    const d = [0, 1, 2].map(c => Math.min(255, Math.abs(a.data[i + c] - b.data[i + c]) * 80));
    if (d[0] || d[1] || d[2]) {
      m.fillStyle = `rgb(${d[0]},${d[1]},${d[2]})`; m.fillRect(x * S, y * S, S, S);
      z.strokeStyle = '#e63b2e'; z.lineWidth = 2; z.strokeRect(x * S + 1, y * S + 1, S - 2, S - 2);
    }
  }
}

// ---------------------------------------------------------------------------
// Вкладка «Пошук»
// ---------------------------------------------------------------------------

async function onSearchFile(file) {
  try { state.searchImg = await loadImage(file); } catch (e) { $('infoSearch').textContent = 'Не вдалося відкрити файл.'; return; }
  const img = state.searchImg;
  $('infoSearch').textContent = `${file.name} · ${img.width}×${img.height} · ${kb(file.size)} · ${file.type || ''}`;
  $('searchOut').classList.remove('hidden');

  const ex = extract_message(img, $('password').value);
  const curve = chiSquareAttack(img, 100);
  const ones = lsbOnes(img);
  const hot = curve.filter(c => c.p > 0.95);
  let firstCold = curve.findIndex(c => c.p < 0.5);
  if (firstCold < 0) firstCold = 100;

  let verdict;
  if (ex.found) {
    verdict = `<b>Знайдено тайник формату «Тайник».</b><br>` +
      (ex.needKey ? 'Повідомлення зашифроване - потрібен пароль.' : ex.text !== null ? `Текст: <span class="mono">${esc(ex.text)}</span>` : 'Пароль неправильний.');
  } else if (hot.length >= 3 && curve[0].p > 0.95) {
    verdict = `<b>Підозра на LSB-вбудовування.</b><br>Маркера «ZI3» немає, але у верхніх ~${firstCold}% зображення значення в парах вирівняні (p > 0,95 у ${hot.length} смугах зі 100).`;
  } else {
    verdict = `<b>Ознак LSB-тайника не виявлено.</b><br>Маркера «ZI3» немає, атака хі-квадрат не бачить вирівнювання пар (p > 0,95 лише в ${hot.length} смугах зі 100). Коротке повідомлення цим методом не помітне, тож це не гарантія.`;
  }
  $('searchVerdict').innerHTML = verdict +
    `<br><span class="muted">Хі-квадрат: p > 0,95 у ${hot.length} смугах зі 100. Частка одиниць у молодшому біті R / G / B: ${ones.map(v => v.toFixed(3)).join(' / ')}</span>`;

  drawChi(curve);
  drawHist(histograms(img));
  drawPlane();
}

function drawPlane() {
  const img = state.searchImg;
  if (!img) return;
  draw($('cvPlane'), bitPlane(img, state.plane.c, state.plane.b));
}

function drawChi(curve) {
  const W = 420, H = 200, L = 34, B = 22, T = 10;
  const x = s => L + s * (W - L - 8), y = p => T + (1 - p) * (H - T - B);
  const pts = curve.map(c => `${x(c.share).toFixed(1)},${y(c.p).toFixed(1)}`).join(' ');
  $('chiChart').innerHTML = `
    <line x1="${L}" y1="${y(0.95)}" x2="${W - 8}" y2="${y(0.95)}" stroke="#e63b2e" stroke-dasharray="4 3"/>
    <text x="${W - 12}" y="${y(0.95) - 4}" text-anchor="end" fill="#e63b2e">0,95</text>
    <line x1="${L}" y1="${T}" x2="${L}" y2="${H - B}" stroke="#111" stroke-width="2"/>
    <line x1="${L}" y1="${H - B}" x2="${W - 8}" y2="${H - B}" stroke="#111" stroke-width="2"/>
    <text x="${L - 6}" y="${y(1) + 4}" text-anchor="end">1</text><text x="${L - 6}" y="${y(0) + 4}" text-anchor="end">0</text>
    <text x="${L}" y="${H - 6}">0%</text><text x="${(L + W) / 2}" y="${H - 6}" text-anchor="middle">50%</text><text x="${W - 8}" y="${H - 6}" text-anchor="end">100%</text>
    <polyline points="${pts}" fill="none" stroke="#111" stroke-width="2"/>`;
}

function drawHist(h) {
  const W = 420, H = 160, T = 8, B = 8;
  const max = Math.max(...h.flatMap(c => c.slice(1, 255)));
  const cols = ['#e63b2e', '#2f9e44', '#2b6cd8'];
  $('histChart').innerHTML = h.map((c, ci) => {
    const pts = c.map((v, i) => `${(4 + i * (W - 8) / 255).toFixed(1)},${(H - B - Math.min(1, v / max) * (H - T - B)).toFixed(1)}`).join(' ');
    return `<polyline points="${pts}" fill="none" stroke="${cols[ci]}" stroke-width="1.3" opacity=".85"/>`;
  }).join('');
  // наскільки сусідні значення (2k, 2k+1) схожі - після повного LSB-запису пари вирівнюються
  let diff = 0, sum = 0;
  for (const c of h) for (let i = 0; i < 256; i += 2) { diff += Math.abs(c[i] - c[i + 1]); sum += c[i] + c[i + 1]; }
  $('histNote').textContent = `Середня різниця в парах (2k, 2k+1): ${(diff / sum * 100).toFixed(2)}% від кількості пікселів у парі.`;
}

// ---------------------------------------------------------------------------
// Вкладка «Метадані»
// ---------------------------------------------------------------------------

const RISKS = {
  Make: 'бренд телефона', HostComputer: 'пристрій, на якому створено файл', DateTime: 'дата зміни - зазвичай та сама, що й дата зйомки', OffsetTime: 'часовий пояс',
  Model: 'точна модель телефона - видно, наскільки він дорогий',
  Software: 'версія прошивки - за нею шукають відомі вразливості',
  DateTimeOriginal: 'коли зроблено фото - режим дня, де ви буваєте в певний час',
  OffsetTimeOriginal: 'часовий пояс', BodySerialNumber: 'серійний номер - пов\'язує всі фото з одним пристроєм',
  ImageUniqueID: 'унікальний ID - пов\'язує копії фото між собою', LensModel: 'модель камери телефона'
};

function maskCoord(v) {
  if (!$('maskGps').checked) return v.toFixed(6);
  const s = v.toFixed(6);
  return s.slice(0, s.indexOf('.') + 2) + '*****';
}

async function onMetaFile(file) {
  state.metaFile = file;
  state.metaBytes = new Uint8Array(await file.arrayBuffer());
  $('infoMeta').textContent = `${file.name} · ${kb(file.size)}`;
  $('doClean').disabled = false;
  renderMeta();
}

function metaTable(parsed) {
  const t = parsed.tags || {}, g = parsed.gps || {};
  const groups = [
    ['Пристрій', ['Make', 'Model', 'HostComputer', 'LensModel', 'BodySerialNumber', 'Software']],
    ['Час', ['DateTimeOriginal', 'DateTime', 'OffsetTimeOriginal', 'OffsetTime']],
    ['Знімок', ['PixelXDimension', 'PixelYDimension', 'ExposureTime', 'FNumber', 'ISO', 'FocalLength', 'Orientation', 'ImageUniqueID']]
  ];
  const show = v => Array.isArray(v) ? v.map(x => +x.toFixed?.(4) || x).join(', ') : typeof v === 'number' ? +v.toFixed(4) : esc(v);
  let rows = '';
  for (const [title, keys] of groups) {
    const present = keys.filter(k => t[k] !== undefined && t[k] !== null && t[k] !== '');
    if (!present.length) continue;
    rows += `<tr class="meta-group"><td colspan="3">${title}</td></tr>` +
      present.map(k => `<tr><td>${k}</td><td class="mono">${k === 'ExposureTime' && t[k] < 1 ? '1/' + Math.round(1 / t[k]) : show(t[k])}</td><td class="risk">${RISKS[k] || ''}</td></tr>`).join('');
  }
  if (g.lat !== undefined) {
    rows += `<tr class="meta-group"><td colspan="3">Геолокація</td></tr>
      <tr><td>Широта, довгота</td><td class="mono">${maskCoord(g.lat)}, ${maskCoord(g.lon)}</td><td class="risk">точне місце зйомки: якщо фото зроблене вдома - це ваша адреса (6 знаків після коми ≈ 10 см)</td></tr>` +
      (g.GPSAltitude !== undefined ? `<tr><td>Висота</td><td class="mono">${(+g.GPSAltitude).toFixed(1)} м</td><td class="risk">поверх будинку</td></tr>` : '') +
      (g.GPSDateStamp ? `<tr><td>Час GPS</td><td class="mono">${esc(g.GPSDateStamp)} ${Array.isArray(g.GPSTimeStamp) ? g.GPSTimeStamp.map(v => String(Math.floor(v)).padStart(2, '0')).join(':') : ''} UTC</td><td class="risk"></td></tr>` : '');
  } else if (Object.keys(g).length) {
    rows += `<tr class="meta-group"><td colspan="3">Геолокація</td></tr><tr><td>GPS</td><td colspan="2" class="mono">є блок GPS, але без координат</td></tr>`;
  }
  return rows;
}

function renderMeta() {
  const p = parseExif(state.metaBytes);
  if (p.notJpeg) { $('metaOut').innerHTML = '<p class="err">Це не JPEG. EXIF з телефонів зазвичай у .jpg (iPhone - .heic, його спершу треба експортувати в JPG).</p>'; return; }
  const segs = p.segments.map(s => `${s.name}${s.kind ? ' (' + s.kind + ')' : ''} - ${kb(s.length)}`).join('<br>');
  if (!p.tags) {
    $('metaOut').innerHTML = `<div class="verdict-box"><b>EXIF немає.</b> Фото не розповідає, ким, коли і де воно зроблене.</div><p class="muted">Сегменти файлу:<br>${segs}</p>`;
    return;
  }
  const nTags = Object.keys(p.tags).length + Object.keys(p.gps).length;
  $('metaOut').innerHTML = `
    <div class="verdict-box"><b>У фото ${nTags} полів метаданих${p.gps.lat !== undefined ? ', включно з координатами' : ''}.</b></div>
    <table class="facts meta-table"><thead><tr><th>Поле</th><th>Значення</th><th>Чим небезпечно</th></tr></thead><tbody>${metaTable(p)}</tbody></table>
    <p class="muted">Сегменти файлу до тіла зображення:<br>${segs}</p>`;
}

async function doClean() {
  const before = state.metaBytes, p = parseExif(before);
  const r = stripJpegMetadata(before);
  if (!r) return;
  let bytes = r.bytes, how = 'без перекодування - вирізано сегменти з метаданими, пікселі не змінені';
  // якщо фото зберігає поворот у EXIF, після очищення воно "ляже набік" - тоді перемальовуємо
  if (p.tags && p.tags.Orientation && p.tags.Orientation !== 1) {
    const img = await loadImage(state.metaFile);
    const c = document.createElement('canvas'); draw(c, img);
    bytes = new Uint8Array(await (await new Promise(res => c.toBlob(res, 'image/jpeg', 0.95))).arrayBuffer());
    how = 'перекодовано з поворотом (Orientation = ' + p.tags.Orientation + '), якість 95%';
  }
  const after = parseExif(bytes);
  const name = baseName(state.metaFile.name) + '_clean.jpg';
  download(new Blob([bytes], { type: 'image/jpeg' }), name);
  // далі на екрані - уже очищений файл
  state.metaBytes = bytes;
  $('infoMeta').textContent = `${name} · ${kb(bytes.length)}`;
  renderMeta();
  $('metaOut').insertAdjacentHTML('afterbegin', `
    <div class="verdict-box"><b>Збережено ${esc(name)}</b><br>
      Розмір: ${kb(before.length)} → ${kb(bytes.length)}. Спосіб: ${how}.<br>
      Видалено: ${r.removed.map(s => s.name + (s.kind ? ' (' + s.kind + ')' : '')).join(', ') || 'нічого'}.<br>
      Перевірка очищеного файлу: ${after.tags ? '<span class="bad">EXIF залишився</span>' : '<span class="ok">EXIF немає ✓</span>'}</div>`);
}

// ---------------------------------------------------------------------------
// Підключення подій
// ---------------------------------------------------------------------------

document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === t));
  document.querySelectorAll('.tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-' + t.dataset.tab));
}));

document.querySelectorAll('#chPick .mode-btn').forEach(b => b.addEventListener('click', () => {
  const act = document.querySelectorAll('#chPick .active');
  if (b.classList.contains('active') && act.length === 1) return; // хоча б один канал
  b.classList.toggle('active'); updateCapacity();
}));
document.querySelectorAll('#bitPick .mode-btn').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('#bitPick .mode-btn').forEach(x => x.classList.toggle('active', x === b)); updateCapacity();
}));
['message', 'password'].forEach(id => $(id).addEventListener('input', updateCapacity));
$('highBit').addEventListener('change', updateCapacity);

bindDrop('dropHide', 'fileHide', onHideFile);
bindDrop('dropExtract', 'fileExtract', onExtractFile);
bindDrop('dropSearch', 'fileSearch', onSearchFile);
bindDrop('dropMeta', 'fileMeta', onMetaFile);
bindDrop(null, 'fileA', f => onCmpFile('A', f));
bindDrop(null, 'fileB', f => onCmpFile('B', f));

$('doHide').addEventListener('click', doHide);
$('doFill').addEventListener('click', doFill);
$('saveStego').addEventListener('click', () => state.stegoBlob && download(state.stegoBlob, 'stego_' + baseName(state.origName) + '.png'));
$('saveOrig').addEventListener('click', () => state.origPngBlob && download(state.origPngBlob, 'original_' + baseName(state.origName) + '.png'));
$('doExtract').addEventListener('click', doExtract);
$('useStego').addEventListener('click', async () => {
  if (!state.stego) return;
  extractImg = state.stego; extractName = 'stego_' + baseName(state.origName) + '.png';
  $('infoExtract').textContent = `${extractName} · ${state.stego.width}×${state.stego.height} · ${kb(state.stegoBlob.size)}`;
  $('doExtract').disabled = false; doExtract();
});
$('doClean').addEventListener('click', doClean);
$('maskGps').addEventListener('change', () => state.metaBytes && renderMeta());

document.querySelectorAll('#planeCh .mode-btn').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('#planeCh .mode-btn').forEach(x => x.classList.toggle('active', x === b));
  state.plane.c = +b.dataset.c; drawPlane();
}));
document.querySelectorAll('#planeBit .mode-btn').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('#planeBit .mode-btn').forEach(x => x.classList.toggle('active', x === b));
  state.plane.b = +b.dataset.b; drawPlane();
}));
