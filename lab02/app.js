/*
 * app.js - інтерфейс "Шифрограми": ключі, шифрування, графік частот, злам
 */

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

let mode = 'enc';          // зашифрувати / розшифрувати
let freqCipher = 'caesar'; // який шифр показувати на графіку

/** Ключі з поточних полів. */
function readKeys() {
  return {
    caesarShift: parseInt($('kShift').value, 10) || 0,
    vigenereKey: $('kVig').value.trim(),
    affineA: parseInt($('kA').value, 10) || 1,
    affineB: parseInt($('kB').value, 10) || 0
  };
}

/** Перераховує ключі з особистих даних і записує їх у поля. */
function keysFromForm() {
  const k = keysFromPerson({ lastName: $('lastName').value, firstName: $('firstName').value, birthDate: $('birthDate').value });
  $('kShift').value = k.caesarShift;
  $('kVig').value = k.vigenereKey;
  $('kA').value = k.affineA;
  $('kB').value = k.affineB;
  render();
}

/** Шифрує або розшифровує текст трьома шифрами і заповнює картки й таблицю. */
function render() {
  const text = $('plain').value;
  const k = readKeys();
  const aOk = gcd(k.affineA, 26) === 1 && gcd(k.affineA, 33) === 1;
  $('aWarn').classList.toggle('hidden', aOk);
  if (!text.trim()) { $('results').innerHTML = ''; $('compare').querySelector('tbody').innerHTML = ''; return; }

  const run = {
    caesar: () => mode === 'enc' ? caesarEncrypt(text, k.caesarShift) : caesarDecrypt(text, k.caesarShift),
    vigenere: () => mode === 'enc' ? vigenereEncrypt(text, k.vigenereKey) : vigenereDecrypt(text, k.vigenereKey),
    affine: () => !aOk ? '-' : mode === 'enc' ? affineEncrypt(text, k.affineA, k.affineB) : affineDecrypt(text, k.affineA, k.affineB)
  };
  const back = {
    caesar: s => caesarDecrypt(s, k.caesarShift),
    vigenere: s => vigenereDecrypt(s, k.vigenereKey),
    affine: s => aOk ? affineDecrypt(s, k.affineA, k.affineB) : ''
  };
  const meta = [
    ['caesar', 'Цезар', `k = ${k.caesarShift}`],
    ['vigenere', 'Віженер', `«${k.vigenereKey}»`],
    ['affine', 'Афінний', `a = ${k.affineA}, b = ${k.affineB}`]
  ];
  $('results').innerHTML = meta.map(([id, name, key]) => {
    const out = run[id]();
    // перевірка: зашифроване має розшифровуватись назад у вихідний текст
    const check = mode === 'enc' && aOk ? (back[id](out) === text ? '<span class="ok">✓ розшифровується назад</span>' : '<span class="bad">✗ помилка</span>') : '';
    return `<div class="card ${id}">
      <div class="card-head"><i></i><b>${name}</b><small>${esc(key)}</small></div>
      <div class="card-body">${esc(out)}</div>
      <div class="card-foot">${check}<span></span></div>
    </div>`;
  }).join('');

  // таблиця порівняння завжди для шифрування вихідного тексту
  const name = mainAlphabet(text);
  const rows = compareCiphers(text, k);
  const icPlain = indexOfCoincidence(text, name);
  const fmtKS = n => n >= 1e6 ? n.toExponential(1).replace('e+', '·10^') : n.toLocaleString('uk-UA');
  $('compare').querySelector('tbody').innerHTML =
    `<tr><td>вихідний текст</td><td>${[...text].length}</td><td>-</td><td>${icPlain.toFixed(3)}</td><td>-</td><td>-</td></tr>` +
    rows.map(r => `<tr><td>${r.name}</td><td>${r.length}</td><td>${Math.round(r.changed * 100)}%</td>
      <td>${r.ic.toFixed(3)}</td><td>${fmtKS(r.keySpace)}</td>
      <td>${r.id === 'vigenere' ? 'ховаються' : 'видно'}</td></tr>`).join('');
  const m = ALPHABETS[name].length;
  $('icNote').textContent = `Індекс збігу: для звичайної мови ~0.05-0.06, для випадкових літер 1/${m} = ${(1 / m).toFixed(3)}. ` +
    `Цезар і афінний шифр його не змінюють, Віженер наближає до випадкового.`;
  drawChart();
}

/** Стовпчикова діаграма частот: вихідний текст і шифротекст. Малюється вручну в SVG. */
function drawChart() {
  const text = $('plain').value;
  const svg = $('chart');
  if (!text.trim()) { svg.innerHTML = ''; return; }
  const k = readKeys();
  const name = mainAlphabet(text);
  const alphabet = ALPHABETS[name];
  const cipher = freqCipher === 'caesar' ? caesarEncrypt(text, k.caesarShift)
    : freqCipher === 'vigenere' ? vigenereEncrypt(text, k.vigenereKey)
    : affineEncrypt(text, k.affineA, k.affineB);
  const fp = frequencies(text, name).pct;
  const fc = frequencies(cipher, name).pct;
  const max = Math.max(...Object.values(fp), ...Object.values(fc), 1);
  const W = 860, H = 300, pad = 28, bottom = 26;
  const step = (W - pad * 2) / alphabet.length;
  const bw = step * 0.38;
  const color = { caesar: '#e63b2e', vigenere: '#7b3fe4', affine: '#1f8a70' }[freqCipher];
  const y = v => H - bottom - (v / max) * (H - bottom - 18);
  let out = `<line x1="${pad}" y1="${H - bottom}" x2="${W - pad}" y2="${H - bottom}" stroke="#111" stroke-width="2"/>`;
  [...alphabet].forEach((ch, i) => {
    const x = pad + i * step + step * 0.1;
    out += `<rect x="${x}" y="${y(fp[ch])}" width="${bw}" height="${H - bottom - y(fp[ch])}" fill="#c9c7bf"/>`;
    out += `<rect x="${x + bw}" y="${y(fc[ch])}" width="${bw}" height="${H - bottom - y(fc[ch])}" fill="${color}"/>`;
    out += `<text x="${x + bw}" y="${H - 8}" text-anchor="middle">${ch}</text>`;
  });
  svg.innerHTML = out;
  const note = {
    caesar: 'Цезар просто зсуває всю «гребінку» частот: найчастіша літера тексту стає іншою найчастішою літерою. Тому його легко зламати частотним аналізом.',
    vigenere: 'Віженер розмазує частоти: одна й та сама літера шифрується по-різному залежно від позиції. Профіль стає рівнішим, частотний аналіз в лоб не працює.',
    affine: 'Афінний шифр перемішує стовпчики в іншому порядку, але їхні висоти зберігаються. Структура мови лишається видимою.'
  };
  $('freqNote').textContent = note[freqCipher];
}

// --- злам ---------------------------------------------------------------

function showCaesarBF() {
  const c = $('cipherIn').value;
  if (!c.trim()) return;
  const { rows, best } = bruteForceCaesar(c);
  // ширина смужки: 0 для найгіршого варіанта, максимум для найкращого
  const maxChi = Math.max(...rows.map(r => r.chi));
  const minChi = Math.min(...rows.map(r => r.chi));
  $('attackOut').innerHTML = `
    <div class="verdict-box"><b>Найімовірніше: зсув ${best.shift}</b><br><span class="mono">${esc(best.text)}</span></div>
    <table class="bf"><thead><tr><th>Зсув</th><th>Результат</th><th>Схожість на мову</th></tr></thead><tbody>
    ${rows.map(r => `<tr class="${r.best ? 'best' : ''}"><td>${r.shift}</td><td class="mono">${esc(r.text)}</td>
      <td><span class="bar" style="width:${Math.max(3, 160 * (maxChi - r.chi) / (maxChi - minChi || 1))}px"></span></td></tr>`).join('')}
    </tbody></table>`;
}

function showAffineBF() {
  const c = $('cipherIn').value;
  if (!c.trim()) return;
  const { best, tried } = bruteForceAffine(c);
  $('attackOut').innerHTML = `<div class="verdict-box"><b>Перебрано ${tried} пар (a, b). Найкраща: a = ${best.a}, b = ${best.b}</b><br>
    <span class="mono">${esc(best.text)}</span></div>`;
}

function showVigAttack() {
  const c = $('cipherIn').value;
  if (!c.trim()) return;
  const r = attackVigenere(c);
  const maxIc = Math.max(...r.lengths.map(l => l.ic), 0.001);
  $('attackOut').innerHTML = `
    <div class="verdict-box"><b>Припущення: довжина ключа ${r.guessedLength}, ключ «${esc(r.guessedKey)}»</b><br>
      <span class="mono">${esc(r.text)}</span><br>
      <small>Якщо результат нечитабельний - тексту замало для статистики. Для надійної атаки потрібні сотні літер.</small></div>
    <table class="bf"><thead><tr><th>Довжина ключа</th><th>Середній індекс збігу стовпців</th><th></th></tr></thead><tbody>
    ${r.lengths.map(l => `<tr class="${l.L === r.guessedLength ? 'best' : ''}"><td>${l.L}</td><td>${l.ic.toFixed(3)}</td>
      <td><span class="bar" style="width:${Math.max(2, 160 * l.ic / maxIc)}px"></span></td></tr>`).join('')}
    </tbody></table>`;
}

function showDictAttack() {
  const c = $('cipherIn').value;
  if (!c.trim()) return;
  const r = dictionaryAttackVigenere(c);
  $('attackOut').innerHTML = `
    <div class="verdict-box"><b>Перевірено ${r.tried} слів-ключів. П'ять найкращих за хі-квадратом:</b><br>
      <small>На короткому тексті статистика може помилятися на одну-дві позиції, тому читабельний варіант обирає людина.</small></div>
    <table class="bf"><thead><tr><th>Ключ</th><th>Результат</th><th>Хі-квадрат</th></tr></thead><tbody>
    ${r.top.map(x => `<tr><td>${esc(x.key)}</td><td class="mono">${esc(x.text)}</td><td>${Math.round(x.chi)}</td></tr>`).join('')}
    </tbody></table>`;
}

// --- сліпий тест ---------------------------------------------------------

let challenge = null;   // відповідь зберігається тільки в пам'яті і не показується, доки її не відкрити

function newChallenge() {
  challenge = makeChallenge();
  $('cipherIn').value = challenge.cipherText;
  $('attackOut').innerHTML = '';
  $('revealOut').classList.add('hidden');
  $('revealChallenge').disabled = false;
  $('blindInfo').textContent = 'Шифр і ключ невідомі. Спробуйте зламати.';
}

function revealChallenge() {
  if (!challenge) return;
  const s = challenge.secret;
  $('revealOut').innerHTML = `<b>Відповідь:</b> ${s.cipher}, ключ ${esc(s.key)}<br><span class="mono">${esc(s.text)}</span>`;
  $('revealOut').classList.remove('hidden');
}

// --- події --------------------------------------------------------------

['lastName', 'firstName', 'birthDate'].forEach(id => $(id).addEventListener('input', keysFromForm));
['kShift', 'kVig', 'kA', 'kB', 'plain'].forEach(id => $(id).addEventListener('input', render));

document.querySelectorAll('.tab').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b === btn));
  document.querySelectorAll('.tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-' + btn.dataset.tab));
  if (btn.dataset.tab === 'freq') drawChart();
}));
document.querySelectorAll('.mode .mode-btn').forEach(btn => btn.addEventListener('click', () => {
  mode = btn.dataset.mode;
  document.querySelectorAll('.mode .mode-btn').forEach(b => b.classList.toggle('active', b === btn));
  render();
}));
document.querySelectorAll('#freqPick .mode-btn').forEach(btn => btn.addEventListener('click', () => {
  freqCipher = btn.dataset.c;
  document.querySelectorAll('#freqPick .mode-btn').forEach(b => b.classList.toggle('active', b === btn));
  drawChart();
}));
$('bfCaesar').addEventListener('click', showCaesarBF);
$('bfAffine').addEventListener('click', showAffineBF);
$('atVig').addEventListener('click', showVigAttack);
$('dictVig').addEventListener('click', showDictAttack);
$('newChallenge').addEventListener('click', newChallenge);
$('revealChallenge').addEventListener('click', revealChallenge);
