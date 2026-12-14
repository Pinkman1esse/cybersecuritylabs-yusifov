/*
 * app.js - інтерфейс «Конверта»: ключі, шифрування листа, розшифрування, обмін ключами, заголовки .eml.
 * Уся криптографія - у mail-crypto.js.
 */

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const kb = n => n < 1024 ? n + ' Б' : n < 1048576 ? (n / 1024).toFixed(1) + ' КБ' : (n / 1048576).toFixed(2) + ' МБ';
const short = (hex, n = 20) => hex.length > n * 2 ? hex.slice(0, n) + ' … ' + hex.slice(-n) : hex;
const tick = () => new Promise(r => setTimeout(r, 30));

const state = {
  passKey: null, dh: null, alg: 1, wMode: 1,
  files: [], armor: '', readFiles: []
};

function download(data, name, type = 'application/octet-stream') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([data], { type }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function bindDrop(dropId, inputId, handler) {
  const drop = $(dropId), input = $(inputId);
  input.addEventListener('change', () => { if (input.files.length) handler([...input.files]); input.value = ''; });
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', e => {
    e.preventDefault(); drop.classList.remove('over');
    if (e.dataTransfer.files.length) handler([...e.dataTransfer.files]);
  });
}
const readBytes = async f => new Uint8Array(await f.arrayBuffer());

function pick(groupId, attr, cb) {
  document.querySelectorAll(`#${groupId} .mode-btn`).forEach(b => b.addEventListener('click', () => {
    document.querySelectorAll(`#${groupId} .mode-btn`).forEach(x => x.classList.toggle('active', x === b));
    cb(+b.dataset[attr]);
  }));
}

function person() {
  return {
    name: $('name').value.trim(), surname: $('surname').value.trim(), year: $('year').value.trim(),
    email: $('email').value.trim(), secret: $('secret').value
  };
}

function updateButtons() {
  const ready = !!state.passKey;
  $('doEncrypt').disabled = !ready;
  $('doDecrypt').disabled = !ready;
  $('doExchange').disabled = !ready;
  ['copyArmor', 'openMail', 'saveBox'].forEach(id => $(id).disabled = !state.armor);
}

// ---------------------------------------------------------------------------
// Ключі
// ---------------------------------------------------------------------------

async function doKeys() {
  const p = person();
  if (!p.name || !p.surname || !/^\d{4}$/.test(p.year) || !/@/.test(p.email)) {
    $('keyInfo').textContent = 'Потрібні ім\'я, прізвище, рік (4 цифри) і e-mail.';
    $('keyCard').classList.remove('hidden'); return;
  }
  $('doKeys').disabled = true; $('doKeys').textContent = 'Рахую PBKDF2…';
  await tick();
  const t0 = performance.now();
  state.passKey = MC.personalKey(p);
  state.dh = MC.dhKeys(p);
  const ms = performance.now() - t0;
  $('doKeys').disabled = false; $('doKeys').textContent = 'Мої ключі';
  $('keyCard').classList.remove('hidden');
  $('fpPass').textContent = MC.fingerprint(state.passKey);
  $('fpDh').textContent = state.dh.fingerprint;
  $('keyInfo').textContent = `PBKDF2-HMAC-SHA256, ${MC.PBKDF2_ITER.toLocaleString('uk-UA')} повторів, сіль - адреса. ` +
    `Діффі - Геллман: група 2048 біт (RFC 3526). Обидва ключі пораховано за ${(ms / 1000).toFixed(1)} с.`;
  if (!$('xText').value) $('xText').value = `Привіт! Це перевірка обміну ключами для ЛР5. ${p.name}`;
  updateButtons();
}

// ---------------------------------------------------------------------------
// Написати
// ---------------------------------------------------------------------------

function renderAttach() {
  $('attachNames').textContent = state.files.length
    ? state.files.map(f => `${f.name} (${kb(f.data.length)})`).join(', ') + ' - натисніть, щоб додати ще'
    : 'перетягніть файли або натисніть - вони теж зашифруються';
  $('dropAttach').classList.toggle('ready', state.files.length > 0);
}

async function writeKey() {
  if (state.wMode === 1) return { key: state.passKey, mode: MC.MODE.PASSWORD, note: 'спільний ключ з персональних даних' };
  const pub = MC.parsePublic($('wPub').value);
  return { key: MC.dhShared(state.dh, pub.pub), mode: MC.MODE.DH, note: `Діффі - Геллман з ключем ${pub.email} (${pub.fingerprint})`, pub };
}

async function doEncrypt() {
  $('errWrite').classList.add('hidden');
  try {
    const text = $('wText').value;
    if (!text && !state.files.length) throw new Error('Напишіть текст або додайте вкладення.');
    const k = await writeKey();
    const t0 = performance.now();
    const plain = MC.packLetter({ text, files: state.files });
    const box = await MC.sealBytes(plain, k.key, state.alg, k.mode);
    const ms = performance.now() - t0;
    state.armor = MC.armorMessage(box, k.mode === MC.MODE.DH ? state.dh.fingerprint : '');
    const info = MC.envelopeInfo(box);
    const ctLen = box.length - 18 - (state.alg === MC.ALG.CTR ? 16 : 0);
    const preview = MC.toHex(box.slice(18, 18 + 24));
    $('writeOut').innerHTML = `
      <div class="verdict"><span class="big-stamp ok">Запечатано</span>
        <p>${esc(info.alg)}, ключ: ${esc(k.note)}.<br>Відкритий текст ${kb(plain.length)} → конверт ${kb(box.length)}, ${ms.toFixed(1)} мс.</p></div>
      <table class="facts envelope">
        <tr><th>Що бачить поштовий сервер</th><th>Що закрито шифром</th></tr>
        <tr><td>
          <div class="row"><span>Кому</span>${esc($('wTo').value || '-')}</div>
          <div class="row"><span>Тема</span>${esc($('wSubject').value || '-')}</div>
          <div class="row"><span>Розмір</span>≈ ${kb(state.armor.length)}</div>
          <div class="row"><span>Час</span>${new Date().toLocaleString('uk-UA')}</div>
        </td><td>
          <div class="row"><span>Текст</span>${text.length} символів</div>
          <div class="row"><span>Вкладення</span>${state.files.length ? esc(state.files.map(f => f.name).join(', ')) : 'немає'}</div>
          <div class="row"><span>nonce</span><code>${info.nonce}</code></div>
          <div class="row"><span>шифротекст</span><code>${preview}…</code> (${kb(ctLen)})</div>
          ${state.alg === MC.ALG.CTR ? `<div class="row"><span>тег HMAC</span><code>${MC.toHex(box.slice(box.length - 16))}</code></div>` : '<div class="row"><span>тег GCM</span>128 біт у кінці</div>'}
        </td></tr>
      </table>
      <span class="opt-title">Вставте це в тіло листа</span>
      <div class="hex pre armor">${esc(state.armor)}</div>`;
    updateButtons();
  } catch (e) {
    $('errWrite').textContent = e.message; $('errWrite').classList.remove('hidden');
  }
}

function openMail() {
  const url = `mailto:${encodeURIComponent($('wTo').value)}?subject=${encodeURIComponent($('wSubject').value)}&body=${encodeURIComponent(state.armor)}`;
  if (url.length > 1900) {
    navigator.clipboard && navigator.clipboard.writeText(state.armor);
    $('errWrite').textContent = 'Лист завеликий для посилання mailto - текст скопійовано, вставте його в тіло листа вручну.';
    $('errWrite').classList.remove('hidden');
  }
  location.href = url.length > 1900 ? `mailto:${encodeURIComponent($('wTo').value)}?subject=${encodeURIComponent($('wSubject').value)}` : url;
}

// ---------------------------------------------------------------------------
// Прочитати
// ---------------------------------------------------------------------------

function checkArmorKind() {
  try {
    const { headers } = MC.parseMessage($('rArmor').value);
    $('rPubBox').classList.toggle('hidden', headers.Key !== 'Diffie-Hellman');
  } catch (e) { $('rPubBox').classList.add('hidden'); }
}

async function doDecrypt() {
  const out = $('readOut');
  try {
    const { box, headers } = MC.parseMessage($('rArmor').value);
    let key = state.passKey, note = 'спільний ключ з моїх даних';
    if (box[5] === MC.MODE.DH) {
      const pub = MC.parsePublic($('rPub').value);
      key = MC.dhShared(state.dh, pub.pub);
      note = `Діффі - Геллман: мій ключ + ключ ${pub.email}`;
    }
    const t0 = performance.now();
    const letter = MC.unpackLetter(await MC.openBytes(box, key));
    const ms = performance.now() - t0;
    state.readFiles = letter.files;
    out.innerHTML = `
      <div class="verdict"><span class="big-stamp ok">Відкрито</span>
        <p>${esc(MC.envelopeInfo(box).alg)}, ${esc(note)}. Цілісність підтверджено, ${ms.toFixed(1)} мс.</p></div>
      <span class="opt-title">Текст листа</span>
      <div class="letter">${esc(letter.text).replace(/\n/g, '<br>') || '<span class="muted">порожньо</span>'}</div>
      ${letter.files.length ? `<span class="opt-title">Вкладення</span><div class="gen-row">${letter.files.map((f, i) =>
        `<button class="btn-small" data-file="${i}">⭳ ${esc(f.name)} (${kb(f.data.length)})</button>`).join('')}</div>` : ''}`;
    out.querySelectorAll('[data-file]').forEach(b => b.addEventListener('click', () => {
      const f = state.readFiles[+b.dataset.file]; download(f.data, f.name, f.type || 'application/octet-stream');
    }));
  } catch (e) {
    out.innerHTML = `<div class="verdict"><span class="big-stamp bad">Не відкривається</span><p>${esc(e.message)}</p></div>`;
  }
}

/** Міняє один символ base64 у тілі конверта - так, ніби лист пошкодили дорогою. */
function tamper() {
  const t = $('rArmor').value;
  const m = t.match(/\n\n([A-Za-z0-9+/=\n]+)\n-----END/);
  if (!m) return;
  const start = t.indexOf(m[1]) + Math.floor(m[1].length / 2);
  let i = start; while (!/[A-Za-z0-9]/.test(t[i])) i++;
  const c = t[i] === 'A' ? 'B' : 'A';
  $('rArmor').value = t.slice(0, i) + c + t.slice(i + 1);
  $('readOut').innerHTML = `<p class="muted">Символ №${i} «${esc(t[i])}» замінено на «${c}». Тепер натисніть «Розшифрувати».</p>`;
}

// ---------------------------------------------------------------------------
// Обмін ключами
// ---------------------------------------------------------------------------

async function doExchange() {
  const p = person();
  const second = { ...p, email: $('xEmail').value.trim() || 'second@gmail.com', secret: $('xSecret').value || 'інше слово' };
  $('doExchange').disabled = true; $('doExchange').textContent = 'Рахую…'; await tick();
  const B = MC.dhKeys(second);
  const eve = MC.dhKeys({ name: 'Eve', surname: 'Server', year: '2000', email: 'eve@mail.server', secret: 'x' });
  const kA = MC.dhShared(state.dh, B.pub), kB = MC.dhShared(B, state.dh.pub), kE = MC.dhShared(eve, state.dh.pub);
  const text = $('xText').value || 'Тест';
  const armor = await MC.encryptLetter({ text }, kA, state.alg, MC.MODE.DH, state.dh.fingerprint);
  const back = await MC.decryptLetter(armor, kB);
  let eveRes = '';
  try { await MC.decryptLetter(armor, kE); eveRes = 'відкрила (так не має бути)'; } catch (e) { eveRes = e.message; }
  const hexA = MC.toHex(state.dh.pub), hexB = MC.toHex(B.pub);
  $('doExchange').disabled = false; $('doExchange').textContent = 'Показати обмін крок за кроком';
  $('exchangeOut').innerHTML = `
    <div class="kstep"><div class="step-n">1</div><div><b class="t">Кожна скринька має своє таємне число і публічний ключ</b>
      <div class="xgrid"><div><span class="opt-title">${esc(p.email)}</span>a = ${'•'.repeat(16)} (256 біт, з моїх даних)<div class="hex">A = 2<sup>a</sup> mod p = ${short(hexA)}</div></div>
      <div><span class="opt-title">${esc(second.email)}</span>b = ${'•'.repeat(16)} (256 біт)<div class="hex">B = 2<sup>b</sup> mod p = ${short(hexB)}</div></div></div></div></div>
    <div class="kstep"><div class="step-n">2</div><div><b class="t">Публічні ключі пересилаються звичайним листом - їх бачать усі</b>
      <p class="muted">Сервер пошти (Єва) знає p, g = 2, A і B. Щоб знайти a з A, треба розв'язати задачу дискретного логарифма для 2048-бітного p - на сьогодні це недосяжно.</p></div></div>
    <div class="kstep"><div class="step-n">3</div><div><b class="t">Кожна сторона рахує спільний ключ у себе</b>
      <table class="bf"><tr><th>Хто</th><th>Формула</th><th>Ключ (SHA-256)</th></tr>
        <tr><td>${esc(p.email)}</td><td class="mono">K = B<sup>a</sup> mod p</td><td class="mono">${MC.fingerprint(kA)}</td></tr>
        <tr><td>${esc(second.email)}</td><td class="mono">K = A<sup>b</sup> mod p</td><td class="mono">${MC.fingerprint(kB)}</td></tr>
        <tr><td>Єва (свій ключ)</td><td class="mono">K' = A<sup>e</sup> mod p</td><td class="mono bad">${MC.fingerprint(kE)}</td></tr></table>
      <p class="${MC.equalBytes(kA, kB) ? 'ok' : 'bad'}">${MC.equalBytes(kA, kB) ? 'Ключі однакові, хоча сам ключ ніхто нікому не надсилав.' : 'Ключі різні - помилка.'}</p></div></div>
    <div class="kstep"><div class="step-n">4</div><div><b class="t">Лист іде зашифрованим</b>
      <div class="hex pre armor small">${esc(armor)}</div>
      <table class="bf"><tr><td>Друга скринька</td><td class="ok">розшифрувала: «${esc(back.letter.text)}»</td></tr>
        <tr><td>Єва</td><td class="bad">${esc(eveRes)}</td></tr></table></div></div>`;
}

// ---------------------------------------------------------------------------
// Заголовки
// ---------------------------------------------------------------------------

const OWN = /aikhan\.yusifov@hneu\.net/i;
function mask(v) {
  if (!$('maskMail').checked) return v;
  return v
    .replace(/([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g, (m, u, d) => OWN.test(m) ? m : u.slice(0, 2) + '•••@' + d)
    .replace(/\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, '$1.•.•')
    .replace(/\b([0-9a-f]{1,4}:[0-9a-f]{1,4}):[0-9a-f:]{4,}\b/gi, '$1:•:•');
}
const clip = (v, n = 180) => v.length > n ? v.slice(0, n) + ' …' : v;

async function loadEml(files) {
  const parsed = [];
  for (const f of files.slice(0, 2)) parsed.push({ name: f.name, ...MC.parseEml(MC.fromUtf8(await readBytes(f))) });
  state.eml = parsed;
  renderEml();
}

function bodyKind(e) {
  const parts = MC.mimeParts(e.headers, e.body);
  const texts = parts.filter(p => p.text && !p.filename);
  const files = parts.filter(p => p.filename).map(p => p.filename);
  const all = parts.map(p => p.text).join('\n');
  const plainPart = texts.find(p => p.type === 'text/plain') || texts[0];
  const snippet = (plainPart ? plainPart.text : e.body).replace(/\s+/g, ' ').trim();
  let enc = false, what = 'відкритий текст';
  if (/BEGIN PGP MESSAGE/.test(all) || parts.some(p => p.type === 'application/pgp-encrypted')) { enc = true; what = 'PGP MESSAGE - тіло зашифроване'; }
  else if (/BEGIN ZI5 MESSAGE/.test(all)) { enc = true; what = 'ZI5 MESSAGE - тіло зашифроване'; }
  return { enc, what, snippet, files, parts: parts.length, pgp: MC.pgpPackets(all) };
}

function renderEml() {
  if (!state.eml) return;
  const list = state.eml;
  const KEY = ['From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'Return-Path', 'Received', 'Received-SPF', 'Authentication-Results', 'DKIM-Signature', 'MIME-Version', 'Content-Type', 'X-Mailer', 'User-Agent'];
  const names = KEY.filter(n => list.some(e => e.headers.some(h => h.name.toLowerCase() === n.toLowerCase())));
  const cell = (e, n) => {
    const hs = e.headers.filter(h => h.name.toLowerCase() === n.toLowerCase());
    if (!hs.length) return '<span class="muted">-</span>';
    const v = n === 'Received' ? `${hs.length} шт., перший: ${clip(hs[hs.length - 1].value, 120)}` : clip(hs[0].value);
    return esc(mask(v));
  };
  const bodies = list.map(e => { const k = bodyKind(e); return { ...k, snippet: clip(k.snippet, 140) }; });
  $('headersOut').innerHTML = `
    <p class="muted">Усього заголовків: ${list.map(e => `${esc(e.name)} - ${e.headers.length}`).join('; ')}.</p>
    <table class="facts hdr">
      <tr><th>Заголовок</th>${list.map(e => `<th>${esc(e.name)}</th>`).join('')}<th>Що розкриває</th></tr>
      ${names.map(n => `<tr><td>${n}</td>${list.map(e => `<td>${cell(e, n)}</td>`).join('')}<td class="risk">${esc(MC.HEADER_NOTES[n] || '')}</td></tr>`).join('')}
      <tr class="meta-group"><td colspan="${list.length + 2}">тіло листа</td></tr>
      <tr><td>Вміст</td>${bodies.map(b => `<td><span class="mini-stamp ${b.enc ? 'ok' : 'bad'}">${b.enc ? 'закрито' : 'відкрито'}</span> ${esc(b.what)}<div class="hex small">${esc(mask(b.snippet))}</div></td>`).join('')}<td class="risk">PGP шифрує лише тіло</td></tr>
      ${bodies.some(b => b.pgp) ? `<tr><td>PGP: для кого</td>${bodies.map(b => `<td>${b.pgp ? b.pgp.recipients.map(r => `<code>${r.keyId}</code> (${r.alg}-${r.bits >= 3000 ? Math.round(r.bits / 1024) * 1024 : r.bits})`).join('<br>') : '<span class="muted">-</span>'}</td>`).join('')}<td class="risk">ID ключів отримувачів видно без розшифрування</td></tr>
      <tr><td>PGP: шифр</td>${bodies.map(b => `<td>${b.pgp && b.pgp.data ? `${b.pgp.data.cipher}, ${b.pgp.data.mode}; ${b.pgp.bytes} Б` : '<span class="muted">-</span>'}</td>`).join('')}<td class="risk">алгоритм і приблизна довжина тексту</td></tr>` : ''}
      <tr><td>Частин MIME</td>${bodies.map(b => `<td>${b.parts}</td>`).join('')}<td class="risk">структура листа</td></tr>
      <tr><td>Вкладення</td>${bodies.map(b => `<td>${b.files.length ? esc(b.files.join(', ')) : '<span class="muted">немає</span>'}</td>`).join('')}<td class="risk">назви вкладень видно, якщо їх не зашифровано</td></tr>
    </table>
    <div class="verdict-box"><b>Висновок.</b> Шифрування закриває текст і вкладення, але адреси, тема, точний час, ідентифікатор листа
      і шлях через сервери (Received) лишаються відкритими - їх бачать усі поштові сервери на шляху, тому в темі не варто писати нічого секретного. У самому PGP-блоці без ключа теж видно ID ключів отримувачів і приблизну довжину листа.</div>`;
}

// ---------------------------------------------------------------------------
// Події
// ---------------------------------------------------------------------------

document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === t));
  document.querySelectorAll('.tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-' + t.dataset.tab));
}));

pick('algPick', 'alg', v => { state.alg = v; });
pick('wModePick', 'mode', v => { state.wMode = v; $('wPubBox').classList.toggle('hidden', v !== 2); });

$('doKeys').addEventListener('click', doKeys);
$('copyPub').addEventListener('click', () => state.dh && navigator.clipboard.writeText(MC.armorPublic(state.dh)));
$('savePub').addEventListener('click', () => state.dh && download(MC.armorPublic(state.dh), state.dh.email.split('@')[0] + '.zi5pub', 'text/plain'));

bindDrop('dropAttach', 'fileAttach', async files => {
  for (const f of files) state.files.push({ name: f.name, type: f.type, data: await readBytes(f) });
  renderAttach();
});
$('doEncrypt').addEventListener('click', doEncrypt);
$('copyArmor').addEventListener('click', () => navigator.clipboard.writeText(state.armor));
$('openMail').addEventListener('click', openMail);
$('saveBox').addEventListener('click', () => download(state.armor, 'лист.zi5', 'text/plain'));

$('rArmor').addEventListener('input', checkArmorKind);
$('fileBox').addEventListener('change', async e => {
  const f = e.target.files[0]; if (!f) return;
  $('rArmor').value = MC.fromUtf8(await readBytes(f)); checkArmorKind(); e.target.value = '';
});
$('doDecrypt').addEventListener('click', doDecrypt);
$('tamper').addEventListener('click', tamper);

$('doExchange').addEventListener('click', doExchange);
bindDrop('dropEml', 'fileEml', loadEml);
$('maskMail').addEventListener('change', renderEml);
