/*
 * app.js - інтерфейс "Печатки": ключі, підпис, перевірка, підробка.
 * Уся математика підпису - у sign.js.
 */

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const kb = n => n < 1024 ? n + ' Б' : n < 1048576 ? (n / 1024).toFixed(1) + ' КБ' : (n / 1048576).toFixed(2) + ' МБ';
function plural(n, one, few, many) {
  const a = Math.abs(n) % 100, b = a % 10;
  return n.toLocaleString('uk-UA') + ' ' + (a > 10 && a < 20 ? many : b === 1 ? one : b >= 2 && b <= 4 ? few : many);
}
const BITS = n => plural(n, 'біт', 'біти', 'бітів');

const state = {
  key: null, alg: 'SHA-256', bits: 1024,
  docs: [], sigs: [],                 // підписані документи на вкладці «Підписати»
  vDoc: null, vSig: null, vKey: null, // файли на вкладці «Перевірити»
  forge: null                          // { text, sig } для вкладки «Підробка»
};

const RESUME = `РЕЗЮМЕ

Юсіфов Айхан Аділ огли
Харків, Україна
E-mail: aikhan.yusifov@hneu.net
GitHub: github.com/Pinkman1esse

Освіта: ХНЕУ ім. С. Кузнеця, спеціальність 122 «Комп'ютерні науки»,
4 курс, група 6.04.122.010.23.3

Навички: Python, HTML/CSS, JavaScript, SQL, Git (початковий рівень);
Excel, Word (впевнений користувач)

Мови: азербайджанська (рідна), українська і російська (вільно), англійська (A2)`;

// ---------------------------------------------------------------------------
// Дрібниці
// ---------------------------------------------------------------------------

/** Приватні значення показуємо лише початок і кінець, якщо не ввімкнено «показувати повністю». */
function priv(hex) {
  if ($('showPrivate').checked || hex.length <= 20) return hex;
  return hex.slice(0, 8) + ' … ' + '•'.repeat(12) + ' … ' + hex.slice(-8);
}
const short = (hex, n = 24) => hex.length > n * 2 ? hex.slice(0, n) + ' … ' + hex.slice(-n) : hex;

function download(text, name, type = 'application/json') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const json = o => JSON.stringify(o, null, 2);

function bindDrop(dropId, inputId, handler, multiple = false) {
  const drop = $(dropId), input = $(inputId);
  input.addEventListener('change', () => input.files.length && handler(multiple ? [...input.files] : input.files[0]));
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', e => {
    e.preventDefault(); drop.classList.remove('over');
    const f = e.dataTransfer.files; if (f.length) handler(multiple ? [...f] : f[0]);
  });
}
const readBytes = async f => new Uint8Array(await f.arrayBuffer());

function stamp(valid, big = true) {
  return `<span class="${big ? 'big-stamp' : 'mini-stamp'} ${valid ? 'ok' : 'bad'}">${valid ? 'Підпис дійсний' : 'Підпис підроблений'}</span>`;
}

function enableKeyed() {
  ['forgeSign', 'doSimple'].forEach(id => $(id).disabled = !state.key);
  $('doSign').disabled = !(state.key && state.docs.length);
  updateVerifyBtn();
}

// ---------------------------------------------------------------------------
// Ключі
// ---------------------------------------------------------------------------

function person() {
  return { surname: $('surname').value.trim(), birth: $('birth').value.trim(), secret: $('secret').value };
}

async function doKeys() {
  const p = person();
  if (!p.surname || !/^\d{8}$/.test(p.birth) || !p.secret) {
    $('keysHint').textContent = 'Потрібні прізвище, дата у форматі ДДММРРРР (8 цифр) і секретне слово.'; return;
  }
  $('doKeys').disabled = true; $('doKeys').textContent = 'Шукаю прості числа…';
  await new Promise(r => setTimeout(r, 30));
  const t0 = performance.now();
  state.key = await S.makeKeys(p, state.bits);
  state.key.ms = performance.now() - t0;
  $('doKeys').disabled = false; $('doKeys').textContent = 'Згенерувати ключі';
  $('keyCard').classList.remove('hidden');
  $('fpText').textContent = state.key.fingerprint;
  $('keyInfo').textContent = `RSA-${state.key.bits}, e = 65537, власник: ${p.surname}`;
  $('keysHint').classList.add('hidden');
  renderKeySteps();
  enableKeyed();
}

function renderKeySteps() {
  const k = state.key, p = person();
  const masked = p.surname + p.birth + '•'.repeat(p.secret.length);
  const hb = Math.ceil(k.bits / 16);
  $('keySteps').classList.remove('hidden');
  $('keySteps').innerHTML = `
    <div class="kstep"><span class="step-n">1</span><div>
      <b class="t">Зерно ключа = SHA-256(прізвище + дата + секретне слово)</b>
      <span class="mono">«${esc(masked)}»</span> → <div class="hex masked">${priv(k.seedHex)}</div>
      <span class="muted">Це і є «приватний ключ» з методички. Далі з нього детерміновано виростає справжня пара RSA: ті самі дані завжди дають ті самі ключі.</span></div></div>
    <div class="kstep"><span class="step-n">2</span><div>
      <b class="t">Два простих числа по ${BITS(k.bits / 2)}</b>
      p = <div class="hex masked">${priv(S.bigToHex(k.p, hb))}</div>
      q = <div class="hex masked">${priv(S.bigToHex(k.q, hb))}</div>
      <span class="muted">Програма бере байти із зерна, робить число непарним і йде +2, доки тест Міллера - Рабіна не скаже «просте». Перевірено ${plural(k.tested, 'кандидат', 'кандидати', 'кандидатів')} за ${(k.ms / 1000).toFixed(2).replace(".", ",")} с.</span></div></div>
    <div class="kstep"><span class="step-n">3</span><div>
      <b class="t">Модуль n = p · q (${BITS(k.bits)}) - публічний</b>
      <div class="hex">${S.bigToHex(k.n)}</div>
      <span class="muted">Знаючи n, знайти p і q - це задача факторизації. Для 1024 біт її не розв'язати перебором, а для навчальних 512 біт уже ризиковано.</span></div></div>
    <div class="kstep"><span class="step-n">4</span><div>
      <b class="t">e = 65537 (публічна), d = e<sup>-1</sup> mod φ(n) (приватна)</b>
      φ(n) = (p − 1)(q − 1) <div class="hex masked">${priv(k.phi.toString(16))}</div>
      d = <div class="hex masked">${priv(k.d.toString(16))}</div>
      <span class="muted">Перевірка: e · d mod φ(n) = ${(k.e * k.d % k.phi).toString()} ${k.e * k.d % k.phi === 1n ? '<span class="ok">✓</span>' : ''}. Публічний ключ - (n, e), приватний - (n, d).</span></div></div>
    <div class="kstep"><span class="step-n">5</span><div>
      <b class="t">Файли ключів</b>
      <span class="muted">Публічний ключ можна давати всім, приватний - нікому. У файлі публічного ключа немає ні d, ні p, ні q.</span>
      <div class="hex pre">${esc(json({ ...S.publicKeyFile(k), n: short(k.n.toString(16)) }))}</div></div></div>`;
}

// ---------------------------------------------------------------------------
// Підписати
// ---------------------------------------------------------------------------

async function onSignFiles(files) {
  state.docs = [];
  for (const f of files) state.docs.push({ name: f.name, bytes: await readBytes(f) });
  state.sigs = [];
  $('signOut').innerHTML = state.docs.map(d => `<div class="doc-card"><h4>${esc(d.name)}</h4><div class="row"><span>розмір</span><span>${kb(d.bytes.length)}</span></div></div>`).join('');
  $('saveAllSigs').disabled = true;
  enableKeyed();
}

async function doSign() {
  state.sigs = [];
  let html = '';
  for (const d of state.docs) {
    const t0 = performance.now();
    const sig = await S.signDocument(d.bytes, d.name, state.key, state.alg);
    const ms = performance.now() - t0;
    state.sigs.push(sig);
    const m = S.bytesToBig(S.fromHex(sig.hash));
    html += `<div class="doc-card"><h4>${esc(d.name)}</h4>
      <div class="row"><span>розмір</span><span>${kb(d.bytes.length)}</span></div>
      <div class="row"><span>${sig.hash_alg}</span><div class="hex">${sig.hash}</div></div>
      <div class="row"><span>хеш як число m</span><div class="hex">${short(m.toString(), 30)} <span class="muted">(${plural(m.toString().length, 'цифра', 'цифри', 'цифр')})</span></div></div>
      <div class="row"><span>підпис s = m<sup>d</sup> mod n</span><div class="hex">${short(sig.signature, 32)}</div></div>
      <div class="row"><span></span><span class="muted">${(ms).toFixed(0)} мс · файл підпису: ${esc(d.name)}.sig</span></div>
      <div class="gen-row"><button class="btn-small" data-sig="${state.sigs.length - 1}">завантажити ${esc(d.name)}.sig</button></div></div>`;
  }
  $('signOut').innerHTML = html;
  $('signOut').querySelectorAll('[data-sig]').forEach(b => b.addEventListener('click', () => {
    const sig = state.sigs[+b.dataset.sig]; download(json(sig), sig.document + '.sig');
  }));
  $('saveAllSigs').disabled = false;
}

// ---------------------------------------------------------------------------
// Перевірити
// ---------------------------------------------------------------------------

function updateVerifyBtn() {
  $('doVerify').disabled = !(state.vDoc && state.vSig && (state.vKey || state.key));
  $('nameVKey').textContent = state.vKey ? state.vKey.fileName : state.key ? 'мій поточний: ' + state.key.fingerprint.slice(0, 9) : 'або мій поточний';
}

async function doVerify() {
  const pub = state.vKey || state.key;
  const v = await S.verifyDocument(state.vDoc.bytes, state.vSig, pub);
  const same = v.hashNow === v.hashSigned;
  $('verifyOut').innerHTML = `
    <div class="verdict">${stamp(v.valid)}<p>${esc(v.reason)}</p></div>
    <div class="doc-card"><h4>${esc(state.vDoc.name)}</h4>
      <div class="row"><span>хеш документа зараз</span><div class="hex">${v.hashNow}</div></div>
      <div class="row"><span>s<sup>e</sup> mod n</span><div class="hex">${short(v.recovered, 64)}</div></div>
      <div class="row"><span>хеш у файлі .sig</span><div class="hex">${v.hashSigned || '-'}</div></div>
      <div class="row"><span>збіг</span><span>${v.valid ? '<span class="ok">s<sup>e</sup> mod n = хеш документа ✓</span>' : '<span class="bad">s<sup>e</sup> mod n ≠ хеш документа ✗</span>'}${!same && v.hashSigned ? ` · відрізняється ${BITS(S.bitDiff(v.hashNow, v.hashSigned))} хешу` : ''}</span></div>
      <div class="row"><span>підписав</span><span>${esc(state.vSig.signer || '?')}, ${esc(state.vSig.signed_at || '')}</span></div>
      <div class="row"><span>ключ перевірки</span><span class="mono">${esc(pub.fingerprint)} (${esc(pub.owner || '')})</span></div>
    </div>`;
}

// ---------------------------------------------------------------------------
// Підробка
// ---------------------------------------------------------------------------

function diffHtml(a, b) {
  // знаходимо першу і останню відмінність - для коротких змін цього досить
  let i = 0; while (i < a.length && i < b.length && a[i] === b[i]) i++;
  let ja = a.length - 1, jb = b.length - 1;
  while (ja >= i && jb >= i && a[ja] === b[jb]) { ja--; jb--; }
  const from = Math.max(0, i - 25), lineA = a.slice(from, i), tail = a.slice(ja + 1, ja + 26);
  return `<div class="diffline">…${esc(lineA)}<del>${esc(a.slice(i, ja + 1))}</del><ins>${esc(b.slice(i, jb + 1))}</ins>${esc(tail)}…</div>`;
}

function bitGrid(hexA, hexB) {
  const a = S.fromHex(hexA), b = S.fromHex(hexB);
  let cells = '';
  for (let i = 0; i < a.length * 8; i++) {
    const bitA = (a[i >> 3] >> (7 - (i & 7))) & 1, bitB = (b[i >> 3] >> (7 - (i & 7))) & 1;
    cells += `<i class="${bitA !== bitB ? 'd' : ''}"></i>`;
  }
  return `<div class="bitgrid">${cells}</div>`;
}

function forgeCard(title, body, valid) {
  $('forgeOut').insertAdjacentHTML('afterbegin', `<div class="forge-card"><h4>${title}</h4>${body}<div class="res">${stamp(valid, false)}</div></div>`);
}

async function forgeSign() {
  const text = $('forgeText').value;
  const sig = await S.signDocument(S.utf8(text), 'документ.txt', state.key, state.alg);
  state.forge = { text, sig };
  ['forgeCheck', 'forgeEdit', 'forgeOther', 'forgeRandom', 'forgeSwap', 'forgeCrack'].forEach(id => $(id).disabled = false);
  $('forgeOut').innerHTML = '';
  forgeCard('1. Оригінал підписано моїм ключем',
    `<div class="doc-card" style="box-shadow:none;margin:0"><div class="row"><span>${sig.hash_alg}</span><div class="hex">${sig.hash}</div></div>
     <div class="row"><span>підпис</span><div class="hex">${short(sig.signature, 32)}</div></div></div>`, true);
}

async function forgeCheck(title = 'Перевірка поточного тексту') {
  const text = $('forgeText').value, f = state.forge;
  const v = await S.verifyDocument(S.utf8(text), f.sig, state.key);
  const d = S.bitDiff(v.hashNow, f.sig.hash);
  let body = text === f.text ? '<p class="muted">Текст не змінювався.</p>' : diffHtml(f.text, text);
  if (text !== f.text) {
    body += `<p class="muted">Хеш змінився на <b>${BITS(d)}</b> з ${f.sig.hash.length * 4} (червоні клітинки) - це лавинний ефект: навіть одна літера змінює приблизно половину бітів.</p>${bitGrid(f.sig.hash, v.hashNow)}`;
  }
  body += `<p>${esc(v.reason)}</p>`;
  forgeCard(title, body, v.valid);
}

async function forgeEdit() {
  const t = $('forgeText').value;
  // перша цифра в тексті стає наступною (4 курс → 5 курс), якщо цифр немає - змінюємо першу літеру
  const i = t.search(/\d курс/) >= 0 ? t.search(/\d курс/) : t.search(/\d/);
  let nt;
  if (i >= 0) nt = t.slice(0, i) + String((+t[i] + 1) % 10) + t.slice(i + 1);
  else nt = (t[0] === 'А' ? 'Б' : 'А') + t.slice(1);
  $('forgeText').value = nt;
  await forgeCheck('2. Змінено один символ');
}

async function forgeOther() {
  // зловмисник не має мого приватного ключа, тому підписує своїм (дані з прикладу методички)
  const text = $('forgeText').value;
  const attacker = await S.makeKeys({ surname: 'Петренко', birth: '15031995', secret: 'secret_word' }, state.key.bits);
  const fake = await S.signDocument(S.utf8(text), 'документ.txt', attacker, state.alg);
  fake.signer = state.key.owner; fake.key_fingerprint = state.key.fingerprint; // видає себе за мене
  const v = await S.verifyDocument(S.utf8(text), fake, state.key);
  forgeCard('3. Підпис ключем зловмисника',
    `<p>Зловмисник згенерував власну пару (Петренко, 15031995, secret_word), підписав текст і вписав у файл моє ім'я та мій відбиток. Перевіряємо моїм публічним ключем.</p>
     <div class="doc-card" style="box-shadow:none;margin:0"><div class="row"><span>хеш документа</span><div class="hex">${v.hashNow}</div></div>
     <div class="row"><span>s<sup>e</sup> mod n</span><div class="hex">${short(v.recovered, 64)}</div></div></div>
     <p>${esc(v.reason)}</p>`, v.valid);
}

async function forgeRandom() {
  const text = $('forgeText').value, bytes = S.utf8(text);
  const N = 5000, len = Math.ceil(state.key.bits / 8);
  const t0 = performance.now();
  let hits = 0;
  for (let i = 0; i < N; i++) {
    const s = { ...state.forge.sig, signature: S.toHex(crypto.getRandomValues(new Uint8Array(len))) };
    if ((await S.verifyDocument(bytes, s, state.key)).valid) hits++;
  }
  const sec = (performance.now() - t0) / 1000, secTxt = sec.toFixed(1).replace('.', ',');
  const rate = N / sec, hashBits = state.forge.sig.hash.length * 4;
  const years = Math.pow(2, hashBits - 1) / rate / 3.15e7;
  forgeCard('4. Підбір випадкових підписів',
    `<p>Програма перебрала <b>${N.toLocaleString('uk-UA')}</b> випадкових підписів за ${secTxt} с (${Math.round(rate).toLocaleString('uk-UA')} за секунду). Дійсних: <b>${hits}</b>.</p>
     <p class="muted">Щоб підпис пройшов, s<sup>e</sup> mod n має збігтися з ${hashBits}-бітним хешем. Ймовірність влучити - 1 з 2<sup>${hashBits}</sup>, тобто в середньому потрібно ~10<sup>${Math.round(Math.log10(years))}</sup> років такого перебору.</p>`, hits > 0);
}

async function forgeSwap() {
  const text = $('forgeText').value;
  const attacker = await S.makeKeys({ surname: 'Петренко', birth: '15031995', secret: 'secret_word' }, state.key.bits);
  const fake = await S.signDocument(S.utf8(text), 'документ.txt', attacker, state.alg);
  const v = await S.verifyDocument(S.utf8(text), fake, attacker); // отримувач перевіряє ключем, який підсунув зловмисник
  forgeCard('5. Підміна публічного ключа',
    `<p>Найхитріша атака: зловмисник надсилає отримувачу <b>свій</b> публічний ключ під моїм ім'ям. Тоді його підпис перевіряється «успішно».</p>
     <div class="doc-card" style="box-shadow:none;margin:0"><div class="row"><span>мій відбиток</span><span class="mono">${state.key.fingerprint}</span></div>
     <div class="row"><span>ключ перевірки</span><span class="mono bad">${attacker.fingerprint}</span></div></div>
     <p class="muted">Захист - звіряти відбиток ключа через інший канал (особисто, на сайті, в сертифікаті). Саме для цього існують сертифікати і «мережа довіри» GPG.</p>`, v.valid);
}

async function forgeCrack() {
  const p = person();
  const r = await S.crackSecret(p.surname, p.birth, state.key);
  const mask = w => w.length <= 2 ? '••' : w[0] + '•'.repeat(w.length - 2) + w[w.length - 1];
  const shown = r.found ? ($('showPrivate').checked ? r.word : mask(r.word)) : '';
  forgeCard('6. Підбір секретного слова',
    `<p>Зловмисник знає моє прізвище і дату народження (вони є в соцмережах і навіть у цих звітах) та мій публічний ключ. Він бере словник із ${S.DICTIONARY.length} поширених слів, міст та імен і для кожного будує ключ так само, як моя програма: якщо перше просте число ділить мій модуль n - слово вгадано.</p>
     <div class="doc-card" style="box-shadow:none;margin:0">
       <div class="row"><span>перевірено слів</span><span>${r.tries} за ${(r.ms / 1000).toFixed(1).replace('.', ',')} с</span></div>
       <div class="row"><span>результат</span><span>${r.found ? `<b class="bad">слово знайдено: «${esc(shown)}» (№ ${r.tries} у словнику)</b> - тепер зловмисник має мій приватний ключ і може підписувати що завгодно` : '<span class="ok">слова немає у словнику</span>'}</span></div></div>
     <p class="muted">Висновок: ключ з персональних даних настільки стійкий, наскільки непередбачуване секретне слово. GPG тому й бере ключ з генератора випадкових чисел, а не з даних людини.</p>`, r.found);
}

// ---------------------------------------------------------------------------
// Схема з методички
// ---------------------------------------------------------------------------

async function doSimple() {
  const p = person();
  const text = $('forgeText').value;
  const changed = text.replace(/(\d) курс/, (m, d) => ((+d + 1) % 10) + ' курс');
  const k = await S.simpleKeys(p);
  const sig = await S.simpleSign(S.utf8(text), k.priv);
  const okOrig = await S.simpleVerify(S.utf8(text), sig, k.priv);
  const atk = await S.attackSimple(S.utf8(text), sig, k.pub, S.utf8(changed));
  const okForged = await S.simpleVerify(S.utf8(changed), atk.forgedSig, k.priv);
  const h = S.toHex(await S.digest('SHA-256', S.utf8(text)));
  const hx = n => S.bigToHex(n, 32);
  $('simpleOut').innerHTML = `
    <div class="doc-card"><h4>Мої ключі і підпис за схемою з методички</h4>
      <div class="row"><span>приватний</span><div class="hex masked">${priv(hx(k.priv))}</div></div>
      <div class="row"><span>публічний</span><div class="hex">${k.pub} <span class="muted">(усього 20 біт)</span></div></div>
      <div class="row"><span>хеш документа</span><div class="hex">${h}</div></div>
      <div class="row"><span>підпис = хеш XOR прив.</span><div class="hex">${hx(sig)}</div></div>
      <div class="row"><span>перевірка</span><span>${okOrig ? '<span class="ok">підпис XOR приватний = хеш ✓</span>' : 'не збігається'} - <b>але для неї потрібен приватний ключ</b>: публічний ключ у перевірці не бере участі.</span></div>
    </div>
    <div class="doc-card"><h4>Атака: зловмисник бачить лише документ і підпис</h4>
      <div class="row"><span>крок 1</span><span>приватний = підпис XOR хеш(документа):</span></div>
      <div class="row"><span></span><div class="hex masked">${priv(hx(atk.recoveredPriv))}</div></div>
      <div class="row"><span>збіг</span><span>${atk.recoveredPriv === k.priv ? '<span class="bad">це і є мій приватний ключ - відновлено за одну операцію XOR</span>' : 'ні'}</span></div>
      <div class="row"><span>крок 2</span><span>підробляє документ:</span></div>
      <div class="row"><span></span>${diffHtml(text, changed)}</div>
      <div class="row"><span>крок 3</span><span>підпис для підробки = хеш(підробки) XOR приватний:</span></div>
      <div class="row"><span></span><div class="hex">${hx(atk.forgedSig)}</div></div>
      <div class="row"><span>бонус</span><span>навіть публічний ключ видає частину приватного: публічний · 7<sup>-1</sup> mod 1000007 = ${atk.privModP} = приватний mod 1000007 ${atk.privModP === k.priv % S.SIMPLE_MOD ? '<span class="bad">✓</span>' : ''}</span></div>
    </div>
    <div class="verdict">${stamp(okForged)}<p>Підроблений документ «${esc(changed.match(/\d курс/)?.[0] || '')}» проходить перевірку за схемою з методички. У моєму RSA та сама атака не працює: з підпису s і хешу m не можна отримати d, бо для цього треба розкласти n на множники.</p></div>`;
}

// ---------------------------------------------------------------------------
// Події
// ---------------------------------------------------------------------------

document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === t));
  document.querySelectorAll('.tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-' + t.dataset.tab));
}));
document.querySelectorAll('#algPick .mode-btn').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('#algPick .mode-btn').forEach(x => x.classList.toggle('active', x === b)); state.alg = b.dataset.alg;
}));
document.querySelectorAll('#bitsPick .mode-btn').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('#bitsPick .mode-btn').forEach(x => x.classList.toggle('active', x === b)); state.bits = +b.dataset.bits;
}));
$('showSecret').addEventListener('click', e => {
  e.preventDefault();
  const s = $('secret'); s.type = s.type === 'password' ? 'text' : 'password';
  $('showSecret').textContent = s.type === 'password' ? 'показати' : 'сховати';
});
$('showPrivate').addEventListener('change', () => state.key && renderKeySteps());
$('doKeys').addEventListener('click', doKeys);
$('savePub').addEventListener('click', () => download(json(S.publicKeyFile(state.key)), state.key.owner + '_public.key'));
$('savePriv').addEventListener('click', () => download(json(S.privateKeyFile(state.key)), state.key.owner + '_private.key'));

bindDrop('dropSign', 'fileSign', onSignFiles, true);
$('doSign').addEventListener('click', doSign);
$('saveAllSigs').addEventListener('click', () => state.sigs.forEach(s => download(json(s), s.document + '.sig')));

bindDrop('dropVDoc', 'fileVDoc', async f => {
  state.vDoc = { name: f.name, bytes: await readBytes(f) };
  $('nameVDoc').textContent = f.name; $('dropVDoc').classList.add('ready'); updateVerifyBtn();
});
bindDrop('dropVSig', 'fileVSig', async f => {
  try { state.vSig = JSON.parse(await f.text()); if (state.vSig.format !== 'ZI4-SIGNATURE') throw 0; }
  catch (e) { $('nameVSig').textContent = 'це не файл підпису'; state.vSig = null; updateVerifyBtn(); return; }
  $('nameVSig').textContent = f.name; $('dropVSig').classList.add('ready'); updateVerifyBtn();
});
bindDrop('dropVKey', 'fileVKey', async f => {
  try { state.vKey = S.parseKeyFile(JSON.parse(await f.text())); state.vKey.fileName = f.name; }
  catch (e) { $('nameVKey').textContent = 'це не файл ключа'; state.vKey = null; updateVerifyBtn(); return; }
  $('dropVKey').classList.add('ready'); updateVerifyBtn();
});
$('doVerify').addEventListener('click', doVerify);

$('forgeText').value = RESUME;
$('forgeSign').addEventListener('click', forgeSign);
$('forgeCheck').addEventListener('click', () => forgeCheck());
$('forgeEdit').addEventListener('click', forgeEdit);
$('forgeOther').addEventListener('click', forgeOther);
$('forgeRandom').addEventListener('click', forgeRandom);
$('forgeSwap').addEventListener('click', forgeSwap);
$('forgeCrack').addEventListener('click', forgeCrack);
$('doSimple').addEventListener('click', doSimple);
