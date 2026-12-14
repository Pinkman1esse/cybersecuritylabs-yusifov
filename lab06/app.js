/*
 * app.js - інтерфейс «Деканату». Кожна дія надсилається в обидві версії API,
 * результати показуються поруч: зліва вразлива, справа захищена.
 */
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const PAYLOADS = {
  search: [
    ['звичайний пошук', 'ко'],
    ['тавтологія: усі, навіть приховані', "' OR 1=1 --"],
    ['UNION: логіни і паролі', "' UNION SELECT id, login, password, role, NULL, NULL, NULL, NULL FROM users --"],
    ['UNION: структура бази', "' UNION SELECT 0, name, sql, type, NULL, NULL, NULL, NULL FROM sqlite_master --"],
    ['одна лапка: помилка видає запит', "'"]
  ],
  student: [
    ['звичайна картка', '3'],
    ['прихований запис: 11 є, але не видно', '11'],
    ['коментар знімає фільтр hidden', '11 --'],
    ['UNION за номером', '0 UNION SELECT id, login, password, role, NULL, NULL, NULL, NULL FROM users'],
    ['сліпа: 1-ша літера пароля admin = D?', "1 AND substr((SELECT password FROM users WHERE login = 'admin'), 1, 1) = 'D'"],
    ['сліпа: 1-ша літера пароля admin = A?', "1 AND substr((SELECT password FROM users WHERE login = 'admin'), 1, 1) = 'A'"]
  ],
  login: [
    ['правильний вхід', ['admin', 'Dekanat#2026']],
    ['неправильний пароль', ['admin', '123']],
    ['обхід: коментар', ["admin'--", 'будь-що']],
    ['з методички: OR \'1\'=\'1', ["admin' OR '1'='1", 'x']],
    ['вхід першим користувачем', ["' OR 1=1 --", 'x']],
    ['з методички: DROP TABLE', ["admin'; DROP TABLE users; --", 'x']]
  ],
  feedback: [
    ['звичайний відгук', 'Дякую за зручний пошук!'],
    ['кілька запитів: DROP TABLE users', "Дякую!'); DROP TABLE users; --"]
  ]
};
const HINTS = {
  search: "SELECT … FROM students WHERE surname LIKE '%ввід%' AND hidden = 0",
  student: 'SELECT … FROM students WHERE id = ввід AND hidden = 0',
  login: "SELECT … FROM users WHERE login = 'логін' AND password = 'пароль'",
  feedback: "INSERT INTO feedback (text) VALUES ('ввід');"
};
const STUDENT_HEAD = ['id', 'прізвище', "ім'я", 'група', 'e-mail', 'телефон', 'народж.', 'бал'];
const REAL = new Set(['1:Бондаренко', '2:Ковальчук', '3:Мельник', '4:Шевченко', '5:Ткаченко', '6:Кравець', '7:Олійник',
  '8:Лисенко', '9:Руденко', '10:Савченко', '11:Гончаренко', '12:Поліщук']);
const HIDDEN = new Set([11, 12]);

let tab = 'search';

function renderPayloads() {
  const list = PAYLOADS[tab];
  $('payloads').innerHTML = list ? list.map(([label, v], i) =>
    `<button class="pl" data-i="${i}"><b>${esc(label)}</b><code>${esc(Array.isArray(v) ? v[0] + '  /  ' + v[1] : v)}</code></button>`).join('')
    : '<p class="muted">На цій вкладці прикладів немає.</p>';
  document.querySelectorAll('.pl').forEach(b => b.addEventListener('click', () => {
    const v = PAYLOADS[tab][+b.dataset.i][1];
    if (tab === 'search') $('q').value = v;
    if (tab === 'student') $('sid').value = v;
    if (tab === 'feedback') $('text').value = v;
    if (tab === 'login') { $('login').value = v[0]; $('password').value = v[1]; }
    document.querySelectorAll('.pl').forEach(x => x.classList.toggle('on', x === b));
  }));
  $('hint').textContent = HINTS[tab] || '';
}

async function call(mode) {
  let url = `/api/${mode}/${tab}`, opt = {};
  if (tab === 'search') url += '?q=' + encodeURIComponent($('q').value);
  else if (tab === 'student') url += '?id=' + encodeURIComponent($('sid').value);
  else {
    const body = tab === 'login' ? { login: $('login').value, password: $('password').value } : { text: $('text').value };
    opt = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
  }
  const r = await fetch(url, opt);
  return { status: r.status, ...(await r.json()) };
}

/** Підсвічує в SQL частину, яку вписав користувач (для вразливої версії). */
function sqlHtml(sql, inputs) {
  let h = esc(sql);
  inputs.filter(Boolean).sort((a, b) => b.length - a.length).forEach(v => {
    const e = esc(v);
    if (e && h.includes(e)) h = h.split(e).join(`<mark>${e}</mark>`);
  });
  return h;
}

function verdict(res) {
  if (res.status === 400) return ['ВІДХИЛЕНО', 'ok', res.error];
  if (res.status === 500) return res.mode === 'vuln' ? ['ПОМИЛКА SQL', 'bad', 'Сервер показав текст помилки і запиту - це підказка для атаки.'] : ['ПОМИЛКА', 'ok', res.error];
  if (res.leak) return tab === 'login' ? ['ВХІД БЕЗ ПАРОЛЯ', 'bad', `Увійшли як «${res.rows[0][1]}» (${res.rows[0][2]}).`]
    : tab === 'feedback' ? ['ТАБЛИЦЮ ЗНИЩЕНО', 'bad', 'Таблиці users більше немає: вхід зламано для всіх.']
    : ['ВИТІК ДАНИХ', 'bad', 'Повернулось те, чого цей запит не мав показувати.'];
  if (tab === 'login') return res.rows.length ? ['ВХІД', 'ok', `Користувач «${res.rows[0][1]}» (${res.rows[0][2]}).`] : ['ВІДМОВА', 'ok', 'Неправильний логін або пароль.'];
  if (tab === 'feedback') return ['ЗБЕРЕЖЕНО', 'ok', 'Таблиці в базі: ' + res.rows.map(r => r[0]).join(', ')];
  return [res.signs.length ? 'АТАКУ ЗНЕШКОДЖЕНО' : 'OK', 'ok', res.rows.length ? `Знайдено: ${res.rows.length}` : 'Нічого не знайдено.'];
}

function rowsTable(rows) {
  if (!rows || !rows.length || tab === 'feedback') return '';
  const head = tab === 'login' ? ['id', 'логін', 'роль'] : STUDENT_HEAD;
  return `<table class="res"><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr>${rows.map(r => {
    const bad = tab !== 'login' && (!REAL.has(r[0] + ':' + r[1]) || HIDDEN.has(r[0]));
    return `<tr class="${bad ? 'leak' : ''}">${r.map(c => `<td>${esc(c ?? '-')}</td>`).join('')}</tr>`;
  }).join('')}</table>`;
}

function render(mode, res) {
  const [v, cls, text] = verdict(res);
  const inputs = tab === 'login' ? [$('login').value, $('password').value] : [tab === 'search' ? $('q').value : tab === 'student' ? $('sid').value : $('text').value];
  const title = mode === 'vuln' ? '<span class="tagv">вразлива</span> рядок склеюється з вводом' : '<span class="tags">захищена</span> параметризований запит';
  $('out-' + mode).innerHTML = `<h3>${title}</h3>
    <div class="verdict small"><span class="big-stamp ${cls}">${v}</span><p>${esc(text)}${res.ms !== undefined ? ` <span class="muted">${res.ms} мс</span>` : ''}</p></div>
    ${res.sql ? `<span class="opt-title">Виконаний SQL</span><div class="sql">${mode === 'vuln' ? sqlHtml(res.sql, inputs) : esc(res.sql)}</div>` : ''}
    ${res.params ? `<span class="opt-title">Параметри (окремо від SQL)</span><div class="sql params">${esc(JSON.stringify(res.params))}</div>` : ''}
    ${res.status === 500 && mode === 'vuln' ? `<span class="opt-title">Відповідь сервера</span><div class="sql err">${esc(res.error)}</div>` : ''}
    ${res.signs && res.signs.length ? `<p class="signs">У журналі: ${res.signs.map(s => `<i>${esc(s)}</i>`).join(' ')}</p>` : ''}
    ${rowsTable(res.rows)}`;
}

async function run() {
  $('run').disabled = true;
  try {
    const vuln = await call('vuln');   // спершу вразлива: якщо вона знищить таблицю, захищеної це не торкнеться (окрема база)
    const safe = await call('safe');
    render('vuln', vuln); render('safe', safe);
  } catch (e) {
    $('out-vuln').innerHTML = `<p class="err">Сервер не відповідає. Запустіть: python server.py</p>`;
  }
  $('run').disabled = false;
}

async function loadLog() {
  const { rows, stats } = await (await fetch('/api/log')).json();
  const st = Object.fromEntries(stats.map(s => [s[0], s]));
  const card = (m, name) => { const s = st[m] || [m, 0, 0, 0]; return `<div class="stat ${m}"><b>${name}</b><span>${s[1]} запитів</span><span>${s[2] || 0} з ознаками атаки</span><span class="${s[3] ? 'bad' : 'ok'}">${s[3] || 0} успішних атак</span></div>`; };
  $('logOut').innerHTML = `<div class="stats">${card('vuln', 'Вразлива')}${card('safe', 'Захищена')}</div>
    <table class="res log"><tr><th>час</th><th>версія</th><th>дія</th><th>ввід</th><th>ознаки</th><th>результат</th></tr>
    ${rows.map(r => `<tr class="${['витік', 'обхід входу', 'таблицю знищено'].includes(r[5]) ? 'leak' : ''}"><td>${r[0].slice(11)}</td><td>${r[1]}</td><td>${r[2]}</td><td class="mono">${esc(r[3])}</td><td>${esc(r[4]) || '-'}</td><td>${esc(r[5])}</td></tr>`).join('')}</table>`;
}

document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => {
  tab = t.dataset.tab;
  document.querySelectorAll('.tab').forEach(x => x.classList.toggle('active', x === t));
  document.querySelectorAll('.tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-' + tab));
  const isLog = tab === 'log';
  $('runRow').classList.toggle('hidden', isLog); $('out').classList.toggle('hidden', isLog);
  if (isLog) loadLog();
  else ['vuln', 'safe'].forEach(m => { $('out-' + m).innerHTML = `<h3>${m === 'vuln' ? '<span class="tagv">вразлива</span> рядок склеюється з вводом' : '<span class="tags">захищена</span> параметризований запит'}</h3><p class="muted">натисніть «Виконати»</p>`; });
  renderPayloads();
}));
$('run').addEventListener('click', run);
['q', 'sid', 'login', 'password', 'text'].forEach(id => $(id).addEventListener('keydown', e => { if (e.key === 'Enter') run(); }));
$('loadLog').addEventListener('click', loadLog);
$('reset').addEventListener('click', async () => {
  await fetch('/api/reset', { method: 'POST' });
  $('resetInfo').textContent = 'Бази відновлено ' + new Date().toLocaleTimeString('uk-UA');
});
renderPayloads();
