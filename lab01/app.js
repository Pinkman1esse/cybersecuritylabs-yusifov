/*
 * app.js - зв'язує інтерфейс з функціями з analyzer.js
 */

const $ = id => document.getElementById(id);

/** Збирає особисті дані з форми. Нічого не зберігається (ні cookie, ні localStorage). */
function readPerson() {
  return {
    lastName: $('lastName').value,
    firstName: $('firstName').value,
    patronymic: $('patronymic').value,
    birthDate: $('birthDate').value,
    studentId: $('studentId').value,
    email: $('email').value,
    extraWords: $('extraWords').value.split(',').map(s => s.trim()).filter(Boolean)
  };
}

/** Екранування тексту перед вставкою в HTML. */
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/** Перерахунок результату для поля пароля. */
function render() {
  const pw = $('password').value;
  if (!pw) { $('result').classList.add('hidden'); return; }
  const r = analyzePassword(pw, readPerson());
  $('result').classList.remove('hidden');

  $('scoreValue').textContent = r.score;
  // колір рівня передається в CSS-змінну: ним фарбуються шкала і штамп
  $('result').style.setProperty('--level', r.level.color);
  $('levelName').textContent = r.level.name;
  // шкала з 10 сегментів
  $('meter').innerHTML = Array.from({ length: 10 }, (_, i) => `<i class="${i < r.score ? 'on' : ''}"></i>`).join('');

  // карта пароля: кожен символ отримує клас за типом знахідки
  $('pwMap').innerHTML = [...pw].map((ch, i) =>
    `<span class="${r.coverage[i] || ''}">${esc(ch)}</span>`).join('');

  $('mLen').textContent = r.length;
  $('mClasses').textContent = `${r.classCount} з 4`;
  $('mEntropy').textContent = `${r.entropy} / ${r.effectiveEntropy}`;
  $('mCrack').textContent = r.crackTime;

  $('findings').innerHTML = r.findings.length
    ? r.findings.map(f => `<li class="${f.severity}">${esc(f.text)}</li>`).join('')
    : '<li class="ok">Зв\'язку з особистими даними і відомих шаблонів не знайдено</li>';
  $('recs').innerHTML = r.recommendations.map(t => `<li>${esc(t)}</li>`).join('');
  $('pwnedResult').textContent = 'Відправляються лише перші 5 символів SHA-1 хешу (k-анонімність).';
}

/** Таблиця порівняння кількох паролів. */
function renderBatch() {
  const person = readPerson();
  const rows = $('batchInput').value.split('\n').map(s => s.trim()).filter(Boolean);
  $('batchTable').querySelector('tbody').innerHTML = rows.map((pw, i) => {
    const r = analyzePassword(pw, person);
    const personal = r.findings.filter(f => ['name', 'date', 'id', 'email', 'extra'].includes(f.group));
    const groups = [...new Set(personal.map(f => ({ name: 'ПІБ', date: 'дата', id: 'студ. квиток', email: 'e-mail', extra: 'інше' })[f.group]))];
    return `<tr><td>${i + 1}</td><td class="mono">${esc(pw)}</td>
      <td><span class="badge" style="background:${r.level.color}">${r.score}</span></td>
      <td>${r.level.name}</td><td>${groups.length ? groups.join(', ') : 'немає'}</td><td>${r.crackTime}</td></tr>`;
  }).join('');
}

// --- обробники подій ---
['password', 'lastName', 'firstName', 'patronymic', 'birthDate', 'studentId', 'email', 'extraWords']
  .forEach(id => $(id).addEventListener('input', render));

$('togglePw').addEventListener('click', () => {
  const hidden = $('password').type === 'password';
  $('password').type = hidden ? 'text' : 'password';
  $('togglePw').textContent = hidden ? 'сховати' : 'показати';
});

document.querySelectorAll('.tab').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b === btn));
  document.querySelectorAll('.tab-body').forEach(b => b.classList.toggle('hidden', b.id !== 'tab-' + btn.dataset.tab));
}));

$('batchBtn').addEventListener('click', renderBatch);
$('genPwBtn').addEventListener('click', () => { $('genOut').textContent = generatePassword(16); });
$('genPhraseBtn').addEventListener('click', () => { $('genOut').textContent = generatePassphrase(4); });
$('genCheckBtn').addEventListener('click', () => {
  const v = $('genOut').textContent;
  if (v === '-') return;
  $('password').value = v;
  document.querySelector('.tab[data-tab="single"]').click();
  render();
});

$('pwnedBtn').addEventListener('click', async () => {
  const pw = $('password').value;
  if (!pw) return;
  $('pwnedResult').textContent = 'Перевіряю...';
  try {
    const n = await checkPwned(pw);
    $('pwnedResult').textContent = n
      ? `⚠ Пароль знайдено у витоках ${n.toLocaleString('uk-UA')} раз(и). Не використовуйте його!`
      : '✔ У базі витоків HIBP цей пароль не знайдено.';
  } catch (e) {
    $('pwnedResult').textContent = 'Немає з\'єднання з api.pwnedpasswords.com';
  }
});
