/*
 * test.js - перевірка mail-crypto.js без браузера: node test.js
 */
const M = require('./mail-crypto.js');
const nodeCrypto = require('crypto');

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name); }
}
const sha = b => nodeCrypto.createHash('sha256').update(b).digest('hex');

(async () => {
  console.log('1. SHA-256, HMAC, PBKDF2, написані вручну');
  check('SHA-256("abc") = ba7816bf… (приклад зі стандарту FIPS 180-4)', M.toHex(M.sha256(M.utf8('abc'))).startsWith('ba7816bf8f01cfea'));
  let same = true;
  for (let n = 0; n < 300; n += 7) { const b = M.randomBytes(n); if (M.toHex(M.sha256(b)) !== sha(b)) same = false; }
  check('збігається з бібліотечним SHA-256 на 43 випадкових масивах довжиною 0-294 байти', same);
  const hm = nodeCrypto.createHmac('sha256', 'key').update('The quick brown fox jumps over the lazy dog').digest('hex');
  check('HMAC збігається з бібліотечним', M.toHex(M.hmac(M.utf8('key'), M.utf8('The quick brown fox jumps over the lazy dog'))) === hm);
  const pb = nodeCrypto.pbkdf2Sync('password', 'salt', 1000, 32, 'sha256').toString('hex');
  check('PBKDF2 збігається з бібліотечним', M.toHex(M.pbkdf2(M.utf8('password'), M.utf8('salt'), 1000)) === pb);

  console.log('2. Ключ з персональних даних');
  const me = { name: 'Aikhan', surname: 'Yusifov', year: '2005', email: 'aikhan.yusifov@hneu.net', secret: '' };
  const k1 = M.personalKey(me), k2 = M.personalKey({ ...me });
  check('ті самі дані - той самий ключ', M.equalBytes(k1, k2));
  check('інша адреса - інший ключ', !M.equalBytes(k1, M.personalKey({ ...me, email: 'other@gmail.com' })));

  console.log('3. Шифрування листа');
  const text = 'Зустрічаємося завтра о 15:00 біля 5 корпусу';
  for (const [alg, name] of [[M.ALG.CTR, 'ZI5-CTR'], [M.ALG.GCM, 'AES-256-GCM']]) {
    const arm = await M.encryptLetter({ text }, k1, alg, M.MODE.PASSWORD);
    const r = await M.decryptLetter(arm, k1);
    check(`${name}: розшифровано без змін`, r.letter.text === text);
  }
  const a1 = await M.encryptLetter({ text }, k1), a2 = await M.encryptLetter({ text }, k1);
  check('той самий текст двічі дає різний шифротекст (випадковий nonce)', a1 !== a2);
  const file = { name: 'розклад.txt', type: 'text/plain', data: M.utf8('Пн: ЗІ, Вт: ТРПЗ') };
  const withFile = await M.decryptLetter(await M.encryptLetter({ text, files: [file] }, k1), k1);
  check('вкладення і його назва розшифровані', withFile.letter.files[0].name === 'розклад.txt' && M.fromUtf8(withFile.letter.files[0].data) === 'Пн: ЗІ, Вт: ТРПЗ');

  console.log('4. Цілісність');
  const { box } = M.parseMessage(a1);
  for (const [pos, what] of [[30, 'байт шифротексту'], [box.length - 1, 'байт тегу'], [5, 'заголовок (режим ключа)']]) {
    const bad = box.slice(); bad[pos] ^= 1;
    let err = '';
    try { await M.openBytes(bad, k1); } catch (e) { err = e.message; }
    check(`змінено ${what} - лист не відкривається`, err.startsWith('Перевірка цілісності'));
  }
  let err = '';
  try { await M.decryptLetter(a1, M.personalKey({ ...me, year: '2004' })); } catch (e) { err = e.message; }
  check('неправильний ключ (інший рік) - відмова', err.startsWith('Перевірка цілісності'));

  console.log('5. Діффі - Геллман');
  const hneu = M.dhKeys(me), gmail = M.dhKeys({ ...me, email: 'second@gmail.com', secret: 'інше' });
  const pubText = M.armorPublic(gmail), parsed = M.parsePublic(pubText);
  check('публічний ключ переживає копіювання через текст', parsed.email === 'second@gmail.com' && M.equalBytes(parsed.pub, gmail.pub));
  const s1 = M.dhShared(hneu, gmail.pub), s2 = M.dhShared(gmail, hneu.pub);
  check('обидві сторони отримали однаковий спільний ключ', M.equalBytes(s1, s2));
  const eve = M.dhKeys({ name: 'Eve', surname: 'X', year: '2000', email: 'eve@evil.com' });
  check('у зловмисника з публічними ключами - інший ключ', !M.equalBytes(M.dhShared(eve, hneu.pub), s1));
  const msg = await M.encryptLetter({ text }, s1, M.ALG.CTR, M.MODE.DH);
  check('лист, зашифрований спільним ключем, відкривається на другій стороні', (await M.decryptLetter(msg, s2)).letter.text === text);

  console.log('6. Заголовки .eml');
  const eml = 'From: Aikhan <a@hneu.net>\r\nSubject: =?UTF-8?B?0JvQoDUgLSDQt9Cw0YjQuNGE0YDQvtCy0LDQvdC40Lkg0LvQuNGB0YI=?=\r\nReceived: from a\r\n by b\r\n\r\n-----BEGIN PGP MESSAGE-----';
  const p = M.parseEml(eml);
  check('тема розкодована: «ЛР5 - зашифрований лист»', p.headers.find(h => h.name === 'Subject').value === 'ЛР5 - зашифрований лист');
  check('рядок-продовження склеєно', p.headers.find(h => h.name === 'Received').value === 'from a by b');

  // PGP: пакет 1 (старий формат, довжина 2 байти): версія 3, ID ключа, RSA, MPI 3072 біти; далі пакет 20 (AEAD, AES-256, OCB)
  const bin = Uint8Array.from([0x85, 0x00, 0x0c, 3, 0x64, 0x30, 0x3a, 0x73, 0x0f, 0x9c, 0x25, 0x3d, 1, 0x0c, 0x00, 0xd4, 0x04, 1, 9, 2, 16]);
  const pgp = M.pgpPackets('-----BEGIN PGP MESSAGE-----\n\n' + M.toB64(bin) + '\n-----END PGP MESSAGE-----');
  check('PGP: ID ключа отримувача і шифр видно без ключа', pgp.recipients[0].keyId === '6430 3A73 0F9C 253D' && pgp.recipients[0].bits === 3072 && pgp.data.cipher === 'AES-256' && pgp.data.mode === 'OCB');

  console.log(`\nУсього: ${passed} пройдено, ${failed} не пройдено`);
  process.exit(failed ? 1 : 0);
})();
