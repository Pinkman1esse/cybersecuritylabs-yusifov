/*
 * test.js - перевірка sign.js без браузера: node test.js
 */
const S = require('./sign.js');

let passed = 0, failed = 0;
function plural(n, one, few, many) {
  const a = n % 100, b = a % 10;
  return n + ' ' + (a > 10 && a < 20 ? many : b === 1 ? one : b >= 2 && b <= 4 ? few : many);
}
const BITS = n => plural(n, 'біт', 'біти', 'бітів');
function check(name, cond) {
  if (cond) { passed++; console.log('  ✓ ' + name); }
  else { failed++; console.log('  ✗ ' + name); }
}

(async () => {
  console.log('1. Модульна арифметика і прості числа');
  check('5^117 mod 19 = 1', S.modPow(5n, 117n, 19n) === 1n);
  check('17^-1 mod 3120 = 2753 (приклад RSA з підручника)', S.modInverse(17n, 3120n) === 2753n);
  check('561 (число Кармайкла) - складене', !S.isProbablePrime(561n));
  check('2^127 - 1 - просте (число Мерсенна)', S.isProbablePrime((1n << 127n) - 1n));
  check('2^128 + 1 - складене', !S.isProbablePrime((1n << 128n) + 1n));

  console.log('2. Ключі з персональних даних');
  const me = { surname: 'Юсіфов', birth: '17102005', secret: 'тест' };
  const k1 = await S.makeKeys(me, 1024);
  const k2 = await S.makeKeys(me, 1024);
  check(`модуль n має ${BITS(k1.bits)}`, k1.bits === 1024);
  check('ті самі дані - той самий ключ', k1.n === k2.n && k1.d === k2.d);
  check('e·d ≡ 1 (mod φ)', S.E * k1.d % k1.phi === 1n);
  const other = await S.makeKeys({ ...me, secret: 'тест2' }, 1024);
  check('інше секретне слово - зовсім інший ключ', other.n !== k1.n);

  console.log('3. Підпис і перевірка');
  const doc = S.utf8('Резюме: Юсіфов Айхан Аділ огли, студент 4 курсу ХНЕУ');
  for (const alg of S.HASH_ALGS) {
    const sig = await S.signDocument(doc, 'resume.txt', k1, alg);
    const v = await S.verifyDocument(doc, sig, k1);
    check(`${alg}: підпис дійсний`, v.valid);
  }
  const sig = await S.signDocument(doc, 'resume.txt', k1, 'SHA-256');
  const pubOnly = S.parseKeyFile(JSON.parse(JSON.stringify(S.publicKeyFile(k1))));
  check('перевірка лише публічним ключем з файлу', (await S.verifyDocument(doc, sig, pubOnly)).valid);
  check('у файлі публічного ключа немає d, p, q', pubOnly.d === undefined && pubOnly.p === undefined);

  console.log('4. Підробка');
  const changed = S.utf8('Резюме: Юсіфов Айхан Аділ огли, студент 5 курсу ХНЕУ');
  const v1 = await S.verifyDocument(changed, sig, k1);
  check('змінено 1 символ - підпис недійсний', !v1.valid);
  check(`хеш змінився на ${BITS(S.bitDiff(v1.hashNow, sig.hash))} з 256`, S.bitDiff(v1.hashNow, sig.hash) > 90);
  const attacker = await S.makeKeys({ surname: 'Петренко', birth: '15031995', secret: 'secret_word' }, 1024);
  const fake = await S.signDocument(changed, 'resume.txt', attacker, 'SHA-256');
  check('підпис чужим ключем не проходить перевірку моїм', !(await S.verifyDocument(changed, fake, k1)).valid);
  let hits = 0;
  for (let i = 0; i < 2000; i++) {
    const rnd = { ...sig, signature: S.toHex(crypto.getRandomValues(new Uint8Array(128))) };
    if ((await S.verifyDocument(doc, rnd, k1)).valid) hits++;
  }
  check('2000 випадкових підписів - жодного дійсного', hits === 0);

  console.log('5. Схема з методички');
  const sk = await S.simpleKeys(me);
  const ssig = await S.simpleSign(doc, sk.priv);
  check('підпис XOR перевіряється приватним ключем', await S.simpleVerify(doc, ssig, sk.priv));
  const atk = await S.attackSimple(doc, ssig, sk.pub, changed);
  check('з одного підпису відновлено приватний ключ', atk.recoveredPriv === sk.priv);
  check('підроблений підпис для зміненого документа "дійсний"', await S.simpleVerify(changed, atk.forgedSig, sk.priv));
  check('публічний ключ видає приватний mod 1000007', atk.privModP === sk.priv % S.SIMPLE_MOD);

  console.log('6. Підбір секретного слова');
  const weak = await S.makeKeys({ surname: 'Юсіфов', birth: '17102005', secret: 'кава' }, 512);
  const cr = await S.crackSecret('Юсіфов', '17102005', weak);
  check(`слово зі словника знайдено за ${plural(cr.tries, 'спробу', 'спроби', 'спроб')}`, cr.found && cr.word === 'кава');
  const strong = await S.makeKeys({ surname: 'Юсіфов', birth: '17102005', secret: 'q7#Lm2!vR9xZ' }, 512);
  check('випадкове слово словником не знаходиться', !(await S.crackSecret('Юсіфов', '17102005', strong)).found);

  console.log(`\nУсього: ${passed} пройдено, ${failed} не пройдено`);
  process.exit(failed ? 1 : 0);
})();
