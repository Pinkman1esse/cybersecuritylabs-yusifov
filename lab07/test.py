"""
test.py - автоматична перевірка ядра «Сейфа»: python test.py
Не потребує Tkinter - перевіряє лише core.py (потрібен тільки Pillow).
"""
import os
import tempfile

from PIL import Image

import core

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print('  ✓ ' + name)
    else:
        failed += 1
        print('  ✗ ' + name)


def make_png(path, w=200, h=150):
    im = Image.new('RGB', (w, h))
    px = im.load()
    for y in range(h):
        for x in range(w):
            px[x, y] = ((x * 7 + y) % 256, (y * 5) % 256, (x + y) % 256)
    im.save(path, 'PNG')


def main():
    tmp = tempfile.mkdtemp()
    txt = os.path.join(tmp, 'resume.txt')
    data = 'РЕЗЮМЕ\nЮсіфов Айхан, група 6.04.122.010.23.3\nПароль ховаємо в картинку.\n'.encode('utf-8')
    open(txt, 'wb').write(data)
    png = os.path.join(tmp, 'c.png'); make_png(png)
    pw = 'Kharkiv-2026'

    print('1. Шифр Віженера')
    c = core.vigenere(data, pw)
    check('шифротекст відрізняється від тексту', c != data)
    check('розшифрування повертає оригінал', core.vigenere(c, pw, decrypt=True) == data)
    check('інший пароль дає інший результат', core.vigenere(data, 'other') != c)
    check('порожній пароль відхиляється', _raises(lambda: core.vigenere(data, '')))

    print('2. Пакет з перевіркою пароля')
    pkg = core.pack_plaintext('resume.txt', data)
    name, pt = core.unpack_plaintext(pkg)
    check('пакет розбирається: ім\'я і текст на місці', name == 'resume.txt' and pt == data)
    check('зіпсований пакет відхиляється', _raises(lambda: core.unpack_plaintext(b'XXXX' + pkg[4:])))

    print('3. LSB: вбудовування і витягування')
    cipher = core.vigenere(pkg, pw)
    stego = os.path.join(tmp, 'stego.png')
    core.embed(cipher, png, stego)
    check('витягнутий шифротекст збігається з вбудованим', core.extract(stego) == cipher)
    check('картинка того ж розміру', Image.open(stego).size == Image.open(png).size)
    # різниця пікселів лише в молодшому біті
    a = Image.open(png).convert('RGB').tobytes()
    b = Image.open(stego).convert('RGB').tobytes()
    maxdiff = max(abs(x - y) for x, y in zip(a, b))
    check('пікселі змінено не більше ніж на 1 (LSB)', maxdiff <= 1)
    check('замалий контейнер відхиляється', _raises(lambda: core.embed(b'x' * 100000, png, stego)))
    check('у звичайній картинці прихованого немає', _raises(lambda: core.extract(png)))

    print('4. Повний цикл protect / restore')
    out = os.path.join(tmp, 'secret.png')
    st = core.protect(txt, png, out, pw)
    check('проміжний .enc видалено автоматично', st['intermediate_removed'] and not os.path.exists(txt + '.enc'))
    res = core.restore(out, pw, tmp)
    check('відновлений файл збігається з оригіналом', open(res['out_path'], 'rb').read() == data)
    check('неправильний пароль блокує відновлення', _raises(lambda: core.restore(out, 'wrong', tmp)))

    print('5. Демонстрація захисту')
    d = core.demo(txt, out, pw)
    check('відкритого тексту в картинці не видно', d['plaintext_visible_in_png'] is False)
    check('правильний пароль відновлює', d['right_password_restores'] is True)
    check('неправильний пароль заблоковано', d['wrong_password_blocked'] is True)

    print(f'\nУсього: {passed} пройдено, {failed} не пройдено')
    raise SystemExit(1 if failed else 0)


def _raises(fn):
    try:
        fn()
        return False
    except Exception:
        return True


if __name__ == '__main__':
    main()
