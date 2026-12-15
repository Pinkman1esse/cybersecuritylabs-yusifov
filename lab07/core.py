"""
core.py - ядро «Сейфа»: двоетапне оборотне перетворення файлу.

Етап 1 - шифрування поліалфавітним шифром Віженера (над байтами, за ключем-паролем).
Етап 2 - вбудовування шифротексту в PNG-контейнер методом LSB (заміна молодших бітів пікселів).

Зворотний бік - витягування даних з PNG і розшифрування за тим самим паролем.

Залежності: лише Pillow (модуль PIL). Без Tkinter - цей файл можна імпортувати і тестувати окремо.
"""
import hashlib
import os
import struct

from PIL import Image

PKG_MAGIC = b'LB7\x01'      # мітка пакета всередині шифротексту - для перевірки правильності пароля
STEGO_MAGIC = b'LSB7'       # мітка на початку даних, вбудованих у картинку


# ---------------------------------------------------------------------------
# Етап 1. Шифр Віженера над байтами
# ---------------------------------------------------------------------------
def vigenere(data: bytes, password: str, decrypt: bool = False) -> bytes:
    """
    Поліалфавітний шифр Віженера, узагальнений на 256-символьний байтовий алфавіт.
    Класичний Віженер зсуває літери за таблицею A..Z; тут кожен байт тексту зсувається
    на байт ключа за модулем 256, тож шифр працює з будь-яким вмістом (кирилиця, цифри, PNG).
        шифрування:   C[i] = (P[i] + K[i mod |K|]) mod 256
        розшифрування: P[i] = (C[i] - K[i mod |K|]) mod 256
    """
    key = password.encode('utf-8')
    if not key:
        raise ValueError('Порожній пароль.')
    out = bytearray(len(data))
    klen = len(key)
    for i, b in enumerate(data):
        k = key[i % klen]
        out[i] = (b - k) % 256 if decrypt else (b + k) % 256
    return bytes(out)


def pack_plaintext(name: str, plaintext: bytes) -> bytes:
    """Пакет: мітка + ім'я файлу + довжина + контрольна сума + сам текст.
    Мітку й суму використовуємо, щоб при розшифруванні відрізнити правильний пароль від хибного."""
    name_b = os.path.basename(name).encode('utf-8')[:255]
    checksum = hashlib.sha256(plaintext).digest()[:16]
    return PKG_MAGIC + bytes([len(name_b)]) + name_b + struct.pack('>I', len(plaintext)) + checksum + plaintext


def unpack_plaintext(package: bytes):
    """Розбирає пакет назад. Кидає ValueError, якщо мітка або сума не збіглися (хибний пароль / пошкодження)."""
    if package[:4] != PKG_MAGIC:
        raise ValueError('Неправильний пароль або пошкоджені дані (мітка не збіглася).')
    nlen = package[4]
    pos = 5 + nlen
    name = package[5:pos].decode('utf-8', 'replace')
    (length,) = struct.unpack('>I', package[pos:pos + 4]); pos += 4
    checksum = package[pos:pos + 16]; pos += 16
    plaintext = package[pos:pos + length]
    if hashlib.sha256(plaintext).digest()[:16] != checksum:
        raise ValueError('Контрольна сума не збіглася: пароль неправильний або дані пошкоджено.')
    return name, plaintext


# ---------------------------------------------------------------------------
# Етап 2. LSB-стеганографія у PNG
# ---------------------------------------------------------------------------
def capacity_bytes(png_path: str) -> int:
    """Скільки байтів даних вміщує контейнер (3 біти на піксель, мінус 8-байтовий заголовок)."""
    with Image.open(png_path) as im:
        w, h = im.size
    return (w * h * 3) // 8 - len(STEGO_MAGIC) - 4


def _bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def embed(cipher: bytes, container_png: str, out_png: str):
    """Вбудовує шифротекст у молодші біти пікселів контейнера і зберігає новий PNG."""
    img = Image.open(container_png).convert('RGB')
    w, h = img.size
    blob = STEGO_MAGIC + struct.pack('>I', len(cipher)) + cipher
    need = len(blob) * 8
    if need > w * h * 3:
        raise ValueError(f'Замалий контейнер: потрібно {need} біт, є {w * h * 3}. Візьміть більшу картинку.')
    px = img.load()
    bit_iter = _bits(blob)
    done = False
    for y in range(h):
        if done:
            break
        for x in range(w):
            r, g, b = px[x, y]
            chan = [r, g, b]
            for c in range(3):
                try:
                    chan[c] = (chan[c] & ~1) | next(bit_iter)
                except StopIteration:
                    done = True
                    break
            px[x, y] = (chan[0], chan[1], chan[2])
            if done:
                break
    img.save(out_png, 'PNG')


def extract(stego_png: str) -> bytes:
    """Витягує шифротекст з картинки. Читає заголовок, дізнається довжину, повертає шифротекст."""
    img = Image.open(stego_png).convert('RGB')
    w, h = img.size
    px = img.load()

    def read_bits(n):
        vals = []
        got = 0
        for y in range(h):
            for x in range(w):
                for c in px[x, y]:
                    vals.append(c & 1)
                    got += 1
                    if got >= n:
                        return vals
        return vals

    header_bits = read_bits((len(STEGO_MAGIC) + 4) * 8)
    header = _bits_to_bytes(header_bits)
    if header[:len(STEGO_MAGIC)] != STEGO_MAGIC:
        raise ValueError('У цьому файлі немає прихованих даних (мітку LSB7 не знайдено).')
    (clen,) = struct.unpack('>I', header[len(STEGO_MAGIC):len(STEGO_MAGIC) + 4])
    total = (len(STEGO_MAGIC) + 4 + clen) * 8
    all_bits = read_bits(total)
    data = _bits_to_bytes(all_bits)
    return data[len(STEGO_MAGIC) + 4:len(STEGO_MAGIC) + 4 + clen]


def _bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


# ---------------------------------------------------------------------------
# Повний цикл (високорівневі функції для GUI)
# ---------------------------------------------------------------------------
def protect(text_path: str, container_png: str, out_png: str, password: str, keep_intermediate=False):
    """
    Захищає текстовий файл: читає -> Віженер -> (проміжний .enc) -> вбудовує у PNG -> видаляє .enc.
    Повертає словник зі статистикою для журналу.
    """
    with open(text_path, 'rb') as f:
        plaintext = f.read()
    package = pack_plaintext(text_path, plaintext)
    cipher = vigenere(package, password)

    enc_path = text_path + '.enc'       # проміжний файл з шифротекстом
    with open(enc_path, 'wb') as f:
        f.write(cipher)

    embed(cipher, container_png, out_png)

    removed = False
    if not keep_intermediate and os.path.exists(enc_path):
        os.remove(enc_path)             # автоматичне видалення проміжного файлу
        removed = True

    return {
        'plaintext_bytes': len(plaintext),
        'cipher_bytes': len(cipher),
        'enc_path': enc_path,
        'intermediate_removed': removed,
        'capacity_bytes': capacity_bytes(container_png),
        'out_png': out_png,
    }


def restore(stego_png: str, password: str, out_dir: str):
    """Відновлює файл: витягує шифротекст -> Віженер назад -> перевіряє -> записує відновлений файл."""
    cipher = extract(stego_png)
    package = vigenere(cipher, password, decrypt=True)
    name, plaintext = unpack_plaintext(package)
    out_path = os.path.join(out_dir, 'відновлено_' + (name or 'file.txt'))
    with open(out_path, 'wb') as f:
        f.write(plaintext)
    return {'out_path': out_path, 'name': name, 'plaintext_bytes': len(plaintext)}


def demo(text_path: str, stego_png: str, password: str):
    """
    Доказ, що без картинки+пароля текст прочитати не можна. Повертає факти для показу в інтерфейсі.
    """
    with open(text_path, 'rb') as f:
        original = f.read()

    # 1) чи схожа стего-картинка на оригінал (різниця молодших бітів майже непомітна)
    # 2) чи видно відкритий текст у сирих байтах стего-файлу
    with open(stego_png, 'rb') as f:
        raw = f.read()
    snippet = original[:24]
    plaintext_visible = snippet in raw and len(snippet) > 0

    # 3) розшифрування з ПРАВИЛЬНИМ паролем
    cipher = extract(stego_png)
    ok_name, ok_text = unpack_plaintext(vigenere(cipher, password, decrypt=True))
    right_ok = ok_text == original

    # 4) розшифрування з НЕПРАВИЛЬНИМ паролем (свідомо інший, щоб відрізнявся з першого байта)
    wrong_pw = 'хибний-пароль'
    if wrong_pw == password:
        wrong_pw = 'інший-пароль'
    try:
        unpack_plaintext(vigenere(cipher, wrong_pw, decrypt=True))
        wrong_blocked = False
    except ValueError:
        wrong_blocked = True
    wrong_preview = vigenere(cipher, wrong_pw, decrypt=True)[:40]

    return {
        'plaintext_visible_in_png': plaintext_visible,
        'right_password_restores': right_ok,
        'wrong_password_blocked': wrong_blocked,
        'wrong_preview_hex': wrong_preview.hex(),
        'cipher_preview_hex': cipher[:40].hex(),
        'cipher_bytes': len(cipher),
        'restored_bytes': len(ok_text),
    }


def compare_images(a_png: str, b_png: str):
    """Порівнює два PNG однакового розміру: скільки пікселів змінено і на скільки максимум."""
    with Image.open(a_png) as a, Image.open(b_png) as b:
        a, b = a.convert('RGB'), b.convert('RGB')
        if a.size != b.size:
            raise ValueError('Картинки різного розміру.')
        ra, rb = a.tobytes(), b.tobytes()
    changed_px, max_diff = 0, 0
    for i in range(0, len(ra), 3):
        d = max(abs(ra[i] - rb[i]), abs(ra[i + 1] - rb[i + 1]), abs(ra[i + 2] - rb[i + 2]))
        if d:
            changed_px += 1
            if d > max_diff:
                max_diff = d
    return {'pixels': len(ra) // 3, 'changed_pixels': changed_px, 'max_diff': max_diff}
