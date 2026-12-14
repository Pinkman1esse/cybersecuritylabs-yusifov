"""
server.py - «Деканат»: навчальний застосунок для ЛР6 (SQL-ін'єкції).

Запуск:   python server.py          (потім відкрити http://127.0.0.1:8006)
Потрібен лише Python 3.8+ - сторонніх бібліотек немає (http.server + sqlite3).

Той самий функціонал є у двох версіях:
  /api/vuln/...  - ВРАЗЛИВА: ввід користувача вклеюється прямо в текст SQL-запиту;
  /api/safe/...  - ЗАХИЩЕНА: параметризовані запити + додаткові заходи.

Ендпоінти (mode = vuln | safe):
  GET  /api/<mode>/search?q=...       пошук студентів за прізвищем
  GET  /api/<mode>/student?id=...     картка студента за номером
  POST /api/<mode>/login              вхід (JSON: {"login": ..., "password": ...})
  POST /api/<mode>/feedback           відгук (JSON: {"text": ...}) - демонстрація кількох запитів через ;
  GET  /api/log                       журнал запитів і виявлених атак
  POST /api/reset                     відновити обидві бази з нуля

Застосунок слухає лише 127.0.0.1 - не відкривайте його в мережу: вразлива версія вразлива навмисно.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, 'data')
VULN_DB = os.path.join(DATA, 'vuln.db')
SAFE_DB = os.path.join(DATA, 'safe.db')
LOG_DB = os.path.join(DATA, 'log.db')
PORT = int(os.environ.get('PORT', 8006))

# ---------------------------------------------------------------------------
# Тестові дані: вигадані люди, збіги з реальними випадкові
# ---------------------------------------------------------------------------
STUDENTS = [
    # прізвище, ім'я, група, e-mail, телефон, дата народження, середній бал, прихований
    ('Бондаренко', 'Олена', '6.04.122.010.23.1', 'o.bondarenko@student.example', '+380 67 111 2201', '2005-03-14', 91.5, 0),
    ('Ковальчук', 'Андрій', '6.04.122.010.23.1', 'a.kovalchuk@student.example', '+380 50 111 2202', '2005-07-02', 78.0, 0),
    ('Мельник', 'Ірина', '6.04.122.010.23.2', 'i.melnyk@student.example', '+380 63 111 2203', '2004-11-23', 84.2, 0),
    ('Шевченко', 'Дмитро', '6.04.122.010.23.2', 'd.shevchenko@student.example', '+380 97 111 2204', '2005-01-30', 69.8, 0),
    ('Ткаченко', 'Марія', '6.04.122.010.23.3', 'm.tkachenko@student.example', '+380 66 111 2205', '2005-09-09', 95.1, 0),
    ('Кравець', 'Богдан', '6.04.122.010.23.3', 'b.kravets@student.example', '+380 68 111 2206', '2004-12-12', 73.4, 0),
    ('Олійник', 'Софія', '6.04.122.010.23.3', 's.oliinyk@student.example', '+380 99 111 2207', '2005-05-27', 88.9, 0),
    ('Лисенко', 'Максим', '6.04.122.010.23.1', 'm.lysenko@student.example', '+380 73 111 2208', '2005-02-18', 81.0, 0),
    ('Руденко', 'Анна', '6.04.122.010.23.2', 'a.rudenko@student.example', '+380 95 111 2209', '2004-10-05', 90.3, 0),
    ('Савченко', 'Ігор', '6.04.122.010.23.3', 'i.savchenko@student.example', '+380 67 111 2210', '2005-08-21', 66.7, 0),
    # «приховані» записи: відраховані / академвідпустка - звичайний пошук їх не показує
    ('Гончаренко', 'Віктор', '6.04.122.010.23.2', 'v.honcharenko@student.example', '+380 50 111 2211', '2004-04-04', 52.0, 1),
    ('Поліщук', 'Яна', '6.04.122.010.23.1', 'y.polishchuk@student.example', '+380 63 111 2212', '2005-06-16', 47.5, 1),
]
USERS = [
    # логін, пароль, роль
    ('admin', 'Dekanat#2026', 'адміністратор'),
    ('metodyst', 'kafedra122', 'методист'),
    ('o.bondarenko', 'olena2005', 'студент'),
    ('m.tkachenko', 'qwerty123', 'студент'),
]


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100_000)
    return salt.hex() + '$' + h.hex()


def check_password(password, stored):
    salt_hex, h_hex = stored.split('$')
    h = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), 100_000)
    return hmac.compare_digest(h.hex(), h_hex)


def build_databases():
    """Створює vuln.db (паролі відкритим текстом, як у старих системах) і safe.db (паролі - PBKDF2), очищає журнал."""
    os.makedirs(DATA, exist_ok=True)
    for path, hashed in ((VULN_DB, False), (SAFE_DB, True)):
        if os.path.exists(path):
            os.remove(path)
        con = sqlite3.connect(path)
        con.executescript('''
            CREATE TABLE students (id INTEGER PRIMARY KEY, surname TEXT, name TEXT, group_name TEXT,
                                   email TEXT, phone TEXT, birth TEXT, avg_grade REAL, hidden INTEGER);
            CREATE TABLE users (id INTEGER PRIMARY KEY, login TEXT UNIQUE, password TEXT, role TEXT);
            CREATE TABLE feedback (id INTEGER PRIMARY KEY, text TEXT);
        ''')
        con.executemany('INSERT INTO students (surname, name, group_name, email, phone, birth, avg_grade, hidden) '
                        'VALUES (?, ?, ?, ?, ?, ?, ?, ?)', STUDENTS)
        con.executemany('INSERT INTO users (login, password, role) VALUES (?, ?, ?)',
                        [(l, hash_password(p) if hashed else p, r) for l, p, r in USERS])
        con.commit()
        con.close()
    if os.path.exists(LOG_DB):
        os.remove(LOG_DB)
    con = sqlite3.connect(LOG_DB)
    con.execute('CREATE TABLE log (id INTEGER PRIMARY KEY, ts TEXT, mode TEXT, endpoint TEXT, input TEXT, '
                'signs TEXT, outcome TEXT, rows INTEGER)')
    con.commit()
    con.close()


# ---------------------------------------------------------------------------
# Виявлення ознак ін'єкції - для журналу (в захищеній версії захищають не вони, а параметри)
# ---------------------------------------------------------------------------
SIGNS = [
    ('лапка', r"'"),
    ('коментар --', r'--'),
    ('коментар /*', r'/\*'),
    ('UNION', r'\bunion\b'),
    ('OR/AND-тавтологія', r"\b(or|and)\b\s*('?\w+'?)\s*=\s*\2|\bor\b\s+\d+\s*=\s*\d+|\bor\b\s+'[^']*'\s*=\s*'"),
    ('кілька запитів ;', r';\s*\w'),
    ('DROP/DELETE/UPDATE', r'\b(drop|delete|update|insert|alter)\b'),
    ('службові таблиці', r'sqlite_master|information_schema'),
    ('сліпа ін\'єкція', r'\b(sleep|randomblob|substr|unicode|case\s+when)\b'),
]


def detect(text):
    return [name for name, rx in SIGNS if re.search(rx, text or '', re.I)]


def log(mode, endpoint, value, outcome, rows):
    signs = detect(value)
    con = sqlite3.connect(LOG_DB)
    con.execute('INSERT INTO log (ts, mode, endpoint, input, signs, outcome, rows) VALUES (?, ?, ?, ?, ?, ?, ?)',
                (time.strftime('%Y-%m-%d %H:%M:%S'), mode, endpoint, value[:300], ', '.join(signs), outcome, rows))
    con.commit()
    con.close()
    return signs


# ---------------------------------------------------------------------------
# ВРАЗЛИВА версія: рядки склеюються з вводом
# ---------------------------------------------------------------------------
STUDENT_COLS = 'id, surname, name, group_name, email, phone, birth, avg_grade'


def vuln_conn():
    return sqlite3.connect(VULN_DB)


def vuln_search(q):
    sql = f"SELECT {STUDENT_COLS} FROM students WHERE surname LIKE '%{q}%' AND hidden = 0"
    return sql, vuln_conn().execute(sql).fetchall()


def vuln_student(sid):
    sql = f"SELECT {STUDENT_COLS} FROM students WHERE id = {sid} AND hidden = 0"
    return sql, vuln_conn().execute(sql).fetchall()


def tables(path):
    return [r[0] for r in sqlite3.connect(path).execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]


def vuln_feedback(text):
    """Відгук зберігається через executescript - він виконує КІЛЬКА запитів підряд (так роблять старі скрипти міграцій)."""
    sql = f"INSERT INTO feedback (text) VALUES ('{text}');"
    con = vuln_conn()
    con.executescript(sql)
    con.close()
    return sql, [[t] for t in tables(VULN_DB)]


def vuln_login(login, password):
    sql = f"SELECT id, login, role FROM users WHERE login = '{login}' AND password = '{password}'"
    return sql, vuln_conn().execute(sql).fetchall()


# ---------------------------------------------------------------------------
# ЗАХИЩЕНА версія
#   1) параметризовані запити - ввід ніколи не стає частиною SQL;
#   2) перевірка формату (id - ціле число, довжина пошуку <= 100);
#   3) з'єднання лише для читання (mode=ro) для пошуку і картки;
#   4) паролі - PBKDF2 з сіллю, порівняння в Python;
#   5) обмеження: 5 невдалих входів за хвилину з однієї адреси;
#   6) загальні повідомлення про помилки без тексту SQL.
# ---------------------------------------------------------------------------
def safe_ro():
    return sqlite3.connect(f'file:{SAFE_DB}?mode=ro', uri=True)


class Rejected(Exception):
    pass


def safe_search(q):
    if len(q) > 100:
        raise Rejected('Запит задовгий (більше 100 символів).')
    sql = f"SELECT {STUDENT_COLS} FROM students WHERE surname LIKE ? ESCAPE '\\' AND hidden = 0"
    pattern = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
    return sql, [pattern], safe_ro().execute(sql, (pattern,)).fetchall()


def safe_student(sid):
    if not re.fullmatch(r'\d{1,6}', sid or ''):
        raise Rejected('Номер студента має бути цілим числом.')
    sql = f'SELECT {STUDENT_COLS} FROM students WHERE id = ? AND hidden = 0'
    return sql, [int(sid)], safe_ro().execute(sql, (int(sid),)).fetchall()


def safe_feedback(text):
    if len(text) > 500:
        raise Rejected('Відгук задовгий (більше 500 символів).')
    sql = 'INSERT INTO feedback (text) VALUES (?)'
    con = sqlite3.connect(SAFE_DB)
    con.execute(sql, (text,))
    con.commit()
    con.close()
    return sql, [text], [[t] for t in tables(SAFE_DB)]


FAILED = {}  # ip -> [час невдалих спроб]


def safe_login(login, password, ip):
    now = time.time()
    FAILED[ip] = [t for t in FAILED.get(ip, []) if now - t < 60]
    if len(FAILED[ip]) >= 5:
        raise Rejected('Забагато невдалих спроб. Зачекайте хвилину.')
    sql = 'SELECT id, login, role, password FROM users WHERE login = ?'
    row = sqlite3.connect(SAFE_DB).execute(sql, (login,)).fetchone()
    if row and check_password(password, row[3]):
        FAILED[ip] = []
        return sql, [login], [row[:3]]
    FAILED[ip].append(now)
    return sql, [login], []


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
STATIC = {'/': 'index.html', '/index.html': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css'}
TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
         '.woff2': 'font/woff2'}


class Handler(BaseHTTPRequestHandler):
    server_version = 'Dekanat/1.0'

    def log_message(self, fmt, *args):  # тихіше в консолі
        sys.stderr.write('%s %s\n' % (self.command, self.path[:120]))

    def send(self, code, body, ctype='application/json; charset=utf-8'):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if url.path in STATIC or url.path.startswith('/fonts/'):
            name = STATIC.get(url.path) or url.path.lstrip('/')
            path = os.path.normpath(os.path.join(HERE, name))
            if not path.startswith(HERE) or not os.path.isfile(path):
                return self.send(404, {'error': 'не знайдено'})
            with open(path, 'rb') as f:
                return self.send(200, f.read(), TYPES.get(os.path.splitext(path)[1], 'application/octet-stream'))
        if url.path == '/api/log':
            con = sqlite3.connect(LOG_DB)
            rows = con.execute('SELECT ts, mode, endpoint, input, signs, outcome, rows FROM log ORDER BY id DESC LIMIT 200').fetchall()
            stats = con.execute("SELECT mode, COUNT(*), SUM(signs != ''), SUM(outcome IN ('витік', 'обхід входу', 'таблицю знищено')) FROM log GROUP BY mode").fetchall()
            return self.send(200, {'rows': rows, 'stats': stats})
        m = re.fullmatch(r'/api/(vuln|safe)/(search|student)', url.path)
        if not m:
            return self.send(404, {'error': 'не знайдено'})
        mode, ep = m.groups()
        value = q.get('q' if ep == 'search' else 'id', '')
        self.run(mode, ep, value, lambda: (
            (vuln_search if ep == 'search' else vuln_student)(value) if mode == 'vuln'
            else (safe_search if ep == 'search' else safe_student)(value)))

    def do_POST(self):
        url = urlparse(self.path)
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(min(length, 10_000)).decode('utf-8', 'replace')
        if url.path == '/api/reset':
            build_databases()
            FAILED.clear()
            return self.send(200, {'ok': True})
        m = re.fullmatch(r'/api/(vuln|safe)/(login|feedback)', url.path)
        if not m:
            return self.send(404, {'error': 'не знайдено'})
        try:
            body = json.loads(raw) if raw.strip().startswith('{') else {k: v[0] for k, v in parse_qs(raw).items()}
        except ValueError:
            body = {}
        mode, ep = m.groups()
        if ep == 'feedback':
            text = str(body.get('text', ''))
            return self.run(mode, 'feedback', text, lambda: vuln_feedback(text) if mode == 'vuln' else safe_feedback(text))
        login, password = str(body.get('login', '')), str(body.get('password', ''))
        self.run(mode, 'login', f'{login} / {password}', lambda: (
            vuln_login(login, password) if mode == 'vuln' else safe_login(login, password, self.client_address[0])))

    def run(self, mode, ep, value, fn):
        t0 = time.perf_counter()
        try:
            res = fn()
            sql, params, rows = (res[0], None, res[1]) if len(res) == 2 else res
            ms = (time.perf_counter() - t0) * 1000
            leak = self.is_leak(mode, ep, rows, value)
            if ep == 'feedback':
                leak = 'users' not in [r[0] for r in rows]
                outcome = 'таблицю знищено' if leak else 'ok'
            else:
                outcome = ('обхід входу' if ep == 'login' else 'витік') if leak else \
                    ({True: 'вхід', False: 'невдалий вхід'}[bool(rows)] if ep == 'login' else 'ok')
            signs = log(mode, ep, value, outcome, len(rows))
            self.send(200, {'mode': mode, 'sql': sql, 'params': params, 'rows': rows, 'ms': round(ms, 2),
                            'signs': signs, 'leak': leak})
        except Rejected as e:
            signs = log(mode, ep, value, 'відхилено', 0)
            self.send(400, {'mode': mode, 'error': str(e), 'signs': signs})
        except sqlite3.Error as e:
            signs = log(mode, ep, value, 'помилка SQL', 0)
            if mode == 'vuln':   # вразлива версія показує все: текст помилки і запиту - підказка для зловмисника
                self.send(500, {'mode': mode, 'error': f'{type(e).__name__}: {e}', 'sql': getattr(e, 'sql', None) or self.last_sql(ep, value), 'signs': signs})
            else:
                self.send(500, {'mode': mode, 'error': 'Внутрішня помилка. Спробуйте інший запит.', 'signs': signs})

    @staticmethod
    def last_sql(ep, value):
        if ep == 'search':
            return f"SELECT {STUDENT_COLS} FROM students WHERE surname LIKE '%{value}%' AND hidden = 0"
        if ep == 'student':
            return f"SELECT {STUDENT_COLS} FROM students WHERE id = {value} AND hidden = 0"
        if ep == 'feedback':
            return f"INSERT INTO feedback (text) VALUES ('{value}');"
        login, _, password = value.partition(' / ')
        return f"SELECT id, login, role FROM users WHERE login = '{login}' AND password = '{password}'"

    @staticmethod
    def is_leak(mode, ep, rows, value):
        """Витік - якщо повернулось те, чого цей запит законно повернути не міг."""
        if ep == 'feedback':
            return False
        if ep == 'login':
            login, _, password = value.partition(' / ')
            return bool(rows) and (login, password) not in {(u[0], u[1]) for u in USERS}
        hidden_ids = {i + 1 for i, s in enumerate(STUDENTS) if s[7]}
        real = {(i + 1, s[0]) for i, s in enumerate(STUDENTS)}
        for r in rows:
            if (r[0], r[1]) not in real or r[0] in hidden_ids:
                return True
        return ep == 'student' and len(rows) > 1


def main():
    build_databases()
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    print(f'Деканат працює: http://127.0.0.1:{PORT}  (Ctrl+C - зупинити)')
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
