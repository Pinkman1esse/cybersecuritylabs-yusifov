"""
test.py - автоматична перевірка «Деканату»: python test.py
Запускає сервер у фоні на вільному порту, проганяє атаки по обох версіях і порівнює результат.
"""
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

import server

server.build_databases()
srv = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f'http://127.0.0.1:{srv.server_address[1]}/api'

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print('  ✓ ' + name)
    else:
        failed += 1
        print('  ✗ ' + name)


def get(mode, ep, key, value):
    url = f'{BASE}/{mode}/{ep}?{key}={urllib.parse.quote(value)}'
    try:
        with urllib.request.urlopen(url) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def post(path, body):
    req = urllib.request.Request(f'{BASE}/{path}', json.dumps(body).encode(), {'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def both(ep, key, value):
    return get('vuln', ep, key, value), get('safe', ep, key, value)


print('1. Звичайна робота - версії відповідають однаково')
(sv, v), (ss, s) = both('search', 'q', 'ко')
check('пошук «ко»: 6 студентів в обох версіях', len(v['rows']) == len(s['rows']) == 6)
(sv, v), (ss, s) = both('student', 'id', '3')
check('картка №3: Мельник в обох версіях', v['rows'][0][1] == s['rows'][0][1] == 'Мельник')
check('правильний пароль: вхід в обох версіях', post('vuln/login', {'login': 'admin', 'password': 'Dekanat#2026'})[1]['rows']
      and post('safe/login', {'login': 'admin', 'password': 'Dekanat#2026'})[1]['rows'])

print('2. Пошук')
(sv, v), (ss, s) = both('search', 'q', "' OR 1=1 --")
check("' OR 1=1 --: вразлива віддала всі 12 (з прихованими), захищена - 0", len(v['rows']) == 12 and v['leak'] and s['rows'] == [])
(sv, v), (ss, s) = both('search', 'q', "' UNION SELECT id, login, password, role, NULL, NULL, NULL, NULL FROM users --")
check('UNION: у вразливій видно пароль admin відкритим текстом', any(r[1] == 'admin' and r[2] == 'Dekanat#2026' for r in v['rows']))
check('UNION: захищена нічого не знайшла', ss == 200 and s['rows'] == [] and not s['leak'])
(sv, v), (ss, s) = both('search', 'q', "'")
check('одна лапка: вразлива показує текст помилки і запит, захищена - ні', sv == 500 and 'sql' in v and ss == 200)

print('3. Картка')
(sv, v), (ss, s) = both('student', 'id', '11 --')
check('11 --: вразлива показала прихований запис, захищена відхилила', v['rows'] and v['rows'][0][1] == 'Гончаренко' and ss == 400)
t = get('vuln', 'student', 'id', "1 AND substr((SELECT password FROM users WHERE login = 'admin'), 1, 1) = 'D'")[1]
f = get('vuln', 'student', 'id', "1 AND substr((SELECT password FROM users WHERE login = 'admin'), 1, 1) = 'A'")[1]
check('сліпа ін\'єкція: «так» - 1 рядок, «ні» - 0 (перша літера пароля - D)', len(t['rows']) == 1 and len(f['rows']) == 0)

print('4. Вхід')
for payload in ("admin'--", "admin' OR '1'='1", "' OR 1=1 --"):
    v = post('vuln/login', {'login': payload, 'password': 'x'})[1]
    s = post('safe/login', {'login': payload, 'password': 'x'})[1]
    check(f'{payload!r}: вразлива пустила без пароля, захищена - ні', v['leak'] and v['rows'] and s['rows'] == [])
sv, v = post('vuln/login', {'login': "admin'; DROP TABLE users; --", 'password': 'x'})
check('DROP через вхід: драйвер sqlite3 не виконує два запити в execute()', sv == 500 and 'one statement' in v['error'])

print('5. Відгук (кілька запитів)')
v = post('vuln/feedback', {'text': "Дякую!'); DROP TABLE users; --"})[1]
s = post('safe/feedback', {'text': "Дякую!'); DROP TABLE users; --"})[1]
check('вразлива: таблицю users знищено', ['users'] not in v['rows'] and v['leak'])
check('захищена: відгук збережено як текст, users на місці', ['users'] in s['rows'] and not s['leak'])
sv, v = post('vuln/login', {'login': 'admin', 'password': 'Dekanat#2026'})
check('після атаки вхід у вразливу версію зламаний для всіх', sv == 500)
log = json.load(urllib.request.urlopen(BASE + '/log'))
check('журнал записує атаки, ознаки і успішні витоки', any(r[4] and r[1] == 'vuln' for r in log['rows']) and any(r[5] == 'таблицю знищено' for r in log['rows']))
post('reset', {})
check('«відновити бази» повертає таблицю', post('vuln/login', {'login': 'admin', 'password': 'Dekanat#2026'})[1].get('rows'))

print('6. Додатковий захист')
codes = [post('safe/login', {'login': 'admin', 'password': f'wrong{i}'})[0] for i in range(6)]
check('після 5 невдалих входів захищена версія блокує спроби', codes[:5] == [200] * 5 and codes[5] == 400)

print(f'\nУсього: {passed} пройдено, {failed} не пройдено')
srv.shutdown()
server.build_databases()
raise SystemExit(1 if failed else 0)
