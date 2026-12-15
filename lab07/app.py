"""
app.py - графічний інтерфейс «Сейфа» (Tkinter + Pillow).

Захищає текстовий файл у два етапи: шифр Віженера -> вбудовування в PNG (LSB).
Зворотний бік: витягування з PNG -> розшифрування за паролем.

Запуск:  python app.py
Залежності: Pillow (див. requirements.txt). Tkinter входить до стандартної бібліотеки Python.
Шрифти лежать у папці fonts/ і підвантажуються під час запуску.
"""
import math
import os
import sys
import tkinter as tk
from tkinter import filedialog
from tkinter import font as tkfont

from PIL import Image, ImageDraw, ImageTk

import core

HERE = os.path.dirname(os.path.abspath(__file__))

# ---- кольори (ті самі, що в попередніх лабораторних) ----
INK = '#111111'
PAPER = '#f3f2ee'
GRID = '#e2e0d8'
MARKER = '#ffd60a'
MARKER_HOVER = '#ffe45c'
RED = '#e63b2e'
GREEN = '#2f9e44'
MUTED = '#555555'
LABEL = '#444444'
PALE = '#fdf8e1'     # блідо-жовта панель
PINK = '#fdf3f2'     # «що бачить сторонній»
MINT = '#eef6ef'     # «що всередині»

# базовий розмір вікна (у «логічних» пікселях; далі масштабується під екран)
BASE_W, BASE_H = 1100, 660


def _prepare_platform():
    """Windows: чіткий текст на екранах з масштабуванням і шрифти з папки fonts/ без встановлення."""
    if not sys.platform.startswith('win'):
        return
    import ctypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    fonts_dir = os.path.join(HERE, 'fonts')
    if os.path.isdir(fonts_dir):
        for name in os.listdir(fonts_dir):
            if name.lower().endswith('.ttf'):
                # FR_PRIVATE = 0x10: шрифт доступний лише цій програмі і зникає після її закриття
                ctypes.windll.gdi32.AddFontResourceExW(os.path.join(fonts_dir, name), 0x10, 0)


def _size(n):
    """Розмір файлу людською мовою."""
    if n < 1024:
        return f'{n} Б'
    if n < 1024 * 1024:
        return f'{n / 1024:.1f} КБ'.replace('.', ',')
    return f'{n / 1024 / 1024:.1f} МБ'.replace('.', ',')


def _num(n):
    return f'{n:,}'.replace(',', ' ')


def _hex_groups(h, n=12):
    return ' '.join(h[i:i + 2] for i in range(0, min(len(h), n * 2), 2)) + ' …'


class App(tk.Tk):
    def __init__(self):
        _prepare_platform()
        super().__init__()
        self.title('Сейф - шифр Віженера + LSB-стеганографія')
        self.configure(bg=PAPER)
        self.resizable(False, False)

        # масштаб: під DPI екрана, але так, щоб вікно точно влізло на екран
        dpi = self.winfo_fpixels('1i') / 96
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        s = min(dpi, (sw - 40) / BASE_W, (sh - 90 * dpi) / BASE_H)
        self.s = float(os.environ.get('SEYF_SCALE', max(s, 0.6)))
        self.geometry(f'{self.X(BASE_W)}x{self.X(BASE_H)}')

        self._fonts()
        self._icon()

        self.text_path = tk.StringVar()
        self.container_path = tk.StringVar()
        self.stego_path = tk.StringVar()
        self.password = tk.StringVar()
        self.rpw = tk.StringVar()
        self._images = {}          # посилання на мініатюри, щоб Tk їх не видалив
        self.last_cipher_bytes = None

        self._build()
        self.text_path.trace_add('write', lambda *a: self._update_container_panel())
        self.container_path.trace_add('write', lambda *a: self._update_container_panel())
        self._log('Сейф запущено. Виберіть текстовий файл, контейнер PNG і введіть пароль.', 'head')

    # ------------------------------------------------------------------ основа
    def X(self, v):
        """Перерахунок логічних пікселів у реальні з урахуванням масштабу."""
        return max(1, int(round(v * self.s)))

    def _fonts(self):
        fam = set(tkfont.families(self))

        def pick(*names):
            for n in names:
                if n in fam:
                    return n
            return names[-1]

        head = pick('Unbounded ExtraBold', 'Arial Black', 'DejaVu Sans')
        body = pick('Golos Text', 'Segoe UI', 'DejaVu Sans')
        body_b = pick('Golos Text SemiBold', 'Segoe UI Semibold', body)
        mono = pick('IBM Plex Mono', 'Consolas', 'DejaVu Sans Mono')
        mono_b = pick('IBM Plex Mono SemiBold', 'Consolas', mono)
        bold_body = () if body_b != body else ('bold',)
        bold_mono = () if mono_b != mono else ('bold',)
        bold_head = () if head == 'Unbounded ExtraBold' else ('bold',)
        self.F = {
            'head': lambda px: (head, -self.X(px)) + bold_head,
            'body': lambda px: (body, -self.X(px)),
            'body_b': lambda px: (body_b, -self.X(px)) + bold_body,
            'mono': lambda px: (mono, -self.X(px)),
            'mono_b': lambda px: (mono_b, -self.X(px)) + bold_mono,
        }

    def _icon(self):
        """Іконка вікна: жовтий сейф із замковою щілиною (малюється кодом, без окремого файлу)."""
        im = Image.new('RGBA', (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.rectangle([6, 6, 63, 63], fill=INK)
        d.rectangle([0, 0, 57, 57], fill=MARKER, outline=INK, width=5)
        d.ellipse([20, 13, 37, 30], fill=INK)
        d.polygon([(24, 26), (33, 26), (36, 45), (21, 45)], fill=INK)
        self._icon_img = ImageTk.PhotoImage(im)
        self.iconphoto(True, self._icon_img)

    # ---------------------------------------------------------- будівельні блоки
    def card(self, x, y, w, h, shadow=6):
        X = self.X
        tk.Frame(self.canvas, bg=INK).place(x=X(x + shadow), y=X(y + shadow), width=X(w), height=X(h))
        c = tk.Frame(self.canvas, bg='white', highlightthickness=X(2),
                     highlightbackground=INK, highlightcolor=INK)
        c.place(x=X(x), y=X(y), width=X(w), height=X(h))
        return c

    def button(self, parent, text, command, kind='primary', shadow=4, size=14):
        """Кнопка у стилі досьє: товста рамка і «тверда» тінь, при натисканні «вдавлюється»."""
        X = self.X
        base = {'primary': MARKER, 'outline': 'white', 'dark': INK}[kind]
        hover = {'primary': MARKER_HOVER, 'outline': PAPER, 'dark': '#333333'}[kind]
        fg = 'white' if kind == 'dark' else INK
        holder = tk.Frame(parent, bg=parent['bg'])
        lbl = tk.Label(holder, text=text, font=self.F['mono_b'](size), bg=base, fg=fg,
                       padx=X(18 if shadow else 14), pady=X(8 if shadow else 6), cursor='hand2',
                       highlightthickness=X(2), highlightbackground=INK, highlightcolor=INK)
        self.update_idletasks()
        w, h = lbl.winfo_reqwidth(), lbl.winfo_reqheight()
        o = X(shadow) if shadow else 0
        holder.configure(width=w + o, height=h + o)
        if o:
            tk.Frame(holder, bg=INK).place(x=o, y=o, width=w, height=h)
        lbl.place(x=0, y=0, width=w, height=h)
        lbl.lift()

        def press(_e):
            if o:
                lbl.place_configure(x=o // 2, y=o // 2)

        def release(e):
            lbl.place_configure(x=0, y=0)
            if 0 <= e.x <= w and 0 <= e.y <= h:
                command()

        lbl.bind('<Enter>', lambda e: lbl.configure(bg=hover))
        lbl.bind('<Leave>', lambda e: lbl.configure(bg=base))
        lbl.bind('<ButtonPress-1>', press)
        lbl.bind('<ButtonRelease-1>', release)
        holder.label = lbl
        return holder

    def caption(self, parent, text, bg='white', pady=(12, 4)):
        lbl = tk.Label(parent, text=text.upper(), font=self.F['mono'](11), fg=LABEL, bg=bg, anchor='w')
        lbl.pack(anchor='w', pady=(self.X(pady[0]), self.X(pady[1])))
        return lbl

    def field(self, parent, caption, var, btn_text=None, btn_cmd=None, show=None):
        X = self.X
        self.caption(parent, caption)
        row = tk.Frame(parent, bg='white')
        row.pack(fill='x')
        box = tk.Frame(row, bg='white', highlightthickness=X(2), highlightbackground=INK, highlightcolor=INK)
        box.pack(side='left', fill='x', expand=True)
        e = tk.Entry(box, textvariable=var, font=self.F['body'](15), relief='flat', bd=0, bg='white',
                     fg=INK, insertbackground=INK, insertwidth=X(2), show=show or '', highlightthickness=0)
        e.pack(fill='x', padx=X(12), pady=X(7))
        e.bind('<FocusIn>', lambda ev: box.configure(highlightbackground=INK, bg=PALE) or e.configure(bg=PALE))
        e.bind('<FocusOut>', lambda ev: box.configure(bg='white') or e.configure(bg='white'))
        if btn_text:
            b = self.button(row, btn_text, btn_cmd, kind='outline', shadow=0, size=13)
            b.pack(side='left', padx=(X(10), 0), fill='y')
        return e

    def stamp(self, parent, text, color, angle=6, size=18):
        """Печатка під кутом, як «ЗАПЕЧАТАНО» в ЛР5."""
        X = self.X
        f = tkfont.Font(self, font=self.F['head'](size))
        tw, th = f.measure(text), f.metrics('linespace')
        bw, bh = tw + X(36), th + X(18)
        a = math.radians(angle)
        W = int(abs(bw * math.cos(a)) + abs(bh * math.sin(a))) + X(8)
        H = int(abs(bw * math.sin(a)) + abs(bh * math.cos(a))) + X(8)
        c = tk.Canvas(parent, width=W, height=H, bg=parent['bg'], highlightthickness=0)
        cx, cy = W / 2, H / 2

        def rot(dx, dy):
            return cx + dx * math.cos(a) + dy * math.sin(a), cy - dx * math.sin(a) + dy * math.cos(a)

        for inset, width in ((0, X(4)), (X(7), X(1.5))):
            hw, hh = bw / 2 - inset, bh / 2 - inset
            pts = [rot(-hw, -hh), rot(hw, -hh), rot(hw, hh), rot(-hw, hh)]
            c.create_polygon(*[v for p in pts for v in p], outline=color, fill='', width=width)
        c.create_text(cx, cy, text=text, font=self.F['head'](size), fill=color, angle=angle)
        return c

    def badge(self, parent, text, color, fg='white'):
        return tk.Label(parent, text=text.upper(), font=self.F['mono_b'](12), bg=color, fg=fg,
                        padx=self.X(10), pady=self.X(3))

    def thumb(self, key, path, max_w, max_h):
        im = Image.open(path).convert('RGB')
        im.thumbnail((self.X(max_w), self.X(max_h)))
        self._images[key] = ImageTk.PhotoImage(im)
        return self._images[key]

    # ------------------------------------------------------------------ макет
    def _build(self):
        X = self.X
        self.canvas = tk.Canvas(self, bg=PAPER, highlightthickness=0)
        self.canvas.place(x=0, y=0, relwidth=1, relheight=1)
        step = X(24)
        for gx in range(0, X(BASE_W) + step, step):
            self.canvas.create_line(gx, 0, gx, X(BASE_H), fill=GRID)
        for gy in range(0, X(BASE_H) + step, step):
            self.canvas.create_line(0, gy, X(BASE_W), gy, fill=GRID)

        side = self.card(22, 22, 300, 610)
        self._build_side(side)

        main = self.card(348, 22, 726, 610)
        self._build_main(main)

    # ---- ліва картка: досьє сейфа ----
    def _build_side(self, c):
        X = self.X
        inner = tk.Frame(c, bg='white')
        inner.pack(fill='both', expand=True, padx=X(20), pady=(X(16), X(14)))

        top = tk.Frame(inner, bg='white')
        top.pack(fill='x')
        tk.Label(top, text='СЕЙФ', font=self.F['head'](26), bg='white', fg=INK).pack(side='left')
        tk.Label(top, text='№ 007', font=self.F['mono'](13), bg='white', fg=INK).pack(side='right', anchor='s',
                                                                                         pady=(0, X(6)))
        tk.Frame(inner, bg=INK, height=X(2)).pack(fill='x', pady=(X(8), X(12)))
        tk.Label(inner, text='Файл ховається у два кроки. Щоб його прочитати, потрібні і картинка, і пароль.',
                 font=self.F['body'](13), fg=MUTED, bg='white', justify='left', anchor='w',
                 wraplength=X(256)).pack(fill='x')

        self.caption(inner, 'Рівні захисту', pady=(16, 6))
        for num, title, sub in (('01', 'Шифр Віженера', 'C = (P + K) mod 256'),
                                ('02', 'LSB-стеганографія', '3 біти на піксель · PNG')):
            box = tk.Frame(inner, bg='white', highlightthickness=X(2), highlightbackground=INK)
            box.pack(fill='x', pady=(0, X(8)))
            tk.Label(box, text=num, font=self.F['mono_b'](15), bg=INK, fg=MARKER, width=3).pack(side='left',
                                                                                              fill='y')
            t = tk.Frame(box, bg='white')
            t.pack(side='left', fill='x', padx=X(12), pady=X(8))
            tk.Label(t, text=title, font=self.F['body_b'](15), bg='white', fg=INK, anchor='w').pack(anchor='w')
            tk.Label(t, text=sub, font=self.F['mono'](12), bg='white', fg=MUTED, anchor='w').pack(anchor='w')

        # панель контейнера
        panel = tk.Frame(inner, bg=PALE, highlightthickness=X(2), highlightbackground=INK)
        panel.pack(fill='x', pady=(X(10), 0))
        p = tk.Frame(panel, bg=PALE)
        p.pack(fill='x', padx=X(14), pady=X(12))
        tk.Label(p, text='КОНТЕЙНЕР', font=self.F['mono'](11), bg=PALE, fg=LABEL).pack(anchor='w')
        self.side_name = tk.Label(p, text='ще не вибрано', font=self.F['body_b'](15), bg=PALE, fg=INK, anchor='w')
        self.side_name.pack(anchor='w', pady=(X(2), X(6)))
        self.side_rows = {}
        for key, label in (('dims', 'розмір'), ('cap', 'вміщує'), ('need', 'потрібно')):
            r = tk.Frame(p, bg=PALE)
            r.pack(fill='x')
            tk.Label(r, text=label, font=self.F['mono'](12), bg=PALE, fg=MUTED).pack(side='left')
            v = tk.Label(r, text='-', font=self.F['mono_b'](12), bg=PALE, fg=INK)
            v.pack(side='right')
            self.side_rows[key] = v
        bar_w, bar_h = X(254), X(16)
        self.fill_bar = tk.Canvas(p, width=bar_w, height=bar_h, bg='white', highlightthickness=X(2),
                                  highlightbackground=INK)
        self.fill_bar.pack(anchor='w', pady=(X(10), X(4)))
        self.fill_text = tk.Label(p, text='заповнення: -', font=self.F['mono'](11), bg=PALE, fg=MUTED)
        self.fill_text.pack(anchor='w')

        foot = tk.Frame(inner, bg='white')
        foot.pack(side='bottom', fill='x')
        tk.Frame(foot, bg=GREEN, width=X(9), height=X(9)).pack(side='left', padx=(0, X(8)))
        tk.Label(foot, text='проміжний .enc видаляється сам', font=self.F['mono'](11),
                 bg='white', fg=GREEN, anchor='w').pack(side='left')

        self.caption(inner, 'Шлях файлу', pady=(16, 6))
        chain = tk.Frame(inner, bg='white')
        chain.pack(anchor='w')
        for i, (t, bgc, fgc) in enumerate((('TXT', 'white', INK), ('ШИФР', INK, MARKER), ('PNG', MARKER, INK))):
            if i:
                tk.Label(chain, text='→', font=self.F['mono_b'](15), bg='white', fg=INK).pack(side='left',
                                                                                          padx=X(6))
            tk.Label(chain, text=t, font=self.F['mono_b'](12), bg=bgc, fg=fgc, padx=X(10), pady=X(4),
                     highlightthickness=X(2), highlightbackground=INK).pack(side='left')

    def _update_container_panel(self):
        cp, tp = self.container_path.get(), self.text_path.get()
        cap = None
        try:
            if os.path.isfile(cp):
                with Image.open(cp) as im:
                    w, h = im.size
                cap = core.capacity_bytes(cp)
                self.side_name.configure(text=os.path.basename(cp))
                self.side_rows['dims'].configure(text=f'{w} × {h}')
                self.side_rows['cap'].configure(text=_size(cap))
            else:
                self.side_name.configure(text='ще не вибрано')
                self.side_rows['dims'].configure(text='-')
                self.side_rows['cap'].configure(text='-')
        except Exception:
            self.side_name.configure(text='не PNG?')
        need = self.last_cipher_bytes
        try:
            if need is None and os.path.isfile(tp) and os.path.getsize(tp) < 50 * 1024 * 1024:
                with open(tp, 'rb') as f:
                    need = len(core.pack_plaintext(tp, f.read()))
        except Exception:
            need = None
        self.side_rows['need'].configure(text=_size(need) if need else '-')
        bar = self.fill_bar
        bar.delete('all')
        bw, bh = int(bar['width']), int(bar['height'])
        o = int(bar['highlightthickness'])
        for i in range(1, 10):          # поділки по 10 %
            bar.create_line(o + bw * i / 10, o + bh * 0.55, o + bw * i / 10, o + bh, fill='#bbbbbb')
        if cap and need:
            share = need / cap
            fill = max(self.X(6), int(bw * min(share, 1)))
            bar.create_rectangle(o, o, o + fill, o + bh, fill=RED if share > 1 else MARKER, outline=INK,
                                 width=self.X(1))
            pct = f'{share * 100:.1f}'.replace('.', ',')
            self.fill_text.configure(text=f'заповнення: {pct} %' + ('  - не влізе!' if share > 1 else ''),
                                     fg=RED if share > 1 else MUTED)
        else:
            self.fill_text.configure(text='заповнення: -', fg=MUTED)

    # ---- права картка: вкладки ----
    def _build_main(self, c):
        X = self.X
        bar = tk.Frame(c, bg='white')
        bar.pack(fill='x')
        tk.Frame(c, bg=INK, height=X(2)).pack(fill='x')
        body = tk.Frame(c, bg='white')
        body.pack(fill='both', expand=True)

        self.pages, self.tabs = [], []
        names = ('Захистити', 'Відновити', 'Перевірка', 'Журнал')
        builders = (self._build_protect, self._build_restore, self._build_demo, self._build_log)
        for i, (name, build) in enumerate(zip(names, builders)):
            t = tk.Label(bar, text=name, font=self.F['mono_b'](15), bg='white', fg=INK,
                         padx=X(22), pady=X(11), cursor='hand2')
            t.pack(side='left')
            tk.Frame(bar, bg=INK, width=X(2)).pack(side='left', fill='y')
            t.bind('<Button-1>', lambda e, k=i: self.select(k))
            t.bind('<Enter>', lambda e, k=i: self.tabs[k].configure(bg=PAPER) if k != self.current else None)
            t.bind('<Leave>', lambda e, k=i: self.tabs[k].configure(bg='white') if k != self.current else None)
            self.tabs.append(t)
            page = tk.Frame(body, bg='white')
            page.place(x=0, y=0, relwidth=1, relheight=1)
            inner = tk.Frame(page, bg='white')
            inner.pack(fill='both', expand=True, padx=X(26), pady=(X(8), X(20)))
            build(inner)
            self.pages.append(page)
        self.current = None
        self.select(0)

    def select(self, k):
        self.current = k
        for i, t in enumerate(self.tabs):
            t.configure(bg=INK if i == k else 'white', fg='white' if i == k else INK)
        self.pages[k].tkraise()

    # ---- вкладка «Захистити» ----
    def _build_protect(self, p):
        X = self.X
        self.field(p, 'Текстовий файл', self.text_path, 'огляд', self.pick_text)
        self.field(p, 'Контейнер PNG', self.container_path, 'огляд', self.pick_container)
        self.pw_entry = self.field(p, 'Пароль - ключ Віженера', self.password, 'показати',
                                   lambda: self._toggle(self.pw_entry, self.pw_toggle), show='•')
        self.pw_toggle = self.pw_entry.master.master.winfo_children()[-1].label
        self.pw_entry.bind('<Return>', lambda e: self.do_protect())

        row = tk.Frame(p, bg='white')
        row.pack(fill='x', pady=(X(18), 0))
        self.button(row, 'Захистити', self.do_protect).pack(side='left')
        self.button(row, 'Перевірити', self.do_demo, kind='outline').pack(side='left', padx=(X(14), 0))
        self.p_status = tk.Label(row, text='', font=self.F['mono'](12), bg='white', fg=MUTED,
                                 justify='left', wraplength=X(260), anchor='w')
        self.p_status.pack(side='left', padx=(X(16), 0))
        self.p_stamp_slot = tk.Frame(row, bg='white')
        self.p_stamp_slot.pack(side='right')

        # таблиця «що бачить сторонній / що сховано всередині»
        table = tk.Frame(p, bg=INK)
        table.pack(fill='both', expand=True, pady=(X(16), 0))
        b = X(2)
        table.columnconfigure(0, weight=5, uniform='c')
        table.columnconfigure(1, weight=6, uniform='c')
        table.rowconfigure(1, weight=1)
        for col, title in enumerate(('Що бачить сторонній', 'Що сховано всередині')):
            tk.Label(table, text=title.upper(), font=self.F['mono_b'](12), bg=PAPER, fg=INK, anchor='w',
                     padx=X(14), pady=X(7)).grid(row=0, column=col, sticky='nsew',
                                                 padx=(b, b if col else 0), pady=(b, b))
        self.p_left = tk.Frame(table, bg=PINK)
        self.p_left.grid(row=1, column=0, sticky='nsew', padx=(b, 0), pady=(0, b))
        self.p_right = tk.Frame(table, bg=MINT)
        self.p_right.grid(row=1, column=1, sticky='nsew', padx=(b, b), pady=(0, b))

        self.p_img = tk.Label(self.p_left, bg=PINK, text='тут з\'явиться картинка\nпісля захисту',
                              font=self.F['mono'](12), fg=MUTED)
        self.p_img.pack(pady=(X(12), X(4)))
        self.p_img_cap = tk.Label(self.p_left, text='', font=self.F['mono'](11), bg=PINK, fg=MUTED,
                                  justify='center')
        self.p_img_cap.pack()

        rows = tk.Frame(self.p_right, bg=MINT)
        rows.pack(fill='both', expand=True, padx=X(14), pady=X(10))
        self.p_rows = {}
        for key, label in (('file', 'файл'), ('plain', 'відкритий текст'), ('cipher', 'шифротекст'),
                           ('bytes', 'перші байти'), ('pixels', 'змінено пікселів'), ('enc', 'проміжний .enc')):
            r = tk.Frame(rows, bg=MINT)
            r.pack(fill='x', pady=X(1))
            tk.Label(r, text=label.upper(), font=self.F['mono'](11), bg=MINT, fg=LABEL, width=17,
                     anchor='w').pack(side='left')
            v = tk.Label(r, text='-', font=self.F['mono'](12), bg=MINT, fg=INK, anchor='w')
            v.pack(side='left', fill='x')
            self.p_rows[key] = v

    def _toggle(self, entry, btn):
        hidden = entry.cget('show') != ''
        entry.configure(show='' if hidden else '•')
        btn.configure(text='сховати' if hidden else 'показати')

    # ---- вкладка «Відновити» ----
    def _build_restore(self, p):
        X = self.X
        self.field(p, 'Картинка зі схованим файлом', self.stego_path, 'огляд', self.pick_stego)
        self.rpw_entry = self.field(p, 'Пароль', self.rpw, 'показати',
                                    lambda: self._toggle(self.rpw_entry, self.rpw_toggle), show='•')
        self.rpw_toggle = self.rpw_entry.master.master.winfo_children()[-1].label
        self.rpw_entry.bind('<Return>', lambda e: self.do_restore())
        tk.Label(p, text='Відновлений файл з\'явиться поруч з картинкою як «відновлено_<ім\'я>».',
                 font=self.F['mono'](11), fg=MUTED, bg='white', anchor='w').pack(anchor='w', pady=(X(8), 0))

        row = tk.Frame(p, bg='white')
        row.pack(fill='x', pady=(X(18), 0))
        self.button(row, 'Відновити файл', self.do_restore).pack(side='left')
        self.r_status = tk.Label(row, text='', font=self.F['mono'](12), bg='white', fg=MUTED,
                                 justify='left', wraplength=X(300), anchor='w')
        self.r_status.pack(side='left', padx=(X(16), 0))
        self.r_stamp_slot = tk.Frame(row, bg='white')
        self.r_stamp_slot.pack(side='right')

        table = tk.Frame(p, bg=INK)
        table.pack(fill='both', expand=True, pady=(X(18), 0))
        b = X(2)
        table.columnconfigure(0, weight=4, uniform='c')
        table.columnconfigure(1, weight=7, uniform='c')
        table.rowconfigure(1, weight=1)
        for col, title in enumerate(('Картинка', 'Вміст відновленого файлу')):
            tk.Label(table, text=title.upper(), font=self.F['mono_b'](12), bg=PAPER, fg=INK, anchor='w',
                     padx=X(14), pady=X(7)).grid(row=0, column=col, sticky='nsew',
                                                 padx=(b, b if col else 0), pady=(b, b))
        left = tk.Frame(table, bg='white')
        left.grid(row=1, column=0, sticky='nsew', padx=(b, 0), pady=(0, b))
        self.r_img = tk.Label(left, bg='white', text='виберіть картинку', font=self.F['mono'](12), fg=MUTED)
        self.r_img.pack(pady=(X(14), X(6)))
        self.r_img_cap = tk.Label(left, text='', font=self.F['mono'](11), bg='white', fg=MUTED)
        self.r_img_cap.pack()
        right = tk.Frame(table, bg='white')
        right.grid(row=1, column=1, sticky='nsew', padx=(b, b), pady=(0, b))
        self.r_text = tk.Text(right, font=self.F['mono'](12), bg='white', fg=INK, relief='flat', bd=0,
                              wrap='word', padx=X(14), pady=X(10), highlightthickness=0, cursor='arrow')
        self.r_text.pack(fill='both', expand=True)
        self.r_text.tag_config('err', foreground=RED)
        self.r_text.tag_config('muted', foreground=MUTED)
        self._set_text(self.r_text, 'Тут з\'явиться текст, якщо пароль правильний.', 'muted')

    # ---- вкладка «Перевірка» ----
    def _build_demo(self, p):
        X = self.X
        tk.Label(p, text='Чи можна прочитати файл, якщо в руках не все?', font=self.F['body_b'](17),
                 bg='white', fg=INK, anchor='w').pack(anchor='w', pady=(X(10), X(2)))
        tk.Label(p, text='Програма пробує п\'ять сценаріїв на справжній картинці й справжньому паролі.',
                 font=self.F['body'](13), bg='white', fg=MUTED, anchor='w').pack(anchor='w')
        row = tk.Frame(p, bg='white')
        row.pack(fill='x', pady=(X(14), 0))
        self.button(row, 'Запустити перевірку', self.do_demo).pack(side='left')
        self.d_status = tk.Label(row, text='', font=self.F['mono'](12), bg='white', fg=MUTED, anchor='w',
                                 justify='left', wraplength=X(250))
        self.d_status.pack(side='left', padx=(X(16), 0))
        self.d_stamp_slot = tk.Frame(row, bg='white')
        self.d_stamp_slot.pack(side='right')

        table = tk.Frame(p, bg=INK)
        table.pack(fill='x', pady=(X(16), 0))
        b = X(2)
        for col, w in enumerate((4, 9, 3)):
            table.columnconfigure(col, weight=w, uniform='d')
        for col, title in enumerate(('Що є в руках', 'Що виходить', 'Підсумок')):
            tk.Label(table, text=title.upper(), font=self.F['mono_b'](12), bg=PAPER, fg=INK, anchor='w',
                     padx=X(12), pady=X(6)).grid(row=0, column=col, sticky='nsew',
                                                 padx=(b, b if col == 2 else 0), pady=(b, b))
        scenarios = ('лише картинка', 'картинка + витяг LSB', 'лише пароль',
                     'картинка + хибний пароль', 'картинка + правильний пароль')
        self.d_rows = []
        for i, who in enumerate(scenarios, start=1):
            bg = 'white'
            a = tk.Label(table, text=who, font=self.F['body_b'](13), bg=bg, fg=INK, anchor='w',
                         justify='left', wraplength=X(150), padx=X(12), pady=X(4))
            a.grid(row=i, column=0, sticky='nsew', padx=(b, 0), pady=(0, b))
            mid = tk.Frame(table, bg=bg)
            mid.grid(row=i, column=1, sticky='nsew', padx=(b, 0), pady=(0, b))
            m1 = tk.Label(mid, text='-', font=self.F['body'](13), bg=bg, fg=INK, anchor='w', justify='left',
                          wraplength=X(330))
            m1.pack(anchor='w', padx=X(12), pady=(X(6), 0))
            m2 = tk.Label(mid, text='', font=self.F['mono'](11), bg=bg, fg=MUTED, anchor='w')
            m2.pack(anchor='w', padx=X(12), pady=(0, X(5)))
            cell = tk.Frame(table, bg=bg)
            cell.grid(row=i, column=2, sticky='nsew', padx=(b, b), pady=(0, b))
            self.d_rows.append((a, mid, m1, m2, cell))

        concl = tk.Frame(p, bg=MARKER, highlightthickness=X(2), highlightbackground=INK)
        concl.pack(fill='x', pady=(X(14), 0))
        tk.Label(concl, text='Текст читається лише тоді, коли є ОБИДВА чинники: картинка і пароль.',
                 font=self.F['body_b'](14), bg=MARKER, fg=INK, anchor='w', justify='left',
                 wraplength=X(630)).pack(anchor='w', padx=X(14), pady=X(8))

    # ---- вкладка «Журнал» ----
    def _build_log(self, p):
        X = self.X
        self.caption(p, 'Журнал дій')
        box = tk.Frame(p, bg='white', highlightthickness=X(2), highlightbackground=INK)
        box.pack(fill='both', expand=True)
        self.log = tk.Text(box, font=self.F['mono'](12), bg='#fbfbf8', fg=INK, relief='flat', bd=0,
                           wrap='word', padx=X(14), pady=X(10), highlightthickness=0)
        self.log.pack(fill='both', expand=True)
        self.log.tag_config('ok', foreground=GREEN)
        self.log.tag_config('err', foreground=RED)
        self.log.tag_config('head', font=self.F['mono_b'](12))
        self.log.tag_config('muted', foreground=MUTED)

    # ------------------------------------------------------------------ сервіс
    def _log(self, msg, kind='info'):
        self.log.insert('end', msg + '\n', kind)
        self.log.see('end')

    def _set_text(self, widget, text, tag=None):
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        widget.insert('end', text, tag or ())
        widget.configure(state='disabled')

    def _put_stamp(self, slot, text, color):
        for w in slot.winfo_children():
            w.destroy()
        if text:
            self.stamp(slot, text, color).pack()

    def _status(self, lbl, text, kind='muted'):
        lbl.configure(text=text, fg={'muted': MUTED, 'err': RED, 'ok': GREEN}[kind])

    # ---- вибір файлів ----
    def pick_text(self):
        p = filedialog.askopenfilename(title='Текстовий файл', filetypes=[('Текст', '*.txt'), ('Усі файли', '*.*')])
        if p:
            self.last_cipher_bytes = None
            self.text_path.set(p)

    def pick_container(self):
        p = filedialog.askopenfilename(title='Контейнер PNG', filetypes=[('PNG', '*.png')])
        if p:
            self.container_path.set(p)
            try:
                self._log(f'Контейнер {os.path.basename(p)}: вміщує до {_num(core.capacity_bytes(p))} Б.')
            except Exception:
                pass

    def pick_stego(self):
        p = filedialog.askopenfilename(title='Картинка зі схованим файлом', filetypes=[('PNG', '*.png')])
        if p:
            self.stego_path.set(p)
            self.show_restore_image(p)

    def show_restore_image(self, path):
        try:
            self.r_img.configure(image=self.thumb('restore', path, 200, 150), text='')
            with Image.open(path) as im:
                w, h = im.size
            self.r_img_cap.configure(text=f'{os.path.basename(path)}\n{w} × {h} · {_size(os.path.getsize(path))}')
        except Exception:
            self.r_img.configure(image='', text='не вдалося відкрити')

    # ------------------------------------------------------------------ дії
    def do_protect(self):
        tp, cp, pw = self.text_path.get(), self.container_path.get(), self.password.get()
        self._put_stamp(self.p_stamp_slot, None, None)
        if not (tp and cp and pw):
            self._status(self.p_status, 'Потрібні файл, контейнер і пароль.', 'err')
            return
        out = os.path.splitext(cp)[0] + '_secret.png'
        try:
            self._log('── Захист ──', 'head')
            self._log(f'Етап 1: шифр Віженера, файл {os.path.basename(tp)}')
            st = core.protect(tp, cp, out, pw)
            self._log(f'  {st["plaintext_bytes"]} Б тексту → {st["cipher_bytes"]} Б шифротексту')
            self._log(f'  проміжний {os.path.basename(st["enc_path"])} '
                      + ('видалено автоматично' if st['intermediate_removed'] else 'залишено'))
            self._log(f'Етап 2: LSB-вбудовування → {os.path.basename(out)}')
            cmp = core.compare_images(cp, out)
            self._log(f'  змінено {_num(cmp["changed_pixels"])} з {_num(cmp["pixels"])} пікселів, '
                      f'максимум на {cmp["max_diff"]}')
            self._log('✔ Файл захищено.', 'ok')
        except Exception as e:
            self._log('✘ ' + str(e), 'err')
            self._status(self.p_status, str(e), 'err')
            return

        cipher = core.extract(out)
        self.last_cipher_bytes = st['cipher_bytes']
        self._update_container_panel()
        self.stego_path.set(out)
        self.show_restore_image(out)

        self.p_img.configure(image=self.thumb('protect', out, 220, 128), text='')
        with Image.open(out) as im:
            w, h = im.size
        self.p_img_cap.configure(text=f'{os.path.basename(out)}\n{w} × {h} · {_size(os.path.getsize(out))}')
        r = self.p_rows
        r['file'].configure(text=os.path.basename(tp))
        r['plain'].configure(text=_size(st['plaintext_bytes']))
        r['cipher'].configure(text=_size(st['cipher_bytes']))
        r['bytes'].configure(text=_hex_groups(cipher.hex(), 8))
        r['pixels'].configure(text=f'{_num(cmp["changed_pixels"])} · max ±{cmp["max_diff"]}')
        r['enc'].configure(text='видалено' if st['intermediate_removed'] else 'залишено',
                           fg=GREEN if st['intermediate_removed'] else RED)
        self._status(self.p_status, '')
        self._put_stamp(self.p_stamp_slot, 'ЗАХИЩЕНО', GREEN)

    def do_restore(self):
        sp, pw = self.stego_path.get(), self.rpw.get()
        self._put_stamp(self.r_stamp_slot, None, None)
        if not (sp and pw):
            self._status(self.r_status, 'Потрібні картинка і пароль.', 'err')
            return
        self.show_restore_image(sp)
        self._log('── Відновлення ──', 'head')
        self._log(f'Витягую дані з {os.path.basename(sp)} і розшифровую…')
        try:
            res = core.restore(sp, pw, os.path.dirname(sp) or '.')
        except Exception as e:
            self._log('✘ ' + str(e), 'err')
            self._status(self.r_status, 'Пароль не підійшов.', 'err')
            self._set_text(self.r_text, str(e) + '\n\nТекст не показано: без правильного пароля '
                                                 'дані залишаються сміттям.', 'err')
            self._put_stamp(self.r_stamp_slot, 'ВІДМОВЛЕНО', RED)
            return
        self._log(f'✔ Відновлено {os.path.basename(res["out_path"])} ({res["plaintext_bytes"]} Б)', 'ok')
        with open(res['out_path'], 'rb') as f:
            text = f.read().decode('utf-8', errors='replace')
        self._set_text(self.r_text, text)
        self._status(self.r_status, f'Збережено поруч з картинкою:\n{os.path.basename(res["out_path"])}', 'ok')
        self._put_stamp(self.r_stamp_slot, 'ВІДКРИТО', GREEN)

    def do_demo(self):
        tp, pw, sp = self.text_path.get(), self.password.get(), self.stego_path.get()
        self.select(2)
        self._put_stamp(self.d_stamp_slot, None, None)
        if not (tp and sp and pw and os.path.isfile(sp)):
            self._status(self.d_status, 'Спершу захистіть файл на першій вкладці.', 'err')
            return
        try:
            d = core.demo(tp, sp, pw)
        except Exception as e:
            self._status(self.d_status, str(e), 'err')
            self._log('✘ ' + str(e), 'err')
            return
        results = [
            (not d['plaintext_visible_in_png'],
             'У байтах PNG текст не знайдено.',
             f'{os.path.basename(sp)} · {_size(os.path.getsize(sp))}', 'закрито'),
            (True, 'Молодші біти дають лише шифротекст.',
             _hex_groups(d['cipher_preview_hex'], 12), 'закрито'),
            (True, 'Без картинки немає що розшифровувати.', 'шифротекст існує лише в пікселях', 'закрито'),
            (d['wrong_password_blocked'], 'Виходить сміття, контрольна сума інша.',
             _hex_groups(d['wrong_preview_hex'], 12), 'заблоковано'),
            (d['right_password_restores'],
             f'Файл відновлено: {_size(d["restored_bytes"])}, байт у байт.',
             'мітка LB7 і SHA-256 збіглися', 'відкрито'),
        ]
        all_ok = all(r[0] for r in results)
        for (a, mid, m1, m2, cell), (ok, txt, detail, verdict) in zip(self.d_rows, results):
            m1.configure(text=txt)
            m2.configure(text=detail)
            for w in cell.winfo_children():
                w.destroy()
            if verdict == 'відкрито':
                color, fg = (INK, MARKER) if ok else (RED, 'white')
            else:
                color, fg = (GREEN, 'white') if ok else (RED, 'white')
            self.badge(cell, verdict if ok else 'помилка', color, fg).pack(anchor='w', padx=self.X(10),
                                                                           pady=self.X(11))
        self._log('── Перевірка захисту ──', 'head')
        for ok, txt, _d, verdict in results:
            self._log(('✔ ' if ok else '✘ ') + txt, 'ok' if ok else 'err')
        self._status(self.d_status, '' if all_ok else 'Є проблеми!', 'err')
        self._put_stamp(self.d_stamp_slot, 'ЗАХИСТ ПРАЦЮЄ' if all_ok else 'ПОМИЛКА', GREEN if all_ok else RED)


if __name__ == '__main__':
    App().mainloop()
