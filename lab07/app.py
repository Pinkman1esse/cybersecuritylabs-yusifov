"""
app.py - графічний інтерфейс «Сейфа» (Tkinter + Pillow).

Захищає текстовий файл у два етапи: шифр Віженера -> вбудовування в PNG (LSB).
Зворотний бік: витягування з PNG -> розшифрування за паролем.

Запуск:  python app.py
Залежності: Pillow (див. requirements.txt). Tkinter входить до стандартної бібліотеки Python.
"""
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from PIL import Image, ImageTk

import core

BG = '#f3f1ea'
INK = '#141414'
ACCENT = '#ffd60a'
RED = '#c0392b'
GREEN = '#2e7d32'
MONO = ('Consolas', 10)
HEAD = ('Segoe UI Black', 20)
LBL = ('Segoe UI', 10)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Сейф - шифр Віженера + стеганографія LSB")
        self.configure(bg=BG)
        self.geometry('860x620')
        self.text_path = tk.StringVar()
        self.container_path = tk.StringVar()
        self.stego_path = tk.StringVar()
        self.password = tk.StringVar()
        self.preview_img = None
        self._build()

    # ---- інтерфейс ----
    def _build(self):
        head = tk.Frame(self, bg=INK)
        head.pack(fill='x')
        tk.Label(head, text="СЕЙФ", font=HEAD, bg=INK, fg='white').pack(side='left', padx=16, pady=10)
        tk.Label(head, text="шифр Віженера + LSB-стеганографія  /  ЛР7",
                 font=('Consolas', 10), bg=INK, fg=ACCENT).pack(side='left', pady=10)

        nb = ttk.Notebook(self)
        self.nb = nb
        nb.pack(fill='both', expand=True, padx=12, pady=12)
        self.tab_protect = tk.Frame(nb, bg=BG)
        self.tab_restore = tk.Frame(nb, bg=BG)
        nb.add(self.tab_protect, text='  Захистити  ')
        nb.add(self.tab_restore, text='  Відновити  ')
        self._build_protect(self.tab_protect)
        self._build_restore(self.tab_restore)

        self.log = tk.Text(self, height=9, font=MONO, bg='#fbfbf8', fg=INK,
                           relief='solid', bd=1, wrap='word')
        self.log.pack(fill='both', expand=False, padx=12, pady=(0, 12))
        self._log('Готово. Крок 1: виберіть текстовий файл і контейнер PNG, введіть пароль, натисніть «Захистити».')

    def _row(self, parent, label, var, browse):
        f = tk.Frame(parent, bg=BG)
        f.pack(fill='x', pady=5)
        tk.Label(f, text=label, font=LBL, bg=BG, fg=INK, width=18, anchor='w').pack(side='left')
        tk.Entry(f, textvariable=var, font=MONO, bg='white', relief='solid', bd=1).pack(
            side='left', fill='x', expand=True, padx=6)
        tk.Button(f, text='Огляд…', command=browse, bg='white', relief='solid', bd=1).pack(side='left')

    def _build_protect(self, p):
        tk.Label(p, text='Крок 1 - зашифрувати файл і сховати його в картинку',
                 font=('Segoe UI', 12, 'bold'), bg=BG, fg=INK).pack(anchor='w', pady=(10, 4), padx=4)
        self._row(p, 'Текстовий файл:', self.text_path, self.pick_text)
        self._row(p, 'Контейнер PNG:', self.container_path, self.pick_container)
        pf = tk.Frame(p, bg=BG)
        pf.pack(fill='x', pady=5)
        tk.Label(pf, text='Пароль (ключ):', font=LBL, bg=BG, fg=INK, width=18, anchor='w').pack(side='left')
        tk.Entry(pf, textvariable=self.password, font=MONO, show='•', bg='white', relief='solid', bd=1).pack(
            side='left', fill='x', expand=True, padx=6)
        bf = tk.Frame(p, bg=BG)
        bf.pack(fill='x', pady=12)
        tk.Button(bf, text='🔒  Захистити', command=self.do_protect, font=('Segoe UI', 11, 'bold'),
                  bg=ACCENT, fg=INK, relief='solid', bd=2, padx=18, pady=6).pack(side='left')
        tk.Button(bf, text='🔎  Демонстрація захисту', command=self.do_demo,
                  bg='white', fg=INK, relief='solid', bd=1, padx=12, pady=6).pack(side='left', padx=8)

    def _build_restore(self, p):
        tk.Label(p, text='Крок 2 - дістати файл з картинки і розшифрувати',
                 font=('Segoe UI', 12, 'bold'), bg=BG, fg=INK).pack(anchor='w', pady=(10, 4), padx=4)
        self._row(p, 'Стего-картинка PNG:', self.stego_path, self.pick_stego)
        pf = tk.Frame(p, bg=BG)
        pf.pack(fill='x', pady=5)
        tk.Label(pf, text='Пароль (ключ):', font=LBL, bg=BG, fg=INK, width=18, anchor='w').pack(side='left')
        self.rpw = tk.StringVar()
        tk.Entry(pf, textvariable=self.rpw, font=MONO, show='•', bg='white', relief='solid', bd=1).pack(
            side='left', fill='x', expand=True, padx=6)
        tk.Button(p, text='🔓  Відновити файл', command=self.do_restore, font=('Segoe UI', 11, 'bold'),
                  bg=ACCENT, fg=INK, relief='solid', bd=2, padx=18, pady=6).pack(anchor='w', pady=12)
        self.preview = tk.Label(p, bg=BG)
        self.preview.pack(anchor='w', pady=4)

    # ---- журнал ----
    def _log(self, msg, kind='info'):
        tag = {'ok': GREEN, 'err': RED}.get(kind, INK)
        self.log.tag_config(kind, foreground=tag)
        self.log.insert('end', msg + '\n', kind)
        self.log.see('end')
        self.update_idletasks()

    # ---- вибір файлів ----
    def pick_text(self):
        p = filedialog.askopenfilename(title='Текстовий файл', filetypes=[('Текст', '*.txt'), ('Усі файли', '*.*')])
        if p:
            self.text_path.set(p)

    def pick_container(self):
        p = filedialog.askopenfilename(title='Контейнер PNG', filetypes=[('PNG', '*.png')])
        if p:
            self.container_path.set(p)
            try:
                self._log(f'Контейнер: вміщує до {core.capacity_bytes(p)} байт даних.')
            except Exception:
                pass

    def pick_stego(self):
        p = filedialog.askopenfilename(title='Стего-картинка PNG', filetypes=[('PNG', '*.png')])
        if p:
            self.stego_path.set(p)
            self.show_preview(p)

    def show_preview(self, path):
        try:
            im = Image.open(path).convert('RGB')
            im.thumbnail((260, 200))
            self.preview_img = ImageTk.PhotoImage(im)
            self.preview.config(image=self.preview_img)
        except Exception:
            pass

    # ---- дії ----
    def do_protect(self):
        tp, cp, pw = self.text_path.get(), self.container_path.get(), self.password.get()
        if not (tp and cp and pw):
            messagebox.showwarning('Увага', 'Виберіть файл, контейнер і введіть пароль.')
            return
        out = os.path.splitext(cp)[0] + '_secret.png'
        try:
            self._log('── Захист ──')
            self._log('Етап 1: шифрую файл шифром Віженера…')
            st = core.protect(tp, cp, out, pw)
            self._log(f'  відкритий текст {st["plaintext_bytes"]} Б → шифротекст {st["cipher_bytes"]} Б')
            self._log(f'  проміжний файл {os.path.basename(st["enc_path"])} створено і '
                      + ('видалено автоматично.' if st['intermediate_removed'] else 'залишено.'))
            self._log('Етап 2: вбудовую шифротекст у картинку (LSB)…')
            self._log(f'✔ Готово. Стего-картинка: {out}', 'ok')
            self.stego_path.set(out)
            self.show_preview(out)
            messagebox.showinfo('Готово', f'Файл захищено.\nСтего-картинка:\n{out}\n\n'
                                          'Проміжний зашифрований файл видалено автоматично.')
        except Exception as e:
            self._log('✘ ' + str(e), 'err')
            messagebox.showerror('Помилка', str(e))

    def do_restore(self):
        sp, pw = self.stego_path.get(), self.rpw.get()
        if not (sp and pw):
            messagebox.showwarning('Увага', 'Виберіть стего-картинку і введіть пароль.')
            return
        try:
            self._log('── Відновлення ──')
            self._log('Витягую приховані дані з картинки…')
            res = core.restore(sp, pw, os.path.dirname(sp) or '.')
            self._log(f'✔ Розшифровано за паролем. Відновлено: {res["out_path"]} ({res["plaintext_bytes"]} Б)', 'ok')
            messagebox.showinfo('Готово', f'Файл відновлено:\n{res["out_path"]}')
        except Exception as e:
            self._log('✘ ' + str(e), 'err')
            messagebox.showerror('Не вдалося', str(e))

    def do_demo(self):
        tp, pw = self.text_path.get(), self.password.get()
        sp = self.stego_path.get()
        if not (tp and sp and pw):
            messagebox.showwarning('Увага', 'Спершу захистіть файл (потрібні текст, стего-картинка і пароль).')
            return
        try:
            d = core.demo(tp, sp, pw)
            self._log('── Демонстрація захисту ──')
            self._log(('✔ ' if not d['plaintext_visible_in_png'] else '✘ ')
                      + 'Відкритого тексту в байтах картинки не видно: '
                      + ('так' if not d['plaintext_visible_in_png'] else 'НІ'),
                      'ok' if not d['plaintext_visible_in_png'] else 'err')
            self._log(f'✔ З правильним паролем файл відновлюється повністю: '
                      + ('так' if d['right_password_restores'] else 'ні'), 'ok')
            self._log(f'✔ З неправильним паролем доступ заблоковано: '
                      + ('так' if d['wrong_password_blocked'] else 'ні'), 'ok')
            self._log(f'  приклад виводу з хибним паролем (hex): {d["wrong_preview_hex"][:32]}… - сміття')
            messagebox.showinfo('Демонстрація',
                                'Без правильного пароля і без картинки прочитати текст неможливо:\n\n'
                                f'• у картинці відкритого тексту не видно: {"так" if not d["plaintext_visible_in_png"] else "НІ"}\n'
                                f'• правильний пароль відновлює файл: {"так" if d["right_password_restores"] else "ні"}\n'
                                f'• хибний пароль заблоковано: {"так" if d["wrong_password_blocked"] else "ні"}')
        except Exception as e:
            self._log('✘ ' + str(e), 'err')
            messagebox.showerror('Помилка', str(e))


if __name__ == '__main__':
    App().mainloop()
