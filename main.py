"""KriptoBox - Aplikasi Kriptografi Multi-Lapis (UI Modern dengan ttkbootstrap)"""
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext

import ttkbootstrap as tb
from ttkbootstrap.constants import *

import config
from config import APP_NAME, REQUIRE_BIOMETRIC
from modules import auth, biometric, db, db_vault, dongle, file_crypto, stego, text_crypto
from modules.blockchain import Blockchain, sha256_file

# Font adaptif lintas-platform (macOS vs Windows)
UI_FONT = "SF Pro Display" if sys.platform == "darwin" else "Segoe UI"
MONO_FONT = "Menlo" if sys.platform == "darwin" else "Consolas"


def text_box(parent, height=6):
    box = scrolledtext.ScrolledText(
        parent,
        height=height,
        wrap="word",
        font=(MONO_FONT, 11),
        bg="#1e2229",
        fg="#f8f9fa",
        insertbackground="#375a7f",
        relief="flat",
        padx=10,
        pady=8,
        highlightthickness=1,
        highlightbackground="#444",
        highlightcolor="#375a7f",
    )
    return box


def get(w):
    return w.get("1.0", "end-1c")


def put(w, value):
    w.delete("1.0", "end")
    w.insert("1.0", value)


def entry_row(parent, row, label, show=None, width=40):
    tb.Label(parent, text=label, font=(UI_FONT, 10)).grid(
        row=row, column=0, sticky="w", pady=6, padx=(0, 14)
    )
    e = tb.Entry(parent, width=width, show=show, font=(UI_FONT, 10))
    e.grid(row=row, column=1, sticky="w", pady=6)
    return e


def err(e):
    return str(e) or "Password/kunci salah atau data rusak"


def tree(parent, cols, height=7):
    f = tb.Frame(parent)
    t = tb.Treeview(
        f,
        columns=[c[0] for c in cols],
        show="headings",
        height=height,
        bootstyle="primary",
    )
    for cid, title, w in cols:
        t.heading(cid, text=title)
        t.column(cid, width=w, anchor="w")
    sb = tb.Scrollbar(f, orient="vertical", command=t.yview, bootstyle="round")
    t.configure(yscrollcommand=sb.set)
    t.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    return f, t


class App(tb.Window):
    def __init__(self):
        super().__init__(themename="darkly")
        self.title(f"{APP_NAME} — Secure Cryptographic Vault")
        self.geometry("1080x740")
        self.minsize(960, 660)

        # Atur gaya global font
        self.style.configure(".", font=(UI_FONT, 10))
        self.style.configure("TNotebook.Tab", font=(UI_FONT, 10, "bold"), padding=[14, 8])
        self.style.configure("Treeview", font=(UI_FONT, 10), rowheight=28)
        self.style.configure("Treeview.Heading", font=(UI_FONT, 10, "bold"))

        db.init_db()
        self.user = ""
        self.chain = None
        self.box = tb.Frame(self)
        self.box.pack(fill="both", expand=True)
        self.show_login()

    def _clear(self):
        for w in self.box.winfo_children():
            w.destroy()

    def show_login(self):
        self._clear()
        self.user, self.chain = "", None
        LoginView(self.box, self).pack(fill="both", expand=True)

    def show_main(self, user):
        self._clear()
        self.user = user
        self.chain = Blockchain()
        MainView(self.box, self).pack(fill="both", expand=True)
        self._watch()

    def _watch(self):
        """Kunci otomatis kalau dongle dicabut"""
        if not self.user:
            return
        found = dongle.find_dongle()
        if not found or found[0] != self.user:
            messagebox.showwarning(APP_NAME, "Dongle dicabut! Brankas otomatis dikunci.")
            self.show_login()
            return
        self.after(2000, self._watch)

    def run_bg(self, func, done):
        box = {}

        def worker():
            try:
                box["r"] = func()
            except Exception as e:
                box["e"] = e
            box["ok"] = True

        threading.Thread(target=worker, daemon=True).start()

        def poll():
            if box.get("ok"):
                done(box.get("r"), box.get("e"))
            else:
                self.after(80, poll)

        poll()


# ================= LOGIN & REGISTRASI =================
class LoginView(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=30)
        self.app = app
        self._job = None

        # Header Tengah
        header = tb.Frame(self)
        header.pack(pady=(10, 20))
        tb.Label(
            header,
            text="🔐 KRIPTOBOX",
            font=(UI_FONT, 28, "bold"),
            bootstyle="info",
        ).pack()
        tb.Label(
            header,
            text="Sistem Keamanan Informasi & Brankas Kriptografi • Kelompok 5",
            font=(UI_FONT, 11),
            bootstyle="warning",
        ).pack(pady=(4, 0))

        # Container Card
        card = tb.Frame(self)
        card.pack(padx=140, fill="x")

        nb = tb.Notebook(card, bootstyle="primary")
        nb.pack(fill="x")
        lt = tb.Frame(nb, padding=24)
        rt = tb.Frame(nb, padding=24)
        nb.add(lt, text="  🔑 Login Brankas  ")
        nb.add(rt, text="  ➕ Registrasi & Dongle  ")

        # --- Tab Login ---
        self.dongle_var = tk.StringVar()
        self.dongle_lbl = tb.Label(
            lt,
            textvariable=self.dongle_var,
            font=(UI_FONT, 10, "bold"),
            bootstyle="warning",
            wraplength=480,
        )
        self.dongle_lbl.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 14))

        self.l_user = entry_row(lt, 1, "Username")
        self.l_pass = entry_row(lt, 2, "Password", show="*")
        self.btn = tb.Button(
            lt,
            text="Buka Brankas (Login + Biometrik)",
            command=self.login,
            bootstyle="success",
            width=32,
        )
        self.btn.grid(row=3, column=1, sticky="w", pady=(14, 6))

        self.msg = tk.StringVar()
        tb.Label(lt, textvariable=self.msg, bootstyle="info", wraplength=480).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=(6, 0)
        )
        self.l_pass.bind("<Return>", lambda e: self.login())

        # --- Tab Registrasi ---
        tb.Label(
            rt,
            text="Daftarkan akun baru dan ikat dengan USB Flashdisk sebagai Dongle fisik.",
            bootstyle="secondary",
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))

        self.r_user = entry_row(rt, 1, "Username (3-32 huruf/angka)")
        self.r_pass = entry_row(rt, 2, "Password (min. 10 karakter)", show="*")

        tb.Label(rt, text="Flashdisk Dongle", font=(UI_FONT, 10)).grid(
            row=3, column=0, sticky="w", pady=6
        )
        row = tb.Frame(rt)
        row.grid(row=3, column=1, sticky="w", pady=6)
        self.r_drive = tb.Combobox(row, state="readonly", width=26, font=(UI_FONT, 10))
        self.r_drive.pack(side="left")
        tb.Button(
            row,
            text="Refresh",
            command=self.refresh_drives,
            bootstyle="info-outline",
        ).pack(side="left", padx=8)

        tb.Button(
            rt,
            text="Daftar Akun + Jadikan Dongle",
            command=self.register,
            bootstyle="primary",
            width=32,
        ).grid(row=4, column=1, sticky="w", pady=(14, 4))

        self.refresh_drives()
        self.poll()

    def destroy(self):
        if self._job:
            self.after_cancel(self._job)
        super().destroy()

    def refresh_drives(self):
        d = [str(x) for x in dongle.removable_drives()]
        self.r_drive["values"] = d
        self.r_drive.set(d[0] if d else "")

    def poll(self):
        found = dongle.find_dongle()
        if found:
            self.dongle_var.set(f"● Dongle Terdeteksi: {found[1]}  (Akun: {found[0]})")
            self.dongle_lbl.configure(bootstyle="success")
            if not self.l_user.get():
                self.l_user.insert(0, found[0])
            self.btn.state(["!disabled"])
        else:
            self.dongle_var.set("○ Dongle Belum Terpasang — Hubungkan USB Dongle untuk Login")
            self.dongle_lbl.configure(bootstyle="danger")
            self.btn.state(["disabled"])
        self._job = self.after(1500, self.poll)

    def login(self):
        user, pw = self.l_user.get().strip(), self.l_pass.get()
        if not auth.verify_user(user, pw):
            messagebox.showerror(APP_NAME, "Username atau password salah")
            return
        found = dongle.find_dongle()
        if not found or found[0] != user:
            messagebox.showerror(APP_NAME, "Dongle tidak cocok dengan akun ini")
            return
        if not REQUIRE_BIOMETRIC:
            self.app.show_main(user)
            return
        self.btn.state(["disabled"])
        self.msg.set("Menunggu verifikasi biometrik perangkat (Touch ID / Windows Hello)...")

        def done(res, e):
            ok, text = (False, str(e)) if e else res
            if ok:
                self.app.show_main(user)
            else:
                self.msg.set("")
                self.btn.state(["!disabled"])
                messagebox.showerror(APP_NAME, text)

        self.app.run_bg(biometric.verify_biometric, done)

    def register(self):
        drive = self.r_drive.get()
        if not drive:
            messagebox.showerror(APP_NAME, "Pilih flashdisk / dongle terlebih dahulu.")
            return
        user = self.r_user.get().strip()
        ok, m = auth.register_user(user, self.r_pass.get())
        if not ok:
            messagebox.showerror(APP_NAME, m)
            return
        try:
            dongle.register_dongle(user, drive)
        except Exception as e:
            auth.delete_user(user)
            messagebox.showerror(APP_NAME, f"Gagal membuat dongle: {e}")
            return
        messagebox.showinfo(APP_NAME, "Akun dan dongle berhasil dibuat! Silakan login.")
        self.r_user.delete(0, "end")
        self.r_pass.delete(0, "end")


# ================= HALAMAN UTAMA =================
class MainView(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=16)
        top = tb.Frame(self)
        top.pack(fill="x", pady=(0, 8))

        tb.Label(
            top,
            text="🔐 KRIPTOBOX",
            font=(UI_FONT, 18, "bold"),
            bootstyle="info",
        ).pack(side="left")

        tb.Label(
            top,
            text="● Dongle Aktif",
            font=(UI_FONT, 9, "bold"),
            bootstyle="success",
        ).pack(side="left", padx=14)

        tb.Button(
            top,
            text="Kunci & Logout",
            command=app.show_login,
            bootstyle="danger-outline",
        ).pack(side="right")

        tb.Label(
            top,
            text=f"Pengguna: {app.user}",
            font=(UI_FONT, 10, "bold"),
            bootstyle="light",
        ).pack(side="right", padx=16)

        nb = tb.Notebook(self, bootstyle="primary")
        nb.pack(fill="both", expand=True, pady=(6, 0))
        for title, cls in [
            ("💬 Pesan Teks", TextTab),
            ("📁 Enkripsi File", FileTab),
            ("🗄️ Database Aman", DbTab),
            ("🖼️ Gambar (Stego)", StegoTab),
            ("⛓️ Aset (Blockchain)", ChainTab),
        ]:
            tab = cls(nb, app)
            nb.add(tab, text=f"  {title}  ")


# ================= TAB 1: SUPER ENKRIPSI TEKS =================
class TextTab(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=18)
        self.app = app
        tb.Label(
            self,
            text="Super Enkripsi Berlapis: Vigenère Cipher (Klasik) → AES-256-GCM (Modern)",
            font=(UI_FONT, 11, "bold"),
            bootstyle="info",
        ).pack(anchor="w")

        self.mode = tk.StringVar(value="Enkripsi")
        r = tb.Frame(self)
        r.pack(anchor="w", pady=10)
        for m in ("Enkripsi", "Dekripsi"):
            tb.Radiobutton(
                r, text=m, value=m, variable=self.mode, bootstyle="info-toolbutton"
            ).pack(side="left", padx=(0, 10))

        tb.Label(self, text="Teks Input (Plaintext / Ciphertext KB1...):", font=(UI_FONT, 10)).pack(anchor="w")
        self.inp = text_box(self, 6)
        self.inp.pack(fill="x", pady=(4, 8))

        f = tb.Frame(self)
        f.pack(anchor="w", pady=4)
        self.pw = entry_row(f, 0, "Password AES-256", show="*")
        self.vk = entry_row(f, 1, "Kunci Vigenère")

        btn_row = tb.Frame(self)
        btn_row.pack(anchor="w", pady=8)
        self.btn = tb.Button(
            btn_row, text="Proses Teks", command=self.run, bootstyle="success", width=18
        )
        self.btn.pack(side="left")
        tb.Button(
            btn_row, text="Salin Hasil", command=self.copy, bootstyle="secondary-outline", width=15
        ).pack(side="left", padx=10)

        tb.Label(self, text="Hasil Output:", font=(UI_FONT, 10)).pack(anchor="w", pady=(4, 0))
        self.out = text_box(self, 6)
        self.out.pack(fill="x", pady=4)

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(get(self.out))
        messagebox.showinfo(APP_NAME, "Hasil disalin ke clipboard.")

    def run(self):
        text, pw, vk, enc = get(self.inp), self.pw.get(), self.vk.get(), self.mode.get() == "Enkripsi"
        fn = (
            (lambda: text_crypto.encrypt_text(text, pw, vk))
            if enc
            else (lambda: text_crypto.decrypt_text(text, pw, vk))
        )

        def done(r, e):
            self.btn.state(["!disabled"])
            if e:
                messagebox.showerror(APP_NAME, err(e))
            else:
                put(self.out, r)

        self.btn.state(["disabled"])
        self.app.run_bg(fn, done)


# ================= TAB 2: ENKRIPSI FILE =================
class FileTab(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=18)
        self.app, self.path = app, None
        tb.Label(
            self,
            text="Enkripsi File Dokumen: ChaCha20-Poly1305 (Algoritma berbeda dari pesan teks)",
            font=(UI_FONT, 11, "bold"),
            bootstyle="info",
        ).pack(anchor="w")

        self.mode = tk.StringVar(value="Enkripsi")
        r = tb.Frame(self)
        r.pack(anchor="w", pady=12)
        for m in ("Enkripsi", "Dekripsi"):
            tb.Radiobutton(
                r, text=m, value=m, variable=self.mode, bootstyle="info-toolbutton"
            ).pack(side="left", padx=(0, 10))

        p = tb.Frame(self)
        p.pack(anchor="w", fill="x", pady=8)
        tb.Button(p, text="Pilih File...", command=self.pick, bootstyle="primary-outline").pack(side="left")
        self.pv = tk.StringVar(value="(belum ada file dipilih)")
        tb.Label(p, textvariable=self.pv, bootstyle="secondary").pack(side="left", padx=12)

        f = tb.Frame(self)
        f.pack(anchor="w", pady=6)
        self.pw = entry_row(f, 0, "Password File", show="*")

        self.btn = tb.Button(
            self, text="Proses & Simpan File", command=self.run, bootstyle="success", width=24
        )
        self.btn.pack(anchor="w", pady=12)

        self.status = tk.StringVar()
        tb.Label(self, textvariable=self.status, bootstyle="success", wraplength=850).pack(anchor="w")

    def pick(self):
        p = filedialog.askopenfilename()
        if p:
            self.path = Path(p)
            self.pv.set(str(p))

    def run(self):
        if not self.path:
            messagebox.showwarning(APP_NAME, "Pilih file terlebih dahulu.")
            return
        src, pw, enc = self.path, self.pw.get(), self.mode.get() == "Enkripsi"

        def work():
            raw = src.read_bytes()
            if enc:
                return src.name + ".kbx", file_crypto.encrypt_file_bytes(raw, src.name, pw)
            return file_crypto.decrypt_file_bytes(raw, pw)

        def done(r, e):
            self.btn.state(["!disabled"])
            if e:
                self.status.set("")
                messagebox.showerror(APP_NAME, err(e))
                return
            name, data = r
            target = filedialog.asksaveasfilename(initialfile=name, initialdir=str(src.parent))
            if not target:
                self.status.set("Penyimpanan dibatalkan.")
                return
            Path(target).write_bytes(data)
            self.status.set(f"✓ Berhasil! File tersimpan di: {target}")

        self.btn.state(["disabled"])
        self.status.set("Sedang memproses kriptografi file...")
        self.app.run_bg(work, done)


# ================= TAB 3: DATABASE TERENKRIPSI =================
class DbTab(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=18)
        self.app = app
        tb.Label(
            self,
            text="Penyimpanan Pesan Rahasia Terenkripsi (AES-256-GCM) pada Database SQLite",
            font=(UI_FONT, 11, "bold"),
            bootstyle="info",
        ).pack(anchor="w")

        f = tb.Frame(self)
        f.pack(anchor="w", pady=8)
        self.title_e = entry_row(f, 0, "Judul Pesan")
        tb.Label(f, text="Isi Pesan Rahasia", font=(UI_FONT, 10)).grid(row=1, column=0, sticky="nw", pady=4)
        self.msg = text_box(f, 3)
        self.msg.config(width=62)
        self.msg.grid(row=1, column=1, pady=4)
        self.pw = entry_row(f, 2, "Password Enkripsi", show="*")
        tb.Button(
            f, text="Simpan Terenkripsi ke DB", command=self.save, bootstyle="success", width=26
        ).grid(row=3, column=1, sticky="w", pady=8)

        fr, self.tv = tree(
            self, [("id", "ID", 60), ("title", "Judul Tersimpan", 460), ("at", "Waktu Dibuat", 220)], 4
        )
        fr.pack(fill="x", pady=6)

        r = tb.Frame(self)
        r.pack(anchor="w", pady=6)
        tb.Label(r, text="Password Dekripsi:", font=(UI_FONT, 10)).pack(side="left")
        self.rpw = tb.Entry(r, show="*", width=26)
        self.rpw.pack(side="left", padx=10)
        tb.Button(r, text="Dekripsi & Baca Pesan", command=self.read, bootstyle="info").pack(side="left")
        tb.Button(r, text="Hapus", command=self.delete, bootstyle="danger-outline").pack(side="left", padx=10)

        self.out = text_box(self, 4)
        self.out.pack(fill="x", pady=4)
        self.refresh()

    def refresh(self):
        self.tv.delete(*self.tv.get_children())
        for r in db_vault.list_messages(self.app.user):
            self.tv.insert("", "end", values=r)

    def save(self):
        try:
            db_vault.save_message(self.app.user, self.title_e.get(), get(self.msg), self.pw.get())
        except Exception as e:
            messagebox.showerror(APP_NAME, err(e))
            return
        self.title_e.delete(0, "end")
        self.msg.delete("1.0", "end")
        self.pw.delete(0, "end")
        self.refresh()
        messagebox.showinfo(APP_NAME, "Pesan berhasil dienkripsi & disimpan ke database SQLite!")

    def _sel(self):
        s = self.tv.selection()
        if not s:
            messagebox.showwarning(APP_NAME, "Pilih baris pesan di tabel terlebih dahulu.")
            return None
        return self.tv.item(s[0])["values"][0]

    def read(self):
        i = self._sel()
        if i is None:
            return
        try:
            put(self.out, db_vault.read_message(self.app.user, i, self.rpw.get()))
        except Exception as e:
            messagebox.showerror(APP_NAME, err(e))

    def delete(self):
        i = self._sel()
        if i is not None and messagebox.askyesno(APP_NAME, "Hapus pesan terenkripsi ini?"):
            db_vault.delete_message(self.app.user, i)
            self.refresh()


# ================= TAB 4: STEGANOGRAFI GAMBAR =================
class StegoTab(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=18)
        self.app, self.path = app, None
        tb.Label(
            self,
            text="Steganografi LSB (Least Significant Bit) + Enkripsi AES-256-GCM pada Citra PNG",
            font=(UI_FONT, 11, "bold"),
            bootstyle="info",
        ).pack(anchor="w")

        self.mode = tk.StringVar(value="Sisipkan")
        r = tb.Frame(self)
        r.pack(anchor="w", pady=10)
        for m in ("Sisipkan", "Ekstrak"):
            tb.Radiobutton(
                r, text=m, value=m, variable=self.mode, bootstyle="info-toolbutton"
            ).pack(side="left", padx=(0, 10))

        p = tb.Frame(self)
        p.pack(anchor="w", fill="x", pady=4)
        tb.Button(p, text="Pilih Gambar...", command=self.pick, bootstyle="primary-outline").pack(side="left")
        self.pv = tk.StringVar(value="(belum ada gambar dipilih)")
        tb.Label(p, textvariable=self.pv, bootstyle="secondary").pack(side="left", padx=12)

        tb.Label(self, text="Pesan Rahasia (untuk mode Sisipkan):", font=(UI_FONT, 10)).pack(anchor="w", pady=(8, 2))
        self.msg = text_box(self, 4)
        self.msg.pack(fill="x")

        f = tb.Frame(self)
        f.pack(anchor="w", pady=8)
        self.pw = entry_row(f, 0, "Password Stego", show="*")

        self.btn = tb.Button(
            self, text="Proses Steganografi", command=self.run, bootstyle="success", width=22
        )
        self.btn.pack(anchor="w")

        self.status = tk.StringVar()
        tb.Label(self, textvariable=self.status, bootstyle="success", wraplength=850).pack(anchor="w", pady=6)

        tb.Label(self, text="Hasil Ekstraksi Pesan:", font=(UI_FONT, 10)).pack(anchor="w")
        self.out = text_box(self, 4)
        self.out.pack(fill="x", pady=4)

    def pick(self):
        p = filedialog.askopenfilename(filetypes=[("Gambar", "*.png *.bmp *.jpg *.jpeg")])
        if p:
            self.path = p
            try:
                cap = stego.capacity(p)
                self.pv.set(f"{p}  (kapasitas maksimal ~{cap} byte)")
            except Exception:
                self.pv.set(p)

    def run(self):
        if not self.path:
            messagebox.showwarning(APP_NAME, "Pilih gambar terlebih dahulu.")
            return
        src, pw = self.path, self.pw.get()
        if self.mode.get() == "Sisipkan":
            message = get(self.msg)
            target = filedialog.asksaveasfilename(
                defaultextension=".png", initialfile="stego.png", filetypes=[("PNG", "*.png")]
            )
            if not target:
                return
            work = lambda: stego.embed(src, message, pw, target)
            ok_msg = f"✓ Pesan berhasil disisipkan ke gambar: {target}"
        else:
            work = lambda: stego.extract(src, pw)
            ok_msg = "✓ Pesan tersembunyi berhasil diekstrak!"

        def done(r, e):
            self.btn.state(["!disabled"])
            if e:
                self.status.set("")
                messagebox.showerror(APP_NAME, err(e))
                return
            self.status.set(ok_msg)
            if self.mode.get() == "Ekstrak":
                put(self.out, r)

        self.btn.state(["disabled"])
        self.status.set("Memproses piksel gambar...")
        self.app.run_bg(work, done)


# ================= TAB 5: BLOCKCHAIN ASET =================
class ChainTab(tb.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=18)
        self.app, self.file = app, None
        tb.Label(
            self,
            text="Pencatatan & Verifikasi Integritas Aset Penting Berbasis Blockchain (SHA-256 + Proof-of-Work)",
            font=(UI_FONT, 11, "bold"),
            bootstyle="info",
        ).pack(anchor="w")

        f = tb.Frame(self)
        f.pack(anchor="w", pady=8)
        self.name = entry_row(f, 0, "Nama Aset")
        self.desc = entry_row(f, 1, "Deskripsi Aset", width=60)

        tb.Label(f, text="File Aset (opsional)", font=(UI_FONT, 10)).grid(row=2, column=0, sticky="w", pady=6)
        pr = tb.Frame(f)
        pr.grid(row=2, column=1, sticky="w", pady=6)
        tb.Button(pr, text="Pilih File Aset...", command=self.pick, bootstyle="primary-outline").pack(side="left")
        self.fv = tk.StringVar(value="(tanpa file)")
        tb.Label(pr, textvariable=self.fv, bootstyle="secondary").pack(side="left", padx=10)

        self.add_btn = tb.Button(
            f, text="Mining & Catat ke Blockchain", command=self.add, bootstyle="success", width=28
        )
        self.add_btn.grid(row=3, column=1, sticky="w", pady=8)

        bar = tb.Frame(self)
        bar.pack(fill="x", pady=(6, 4))
        self.status = tk.StringVar()
        self.status_lbl = tb.Label(bar, textvariable=self.status, font=(UI_FONT, 10, "bold"), bootstyle="success")
        self.status_lbl.pack(side="left")

        tb.Button(
            bar, text="Cek Keaslian File vs Aset Terpilih", command=self.check_file, bootstyle="warning"
        ).pack(side="right")
        tb.Button(
            bar, text="Verifikasi Rantai Blok", command=self.refresh, bootstyle="info-outline"
        ).pack(side="right", padx=8)

        fr, self.tv = tree(
            self,
            [
                ("idx", "Blok", 55),
                ("time", "Waktu", 145),
                ("owner", "Pemilik", 95),
                ("name", "Nama Aset", 180),
                ("hash", "Hash Blok (PoW)", 290),
                ("fh", "SHA-256 File", 210),
            ],
            10,
        )
        fr.pack(fill="both", expand=True, pady=6)
        self.refresh()

    def pick(self):
        p = filedialog.askopenfilename()
        if p:
            self.file = p
            self.fv.set(Path(p).name)

    def refresh(self):
        ok, m = self.app.chain.verify()
        self.status.set(("✓ VALID — " if ok else "✕ RUSAK — ") + m)
        self.status_lbl.configure(bootstyle="success" if ok else "danger")
        self.tv.delete(*self.tv.get_children())
        for a in reversed(self.app.chain.assets()):
            t = datetime.fromtimestamp(a["ts"] / 1000).strftime("%d-%m-%Y %H:%M")
            self.tv.insert(
                "",
                "end",
                values=(
                    a["idx"],
                    t,
                    a["owner"],
                    a["name"],
                    a["hash"][:32] + "...",
                    (a["file_sha256"] or "-")[:24],
                ),
            )

    def add(self):
        name, desc, fpath, owner = self.name.get(), self.desc.get(), self.file, self.app.user

        def work():
            fh = sha256_file(fpath) if fpath else ""
            return self.app.chain.add_asset(owner, name, desc, fh)

        def done(r, e):
            self.add_btn.state(["!disabled"])
            if e:
                messagebox.showerror(APP_NAME, err(e))
                return
            self.name.delete(0, "end")
            self.desc.delete(0, "end")
            self.file = None
            self.fv.set("(tanpa file)")
            self.refresh()

        self.add_btn.state(["disabled"])
        self.app.run_bg(work, done)

    def check_file(self):
        s = self.tv.selection()
        if not s:
            messagebox.showwarning(APP_NAME, "Pilih baris aset pada tabel terlebih dahulu.")
            return
        idx = self.tv.item(s[0])["values"][0]
        asset = next(a for a in self.app.chain.assets() if a["idx"] == idx)
        if not asset["file_sha256"]:
            messagebox.showinfo(APP_NAME, "Aset ini dicatat tanpa lampiran file.")
            return
        p = filedialog.askopenfilename(title="Pilih file untuk dicocokkan")
        if p:
            same = sha256_file(p) == asset["file_sha256"]
            (messagebox.showinfo if same else messagebox.showerror)(
                APP_NAME,
                "✓ File ASLI (Hash SHA-256 cocok 100%)"
                if same
                else "✕ PERINGATAN: File BERBEDA / telah dimodifikasi!",
            )


if __name__ == "__main__":
    App().mainloop()