"""Shared screen parts for the ENCVault programs: pattern pad, admin unlock / create panels, dialogs, tables, small helpers."""
from __future__ import annotations

import math
import os
import subprocess
import sys
import time
import tkinter as tk
import tkinter.font as tkfont
from pathlib import Path
from tkinter import messagebox, ttk

import customtkinter as ctk

import encvault_core as core

OK, BAD, DIM, WARN = "#3fb950", "#f85149", "#8b949e", "#d29922"
TXT = ("gray10", "gray90")


def resource_path(name: str) -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / name


def work_area(win) -> tuple[int, int, int, int]:
    """(left, top, width, height) of the screen without the taskbar, in the same pixels CustomTkinter's scaling uses."""
    if core.IS_NT:
        import ctypes
        from ctypes import wintypes

        class Info(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("monitor", wintypes.RECT), ("work", wintypes.RECT), ("flags", wintypes.DWORD)]
        try:
            u = ctypes.WinDLL("user32")
            u.MonitorFromWindow.restype, u.MonitorFromWindow.argtypes = wintypes.HANDLE, [wintypes.HWND, wintypes.DWORD]
            u.GetMonitorInfoW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            i = Info(size=ctypes.sizeof(Info))
            if u.GetMonitorInfoW(u.MonitorFromWindow(win.winfo_id(), 2), ctypes.byref(i)):
                r = i.work
                if r.right - r.left > 300 and r.bottom - r.top > 300:
                    return r.left, r.top, r.right - r.left, r.bottom - r.top
        except (OSError, AttributeError):
            pass
    return 0, 0, win.winfo_screenwidth(), win.winfo_screenheight() - 40


def fit_window(win, w: int, h: int, min_w: int, min_h: int) -> None:
    """Size and centre a main window so that it always fits on the screen. If even the smallest useful size does not fit (for
    example a laptop with 150 % display scaling), everything is drawn a little smaller, so that no button is cut off."""
    x0, y0, sw, sh = work_area(win)
    s = win._get_window_scaling()
    room_w, room_h = sw / s - 16, sh / s - 44                          # borders and title bar
    f = max(0.65, min(1.0, room_w / min_w, room_h / min_h))
    if f < 0.999:
        ctk.set_widget_scaling(f)
        ctk.set_window_scaling(f)
    w, h = min(w, room_w / f), min(h, room_h / f)
    win.minsize(int(min(min_w, w)), int(min(min_h, h)))
    x, y = x0 + (sw - w * s * f) / 2, y0 + (sh - (h * f + 40) * s) / 2
    win.geometry(f"{int(w)}x{int(h)}+{max(x0, int(x))}+{max(y0, int(y))}")


def clipboard_secret(win, text: str) -> None:
    """Put a password on the clipboard, or empty the clipboard (text = ""). Windows is asked not to keep it in the clipboard
    history (Win+V), not to sync it to other devices, and to tell clipboard programs to ignore it."""
    if core.IS_NT:
        import ctypes
        from ctypes import wintypes as w
        u, k = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
        k.GlobalAlloc.restype, k.GlobalAlloc.argtypes = w.HGLOBAL, [w.UINT, ctypes.c_size_t]
        k.GlobalLock.restype, k.GlobalLock.argtypes = ctypes.c_void_p, [w.HGLOBAL]
        k.GlobalUnlock.argtypes = k.GlobalFree.argtypes = [w.HGLOBAL]
        u.OpenClipboard.argtypes = [w.HWND]
        u.SetClipboardData.restype, u.SetClipboardData.argtypes = w.HANDLE, [w.UINT, w.HANDLE]
        u.RegisterClipboardFormatW.restype, u.RegisterClipboardFormatW.argtypes = w.UINT, [w.LPCWSTR]

        def put(fmt: int, data: bytes) -> bool:
            h = k.GlobalAlloc(0x0002, len(data))                       # movable memory, owned by Windows afterwards
            p = k.GlobalLock(h) if h else None
            if not p:
                return False
            ctypes.memmove(p, data, len(data))
            k.GlobalUnlock(h)
            if u.SetClipboardData(fmt, h):
                return True
            k.GlobalFree(h)
            return False

        if u.OpenClipboard(win.winfo_id()):
            try:
                u.EmptyClipboard()
                if not text:
                    return
                for name in ("ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
                    put(u.RegisterClipboardFormatW(name), bytes(4))
                if put(13, (text + "\0").encode("utf-16-le")):         # CF_UNICODETEXT
                    return
            finally:
                u.CloseClipboard()
    win.clipboard_clear()
    if text:
        win.clipboard_append(text)


def human(n: float) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


def ghost(master, text, command, width=90, **kw):
    """Secondary (outlined) button."""
    thin = 1 if ctk.ScalingTracker.widget_scaling >= 1 else 2           # a scaled-down 1-pixel line would vanish
    return ctk.CTkButton(master, text=text, command=command, width=width, fg_color="transparent", border_width=thin,
                         text_color=TXT, **kw)


def open_location(p, select: bool = False):
    p = Path(p)
    try:
        if os.name == "nt":
            if select and p.exists():
                subprocess.Popen(f'explorer /select,"{p}"')      # Explorer needs exactly this quoting
            else:
                os.startfile(p if p.is_dir() else p.parent)       # type: ignore[attr-defined]
        else:
            messagebox.showinfo("ENCVault", str(p))
    except OSError as e:
        messagebox.showerror("ENCVault", str(e))


class Modal(ctk.CTkToplevel):
    def __init__(self, master, title: str):
        super().__init__(master)
        self.title(title)
        self.resizable(False, False)
        self.result = None
        self.transient(master)
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.bind("<Escape>", lambda _e: self._cancel())
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=18, pady=16)
        self.body.grid_columnconfigure(1, weight=1)
        self.err = self.first = None

    def _finish(self, row: int):
        self.err = ctk.CTkLabel(self.body, text="", text_color=BAD, wraplength=420, justify="left", anchor="w")
        self.err.grid(row=row, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self.update_idletasks()
        m, w, h = self.master, self.winfo_reqwidth(), self.winfo_reqheight()        # on Windows it is not visible yet, so it has no size
        x = min(m.winfo_rootx() + (m.winfo_width() - w) // 2, self.winfo_screenwidth() - w)
        y = min(m.winfo_rooty() + (m.winfo_height() - h) // 3, self.winfo_screenheight() - h - 60)
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.after(80, self._grab)

    def _grab(self):
        """Take the focus once Windows really shows the dialog, and put the cursor into the first field."""
        try:
            if not self.winfo_viewable():
                self.after(40, self._grab)
                return
            self.grab_set()
            self.focus_force()
            if self.first is not None and self.first.winfo_exists():
                self.first.focus_set()
        except tk.TclError:
            pass

    def _cancel(self):
        self.result = None
        self.destroy()

    def _error(self, msg: str):
        self.err.configure(text=msg)

    def show(self):
        self.master.wait_window(self)
        return self.result


def load_words() -> list[str]:
    try:
        return core.load_wordlist(resource_path("eff_large_wordlist.txt"))
    except (OSError, core.EncVaultError):
        return []


def load_terms() -> str:
    return resource_path("TERMS.txt").read_text(encoding="utf-8").replace("\r\n", "\n")


class TermsPanel(ctk.CTkFrame):
    """Terms of use with the hidden-tag disclosure on top. accepted() is only true after both boxes were ticked."""

    SUMMARY = ("Every vault, key and vault directory gets a HIDDEN TAG. It records the original file name, type, size and folder, the date, "
               "your computer name and your Windows user name. Copying, importing or restoring a vault adds an entry, also when somebody else "
               "does it. The person who made a vault can read which computer and Windows user changed it, if the file comes back to them.")

    def __init__(self, master, on_change=lambda: None):
        super().__init__(master, fg_color="transparent")
        box = ctk.CTkFrame(self, fg_color="#33290f", border_width=2, border_color=WARN)
        box.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(box, text="Please note: files made with ENCVault carry a hidden tag", text_color=WARN,
                     font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=12, pady=(8, 0))
        ctk.CTkLabel(box, text=self.SUMMARY, wraplength=640, justify="left").pack(anchor="w", padx=12, pady=(2, 8))
        self.tag_ok, self.terms_ok = tk.BooleanVar(value=False), tk.BooleanVar(value=False)
        ticks = ctk.CTkFrame(self, fg_color="transparent")
        ticks.pack(side="bottom", fill="x")                            # before the text, so a small window never hides them
        for var, text in ((self.tag_ok, "I understand that files made with ENCVault carry a hidden tag with this information"),
                          (self.terms_ok, "I have read and accept the terms of use")):
            ctk.CTkCheckBox(ticks, text=text, variable=var, command=on_change).pack(anchor="w", pady=(8, 0))
        self.box = ctk.CTkTextbox(self, wrap="word")
        self.box.pack(fill="both", expand=True)
        self.box.insert("end", load_terms())
        self.box.configure(state="disabled")

    def accepted(self) -> bool:
        return self.tag_ok.get() and self.terms_ok.get()


class PatternPad(ctk.CTkFrame):
    """Connect the dots (5x5): press on a dot, drag through at least PATTERN_MIN different dots, release."""

    def __init__(self, master, on_done, size: int = 270, n: int = core.PATTERN_GRID):
        super().__init__(master, fg_color="transparent")
        self.on_done, self.enabled = on_done, True
        self.cv = tk.Canvas(self, width=size, height=size, bg="#161b22", highlightthickness=1, highlightbackground="#30363d")
        self.cv.pack()
        step = size / (n + 1)
        self.pts = [((c + 1) * step, (r + 1) * step) for r in range(n) for c in range(n)]
        self.R = step * 0.38
        self.seq: list[int] = []
        self.drawing, self.cursor = False, None
        self.cv.bind("<ButtonPress-1>", self._press)
        self.cv.bind("<B1-Motion>", self._motion)
        self.cv.bind("<ButtonRelease-1>", self._release)
        self._redraw()

    def reset(self):
        self.seq, self.drawing, self.cursor = [], False, None
        if self.winfo_exists():
            self._redraw()

    def _hit(self, x, y):
        for i, (px, py) in enumerate(self.pts):
            if i not in self.seq and math.hypot(px - x, py - y) <= self.R:
                self.seq.append(i)

    def _press(self, e):
        if self.enabled:
            self.reset()
            self.drawing, self.cursor = True, (e.x, e.y)
            self._hit(e.x, e.y)
            self._redraw()

    def _motion(self, e):
        if self.drawing:
            x0, y0 = self.cursor
            d = max(math.hypot(e.x - x0, e.y - y0), 1)
            for k in range(int(d // 5) + 2):                       # interpolate so a fast drag cannot skip dots
                t = min(k * 5 / d, 1)
                self._hit(x0 + (e.x - x0) * t, y0 + (e.y - y0) * t)
            self.cursor = (e.x, e.y)
            self._redraw()

    def _release(self, _e):
        if self.drawing:
            self.drawing = False
            self._redraw()
            self.on_done(list(self.seq))

    def _redraw(self, color: str = "#58a6ff"):
        cv = self.cv
        cv.delete("all")
        for a, b in zip(self.seq, self.seq[1:]):
            cv.create_line(*self.pts[a], *self.pts[b], fill=color, width=4, capstyle="round")
        if self.drawing and self.seq:
            cv.create_line(*self.pts[self.seq[-1]], *self.cursor, fill=color, width=2, dash=(3, 3))
        for i, (x, y) in enumerate(self.pts):
            on = i in self.seq
            cv.create_oval(x - 7, y - 7, x + 7, y + 7, fill=color if on else "#484f58", outline="")
            if on:
                cv.create_oval(x - 13, y - 13, x + 13, y + 13, outline=color, width=2)

    def flash(self, ok: bool):
        self._redraw(OK if ok else BAD)
        self.after(700, lambda: self.winfo_exists() and self.reset())


class UnlockPanel(ctk.CTkFrame):
    """Asks for the admin passkey or pattern (whichever the admin file uses). on_ok(private_key) after success.
    Wrong attempts cost a growing delay; the real protection is the slow Argon2id hash."""

    def __init__(self, master, get_path, on_ok, button="Unlock"):
        super().__init__(master, fg_color="transparent")
        self.get_path, self.on_ok, self.button = get_path, on_ok, button
        self.fails, self.until = 0, 0.0
        self.refresh()

    def refresh(self):
        for w in self.winfo_children():
            w.destroy()
        self.pad = self.entry = None
        self.msg = ctk.CTkLabel(self, text="", text_color=BAD, wraplength=460, justify="left")
        try:
            mode = core.admin_mode(self.get_path())
        except core.EncVaultError as e:
            mode = "passkey" if self._is_v1() else None
            if mode is None:
                self.msg.configure(text=str(e))
                self.msg.pack(pady=8)
                return
        if mode == "pattern":
            ctk.CTkLabel(self, text="Draw your admin pattern").pack()
            self.pad = PatternPad(self, self._pattern)
            self.pad.pack(pady=6)
        else:
            self.pk = tk.StringVar()
            self.entry = ctk.CTkEntry(self, textvariable=self.pk, show="•", width=360)
            ctk.CTkLabel(self, text="Admin passkey").pack()
            self.entry.pack(pady=6)
            self.entry.bind("<Return>", lambda _e: self._passkey())
            self.entry.focus_set()
            ctk.CTkButton(self, text=self.button, width=130, command=self._passkey).pack(pady=2)
        self.msg.pack(pady=8)

    def _is_v1(self) -> bool:
        try:
            return '"ENCADMIN"' in Path(self.get_path()).read_text(encoding="utf-8")
        except (OSError, ValueError):
            return False

    def _passkey(self):
        secret = self.pk.get()
        if secret:
            self.pk.set("")
            self._try(secret)

    def _pattern(self, seq):
        try:
            secret = core.pattern_secret(seq)
        except core.EncVaultError as e:
            self.msg.configure(text=str(e), text_color=BAD)
            return self.pad.flash(False)
        ok = self._try(secret)
        if self.winfo_exists() and self.pad:
            self.pad.flash(ok)

    def _try(self, secret: str) -> bool:
        left = self.until - time.monotonic()
        if left > 0:
            self.msg.configure(text=f"Please wait {math.ceil(left)} s before the next attempt.", text_color=BAD)
            return False
        self.msg.configure(text="Checking…", text_color=TXT)
        self.update_idletasks()
        try:
            priv = core.unlock_admin(self.get_path(), secret)
        except core.WrongPasswordError as e:
            self.fails += 1
            wait = min(2 ** self.fails, 60)
            self.until = time.monotonic() + wait
            self.msg.configure(text=f"{e} Next attempt possible in {wait} s.", text_color=BAD)
            return False
        except core.EncVaultError as e:
            self.msg.configure(text=str(e), text_color=BAD)
            return False
        self.msg.configure(text="")
        self.after(10, lambda: self.on_ok(priv))
        return True


class CreateAdminPanel(ctk.CTkFrame):
    """Choose the one admin passkey or pattern. result() -> (secret, mode), or raises EncVaultError with the reason."""

    def __init__(self, master, words: list[str]):
        super().__init__(master, fg_color="transparent")
        self.words = words
        self.mode = tk.StringVar(value="passkey")
        self.p1, self.p2 = tk.StringVar(), tk.StringVar()
        r = ctk.CTkFrame(self, fg_color="transparent")
        r.pack(fill="x", pady=(0, 6))
        for t, v in (("Passkey (text)", "passkey"), ("Connect the dots", "pattern")):
            ctk.CTkRadioButton(r, text=t, value=v, variable=self.mode, command=self._show).pack(side="left", padx=(0, 24))
        self.area = ctk.CTkFrame(self, fg_color="transparent")
        self.area.pack(fill="both", expand=True)
        self._show()

    def _show(self):
        for w in self.area.winfo_children():
            w.destroy()
        self.first = self.final = None
        if self.mode.get() == "pattern":
            self.msg = ctk.CTkLabel(self.area, text=f"Draw a pattern through at least {core.PATTERN_MIN} dots.", anchor="w")
            self.msg.pack(fill="x")
            self.pad = PatternPad(self.area, self._drawn)
            self.pad.pack(pady=6)
            ctk.CTkLabel(self.area, text="A pattern is quicker, but easier to guess or to watch than a long passkey.",
                         text_color=DIM).pack(anchor="w")
            return
        for lbl, var in (("Passkey", self.p1), ("Confirm", self.p2)):
            r = ctk.CTkFrame(self.area, fg_color="transparent")
            r.pack(fill="x", pady=4)
            ctk.CTkLabel(r, text=lbl, width=80, anchor="w").pack(side="left")
            ctk.CTkEntry(r, textvariable=var, width=390).pack(side="left")
        ctk.CTkButton(self.area, text="Generate 6 random words", width=200, command=self._generate).pack(anchor="w", pady=6)
        self.msg = ctk.CTkLabel(self.area, text=f"At least {core.ADMIN_PW_MIN} characters.", text_color=DIM, wraplength=520, justify="left")
        self.msg.pack(anchor="w")

    def _generate(self):
        if self.words:
            pk, bits = core.generate_passphrase(self.words, 6)
            self.p1.set(pk)
            self.p2.set(pk)
            self.msg.configure(text=f"About {bits:.0f} bits. Write it down now: it is stored only as a hash and cannot be recovered.",
                               text_color=WARN)

    def _drawn(self, seq):
        if len(seq) < core.PATTERN_MIN:
            self.msg.configure(text=f"Too short: connect at least {core.PATTERN_MIN} dots.", text_color=BAD)
            return self.pad.flash(False)
        if self.first is None:
            self.first = seq
            self.msg.configure(text="Draw the same pattern again to confirm.", text_color=TXT)
            return self.pad.flash(True)
        if seq == self.first:
            self.final = seq
            self.pad.enabled = False
            self.pad._redraw(OK)
            self.msg.configure(text="✔ Pattern confirmed.", text_color=OK)
        else:
            self.first = None
            self.msg.configure(text="The patterns differ. Start again.", text_color=BAD)
            self.pad.flash(False)

    def result(self) -> tuple[str, str]:
        if self.mode.get() == "pattern":
            if not self.final:
                raise core.EncVaultError("Draw and confirm a pattern first.")
            return core.pattern_secret(self.final), "pattern"
        if len(self.p1.get()) < core.ADMIN_PW_MIN:
            raise core.EncVaultError(f"The passkey must be at least {core.ADMIN_PW_MIN} characters.")
        if self.p1.get() != self.p2.get():
            raise core.EncVaultError("The passkeys do not match.")
        if core.password_strength(self.p1.get())[1] < 2:
            raise core.EncVaultError("That passkey is easy to guess. Use the random words, or something less predictable.")
        return self.p1.get(), "passkey"


def make_tree(parent, columns: list[tuple[str, int]]) -> ttk.Treeview:
    st = ttk.Style()
    st.theme_use("clam")
    st.configure("Treeview", background="#1c1c1c", fieldbackground="#1c1c1c", foreground="#dddddd", rowheight=max(26, tkfont.nametofont("TkDefaultFont").metrics("linespace") + 8), borderwidth=0)
    st.configure("Treeview.Heading", background="#2b2b2b", foreground="#dddddd", relief="flat")
    st.map("Treeview", background=[("selected", "#1f538d")], foreground=[("selected", "#ffffff")])
    st.map("Treeview.Heading", background=[("active", "#383838")])
    f = ctk.CTkFrame(parent, fg_color="transparent")
    f.grid_columnconfigure(0, weight=1)
    f.grid_rowconfigure(0, weight=1)
    tv = ttk.Treeview(f, columns=[c for c, _ in columns], show="headings", selectmode="browse")
    for name, w in columns:
        tv.heading(name, text=name, anchor="w")
        tv.column(name, width=w, minwidth=50, anchor="w", stretch=True)
    ys, xs = ttk.Scrollbar(f, orient="vertical", command=tv.yview), ttk.Scrollbar(f, orient="horizontal", command=tv.xview)
    tv.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
    tv.grid(row=0, column=0, sticky="nsew")
    ys.grid(row=0, column=1, sticky="ns")
    xs.grid(row=1, column=0, sticky="ew")
    tv.holder = f                                   # type: ignore[attr-defined]
    return tv
