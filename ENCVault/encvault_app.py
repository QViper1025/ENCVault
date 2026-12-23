"""ENCVault - file encryption. Main window (CustomTkinter) on top of encvault_core / _dirs / _store."""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

import encvault_core as core
import encvault_dirs as dirs
import encvault_store as store
import encvault_tags as tags
from encvault_ui import BAD, DIM, OK, TXT, WARN, fit_window, ghost, human, load_words, open_location

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

PAD = {"padx": (8, 8), "pady": 5}
DMIN = dirs.DIR_PASSWORD_MIN
RED = {"fg_color": "#7d2a2a", "hover_color": "#a33"}
TABS = ("Dashboard", "Encrypt", "Decrypt", "Library", "Recovery", "Backup", "History", "Generator")
WORDS = {"6 words (recommended)": 6, "8 words (very sensitive)": 8, "4 words (basic)": 4}
STRENGTH = ["", BAD, WARN, OK, OK]


# ============================================================================ dialogs
class _Modal(ctk.CTkToplevel):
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
        self.err = None

    def _finish(self, row: int):
        self.err = ctk.CTkLabel(self.body, text="", text_color=BAD, wraplength=420, justify="left", anchor="w")
        self.err.grid(row=row, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self.update_idletasks()
        m = self.master
        x = m.winfo_rootx() + (m.winfo_width() - self.winfo_width()) // 2
        y = m.winfo_rooty() + (m.winfo_height() - self.winfo_height()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.after(80, self._grab)

    def _grab(self):
        try:
            self.grab_set()
            self.focus_force()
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


class PasswordDialog(_Modal):
    """Password prompt; validator(pw) -> error text or None keeps the dialog open on failure."""

    def __init__(self, master, title, message, validator=None, button="OK", danger=False):
        super().__init__(master, title)
        self.validator = validator
        ctk.CTkLabel(self.body, text=message, wraplength=420, justify="left", anchor="w"
                     ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        self.pw = tk.StringVar()
        self.entry = ctk.CTkEntry(self.body, textvariable=self.pw, show="•", width=300)
        self.entry.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.entry.bind("<Return>", lambda _e: self._ok())
        self.entry.focus_set()
        bf = ctk.CTkFrame(self.body, fg_color="transparent")
        bf.grid(row=3, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ctk.CTkButton(bf, text="Cancel", width=80, fg_color="transparent", border_width=1,
                      command=self._cancel).pack(side="left", padx=4)
        ctk.CTkButton(bf, text=button, width=90, command=self._ok,
                      **({"fg_color": "#a33", "hover_color": "#c44"} if danger else {})).pack(side="left", padx=4)
        self._finish(2)

    def _ok(self):
        pw = self.pw.get()
        if not pw:
            return self._error("Enter the password.")
        if self.validator:
            self.update_idletasks()
            e = self.validator(pw)
            if e:
                self.pw.set("")
                return self._error(e)
        self.result = pw
        self.destroy()


class NewDirDialog(_Modal):
    def __init__(self, master, default_parent: str):
        super().__init__(master, "New hidden vault directory")
        ctk.CTkLabel(self.body, text="Creates a hidden, password-locked directory (e.g. “.work.vault”) in a location "
                                     "you choose. The password is asked every time you create a directory and is "
                                     "required to show, unlock or purge it. It cannot be recovered.",
                     wraplength=440, justify="left", anchor="w").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        self.loc, self.name = tk.StringVar(value=default_parent), tk.StringVar()
        self.pw, self.pw2 = tk.StringVar(), tk.StringVar()
        rows = (("Location", self.loc, False), ("Name", self.name, False),
                (f"Password ({DMIN}+ chars)", self.pw, True), ("Confirm", self.pw2, True))
        for i, (lbl, var, secret) in enumerate(rows, start=1):
            ctk.CTkLabel(self.body, text=lbl).grid(row=i, column=0, sticky="w", pady=4, padx=(0, 10))
            e = ctk.CTkEntry(self.body, textvariable=var, width=300, **({"show": "•"} if secret else {}))
            e.grid(row=i, column=1, sticky="ew", pady=4)
            e.bind("<Return>", lambda _e: self._ok())
        ctk.CTkButton(self.body, text="Browse…", width=70, command=self._browse).grid(row=1, column=2, padx=(6, 0))
        bf = ctk.CTkFrame(self.body, fg_color="transparent")
        bf.grid(row=6, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ctk.CTkButton(bf, text="Cancel", width=80, fg_color="transparent", border_width=1,
                      command=self._cancel).pack(side="left", padx=4)
        ctk.CTkButton(bf, text="Create", width=90, command=self._ok).pack(side="left", padx=4)
        self._finish(5)

    def _browse(self):
        d = filedialog.askdirectory(initialdir=self.loc.get() or str(Path.home()), parent=self)
        if d:
            self.loc.set(os.path.normpath(d))

    def _ok(self):
        if not self.name.get().strip():
            return self._error("Give the directory a name.")
        if not Path(self.loc.get().strip()).is_dir():
            return self._error("Choose an existing location.")
        if len(self.pw.get()) < DMIN:
            return self._error(f"The password must be at least {DMIN} characters.")
        if self.pw.get() != self.pw2.get():
            return self._error("The passwords do not match.")
        self.result = (self.loc.get().strip(), self.name.get().strip(), self.pw.get())
        self.destroy()


class ChoiceDialog(_Modal):
    def __init__(self, master, title, message, options: list[str], button="OK"):
        super().__init__(master, title)
        ctk.CTkLabel(self.body, text=message, wraplength=420, justify="left", anchor="w"
                     ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        self.var = tk.StringVar(value=options[0])
        ctk.CTkOptionMenu(self.body, values=options, variable=self.var, width=300).grid(row=1, column=0, columnspan=2, sticky="w")
        bf = ctk.CTkFrame(self.body, fg_color="transparent")
        bf.grid(row=3, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ctk.CTkButton(bf, text="Cancel", width=80, fg_color="transparent", border_width=1, command=self._cancel).pack(side="left", padx=4)
        ctk.CTkButton(bf, text=button, width=90, command=self._ok).pack(side="left", padx=4)
        self._finish(2)

    def _ok(self):
        self.result = self.var.get()
        self.destroy()


class PurgeDialog(_Modal):
    """Step 1: select the directory. Step 2 (unlocked only after step 1): type its password."""
    PLACEHOLDER = "— select a vault directory —"

    def __init__(self, master, names: list[str], purge_cb):
        super().__init__(master, "Purge hidden directory")
        self.purge_cb = purge_cb
        ctk.CTkLabel(self.body, text="⚠  PERMANENT. The selected directory and every vault and key inside it will be "
                                     "destroyed and cannot be recovered.", text_color=BAD, wraplength=440,
                     justify="left", anchor="w").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        ctk.CTkLabel(self.body, text="1. Directory").grid(row=1, column=0, sticky="w", pady=4, padx=(0, 10))
        self.var = tk.StringVar(value=self.PLACEHOLDER)
        ctk.CTkOptionMenu(self.body, values=[self.PLACEHOLDER] + names, variable=self.var, width=300,
                          command=self._chosen).grid(row=1, column=1, sticky="w", pady=4)
        ctk.CTkLabel(self.body, text="2. Password").grid(row=2, column=0, sticky="w", pady=4, padx=(0, 10))
        self.pw = tk.StringVar()
        self.entry = ctk.CTkEntry(self.body, textvariable=self.pw, show="•", width=300, state="disabled",
                                  placeholder_text=f"{DMIN}+ character directory password")
        self.entry.grid(row=2, column=1, sticky="w", pady=4)
        self.entry.bind("<Return>", lambda _e: self._ok())
        bf = ctk.CTkFrame(self.body, fg_color="transparent")
        bf.grid(row=4, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ctk.CTkButton(bf, text="Cancel", width=80, fg_color="transparent", border_width=1, command=self._cancel).pack(side="left", padx=4)
        self.go = ctk.CTkButton(bf, text="Purge", width=90, fg_color="#a33", hover_color="#c44", state="disabled", command=self._ok)
        self.go.pack(side="left", padx=4)
        self._finish(3)

    def _chosen(self, v):
        on = v != self.PLACEHOLDER
        self.entry.configure(state="normal" if on else "disabled")
        self.go.configure(state="normal" if on else "disabled")
        if on:
            self.entry.focus_set()

    def _ok(self):
        if self.var.get() == self.PLACEHOLDER:
            return self._error("Select a directory first.")
        if len(self.pw.get()) < DMIN:
            return self._error(f"Enter the directory password ({DMIN}+ characters).")
        self.update_idletasks()
        e = self.purge_cb(self.var.get(), self.pw.get())
        if e:
            self.pw.set("")
            return self._error(e)
        self.result = True
        self.destroy()


class RecoveryCodesDialog(_Modal):
    """Shows recovery codes exactly once."""

    def __init__(self, master, items: list[tuple[str, str]]):
        super().__init__(master, "Recovery codes")
        ctk.CTkLabel(self.body, text="Write these codes down or print them. They are shown only now. A code together with its .encrec "
                                     "file opens the vault without the password, so keep both away from the vault. If you lose the "
                                     "password AND the code, the file is lost for good.", text_color=WARN, wraplength=560,
                     justify="left").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        box = ctk.CTkTextbox(self.body, width=600, height=min(320, 70 + 64 * len(items)), wrap="word")
        box.grid(row=1, column=0, columnspan=3)
        box.insert("end", "\n\n".join(f"{n}\n{code}" for n, code in items))
        box.configure(state="disabled")
        ctk.CTkButton(self.body, text="I have written them down", command=self.destroy).grid(row=3, column=0, columnspan=3, sticky="e", pady=(12, 0))
        self._finish(2)


# ============================================================================ application
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("ENCVault")
        fit_window(self, 980, 840, 880, 740)
        self.q: queue.Queue = queue.Queue()
        self.busy = self.closing = False
        self.cancel = threading.Event()
        self.scan_stop = threading.Event()
        self.scanning = self.checking = False
        self.t0 = 0.0
        self.unlocked: set[str] = set()
        self.registry: list[dict] = dirs.load_registry()
        self.health: dict | None = None
        self.scan_res: dict | None = None
        self._menu_map: dict[str, Path] = {}
        self._buttons: list = []
        self._strength_job = None
        self._generated = None                         # (phrase, bits) of the last generated passphrase
        self.words = load_words()

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.pack(fill="x", padx=18, pady=(14, 0))
        ctk.CTkLabel(head, text="ENCVault", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkLabel(head, text=f"   {core.APP_VERSION}", text_color=DIM).pack(side="left", pady=(8, 0))
        self.tabs = ctk.CTkTabview(self, command=self._tab_changed)
        self.tabs.pack(fill="both", expand=True, padx=14, pady=10)
        for t in TABS:
            self.tabs.add(t)
        self._build_dashboard(self.tabs.tab("Dashboard"))
        self._build_encrypt(self.tabs.tab("Encrypt"))
        self._build_decrypt(self.tabs.tab("Decrypt"))
        self._build_library(self.tabs.tab("Library"))
        self._build_recovery(self.tabs.tab("Recovery"))
        self._build_backup(self.tabs.tab("Backup"))
        self._build_history(self.tabs.tab("History"))
        self._build_generator(self.tabs.tab("Generator"))
        self.refresh_library()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        threading.Thread(target=self._lock_all_startup, daemon=True).start()
        self.after(50, self._poll)
        self.after(300, self.run_checks)
        self.after(600, self._first_run)

    # ------------------------------------------------------------------ lifecycle
    def _lock_all_startup(self):
        for r in list(self.registry):
            if r["id"] not in self.unlocked and dirs.dir_status(r)[0] == "ok":
                dirs.protect_dir(r["path"])

    def _first_run(self):
        if self.registry or core.load_settings()["asked_first_dir"]:
            return
        core.save_settings({"asked_first_dir": True})
        if messagebox.askyesno("Welcome to ENCVault", "Vaults and keys can be stored in hidden, password-locked directories.\n\n"
                                                      "Create your first one now?"):
            self._dir_new()

    def _on_close(self):
        """Never drop a running operation: ask, cancel it cleanly, wait for the worker, then close."""
        if self.busy:
            if not self.closing and messagebox.askyesno(
                    "ENCVault", "An operation is still running.\n\nCancel it and close? Your original files stay as they are."):
                self.closing = True
                self.cancel.set()
            return
        self.scan_stop.set()
        for r in self.registry:
            if r["id"] in self.unlocked and dirs.dir_status(r)[0] == "ok":
                dirs.protect_dir(r["path"])
        self.destroy()

    def _set_busy(self, busy: bool):
        self.busy = busy
        if busy:
            self.cancel.clear()
            self.t0 = time.monotonic()
        for b in self._buttons:
            b.configure(state="disabled" if busy else "normal")
        for b in (self.enc_cancel, self.dec_cancel, self.bk_cancel):
            b.configure(state="normal" if busy else "disabled")

    def _work(self, fn, *args):
        """Workers are NOT daemon threads: Python waits for them, so a commit can never be cut off by closing."""
        self._set_busy(True)
        threading.Thread(target=fn, args=args).start()

    def _eta(self, frac: float) -> str:
        t = time.monotonic() - self.t0
        if frac < 0.1 or t < 3 or frac >= 1:
            return ""
        s = t * (1 - frac) / frac
        return f"  ·  about {s / 60:.0f} min left" if s > 90 else f"  ·  about {s:.0f} s left"

    # ------------------------------------------------------------------ vault-directory state
    def entry_by_name(self, name: str):
        return next((r for r in self.registry if r["name"] == name), None)

    def entry_for_path(self, p) -> dict | None:
        return next((r for r in self.registry if dirs.is_within(p, r["path"])), None)

    def ensure_unlocked(self, entry: dict) -> bool:
        if entry["id"] in self.unlocked:
            return True
        code, why = dirs.dir_status(entry)
        if code == "moved":
            if not self._reconnect(entry, why):
                return False
            entry = self.entry_by_name(entry["name"]) or entry
        elif code not in ("ok", "busy"):
            messagebox.showwarning("ENCVault", f"“{entry['name']}” cannot be opened: {dirs.STATUS_TEXT.get(code, code)}\n\n{why}\n\n"
                                               "The Recovery tab can help to find it.")
            return False
        path = Path(entry["path"])

        def check(pw: str):
            try:
                lock = dirs.verify_dir_password(path, pw)
            except core.EncVaultError as e:
                return str(e)
            return None if lock.dir_id.hex() == entry["id"] else "This folder is a different vault directory."

        if PasswordDialog(self, "Unlock vault directory", f"“{entry['name']}” is locked.\nEnter its password to continue.",
                          validator=check, button="Unlock").show() is None:
            return False
        if not dirs.unprotect_dir(path):              # only shown as unlocked if Windows really released it
            core.log_error("UNLOCK_FAILED", "Windows did not release the delete protection", directory=str(path))
            messagebox.showerror("ENCVault", "The password is right, but Windows did not release the protection of this directory. It stays "
                                             "locked.\n\nCheck that you own the folder, then try again.")
            return False
        self.unlocked.add(entry["id"])
        dirs.note_use(entry)
        self.refresh_library()
        return True

    def lock_entry(self, entry: dict):
        if self.busy:
            return messagebox.showwarning("ENCVault", "Wait for the running operation to finish.")
        dirs.protect_dir(entry["path"])
        self.unlocked.discard(entry["id"])
        self.refresh_library()

    def _reconnect(self, entry: dict, found: str) -> bool:
        if not messagebox.askyesno("Directory was moved", f"“{entry['name']}” is no longer at\n{entry['path']}\n\nThe same directory (same ID) "
                                                          f"was found at\n{found}\n\nUse this location from now on?"):
            return False
        return self._adopt(found) is not None

    def _adopt(self, path) -> dict | None:
        try:
            entry = dirs.register_dir(path)
        except dirs.DuplicateDirError as e:
            if not messagebox.askyesno("Two copies of this directory", f"{e}\n\nChanges in one copy do not appear in the other.\n\n"
                                                                       "Switch to the OTHER copy?", default="no"):
                return None
            entry = dirs.register_dir(path, replace=True)
            self.unlocked.discard(entry["id"])
        except (core.EncVaultError, OSError) as e:
            messagebox.showerror("ENCVault", str(e))
            return None
        if entry["id"] not in self.unlocked:
            dirs.protect_dir(entry["path"])
        self.lib_var.set(entry["name"])
        self.refresh_library()
        return entry

    def _refresh_dir_menus(self):
        names = [r["name"] for r in self.registry] or ["(none yet)"]
        for m in (self.enc_vmenu, self.enc_kmenu):
            m.configure(values=names)
            m.set("Vault directory")

    def _tab_changed(self):
        t = self.tabs.get()
        if t == "History":
            self._hist_render()
        elif t in ("Dashboard", "Recovery"):
            self.run_checks()
        elif t == "Backup":
            self._backup_list()

    def copy_temp(self, text: str):
        """Copy to clipboard and clear it after 30 s (if unchanged)."""
        self.clipboard_clear()
        self.clipboard_append(text)

        def clear():
            try:
                if self.clipboard_get() == text:
                    self.clipboard_clear()
            except tk.TclError:
                pass

        self.after(30_000, clear)

    def _toggle_show(self, entries, btn):
        hidden = entries[0].cget("show") == "•"
        for e in entries:
            e.configure(show="" if hidden else "•")
        btn.configure(text="Hide" if hidden else "Show")

    def _browse_dir(self, var):
        d = filedialog.askdirectory(initialdir=var.get() or str(Path.home()))
        if d:
            var.set(os.path.normpath(d))

    # ------------------------------------------------------------------ DASHBOARD tab
    def _build_dashboard(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(2, 6))
        self.dash_title = ctk.CTkLabel(top, text="Checking…", font=ctk.CTkFont(size=18, weight="bold"))
        self.dash_title.pack(side="left", padx=6)
        ctk.CTkButton(top, text="Run all checks", width=120, command=lambda: self.run_checks(True)).pack(side="right", padx=4)
        ghost(top, "Export report…", self._export_report, 120).pack(side="right", padx=4)
        self.redact = ctk.CTkCheckBox(top, text="without names and paths")
        self.redact.select()
        self.redact.pack(side="right", padx=8)
        self.tiles = ctk.CTkFrame(tab, fg_color="transparent")
        self.tiles.grid(row=1, column=0, sticky="ew")
        self.tile = {}
        for i, (k, label) in enumerate((("vaults", "vaults checked"), ("directories", "directories"), ("unlocked", "unlocked"),
                                        ("missing_keys", "missing keys"), ("no_backup", "without backup"), ("unfinished", "interrupted"))):
            f = ctk.CTkFrame(self.tiles)
            f.grid(row=0, column=i, sticky="ew", padx=4)
            self.tiles.grid_columnconfigure(i, weight=1)
            self.tile[k] = ctk.CTkLabel(f, text="–", font=ctk.CTkFont(size=22, weight="bold"))
            self.tile[k].pack(pady=(8, 0))
            ctk.CTkLabel(f, text=label, text_color=DIM).pack(pady=(0, 8))
        self.dash = ctk.CTkScrollableFrame(tab)
        self.dash.grid(row=2, column=0, sticky="nsew", pady=(10, 0))
        self.dash.grid_columnconfigure(1, weight=1)

    def run_checks(self, full: bool = False):
        if self.checking:
            return
        self.checking = True
        un = set(self.unlocked)

        def work():
            try:
                self.q.put(("health", store.health(un, full)))
            except Exception as e:
                self.q.put(("health_failed", f"{type(e).__name__}: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _on_health_failed(self, msg):
        self.checking = False
        self.dash_title.configure(text="The checks could not be completed", text_color=BAD)
        core.log_error("HEALTH_CHECK_FAILED", msg)

    def _on_health(self, h):
        self.checking = False
        self.health = h
        text, col = {"ok": ("Everything that was checked is in order", OK), "warn": ("Some things need your attention", WARN),
                     "bad": ("There are problems to solve", BAD), "incomplete": ("No problems found, but not everything was checked", TXT)}[h["overall"]]
        self.dash_title.configure(text=text, text_color=col)
        for k, l in self.tile.items():
            n = h["counts"][k]
            l.configure(text=str(n), text_color=(BAD if k in ("missing_keys", "unfinished") else WARN) if n and k in ("missing_keys", "unfinished", "no_backup") else TXT)
        for w in self.dash.winfo_children():
            w.destroy()
        mark = {"ok": ("✔", OK), "warn": ("!", WARN), "bad": ("✘", BAD), "skipped": ("–", DIM)}
        r = 0
        for name, state, detail in h["checks"]:
            m, c = mark[state]
            ctk.CTkLabel(self.dash, text=f"{m}  {name}", text_color=c, anchor="w", width=210).grid(row=r, column=0, sticky="nw", padx=(8, 12), pady=4)
            ctk.CTkLabel(self.dash, text=("Not checked. " if state == "skipped" else "") + detail, anchor="w", justify="left", wraplength=620,
                         text_color=DIM if state == "skipped" else TXT).grid(row=r, column=1, sticky="w", pady=4)
            r += 1
        if h["issues"]:
            ctk.CTkButton(self.dash, text=f"Show {len(h['issues'])} item(s) in Recovery", width=200, command=lambda: self.tabs.set("Recovery")
                          ).grid(row=r, column=1, sticky="w", pady=8)
            r += 1
        if h["errors"]:
            ctk.CTkLabel(self.dash, text="Recent errors", font=ctk.CTkFont(weight="bold")).grid(row=r, column=0, sticky="w", padx=8, pady=(10, 2))
            for e in h["errors"][:6]:
                r += 1
                ctk.CTkLabel(self.dash, text=e["time"].replace("T", " "), text_color=DIM).grid(row=r, column=0, sticky="nw", padx=8)
                ctk.CTkLabel(self.dash, text=e["message"], wraplength=620, justify="left", anchor="w").grid(row=r, column=1, sticky="w")
        self._render_issues()

    def _export_report(self):
        if not self.health:
            return
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="encvault-security-report.txt")
        if p:
            try:
                Path(p).write_text(store.security_report(self.health, bool(self.redact.get())), encoding="utf-8")
            except OSError as e:
                messagebox.showerror("ENCVault", str(core.explain_oserror(e)))

    # ------------------------------------------------------------------ ENCRYPT tab
    def _build_encrypt(self, tab):
        tab.grid_columnconfigure(1, weight=1)
        self.enc_files: list[str] = []
        self.enc_state: dict[str, str] = {}
        ctk.CTkLabel(tab, text="Files").grid(row=0, column=0, sticky="nw", **PAD)
        self.enc_box = ctk.CTkTextbox(tab, height=84, state="disabled", wrap="none")
        self.enc_box.grid(row=0, column=1, sticky="ew", **PAD)
        bf = ctk.CTkFrame(tab, fg_color="transparent")
        bf.grid(row=0, column=2, sticky="nw", **PAD)
        add = ctk.CTkButton(bf, text="Add files…", width=96, command=self._enc_add)
        add.pack(pady=(0, 6))
        clr = ghost(bf, "Clear", self._enc_clear, 96)
        clr.pack()
        ctk.CTkLabel(tab, text="Vault / key name").grid(row=1, column=0, sticky="w", **PAD)
        self.enc_name = tk.StringVar()
        ctk.CTkEntry(tab, textvariable=self.enc_name).grid(row=1, column=1, sticky="ew", **PAD)
        ctk.CTkLabel(tab, text="With several files, each keeps its own name.", text_color=DIM).grid(row=1, column=2, sticky="w", padx=8)
        self.enc_vdir, self.enc_kdir = tk.StringVar(), tk.StringVar()
        menus = []
        for r, (lbl, var) in enumerate((("Save vault in", self.enc_vdir), ("Save key in", self.enc_kdir)), start=2):
            ctk.CTkLabel(tab, text=lbl).grid(row=r, column=0, sticky="w", **PAD)
            ctk.CTkEntry(tab, textvariable=var).grid(row=r, column=1, sticky="ew", **PAD)
            f = ctk.CTkFrame(tab, fg_color="transparent")
            f.grid(row=r, column=2, sticky="w", **PAD)
            ctk.CTkButton(f, text="Browse…", width=70, command=lambda v=var: self._browse_dir(v)).pack(side="left")
            m = ctk.CTkOptionMenu(f, values=["(none yet)"], width=150, command=lambda n, v=var: self._pick_dir_into(n, v))
            m.pack(side="left", padx=(6, 0))
            menus.append(m)
        self.enc_vmenu, self.enc_kmenu = menus
        self._refresh_dir_menus()
        ctk.CTkLabel(tab, text="Keep the key on a different drive than the vault, and make a backup of both.", text_color=DIM
                     ).grid(row=4, column=1, columnspan=2, sticky="w", padx=8)
        self.enc_pw, self.enc_pw2 = tk.StringVar(), tk.StringVar()
        ents = []
        for r, (lbl, var) in enumerate((("Password", self.enc_pw), ("Confirm", self.enc_pw2)), start=5):
            ctk.CTkLabel(tab, text=lbl).grid(row=r, column=0, sticky="w", **PAD)
            e = ctk.CTkEntry(tab, textvariable=var, show="•")
            e.grid(row=r, column=1, sticky="ew", **PAD)
            ents.append(e)
        self.enc_entries = ents
        self.enc_pw.trace_add("write", lambda *_: self._strength_later())
        pf = ctk.CTkFrame(tab, fg_color="transparent")
        pf.grid(row=5, column=2, sticky="w", **PAD)
        ctk.CTkButton(pf, text="Random passphrase", width=140, command=self._enc_passphrase).pack(side="left")
        self.show_btn = ghost(pf, "Show", lambda: self._toggle_show(self.enc_entries, self.show_btn), 60)
        self.show_btn.pack(side="left", padx=(6, 0))
        self.enc_words = ctk.CTkOptionMenu(tab, values=list(WORDS), width=216)
        self.enc_words.grid(row=6, column=2, sticky="w", **PAD)
        self.pw_note = ctk.CTkLabel(tab, text="", text_color=DIM, wraplength=780, justify="left", anchor="w")
        self.pw_note.grid(row=7, column=1, columnspan=2, sticky="w", padx=8)
        self._pw_hint()
        ctk.CTkLabel(tab, text="Key hardening").grid(row=8, column=0, sticky="w", **PAD)
        self.enc_level = ctk.CTkOptionMenu(tab, values=list(core.SECURITY_LEVELS), width=240)
        self.enc_level.grid(row=8, column=1, sticky="w", **PAD)
        self.enc_rec = ctk.CTkCheckBox(tab, text="Also create a recovery key (a second way to open the vault if the password is lost)")
        self.enc_rec.grid(row=9, column=1, columnspan=2, sticky="w", **PAD)
        self.enc_wipe = ctk.CTkCheckBox(tab, text="Overwrite and delete the original after it was verified (not reliable on SSDs)")
        self.enc_wipe.grid(row=10, column=1, columnspan=2, sticky="w", **PAD)
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=11, column=0, columnspan=3, sticky="ew", padx=8, pady=(12, 6))
        row.grid_columnconfigure(0, weight=1)
        self.enc_btn = ctk.CTkButton(row, text="Encrypt", height=38, command=self._enc_start)
        self.enc_btn.grid(row=0, column=0, sticky="ew")
        self.enc_cancel = ghost(row, "Cancel", self.cancel.set, 90, height=38, state="disabled")
        self.enc_cancel.grid(row=0, column=1, padx=(6, 0))
        self._buttons += [self.enc_btn, add, clr]
        self.enc_prog = ctk.CTkProgressBar(tab)
        self.enc_prog.set(0)
        self.enc_prog.grid(row=12, column=0, columnspan=3, sticky="ew", padx=8)
        self.enc_status = ctk.CTkLabel(tab, text="Ready.", anchor="w", justify="left", wraplength=860)
        self.enc_status.grid(row=13, column=0, columnspan=3, sticky="ew", padx=8, pady=6)

    def _pw_hint(self):
        self.pw_note.configure(text="Your password is never stored. If you lose it, the data cannot be recovered. Use a different one for "
                                    "important files and keep it in a password manager.", text_color=DIM)

    def _strength_later(self):
        if self._strength_job:
            self.after_cancel(self._strength_job)
        self._strength_job = self.after(250, self._strength)

    def _strength(self):
        self._strength_job = None
        pw = self.enc_pw.get()
        if not pw:
            return self._pw_hint()
        if self._generated and self._generated[0] == pw:
            return
        label, score, note = core.password_strength(pw)
        short = f"  ·  at least {core.MIN_PASSWORD_LEN} characters are required" if len(pw) < core.MIN_PASSWORD_LEN else ""
        self.pw_note.configure(text=f"Estimated strength: {label}{short}" + (f"  ·  {note}" if note else ""), text_color=STRENGTH[score] or BAD)

    def _pick_dir_into(self, name: str, var: tk.StringVar):
        e = self.entry_by_name(name)
        if e:
            var.set(e["path"])

    def _enc_add(self):
        for f in filedialog.askopenfilenames(title="Select files to encrypt"):
            f = os.path.normpath(f)
            if f not in self.enc_files:
                self.enc_files.append(f)
        self.enc_state.clear()
        self._enc_render()

    def _enc_clear(self):
        self.enc_files.clear()
        self.enc_state.clear()
        self._enc_render()

    def _enc_render(self):
        self.enc_box.configure(state="normal")
        self.enc_box.delete("1.0", "end")
        for f in self.enc_files:
            try:
                sz = human(os.path.getsize(f))
            except OSError:
                sz = "not found"
            st = self.enc_state.get(f)
            self.enc_box.insert("end", (f"[{st}]  " if st else "") + f"{f}   ({sz})\n")
        self.enc_box.configure(state="disabled")
        if len(self.enc_files) == 1 and not self.enc_name.get() and not self.enc_state:
            self.enc_name.set(Path(self.enc_files[0]).stem)

    def _enc_passphrase(self):
        if not self.words:
            return messagebox.showwarning("ENCVault", "The word list file is missing.")
        phrase, bits = core.generate_passphrase(self.words, WORDS[self.enc_words.get()])
        self._generated = (phrase, bits)
        self.enc_pw.set(phrase)
        self.enc_pw2.set(phrase)
        for e in self.enc_entries:
            e.configure(show="")
        self.show_btn.configure(text="Hide")
        self.copy_temp(phrase)
        self.pw_note.configure(text=f"Random passphrase, {bits:.0f} bits. Write it down now, it cannot be recovered. (On the clipboard for 30 s.)",
                               text_color=WARN if bits < 60 else OK)

    def _enc_start(self):
        if self.busy:
            return
        if not self.enc_files:
            return messagebox.showwarning("ENCVault", "Add at least one file first.")
        pw = self.enc_pw.get()
        if pw != self.enc_pw2.get():
            return messagebox.showwarning("ENCVault", "The two passwords do not match.")
        if len(pw) < core.MIN_PASSWORD_LEN:
            return messagebox.showwarning("ENCVault", f"Use at least {core.MIN_PASSWORD_LEN} characters. A random passphrase is a good choice.")
        if not (self._generated and self._generated[0] == pw) and core.password_strength(pw)[1] <= 1 and not messagebox.askyesno(
                "Weak password", "This password is easy to guess. Encrypt with it anyway?", icon="warning", default="no"):
            return
        vdir, kdir = self.enc_vdir.get().strip(), self.enc_kdir.get().strip()
        if not vdir or not kdir:
            return messagebox.showwarning("ENCVault", "Choose where to save the vault and the key.")
        if not (os.path.isabs(vdir) and os.path.isabs(kdir)):
            return messagebox.showwarning("ENCVault", "Enter complete folder paths, or use Browse.")
        rec = None
        if self.enc_rec.get():
            rec = filedialog.askdirectory(title="Where should the recovery key be saved? (best: a different drive)")
            if not rec:
                return
        for d in (vdir, kdir, rec):
            ent = self.entry_for_path(d) if d else None
            if ent and not self.ensure_unlocked(ent):
                return
        if self.enc_wipe.get() and not messagebox.askyesno(
                "Delete originals", "The original files are overwritten and deleted once their vault and key are verified.\n\n"
                                    "Have you written down the password?", icon="warning", default="no"):
            return
        ve, ke = self.entry_for_path(vdir), self.entry_for_path(kdir)
        ctx = {"vault_directory": ve["name"] if ve else None, "key_directory": ke["name"] if ke else None}
        self.enc_state = {f: "Queued" for f in self.enc_files}
        self._enc_render()
        self.enc_prog.set(0)
        self.enc_status.configure(text="Starting…", text_color=TXT)
        self._work(self._enc_worker, list(self.enc_files), self.enc_name.get().strip(), vdir, kdir, rec, pw,
                   core.SECURITY_LEVELS[self.enc_level.get()], bool(self.enc_wipe.get()), ctx)

    def _enc_worker(self, files, name, vdir, kdir, rec, pw, params, wipe, ctx):
        done, failed, n = [], [], len(files)
        for i, f in enumerate(files):
            if self.cancel.is_set():
                self.q.put(("enc_state", f, "Cancelled"))
                continue

            def cb(frac, text, i=i, f=f):
                self.q.put(("progress", "enc", (i + frac) / n, f"{i + 1} of {n}  ·  {Path(f).name}  ·  {text}"))

            try:
                r = core.encrypt_to_vault(f, vdir, kdir, name if (n == 1 and name) else Path(f).stem, pw, params, cb, ctx,
                                          self.cancel.is_set, lambda s, f=f: self.q.put(("enc_state", f, s)), bool(rec), rec)
                note = ""
                core.append_history({"action": "encrypt", "result": "ok", "file": r.original_name, "size": r.size, "vault": str(r.vault_path),
                                     "key": str(r.key_path), "recovery": str(r.recovery_path or ""), "key_id": r.key_id,
                                     "fingerprint": r.fingerprint, "kdf": r.kdf})
                if wipe:
                    try:
                        if store.hash_file(Path(f)) != r.sha256:
                            note = "original kept: it changed while it was being encrypted"
                        else:
                            core.secure_delete(f)
                            note = "original deleted"
                    except OSError as e:
                        note = f"original kept: could not be deleted ({e})"
                done.append((r, note))
            except core.CancelledError:
                self.q.put(("enc_state", f, "Cancelled"))
            except Exception as e:                    # one bad file must not stop the others
                msg = str(e) or type(e).__name__
                failed.append((Path(f).name, msg))
                self.q.put(("enc_state", f, "Failed"))
                core.log_error("ENCRYPT_" + type(e).__name__.upper(), msg, file=f)
                core.append_history({"action": "encrypt", "result": "failed", "file": Path(f).name, "size": 0, "error": type(e).__name__})
                if isinstance(e, core.DiskSpaceError):
                    self.cancel.set()
        self.q.put(("enc_done", done, failed, self.cancel.is_set()))

    def _on_enc_state(self, f, state):
        self.enc_state[f] = state
        self._enc_render()

    def _on_enc_done(self, done, failed, cancelled):
        self._set_busy(False)
        self.enc_prog.set(1 if done and not failed and not cancelled else 0)
        L = []
        if done:
            L.append(f"✔ {len(done)} file(s) encrypted; vault and key were verified before saving.")
            for r, note in done[:4]:
                L.append(f"   {r.original_name}{'  (' + note + ')' if note else ''}\n      vault  {r.vault_path}\n      key     {r.key_path}")
            if len(done) > 4:
                L.append(f"   … and {len(done) - 4} more (see History)")
        for n, m in failed[:4]:
            L.append(f"✘ {n}: {m}\n      The original file is unchanged.")
        if cancelled:
            L.append("Cancelled. The remaining original files are unchanged and no partial files were left behind.")
        self.enc_status.configure(text="\n".join(L), text_color=BAD if failed else WARN if cancelled else OK)
        if done:
            self.enc_pw.set("")
            self.enc_pw2.set("")
            self._generated = None
            for e in self.enc_entries:
                e.configure(show="•")
            self.show_btn.configure(text="Show")
            ok = {r.original_name for r, _n in done}
            self.enc_files = [f for f in self.enc_files if Path(f).name not in ok or self.enc_state.get(f) != "Completed"]
            self.enc_state = {f: s for f, s in self.enc_state.items() if f in self.enc_files}
            self.enc_name.set("")
            self._enc_render()
        self.refresh_library()
        codes = [(f"{r.original_name}   ({r.recovery_path.name})", r.recovery_code) for r, _n in done if r.recovery_code]
        if codes:
            RecoveryCodesDialog(self, codes).show()
        self.run_checks()

    # ------------------------------------------------------------------ DECRYPT tab
    def _build_decrypt(self, tab):
        tab.grid_columnconfigure(1, weight=1)
        self.dec_vault, self.dec_key, self.dec_pw = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.dec_out = tk.StringVar(value=str(Path.home() / "Documents" / "ENCVault Recovered"))
        menus = []
        for r, (lbl, var, pick, choose) in enumerate((("Vault (.encvault)", self.dec_vault, self._dec_pick_vault, self._dec_menu_vault),
                                                      ("Key (.enckey)", self.dec_key, self._dec_pick_key, self._dec_menu_key))):
            ctk.CTkLabel(tab, text=lbl).grid(row=r, column=0, sticky="w", **PAD)
            e = ctk.CTkEntry(tab, textvariable=var)
            e.grid(row=r, column=1, sticky="ew", **PAD)
            if r == 0:
                e.bind("<Return>", lambda _e: self._dec_vault_chosen())
            f = ctk.CTkFrame(tab, fg_color="transparent")
            f.grid(row=r, column=2, **PAD)
            ctk.CTkButton(f, text="Browse…", width=70, command=pick).pack(side="left")
            m = ctk.CTkOptionMenu(f, values=["(none unlocked)"], width=150, command=choose)
            m.pack(side="left", padx=(6, 0))
            menus.append(m)
        self.dec_vmenu, self.dec_kmenu = menus
        self.dec_hint = ctk.CTkLabel(tab, text="Choose a vault. Its key is found by the ID inside the files, not by the name.",
                                     text_color=DIM, anchor="w", justify="left", wraplength=780)
        self.dec_hint.grid(row=2, column=1, columnspan=2, sticky="w", padx=8)
        ctk.CTkLabel(tab, text="Password").grid(row=3, column=0, sticky="w", **PAD)
        e = ctk.CTkEntry(tab, textvariable=self.dec_pw, show="•")
        e.grid(row=3, column=1, sticky="ew", **PAD)
        e.bind("<Return>", lambda _e: self._dec_start())
        self.dec_show = ghost(tab, "Show", lambda: self._toggle_show([e], self.dec_show), 70)
        self.dec_show.grid(row=3, column=2, sticky="w", **PAD)
        ctk.CTkLabel(tab, text="With a recovery key (.encrec), enter the recovery code here instead.", text_color=DIM
                     ).grid(row=4, column=1, columnspan=2, sticky="w", padx=8)
        ctk.CTkLabel(tab, text="Restore into").grid(row=5, column=0, sticky="w", **PAD)
        ctk.CTkEntry(tab, textvariable=self.dec_out).grid(row=5, column=1, sticky="ew", **PAD)
        ctk.CTkButton(tab, text="Browse…", width=70, command=lambda: self._browse_dir(self.dec_out)).grid(row=5, column=2, sticky="w", **PAD)
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=6, column=0, columnspan=3, sticky="ew", padx=8, pady=(14, 6))
        row.grid_columnconfigure(0, weight=1)
        self.dec_btn = ctk.CTkButton(row, text="Decrypt", height=38, command=self._dec_start)
        self.dec_btn.grid(row=0, column=0, sticky="ew")
        self.dec_cancel = ghost(row, "Cancel", self.cancel.set, 90, height=38, state="disabled")
        self.dec_cancel.grid(row=0, column=1, padx=(6, 0))
        self._buttons.append(self.dec_btn)
        self.dec_prog = ctk.CTkProgressBar(tab)
        self.dec_prog.set(0)
        self.dec_prog.grid(row=7, column=0, columnspan=3, sticky="ew", padx=8)
        af = ctk.CTkFrame(tab)
        af.grid(row=8, column=0, columnspan=3, sticky="ew", padx=8, pady=10)
        ctk.CTkLabel(af, text="Verification", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(8, 2))
        self.auth = {}
        for key, label in (("hmac", "Whole vault unchanged (HMAC-SHA-256, checked first)"), ("gcm", "Every block authentic (AES-256-GCM)"),
                           ("hash", "Restored file identical to the original (size and SHA-256)")):
            l = ctk.CTkLabel(af, text=f"●  {label}", text_color=DIM, anchor="w")
            l.pack(anchor="w", padx=14, pady=(1, 8 if key == "hash" else 1))
            self.auth[key] = (l, label)
        self.dec_status = ctk.CTkLabel(tab, text="Ready.", anchor="w", justify="left", wraplength=860)
        self.dec_status.grid(row=9, column=0, columnspan=3, sticky="ew", padx=8)
        self.open_btn = ctk.CTkButton(tab, text="Open folder", width=110)

    def _set_auth(self, hmac_=None, gcm=None, hash_=None):
        for key, val in (("hmac", hmac_), ("gcm", gcm), ("hash", hash_)):
            lab, text = self.auth[key]
            mark, col = ("●", DIM) if val is None else (("✔", OK) if val else ("✘", BAD))
            lab.configure(text=f"{mark}  {text}", text_color=col)

    def _refresh_decrypt_menus(self):
        """Quick-pick menus list only files inside UNLOCKED vault directories (locked ones stay hidden)."""
        self._menu_map = {}
        vl, kl = [], []
        for r in self.registry:
            if r["id"] in self.unlocked:
                data = dirs.list_store(r["path"])
                for out, rows in ((vl, data["vaults"]), (kl, data["keys"] + data["recovery"])):
                    for it in rows:
                        lbl = f"{it['path'].name}  [{r['name']}]"
                        out.append(lbl)
                        self._menu_map[lbl] = it["path"]
        for m, v in ((self.dec_vmenu, vl), (self.dec_kmenu, kl)):
            m.configure(values=v or ["(none unlocked)"])
            m.set("From directory")

    def _dec_pick_vault(self):
        p = filedialog.askopenfilename(title="Select vault", filetypes=[("ENCVault", "*.encvault"), ("All", "*.*")])
        if p:
            self.dec_vault.set(os.path.normpath(p))
            self._dec_vault_chosen()

    def _dec_pick_key(self):
        p = filedialog.askopenfilename(title="Select key", filetypes=[("Key or recovery key", "*.enckey *.encrec"), ("All", "*.*")])
        if p:
            self.dec_key.set(os.path.normpath(p))

    def _dec_menu_vault(self, label):
        if label in self._menu_map:
            self.dec_vault.set(str(self._menu_map[label]))
            self._dec_vault_chosen()

    def _dec_menu_key(self, label):
        if label in self._menu_map:
            self.dec_key.set(str(self._menu_map[label]))

    def _dec_vault_chosen(self):
        p = self.dec_vault.get().strip()
        if not p or not Path(p).is_file():
            return
        ent = self.entry_for_path(p)
        if ent and not self.ensure_unlocked(ent):
            return self.dec_hint.configure(text="That vault is inside a locked directory.", text_color=WARN)
        self.dec_key.set("")
        try:
            kid = core.read_vault_key_id(p)
        except (core.EncVaultError, OSError) as e:
            return self.dec_hint.configure(text=str(e), text_color=BAD)
        where = [Path(p).parent] + [Path(r["path"]) for r in self.registry if r["id"] in self.unlocked]
        where += [q.parent for q in store.known_loose_files()]
        where = [w for w in where if not (self.entry_for_path(w) and self.entry_for_path(w)["id"] not in self.unlocked)]
        hits = dirs.find_matching_keys(kid, where)
        if hits:
            self.dec_key.set(str(hits[0]))
            return self.dec_hint.configure(text=f"Matching key found: {hits[0]}", text_color=OK)
        rec = [x["path"] for x in dirs.list_store(*where)["recovery"] if x["key_id"] == kid.hex()]
        if rec:
            self.dec_key.set(str(rec[0]))
            return self.dec_hint.configure(text=f"Only a recovery key was found: {rec[0]}. Enter its recovery code.", text_color=WARN)
        self.dec_hint.configure(text="No matching key found. Choose it yourself, or scan for it in the Recovery tab.", text_color=WARN)

    def _dec_start(self):
        if self.busy:
            return
        v, k, out, pw = (x.get().strip() if x is not self.dec_pw else x.get() for x in (self.dec_vault, self.dec_key, self.dec_out, self.dec_pw))
        for ok, msg in ((v and Path(v).is_file(), "Select a vault (.encvault) file."), (k and Path(k).is_file(), "Select the matching key file."),
                        (pw, "Enter the password."), (out and os.path.isabs(out), "Choose a folder to restore into.")):
            if not ok:
                return messagebox.showwarning("ENCVault", msg)
        for p in (v, k, out):
            ent = self.entry_for_path(p)
            if ent and not self.ensure_unlocked(ent):
                return
        self.dec_prog.set(0)
        self._set_auth()
        self.dec_status.configure(text="Starting…", text_color=TXT)
        self.open_btn.grid_forget()
        self._work(self._dec_worker, v, k, pw, out)

    def _dec_worker(self, v, k, pw, out):
        try:
            r = core.decrypt_from_vault(v, k, pw, out, lambda f, t: self.q.put(("progress", "dec", f, t or "Working…")), self.cancel.is_set)
            core.append_history({"action": "decrypt", "result": "ok", "file": r.name, "size": r.size, "output": str(r.output_path)})
            self.q.put(("dec_done", r))
        except Exception as e:
            cancelled, stage = isinstance(e, core.CancelledError), getattr(e, "stage", "")
            if not cancelled:
                if not isinstance(e, core.WrongPasswordError):
                    core.log_error("DECRYPT_" + type(e).__name__.upper(), str(e), vault=v)
                core.append_history({"action": "decrypt", "result": "failed", "file": Path(v).name, "size": 0, "error": type(e).__name__})
            self.q.put(("dec_error", stage, "Cancelled. Nothing was restored; the vault is unchanged." if cancelled else (str(e) or type(e).__name__), cancelled))

    def _on_dec_done(self, r):
        self._set_busy(False)
        self.dec_prog.set(1)
        self._set_auth(True, True, True)
        self.dec_pw.set("")
        self.dec_status.configure(text=f"✔ Restored {r.name} ({human(r.size)}) to\n{r.output_path}\nThe vault itself is unchanged."
                                       + (f"\nWarning: {r.tag_note}" if r.tag_note else ""), text_color=WARN if r.tag_note else OK)
        self.open_btn.configure(command=lambda p=Path(r.output_path): open_location(p, True))
        self.open_btn.grid(row=10, column=0, columnspan=3, sticky="w", padx=8, pady=6)

    def _on_dec_error(self, stage, msg, cancelled):
        self._set_busy(False)
        self.dec_prog.set(0)
        self._set_auth(*{"hmac": (False, None, None), "gcm": (True, False, None), "hash": (True, True, False)}.get(stage, (None, None, None)))
        self.dec_status.configure(text=msg if cancelled else f"✘ {msg}", text_color=WARN if cancelled else BAD)

    # ------------------------------------------------------------------ LIBRARY tab (vault directories)
    def _build_library(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(3, weight=1)
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew")
        ctk.CTkLabel(top, text="Vault directory").pack(side="left", padx=(4, 8))
        self.lib_var = tk.StringVar()
        self.lib_menu = ctk.CTkOptionMenu(top, values=["(none)"], variable=self.lib_var, width=200, command=lambda _v: self.refresh_library())
        self.lib_menu.pack(side="left")
        self.lib_state = ctk.CTkLabel(top, text="", width=120)
        self.lib_state.pack(side="left", padx=8)
        self.lock_btn = ctk.CTkButton(top, text="Unlock…", width=90, command=self._dir_toggle)
        self.lock_btn.pack(side="left", padx=3)
        ghost(top, "Show in Explorer", self._dir_show, 120).pack(side="left", padx=3)
        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.grid(row=1, column=0, sticky="ew", pady=6)
        ctk.CTkButton(bar, text="New directory…", width=120, command=self._dir_new).pack(side="left", padx=3)
        ghost(bar, "Add existing…", self._dir_add, 110).pack(side="left", padx=3)
        imp = ghost(bar, "Import files…", self._lib_import, 100)
        imp.pack(side="left", padx=3)
        self._buttons.append(imp)
        ghost(bar, "Remove from list", self._dir_forget, 120).pack(side="left", padx=3)
        self.lib_note = ctk.CTkLabel(tab, text="", text_color=DIM, anchor="w", justify="left", wraplength=880)
        self.lib_note.grid(row=2, column=0, sticky="ew", padx=6)
        self.lib = ctk.CTkScrollableFrame(tab)
        self.lib.grid(row=3, column=0, sticky="nsew")
        self.lib.grid_columnconfigure(0, weight=1)
        foot = ctk.CTkFrame(tab, fg_color="transparent")
        foot.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        ctk.CTkLabel(foot, text="The lock guards against accidents. What keeps your files secret is their encryption.", text_color=DIM,
                     font=ctk.CTkFont(size=11)).pack(side="left", padx=4)
        ctk.CTkButton(foot, text="Purge hidden directory…", width=130, height=22, font=ctk.CTkFont(size=11), fg_color="transparent",
                      border_width=1, border_color="#7d2a2a", text_color="#d86a6a", hover_color="#3a1d1d", command=self._dir_purge
                      ).pack(side="right", padx=4)

    def _cur(self) -> dict | None:
        return self.entry_by_name(self.lib_var.get())

    def refresh_library(self):
        self.registry = dirs.load_registry()
        names = [r["name"] for r in self.registry]
        self.lib_menu.configure(values=names or ["(none)"])
        if self.lib_var.get() not in names:
            self.lib_var.set(names[0] if names else "(none)")
        for w in self.lib.winfo_children():
            w.destroy()
        cur = self._cur()
        note = ""
        msg = lambda t: ctk.CTkLabel(self.lib, text=t, text_color=DIM, justify="center", wraplength=760).grid(pady=40)
        self.lock_btn.configure(text="Unlock…", state="normal" if cur else "disabled")
        if not cur:
            self.lib_state.configure(text="", text_color=DIM)
            msg("No vault directory yet. “New directory…” creates a hidden, password-locked one.")
        else:
            code, why = dirs.dir_status(cur)
            if code not in ("ok", "busy"):
                self.unlocked.discard(cur["id"])
                self.lib_state.configure(text=dirs.STATUS_TEXT.get(code, code), text_color=BAD if code != "moved" else WARN)
                msg(f"{why}\n\n" + ("Click Unlock to reconnect it." if code == "moved" else "The Recovery tab can help to find or restore it."))
            elif cur["id"] not in self.unlocked:
                self.lib_state.configure(text="Locked", text_color=WARN)
                p = dirs.protection_state(cur["path"])
                note = f"{cur['path']}\n{p.detail}"
                msg("This directory is locked. Unlock it with its password to see the vaults and keys inside.")
            else:
                self.lib_state.configure(text="Unlocked", text_color=OK)
                self.lock_btn.configure(text="Lock")
                note = cur["path"]
                self._lib_rows(Path(cur["path"]))
        self.lib_note.configure(text=note)
        self._refresh_dir_menus()
        self._refresh_decrypt_menus()

    def _lib_rows(self, path: Path):
        data = dirs.list_store(path)
        have = {k["key_id"] for k in data["keys"] + data["recovery"]}
        r = 0
        for title, items in (("Vaults", data["vaults"]), ("Keys", data["keys"]), ("Recovery keys", data["recovery"])):
            if title == "Recovery keys" and not items:
                continue
            ctk.CTkLabel(self.lib, text=f"{title} ({len(items)})", font=ctk.CTkFont(weight="bold")).grid(row=r, column=0, sticky="w", padx=6, pady=(10, 2))
            r += 1
            for it in items:
                p: Path = it["path"]
                bits = [human(it["size"]), datetime.fromtimestamp(it["mtime"]).strftime("%Y-%m-%d %H:%M")]
                if not it["valid"]:
                    bits.append("DAMAGED HEADER")
                elif title == "Vaults":
                    bits.append("key is here too" if it["key_id"] in have else "no key in this directory")
                elif title == "Keys":
                    bits.append(f"fingerprint {core.fmt_fingerprint(it['fingerprint'], 4)}")
                bits.append(f"ID {it['key_id'][:12]}")
                row = ctk.CTkFrame(self.lib)
                row.grid(row=r, column=0, sticky="ew", padx=4, pady=2)
                row.grid_columnconfigure(0, weight=1)
                ctk.CTkLabel(row, text=p.name, anchor="w", font=ctk.CTkFont(weight="bold")).grid(row=0, column=0, sticky="w", padx=10, pady=(4, 0))
                ctk.CTkLabel(row, text="  ·  ".join(bits), anchor="w", text_color=DIM).grid(row=1, column=0, sticky="w", padx=10, pady=(0, 4))
                b = ctk.CTkFrame(row, fg_color="transparent")
                b.grid(row=0, column=1, rowspan=2, padx=6)
                ctk.CTkButton(b, text="Decrypt…", width=80, command=lambda p=p, v=title == "Vaults": self._lib_use(p, v)).pack(side="left", padx=2)
                ghost(b, "Export…", lambda p=p: self._lib_export(p), 70).pack(side="left", padx=2)
                ctk.CTkButton(b, text="Delete", width=64, command=lambda p=p: self._lib_delete(p), **RED).pack(side="left", padx=2)
                r += 1

    def _dir_toggle(self):
        cur = self._cur()
        if cur:
            self.lock_entry(cur) if cur["id"] in self.unlocked else self.ensure_unlocked(cur)

    def _dir_show(self):
        cur = self._cur()
        if cur and self.ensure_unlocked(cur):
            open_location(Path((self.entry_by_name(cur["name"]) or cur)["path"]))

    def _dir_new(self):
        res = NewDirDialog(self, str(core.PROGRAM_DIR)).show()
        if not res:
            return
        parent, name, pw = res
        try:
            path = dirs.create_vault_dir(parent, name, pw)
            entry = dirs.register_dir(path)
            dirs.note_use(entry, created=True)
        except (core.EncVaultError, OSError) as e:
            return messagebox.showerror("ENCVault", str(e))
        self.unlocked.add(entry["id"])
        core.append_history({"action": "create directory", "file": entry["name"], "size": 0, "output": str(path)})
        self.lib_var.set(entry["name"])
        self.refresh_library()
        self.tabs.set("Library")
        messagebox.showinfo("ENCVault", f"Created:\n{path}\n\nIt is open now and locks when you press Lock or close ENCVault. "
                                        "Its password cannot be recovered.")

    def _dir_add(self):
        d = filedialog.askdirectory(title="Select an existing ENCVault directory (for example “.Work.vault”)")
        if d:
            self._adopt(d)

    def _dir_forget(self):
        cur = self._cur()
        if cur and messagebox.askyesno("Remove from list", f"Remove “{cur['name']}” from the list?\n\nNothing is deleted. You can add it again."):
            if dirs.dir_status(cur)[0] == "ok":
                dirs.protect_dir(cur["path"])
            self.unlocked.discard(cur["id"])
            dirs.unregister_dir(cur["id"])
            self.refresh_library()

    def _dir_purge(self):
        if not self.registry:
            return messagebox.showinfo("ENCVault", "There are no vault directories to purge.")
        if self.busy:
            return messagebox.showwarning("ENCVault", "Wait for the running operation to finish.")

        def do_purge(name: str, pw: str):
            ent = self.entry_by_name(name)
            code, why = dirs.dir_status(ent) if ent else ("missing", "")
            if code != "ok":
                return f"{dirs.STATUS_TEXT.get(code, code)}: {why}"
            path = Path(ent["path"])
            try:
                dirs.verify_dir_password(path, pw)
                data, other = dirs.list_store(path), dirs.foreign_files(path)
                if not messagebox.askyesno(
                        "Final confirmation", f"Permanently destroy “{name}”?\n\n{path}\n\n{len(data['vaults'])} vault(s), {len(data['keys'])} key(s)"
                        + (f" and {len(other)} other file(s), for example {other[0].name}," if other else "") + " will be deleted. This cannot be undone.",
                        icon="warning", default="no"):
                    return "Cancelled."
                rep = dirs.purge_vault_dir(path, pw, ent["id"])
            except (core.EncVaultError, OSError) as e:
                return str(e)
            dirs.unregister_dir(ent["id"])
            self.unlocked.discard(ent["id"])
            core.append_history({"action": "purge directory", "file": name, "size": 0, "output": str(path)})
            messagebox.showinfo("ENCVault", f"“{name}” was purged ({rep['deleted']} items removed).")
            return None

        if PurgeDialog(self, [r["name"] for r in self.registry], do_purge).show():
            self.refresh_library()

    def _lib_use(self, p: Path, is_vault: bool):
        (self.dec_vault if is_vault else self.dec_key).set(str(p))
        if is_vault:
            self._dec_vault_chosen()
        self.tabs.set("Decrypt")

    def _copy_job(self, files: list[Path], dest: Path, done_text: str, event: str):
        def work(progress, cancel):
            bad = []
            for i, f in enumerate(files):
                progress(i / len(files), f"Copying and verifying {f.name}")
                target = core.unique_path(dest / f.name)
                store.copy_verified(f, target, cancel, event)
                try:
                    if tags.public_state(target)[0] == "damaged":
                        bad.append(f.name)
                except (core.EncVaultError, OSError, ValueError, KeyError):
                    pass
            return done_text + (f"\n\nWarning: the hidden history tag of these files is damaged or was altered:\n{', '.join(bad[:6])}" if bad else "")
        self._job("copy", work)

    def _lib_export(self, p: Path):
        d = filedialog.askdirectory(title=f"Export {p.name} to…")
        if d and not self.busy:
            self._copy_job([p], Path(d), f"{p.name} was exported and verified.", "exported")

    def _lib_delete(self, p: Path):
        if self.busy:
            return messagebox.showwarning("ENCVault", "Wait for the running operation to finish.")
        extra = "Without this key its vault can never be opened again, unless you have a copy.\n\n" if p.suffix == ".enckey" else ""
        if messagebox.askyesno("Delete", f"Permanently delete {p.name}?\n\n{extra}This cannot be undone.", icon="warning", default="no"):
            try:
                p.unlink(missing_ok=True)
                core.append_history({"action": "delete file", "file": p.name, "size": 0})
            except OSError as e:
                messagebox.showerror("ENCVault", str(core.explain_oserror(e)))
            self.refresh_library()

    def _lib_import(self):
        cur = self._cur()
        if not cur or not self.ensure_unlocked(cur):
            return
        fs = [Path(f) for f in filedialog.askopenfilenames(title="Import vaults and keys", filetypes=[
            ("ENCVault files", "*.encvault *.enckey *.encrec"), ("All", "*.*")]) if f.lower().endswith(dirs.ENC_EXTS)]
        if fs:
            self._copy_job(fs, Path(cur["path"]), f"{len(fs)} file(s) imported and verified. The originals were not changed.", "imported")

    # ------------------------------------------------------------------ RECOVERY tab
    def _build_recovery(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)
        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(bar, text="Find lost vaults and keys in").grid(row=0, column=0, padx=(4, 8))
        self.scan_root = tk.StringVar(value=str(Path.home()))
        ctk.CTkEntry(bar, textvariable=self.scan_root).grid(row=0, column=1, sticky="ew")
        ghost(bar, "Browse…", lambda: self._browse_dir(self.scan_root), 70).grid(row=0, column=2, padx=(6, 2))
        self.scan_btn = ctk.CTkButton(bar, text="Scan folder", width=96, command=lambda: self._scan_start(False))
        self.scan_btn.grid(row=0, column=3, padx=2)
        self.scan_all_btn = ghost(bar, "Scan all drives", lambda: self._scan_start(True), 110)
        self.scan_all_btn.grid(row=0, column=4, padx=2)
        self.scan_stop_btn = ctk.CTkButton(bar, text="Stop", width=60, state="disabled", command=self.scan_stop.set, **RED)
        self.scan_stop_btn.grid(row=0, column=5, padx=2)
        self.scan_status = ctk.CTkLabel(tab, text="Only file headers are read. Locked directories are not searched; unlock them first to include them.",
                                        anchor="w", text_color=DIM, wraplength=880, justify="left")
        self.scan_status.grid(row=1, column=0, sticky="ew", padx=6, pady=6)
        sc = ctk.CTkScrollableFrame(tab)
        sc.grid(row=2, column=0, sticky="nsew")
        sc.grid_columnconfigure(0, weight=1)
        self.issue_list = ctk.CTkFrame(sc, fg_color="transparent")
        self.issue_list.grid(row=0, column=0, sticky="ew")
        self.scan_list = ctk.CTkFrame(sc, fg_color="transparent")
        self.scan_list.grid(row=1, column=0, sticky="ew")
        for f in (self.issue_list, self.scan_list):
            f.grid_columnconfigure(0, weight=1)

    def _row(self, parent, title, sub, buttons, color=None):
        row = ctk.CTkFrame(parent)
        row.grid(sticky="ew", padx=4, pady=3)
        row.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(row, text=title, anchor="w", font=ctk.CTkFont(weight="bold"), text_color=color or TXT).grid(row=0, column=0, sticky="w", padx=10, pady=(4, 0))
        ctk.CTkLabel(row, text=sub, anchor="w", text_color=DIM, wraplength=600, justify="left").grid(row=1, column=0, sticky="w", padx=10, pady=(0, 6))
        bf = ctk.CTkFrame(row, fg_color="transparent")
        bf.grid(row=0, column=1, rowspan=2, padx=6)
        for i, (text, cmd) in enumerate(buttons):
            (ctk.CTkButton(bf, text=text, width=110, command=cmd) if i == 0 else ghost(bf, text, cmd, 110)).pack(pady=2)

    def _section(self, parent, text):
        ctk.CTkLabel(parent, text=text, font=ctk.CTkFont(weight="bold")).grid(sticky="w", padx=6, pady=(10, 2))

    def _render_issues(self):
        for w in self.issue_list.winfo_children():
            w.destroy()
        iss = self.health["issues"] if self.health else []
        self._section(self.issue_list, f"Problems found ({len(iss)})" if iss else "No problems found in what could be checked")
        for i in iss:
            sev = WARN if i["kind"] in ("temp", "dir_moved", "dir_offline") else BAD
            self._row(self.issue_list, i["title"], f"{i['where']}\nPossible cause: {i['cause']}\nWhat to do: {i['action']}", self._issue_buttons(i), sev)

    def _issue_buttons(self, i):
        k, w = i["kind"], Path(i["where"]) if i["where"] else None
        show = [("Open location", lambda: open_location(w, True))] if w else []
        if k == "transaction":
            return ([("Complete", lambda: self._txn(i, True))] if i["can_complete"] else []) + [("Remove leftovers…", lambda: self._txn(i, False))] + show
        if k == "temp":
            return show + [("Delete…", lambda: self._delete_temp(w))]
        if k == "dir_moved":
            return [("Reconnect", lambda: (self._reconnect(i["entry"], i["found"]), self.run_checks()))]
        if k.startswith("dir_") or k in ("missing_key", "vault_gone"):
            return [("Scan all drives", lambda: self._scan_start(True))]
        if k == "backup_failed":
            return show + [("Forget this backup", lambda: (store.forget_backup(i["where"]), self.run_checks()))]
        return show

    def _txn(self, i, complete: bool):
        j = i["journal"]
        try:
            if complete:
                messagebox.showinfo("ENCVault", core.complete_transaction(j))
            else:
                names = [j[k] for k in ("vault_tmp", "key_tmp", "recovery_tmp", "tmp") if j.get(k) and Path(j[k]).exists()]
                if not messagebox.askyesno("Remove leftovers", ("These unfinished files will be deleted:\n\n" + "\n".join(names) if names else
                                                                "No unfinished files are left. The entry is removed from the list.")
                                           + "\n\nYour original file is not affected. Continue?", icon="warning", default="no"):
                    return
                core.discard_transaction(j, True)
        except (core.EncVaultError, OSError) as e:
            messagebox.showerror("ENCVault", str(e))
        self.refresh_library()
        self.run_checks()

    def _delete_temp(self, p: Path):
        if messagebox.askyesno("Delete", f"Delete this leftover file?\n\n{p}\n\nOnly do this if you are sure you do not need it.", icon="warning", default="no"):
            try:
                core.secure_delete(p)
            except OSError as e:
                messagebox.showerror("ENCVault", str(e))
            self.run_checks()

    def _scan_start(self, all_drives: bool):
        if self.scanning:
            return
        roots = dirs.list_drives() if all_drives else [self.scan_root.get().strip()]
        if not all_drives and not Path(roots[0]).is_dir():
            return messagebox.showwarning("ENCVault", "Choose an existing folder to scan.")
        open_paths = {core._norm(r["path"]) for r in self.registry if r["id"] in self.unlocked}
        self.scan_stop.clear()
        self._scan_buttons(True)
        for w in self.scan_list.winfo_children():
            w.destroy()
        self.scan_status.configure(text="Scanning…", text_color=TXT)
        threading.Thread(target=self._scan_worker, args=(roots, open_paths), daemon=True).start()

    def _scan_buttons(self, on: bool):
        self.scanning = on
        self.scan_btn.configure(state="disabled" if on else "normal")
        self.scan_all_btn.configure(state="disabled" if on else "normal")
        self.scan_stop_btn.configure(state="normal" if on else "disabled")

    def _scan_worker(self, roots, open_paths):
        try:
            self.q.put(("scan_done", dirs.scan_for_files(roots, self.scan_stop.is_set, lambda d, f, cur: self.q.put(("scan_progress", d, f, cur)),
                                                         lambda p: core._norm(p) in open_paths)))
        except Exception as e:
            self.q.put(("scan_error", str(e)))

    def _on_scan_progress(self, n, found, cur):
        self.scan_status.configure(text=f"Scanning… {n} folders, {found} file(s) found\n{cur}", text_color=TXT)

    def _on_scan_error(self, msg):
        self._scan_buttons(False)
        self.scan_status.configure(text=f"The scan failed: {msg}", text_color=BAD)

    def _on_scan_done(self, res):
        self._scan_buttons(False)
        pairs, ov, ok = dirs.pair_scan(res["vaults"], res["keys"] + res["recovery"])
        extra = [f"{res['skipped_locked']} locked directories not searched"] if res["skipped_locked"] else []
        extra += [f"{res['invalid']} damaged file(s)"] if res["invalid"] else []
        self.scan_status.configure(text=("Stopped early. " if res["stopped"] else "Scan finished. ") + f"{res['scanned']} folders, {len(res['vaults'])} vault(s), "
                                   f"{len(res['keys'])} key(s), {len(res['recovery'])} recovery key(s)." + (f" {'; '.join(extra)}." if extra else ""), text_color=TXT)
        P = self.scan_list
        self._section(P, f"Vaults with their key ({len(pairs)})")
        for v, ks in pairs[:200]:
            k = ks[0]
            self._row(P, v["path"].name, f"Vault: {v['path']}\nKey: {k['path']}" + (f"   (+{len(ks) - 1} more)" if len(ks) > 1 else ""),
                      [("Decrypt…", lambda v=v, k=k: self._scan_use(v, k)), ("Copy to directory…", lambda v=v, k=k: self._scan_copy([v["path"], k["path"]]))], OK)
        for title, rows in ((f"Vaults without a key ({len(ov)})", ov), (f"Keys without a vault ({len(ok)})", ok)):
            self._section(P, title)
            for x in rows[:200]:
                self._row(P, x["path"].name, f"{x['path']}\nID {x['key_id'][:16]}", [("Open location", lambda x=x: open_location(x["path"], True)),
                          ("Copy to directory…", lambda x=x: self._scan_copy([x["path"]]))], WARN)
        known = {r["id"]: r for r in self.registry}
        dup = dirs.duplicate_dirs(res["dirs"], self.registry)
        self._section(P, f"Vault directories ({len(res['dirs'])})")
        for d in res["dirs"]:
            reg = known.get(d["id"])
            here = reg and core._norm(reg["path"]) == core._norm(d["path"])
            sub = str(d["path"]) + ("\nIn use by ENCVault." if here else "\nNot in the list yet." if not reg else f"\nListed at {reg['path']}")
            if d["id"] in dup:
                sub += "\nSeveral copies of this directory exist:\n  " + "\n  ".join(dup[d["id"]])
            self._row(P, d["name"], sub, [] if here else [("Use this one", lambda d=d: (self._adopt(d["path"]), self.run_checks()))],
                      WARN if d["id"] in dup else TXT)

    def _scan_use(self, v, k):
        self.dec_vault.set(str(v["path"]))
        self.dec_key.set(str(k["path"]))
        self.dec_hint.configure(text="This pair has the same ID.", text_color=OK)
        self.tabs.set("Decrypt")

    def _scan_copy(self, files: list[Path]):
        if not self.registry:
            return messagebox.showinfo("ENCVault", "Create a vault directory first (Library tab).")
        pick = ChoiceDialog(self, "Copy into vault directory", "Which vault directory?", [r["name"] for r in self.registry], "Copy").show()
        ent = self.entry_by_name(pick) if pick else None
        if ent and self.ensure_unlocked(ent) and not self.busy:
            self._copy_job(files, Path((self.entry_by_name(pick) or ent)["path"]), f"{len(files)} file(s) copied and verified. The originals were not changed.", "copied")

    # ------------------------------------------------------------------ BACKUP tab
    def _build_backup(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(5, weight=1)
        self.bk: dict[str, tk.StringVar] = {}

        def panel(r, title, text, rows, buttons, checks=()):
            f = ctk.CTkFrame(tab)
            f.grid(row=r, column=0, sticky="ew", padx=4, pady=4)
            f.grid_columnconfigure(1, weight=1)
            ctk.CTkLabel(f, text=title, font=ctk.CTkFont(weight="bold")).grid(row=0, column=0, sticky="w", padx=10, pady=(6, 0))
            ctk.CTkLabel(f, text=text, text_color=DIM, anchor="w").grid(row=0, column=1, columnspan=3, sticky="w", padx=4, pady=(6, 0))
            for i, (key, lbl) in enumerate(rows, start=1):
                self.bk[key] = tk.StringVar()
                ctk.CTkLabel(f, text=lbl).grid(row=i, column=0, sticky="w", padx=10, pady=3)
                secret = key.endswith("pw")
                ctk.CTkEntry(f, textvariable=self.bk[key], show="•" if secret else "").grid(row=i, column=1, sticky="ew", pady=3)
                if not secret:
                    ghost(f, "Browse…", lambda k=key: self._browse_dir(self.bk[k]), 70).grid(row=i, column=2, padx=6)
            b = ctk.CTkFrame(f, fg_color="transparent")
            b.grid(row=len(rows) + 1, column=0, columnspan=3, sticky="w", padx=10, pady=(4, 8))
            for t, cmd in buttons:
                x = ctk.CTkButton(b, text=t, width=130, command=cmd)
                x.pack(side="left", padx=(0, 8))
                self._buttons.append(x)
            out = []
            for t in checks:
                c = ctk.CTkCheckBox(b, text=t)
                c.pack(side="left", padx=8)
                out.append(c)
            return out

        self.bk_set, = panel(0, "Back up", "Copies vaults, keys and directory data, then reads every copy back and compares it.",
                             (("dest", "Backup folder"), ("kdest", "Keys separately in")), (("Create backup", self._backup_start),),
                             ("include settings and history",))
        self.bk_rset, = panel(1, "Check or restore", "Restoring never overwrites anything. Use it on another computer to move there.",
                              (("src", "Backup"), ("ksrc", "Key backup, if separate"), ("rdest", "Restore into"), ("pw", "Password for a trial decryption")),
                              (("Check backup", self._verify_start), ("Restore", self._restore_start)), ("restore settings and history",))
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=2, column=0, sticky="ew", padx=4, pady=(6, 0))
        row.grid_columnconfigure(0, weight=1)
        self.bk_prog = ctk.CTkProgressBar(row)
        self.bk_prog.set(0)
        self.bk_prog.grid(row=0, column=0, sticky="ew", padx=(4, 8))
        self.bk_cancel = ghost(row, "Cancel", self.cancel.set, 80, state="disabled")
        self.bk_cancel.grid(row=0, column=1)
        self.bk_status = ctk.CTkLabel(tab, text="Keep one backup on a drive that is normally unplugged. A synced cloud folder is not a backup: "
                                                "deletions and damage are synced too.", text_color=DIM, anchor="w", justify="left", wraplength=880)
        self.bk_status.grid(row=3, column=0, sticky="ew", padx=8, pady=4)
        ctk.CTkLabel(tab, text="Known backups", font=ctk.CTkFont(weight="bold")).grid(row=4, column=0, sticky="w", padx=8)
        self.bk_box = ctk.CTkTextbox(tab, state="disabled", wrap="none", height=80)
        self.bk_box.grid(row=5, column=0, sticky="nsew", padx=4)

    def _backup_list(self):
        self.bk_box.configure(state="normal")
        self.bk_box.delete("1.0", "end")
        rows = store._load_db()[::-1]
        for b in rows:
            there = (Path(b["path"]) / store.BACKUP_MANIFEST).is_file()
            t = b.get("restore_tested", 0)
            self.bk_box.insert("end", f"{core.local_date(b['created_utc'])}   {b['result'] if there else 'not reachable'}, last check {core.local_date(b['checked_utc'])}"
                                      + (f", {t} trial-decrypted" if t else "") + f"   {b['path']}\n")
        if not rows:
            self.bk_box.insert("end", "None yet.")
        self.bk_box.configure(state="disabled")

    def _job(self, kind, fn):
        if self.busy:
            return messagebox.showwarning("ENCVault", "Wait for the running operation to finish.")

        def work():
            try:
                self.q.put(("job_done", kind, fn(lambda f, t: self.q.put(("progress", "bk", f, t)), self.cancel.is_set)))
            except Exception as e:
                if not isinstance(e, core.CancelledError):
                    core.log_error(f"{kind.upper()}_{type(e).__name__.upper()}", str(e))
                self.q.put(("job_error", kind, e))

        self.bk_prog.set(0)
        self.bk_status.configure(text="Starting…", text_color=TXT)
        self._work(work)

    def _backup_start(self):
        dest, kdest = self.bk["dest"].get().strip(), self.bk["kdest"].get().strip() or None
        if not Path(dest or "?").is_dir() or (kdest and not Path(kdest).is_dir()):
            return messagebox.showwarning("ENCVault", "Choose an existing folder for the backup" + (" and for the keys." if kdest else "."))
        use = [r for r in self.registry if r["id"] in self.unlocked]
        locked = [r["name"] for r in self.registry if r["id"] not in self.unlocked]
        if locked and not messagebox.askyesno("Locked directories", "These directories are locked and will NOT be in the backup:\n\n" + "\n".join(locked)
                                              + "\n\nContinue without them? (Unlock them in the Library tab to include them.)", default="no"):
            return
        loose, sets = store.known_loose_files(), bool(self.bk_set.get())
        loose = [p for p in loose if not self.entry_for_path(p)]
        self._job("backup", lambda p, c: store.create_backup(use, loose, dest, kdest, sets, p, c))

    def _verify_start(self):
        src, ks, pw = self.bk["src"].get().strip(), self.bk["ksrc"].get().strip() or None, self.bk["pw"].get() or None
        if not Path(src or "?").is_dir():
            return messagebox.showwarning("ENCVault", "Choose the backup folder.")
        self._job("verify", lambda p, c: store.verify_backup(src, ks, pw, p, c))

    def _restore_start(self):
        src, ks, dst = self.bk["src"].get().strip(), self.bk["ksrc"].get().strip() or None, self.bk["rdest"].get().strip()
        if not Path(src or "?").is_dir() or not Path(dst or "?").is_dir():
            return messagebox.showwarning("ENCVault", "Choose the backup folder and an existing folder to restore into.")
        sets = bool(self.bk_rset.get())
        self._job("restore", lambda p, c: store.restore_backup(src, dst, ks, sets, p, c))

    def _on_job_error(self, kind, e):
        self._set_busy(False)
        self.bk_prog.set(0)
        cancelled = isinstance(e, core.CancelledError)
        msg = "Cancelled. Unfinished copies were removed, the originals are unchanged." if cancelled else (str(e) or type(e).__name__)
        self.bk_status.configure(text=msg, text_color=WARN if cancelled else BAD)
        if kind == "copy" and not cancelled:
            messagebox.showerror("ENCVault", msg)

    def _on_job_done(self, kind, r):
        self._set_busy(False)
        self.bk_prog.set(1)
        self.bk["pw"].set("")
        good = True
        if kind == "copy":
            t = r
            messagebox.showinfo("ENCVault", r)
        else:
            nokey = r["vaults_without_key"]
            warn = (f"\nWarning: {len(nokey)} vault(s) have no key in this backup, for example {nokey[0]}.") if nokey else ""
            if kind == "backup":
                t = f"Backup complete: {r['files']} files, {human(r['bytes'])}, every copy compared with its original.\n" + "\n".join(map(str, r["folders"])) + warn
            elif kind == "verify":
                good = r["ok"]
                t = (f"Backup is intact: {r['files']} files checked." if good else "BACKUP DAMAGED:\n" + "\n".join(r["problems"][:6])) + warn
                if r["tested"] or r["other_password"]:
                    t += f"\n{r['tested']} vault(s) decrypted as a trial" + (f"; {r['other_password']} use a different password." if r["other_password"] else ".")
            else:
                t = f"Restored and verified {r['files']} files to\n{r['folder']}"
                t += ("\nAdded to the Library: " + ", ".join(r["registered"])) if r["registered"] else ""
                t += "".join(f"\nNot added: {n} ({why})" for n, why in r["not_registered"]) + warn
            good = good and not nokey
        self.bk_status.configure(text=t, text_color=OK if good else WARN if kind != "verify" or r["ok"] else BAD)
        self._backup_list()
        self.refresh_library()
        self.run_checks()

    # ------------------------------------------------------------------ HISTORY tab
    def _build_history(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        ghost(bar, "Export…", self._hist_export, 80).pack(side="left", padx=4)
        ghost(bar, "Clear history", self._hist_clear, 100).pack(side="left", padx=4)
        ctk.CTkLabel(bar, text="Keep the last").pack(side="left", padx=(12, 4))
        self.hist_keep = ctk.CTkOptionMenu(bar, values=["200", "1000", "5000"], width=80, command=lambda v: core.save_settings({"history_keep": int(v)}))
        self.hist_keep.set(str(core.load_settings()["history_keep"]))
        self.hist_keep.pack(side="left")
        ctk.CTkLabel(bar, text="No passwords, keys or file contents are recorded.", text_color=DIM).pack(side="right", padx=6)
        self.hist = ctk.CTkTextbox(tab, state="disabled", wrap="none")
        self.hist.grid(row=1, column=0, sticky="nsew")
        self._hist_render()

    def _hist_render(self):
        self.hist.configure(state="normal")
        self.hist.delete("1.0", "end")
        rows = core.read_history()
        for h in rows:
            res = f"  FAILED ({h.get('error', '')})" if h.get("result") == "failed" else ""
            self.hist.insert("end", f"{h.get('time', '').replace('T', ' ')}  {h.get('action', '').upper():<20} {h.get('file', '')}"
                                    + (f"  ({human(h['size'])})" if h.get("size") else "") + res + "\n")
            for k, lbl in (("vault", "vault"), ("key", "key"), ("recovery", "recovery"), ("output", "to")):
                if h.get(k):
                    self.hist.insert("end", f"      {lbl:<9}{h[k]}\n")
        if not rows:
            self.hist.insert("end", "Nothing recorded yet.")
        self.hist.configure(state="disabled")

    def _hist_export(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", initialfile="encvault-history.json")
        if p:
            try:
                messagebox.showinfo("ENCVault", f"{core.export_history(p)} entries exported. The file is not encrypted.")
            except OSError as e:
                messagebox.showerror("ENCVault", str(core.explain_oserror(e)))

    def _hist_clear(self):
        if messagebox.askyesno("Clear history", "Clear the history?\n\nENCVault uses it to remember vaults saved outside vault directories. After "
                                                "clearing, those are no longer watched on the Dashboard, backed up automatically, or removed by the "
                                                "uninstaller without a deep scan. ENCVault also forgets which vault a restored file came from.", default="no"):
            core.clear_history()
            self._hist_render()

    # ------------------------------------------------------------------ GENERATOR tab
    def _build_generator(self, tab):
        tab.grid_columnconfigure(1, weight=1)

        def row(r, label, controls_builder, gen_cmd):
            ctk.CTkLabel(tab, text=label).grid(row=r, column=0, sticky="w", **PAD)
            var = tk.StringVar()
            ctk.CTkEntry(tab, textvariable=var, state="readonly").grid(row=r, column=1, sticky="ew", **PAD)
            f = ctk.CTkFrame(tab, fg_color="transparent")
            f.grid(row=r, column=2, **PAD)
            controls_builder(f)
            ctk.CTkButton(f, text="Generate", width=80, command=lambda: gen_cmd(var)).pack(side="left", padx=2)
            ctk.CTkButton(f, text="Copy", width=56, fg_color="transparent", border_width=1,
                          command=lambda: var.get() and self.copy_temp(var.get())).pack(side="left", padx=2)

        def pp_controls(f):
            self.gen_words = ctk.CTkOptionMenu(f, values=[str(i) for i in range(4, 11)], width=60)
            self.gen_words.set("6")
            self.gen_words.pack(side="left", padx=2)
            ctk.CTkLabel(f, text="words").pack(side="left", padx=(0, 6))

        def pw_controls(f):
            self.gen_len = ctk.CTkOptionMenu(f, values=[str(i) for i in (16, 20, 24, 32, 48, 64)], width=60)
            self.gen_len.set("24")
            self.gen_len.pack(side="left", padx=2)
            ctk.CTkLabel(f, text="chars").pack(side="left", padx=(0, 6))

        def gen_pp(var):
            if self.words:
                ph, bits = core.generate_passphrase(self.words, int(self.gen_words.get()))
                var.set(ph)
                self.gen_info.configure(text=f"Passphrase: {self.gen_words.get()} words from a 7,776-word list ≈ {bits:.1f} bits of entropy.")

        def gen_pw(var):
            var.set(core.generate_password(int(self.gen_len.get())))
            self.gen_info.configure(text="Random password from the OS CSPRNG (lower/upper/digits/symbols).")

        def gen_key(var):
            k, fp = core.generate_key_hex()
            var.set(k)
            self.gen_info.configure(text=f"Independent random 256-bit key (hex). SHA-256 fingerprint: {core.fmt_fingerprint(fp, 8)}")

        row(0, "Passphrase", pp_controls, gen_pp)
        row(1, "Password", pw_controls, gen_pw)
        row(2, "256-bit key", lambda f: None, gen_key)
        self.gen_info = ctk.CTkLabel(tab, text="Everything is generated locally from the operating system's CSPRNG. "
                                               "Copied values are cleared from the clipboard after 30 s.",
                                     text_color=DIM, anchor="w", wraplength=800, justify="left")
        self.gen_info.grid(row=3, column=0, columnspan=3, sticky="w", padx=8, pady=(2, 8))

    # ------------------------------------------------------------------ worker -> GUI events
    def _poll(self):
        try:
            for _ in range(500):
                kind, *a = self.q.get_nowait()
                getattr(self, "_on_" + kind)(*a)
        except queue.Empty:
            pass
        if self.closing and not self.busy:            # only after results (and one-time recovery codes) were shown
            return self._on_close()
        self.after(50, self._poll)

    def _on_progress(self, which, frac, text):
        bar, lab = {"enc": (self.enc_prog, self.enc_status), "dec": (self.dec_prog, self.dec_status), "bk": (self.bk_prog, self.bk_status)}[which]
        bar.set(max(0.0, min(1.0, frac)))
        lab.configure(text=("Cancelling…  " if self.cancel.is_set() else "") + f"{text}  ·  {frac * 100:.0f}%{self._eta(frac)}", text_color=TXT)


def main() -> int:
    lock = core.InstanceLock()
    if not lock.acquire():
        r = tk.Tk()
        r.withdraw()
        messagebox.showinfo("ENCVault", "ENCVault is already open.")
        r.destroy()
        return 0
    core.remember_location()
    try:
        App().mainloop()
    finally:
        lock.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
