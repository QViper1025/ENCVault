"""The Passwords tab: saved passwords, generated passwords and the generator. Locked with the admin passkey / pattern."""
from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

import encvault_core as core
import encvault_passwords as pw
from encvault_ui import BAD, DIM, OK, TXT, WARN, Modal, UnlockPanel, ghost, make_tree, open_location

AUTO_LOCK = 300                                         # seconds without use
SAVED, GENERATED = "Saved", "Generated"
HIDDEN = "••••••••••"
KINDS = {"Password": (("16", "20", "24", "32", "48", "64"), "24", "characters"),
         "Passphrase": (("4", "5", "6", "7", "8", "10"), "6", "words"),
         "256-bit key": (("64",), "64", "characters")}
STRENGTH = ["", BAD, WARN, OK, OK]


class EntryDialog(Modal):
    """Add or change one password. save(site, username, password, notes) -> error text or None."""

    def __init__(self, tab: "PasswordsTab", entry: dict | None, save, password: str = ""):
        super().__init__(tab.app, "Change password entry" if entry else "Add password")
        self.tab, self.save = tab, save
        e = entry or {"site": "", "username": "", "password": password, "notes": ""}
        self.site, self.user, self.pw = (tk.StringVar(value=e[k]) for k in ("site", "username", "password"))
        for i, (lbl, var) in enumerate((("Website or service", self.site), ("Username or email", self.user), ("Password", self.pw))):
            ctk.CTkLabel(self.body, text=lbl).grid(row=i, column=0, sticky="w", pady=4, padx=(0, 12))
            w = ctk.CTkEntry(self.body, textvariable=var, width=340)
            w.grid(row=i, column=1, sticky="ew", pady=4)
            w.bind("<Return>", lambda _e: self._ok())
            if i == 0:
                self.first = w
        self.entry = w
        w.configure(show="•")
        b = ctk.CTkFrame(self.body, fg_color="transparent")
        b.grid(row=2, column=2, sticky="w", padx=(6, 0))
        self.show_btn = ghost(b, "Show", self._toggle, 60)
        self.show_btn.pack(side="left")
        ctk.CTkButton(b, text="Generate", width=80, command=self._generate).pack(side="left", padx=(6, 0))
        self.hint = ctk.CTkLabel(self.body, text="", text_color=DIM, anchor="w")
        self.hint.grid(row=3, column=1, columnspan=2, sticky="w")
        ctk.CTkLabel(self.body, text="Notes").grid(row=4, column=0, sticky="nw", pady=4)
        self.notes = ctk.CTkTextbox(self.body, width=340, height=90, wrap="word")
        self.notes.grid(row=4, column=1, columnspan=2, sticky="ew", pady=4)
        self.notes.insert("1.0", e["notes"])
        if entry:
            ctk.CTkLabel(self.body, text=f"Added {core.local_date(e.get('created', ''))}, last changed {core.local_date(e['changed'])}", text_color=DIM
                         ).grid(row=5, column=1, columnspan=2, sticky="w")
        bf = ctk.CTkFrame(self.body, fg_color="transparent")
        bf.grid(row=7, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ghost(bf, "Cancel", self._cancel, 80).pack(side="left", padx=4)
        ctk.CTkButton(bf, text="Save", width=90, command=self._ok).pack(side="left", padx=4)
        self._job = None
        self.pw.trace_add("write", lambda *_: self._later())
        self._strength()
        self._finish(6)

    def _toggle(self):
        hidden = self.entry.cget("show") == "•"
        self.entry.configure(show="" if hidden else "•")
        self.show_btn.configure(text="Hide" if hidden else "Show")

    def _generate(self):
        kind, value, _info = self.tab.new_value()
        if value:
            self.pw.set(value)
            if self.entry.cget("show") == "•":
                self._toggle()

    def _later(self):
        if self._job:
            self.after_cancel(self._job)
        self._job = self.after(250, self._strength)

    def _strength(self):
        self._job = None
        if not self.pw.get():
            return self.hint.configure(text="")
        label, score, _note = core.password_strength(self.pw.get())
        self.hint.configure(text=f"Estimated strength: {label}", text_color=STRENGTH[score] or BAD)

    def _ok(self):
        err = self.save(self.site.get(), self.user.get(), self.pw.get(), self.notes.get("1.0", "end-1c"))
        if err:
            return self._error(err)
        self.result = True
        self.destroy()


class ImportDialog(Modal):
    """Asks for the passkey or pattern that belongs to another password file."""

    def __init__(self, app, path: Path):
        super().__init__(app, "Import saved passwords")
        ctk.CTkLabel(self.body, text=f"{path.name}\n\nEnter the admin passkey or pattern that ENCVault had when this file was saved. If you "
                                     "reinstalled ENCVault, that is the one from before.", wraplength=440, justify="left"
                     ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        self.panel = UnlockPanel(self.body, lambda: path, self._done, "Import")
        self.panel.grid(row=1, column=0, columnspan=3)
        self.first = self.panel.entry
        self._finish(2)

    def _done(self, priv):
        self.result = priv
        self.destroy()


class PasswordsTab:
    def __init__(self, app, tab):
        self.app, self.tab = app, tab
        self.store: pw.PasswordStore | None = None
        self.page = self.panel = None
        self.page_state = ""
        self.last_use = 0.0
        for ev in ("<Any-KeyPress>", "<Any-Button>", "<MouseWheel>"):
            app.bind_all(ev, self._touch, add="+")
        app.after(1000, self._tick)

    # ------------------------------------------------------------------ lock / unlock
    def shown(self):
        """The tab was opened. Nothing is built before that, so a hidden passkey field never catches what is typed elsewhere."""
        if self.store is None and (self.page is None or self.page_state != self._lock_state()):
            self._locked_page()
        elif self.store is None and self.panel is not None and self.panel.entry is not None:
            self.panel.entry.focus_set()

    def _lock_state(self) -> str:
        if not core.admin_pub():
            return "noadmin"
        return pw.state()

    def _new_page(self, state: str) -> ctk.CTkFrame:
        if self.page is not None:
            self.page.destroy()
        self.page, self.panel, self.page_state = ctk.CTkFrame(self.tab, fg_color="transparent"), None, state
        self.page.pack(fill="both", expand=True)
        return self.page

    def _locked_page(self, note: str = ""):
        st = self._lock_state()
        p = ctk.CTkFrame(self._new_page(st), fg_color="transparent")
        p.place(relx=0.5, rely=0.44, anchor="center")

        def text(t, color=TXT, **kw):
            ctk.CTkLabel(p, text=t, text_color=color, wraplength=560, justify="center", **kw).pack(pady=(0, 10))

        text("Passwords", font=ctk.CTkFont(size=20, weight="bold"))
        if st == "noadmin":
            return text("The admin file (encvault.admin) is missing or damaged. Without it, the password manager cannot be opened. "
                        "Put the file back into the ENCVault folder.", WARN)
        if st == "damaged":
            return self._damaged(p, text)
        if st == "other":
            text("These passwords were saved with an earlier admin passkey or pattern. Enter that one first.", WARN)
            self.panel = UnlockPanel(p, pw.store_path, self._opened_old, "Continue")
        else:
            text("Saved and generated passwords are encrypted. Your admin passkey or pattern opens them." if st == "ok" else
                 "Save passwords and generate new ones here. They are encrypted, and your admin passkey or pattern opens them.")
            self.panel = UnlockPanel(p, core.admin_file_path, self._opened, "Open")
        self.panel.pack()
        if self.panel.pad is not None:
            text("A pattern is easier to guess than a long passkey, and it protects everything you save here.", DIM)
        if note:
            text(note, DIM)

    def _damaged(self, p, text):
        text("The file with your saved passwords is damaged and cannot be read. You can start a new list and then import the passwords from "
             "a backup. The damaged file is kept.", BAD)
        ctk.CTkButton(p, text="Start a new list", width=150, command=self._start_new).pack(pady=4)
        ghost(p, "Show the file", lambda: open_location(pw.store_path(), True), 150).pack(pady=4)

    def _start_new(self):
        try:
            pw.set_aside()
        except OSError as e:
            return messagebox.showerror("ENCVault", str(e))
        self._locked_page()

    def _opened(self, priv):
        try:
            self.store = pw.open_store(priv)
        except core.AuthenticationError:                    # the passkey is right, so the contents are not
            return self._damaged_page()
        except core.EncVaultError as e:
            return messagebox.showerror("ENCVault", str(e))
        self._open_page()

    def _damaged_page(self):
        p = ctk.CTkFrame(self._new_page("damaged-inside"), fg_color="transparent")
        p.place(relx=0.5, rely=0.44, anchor="center")
        self._damaged(p, lambda t, c: ctk.CTkLabel(p, text=t, text_color=c, wraplength=560).pack(pady=(0, 10)))

    def _opened_old(self, priv):
        """Second step after an earlier passkey: move the list to the current one."""
        try:
            old = pw.open_store(priv)
        except core.EncVaultError as e:
            return messagebox.showerror("ENCVault", str(e))

        def move(cur):
            try:
                new = pw.PasswordStore(cur)
                new.merge(old)
            except core.EncVaultError as e:
                return messagebox.showerror("ENCVault", str(e))
            self.store = new
            self._open_page()

        p = ctk.CTkFrame(self._new_page("moving"), fg_color="transparent")
        p.place(relx=0.5, rely=0.44, anchor="center")
        ctk.CTkLabel(p, text="Now enter your current admin passkey or pattern. From then on it opens your saved passwords.",
                     wraplength=560).pack(pady=(0, 10))
        self.panel = UnlockPanel(p, core.admin_file_path, move, "Open")
        self.panel.pack()

    def lock(self, note: str = ""):
        if self.store is None:
            return
        self.store = None
        for w in self.app.winfo_children():
            if isinstance(w, (EntryDialog, ImportDialog)):
                w._cancel()
        self.value.set("")
        self._locked_page(note)

    def _touch(self, e):
        if self.store is not None and (str(e.widget).startswith(str(self.tab)) or isinstance(self._top(e.widget), (EntryDialog, ImportDialog))):
            self.last_use = time.monotonic()

    def _top(self, w):
        try:
            return w.winfo_toplevel()
        except (AttributeError, tk.TclError):
            return None

    def _tick(self):
        if self.store is not None and time.monotonic() - self.last_use > AUTO_LOCK:
            self.lock("Locked, because it was not used for 5 minutes.")
        self.app.after(1000, self._tick)

    # ------------------------------------------------------------------ open page
    def _open_page(self):
        p = self._new_page("open")
        self.last_use = time.monotonic()
        p.grid_columnconfigure(0, weight=1)
        p.grid_rowconfigure(2, weight=1)
        bar = ctk.CTkFrame(p, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 4))
        bar.grid_columnconfigure(0, weight=1)
        self.query = tk.StringVar()
        s = ctk.CTkEntry(bar, placeholder_text="Search website or username")
        s.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        s.bind("<KeyRelease>", lambda _e: (self.query.set(s.get()), self.render()))
        self.search = s
        ctk.CTkButton(bar, text="Add password", width=120, command=self._add).grid(row=0, column=1, padx=(0, 6))
        ghost(bar, "Import…", self._import, 80).grid(row=0, column=2, padx=(0, 6))
        ghost(bar, "Lock", self.lock, 70).grid(row=0, column=3)

        row = ctk.CTkFrame(p, fg_color="transparent")
        row.grid(row=1, column=0, sticky="ew", padx=8)
        self.view = ctk.CTkSegmentedButton(row, values=[SAVED, GENERATED], command=lambda _v: self.render())
        self.view.set(SAVED)
        self.view.pack(side="left")
        self.count = ctk.CTkLabel(row, text="", text_color=DIM)
        self.count.pack(side="left", padx=10)
        self.visible = ctk.CTkSwitch(row, text="Show passwords", command=self.render)
        self.visible.pack(side="right")

        self.lists: dict[str, tk.Misc] = {}
        holder = ctk.CTkFrame(p, fg_color="transparent")
        holder.grid(row=2, column=0, sticky="nsew", padx=8, pady=6)
        holder.grid_columnconfigure(0, weight=1)
        holder.grid_rowconfigure(0, weight=1)
        for name, cols in ((SAVED, [("Website or service", 220), ("Username", 200), ("Password", 200), ("Changed", 110)]),
                           (GENERATED, [("Password", 480), ("Kind", 120), ("Generated", 110)])):
            tv = make_tree(holder, cols)
            tv.configure(height=4)
            tv.bind("<Double-1>", lambda _e: self._open_entry())
            tv.bind("<Return>", lambda _e: self._open_entry())
            tv.bind("<<TreeviewSelect>>", lambda _e: self._buttons())
            self.lists[name] = tv

        self.actions = ctk.CTkFrame(p, fg_color="transparent")
        self.actions.grid(row=3, column=0, sticky="ew", padx=8, pady=(0, 6))
        self._build_generator(p)
        self.status = ctk.CTkLabel(p, text="", text_color=DIM, anchor="w")
        self.status.grid(row=5, column=0, sticky="ew", padx=10, pady=(0, 2))
        self.render()

    def _build_generator(self, p):
        g = ctk.CTkFrame(p)
        g.grid(row=4, column=0, sticky="ew", padx=8, pady=(2, 4))
        g.grid_columnconfigure(3, weight=1)
        ctk.CTkLabel(g, text="Generator", font=ctk.CTkFont(weight="bold")).grid(row=0, column=0, sticky="w", padx=(10, 8), pady=(8, 4))
        self.kind = ctk.CTkOptionMenu(g, values=list(KINDS), width=120, command=lambda _k: self._kind_changed())
        self.kind.grid(row=0, column=1, pady=(8, 4))
        self.size = ctk.CTkOptionMenu(g, values=["24"], width=64)
        self.size.grid(row=0, column=2, padx=6, pady=(8, 4))
        self.value = tk.StringVar()
        ctk.CTkEntry(g, textvariable=self.value, state="readonly").grid(row=0, column=3, sticky="ew", pady=(8, 4))
        b = ctk.CTkFrame(g, fg_color="transparent")
        b.grid(row=0, column=4, padx=(6, 10), pady=(8, 4))
        ctk.CTkButton(b, text="Generate", width=84, command=self._generate).pack(side="left")
        ghost(b, "Copy", lambda: self._copy(self.value.get(), "Password"), 60).pack(side="left", padx=6)
        ghost(b, "Save…", lambda: self._add(self.value.get()) if self.value.get() else self._say("Generate a password first.", WARN), 70).pack(side="left")
        self.info = ctk.CTkLabel(g, text="", text_color=DIM, anchor="w")
        self.info.grid(row=1, column=0, columnspan=5, sticky="w", padx=10, pady=(0, 6))
        self._kind_changed()

    def _say(self, text: str, color=DIM):
        self.status.configure(text=text, text_color=color)

    # ---- list
    def render(self):
        name, show = self.view.get(), bool(self.visible.get())
        for n, tv in self.lists.items():
            tv.holder.grid(row=0, column=0, sticky="nsew") if n == name else tv.holder.grid_forget()
        tv, q = self.lists[name], self.query.get().strip().lower()
        chosen = tv.selection()
        tv.delete(*tv.get_children())
        if name == SAVED:
            rows = sorted((e for e in self.store.entries if q in f"{e['site']} {e['username']}".lower()), key=lambda e: (e["site"].lower(), e["username"].lower()))
            for e in rows:
                tv.insert("", "end", iid=e["id"], values=(e["site"], e["username"], e["password"] if show else HIDDEN, core.local_date(e["changed"])))
            total, what = len(self.store.entries), "password"
        else:
            rows = self.store.generated
            for g in rows:
                tv.insert("", "end", iid=g["id"], values=(g["value"] if show else HIDDEN, g["kind"], core.local_date(g["time"])))
            total, what = len(rows), "generated password"
        self.count.configure(text=(f"{len(rows)} of " if q and name == SAVED else "") + f"{total} {what}{'' if total == 1 else 's'}"
                             + (f", the newest {pw.KEEP_GENERATED} are kept" if name == GENERATED else ""))
        keep = [i for i in chosen if tv.exists(i)]
        if keep:
            tv.selection_set(keep)
        self._buttons()

    def _buttons(self):
        for w in self.actions.winfo_children():
            w.destroy()
        saved, on = self.view.get() == SAVED, bool(self._selected())
        todo = [("Copy password", self._copy_selected, 120), ("Copy username", lambda: self._copy_selected("username"), 120), ("View or change", self._open_entry, 120),
                ("Delete…", self._delete, 80)] if saved else [("Copy", self._copy_selected, 80), ("Save…", self._open_entry, 80)]
        for t, cmd, w in todo:
            ghost(self.actions, t, cmd, w, state="normal" if on else "disabled").pack(side="left", padx=(0, 6))
        if not saved:
            ghost(self.actions, "Clear this list…", self._clear_generated, 120, state="normal" if self.store.generated else "disabled").pack(side="right")

    def _selected(self) -> dict | None:
        s = self.lists[self.view.get()].selection()
        if not s or self.store is None:
            return None
        return self.store.get(s[0]) if self.view.get() == SAVED else next((g for g in self.store.generated if g["id"] == s[0]), None)

    def _copy(self, text: str, what: str):
        if not text:
            return
        self.app.copy_temp(text)
        self._say(f"{what} copied. The clipboard is cleared after 30 seconds.", OK)

    def _copy_selected(self, field: str = "password"):
        e = self._selected()
        if not e:
            return
        if "value" in e:
            return self._copy(e["value"], "Password")
        if not e[field]:
            return self._say("This entry has no username.", WARN)
        self._copy(e[field], f"{'Password' if field == 'password' else 'Username'} for {e['site']}")

    # ---- changes
    def _put(self, eid):
        def save(site, user, password, notes):
            try:
                new = self.store.put(site, user, password, notes, eid)
            except core.EncVaultError as e:
                return str(e)
            if self.search.get():                               # (deleting nothing would remove the grey hint)
                self.search.delete(0, "end")
            self.query.set("")
            self.view.set(SAVED)
            self.render()
            self.lists[SAVED].selection_set(new)
            self.lists[SAVED].see(new)
            self._say("Saved.", OK)
            return None
        return save

    def _add(self, password: str = ""):
        EntryDialog(self, None, self._put(None), password).show()

    def _open_entry(self):
        e = self._selected()
        if e:
            EntryDialog(self, None, self._put(None), e["value"]).show() if "value" in e else EntryDialog(self, e, self._put(e["id"])).show()

    def _try(self, fn, done: str) -> bool:
        try:
            fn()
        except core.EncVaultError as e:
            messagebox.showerror("ENCVault", str(e))
            return False
        self.render()
        self._say(done, OK)
        return True

    def _delete(self):
        e = self._selected()
        if e and messagebox.askyesno("Delete password", f"Delete the password for {e['site']}" + (f" ({e['username']})" if e["username"] else "")
                                     + "?\n\nThis cannot be undone.", icon="warning", default="no"):
            self._try(lambda: self.store.remove(e["id"]), "Deleted.")

    def _clear_generated(self):
        if messagebox.askyesno("Clear the list", "Delete all generated passwords from this list?\n\nSaved passwords stay.", default="no"):
            self._try(self.store.clear_generated, "The list is empty.")

    def _import(self):
        f = filedialog.askopenfilename(title="Password file from a backup or an earlier ENCVault", filetypes=[("ENCVault passwords", f"*{pw.EXT}"), ("All files", "*.*")])
        if not f:
            return
        try:
            pw.owner(f)                                             # is it a password file at all?
        except (core.EncVaultError, OSError) as e:
            return messagebox.showerror("ENCVault", str(e))
        priv = ImportDialog(self.app, Path(f)).show()
        if priv is None or self.store is None:
            return
        try:
            added, same = self.store.merge(pw.open_file(f, priv))
        except core.EncVaultError as e:
            return messagebox.showerror("ENCVault", str(e))
        self.render()
        self._say(f"{added} password{'' if added == 1 else 's'} imported" + (f", {same} already there." if same else "."), OK)

    # ---- generator
    def _kind_changed(self):
        sizes, std, unit = KINDS[self.kind.get()]
        self.size.configure(values=list(sizes), state="normal" if len(sizes) > 1 else "disabled")
        self.size.set(std)
        self.info.configure(text={"characters": "Length in characters. Random upper and lower case letters, digits and symbols.",
                                  "words": "Number of random words from a list of 7,776. Easier to type and to remember."}[unit]
                            if self.kind.get() != "256-bit key" else "A random key for other programs, as 64 hexadecimal characters.")

    def new_value(self) -> tuple[str, str, str]:
        """(kind, value, info) with the current generator settings. The value is added to the Generated list."""
        kind, n = self.kind.get(), int(self.size.get())
        if kind == "Passphrase":
            if not self.app.words:
                messagebox.showwarning("ENCVault", "The word list file is missing.")
                return kind, "", ""
            value, bits = core.generate_passphrase(self.app.words, n)
            info = f"{n} random words, {bits:.0f} bits."
        elif kind == "Password":
            value, info = core.generate_password(n), f"{n} random characters."
        else:
            value, fp = core.generate_key_hex()
            info = f"SHA-256 fingerprint of the key: {core.fmt_fingerprint(fp, 8)}"
        try:
            self.store.add_generated(kind, value)
        except core.EncVaultError as e:
            messagebox.showerror("ENCVault", str(e))
            return kind, "", ""
        self.render()
        return kind, value, info

    def _generate(self):
        _kind, value, info = self.new_value()
        if value:
            self.value.set(value)
            self.info.configure(text=info + " Also in the Generated list.")
