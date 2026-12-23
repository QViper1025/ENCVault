"""Admin ENCVault Tool - READ-ONLY viewer for the hidden tags, their history and the sealed activity log.
Damaged, altered, forged, replaced or removed tags raise an alert.
It never modifies, moves or deletes any vault, key or directory."""
from __future__ import annotations

import csv
import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

import encvault_core as core
import encvault_tags as tags
from encvault_ui import BAD, DIM, OK, WARN, CreateAdminPanel, UnlockPanel, fit_window, ghost, human, load_words, make_tree

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

KIND = {"vault": "Vault", "key": "Key", "recovery": "Recovery key", "directory": "Directory"}
TAG_COLS = [("Result", 330), ("File", 170), ("Kind", 80), ("Created (UTC)", 150), ("Original file", 160), ("Type", 110), ("Size", 70)]
LEVELS = {"alert": 0, "warn": 1, "info": 2, "ok": 3}
MARK = {"alert": "ALERT  ", "warn": "!  ", "info": "i  ", "ok": "✔  "}
LOG_COLS = [("Logged (UTC)", 150), ("Event", 130), ("Result", 80), ("File / name", 220), ("Details", 330)]


class Admin(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Admin ENCVault Tool (read-only)")
        fit_window(self, 1140, 720, 960, 620)
        self.q: queue.Queue = queue.Queue()
        self.priv = self.sign = None
        self.index: dict | None = None
        self.gen = 0                                  # results of scans started before locking are dropped
        self.stop = threading.Event()
        self.key_path = tk.StringVar(value=str(core.admin_file_path()))
        self.rows: list[dict] = []
        self.seen: set[str] = set()
        self.log_rows: list[dict] = []
        self.protocol("WM_DELETE_WINDOW", lambda: (self.stop.set(), self.destroy()))
        self.after(60, self._poll)
        self._lock_page()

    def _clear(self):
        for w in self.winfo_children():
            w.destroy()

    # ------------------------------------------------------------------ unlock
    def _lock_page(self):
        self._clear()
        f = ctk.CTkFrame(self)
        f.pack(expand=True)
        ctk.CTkLabel(f, text="Admin ENCVault Tool", font=ctk.CTkFont(size=24, weight="bold")).pack(padx=60, pady=(26, 2))
        ctk.CTkLabel(f, text="Reads the hidden tags of ENCVault files and warns if one was tampered with. It never changes a file.",
                     text_color=DIM).pack(padx=30)
        r = ctk.CTkFrame(f, fg_color="transparent")
        r.pack(fill="x", padx=30, pady=(18, 10))
        r.grid_columnconfigure(0, weight=1)
        ctk.CTkEntry(r, textvariable=self.key_path, width=400).grid(row=0, column=0, sticky="ew")
        ghost(r, "Admin file…", self._pick_key, 100).grid(row=0, column=1, padx=(6, 0))
        self.panel = UnlockPanel(f, lambda: Path(self.key_path.get().strip()), self._unlocked)
        self.panel.pack(padx=30, pady=(0, 10))
        if not core.admin_file_path().exists():
            ctk.CTkButton(f, text="Create an admin passkey…", command=self._create_page).pack(pady=(0, 24))

    def _pick_key(self):
        p = filedialog.askopenfilename(title="Select encvault.admin (or admin.key of ENCVault 2.x)",
                                       filetypes=[("Admin files", "*.admin *.key *.old"), ("All", "*.*")])
        if p:
            self.key_path.set(os.path.normpath(p))
            self.panel.refresh()

    def _create_page(self):
        self._clear()
        f = ctk.CTkFrame(self)
        f.pack(expand=True)
        ctk.CTkLabel(f, text="Create the admin passkey", font=ctk.CTkFont(size=20, weight="bold")).pack(padx=30, pady=(22, 8))
        panel = CreateAdminPanel(f, load_words())
        panel.pack(padx=30)
        err = ctk.CTkLabel(f, text="", text_color=BAD, wraplength=480)
        err.pack(pady=6)

        def go():
            try:
                doc = core.create_admin_file(*panel.result())
                if core.admin_file_path().exists():
                    raise core.EncVaultError("An admin file already exists - it is not replaced.")
                core.write_admin_file(core.admin_file_path(), doc)
            except (core.EncVaultError, OSError) as e:
                return err.configure(text=str(e))
            self.key_path.set(str(core.admin_file_path()))
            self._lock_page()

        r = ctk.CTkFrame(f, fg_color="transparent")
        r.pack(pady=(0, 20))
        ghost(r, "Back", self._lock_page).pack(side="left", padx=4)
        ctk.CTkButton(r, text="Create", command=go).pack(side="left", padx=4)

    def _unlocked(self, priv):
        self.priv = priv
        self.sign = tags.signer_pub(self.key_path.get().strip())
        self._main_page()

    # ------------------------------------------------------------------ main
    def _main_page(self):
        self._clear()
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(12, 0))
        ctk.CTkLabel(top, text="Admin ENCVault Tool", font=ctk.CTkFont(size=20, weight="bold")).pack(side="left")
        ctk.CTkLabel(top, text=f"   read-only  ·  this ENCVault has the ID {tags.short_id(self.sign)}", text_color=DIM).pack(side="left", pady=(5, 0))
        ghost(top, "Lock", self._relock, 70).pack(side="right")
        self.tabs = ctk.CTkTabview(self)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=8)
        self._tags_tab(self.tabs.add("File tags"))
        self._log_tab(self.tabs.add("Activity log"))
        self._load_log()

    def _relock(self):
        self.stop.set()
        self.gen += 1
        self.priv = self.sign = self.index = None
        self.rows, self.seen, self.log_rows = [], set(), []
        self._lock_page()

    def _split(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=3)
        tab.grid_rowconfigure(2, weight=2)
        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        return bar

    def _detail(self, tab):
        box = ctk.CTkTextbox(tab, height=150, wrap="word", state="disabled", font=ctk.CTkFont(family="Consolas", size=12))
        box.grid(row=2, column=0, sticky="nsew", pady=(8, 0))
        return box

    def _tags_tab(self, tab):
        bar = self._split(tab)
        ctk.CTkButton(bar, text="Add files…", width=100, command=self._add_files).pack(side="left", padx=3)
        ctk.CTkButton(bar, text="Scan folder…", width=110, command=self._scan_folder).pack(side="left", padx=3)
        ghost(bar, "Clear", self._clear_rows, 70).pack(side="left", padx=3)
        ghost(bar, "Export CSV…", lambda: self._export(self.rows, "tags"), 110).pack(side="right", padx=3)
        self.scan_lbl = ctk.CTkLabel(bar, text="", text_color=DIM)
        self.scan_lbl.pack(side="left", padx=10)
        self.tv = make_tree(tab, TAG_COLS)
        self.tv.tag_configure("alert", background="#5a1d1d", foreground="#ffd7d5")
        self.tv.tag_configure("warn", foreground=WARN)
        self.tv.tag_configure("info", foreground="#79c0ff")
        self.tv.holder.grid(row=1, column=0, sticky="nsew")
        self.detail = self._detail(tab)
        self.tv.bind("<<TreeviewSelect>>", lambda _e: self._show_detail(self.tv, self.rows, self.detail))

    def _add_files(self):
        for f in filedialog.askopenfilenames(title="Select ENCVault files",
                                             filetypes=[("ENCVault files", "*.encvault *.enckey *.encrec .vaultlock"), ("All", "*.*")]):
            self._add_row(tags.inspect_file(f, self.priv, self.sign, self.index))
        self._render_tags()
        self._alert()

    def _scan_folder(self):
        d = filedialog.askdirectory(title="Scan a folder for ENCVault files")
        if d:
            self.stop.clear()
            self.scan_lbl.configure(text="Scanning…")
            threading.Thread(target=self._scan_worker, args=(d, self.priv, self.sign, self.index, self.gen), daemon=True).start()

    def _scan_worker(self, root, priv, sign, index, gen):
        n = 0
        for dp, dn, fn in os.walk(root, followlinks=False):
            dn[:] = [x for x in dn if not core.is_reparse(Path(dp) / x)]
            for f in fn:
                if self.stop.is_set():
                    return
                if tags.is_tagged_name(f):
                    try:
                        self.q.put((gen, "file", tags.inspect_file(Path(dp) / f, priv, sign, index)))
                        n += 1
                    except Exception as e:             # one strange file must never end the scan
                        self.q.put((gen, "file", {"path": str(Path(dp) / f), "kind": None, "key_id": "", "level": "alert", "tag": None, "history": [],
                                                  "creator": "", "status": f"FILE DAMAGED: {type(e).__name__}", "alerts": [f"FILE DAMAGED: {e}"]}))
        self.q.put((gen, "scan_done", n))

    def _add_row(self, r: dict):
        if r["path"] not in self.seen:
            self.seen.add(r["path"])
            self.rows.append(r)

    def _clear_rows(self):
        self.rows, self.seen = [], set()
        self._render_tags()

    def _render_tags(self):
        self.rows.sort(key=lambda r: (LEVELS[r["level"]], r["path"].lower()))
        self.tv.delete(*self.tv.get_children())
        for i, r in enumerate(self.rows):
            t = r["tag"] or {}
            self.tv.insert("", "end", iid=str(i), tags=(r["level"],), values=(
                MARK[r["level"]] + r["status"], Path(r["path"]).name if r["kind"] != "directory" else Path(r["path"]).parent.name, KIND.get(r["kind"], "?"),
                (t.get("encrypted_utc") or t.get("created_utc") or "").replace("T", " ")[:19], t.get("original_name", t.get("name", "")),
                t.get("original_type", ""), human(t["original_size"]) if "original_size" in t else ""))
        n = {k: sum(1 for r in self.rows if r["level"] == k) for k in LEVELS}
        parts = [f"{len(self.rows)} file(s)"] + [f"{n[k]} {txt}" for k, txt in (("alert", "ALERT(S)"), ("info", "from another ENCVault"), ("warn", "without a tag")) if n[k]]
        self.scan_lbl.configure(text="  ·  ".join(parts) if self.rows else "", text_color=BAD if n["alert"] else OK if self.rows else DIM)

    def _alert(self):
        bad = [r for r in self.rows if r["level"] == "alert" and not r.get("told")]
        for r in bad:
            r["told"] = True
        if bad:
            messagebox.showwarning("Damaged or altered tags", f"{len(bad)} file(s) need your attention:\n\n" + "\n\n".join(
                f"{Path(r['path']).name}\n{r['status']}" for r in bad[:6]) + (f"\n\n… and {len(bad) - 6} more" if len(bad) > 6 else "")
                + "\n\nThey are marked red at the top of the list. A damaged tag does not stop a vault from being opened.")

    def _show_detail(self, tv, rows, box):
        sel = tv.selection()
        if not sel or int(sel[0]) >= len(rows):
            return
        r = rows[int(sel[0])]
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("end", tags.report(r, self.log_rows) if "level" in r else "\n".join(f"{k + ':':<20}{v}" for k, v in r.items() if v not in (None, "")))
        box.configure(state="disabled")

    # --- activity log
    def _log_tab(self, tab):
        bar = self._split(tab)
        ctk.CTkButton(bar, text="Refresh", width=90, command=self._load_log).pack(side="left", padx=3)
        ghost(bar, "Export CSV…", lambda: self._export(self.log_rows, "log"), 110).pack(side="right", padx=3)
        self.log_lbl = ctk.CTkLabel(bar, text="", text_color=DIM)
        self.log_lbl.pack(side="left", padx=10)
        self.ltv = make_tree(tab, LOG_COLS)
        self.ltv.tag_configure("alert", background="#5a1d1d", foreground="#ffd7d5")
        self.ltv.holder.grid(row=1, column=0, sticky="nsew")
        self.ldetail = self._detail(tab)
        self.ltv.bind("<<TreeviewSelect>>", lambda _e: self._show_detail(self.ltv, self.log_rows, self.ldetail))

    def _load_log(self):
        key = Path(self.key_path.get().strip())
        path = key.parent / core.ADMIN_LOG if (key.parent / core.ADMIN_LOG).is_file() else core.APP_DIR / core.ADMIN_LOG
        self.log_rows, bad = core.read_admin_log(self.priv, path)
        self.index = tags.log_index(self.log_rows)
        self.ltv.delete(*self.ltv.get_children())
        for i, r in enumerate(self.log_rows):
            self.ltv.insert("", "end", iid=str(i), tags=("alert",) if r.get("event") == "tag_alert" else (), values=(
                r.get("logged_utc", "").replace("T", " ")[:19], r.get("event", ""), r.get("result", ""),
                r.get("original_name") or r.get("name") or Path(str(r.get("vault", ""))).name,
                r.get("reason") or r.get("vault_dir") or r.get("directory") or r.get("output") or r.get("path") or ""))
        self.log_lbl.configure(text=f"{len(self.log_rows)} event(s)" + (f"  ·  {bad} line(s) unreadable with this passkey" if bad else ""),
                               text_color=WARN if bad else DIM)

    # --- export / events
    def _export(self, rows, what):
        if not rows:
            return messagebox.showinfo("Export", "Nothing to export yet.")
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile=f"encvault_{what}.csv")
        if not p:
            return
        flat = [dict(r["tag"] or {}, file=r["path"], kind=r["kind"], result=r["level"], status=r["status"], creator_id=r["creator"],
                     events=len(r["history"])) if "level" in r else r for r in rows]
        cols = sorted({k for r in flat for k in r})
        safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v      # no formulas from file names
        try:
            with open(p, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.DictWriter(f, fieldnames=cols)
                w.writeheader()
                w.writerows({k: safe(v) for k, v in r.items()} for r in flat)
        except OSError as e:
            return messagebox.showerror("Export", f"Could not save:\n{e}")
        messagebox.showinfo("Export", f"Saved {len(flat)} row(s) to\n{p}\n\nThis file is not encrypted.")

    def _poll(self):
        try:
            for _ in range(200):
                gen, k, v = self.q.get_nowait()
                if gen != self.gen or not self.priv:
                    continue
                if k == "file":
                    self._add_row(v)
                else:
                    self._render_tags()
                    self._alert()
                    if not self.rows:
                        self.scan_lbl.configure(text="No ENCVault files found there.", text_color=DIM)
        except queue.Empty:
            pass
        self.after(80, self._poll)


if __name__ == "__main__":
    core.remember_location()
    Admin().mainloop()
    sys.exit(0)
