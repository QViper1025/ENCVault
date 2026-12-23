"""ENCVault Uninstall - removes ENCVault, its folder and itself. Nothing of the user's data is deleted unless it is ticked;
vault directories that are kept are unlocked and put into one zip file with the saved passwords, after a warning.
Unlocked with the admin passkey / pattern."""
from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

import encvault_core as core
import encvault_dirs as dirs
import encvault_wipe as wipe
from encvault_ui import BAD, DIM, OK, TXT, WARN, UnlockPanel, fit_window, ghost, open_location

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")
PHRASE_APP, PHRASE_ALL = "UNINSTALL", "DELETE EVERYTHING"


class Uninstaller(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Uninstall ENCVault")
        fit_window(self, 860, 800, 820, 720)
        self.q: queue.Queue = queue.Queue()
        self.plan: wipe.Plan | None = None
        self.running = False
        self.stop = threading.Event()
        self.zip_to: Path | None = None
        self.zip_ok = tk.BooleanVar(value=False)
        self.vars = {k: tk.BooleanVar(value=k not in wipe.DATA_GROUPS) for k, _ in wipe.GROUPS}
        ctk.CTkLabel(self, text="Uninstall ENCVault", font=ctk.CTkFont(size=24, weight="bold")).pack(anchor="w", padx=22, pady=(16, 0))
        self.main = ctk.CTkFrame(self)
        self.main.pack(fill="both", expand=True, padx=18, pady=10)
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.after(60, self._poll)
        self._unlock_page()

    def _close(self):
        if self.running:
            return messagebox.showinfo("Uninstall", "Please wait until the removal has finished.")
        self.stop.set()
        self.destroy()

    def _clear(self):
        for w in self.main.winfo_children():
            w.destroy()

    def _text(self, text, **kw):
        l = ctk.CTkLabel(self.main, text=text, wraplength=780, justify="left", anchor="w", **kw)
        l.pack(fill="x", padx=18, pady=(8, 2))
        return l

    # ------------------------------------------------------------------ 1: unlock
    def _unlock_page(self):
        self._clear()
        self._text("This removes ENCVault from this computer. Your vaults, keys, backups and saved passwords are not deleted unless you tick them "
                   "on the next page. Vault directories that you keep are UNLOCKED and put into one zip file, together with your saved "
                   "passwords, which stay encrypted. Unlock with your admin passkey or pattern.")
        self.panel = UnlockPanel(self.main, core.admin_file_path, lambda _priv: self._plan_page())
        self.panel.pack(pady=14)
        if not core.admin_file_path().is_file():
            self._text("Without encvault.admin this uninstaller cannot check who you are. Put the file back, or delete the "
                       "ENCVault folder and your vault directories by hand.", text_color=WARN)

    # ------------------------------------------------------------------ 2: review
    def _plan_page(self):
        lock = core.InstanceLock()
        if not lock.acquire():
            messagebox.showwarning("Uninstall", "ENCVault is still open. Close it (and the Admin Tool), then unlock again.")
            return self.panel.refresh()
        lock.release()
        self._clear()
        self.plan = wipe.build_plan()
        ctk.CTkLabel(self.main, text="Review what will happen", font=ctk.CTkFont(size=17, weight="bold"), anchor="w").pack(fill="x", padx=18, pady=(12, 0))
        box = ctk.CTkFrame(self.main, fg_color="transparent")
        box.pack(fill="x", padx=18, pady=(6, 4))
        hot = ctk.CTkFrame(self.main, fg_color="#33290f", border_width=2, border_color=WARN)
        hot.pack(fill="x", padx=18, pady=(0, 8))
        ctk.CTkLabel(hot, text="Your data: tick only what should be DELETED. Deleted vaults, keys and passwords cannot be recovered.", text_color=WARN,
                     font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(6, 2))
        self.counts, self.checks = {}, {}
        for k, label in wipe.GROUPS:
            data = k in wipe.DATA_GROUPS
            r = ctk.CTkFrame(hot if data else box, fg_color="transparent")
            r.pack(fill="x", padx=10 if data else 0, pady=(0, 4) if k == wipe.GROUPS[-1][0] else 0)
            c = ctk.CTkCheckBox(r, text=label, variable=self.vars[k], command=self._changed,
                                **({"fg_color": "#a33", "hover_color": "#c44", "border_color": WARN} if data else {}))
            c.pack(side="left", pady=2)
            self.checks[k] = c
            self.counts[k] = ctk.CTkLabel(r, text="", text_color=DIM)
            self.counts[k].pack(side="right")
        self.zbox = ctk.CTkFrame(self.main, fg_color="#33290f", border_width=2, border_color=WARN)
        self.zmsg = ctk.CTkLabel(self.zbox, text="", wraplength=760, justify="left", anchor="w")
        self.zmsg.pack(fill="x", padx=10, pady=(6, 2))
        zr = ctk.CTkFrame(self.zbox, fg_color="transparent")
        zr.pack(fill="x", padx=10)
        ghost(zr, "Change…", self._pick_zip, 80).pack(side="right")
        self.zlbl = ctk.CTkLabel(zr, text="", anchor="w", text_color=TXT, wraplength=660, justify="left")
        self.zlbl.pack(side="left", fill="x", expand=True)
        self.zchk = ctk.CTkCheckBox(self.zbox, text="", variable=self.zip_ok, command=self._confirmable, border_color=WARN)
        self.zchk.pack(anchor="w", padx=10, pady=(4, 8))
        self.zip_ok.set(False)
        self.zip_to = wipe.default_zip()
        bar = self.bar = ctk.CTkFrame(self.main, fg_color="transparent")
        bar.pack(fill="x", padx=18)
        self.scan_btn = ghost(bar, "Deep scan all drives…", self._deep_scan, 170)
        self.scan_btn.pack(side="left")
        ghost(bar, "Save this list…", self._save_list, 120).pack(side="left", padx=6)
        self.scan_lbl = ctk.CTkLabel(bar, text="The scan also finds forgotten vaults and moved shortcuts.", text_color=DIM)
        self.scan_lbl.pack(side="left", padx=8)
        cf = ctk.CTkFrame(self.main, fg_color="transparent")            # from the bottom up, so a small window never hides the button
        cf.pack(side="bottom", fill="x", padx=18, pady=(4, 12))
        self.warn = ctk.CTkLabel(self.main, text="", text_color=WARN, wraplength=760, justify="left", anchor="w")
        self.warn.pack(side="bottom", fill="x", padx=18)
        self.listing = ctk.CTkTextbox(self.main, wrap="none", state="disabled", height=60)
        self.listing.pack(fill="both", expand=True, padx=18, pady=8)
        self.ask = ctk.CTkLabel(cf, text="", text_color=WARN)
        self.ask.pack(side="left")
        self.phrase = tk.StringVar()
        self.phrase.trace_add("write", lambda *_: self._confirmable())
        ctk.CTkEntry(cf, textvariable=self.phrase, width=220).pack(side="left", padx=8)
        self.go = ctk.CTkButton(cf, text="Uninstall", fg_color="#a33", hover_color="#c44", state="disabled", command=self._run)
        self.go.pack(side="right")
        self._changed()

    def _groups(self) -> set:
        return {k for k, v in self.vars.items() if v.get() and self.plan.groups[k]}

    def _changed(self):
        g = self._groups()
        for k, _l in wipe.GROUPS:
            n = len(self.plan.groups[k])
            self.counts[k].configure(text=f"{n} item{'' if n == 1 else 's'}")
        self.listing.configure(state="normal")
        self.listing.delete("1.0", "end")
        self.listing.insert("end", wipe.manifest_text(self.plan, g, self.zip_to))
        self.listing.configure(state="disabled")
        self._zip_panel(g)
        notes = []
        n = len(wipe.foreign_in(self.plan, g))
        if n:
            notes.append(f"{n} file(s) that are not ENCVault files are inside these folders and will be deleted too. They are marked in the list.")
        if "program" in g and not self.plan.whole_folder:
            notes.append("ENCVault lies in a shared or source folder, so only its own files are removed from it.")
        if "program" in g and wipe.kept_inside(self.plan, g):
            notes.append("Vaults or keys you keep lie inside the ENCVault folder, so that folder stays with them in it.")
        if self.plan.skipped:
            notes.append(f"{len(self.plan.skipped)} vault directory(s) cannot be reached and stay LOCKED. Connect the drive and start again to include them.")
        if "program" in g and sum(len(self.plan.groups[k]) for k in wipe.DATA_GROUPS) > wipe.count_data(self.plan, g):
            notes.append("To read the hidden tags of the vaults you keep, copy encvault.admin to a safe place first.")
        self.warn.configure(text="\n".join(notes))
        self.ask.configure(text=f"Type  {self._phrase()}  to confirm:")
        self.go.configure(text="Delete permanently" if wipe.count_data(self.plan, g) else "Uninstall")
        self._confirmable()

    # ---- the zip file for the directories that are kept
    def _zip_panel(self, g):
        moved = wipe.to_zip(self.plan, g)
        if not moved:
            self.zbox.pack_forget()
            return
        n, plain = sum(t.kind == "dir" for t in moved), len(wipe.plain_in_zip(self.plan, g))
        pws = any(t.kind == "passwords" for t in moved)
        more = len(moved) - n - pws
        what = " and ".join(([f"{n} vault director{'y' if n == 1 else 'ies'}"] if n else [])
                            + ([f"{more} other vault item(s) from the ENCVault folder"] if more else []))
        text = ""
        if what:
            text = (f"WARNING: {what} will be UNLOCKED and moved into one zip file. The directory passwords and the hiding no longer protect "
                    "them: everybody who has the zip can see the folders and file names. The vaults in it stay encrypted with their own passwords.")
        if plain:
            text += f" {plain} file(s) in them are NOT encrypted and can be read by anybody."
        if pws:
            text += ("\nYour saved passwords go into the zip file too" if text else "WARNING: Your saved passwords go into a zip file") + (", still encrypted. ONLY your current admin passkey or "
                                                       "pattern opens them, also after a reinstall. Do not forget it.")
        self.zchk.configure(text="I understand: my directories are unlocked, and anybody who has the zip file can look into them" if what else
                            "I understand: without my current admin passkey or pattern, my saved passwords are lost")
        self.zmsg.configure(text=text, text_color=WARN)
        why = wipe.zip_problem(self.zip_to, self.plan, g)
        self.zip_bad = why
        self.zlbl.configure(text=f"{self.zip_to}" + (f"\n{why}" if why else "\nOneDrive uploads files in this folder." if wipe.is_synced(self.zip_to) else ""),
                            text_color=BAD if why else TXT)
        self.zbox.pack(fill="x", padx=18, pady=(0, 8), before=self.bar)

    def _pick_zip(self):
        p = filedialog.asksaveasfilename(title="Save the zip file as", defaultextension=".zip", filetypes=[("Zip file", "*.zip")],
                                         initialdir=str(self.zip_to.parent), initialfile=self.zip_to.name, confirmoverwrite=False)
        if p:
            self.zip_to = Path(p)
            self._changed()

    def _zip_ready(self) -> bool:
        return not wipe.to_zip(self.plan, self._groups()) or (self.zip_ok.get() and not self.zip_bad)

    def _phrase(self) -> str:
        return PHRASE_ALL if wipe.count_data(self.plan, self._groups()) else PHRASE_APP

    def _confirmable(self):
        self.go.configure(state="normal" if self.phrase.get().strip() == self._phrase() and self._groups()
                          and self._zip_ready() else "disabled")

    def _save_list(self):
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="encvault-deletion-list.txt")
        if p:
            try:
                Path(p).write_text(wipe.manifest_text(self.plan, self._groups(), self.zip_to), encoding="utf-8")
            except OSError as e:
                messagebox.showerror("Uninstall", str(e))

    def _deep_scan(self):
        self.scan_btn.configure(state="disabled")
        self.stop.clear()
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self):
        try:
            self.q.put(("scanned", dirs.scan_for_files(dirs.list_drives(), self.stop.is_set, lambda n, f, _c: self.q.put(("scan", n, f)),
                                                       lambda _p: True, launchers=True)))
        except Exception as e:
            self.q.put(("scan_failed", str(e)))

    # ------------------------------------------------------------------ 3: run
    def _run(self):
        g = self._groups()
        foreign = wipe.foreign_in(self.plan, g)
        if foreign and not messagebox.askyesno("Files that are not from ENCVault", f"{len(foreign)} other file(s) will be deleted as well, for example:\n\n"
                                               + "\n".join(str(f) for f in foreign[:8]) + "\n\nDelete them too?", icon="warning", default="no"):
            return
        n, moved = wipe.count_data(self.plan, g), wipe.to_zip(self.plan, g)
        pws, unlock = any(t.kind == "passwords" for t in moved), any(t.kind != "passwords" for t in moved)
        if moved:
            text = ("Your vault directories are unlocked and moved into this zip file:" if unlock else "Your saved passwords are moved into this zip file:") + f"\n\n{self.zip_to}\n\n"
            if unlock:
                text += ("From then on everybody who can open the zip file sees the folders and file names in it, without a directory password. The vaults "
                         "stay encrypted. If a key is in the same zip, only its password protects the vault.\n\n")
            if pws:
                text += ("Your saved passwords " + ("are in it too. They " if unlock else "") + "stay encrypted. Only your current admin passkey or pattern "
                         "opens them, and nobody can reset it.\n\n")
            text += ("Unlock them, create the zip file and " if unlock else "Create the zip file and ") + ("continue?" if n else "uninstall ENCVault?")
            if not messagebox.askyesno("Your directories will be unlocked" if unlock else "Your saved passwords", text, icon="warning", default="no"):
                return
        if (n or not moved) and not messagebox.askyesno("Last question", (f"{n} item(s) of your own data (saved passwords, vault directories, vaults, keys or backups) will be deleted for good, together with "
                                                     "everything else that is ticked. This cannot be undone.\n\nDelete them?") if n else
                                   "Uninstall ENCVault now? None of your vaults, keys, backups and saved passwords are deleted.", icon="warning", default="no"):
            return
        self.running = True
        self.stop.set()
        self._clear()
        self.prog = ctk.CTkProgressBar(self.main)
        self.prog.set(0)
        self.prog.pack(fill="x", padx=18, pady=(20, 4))
        self.stat = self._text("Removing…")
        self.moved = (unlock, pws)
        self.stays = [str(t.path) for t in wipe.stays(self.plan, g)]
        threading.Thread(target=self._worker, args=(g,), daemon=True).start()

    def _worker(self, g):
        try:
            self.q.put(("done", wipe.execute(self.plan, g, lambda f, t: self.q.put(("progress", f, t)), wipe.running_exe(), self.zip_to)))
        except core.EncVaultError as e:
            self.q.put(("failed", str(e), True))                    # the zip file could not be made
        except Exception as e:
            self.q.put(("failed", f"{type(e).__name__}: {e}", False))

    def _poll(self):
        try:
            while True:
                k, *a = self.q.get_nowait()
                if k in ("scan", "scanned", "scan_failed") and (self.running or not self.scan_btn.winfo_exists()):
                    continue
                if k == "scan":
                    self.scan_lbl.configure(text=f"Scanning… {a[0]} folders, {a[1]} file(s)")
                elif k == "scanned":
                    n = wipe.add_scan(self.plan, a[0])
                    self.scan_btn.configure(state="normal")
                    self.scan_lbl.configure(text=f"Scan finished: {n} more item(s) found.")
                    self._changed()
                elif k == "scan_failed":
                    self.scan_btn.configure(state="normal")
                    self.scan_lbl.configure(text=f"Scan failed: {a[0]}", text_color=BAD)
                elif k == "progress":
                    self.prog.set(a[0])
                    self.stat.configure(text=a[1])
                elif k == "failed":
                    self.running = False
                    self.stat.configure(text=f"Stopped: {a[0]}", text_color=BAD)
                    self._text(("Nothing was removed and your directories are still locked. " if a[1] else "") + "Close this window and start the uninstaller again.")
                elif k == "done":
                    self.running = False
                    self._report(a[0])
        except queue.Empty:
            pass
        self.after(60, self._poll)

    def _report(self, rep):
        self._clear()
        bad = rep["errors"] or rep["refused"]
        ctk.CTkLabel(self.main, text="Finished, but some items could not be removed" if bad else "ENCVault was removed", text_color=WARN if bad else OK,
                     font=ctk.CTkFont(size=17, weight="bold")).pack(anchor="w", padx=18, pady=(16, 0))
        self._text(f"{rep['deleted']} item(s) deleted." + ("\nThis uninstaller disappears a few seconds after you close this window." if rep["helper"] else ""), text_color=TXT)
        lines = [f"Could not delete: {e}" for e in rep["errors"]] + [f"Not deleted, changed since the review: {r}" for r in rep["refused"]] \
            + [f"Kept: {k}" for k in rep["kept"] if k.split("  (")[0] not in self.stays]
        if rep["zip"]:
            unlock, pws = self.moved
            what = " and ".join((["your vault directories (unlocked)"] if unlock else []) + (["your saved passwords (encrypted)"] if pws else []))
            self._text(f"In this zip file: {what}. {rep['zipped']} file(s), checked.\n{rep['zip']}", text_color=OK)
            ghost(self.main, "Show the zip file", lambda: open_location(rep["zip"], True), 140).pack(anchor="w", padx=18, pady=(4, 2))
            lines += ["Keep the zip file in a safe place: everybody who has it can see the folders and file names in it."] if unlock else []
            lines += ["Keep your current admin passkey or pattern: only that opens the saved passwords, also after a reinstall."] if pws else []
            lines += ["Vaults and passwords in it are still encrypted. HOW TO OPEN.txt in the zip explains how to open them again.", ""]
        if self.plan.skipped:
            lines += ["Not reachable, still locked where they are:"] + [f"    {x}" for x in self.plan.skipped] + [""]
        if self.stays:
            lines += ["These were not touched and are still where they were:"] + [f"    {x}" for x in self.stays] \
                + ["", "To open them later, install ENCVault again and use Library > Add existing, or a scan in the Recovery tab."]
        if lines:
            tb = ctk.CTkTextbox(self.main, wrap="none")
            tb.pack(fill="both", expand=True, padx=18, pady=10)
            tb.insert("end", "\n".join(lines))
            tb.configure(state="disabled")
        ctk.CTkButton(self.main, text="Close", command=self.destroy).pack(pady=14)


if __name__ == "__main__":
    Uninstaller().mainloop()
    sys.exit(0)
