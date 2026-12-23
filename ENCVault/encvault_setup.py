"""ENCVault Setup - one installer for everything: terms of use, folder, your own admin passkey, programs, shortcuts.

The installer contains no passkey. Everybody who installs ENCVault creates their own. Installing over an existing
ENCVault 3 only replaces the programs; passkey, settings, vault directories and vaults stay.
"""
from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

import encvault_core as core
import encvault_dirs as dirs
import encvault_wipe as wipe
from encvault_ui import BAD, DIM, OK, TXT, CreateAdminPanel, TermsPanel, fit_window, ghost, load_terms, load_words, resource_path

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

LAUNCHER = "ENCVaultLauncher.exe"
TEXTS = ("README.txt", "TERMS.txt")
SHORTCUTS = ("Open ENCVault", "Open ENCVault Admin", "Open ENCVault Uninstall")
SHORTCUT_NOTE = """These shortcuts open ENCVault, the Admin Tool and the Uninstaller.

- Copy or move them anywhere: Desktop, taskbar, another drive.
- They keep working when the ENCVault folder is moved. If ENCVault is not where it was last time, they look for it
  and show you what they found before opening it.
- Keep the words "Open ENCVault" at the start of the name. "Admin" or "Uninstall" in the name decides what is opened.
"""


# ----------------------------------------------------------------------------- engine (no window needed)
def default_folder() -> Path:
    return Path.home() / "ENCVault"


def is_installed(folder) -> bool:
    return wipe.read_manifest(folder) is not None


def _only_vaults(p: Path) -> bool:
    """Nothing but vault data in it, for example what an earlier uninstall left there (often hidden, so the folder looks empty)."""
    data = wipe.data_inside(p)
    return bool(data) and all(any(dirs.is_within(Path(r) / f, d) for d in data) for r, _s, files in os.walk(p) for f in files)


def check_folder(folder: str) -> Path:
    """The folder to install into, or an EncVaultError that says what is wrong with the choice."""
    if not folder or not os.path.isabs(folder):
        raise core.EncVaultError("Enter a complete folder path, or use Browse.")
    p = Path(os.path.normpath(folder))
    if is_installed(p):
        return p
    if wipe.is_protected_location(p) or (p.is_dir() and any(p.iterdir()) and not core.admin_file_path(p).is_file()
                                              and not _only_vaults(p)):
        raise core.EncVaultError(f"ENCVault needs its own, empty folder. For example: {p / 'ENCVault'}")
    if dirs._in_appdata(p):
        raise core.EncVaultError("Choose a folder outside AppData. Vault directories cannot be stored there.")
    if any((q / dirs.LOCK_FILE).exists() for q in (p, *p.parents)):
        raise core.EncVaultError("That place is inside a vault directory. Choose a different one.")
    if p.exists() and not p.is_dir():
        raise core.EncVaultError("That is a file, not a folder.")
    return p


def put_programs(src: Path, folder: Path) -> None:
    """Copy programs, texts and movable shortcuts. All files are written completely before the first one is replaced."""
    sc = folder / core.SHORTCUT_DIR_NAME
    sc.mkdir(parents=True, exist_ok=True)
    jobs = [(src / n, folder / n) for n in (*wipe.PROGRAMS, *TEXTS)] + [(src / LAUNCHER, sc / f"{n}.exe") for n in SHORTCUTS]
    jobs.append((src / core.MANIFEST_NAME, folder / core.MANIFEST_NAME))                       # last = the folder is complete
    core.ensure_space([(folder, sum(a.stat().st_size for a, _b in jobs))])
    staged = []
    try:
        for a, b in jobs:
            t = b.with_name(f".{b.name}.{core.secrets.token_hex(4)}.tmp")
            staged.append((t, b))
            t.write_bytes(a.read_bytes())
        for t, b in staged:
            os.replace(t, b)
    except PermissionError as e:
        raise core.EncVaultError(f"{Path(e.filename2 or e.filename or folder).name} is in use or the folder is write-protected. Close ENCVault, "
                                 "the Admin Tool and the uninstaller, then try again.") from e
    except OSError as e:
        raise core.explain_oserror(e, str(folder)) from e
    finally:
        for t, _b in staged:
            with contextlib.suppress(OSError):
                t.unlink()
    (sc / "About these shortcuts.txt").write_text(SHORTCUT_NOTE, encoding="utf-8")


def shortcut_places() -> dict[str, Path]:
    up, ad = os.environ.get("USERPROFILE"), os.environ.get("APPDATA")
    out = {}
    if up:
        out["desktop"] = wipe.desktop_dir()
    if ad:
        out["start"] = Path(ad) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "ENCVault"
    return out


def put_shortcuts(folder: Path, desktop: bool, start_menu: bool) -> list[Path]:
    """Copies of the movable shortcuts. They are remembered, so that the uninstaller removes them again."""
    src, places, made = folder / core.SHORTCUT_DIR_NAME, shortcut_places(), []
    want = ([(places["desktop"], SHORTCUTS[:1])] if desktop and "desktop" in places else []) \
        + ([(places["start"], SHORTCUTS)] if start_menu and "start" in places else [])
    for where, names in want:
        with contextlib.suppress(OSError):                             # a missing shortcut must not fail the installation
            where.mkdir(parents=True, exist_ok=True)
            for n in names:
                core.atomic_write(where / f"{n}.exe", (src / f"{n}.exe").read_bytes())
                made.append(where / f"{n}.exe")
    with contextlib.suppress(OSError, ValueError):
        c = core.host_cache_dir()
        c.mkdir(parents=True, exist_ok=True)
        f = c / "locations.json"
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        doc["folders"] = ([str(folder)] + [x for x in doc.get("folders", []) if x != str(folder)])[:5]
        doc["shortcuts"] = ([str(p) for p in made] + [x for x in doc.get("shortcuts", []) if x not in map(str, made)])[:50]
        core.atomic_write(f, json.dumps(doc, indent=1).encode())
    return made


def register_app(folder: Path) -> None:
    """Entry in Windows Settings > Apps, for the current user only (no administrator rights needed)."""
    if not core.IS_NT:
        return
    import winreg
    exe = folder / "ENCVaultUninstall.exe"
    size = sum(f.stat().st_size for f in folder.glob("*.exe")) // 1024
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, wipe.INSTALL_REG) as k:
        for n, v in (("DisplayName", "ENCVault"), ("DisplayVersion", core.APP_VERSION), ("Publisher", "ENCVault"), ("InstallLocation", str(folder)),
                     ("DisplayIcon", str(folder / "ENCVault.exe")), ("UninstallString", f'"{exe}"')):
            winreg.SetValueEx(k, n, 0, winreg.REG_SZ, v)
        for n, v in (("NoModify", 1), ("NoRepair", 1), ("EstimatedSize", size)):
            winreg.SetValueEx(k, n, 0, winreg.REG_DWORD, v)


def record_terms(folder: Path, terms: str) -> None:
    d = folder / core.DATA_DIRNAME
    d.mkdir(exist_ok=True)
    core._set_attrs(d, add=core.FA_HIDDEN)
    core.atomic_write(d / "terms-accepted.json", json.dumps({
        "accepted_utc": core._now_utc(), "version": core.APP_VERSION, "terms_sha256": core.hashlib.sha256(terms.encode()).hexdigest()}).encode())


def install(src: Path, folder: Path, admin_doc: dict | None, terms: str, desktop=True, start_menu=True, progress=core._noop) -> dict:
    """admin_doc None = keep the admin passkey that is already there."""
    folder = check_folder(str(folder))
    adm = core.admin_file_path(folder)
    if admin_doc is None:
        core.read_admin_file(adm)
    new = not folder.exists()
    try:
        folder.mkdir(parents=True, exist_ok=True)
        core.probe_writable(folder)
        progress(0.1, "Copying the programs")
        put_programs(src, folder)
        if admin_doc is not None:
            if adm.is_file():                                          # never throw away the only key to older tags
                os.replace(adm, core.unique_path(folder / "encvault.admin.old"))
            core.write_admin_file(adm, admin_doc)
        progress(0.7, "Creating shortcuts")
        record_terms(folder, terms)
        made = put_shortcuts(folder, desktop, start_menu)
        progress(0.9, "Adding ENCVault to the Windows app list")
        try:
            register_app(folder)
        except OSError:
            made.append(None)                                          # reported, but not a reason to fail
    except BaseException as e:
        if new and not isinstance(e, KeyboardInterrupt):
            core.delete_tree(folder, {"deleted": 0, "kept": [], "errors": []}, keep=wipe.data_inside(folder))
        if isinstance(e, OSError):
            raise core.explain_oserror(e, str(folder)) from e
        raise
    progress(1.0, "Done")
    return {"folder": folder, "shortcuts": [m for m in made if m], "app_list": None not in made}


def launch(folder: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI"))}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    subprocess.Popen([str(folder / "ENCVault.exe")], cwd=str(folder), env=env, close_fds=True)


# ----------------------------------------------------------------------------- window
class Setup(ctk.CTk):
    def __init__(self, src: Path):
        super().__init__()
        self.title("ENCVault Setup")
        fit_window(self, 740, 720, 720, 660)
        self.src = src
        self.q: queue.Queue = queue.Queue()
        self.page, self.running, self.folder = 0, False, default_folder()
        ctk.CTkLabel(self, text="ENCVault Setup", font=ctk.CTkFont(size=24, weight="bold")).pack(anchor="w", padx=24, pady=(16, 0))
        self.sub = ctk.CTkLabel(self, text="", text_color=DIM)
        self.sub.pack(anchor="w", padx=24)
        nav = ctk.CTkFrame(self, fg_color="transparent")
        nav.pack(side="bottom", fill="x", padx=24, pady=(6, 16))
        self.next = ctk.CTkButton(nav, text="Next", width=120, command=self._next)
        self.next.pack(side="right")
        self.back = ghost(nav, "Back", self._back, 90)
        self.back.pack(side="right", padx=8)
        self.quit_btn = ghost(nav, "Cancel", self._close, 90)
        self.quit_btn.pack(side="left")
        self.err = ctk.CTkLabel(self, text="", text_color=BAD, wraplength=680, justify="left", anchor="w")
        self.err.pack(side="bottom", fill="x", padx=24)
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=24, pady=8)
        self.pages = [ctk.CTkFrame(self.body, fg_color="transparent") for _ in range(4)]
        self._build()
        self.protocol("WM_DELETE_WINDOW", self._close)
        self._show(0)
        self.after(60, self._poll)

    def _build(self):
        a, b, c, d = self.pages
        self.terms = TermsPanel(a, self._buttons)
        self.terms.pack(fill="both", expand=True)
        # folder
        self.v_dir = tk.StringVar(value=str(self.folder))
        ctk.CTkLabel(b, text="Install ENCVault in").pack(anchor="w", pady=(8, 2))
        r = ctk.CTkFrame(b, fg_color="transparent")
        r.pack(fill="x")
        r.grid_columnconfigure(0, weight=1)
        ctk.CTkEntry(r, textvariable=self.v_dir).grid(row=0, column=0, sticky="ew")
        ghost(r, "Browse…", self._browse, 80).grid(row=0, column=1, padx=(6, 0))
        self.found = ctk.CTkLabel(b, text="", text_color=OK, wraplength=680, justify="left")
        self.found.pack(anchor="w", pady=6)
        self.v_desk, self.v_start = tk.BooleanVar(value=True), tk.BooleanVar(value=True)
        ctk.CTkCheckBox(b, text="Shortcut on the Desktop", variable=self.v_desk).pack(anchor="w", pady=(10, 4))
        ctk.CTkCheckBox(b, text="Shortcuts in the Start menu (ENCVault, Admin Tool, Uninstall)", variable=self.v_start).pack(anchor="w", pady=4)
        ctk.CTkLabel(b, text="Settings and history are stored in this folder too. No administrator rights are needed.", text_color=DIM
                     ).pack(anchor="w", pady=(14, 0))
        self.v_dir.trace_add("write", lambda *_: self._look())
        # passkey
        ctk.CTkLabel(c, text="Create your admin passkey or pattern. It opens the password manager, the Admin Tool, which reads the hidden tags, and the uninstaller. "
                             "ENCVault itself starts without it. Only a hash is saved on this computer, so nobody can look it up for you.",
                     text_color=DIM, wraplength=680, justify="left").pack(anchor="w", pady=(4, 10))
        self.admin = CreateAdminPanel(c, load_words())
        self.admin.pack(fill="both", expand=True)
        # install / finished
        self.stat = ctk.CTkLabel(d, text="", wraplength=680, justify="left", anchor="w")
        self.stat.pack(fill="x", pady=(10, 6))
        self.prog = ctk.CTkProgressBar(d)
        self.prog.set(0)
        self.prog.pack(fill="x")

    def _look(self):
        p = self.v_dir.get().strip()
        keep = bool(p) and os.path.isabs(p) and self._existing(Path(p))
        self.found.configure(text="ENCVault is already in this folder. The programs are updated; your passkey, settings and vaults stay." if keep else "")

    @staticmethod
    def _existing(p: Path) -> bool:
        with contextlib.suppress(core.EncVaultError):
            core.read_admin_file(core.admin_file_path(p))
            return True
        return False

    def _browse(self):
        d = filedialog.askdirectory(initialdir=str(Path.home()))
        if d:
            p = Path(os.path.normpath(d))
            self.v_dir.set(str(p if is_installed(p) or p.name.lower() == "encvault" else p / "ENCVault"))

    def _show(self, n: int):
        self.page = n
        for i, p in enumerate(self.pages):
            p.pack_forget()
            if i == n:
                p.pack(fill="both", expand=True)
        self.sub.configure(text=("Terms of use", "Folder and shortcuts", "Your admin passkey", "Installing")[n])
        self.err.configure(text="")
        if n == 1:
            self._look()
        self._buttons()

    def _buttons(self):
        last = self.page == 2 or (self.page == 1 and self._existing(Path(self.v_dir.get().strip() or ".")))
        self.next.configure(text="Close" if self.page == 3 else "Install" if last else "Accept and continue" if self.page == 0 else "Next",
                            state="disabled" if self.running or (self.page == 0 and not self.terms.accepted()) else "normal")
        self.back.configure(state="normal" if self.page in (1, 2) else "disabled")
        self.quit_btn.configure(state="normal" if self.page < 3 else "disabled")

    def _back(self):
        self._show(self.page - 1)

    def _next(self):
        try:
            if self.page == 0:
                return self._show(1) if self.terms.accepted() else None
            if self.page == 1:
                self.folder = check_folder(self.v_dir.get().strip())
                return self._start(None) if self._existing(self.folder) else self._show(2)
            if self.page == 2:
                return self._start(self.admin.result())
        except (core.EncVaultError, OSError) as e:
            return self.err.configure(text=str(e))
        self.destroy()

    def _start(self, secret):
        self.running = True
        self._show(3)
        args = (secret, self.v_desk.get(), self.v_start.get())
        threading.Thread(target=self._worker, args=args).start()

    def _worker(self, secret, desk, start):
        try:
            self.q.put(("p", 0.02, "Preparing your passkey"))
            doc = core.create_admin_file(*secret) if secret else None
            self.q.put(("done", install(self.src, self.folder, doc, load_terms(), desk, start, lambda f, t: self.q.put(("p", f, t)))))
        except Exception as e:
            self.q.put(("fail", str(e) or type(e).__name__))

    def _poll(self):
        with contextlib.suppress(queue.Empty):
            while True:
                k, *a = self.q.get_nowait()
                if k == "p":
                    self.prog.set(a[0])
                    self.stat.configure(text=a[1], text_color=TXT)
                elif k == "fail":
                    self.running = False
                    self._show(1)
                    self.err.configure(text=f"Not installed: {a[0]}")
                else:
                    self.running = False
                    self._finished(a[0])
        self.after(60, self._poll)

    def _finished(self, r):
        self.sub.configure(text="Finished")
        self.prog.set(1)
        self.stat.configure(text=f"ENCVault is installed in\n{r['folder']}" + (f"\n\n{len(r['shortcuts'])} shortcut(s) created." if r["shortcuts"] else "")
                            + ("" if r["app_list"] else "\nWindows did not accept the app list entry. To uninstall, start ENCVaultUninstall.exe in that folder."),
                            text_color=OK)
        ctk.CTkButton(self.pages[3], text="Start ENCVault", width=150, command=self._launch).pack(anchor="w", pady=16)
        self._buttons()

    def _launch(self):
        try:
            launch(self.folder)
            self.destroy()
        except OSError as e:
            self.err.configure(text=str(core.explain_oserror(e)))

    def _close(self):
        if self.running:
            return messagebox.showinfo("ENCVault Setup", "Please wait until the installation has finished.")
        self.destroy()


def main() -> int:
    src = resource_path("payload")
    missing = [n for n in (*wipe.PROGRAMS, LAUNCHER, *TEXTS, core.MANIFEST_NAME) if not (src / n).is_file()]
    if missing:
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror("ENCVault Setup", "This installer is incomplete. Run build.bat to create ENCVaultSetup.exe, or copy it again.\n\nMissing: "
                             + ", ".join(missing))
        return 1
    Setup(src).mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
