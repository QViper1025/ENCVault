"""Builds ENCVault from its source files (called by build.bat).  A window asks what to build:

  Installer   dist/ENCVaultSetup.exe   one file to give to other people. It shows the terms of use and lets everybody create
                                       their own admin passkey. It contains no passkey of yours.
  Portable    dist/ENCVault            a ready folder for yourself, with the admin passkey you choose now (stored as a hash)

Rebuilding the portable folder replaces the programs only. Settings, vault directories and vaults in it stay.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import encvault_core as core
import encvault_setup as setup
import encvault_wipe as wipe

SRC = Path(__file__).resolve().parent
OUT = SRC / "dist" / "ENCVault"
INSTALLER = SRC / "dist" / "ENCVaultSetup.exe"
WORK = SRC / "build"
PAYLOAD = WORK / "payload"
GUI = ["--collect-all", "customtkinter", "--collect-all", "zxcvbn", "--collect-all", "argon2", "--collect-all", "_argon2_cffi_bindings",
       "--add-data", f"{SRC / 'eff_large_wordlist.txt'}{os.pathsep}."]
PROGRAMS = {"ENCVault": ("encvault_app.py", GUI), "ENCVaultAdmin": ("encvault_admin.py", GUI),
            "ENCVaultUninstall": ("encvault_uninstall.py", GUI), "ENCVaultLauncher": ("encvault_launcher.py", [])}


def choose_build(existing: Path | None) -> dict:
    """Window: installer, portable folder or both. Returns {"installer": bool, "portable": bool, "admin": doc} or {} = closed."""
    import tkinter as tk
    import customtkinter as ctk
    from encvault_ui import BAD, DIM, TXT, WARN, CreateAdminPanel, TermsPanel, fit_window, load_words
    ctk.set_appearance_mode("dark")
    root = ctk.CTk()
    root.title("Build ENCVault")
    fit_window(root, 740, 780, 720, 740)
    out: dict = {}
    ctk.CTkLabel(root, text="Build ENCVault", font=ctk.CTkFont(size=22, weight="bold")).pack(anchor="w", padx=24, pady=(16, 6))
    inst, port = tk.BooleanVar(value=True), tk.BooleanVar(value=bool(existing))
    keep = tk.BooleanVar(value=bool(existing))
    ctk.CTkCheckBox(root, text="Installer to give to other people (ENCVaultSetup.exe)", variable=inst).pack(anchor="w", padx=24, pady=(4, 0))
    ctk.CTkLabel(root, text="Shows the terms of use. Everybody creates their own admin passkey while installing.", text_color=DIM).pack(anchor="w", padx=54)
    ctk.CTkCheckBox(root, text="Portable folder for myself (dist\\ENCVault)", variable=port, command=lambda: toggle()).pack(anchor="w", padx=24, pady=(8, 0))
    ctk.CTkLabel(root, text="Contains your admin passkey as a hash. Do not give this folder to other people.", text_color=DIM).pack(anchor="w", padx=54)
    err = ctk.CTkLabel(root, text="", text_color=BAD, wraplength=680, justify="left")
    area = ctk.CTkFrame(root, fg_color="transparent")
    terms = TermsPanel(area)
    admin = ctk.CTkFrame(area, fg_color="transparent")
    panel = CreateAdminPanel(admin, load_words())
    if existing:
        ctk.CTkCheckBox(admin, text="Keep the admin passkey of the previous portable folder", variable=keep, command=lambda: toggle()).pack(anchor="w")
        ctk.CTkLabel(admin, text="With a new passkey, tags of files you already encrypted can only be read with the old encvault.admin file. "
                                 "A copy of it is kept next to build.bat.", text_color=WARN, wraplength=680, justify="left").pack(anchor="w", pady=(4, 8))
    step = {"n": 0}                                                   # portable folder: 0 = terms, 1 = passkey

    def toggle():
        area.pack_forget()
        terms.pack_forget()
        admin.pack_forget()
        panel.pack_forget()
        if port.get():
            area.pack(fill="both", expand=True, padx=24, pady=(10, 0), before=err)
            if step["n"] == 0:
                terms.pack(fill="both", expand=True)
            else:
                admin.pack(fill="both", expand=True)
                if not keep.get():
                    panel.pack(fill="both", expand=True)
        btn.configure(text="Next" if port.get() and step["n"] == 0 else "Build")

    def go():
        err.configure(text="")
        if not inst.get() and not port.get():
            return err.configure(text="Choose at least one.")
        if port.get() and step["n"] == 0:
            if not terms.accepted():
                return err.configure(text="Tick both boxes to continue. They are not needed for the installer: there, the person who installs accepts the terms.")
            step["n"] = 1
            return toggle()
        try:
            if port.get():
                if keep.get():
                    out["admin"] = core.read_admin_file(existing)
                else:
                    secret, mode = panel.result()
                    err.configure(text="Hashing…", text_color=TXT)
                    root.update_idletasks()
                    out["admin"] = core.create_admin_file(secret, mode)
        except core.EncVaultError as e:
            return err.configure(text=str(e), text_color=BAD)
        out.update(installer=inst.get(), portable=port.get())
        root.destroy()

    btn = ctk.CTkButton(root, text="Build", height=36, command=go)
    btn.pack(fill="x", padx=24, pady=(4, 16), side="bottom")
    err.pack(anchor="w", padx=24, pady=6)
    toggle()
    root.attributes("-topmost", True)
    root.after(600, lambda: root.attributes("-topmost", False))
    choose_build.window = root                                        # used by the self-test
    choose_build.parts = {"inst": inst, "port": port, "keep": keep, "terms": terms, "panel": panel, "go": go, "toggle": toggle, "err": err}
    root.mainloop()
    return out if "portable" in out else {}


def run_pyinstaller(name: str, script: str, extra: list) -> Path:
    print(f"\n=== Building {name} ===", flush=True)
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--noconsole", "--log-level", "WARN",
           "--name", name, "--distpath", str(WORK / "out"), "--workpath", str(WORK / "work"), "--specpath", str(WORK / "spec"),
           "--paths", str(SRC), *extra, str(SRC / script)]
    if subprocess.run(cmd, cwd=SRC).returncode != 0:
        raise SystemExit(f"Building {name} failed. See the messages above.")
    exe = WORK / "out" / (name + (".exe" if os.name == "nt" else ""))
    if not exe.is_file():
        raise SystemExit(f"{exe} was not created (did the antivirus program remove it?).")
    return exe


def make_payload(built: dict[str, Path]) -> Path:
    """The files every installation gets: programs, texts and the build manifest. No passkey."""
    shutil.rmtree(PAYLOAD, ignore_errors=True)
    PAYLOAD.mkdir(parents=True)
    for n, exe in built.items():
        shutil.copyfile(exe, PAYLOAD / f"{n}.exe")
    for n in setup.TEXTS:
        shutil.copyfile(SRC / n, PAYLOAD / n)
    files = {n: core.hashlib.sha256((PAYLOAD / n).read_bytes()).hexdigest() for n in wipe.PROGRAMS}
    (PAYLOAD / core.MANIFEST_NAME).write_text(json.dumps({
        "magic": "ENCVMANIFEST", "schema": 1, "version": core.APP_VERSION, "build_id": core.secrets.token_hex(16),
        "created_utc": core._now_utc(), "files": files}, indent=1), encoding="utf-8")
    return PAYLOAD


def make_portable(admin_doc: dict, out: Path = OUT) -> Path:
    """User data that is already in the folder is never touched."""
    out.mkdir(parents=True, exist_ok=True)
    try:
        setup.put_programs(PAYLOAD, out)
    except core.EncVaultError as e:
        raise SystemExit(str(e)) from None
    adm = core.admin_file_path(out)
    if adm.is_file() and json.loads(adm.read_text(encoding="utf-8")) != admin_doc:
        old = core.unique_path(SRC / "encvault.admin.old")
        shutil.copyfile(adm, old)
        print(f"The previous admin file was kept as {old.name}")
    core.write_admin_file(adm, admin_doc)
    setup.record_terms(out, (SRC / "TERMS.txt").read_text(encoding="utf-8"))
    return out


def make_installer() -> Path:
    exe = run_pyinstaller("ENCVaultSetup", "encvault_setup.py", [
        *GUI, "--add-data", f"{SRC / 'TERMS.txt'}{os.pathsep}.", "--add-data", f"{PAYLOAD}{os.pathsep}payload"])
    INSTALLER.parent.mkdir(exist_ok=True)
    try:
        os.replace(exe, INSTALLER)
    except PermissionError:
        raise SystemExit(f"{INSTALLER} is in use. Close it, then run build.bat again.") from None
    return INSTALLER


def main() -> int:
    """Without an option a window asks what to build. --installer builds only the installer, without any window (used on GitHub)."""
    if os.name != "nt":
        raise SystemExit("The Windows programs have to be built on Windows. (From source: python encvault_app.py)")
    prev: Path | None = core.admin_file_path(OUT)
    try:
        core.read_admin_file(prev)
    except core.EncVaultError:
        prev = None
    if "--installer" in sys.argv[1:]:
        want = {"installer": True, "portable": False}
    else:
        print("Choose what to build in the window that just opened...", flush=True)
        want = choose_build(prev)
    if not want:
        raise SystemExit("Cancelled, nothing was built.")
    make_payload({n: run_pyinstaller(n, s, x) for n, (s, x) in PROGRAMS.items()})
    done = []
    if want["portable"]:
        done.append(f"Portable folder for you:\n  {make_portable(want['admin'])}")
    if want["installer"]:
        done.append(f"Installer to give to other people:\n  {make_installer()}")
    shutil.rmtree(WORK, ignore_errors=True)
    print("\nDone.\n\n" + "\n\n".join(done))
    return 0


if __name__ == "__main__":
    sys.exit(main())
