"""ENCVault shortcut that can be moved anywhere and still finds ENCVault after the ENCVault folder was moved.

One small program, copied under different names; the name decides what it opens:
  "Open ENCVault.exe", "Open ENCVault Admin.exe", "Open ENCVault Uninstall.exe"
A folder only counts as ENCVault if it holds the build manifest and the program. Folders found by the wide search are
shown for confirmation before anything is started.
"""
from __future__ import annotations

import contextlib
import json
import os
import queue
import string
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path

MANIFEST = "encvault.manifest"
IS_NT = os.name == "nt"
SKIP = {"$recycle.bin", "system volume information", "windows", "winsxs", "node_modules", "proc", "sys", "dev"}


def me() -> Path:
    return Path(os.environ.get("ENCVAULT_LAUNCHER_PATH") or (sys.executable if getattr(sys, "frozen", False) else __file__)).absolute()


def target_name(launcher: Path) -> str:
    n = launcher.stem.lower()
    return "ENCVaultAdmin.exe" if "admin" in n else "ENCVaultUninstall.exe" if "uninstall" in n else "ENCVault.exe"


def cache_file() -> Path:
    env = os.environ.get("ENCVAULT_CACHE_DIR")
    base = os.environ.get("LOCALAPPDATA")
    return (Path(env) if env else Path(base) / "ENCVault" if base else Path.home() / ".cache" / "encvault") / "locations.json"


def load_cache() -> dict:
    try:
        d = json.loads(cache_file().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_cache(folder: Path) -> None:
    """Remember where ENCVault is and where this shortcut is (so the uninstaller can remove it too)."""
    d = load_cache()
    here = str(me())
    d["folders"] = ([str(folder)] + [x for x in d.get("folders", []) if x != str(folder)])[:5]
    d["shortcuts"] = ([here] + [x for x in d.get("shortcuts", []) if x != here and os.path.exists(x)])[:50]
    with contextlib.suppress(OSError):
        f = cache_file()
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_name(f"locations.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(d, indent=1), encoding="utf-8")
        os.replace(tmp, f)


def valid(folder, exe: str) -> bool:
    try:
        folder = Path(folder)
        if not (folder / exe).is_file():
            return False
        m = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
        return m.get("magic") == "ENCVMANIFEST" and exe in m.get("files", {})
    except (OSError, ValueError, AttributeError):
        return False


def drives() -> list[Path]:
    return [Path(f"{c}:\\") for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")] if IS_NT else [Path("/")]


def _children(p: Path) -> list[Path]:
    try:
        return [q for q in p.iterdir() if q.is_dir() and not q.is_symlink()]
    except OSError:
        return []


def find_quick(exe: str) -> Path | None:
    """Next to the shortcut, or where ENCVault was last time (also on another drive letter)."""
    here = me().parent
    for p in [here, *list(here.parents)[:3]]:
        if valid(p, exe):
            return p
    remembered = [Path(x) for x in load_cache().get("folders", []) if isinstance(x, str)]
    for p in remembered:
        if valid(p, exe):
            return p
    for p in remembered:
        if IS_NT and p.drive:
            for d in drives():
                if valid(d / p.relative_to(p.anchor), exe):
                    return d / p.relative_to(p.anchor)
    for p in _children(here):
        if valid(p, exe):
            return p
    return None


def _walk(root: Path, depth: int, exe: str, stop, seen: set, report):
    todo = deque([(root, 0)])
    while todo:
        p, d = todo.popleft()
        if stop():
            return
        k = os.path.normcase(str(p))
        if k in seen:
            continue
        report(str(p))
        if valid(p, exe):
            yield p
            continue
        if d < depth:
            todo += [(q, d + 1) for q in _children(p) if q.name.lower() not in SKIP]
        else:
            continue
        seen.add(k)


def find_wide(exe: str, stop=lambda: False, report=lambda _s: None) -> list[Path]:
    """Usual places first; whole drives only if nothing turned up there."""
    home, seen, hits = Path.home(), set(), []
    near = [*(Path(x).parent for x in load_cache().get("folders", []) if isinstance(x, str)), me().parent.parent,
            home / "Desktop", home / "Documents", home / "Downloads", home / "OneDrive", home, *drives()]
    for r in near:
        hits += [h for h in _walk(r, 2, exe, stop, seen, report) if h not in hits]
    if not hits:
        for r in drives():
            hits += [h for h in _walk(r, 40, exe, stop, set(), report) if h not in hits]
            if hits:
                break
    return hits


def start(folder: Path, exe: str) -> None:
    save_cache(folder)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI"))}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"           # a packed program must not inherit this one's environment
    subprocess.Popen([str(folder / exe)], cwd=str(folder), env=env, close_fds=True)


def main() -> int:
    exe = target_name(me())
    hit = find_quick(exe)
    if hit:
        try:
            start(hit, exe)
            return 0
        except OSError as e:
            err = str(e)
    else:
        err = ""
    return ask(exe, err)


def ask(exe: str, err: str) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    root = tk.Tk()
    root.title("Find ENCVault")
    root.geometry("560x250")
    q: queue.Queue = queue.Queue()
    stop = threading.Event()
    state = {"rc": 1}
    msg = tk.StringVar(value=(f"Windows could not start it: {err}\n" if err else "") + "The ENCVault folder was moved. Looking for it…")
    where = tk.StringVar()
    ttk.Label(root, textvariable=msg, wraplength=520, justify="left").pack(anchor="w", padx=16, pady=(14, 4))
    ttk.Label(root, textvariable=where, foreground="#777", wraplength=520).pack(anchor="w", padx=16)
    lb = tk.Listbox(root, height=4)
    lb.pack(fill="both", expand=True, padx=16, pady=8)
    bar = ttk.Frame(root)
    bar.pack(fill="x", padx=16, pady=(0, 12))

    def go(folder: Path):
        try:
            start(folder, exe)
        except OSError as e:
            return messagebox.showerror("ENCVault", f"Could not start {exe}:\n{e}")
        state["rc"] = 0
        stop.set()
        root.destroy()

    def open_sel(*_a):
        if lb.curselection():
            go(Path(lb.get(lb.curselection()[0])))

    def browse():
        d = filedialog.askdirectory(title="Select the ENCVault folder")
        if d:
            if valid(d, exe):
                go(Path(d))
            else:
                messagebox.showwarning("ENCVault", f"That folder does not contain {exe} and its {MANIFEST} file.")

    ob = ttk.Button(bar, text="Open", command=open_sel, state="disabled")
    ob.pack(side="right")
    ttk.Button(bar, text="Choose folder…", command=browse).pack(side="right", padx=6)
    ttk.Button(bar, text="Cancel", command=lambda: (stop.set(), root.destroy())).pack(side="left")
    lb.bind("<Double-1>", open_sel)
    threading.Thread(target=lambda: q.put(("done", find_wide(exe, stop.is_set, lambda s: q.put(("at", s))))), daemon=True).start()

    def poll():
        with contextlib.suppress(queue.Empty):
            for _ in range(2000):
                k, v = q.get_nowait()
                if k == "at":
                    where.set(v[-90:])
                else:
                    where.set("")
                    msg.set("Is this your ENCVault folder? Select it and click Open." if v else
                            "ENCVault was not found. Connect its drive and try again, or choose the folder yourself.")
                    for h in v:
                        lb.insert("end", str(h))
                    if v:
                        lb.selection_set(0)
                        ob.configure(state="normal")
        root.after(80, poll)

    poll()
    root.mainloop()
    return state["rc"]


if __name__ == "__main__":
    sys.exit(main())
