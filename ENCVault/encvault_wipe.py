"""ENCVault uninstaller engine (no GUI): finds, shows and removes EVERYTHING that belongs to ENCVault.

Always offered: programs, the ENCVault folder, and shortcuts wherever they were moved.
Only if the user ticks them (DATA_GROUPS): saved passwords, vault directories, loose vaults and keys, backups, results of the deep scan.
Vault directories that are NOT ticked are unlocked and moved into one zip file, together with the saved passwords (still
encrypted) and with vault data that lies in the ENCVault folder. The zip is read back and compared before anything is deleted; if it cannot be written, nothing happens.
A vault, key or backup that was not listed AND ticked is never lost, even inside a folder that is otherwise removed.
Every target is identified by content (directory ID, file header, build manifest), re-checked immediately before it is
deleted, and links/junctions are never followed.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import encvault_core as core
import encvault_dirs as dirs
import encvault_passwords as passwords
import encvault_store as store

GROUPS = [("program", "The ENCVault programs, settings and history, including this uninstaller"),
          ("cache", "Shortcuts, the Windows app list entry and the location hint in AppData"),
          ("passwords", "Saved passwords of the password manager"),
          ("vault_dirs", "Vault directories, with all vaults and keys inside"),
          ("loose", "Vaults, keys and recovery files saved in other folders"),
          ("backups", "ENCVault backups"),
          ("extras", "Other vaults, keys and ENCVault copies found by the deep scan")]
DATA_GROUPS = ("passwords", "vault_dirs", "loose", "backups", "extras")          # unticked unless the user decides otherwise
DATA_EXTS = (*dirs.ENC_EXTS, ".keyvault", passwords.EXT)
SOURCE_FILES = ("encvault_app.py", "encvault_admin.py", "encvault_uninstall.py", "encvault_launcher.py", "encvault_build.py",
                "encvault_core.py", "encvault_dirs.py", "encvault_tags.py", "encvault_passwords.py", "encvault_passtab.py", "encvault_store.py", "encvault_wipe.py", "encvault_ui.py",
                "encvault_setup.py", "eff_large_wordlist.txt", "requirements.txt", "build.bat", "README.txt", "TERMS.txt",
                "test_core.py", "test_dirs.py", "test_store.py", "test_admin.py", "test_tags.py", "test_passwords.py")
PROGRAMS = ("ENCVault.exe", "ENCVaultAdmin.exe", "ENCVaultUninstall.exe")
INSTALL_REG = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ENCVault3"      # written by ENCVaultSetup.exe


@dataclass
class Target:
    path: Path
    kind: str                       # dir | file | datafile | passwords | backup | program | shortcut | hint | registry
    ident: str = ""                 # directory ID / backup ID / build ID
    note: str = ""
    foreign: list = field(default_factory=list)
    other: str = ""                 # vault directory that another ENCVault copy on this computer uses: never unlocked or moved

    def __str__(self):
        return f"{self.path}" + (f"   ({self.note})" if self.note else "")


@dataclass
class Plan:
    groups: dict
    skipped: list
    whole_folder: bool = True


# ----------------------------------------------------------------------------- safety
def is_protected_location(p) -> bool:
    """Folders that must never be removed as a whole, even if somebody unpacked ENCVault straight into them."""
    p = Path(os.path.abspath(p))
    if p == Path(p.anchor):
        return True
    home = Path.home()
    prot = {home, *home.parents, *(home / n for n in ("Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos",
                                                      "OneDrive", "AppData", "AppData/Local", "AppData/Roaming"))}
    for v in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "PUBLIC", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
              "TEMP", "OneDrive"):
        if os.environ.get(v):
            prot.add(Path(os.environ[v]))
            if v in ("SystemRoot",):
                if dirs.is_within(p, os.environ[v]):
                    return True
    if p.name.lower() in ("desktop", "documents", "downloads"):
        return True
    return core._norm(p) in {core._norm(x) for x in prot}


def read_manifest(folder) -> Optional[dict]:
    try:
        m = json.loads((Path(folder) / core.MANIFEST_NAME).read_text(encoding="utf-8"))
        return m if m.get("magic") == "ENCVMANIFEST" and m.get("build_id") else None
    except (OSError, ValueError, AttributeError):
        return None


def _ours(p: Path) -> bool:
    """In a shared folder, common names such as README.txt only count when the text is really ENCVault's."""
    if p.name == "eff_large_wordlist.txt":
        return True
    try:
        head = p.read_bytes()[:4096].lower()
    except OSError:
        return False
    return b"encv" in head or b"encadmin" in head or b"customtkinter" in head


def _is_enc_file(p: Path) -> bool:
    try:
        return p.is_file() and not core.is_reparse(p) and dirs.describe_file(p)[1]["valid"]
    except OSError:
        return False


def data_inside(root) -> list[Path]:
    """Every vault directory, backup, vault and key below root (by name as well, so damaged ones count too)."""
    out: list[Path] = []
    if not Path(root).is_dir():
        return out
    for r, sub, files in os.walk(root, followlinks=False):
        rp = Path(r)
        if dirs.LOCK_FILE in files or store.BACKUP_MANIFEST in files:
            out.append(rp)
            sub[:] = []
            continue
        sub[:] = [d for d in sub if not core.is_reparse(rp / d)]
        out += [rp / f for f in files if f.lower().endswith(DATA_EXTS)]
    return out


# ----------------------------------------------------------------------------- planning
def _count(folder: Path) -> str:
    n = {"v": 0, "k": 0, "o": 0}
    for _r, _d, files in os.walk(folder, followlinks=False):
        for f in files:
            low = f.lower()
            n["v" if low.endswith(".encvault") else "k" if low.endswith((".enckey", ".encrec")) else "o"] += 1
    return f"{n['v']} vault(s), {n['k']} key(s), {n['o']} other file(s)"


def _dir_target(path: Path, ident: str) -> Target:
    return Target(path, "dir", ident, _count(path), dirs.foreign_files(path))


def _program_foreign(root: Path, skip: list[Path]) -> list[Path]:
    """Files in the ENCVault folder that are not part of ENCVault (they go too, but are listed and confirmed)."""
    own = {n.lower() for n in (*PROGRAMS, *SOURCE_FILES, core.ADMIN_FILE_NAME, core.MANIFEST_NAME)}
    out = []
    for r, sub, files in os.walk(root, followlinks=False):
        rp = Path(r)
        if rp == core.APP_DIR or any(dirs.is_within(rp, s) for s in skip) or (rp / dirs.LOCK_FILE).exists() or (rp / store.BACKUP_MANIFEST).exists():
            sub[:] = []
            continue
        sub[:] = [d for d in sub if not core.is_reparse(rp / d) and d != "__pycache__"]
        for f in files:
            low = f.lower()
            if (rp == root and low in own) or low.endswith(DATA_EXTS) or low.startswith(core.LAUNCHER_PREFIX.lower()) \
                    or (rp.name == core.SHORTCUT_DIR_NAME and low.endswith(".txt")):
                continue
            out.append(rp / f)
    return out


def _other_copies(more=()) -> dict[str, str]:
    """{directory ID: folder} of the vault directories that other ENCVault copies on this computer have in their list."""
    cand = [Path(p) for p in more]
    with contextlib.suppress(OSError, ValueError, AttributeError):
        doc = json.loads((core.host_cache_dir() / "locations.json").read_text(encoding="utf-8"))
        cand += [Path(p) for p in doc.get("folders", []) if isinstance(p, str)]
    with contextlib.suppress(OSError):
        cand += [p for p in core.PROGRAM_DIR.parent.iterdir() if p.is_dir()]
    out: dict[str, str] = {}
    for f in cand:
        if core._norm(f) != core._norm(core.PROGRAM_DIR) and read_manifest(f):
            with contextlib.suppress(OSError, ValueError, AttributeError):
                for r in dirs._parse_registry(f / core.APP_DIR.name / core.CONFIG.name):
                    out.setdefault(r["id"], str(f))
    return out


def _mark_others(targets: list[Target], others: dict[str, str]) -> None:
    for t in targets:
        if t.kind == "dir" and not t.other and t.ident in others:
            t.other = others[t.ident]
            t.note += f"; also used by the ENCVault in {t.other}"


def build_plan() -> Plan:
    g: dict = {k: [] for k, _ in GROUPS}
    skipped = []
    seen: set[str] = set()

    def add(group, t: Target):
        n = core._norm(t.path)
        if n not in seen:
            seen.add(n)
            g[group].append(t)

    if passwords.store_path().is_file():
        add("passwords", Target(passwords.store_path(), "passwords", note="encrypted, opens with your admin passkey or pattern"))
    for e in dirs.load_registry():
        code, why = dirs.dir_status(e)
        if code == "ok":
            add("vault_dirs", _dir_target(Path(e["path"]), e["id"]))
        elif code == "moved":
            add("vault_dirs", _dir_target(Path(why), e["id"]))
        else:
            skipped.append(f"{e['name']}: {e['path']}  ({dirs.STATUS_TEXT.get(code, code)} - use the deep scan, or connect the drive)")
    for root in (core.PROGRAM_DIR, core.PROGRAM_DIR.parent):            # unregistered directories lying next to the programs
        with contextlib.suppress(OSError):
            for p in root.iterdir():
                if p.is_dir() and p.name.startswith(".") and not core.is_reparse(p) and dirs.dir_id_at(p):
                    add("vault_dirs", _dir_target(p, dirs.dir_id_at(p)))
    vd = [t.path for t in g["vault_dirs"]]
    for p in store.known_loose_files():
        if _is_enc_file(p) and not any(dirs.is_within(p, d) for d in vd):
            add("loose", Target(p, "file"))
    if not is_protected_location(core.PROGRAM_DIR):                     # nothing may vanish unlisted
        for p in data_inside(core.PROGRAM_DIR):
            if any(dirs.is_within(p, d) for d in vd):
                continue
            if (p / dirs.LOCK_FILE).is_file():                          # ident None = its lock file is damaged
                add("vault_dirs", _dir_target(p, dirs.dir_id_at(p)))
            elif (p / store.BACKUP_MANIFEST).is_file():
                with contextlib.suppress(core.EncVaultError):
                    add("backups", Target(p, "backup", store.read_backup(p)["id"], _count(p)))
            elif p.is_file():
                add("loose", Target(p, "datafile"))
    for b in store._load_db():
        p = Path(b["path"])
        with contextlib.suppress(core.EncVaultError):
            if store.read_backup(p)["id"] == b["id"]:
                add("backups", Target(p, "backup", b["id"], _count(p)))
    for p in moved_shortcuts():
        add("cache", Target(p, "shortcut", note="moved shortcut"))
    c = core.host_cache_dir() / "locations.json"                         # only this file: ENCVault 2.x used the same folder
    if c.is_file():
        add("cache", Target(c, "hint", note="location hint"))
    if core.IS_NT:
        import winreg
        with contextlib.suppress(OSError):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INSTALL_REG) as k:
                if core._norm(winreg.QueryValueEx(k, "InstallLocation")[0]) == core._norm(core.PROGRAM_DIR):
                    g["cache"].append(Target(Path("HKCU") / INSTALL_REG, "registry", INSTALL_REG, "Windows app list entry"))
    _mark_others(g["vault_dirs"], _other_copies())
    man = read_manifest(core.PROGRAM_DIR)
    whole = bool(man) and not is_protected_location(core.PROGRAM_DIR)
    g["program"].append(Target(core.PROGRAM_DIR, "program", (man or {}).get("build_id", ""),
                               "the whole folder" if whole else "only ENCVault's own files - this is a shared or source folder",
                               _program_foreign(core.PROGRAM_DIR, vd) if whole else []))
    return Plan(g, skipped, whole)


def moved_shortcuts() -> list[Path]:
    try:
        doc = json.loads((core.host_cache_dir() / "locations.json").read_text(encoding="utf-8"))
        ps = [Path(p) for p in doc.get("shortcuts", []) if isinstance(p, str)]
    except (OSError, ValueError, AttributeError):
        return []
    return [p for p in ps if _is_launcher(p) and not dirs.is_within(p, core.PROGRAM_DIR)]


def _is_launcher(p: Path) -> bool:
    return p.is_file() and p.name.lower().startswith(core.LAUNCHER_PREFIX.lower()) and p.suffix.lower() == ".exe"


def add_scan(plan: Plan, res: dict) -> int:
    known = {core._norm(t.path) for ts in plan.groups.values() for t in ts}
    cover = [t.path for k in ("vault_dirs", "backups") for t in plan.groups[k] if t.kind != "registry"]
    if plan.whole_folder:
        cover.append(core.PROGRAM_DIR)
    n = 0
    for d in res["dirs"]:
        if core._norm(d["path"]) not in known and not any(dirs.is_within(d["path"], c) for c in cover):
            plan.groups["extras"].append(_dir_target(d["path"], d["id"]))
            cover.append(d["path"])
            n += 1
    for p in [r["path"] for k in ("vaults", "keys", "recovery") for r in res[k]]:
        if core._norm(p) not in known and not any(dirs.is_within(p, c) for c in cover):
            plan.groups["extras"].append(Target(p, "file"))
            n += 1
    copies = [d for d in res["programs"] if read_manifest(d)]            # another ENCVault keeps its own shortcuts
    for p in res["launchers"]:
        if core._norm(p) not in known and _is_launcher(p) and not any(dirs.is_within(p, c) for c in (*cover, *copies)):
            plan.groups["cache"].append(Target(p, "shortcut", note="shortcut"))
            n += 1
    for d in res["programs"]:
        man = read_manifest(d)
        if man and core._norm(d) != core._norm(core.PROGRAM_DIR) and not is_protected_location(d) and not any(dirs.is_within(d, c) for c in cover):
            plan.groups["extras"].append(Target(d, "program", man["build_id"], "another ENCVault copy", _program_foreign(d, [])))
            n += 1
    _mark_others(plan.groups["vault_dirs"] + plan.groups["extras"], _other_copies(res["programs"]))
    return n


def to_zip(plan: Plan, groups: set) -> list[Target]:
    """What is moved into the zip: every vault directory that is not ticked (unlocked), the saved passwords (still encrypted),
    and - because the ENCVault folder disappears - other vault data in that folder. Vaults, keys and backups in other folders stay where they are."""
    if "program" not in groups:
        return []
    out = [t for k in ("passwords", "vault_dirs", "extras") if k not in groups for t in plan.groups[k] if t.kind in ("dir", "passwords") and not t.other]
    if plan.whole_folder:
        out += [t for k in ("loose", "backups") if k not in groups for t in plan.groups[k] if dirs.is_within(t.path, core.PROGRAM_DIR)]
    return [t for t in out if not any(t is not o and dirs.is_within(t.path, o.path) for o in out)]


def stays(plan: Plan, groups: set) -> list[Target]:
    """Vault data that is neither deleted nor moved into the zip."""
    z = to_zip(plan, groups)
    return [t for k in DATA_GROUPS if k not in groups for t in plan.groups[k] if not any(dirs.is_within(t.path, o.path) for o in z)]


def kept_inside(plan: Plan, groups: set) -> list[Path]:
    """Vault data that stays in the ENCVault folder. Then that folder stays, with everything foreign in it."""
    return [t.path for t in stays(plan, groups) if dirs.is_within(t.path, core.PROGRAM_DIR)]


def foreign_in(plan: Plan, groups: set) -> list[Path]:
    folder_stays = bool(kept_inside(plan, groups))
    return [f for k in groups for t in plan.groups[k] for f in t.foreign if not (k == "program" and folder_stays)]


def plain_in_zip(plan: Plan, groups: set) -> list[Path]:
    """Files in the zip that ENCVault did not encrypt: anybody who opens the zip can read them."""
    return [f for t in to_zip(plan, groups) for f in t.foreign]


def count_data(plan: Plan, groups: set) -> int:
    return sum(len(plan.groups[k]) for k in DATA_GROUPS if k in groups)


def manifest_text(plan: Plan, groups: set, zip_to=None) -> str:
    """Exactly what would happen (dry run)."""
    L = [f"ENCVault uninstall list  {core._now_utc()}", ""]
    goes, moved = set(foreign_in(plan, groups)), to_zip(plan, groups)
    if moved:
        L += [("[UNLOCK AND MOVE INTO ONE ZIP FILE]" if any(t.kind == "dir" for t in moved) else "[MOVE INTO ONE ZIP FILE]") + (f"  {zip_to}" if zip_to else "")]
        for t in moved:
            L.append(f"    {t}")
            L += [f"        not encrypted, readable in the zip: {f}" for f in t.foreign]
        L.append("")
    for k, label in GROUPS:
        rest = [t for t in plan.groups[k] if k in groups or not any(t is m or dirs.is_within(t.path, m.path) for m in moved)]
        if plan.groups[k] and not rest:
            continue                                                    # completely in the zip
        L.append(f"[{'DELETE' if k in groups and rest else 'stays where it is' if rest else 'nothing found'}] {label}")
        for t in rest:
            L.append(f"    {t.path}   (programs, settings and history; the folder stays because of the vaults in it)"
                     if k == "program" and k in groups and kept_inside(plan, groups) else f"    {t}")
            L += [f"        not an ENCVault file: {f}" for f in t.foreign if k not in groups or f in goes]
    if plan.skipped:
        L += ["", "Not reachable, stays locked where it is:"] + [f"    {s}" for s in plan.skipped]
    return "\n".join(L) + "\n"


# ----------------------------------------------------------------------------- one zip file for the directories that are kept
ZIP_OTHER = "Other files from the ENCVault folder"
ZIP_NOTE = """YOUR ENCVAULT DATA
==================
ENCVault was uninstalled on {date}. This was put into this zip file:

{names}
{passwords}
VAULT DIRECTORIES, VAULTS AND KEYS
- Vault directories were unlocked. The directory passwords are no longer needed. Anybody who has this zip file can see the folders and the file names.
- Vaults (.encvault) are still encrypted. To open one you need its key (.enckey) AND the password of that file.
- If a vault and its key are both in here, only the password protects it. Keep this zip file in a safe place.
- Files that ENCVault did not encrypt can be read by anybody.

OPEN A VAULT AGAIN
  1. Right-click the zip file > Extract All.
  2. Install ENCVault again and open the Decrypt tab.
  3. Choose the .encvault file and enter its password. The key next to it is found automatically.

LOCK THE FILES AGAIN
  In ENCVault: Library > New directory, then Import files. Afterwards delete the extracted folder and this zip file.
"""
ZIP_PASSWORDS = """
SAVED PASSWORDS
- "Saved passwords.encpass" holds the passwords from the Passwords tab. It is still encrypted.
- Only the admin passkey or pattern you had BEFORE uninstalling opens it. Do not lose it: nobody can reset it.
- To use them again: extract the zip file, install ENCVault, open the Passwords tab with your new admin passkey, choose
  Import, select "Saved passwords.encpass" and enter the OLD admin passkey or pattern.
"""


def desktop_dir() -> Path:
    home = Path(os.environ.get("USERPROFILE") or Path.home())
    desk = home / "Desktop"
    if core.IS_NT:                                                      # it may have been moved, for example into OneDrive
        import winreg
        with contextlib.suppress(OSError):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                desk = Path(os.path.expandvars(winreg.QueryValueEx(k, "Desktop")[0]))
    return desk


def is_synced(p) -> bool:
    """OneDrive folder: a zip file saved there is uploaded."""
    roots = [os.environ[v] for v in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial") if os.environ.get(v)]
    return any(dirs.is_within(p, r) for r in roots) or any(x.lower().startswith("onedrive") for x in Path(p).parts)


def default_zip() -> Path:
    """The Desktop, unless OneDrive uploads it. Then the user's own folder."""
    d = desktop_dir()
    if is_synced(d) or not d.is_dir():
        d = Path(os.environ.get("USERPROFILE") or Path.home())
    return core.unique_path(d / f"ENCVault directories {time.strftime('%Y-%m-%d')}.zip")


def zip_problem(dest, plan: Plan, groups: set) -> Optional[str]:
    """Why this place cannot be used for the zip file, or None."""
    dest = Path(dest)
    if not dest.is_absolute() or not dest.parent.is_dir():
        return "Choose an existing folder for the zip file."
    if dest.exists():
        return "A file with this name already exists. Choose another name."
    going = [t.path for k in groups for t in plan.groups[k] if t.kind in ("dir", "backup") or (k != "program" and t.kind == "program")]
    if any(dirs.is_within(dest, p) for p in (*going, *(t.path for t in plan.groups["vault_dirs"] + plan.groups["extras"] if t.kind == "dir"))) \
            or (plan.whole_folder and dirs.is_within(dest, core.PROGRAM_DIR)):
        return "This folder is removed or locked. Choose a place outside the ENCVault folder and outside the vault directories."
    try:
        need = sum(st.st_size for _p, _a, st in _zip_list(plan, groups) if st)
        core.ensure_space([(dest.parent, need + (need >> 8) + (1 << 20))])
        return None
    except (core.EncVaultError, OSError) as e:
        return str(e)


def _zip_list(plan: Plan, groups: set) -> list[tuple[Path, str, Optional[os.stat_result]]]:
    """(source, name in the zip, stat or None for a folder). Raises instead of leaving anything out."""
    def fail(e):
        raise e

    out, used = [], {ZIP_OTHER.lower(), passwords.EXPORT_NAME.lower()}
    ticked = [t.path for k in DATA_GROUPS if k in groups for t in plan.groups[k]]          # deleted, so not copied either
    for t in to_zip(plan, groups):
        if not t.path.exists():
            raise core.EncVaultError(f"{t.path} is no longer there. Start the uninstaller again.")
        if t.kind == "dir":
            try:
                name = dirs.read_dir_lock(t.path).name
            except core.EncVaultError:
                name = t.path.name.lstrip(".").removesuffix(".vault")
            stem = base = core.sanitize_filename(name) or "directory"
            n = 1
            while base.lower() in used:
                n += 1
                base = f"{stem} ({n})"
            used.add(base.lower())
        elif t.kind == "passwords":
            base = passwords.EXPORT_NAME
        else:
            base = f"{ZIP_OTHER}/{t.path.relative_to(core.PROGRAM_DIR).as_posix()}"
        if t.path.is_file():
            out.append((t.path, base, t.path.stat()))
            continue
        for r, sub, files in os.walk(t.path, followlinks=False, onerror=fail):
            rp = Path(r)
            for x in (*sub, *files):
                if core.is_reparse(rp / x):
                    raise core.EncVaultError(f"{rp / x} is a link to another place. Move it out of the vault directory first.")
            sub[:] = [d for d in sub if not any(core._norm(rp / d) == core._norm(q) for q in ticked)]
            rel = rp.relative_to(t.path).as_posix()
            here = base if rel == "." else f"{base}/{rel}"
            out.append((rp, here + "/", None))
            for f in files:
                if t.kind == "dir" and rp == t.path and f in (dirs.LOCK_FILE, dirs.README_NAME):
                    continue                                            # unlocked: no lock file, no "protected" note
                if not any(core._norm(rp / f) == core._norm(q) for q in ticked):
                    out.append((rp / f, f"{here}/{f}", (rp / f).stat()))
    return out


def _state(items) -> dict:
    return {core._norm(p): (st.st_size, st.st_mtime_ns) if st else None for p, _a, st in items}


def make_zip(plan: Plan, groups: set, dest, progress: Callable[[float, str], None] = core._noop) -> dict:
    """Write, close, read back and compare. The final name only appears when every file matched. Deletes nothing."""
    dest = Path(dest)
    why = zip_problem(dest, plan, groups)
    if why:
        raise core.EncVaultError(why)
    for t in to_zip(plan, groups):
        why = _still_same(t)
        if why:
            raise core.EncVaultError(f"{t.path}: {why}. Start the uninstaller again.")
    items = _zip_list(plan, groups)
    total, done = 2 * sum(st.st_size for _p, _a, st in items if st) or 1, 0
    tmp, sums = dest.with_name(dest.name + ".part"), {}
    if tmp.exists():
        raise core.EncVaultError(f"{tmp} is left over from an earlier attempt. Delete it or choose another name.")
    try:
        with open(tmp, "xb") as f:
            with zipfile.ZipFile(f, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
                tops = sorted({a.split("/")[0] for _p, a, _s in items}, key=str.lower)
                z.writestr("HOW TO OPEN.txt", ZIP_NOTE.format(date=time.strftime("%Y-%m-%d"), names="\n".join(f"    {n}" for n in tops),
                                                                  passwords=ZIP_PASSWORDS if passwords.EXPORT_NAME in tops else "")
                           .replace("\n", "\r\n").encode("utf-8-sig"))
                for p, arc, st in items:
                    if st is None:
                        zi = zipfile.ZipInfo(arc, time.localtime()[:6])
                        zi.external_attr = 0o40755 << 16 | 0x10             # a folder
                        z.writestr(zi, b"")
                        continue
                    zi, h = zipfile.ZipInfo.from_file(p, arc, strict_timestamps=False), hashlib.sha256()
                    with open(p, "rb") as src, z.open(zi, "w", force_zip64=st.st_size >= 1 << 31) as out:
                        while buf := src.read(1 << 20):
                            out.write(buf)
                            h.update(buf)
                            done += len(buf)
                            progress(done / total, f"Copying {p.name}")
                    sums[arc] = h.digest()
            f.flush()
            os.fsync(f.fileno())
        with zipfile.ZipFile(tmp) as z:
            names = z.namelist()
            if sorted(names) != sorted(["HOW TO OPEN.txt", *(a for _p, a, _s in items)]):
                raise core.EncVaultError("The zip file is incomplete.")
            for arc, want in sums.items():
                h = hashlib.sha256()
                with z.open(arc) as src:
                    while buf := src.read(1 << 20):
                        h.update(buf)
                        done += len(buf)
                        progress(done / total, f"Checking {arc.rsplit('/', 1)[-1]}")
                if h.digest() != want:
                    raise core.EncVaultError(f"{arc} was not written correctly.")
        if _state(_zip_list(plan, groups)) != _state(items):
            raise core.EncVaultError("A vault directory was changed in the meantime.")
        if dest.exists():
            raise core.EncVaultError(f"{dest} already exists.")
        os.rename(tmp, dest)
    except BaseException as e:
        with contextlib.suppress(OSError):
            tmp.unlink()
        if isinstance(e, (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, RuntimeError)):
            raise core.EncVaultError(f"The zip file could not be written: {e}") from e
        raise
    return {"path": dest, "files": len(sums), "state": _state(items)}


# ----------------------------------------------------------------------------- execution
def _still_same(t: Target) -> Optional[str]:
    """Re-check the target right before deletion. Returns a reason to refuse, or None."""
    if t.kind == "registry":
        return None
    if core.is_reparse(t.path):
        return "it is now a link to somewhere else"
    if not t.path.exists():
        return "it no longer exists"
    if t.kind == "dir" and dirs.dir_id_at(t.path) != t.ident:
        return "a different directory is now at this place"
    if t.kind == "file" and not _is_enc_file(t.path):
        return "it is no longer an ENCVault file"
    if t.kind in ("datafile", "passwords") and not (t.path.is_file() and t.path.suffix.lower() in DATA_EXTS):
        return "it is no longer an ENCVault file"
    if t.kind == "shortcut" and not _is_launcher(t.path):
        return "it is not a shortcut of ENCVault"
    if t.kind == "backup":
        try:
            if store.read_backup(t.path)["id"] != t.ident:
                return "a different backup is now at this place"
        except core.EncVaultError as e:
            return str(e)
    if t.kind == "program" and t.ident and (read_manifest(t.path) or {}).get("build_id") != t.ident:
        return "a different program folder is now at this place"
    if t.kind in ("dir", "backup") and is_protected_location(t.path):
        return "it is a system or personal folder"
    return None


def execute(plan: Plan, groups: set, progress: Callable[[float, str], None] = core._noop,
            running_exe: Optional[Path] = None, zip_to=None) -> dict:
    """The zip file first (if that fails, nothing at all was removed), then vault data, and the ENCVault folder last, so that
    an interrupted uninstall can simply be started again."""
    rep: dict = {"deleted": 0, "kept": [], "errors": [], "refused": [], "helper": False, "zip": None, "zipped": 0}
    moved = to_zip(plan, groups)
    if moved:
        if not zip_to:
            raise core.EncVaultError("No place was chosen for the zip file.")
        z = make_zip(plan, groups, zip_to, lambda f, text: progress(f * 0.9, text))
        rep["zip"], rep["zipped"] = z["path"], z["files"]
        for t in moved:                                                 # every byte of it is safely in the zip now
            progress(0.9, f"Unlocking {t.path}")
            if t.kind in ("dir", "backup"):
                _unprotect_all(t.path)
            core.delete_tree(t.path, rep)
    order = [k for k in (*DATA_GROUPS, "cache") if k in groups]
    todo = [(k, t) for k in order for t in plan.groups[k]]
    for i, (k, t) in enumerate(todo):
        progress(i / (len(todo) + 1), f"Removing {t.path}")
        why = _still_same(t)
        if why:
            if "no longer exists" not in why:
                rep["refused"].append(f"{t.path}: {why}")
            continue
        _remove(t, rep)
    if "program" in groups:
        progress(len(todo) / (len(todo) + 1), "Removing the ENCVault folder")
        _remove_program(plan, rep, running_exe)
    progress(1.0, "Done")
    return rep


def _wipe(path: Path, rep: dict) -> None:
    """Remove a program/settings folder, but never vault data that is still in it: whatever was ticked is gone by now."""
    left = data_inside(path) if path.is_dir() and not core.is_reparse(path) else []
    core.delete_tree(path, rep, keep=left)
    rep["kept"] += [f"{p}  (vault data - kept)" for p in left]


def _remove(t: Target, rep: dict) -> None:
    if t.kind == "registry":
        import winreg
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, t.ident)
            rep["deleted"] += 1
        except OSError as e:
            rep["errors"].append(f"registry: {e}")
        return
    parent = t.path.parent
    if t.kind == "program":
        _wipe(t.path, rep)
    else:
        if t.kind in ("dir", "backup"):
            _unprotect_all(t.path)
        core.delete_tree(t.path, rep)
    if t.kind in ("shortcut", "hint", "file", "datafile", "backup") and not is_protected_location(parent) and not dirs.is_within(core.PROGRAM_DIR, parent):
        with contextlib.suppress(OSError):
            parent.rmdir()                                       # works only if the folder is empty now
            rep["deleted"] += 1


def _unprotect_all(root: Path) -> None:
    if core.IS_NT:
        for r, sub, files in os.walk(root, followlinks=False):
            sub[:] = [d for d in sub if not core.is_reparse(Path(r) / d)]
            if dirs.LOCK_FILE in files:
                dirs.unprotect_dir(r)


def _remove_program(plan: Plan, rep: dict, exe: Optional[Path]) -> None:
    root = core.PROGRAM_DIR
    t = plan.groups["program"][0]
    why = _still_same(t)
    if why:
        rep["refused"].append(f"{root}: {why}")
        return
    running = exe if exe and dirs.is_within(exe, root) else None
    left = [] if is_protected_location(root) else data_inside(root)             # not ticked, so it stays
    whole = plan.whole_folder and not left and not is_protected_location(root)
    if whole:
        for p in sorted(root.iterdir(), key=lambda q: q.name == core.ADMIN_FILE_NAME):        # admin file last
            if running and core._norm(p) == core._norm(running):
                continue
            core.delete_tree(p, rep)
    else:
        own = [root / n for n in (*PROGRAMS, *(SOURCE_FILES if not plan.whole_folder else ("README.txt", "TERMS.txt")),
                                  core.MANIFEST_NAME, core.ADMIN_FILE_NAME)]
        own += [core.APP_DIR, root / core.SHORTCUT_DIR_NAME, root / "__pycache__"]
        for p in own:
            if p.exists() and (p.is_dir() or p.suffix == ".exe" or _ours(p)) and not (running and core._norm(p) == core._norm(running)):
                core.delete_tree(p, rep, keep=left)
        rep["kept"] += [f"{k}  (vault data - kept)" for k in left]
    if core._norm(core.APP_DIR) == core._norm(core.fallback_data_dir()) and core.APP_DIR.exists():
        core.delete_tree(core.APP_DIR, rep, keep=data_inside(core.APP_DIR))
        with contextlib.suppress(OSError):
            core.APP_DIR.parent.rmdir()                          # only if ENCVault 2.x has nothing in it
    if running:
        rep["helper"] = start_cleanup_helper(running, root, whole)
        if not rep["helper"]:
            rep["errors"].append(f"{running}: delete this file by hand (the clean-up helper could not start)")
    elif not is_protected_location(root):
        with contextlib.suppress(OSError):
            os.rmdir(root)
            rep["deleted"] += 1


HELPER = """@echo off
cd /d "%SystemRoot%"
setlocal EnableDelayedExpansion
set /a n=0
:again
set /a n+=1
if exist "!ENCV_EXE!" del /f /q /a "!ENCV_EXE!" >nul 2>nul
if "!ENCV_WHOLE!"=="1" (rmdir /s /q "!ENCV_DIR!" >nul 2>nul) else (rmdir "!ENCV_DIR!" >nul 2>nul)
if exist "!ENCV_EXE!" goto wait
if not exist "!ENCV_DIR!\\" goto done
if not "!ENCV_WHOLE!"=="1" goto done
:wait
if !n! GEQ 21600 goto done
ping -n 2 127.0.0.1 >nul
goto again
:done
endlocal
del /f /q "%~f0"
"""


def start_cleanup_helper(exe: Path, folder: Path, whole: bool) -> bool:
    """Windows cannot delete a running program. A small script outside the folder waits until this program has closed,
    removes the .exe and the folder, and then deletes itself. Paths travel in environment variables, so spaces,
    '&', '%' and non-English letters in folder names are safe."""
    if not core.IS_NT:
        return False
    if whole and (is_protected_location(folder) or not dirs.is_within(exe, folder)):
        return False
    try:
        fd, name = tempfile.mkstemp(prefix="encvault-cleanup-", suffix=".cmd")
        with os.fdopen(fd, "wb") as f:
            f.write(HELPER.replace("\n", "\r\n").encode("ascii"))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI", "PYINSTALLER"))}
        env.update(ENCV_EXE=str(exe), ENCV_DIR=str(folder), ENCV_WHOLE="1" if whole else "0")
        comspec = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
        subprocess.Popen([comspec, "/d", "/c", name], env=env, cwd=os.environ.get("SystemRoot") or None, close_fds=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=0x08000000 | 0x00000200)
        os.chdir(os.environ.get("SystemRoot") or "C:\\")          # do not hold the folder open ourselves
        return True
    except OSError:
        return False


def running_exe() -> Optional[Path]:
    return Path(sys.executable) if getattr(sys, "frozen", False) else None
