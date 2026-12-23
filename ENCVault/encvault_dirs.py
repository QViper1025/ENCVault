"""ENCVault vault directories: hidden password-locked folders, their registry, relocation and scanning.

Identity model: a directory IS its random 128-bit ID (inside .vaultlock).  The path in the registry is only the
last place it was seen and is re-verified against the ID every time it is used.

Protection model: the encryption of the files is the security boundary.  Hidden/system attributes and the Windows
"deny delete" entry only prevent accidents, and what they really achieve is probed and reported, never assumed.
"""
from __future__ import annotations

import contextlib
import ctypes
import json
import os
import re
import secrets
import shutil
import string
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional

import encvault_core as core
import encvault_tags as tags
from encvault_core import (AESGCM, EncVaultError, FormatError, InvalidTag, IS_NT, KdfParams, WrongPasswordError)

DIR_PASSWORD_MIN = 10
LOCK_FILE = ".vaultlock"
README_NAME = "!PROTECTED-ENCVAULT-DIRECTORY.txt"
DIR_KDF = KdfParams(128 * 1024, 3, 4)
SCHEMA = 3
ENC_EXTS = (".encvault", ".enckey", ".encrec")
_README = ("This is a protected ENCVault vault directory.\r\n"
           "DO NOT DELETE, MOVE OR EDIT IT. Deleting it destroys the encrypted vaults and key files inside.\r\n"
           "Use ENCVault (Library tab -> Purge) to remove it; a password is required.\r\n")
_EVERYONE = "*S-1-1-0"


# ----------------------------------------------------------------------------- Windows protection (verified)
@dataclass
class Protection:
    level: str          # full | contents | hidden | none | unsupported
    detail: str

    @property
    def deletion_blocked(self) -> bool:
        return self.level in ("full", "contents")


def _icacls(*args: str) -> bool:
    if not IS_NT:
        return False
    try:
        r = subprocess.run(["icacls", *args], capture_output=True, timeout=60, creationflags=0x08000000)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def delete_allowed(path) -> Optional[bool]:
    """Ask Windows itself: would deleting/moving this item be permitted? (opens it with DELETE access, changes nothing)"""
    if not IS_NT:
        return None
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                              wintypes.DWORD, wintypes.HANDLE]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k.CreateFileW(str(path), 0x00010000, 7, None, 3, 0x02000000 | 0x00200000, None)
    if h is None or h == wintypes.HANDLE(-1).value:
        return False if ctypes.get_last_error() == 5 else None
    k.CloseHandle(h)
    return True


def protection_state(path) -> Protection:
    path = Path(path)
    if not IS_NT:
        return Protection("unsupported", "Delete protection exists only on Windows.")
    a = core._get_attrs(path)
    hidden = a not in (-1, 0xFFFFFFFF) and bool(a & core.FA_HIDDEN)
    top, inside = delete_allowed(path), delete_allowed(path / LOCK_FILE)
    if inside is False and top is False:
        return Protection("full", "Windows refuses to delete or move the folder and its contents.")
    if inside is False:
        return Protection("contents", "Windows refuses to delete the files inside. The folder itself can still be moved "
                                      "(for example to the Recycle Bin, from where it can be restored).")
    if hidden:
        return Protection("hidden", "The folder is hidden, but Windows would allow it to be deleted here "
                                    "(this drive or account does not support the delete block).")
    return Protection("none", "The folder is neither hidden nor delete-protected.")


def protect_dir(path) -> Protection:
    """Hide the directory and deny DELETE to everyone, then read back what Windows really enforces."""
    path = Path(path)
    if not (path / LOCK_FILE).is_file() or core.is_reparse(path):
        return Protection("none", "Not an ENCVault directory - left untouched.")
    if IS_NT:
        core._set_attrs(path, add=core.FA_HIDDEN | core.FA_SYSTEM)
        if delete_allowed(path / LOCK_FILE) is not False:        # already blocked -> do not stack entries
            _icacls(str(path), "/deny", f"{_EVERYONE}:(OI)(CI)(DE,DC)", "/C", "/Q")
    return protection_state(path)


def unprotect_dir(path) -> bool:
    """Remove the deny entry ENCVault added to THIS folder (no other permission is touched) and verify the result."""
    if not IS_NT:
        return True
    lock = Path(path) / LOCK_FILE
    if delete_allowed(lock) is not False:
        return True
    _icacls(str(path), "/remove:d", _EVERYONE, "/C", "/Q")
    return delete_allowed(lock) is not False


# ----------------------------------------------------------------------------- lock file
@dataclass
class DirLock:
    dir_id: bytes
    name: str
    params: KdfParams
    salt: bytes
    nonce: bytes
    check: bytes


def _lock_aad(dir_id: bytes, name: str, p: KdfParams) -> bytes:
    return b"ENCVDIR1|" + dir_id + b"|" + name.encode("utf-8") + b"|" + struct.pack(">III", p.memory_kib, p.iterations, p.parallelism)


def read_dir_lock(path) -> DirLock:
    f = Path(path) / LOCK_FILE
    try:
        if f.stat().st_size > 1 << 20:
            raise ValueError
        j = json.loads(f.read_text(encoding="utf-8"))
        if j["magic"] != "ENCVDIR" or j["v"] != 1:
            raise ValueError
        params = KdfParams(int(j["m"]), int(j["t"]), int(j["p"]))
        params.validate()
        lk = DirLock(core._d(j["id"]), str(j["name"]), params, core._d(j["salt"]), core._d(j["nonce"]), core._d(j["check"]))
        if len(lk.dir_id) != 16 or len(lk.nonce) != 12:
            raise ValueError
        return lk
    except FileNotFoundError:
        raise FormatError("This folder is not an ENCVault vault directory (lock file missing).") from None
    except PermissionError:
        raise EncVaultError("Access to this directory was denied by Windows.") from None
    except EncVaultError:
        raise
    except OSError as e:
        raise core.explain_oserror(e) from None
    except Exception:
        raise FormatError("Vault directory lock file is damaged.") from None


def dir_id_at(path) -> Optional[str]:
    try:
        return read_dir_lock(path).dir_id.hex()
    except (EncVaultError, OSError):
        return None


def verify_dir_password(path, password: str) -> DirLock:
    lock = read_dir_lock(path)
    kek = core.derive_kek(password, lock.salt, lock.params)
    try:
        AESGCM(kek).decrypt(lock.nonce, lock.check, _lock_aad(lock.dir_id, lock.name, lock.params))
    except InvalidTag:
        raise WrongPasswordError("Wrong directory password.") from None
    return lock


def _in_appdata(p: Path) -> bool:
    return any(os.environ.get(v) and is_within(p, os.environ[v]) for v in ("LOCALAPPDATA", "APPDATA"))


def create_vault_dir(parent, name: str, password: str) -> Path:
    if len(password) < DIR_PASSWORD_MIN:
        raise EncVaultError(f"The directory password must be at least {DIR_PASSWORD_MIN} characters.")
    clean = re.sub(r"[^\w\- ]", "", name, flags=re.UNICODE).strip()[:60]
    if not clean:
        raise EncVaultError("Enter a name (letters, digits, spaces, - or _).")
    parent = Path(parent)
    if not parent.is_dir():
        raise EncVaultError("The chosen location does not exist.")
    if _in_appdata(parent):
        raise EncVaultError("Choose a location outside AppData.")
    if any((q / LOCK_FILE).exists() for q in (parent, *parent.parents)):
        raise EncVaultError("That location is inside another vault directory. Choose a different one.")
    target = parent / f".{clean}.vault"
    if target.exists():
        raise EncVaultError(f"{target} already exists.")
    dir_id, salt, nonce = secrets.token_bytes(16), secrets.token_bytes(32), secrets.token_bytes(12)
    check = AESGCM(core.derive_kek(password, salt, DIR_KDF)).encrypt(nonce, b"ENCVault directory lock v1",
                                                                    _lock_aad(dir_id, clean, DIR_KDF))
    e = core._e
    payload = {"magic": "ENCVDIR", "v": 1, "id": e(dir_id), "name": clean, "m": DIR_KDF.memory_kib,
               "t": DIR_KDF.iterations, "p": DIR_KDF.parallelism, "salt": e(salt), "nonce": e(nonce), "check": e(check)}
    if core.admin_pub():
        payload["tag"] = e(tags.new_tag(b"ENCTAG|lock|" + dir_id, {
            "kind": "directory", "created_utc": core._now_utc(), "name": clean, "directory": str(target), "location": str(parent)}, "created"))
    try:
        target.mkdir()
    except OSError as ex:
        raise core.explain_oserror(ex) from ex
    try:
        core.atomic_write(target / LOCK_FILE, json.dumps(payload, indent=1).encode())
        (target / README_NAME).write_text(_README, encoding="utf-8", newline="")
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)          # we created it a moment ago; nothing else is in it
        raise
    core._set_attrs(target, add=core.FA_HIDDEN | core.FA_SYSTEM)
    core.admin_log({"event": "create_directory", "name": clean, "directory": str(target)})
    return target


def foreign_files(path) -> list[Path]:
    """Files inside a vault directory that ENCVault did not create."""
    out = []
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs[:] = [d for d in dirs if not core.is_reparse(Path(root) / d)]
        for fn in files:
            p = Path(root) / fn
            if fn not in (LOCK_FILE, README_NAME) and p.suffix.lower() not in (*ENC_EXTS, ".part", ".tmp"):
                out.append(p)
    return out


def purge_vault_dir(path, password: str, expected_id: str) -> dict:
    """Identity and password are both checked immediately before anything is deleted."""
    path = Path(path)
    if core.is_reparse(path):
        raise EncVaultError("This path is a link to another folder - refusing to delete.")
    lock = verify_dir_password(path, password)
    if lock.dir_id.hex() != expected_id:
        raise EncVaultError("A different vault directory is now at this location - nothing was deleted.")
    if core.is_busy(path):
        raise core.BusyError("This directory is being used by a running operation.")
    if not unprotect_dir(path):
        raise EncVaultError("Windows did not release the delete protection of this directory. Nothing was deleted.")
    rep = {"deleted": 0, "kept": [], "errors": []}
    core.delete_tree(path, rep, include_foreign=True)
    core.admin_log({"event": "purge_directory", "name": lock.name, "directory": str(path), "files_removed": rep["deleted"]})
    if rep["errors"]:
        raise EncVaultError("Some items could not be removed (in use?):\n" + "\n".join(rep["errors"][:5]))
    return rep


# ----------------------------------------------------------------------------- registry (schema 3, validated, with backup)
def is_within(child, parent) -> bool:
    c, p = os.path.normcase(os.path.abspath(child)), os.path.normcase(os.path.abspath(parent))
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def _valid_row(r) -> bool:
    return (isinstance(r, dict) and all(isinstance(r.get(k), str) and r[k] for k in ("id", "name", "path"))
            and re.fullmatch(r"[0-9a-f]{32}", r["id"]) is not None)


def _parse_registry(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("dirs"), list) or data.get("schema", 1) > SCHEMA:
        raise ValueError("bad registry")
    return [r for r in data["dirs"] if _valid_row(r)]


def _to_disk(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        r = {k: r[k] for k in ("id", "name", "path", "seen_utc", "noted") if k in r}
        if is_within(r["path"], core.PROGRAM_DIR):              # travels with a portable ENCVault folder
            r["rel"] = os.path.relpath(r["path"], core.PROGRAM_DIR).replace("\\", "/")
        out.append(r)
    return out


def load_registry() -> list[dict]:
    """Damaged registry -> kept aside, last good backup used. Vault contents are never touched by any of this."""
    with core._REG_LOCK:
        cfg, bak = core.CONFIG, core.CONFIG.with_name("config.json.bak")
        rows: list[dict] = []
        try:
            rows = _parse_registry(cfg)
        except FileNotFoundError:
            rows = _import_legacy()
        except (OSError, ValueError, AttributeError):
            with contextlib.suppress(OSError):
                core.safe_rename(cfg, core.unique_path(cfg.with_name(f"config.damaged-{time.strftime('%Y%m%d-%H%M%S')}.json")))
            core.log_error("REGISTRY_DAMAGED", "The directory list was damaged; the last good copy was used.")
            try:
                rows = _parse_registry(bak)
                save_registry(rows)
            except (OSError, ValueError, AttributeError):
                rows = []
        for r in rows:
            rel = r.get("rel")
            if isinstance(rel, str) and rel and not Path(rel).anchor and ".." not in Path(rel).parts:
                here = core.PROGRAM_DIR / rel
                if dir_id_at(here) == r["id"]:
                    r["path"] = str(here)
        return rows


def save_registry(rows: list[dict]) -> None:
    with core._REG_LOCK:
        core.ensure_data_dir()
        doc = json.dumps({"schema": SCHEMA, "dirs": _to_disk([r for r in rows if _valid_row(r)])}, indent=1).encode()
        core.atomic_write(core.CONFIG, doc)
        core.atomic_write(core.CONFIG.with_name("config.json.bak"), doc)


def legacy_data_dirs() -> list[Path]:
    """Where ENCVault 2.x kept its list of directories."""
    base = os.environ.get("LOCALAPPDATA")
    c = [Path(base) / "ENCVault", Path(base) / "Programs" / "ENCVault" / ".encvault"] if base else []
    return [d for d in c if core._norm(d) != core._norm(core.APP_DIR) and (d / "config.json").is_file()]


def _import_legacy() -> list[dict]:
    rows, seen = [], set()
    for d in legacy_data_dirs():
        with contextlib.suppress(OSError, ValueError, AttributeError):
            for r in _parse_registry(d / "config.json"):
                if r["id"] not in seen and dir_id_at(r["path"]) == r["id"]:
                    seen.add(r["id"])
                    rows.append({"id": r["id"], "name": _free_name(r["name"], rows), "path": r["path"]})
    if rows:
        with contextlib.suppress(OSError):
            save_registry(rows)
    return rows


def _free_name(name: str, rows: list[dict]) -> str:
    names, out, n = {r["name"].lower() for r in rows}, name, 1
    while out.lower() in names:
        n += 1
        out = f"{name} ({n})"
    return out


def register_dir(path, replace: bool = False) -> dict:
    """Refuses to switch silently between two copies of the same directory."""
    with core._REG_LOCK:
        path = Path(os.path.abspath(path))
        lock = read_dir_lock(path)
        rid, rows = lock.dir_id.hex(), load_registry()
        old = next((r for r in rows if r["id"] == rid), None)
        if old and core._norm(old["path"]) != core._norm(path) and dir_id_at(old["path"]) == rid and not replace:
            raise DuplicateDirError(old["path"], str(path))
        rows = [r for r in rows if r["id"] != rid]
        entry = {"id": rid, "name": old["name"] if old else _free_name(lock.name, rows), "path": str(path),
                 "seen_utc": core._now_utc(), **({"noted": old["noted"]} if old and "noted" in old else {})}
        rows.append(entry)
        save_registry(rows)
    if old and core._norm(old["path"]) != core._norm(path):
        core.append_history({"action": "relocate directory", "file": entry["name"], "size": 0, "output": str(path)})
        core.admin_log({"event": "relocate_directory", "name": entry["name"], "directory": str(path), "previous": old["path"]})
    return entry


class DuplicateDirError(EncVaultError):
    def __init__(self, registered: str, other: str):
        super().__init__("Two copies of the same vault directory exist (identical ID):\n"
                         f"  registered: {registered}\n  other copy: {other}")
        self.registered, self.other = registered, other


def note_use(entry: dict, created: bool = False) -> None:
    """Once per place: write into the directory's tag that it is used here. Call only while it is unprotected."""
    here = f"{core.platform.node()}|{core._norm(entry['path'])}"
    if entry.get("noted") == here:
        return
    if created or tags.record_directory(Path(entry["path"]) / LOCK_FILE):
        with core._REG_LOCK:
            rows = load_registry()
            for r in rows:
                if r["id"] == entry["id"]:
                    r["noted"] = here
            save_registry(rows)


def unregister_dir(dir_id: str) -> None:
    with core._REG_LOCK:
        save_registry([r for r in load_registry() if r["id"] != dir_id])


STATUS_TEXT = {"ok": "OK", "missing": "Missing", "offline": "Drive offline", "denied": "Access denied", "damaged": "Damaged",
               "moved": "Moved", "replaced": "Different directory here", "busy": "In use"}


def dir_status(entry: dict) -> tuple[str, str]:
    """(code, explanation) - distinct states, decided by the directory's ID and never by its name."""
    path = Path(entry["path"])
    if core.is_busy(path):
        return "busy", "An operation is writing to it right now."
    if path.is_dir():
        try:
            lk = read_dir_lock(path)
        except FormatError as e:
            return "damaged", str(e)
        except EncVaultError as e:
            return "denied", str(e)
        if lk.dir_id.hex() != entry["id"]:
            return "replaced", "The folder at this path has a different ID. It will not be used."
        return "ok", str(path)
    found = quick_locate(entry)
    if found:
        return "moved", str(found[0])
    anchor = path.anchor
    if anchor and not os.path.exists(anchor):
        return "offline", f"Drive {anchor} is not connected."
    return "missing", f"Not found at {path}"


def quick_locate(entry: dict) -> list[Path]:
    """Same path on another drive letter, or the same folder name next to ENCVault. A hit must carry the right ID."""
    path = Path(entry["path"])
    cands = [core.PROGRAM_DIR / path.name, core.PROGRAM_DIR.parent / path.name]
    if IS_NT and path.drive:
        cands += [Path(d) / path.relative_to(path.anchor) for d in list_drives()]
    out = []
    for c in cands:
        if core._norm(c) != core._norm(path) and c not in out and dir_id_at(c) == entry["id"]:
            out.append(c)
    return out


# ----------------------------------------------------------------------------- listing / matching
def list_store(*folders) -> dict:
    """Header-only listing of folders: {'vaults': [...], 'keys': [...], 'recovery': [...]}"""
    out: dict = {"vaults": [], "keys": [], "recovery": []}
    for d in folders:
        try:
            files = sorted(p for p in Path(d).iterdir() if p.suffix.lower() in ENC_EXTS and not p.name.startswith("."))
        except OSError:
            continue
        for p in files:
            with contextlib.suppress(OSError):
                kind, row = describe_file(p)
                out[kind].append(row)
    return out


def describe_file(p: Path) -> tuple[str, dict]:
    st = p.stat()
    row = {"path": p, "size": st.st_size, "mtime": st.st_mtime, "key_id": "?", "valid": True}
    ext = p.suffix.lower()
    kind = {".encvault": "vaults", ".enckey": "keys"}.get(ext, "recovery")
    try:
        if kind == "vaults":
            row["key_id"] = core.read_vault_key_id(p).hex()
        elif kind == "keys":
            row.update(fingerprint="", kdf="?")
            i = core.read_keyvault_info(p)
            row.update(key_id=i.key_id.hex(), fingerprint=i.fingerprint, kdf=i.params.describe())
        else:
            row["key_id"] = core.parse_recovery(p.read_bytes()).hex()
    except (EncVaultError, OSError):
        row["valid"] = False
    return kind, row


def find_matching_keys(key_id: bytes, folders: Iterable) -> list[Path]:
    """Key files whose header Key ID equals the vault's Key ID (file names are never used for matching)."""
    hit, seen = [], set()
    for d in folders:
        n = core._norm(d)
        if n not in seen:
            seen.add(n)
            hit += [k["path"] for k in list_store(d)["keys"] if k["key_id"] == key_id.hex()]
    return hit


def list_drives() -> list[str]:
    if not IS_NT:
        return ["/"]
    return [f"{c}:\\" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]


_SKIP_ANYWHERE = {"$recycle.bin", "system volume information"}
_SKIP_AT_ROOT = {"windows", "proc", "sys", "dev"}


def scan_for_files(roots: Iterable[str], stop: Callable[[], bool], progress: Callable[[int, int, str], None],
                   is_open_dir: Callable[[Path], bool], launchers: bool = False) -> dict:
    """Find ENCVault files by header. Vault directories that are not unlocked are reported but never entered."""
    res: dict = {"vaults": [], "keys": [], "recovery": [], "dirs": [], "launchers": [], "programs": [],
                 "skipped_locked": 0, "invalid": 0, "scanned": 0, "stopped": False}
    last = 0.0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            if stop():
                res["stopped"] = True
                return res
            res["scanned"] += 1
            dp = Path(dirpath)
            at_root = dp == Path(dp.anchor)
            dirnames[:] = [d for d in dirnames if d.lower() not in _SKIP_ANYWHERE
                           and not (at_root and d.lower() in _SKIP_AT_ROOT) and not core.is_reparse(dp / d)]
            if time.monotonic() - last > 0.2:
                last = time.monotonic()
                progress(res["scanned"], sum(len(res[k]) for k in ("vaults", "keys", "recovery")), dirpath)
            if LOCK_FILE in filenames:
                with contextlib.suppress(EncVaultError):
                    lk = read_dir_lock(dp)
                    res["dirs"].append({"path": dp, "name": lk.name, "id": lk.dir_id.hex()})
                if not is_open_dir(dp):
                    res["skipped_locked"] += 1
                    dirnames[:] = []
                    continue
            if core.MANIFEST_NAME in filenames:
                res["programs"].append(dp)
            for fn in filenames:
                low = fn.lower()
                p = dp / fn
                if launchers and low.startswith(core.LAUNCHER_PREFIX.lower()) and low.endswith(".exe"):
                    res["launchers"].append(p)
                if fn.startswith(".") or not low.endswith(ENC_EXTS):
                    continue
                with contextlib.suppress(OSError):
                    kind, row = describe_file(p)
                    if row["valid"]:
                        res[kind].append(row)
                    else:
                        res["invalid"] += 1
    return res


def duplicate_dirs(found: list[dict], registry: list[dict]) -> dict[str, list[str]]:
    """{id: [paths]} for every directory ID that exists in more than one place."""
    by: dict[str, dict[str, str]] = {}
    for d in list(found) + [r for r in registry if dir_id_at(r["path"]) == r["id"]]:
        by.setdefault(d["id"], {})[core._norm(d["path"])] = str(d["path"])
    return {k: sorted(v.values()) for k, v in by.items() if len(v) > 1}


def pair_scan(vaults: list[dict], keys: list[dict]):
    by_kid: dict[str, list[dict]] = {}
    for k in keys:
        by_kid.setdefault(k["key_id"], []).append(k)
    vids = {v["key_id"] for v in vaults}
    return ([(v, by_kid[v["key_id"]]) for v in vaults if v["key_id"] in by_kid],
            [v for v in vaults if v["key_id"] not in by_kid], [k for k in keys if k["key_id"] not in vids])
