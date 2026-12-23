"""ENCVault backup, restore / move to another computer, health checks and the security report (no GUI)."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import shutil
import time
from pathlib import Path
from typing import Callable, Iterable, Optional

import encvault_core as core
import encvault_dirs as dirs
import encvault_passwords as passwords
import encvault_tags as tags
from encvault_core import EncVaultError, FormatError

BACKUP_MANIFEST = "encvault-backup.json"
_noop = core._noop


# ----------------------------------------------------------------------------- what do we know about?
def known_loose_files() -> list[Path]:
    """Vaults / keys / recovery files saved outside vault directories, taken from the local history."""
    out, seen = [], set()
    for h in core.read_history(10 ** 6):
        if h.get("action") not in ("encrypt", "restore"):
            continue
        for k in ("vault", "key", "recovery"):
            p = h.get(k)
            if p and core._norm(p) not in seen:
                seen.add(core._norm(p))
                out.append(Path(p))
    return out


# ----------------------------------------------------------------------------- copy with verification
def copy_verified(src: Path, dst: Path, cancel: Callable[[], bool] = core._never, event: str = "") -> tuple[int, str]:
    """Copy to a NEW file, flush, read the copy back from disk and compare SHA-256. Never overwrites.
    With event, the hidden tag of the copy gets one more history entry (the source file is not touched)."""
    tmp = dst.with_name(f".{dst.name}.{core.secrets.token_hex(6)}.part")
    h1, n = hashlib.sha256(), 0
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            while chunk := fi.read(1 << 20):
                if cancel():
                    raise core.CancelledError("Cancelled by the user.")
                h1.update(chunk)
                fo.write(chunk)
                n += len(chunk)
            fo.flush()
            os.fsync(fo.fileno())
        if hash_file(tmp, cancel) != h1.hexdigest():
            raise EncVaultError(f"The copy of {src.name} does not match the original (faulty drive?).")
        if event:
            tags.record_copy(tmp, dst, src, event)
        core.safe_rename(tmp, dst)
    except BaseException as e:
        with contextlib.suppress(OSError):
            tmp.unlink()
        if isinstance(e, FileExistsError):
            raise EncVaultError(f"{dst} already exists - not overwritten.") from e
        if isinstance(e, OSError):
            raise core.explain_oserror(e, str(dst.parent)) from e
        raise
    return n, h1.hexdigest()


def hash_file(p: Path, cancel: Callable[[], bool] = core._never) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1 << 20):
            if cancel():
                raise core.CancelledError("Cancelled by the user.")
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------------------- backup
def _load_db() -> list[dict]:
    try:
        d = json.loads(core.BACKUPS_DB.read_text(encoding="utf-8"))
        return [b for b in d if isinstance(b, dict) and b.get("path")]
    except (OSError, ValueError, TypeError):
        return []


def _save_db(rows: list[dict]) -> None:
    core.ensure_data_dir()
    core.atomic_write(core.BACKUPS_DB, json.dumps(rows[-200:], indent=1).encode())


def _record(folder: Path, man: dict, result: str, tested: int = 0) -> None:
    rows = [b for b in _load_db() if core._norm(b["path"]) != core._norm(folder)]
    vk = {f["key_id"] for f in man["files"] if f["role"] == "vault"}
    kk = {f["key_id"] for f in man["files"] if f["role"] in ("key", "recovery")}
    rows.append({"path": str(folder), "id": man["id"], "created_utc": man["created_utc"], "checked_utc": core._now_utc(),
                 "result": result, "restore_tested": tested, "vault_ids": sorted(vk), "key_ids": sorted(kk),
                 "passwords": next((f["sha256"] for f in man["files"] if f["role"] == "passwords"), "")})
    _save_db(rows)


def forget_backup(folder) -> None:
    """Remove a backup from the list only; its files are not touched."""
    _save_db([b for b in _load_db() if core._norm(b["path"]) != core._norm(folder)])


def _manifest_digest(m: dict) -> str:
    return hashlib.sha256(core._j({k: v for k, v in m.items() if k != "digest"})).hexdigest()


def create_backup(entries: list[dict], loose: Iterable[Path], dest, key_dest=None, include_settings: bool = False,
                  progress: core.Progress = _noop, cancel: Callable[[], bool] = core._never) -> dict:
    """Coordinated copy of vaults + keys + directory metadata + saved passwords. With key_dest, key files go to that separate place.
    The backup folder only gets its final name after every copy was read back and compared."""
    dest = Path(dest)
    sources: list[tuple[Path, str, str]] = []                                   # (source, relative target, dir id)
    dir_rows = []
    for e in entries:
        code, why = dirs.dir_status(e)
        if code != "ok":
            raise EncVaultError(f"“{e['name']}” cannot be backed up: {why}")
        base = Path(e["path"])
        if any(core._norm(d) == core._norm(base) or dirs.is_within(d, base) for d in (dest, key_dest) if d):
            raise EncVaultError("Choose a backup location outside the directory you are backing up.")
        rel = ("." if base.name.startswith(".") else "") + core.sanitize_filename(base.name)      # keep the leading dot
        while any(d["rel"] == rel for d in dir_rows):
            rel += "_"
        dir_rows.append({"id": e["id"], "name": e["name"], "rel": rel})
        for root, sub, files in os.walk(base, followlinks=False):
            sub[:] = [d for d in sub if not core.is_reparse(Path(root) / d)]
            for fn in files:
                p = Path(root) / fn
                if not core.is_reparse(p) and p.suffix.lower() not in (".part", ".tmp"):
                    sources.append((p, f"{rel}/{p.relative_to(base).as_posix()}", e["id"]))
    names: set[str] = set()
    for p in loose:
        if p.is_file() and not any(dirs.is_within(p, e["path"]) for e in entries):
            rel, n = f"Other files/{p.name}", 1
            while rel.lower() in names:
                n += 1
                rel = f"Other files/{p.stem} ({n}){p.suffix}"
            names.add(rel.lower())
            sources.append((p, rel, ""))
    if passwords.store_path().is_file():                                        # encrypted; opens with the admin passkey
        sources.append((passwords.store_path(), passwords.EXPORT_NAME, ""))
    if not sources:
        raise EncVaultError("There is nothing to back up yet.")
    stamp, bid = time.strftime("%Y-%m-%d %H%M%S"), core.secrets.token_hex(8)
    is_key = lambda p: p.suffix.lower() in (".enckey", ".encrec")
    split = key_dest is not None
    plans = [(dest, f"ENCVault Backup {stamp}", [s for s in sources if not (split and is_key(s[0]))], False)]
    if split:
        plans.append((Path(key_dest), f"ENCVault Key Backup {stamp}", [s for s in sources if is_key(s[0])], True))
    total = sum(s[0].stat().st_size for s in sources) or 1
    core.ensure_space([(d, sum(s[0].stat().st_size for s in items)) for d, _n, items, _k in plans])
    done, results, made = 0, [], []
    try:
        for where, name, items, keys_only in plans:
            core.probe_writable(where)
            work = where / f".{name}.{bid}.incomplete"
            work.mkdir()
            made.append(work)
            rows = []
            for src, rel, did in items:
                progress(done / total, f"Copying and verifying {src.name}")
                target = work / rel
                core.check_path_length(where / name / rel)
                target.parent.mkdir(parents=True, exist_ok=True)
                size, digest = copy_verified(src, target, cancel)
                rows.append({"rel": rel, "role": _role(src), "size": size, "sha256": digest, "key_id": _key_id(src), "dir_id": did})
                done += size
            if include_settings and not keys_only:
                for f in (core.HISTORY, core.SETTINGS_FILE):
                    if f.is_file():
                        (work / "Settings").mkdir(exist_ok=True)
                        size, digest = copy_verified(f, work / "Settings" / f.name)
                        rows.append({"rel": f"Settings/{f.name}", "role": "settings", "size": size, "sha256": digest,
                                     "key_id": "", "dir_id": ""})
            man = {"magic": "ENCBACKUP", "schema": 1, "id": bid, "created_utc": core._now_utc(), "app_version": core.APP_VERSION,
                   "part": "keys" if keys_only else ("vaults" if split else "complete"), "dirs": dir_rows, "files": rows}
            man["digest"] = _manifest_digest(man)
            core.atomic_write(work / BACKUP_MANIFEST, json.dumps(man, indent=1, ensure_ascii=False).encode())
            final = core.unique_path(where / name)
            os.rename(work, final)
            made[-1] = final
            results.append((final, man))
    except BaseException as e:
        for w in made:
            shutil.rmtree(w, ignore_errors=True)              # only folders this call created
        if isinstance(e, OSError):
            raise core.explain_oserror(e, str(dest)) from e
        raise
    merged = {**results[0][1], "files": [f for _p, m in results for f in m["files"]]}
    missing = missing_keys_in(merged)
    for p, m in results:
        _record(p, m, "verified")
    core.append_history({"action": "backup", "file": results[0][0].name, "size": done, "output": " + ".join(str(p) for p, _ in results)})
    core.admin_log({"event": "backup", "output": str(results[0][0]), "files": len(merged["files"])})
    progress(1.0, "Done")
    return {"folders": [p for p, _ in results], "files": len(merged["files"]), "bytes": done, "vaults_without_key": missing}


def _role(p: Path) -> str:
    return {".encvault": "vault", ".enckey": "key", ".encrec": "recovery", passwords.EXT: "passwords"}.get(p.suffix.lower(),
                                                                             "lock" if p.name == dirs.LOCK_FILE else "other")


def _key_id(p: Path) -> str:
    if p.suffix.lower() not in dirs.ENC_EXTS:
        return ""
    return dirs.describe_file(p)[1]["key_id"]


def missing_keys_in(man: dict) -> list[str]:
    have = {f["key_id"] for f in man["files"] if f["role"] in ("key", "recovery")}
    return [f["rel"] for f in man["files"] if f["role"] == "vault" and f["key_id"] not in have]


def read_backup(folder) -> dict:
    try:
        m = json.loads((Path(folder) / BACKUP_MANIFEST).read_text(encoding="utf-8"))
        if m["magic"] != "ENCBACKUP" or m["schema"] != 1 or not isinstance(m["files"], list):
            raise ValueError
        for f in m["files"] + [{"rel": d["rel"]} for d in m["dirs"]]:
            q = Path(f["rel"])
            if q.anchor or not q.parts or ".." in q.parts or f["rel"].startswith("/") or ":" in f["rel"] or "\\" in f["rel"]:
                raise ValueError                                 # a manifest must never point outside its folder
    except FileNotFoundError:
        raise FormatError("This folder is not an ENCVault backup (no manifest).") from None
    except (OSError, ValueError, KeyError, TypeError):
        raise FormatError("The backup manifest is damaged.") from None
    if m.get("digest") != _manifest_digest(m):
        raise FormatError("The backup manifest was changed or damaged.")
    return m


def verify_backup(folder, key_folder=None, password: Optional[str] = None, progress: core.Progress = _noop,
                  cancel: Callable[[], bool] = core._never) -> dict:
    """Size + SHA-256 of every file, vault/key pairing and - with a password - a real trial decryption (writes nothing)."""
    folder = Path(folder)
    man = read_backup(folder)
    parts = [(folder, man)]
    if key_folder:
        km = read_backup(key_folder)
        if km["id"] != man["id"]:
            raise EncVaultError("The key backup belongs to a different backup.")
        parts.append((Path(key_folder), km))
    problems, files = [], []
    n = sum(len(m["files"]) for _p, m in parts) or 1
    for base, m in parts:
        for f in m["files"]:
            p = base / f["rel"]
            progress(len(files) / n * (0.5 if password else 1.0), f"Checking {p.name}")
            files.append((p, f))
            try:
                if p.stat().st_size != f["size"]:
                    problems.append(f"{f['rel']}: size differs")
                elif hash_file(p, cancel) != f["sha256"]:
                    problems.append(f"{f['rel']}: contents changed (SHA-256 differs)")
                elif f["key_id"] and _key_id(p) != f["key_id"]:
                    problems.append(f"{f['rel']}: wrong Key ID")
            except FileNotFoundError:
                problems.append(f"{f['rel']}: missing")
            except OSError as e:
                problems.append(f"{f['rel']}: unreadable ({e})")
    unpaired = missing_keys_in({"files": [f for _p, f in files]})
    tested, other_pw = 0, 0
    if password:
        keys = {f["key_id"]: p for p, f in files if f["role"] == "key"}
        vaults = [(p, f) for p, f in files if f["role"] == "vault" and f["key_id"] in keys]
        for i, (p, f) in enumerate(vaults):
            if cancel():
                raise core.CancelledError("Cancelled by the user.")
            progress(0.5 + 0.5 * i / len(vaults), f"Trial decryption of {p.name}")
            try:
                dek, kid = core.unwrap_dek(keys[f["key_id"]].read_bytes(), password)
            except core.WrongPasswordError:
                other_pw += 1
                continue
            except (EncVaultError, OSError) as e:
                problems.append(f"{f['rel']}: key unreadable ({e})")
                continue
            try:
                core.decrypt_vault(p, dek, None, None, kid, cancel)
                tested += 1
            except core.CancelledError:
                raise
            except (EncVaultError, OSError) as e:
                problems.append(f"{f['rel']}: trial decryption failed ({e})")
            finally:
                core.wipe(dek)
    result = "verified" if not problems else "FAILED"
    for base, m in parts:
        _record(base, m, result, tested)
    if problems:
        core.log_error("BACKUP_VERIFY_FAILED", f"{len(problems)} problem(s) in {folder.name}")
    progress(1.0, "Done")
    return {"ok": not problems, "problems": problems, "files": len(files), "vaults_without_key": unpaired, "tested": tested,
            "other_password": other_pw, "part": man["part"], "dirs": man["dirs"], "created_utc": man["created_utc"]}


def restore_backup(folder, dest, key_folder=None, include_settings: bool = False, progress: core.Progress = _noop,
                   cancel: Callable[[], bool] = core._never) -> dict:
    """Restore into a NEW folder below dest, verify every copy, then register the directories by ID.
    Also the way to move ENCVault data to another computer or drive."""
    check = verify_backup(folder, key_folder, None, core._sub(progress, 0, 0.3), cancel)
    if not check["ok"]:
        raise EncVaultError("The backup is damaged, nothing was restored:\n" + "\n".join(check["problems"][:6]))
    parts = [(Path(folder), read_backup(folder))] + ([(Path(key_folder), read_backup(key_folder))] if key_folder else [])
    dest = Path(dest)
    core.probe_writable(dest)
    total = sum(f["size"] for _b, m in parts for f in m["files"]) or 1
    core.ensure_space([(dest, total)])
    out = core.unique_path(dest / f"ENCVault Restored {time.strftime('%Y-%m-%d %H%M%S')}")
    out.mkdir()
    done, report = 0, {"folder": out, "files": 0, "registered": [], "not_registered": [], "passwords": None, "vaults_without_key": check["vaults_without_key"]}
    try:
        for base, m in parts:
            for f in m["files"]:
                if f["role"] == "settings" and not include_settings:
                    continue
                progress(0.3 + 0.65 * done / total, f"Restoring {Path(f['rel']).name}")
                target = out / f["rel"]
                core.check_path_length(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                _n, digest = copy_verified(base / f["rel"], target, cancel, "restored")
                if digest != f["sha256"]:
                    raise EncVaultError(f"{f['rel']} changed while restoring.")
                done += f["size"]
                report["files"] += 1
                if f["role"] == "passwords":                            # never mixed in by itself: Passwords > Import does that
                    report["passwords"] = target
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)                 # only the folder created above
        raise
    if include_settings and (out / "Settings" / core.HISTORY.name).is_file() and not core.HISTORY.exists():
        core.ensure_data_dir()
        with contextlib.suppress(OSError):
            core.atomic_write(core.HISTORY, (out / "Settings" / core.HISTORY.name).read_bytes())
    for d in parts[0][1]["dirs"]:
        target = out / d["rel"]
        if dirs.dir_id_at(target) != d["id"]:
            report["not_registered"].append((d["name"], "its lock file is missing from the backup"))
            continue
        dirs.protect_dir(target)
        try:
            dirs.register_dir(target)
            report["registered"].append(d["name"])
        except dirs.DuplicateDirError as e:
            report["not_registered"].append((d["name"], f"the original is still in use at {e.registered}; this copy is kept as a spare"))
    for v in dirs.list_store(out / "Other files")["vaults"]:
        core.append_history({"action": "restore", "file": v["path"].name, "size": v["size"], "vault": str(v["path"])})
    core.append_history({"action": "restore backup", "file": Path(folder).name, "size": done, "output": str(out)})
    core.admin_log({"event": "restore", "output": str(out), "files": report["files"]})
    progress(1.0, "Done")
    return report


# ----------------------------------------------------------------------------- health
def check_program_files() -> tuple[str, str]:
    """Compare the programs with the build manifest (detects damage, not a deliberate attacker)."""
    p = core.PROGRAM_DIR / core.MANIFEST_NAME
    if not p.is_file():
        return "skipped", "Running from source - there is no build manifest to compare with."
    try:
        files = json.loads(p.read_text(encoding="utf-8"))["files"]
        bad = [n for n, h in files.items() if not (core.PROGRAM_DIR / n).is_file() or hash_file(core.PROGRAM_DIR / n) != h]
    except (OSError, ValueError, KeyError, AttributeError):
        return "bad", "The build manifest is unreadable."
    return ("bad", "Changed or missing: " + ", ".join(bad)) if bad else ("ok", f"{len(files)} program files match the build.")


def health(unlocked: set, full: bool = False) -> dict:
    """Everything the dashboard shows. Anything that could not be checked is reported as 'skipped', never as OK."""
    reg = dirs.load_registry()
    checks: list[tuple[str, str, str]] = []
    issues: list[dict] = []
    states = {e["id"]: dirs.dir_status(e) for e in reg}
    open_dirs = [e for e in reg if e["id"] in unlocked and states[e["id"]][0] in ("ok", "busy")]
    loose = [p for p in known_loose_files() if not any(dirs.is_within(p, e["path"]) for e in reg)]
    folders = [Path(e["path"]) for e in open_dirs] + sorted({p.parent for p in loose})
    vaults: dict[str, dict] = {}
    for v in dirs.list_store(*[Path(e["path"]) for e in open_dirs])["vaults"]:
        vaults[core._norm(v["path"])] = v
    gone = []
    for p in loose:
        if p.suffix.lower() == ".encvault":
            if p.is_file():
                with contextlib.suppress(OSError):
                    vaults[core._norm(p)] = dirs.describe_file(p)[1]
            else:
                gone.append(p)
    store = dirs.list_store(*folders)
    have = {k["key_id"] for k in store["keys"] + store["recovery"] if k["valid"]}

    def issue(kind, title, where, cause, action, **ref):
        issues.append({"kind": kind, "title": title, "where": str(where), "cause": cause, "action": action, **ref})

    # directories
    bad = 0
    for e in reg:
        code, why = states[e["id"]]
        if code in ("ok", "busy"):
            continue
        bad += 1
        if code == "moved":
            issue("dir_moved", f"Directory “{e['name']}” was moved", e["path"], f"Found with the same ID at {why}",
                  "Reconnect it at the new location.", entry=e, found=why)
        else:
            issue(f"dir_{code}", f"Directory “{e['name']}”: {dirs.STATUS_TEXT.get(code, code)}", e["path"], why,
                  {"offline": "Connect the drive.", "denied": "Check the Windows permissions or the drive.",
                   "damaged": "Restore the .vaultlock file or the directory from a backup. The vaults inside can still be decrypted.",
                   "replaced": "Find the real directory with a scan."}.get(code, "Find it with a scan, or restore a backup."), entry=e)
    checks.append(("Vault directories", "bad" if bad else "ok", f"{len(reg)} registered, {bad} with a problem"))
    locked = [e for e in reg if e not in open_dirs and states[e["id"]][0] in ("ok", "busy")]
    # vaults and keys
    damaged = [v for v in vaults.values() if not v["valid"]]
    nokey = [v for v in vaults.values() if v["valid"] and v["key_id"] not in have]
    for v in damaged:
        issue("vault_damaged", f"Vault {v['path'].name} has a damaged header", v["path"], "Incomplete copy, disk error or tampering",
              "Restore this file from a backup.")
    for v in nokey:
        issue("missing_key", f"No key file found for {v['path'].name}", v["path"], "The .enckey was moved, deleted, or is on another drive",
              "Scan the drives that may hold the key, or restore it from a backup.")
    for p in gone:
        issue("vault_gone", f"Vault {p.name} is no longer where it was saved", p, "Moved, deleted, or on a disconnected drive",
              "Scan for it, or restore a backup.")
    st = "bad" if damaged or nokey or gone else ("skipped" if locked else "ok")
    checks.append(("Vaults and keys", st, f"{len(vaults)} vault(s) checked, {len(nokey)} without a key, {len(gone)} not found"
                   + (f"; {len(locked)} locked director{'y' if len(locked) == 1 else 'ies'} not checked" if locked else "")))
    # interrupted operations
    pend = core.journal_pending()
    for j in pend:
        a = core.analyze_transaction(j)
        issue("transaction", f"Interrupted {j.get('kind', 'operation')} (stage {j.get('stage', '?')})",
              j.get("vault") or j.get("tmp") or "", "ENCVault was closed, crashed or lost power" + (
                  f". Original file: {j['source']}" if j.get("source") else ""), a["advice"], journal=j, can_complete=a["can_complete"])
    temps = core.find_abandoned_temps(folders)
    for p in temps:
        issue("temp", f"Unidentified temporary file {p.name}", p, "Left over from an earlier version or an interrupted copy",
              "Review it and delete it yourself if you do not need it. ENCVault never deletes it on its own.")
    checks.append(("Interrupted operations", "bad" if pend else ("warn" if temps else "ok"), f"{len(pend)} unfinished, {len(temps)} leftover temp file(s)"))
    # backups
    ok_v, ok_k, newest, failed = set(), set(), "", 0
    for b in _load_db():
        if b.get("result") == "verified" and (Path(b["path"]) / BACKUP_MANIFEST).is_file():
            ok_v |= set(b.get("vault_ids", []))
            ok_k |= set(b.get("key_ids", []))
            newest = max(newest, b.get("checked_utc", ""))
        elif b.get("result") != "verified":
            failed += 1
            issue("backup_failed", "A backup failed verification", b["path"], "Files changed, missing or unreadable",
                  "Create a new backup. Do not rely on this one.")
    unb = [v for v in vaults.values() if v["valid"] and not (v["key_id"] in ok_v and v["key_id"] in ok_k)]
    checks.append(("Backups", "bad" if failed else "warn" if unb else ("skipped" if not vaults else "ok"),
                   ("Locked directories were not checked" if locked else "There are no vaults to back up yet") if not vaults else f"{len(unb)} vault(s) without a verified backup of vault AND key" + (f"; last check {core.local_date(newest)}" if newest else "")))
    # saved passwords (only if there are any)
    pst = passwords.state()
    if pst == "damaged":
        issue("passwords_damaged", "The file with your saved passwords is damaged", passwords.store_path(), "Disk error or tampering",
              "Open the Passwords tab. There you can start a new list and import the file from a backup.")
        checks.append(("Saved passwords", "bad", "The file is damaged"))
    elif pst != "none":
        now = passwords.digest()
        safe = any(b.get("result") == "verified" and b.get("passwords") == now and (Path(b["path"]) / BACKUP_MANIFEST).is_file() for b in _load_db())
        checks.append(("Saved passwords", "ok" if safe else "warn", "In a verified backup" if safe else "Changed since the last backup, or never backed up"))
    # protection, admin file, programs
    if core.IS_NT:
        weak = [e["name"] for e in locked if not dirs.protection_state(e["path"]).deletion_blocked]
        checks.append(("Accidental-deletion block", "warn" if weak else "ok" if locked else "skipped",
                       ("Not enforced by Windows for: " + ", ".join(weak)) if weak else f"Verified for {len(locked)} locked directory(s)" if locked else "No locked directories"))
    else:
        checks.append(("Accidental-deletion block", "skipped", "Only available on Windows"))
    checks.append(("Admin file", "ok" if core.admin_pub() else "warn",
                   "Present - new files get a sealed metadata tag" if core.admin_pub() else "Missing - new files are not tagged and the uninstaller cannot be unlocked"))
    checks.append(("Program files", *(check_program_files() if full else ("skipped", "Checked when you press “Run all checks”."))))
    errs = core.recent_errors(10)
    levels = [s for _n, s, _d in checks]
    overall = "bad" if "bad" in levels else "warn" if "warn" in levels else "incomplete" if "skipped" in levels else "ok"
    return {"overall": overall, "checks": checks, "issues": issues, "errors": errs, "counts": {
        "vaults": len(vaults), "directories": len(reg), "unlocked": len(open_dirs), "locked": len(locked), "problem_dirs": bad,
        "offline": sum(1 for c, _w in states.values() if c == "offline"), "missing_keys": len(nokey), "unfinished": len(pend),
        "no_backup": len(unb)}, "states": states, "checked_utc": core._now_utc()}


def security_report(h: dict, redact: bool = True) -> str:
    """Plain-text report. Redacted: no file names, paths, computer or user names."""
    label = {"ok": "OK", "warn": "WARNING", "bad": "PROBLEM", "skipped": "NOT CHECKED"}
    L = ["ENCVault security report", "=" * 60, f"Created (UTC):   {core._now_utc()}", f"ENCVault:        {core.APP_VERSION}",
         f"File formats:    .encvault v{core.VERSION}, .enckey v{core.VERSION}, .encrec v{core.VERSION}, directory registry schema {dirs.SCHEMA}",
         f"System:          {platform.system()} {platform.release()}" + ("" if redact else f" on {platform.node()}"),
         f"Redacted:        {'yes' if redact else 'NO - contains file names and paths'}", "", "Checks"]
    L += [f"  [{label[s]:^11}] {n}" + ("" if redact and n == "Accidental-deletion block" else f": {d}") for n, s, d in h["checks"]]
    L += ["", "Numbers"] + [f"  {k.replace('_', ' '):<16} {v}" for k, v in h["counts"].items()]
    L += ["", "Vault directories"]
    for i, e in enumerate(dirs.load_registry(), 1):
        code = h["states"].get(e["id"], ("?", ""))[0]
        L.append(f"  Directory {i}: {dirs.STATUS_TEXT.get(code, code)}" + ("" if redact else f"  {e['name']}  {e['path']}"))
    L += ["", "Backups"] + [f"  {b['created_utc'][:19]}  {b['result']}  checked {b['checked_utc'][:19]}  trial-decrypted: {b.get('restore_tested', 0)}"
                            + ("" if redact else f"  {b['path']}") for b in _load_db()]
    L += ["", "Open issues"] + [f"  - {i['kind']}" + ("" if redact else f": {i['title']} ({i['where']})") for i in h["issues"]]
    L += ["", "Recent errors"] + [f"  {e['time']}  {e['code']}" + ("" if redact else f"  {e['message']}") for e in h["errors"]]
    L += ["", "Checks marked NOT CHECKED were not completed and say nothing about safety.",
          "ENCVault has not had an independent security audit."]
    return "\n".join(L) + "\n"
