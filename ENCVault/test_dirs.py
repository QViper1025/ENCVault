"""ENCVault self-test: vault directories, registry, relocation, scanning. Temporary folders only."""
import json, os, shutil, sys, tempfile
from pathlib import Path
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = Path(__file__).resolve().parent
tmp = Path(tempfile.mkdtemp(prefix="encvault-test-")).resolve()
home = tmp / "ENCVault"; home.mkdir(); (tmp / "user").mkdir()
os.environ.update(ENCVAULT_HOME=str(home), ENCVAULT_CACHE_DIR=str(tmp / "cache"), LOCALAPPDATA=str(tmp / "lad"), APPDATA=str(tmp / "ad"),
                  USERPROFILE=str(tmp / "user"), HOME=str(tmp / "user"))
sys.path.insert(0, str(HERE))
import encvault_core as c
import encvault_dirs as d
assert str(c.APP_DIR).startswith(str(tmp)), "refusing to run outside the temp folder"
FAST = c.KdfParams(8 * 1024, 1, 1); d.DIR_KDF = FAST; c.ADMIN_KDF = FAST
PW = "correct-horse-battery-staple"

def expect(exc, fn, label):
    try:
        fn()
    except exc as e:
        print(f"  ok  {label}: {type(e).__name__}"); return e
    raise SystemExit(f"NOT REJECTED: {label}")

def mk(p, data=b"x"):
    p = Path(p); p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data); return p

loc = tmp / "drive"; loc.mkdir()
expect(c.EncVaultError, lambda: d.create_vault_dir(loc, "work", "short"), "9-character password")
expect(c.EncVaultError, lambda: d.create_vault_dir(loc, "../..", "0123456789"), "bad name")
(tmp / "lad").mkdir(); expect(c.EncVaultError, lambda: d.create_vault_dir(tmp / "lad", "x", "0123456789"), "AppData refused")
w = d.create_vault_dir(loc, "Work", "ten-chars-1"); f = d.create_vault_dir(loc, "Family", "another-pass-2")
expect(c.EncVaultError, lambda: d.create_vault_dir(w, "nested", "0123456789"), "nested directory refused")
expect(c.WrongPasswordError, lambda: d.verify_dir_password(w, "another-pass-2"), "other directory's password")
lk = json.loads((w / d.LOCK_FILE).read_text()); keep = dict(lk); lk["name"] = "evil"; (w / d.LOCK_FILE).write_text(json.dumps(lk))
expect(c.WrongPasswordError, lambda: d.verify_dir_password(w, "ten-chars-1"), "altered lock file")
(w / d.LOCK_FILE).write_text(json.dumps(keep)); d.verify_dir_password(w, "ten-chars-1")
ew, ef = d.register_dir(w), d.register_dir(f); assert [r["name"] for r in d.load_registry()] == ["Work", "Family"]

# ---- identity, not path
assert d.dir_status(ew)[0] == "ok"
os.rename(w, tmp / "parked"); os.rename(f, w)
assert d.dir_status(ew)[0] == "replaced", d.dir_status(ew)
expect(c.EncVaultError, lambda: d.purge_vault_dir(w, "another-pass-2", ew["id"]), "purge of a swapped directory"); assert w.exists()
os.rename(w, f); assert d.dir_status(ew)[0] == "missing"
os.rename(tmp / "parked", home / ".Work.vault"); assert d.dir_status(ew)[0] == "moved"
ew = d.register_dir(home / ".Work.vault"); assert d.dir_status(ew)[0] == "ok"
(f / d.LOCK_FILE).rename(tmp / "lockbak"); assert d.dir_status(ef)[0] == "damaged"; (tmp / "lockbak").rename(f / d.LOCK_FILE)
# a directory inside the ENCVault folder follows it when the whole folder moves
os.rename(home, tmp / "Moved ENCVault"); c.PROGRAM_DIR = tmp / "Moved ENCVault"; c.APP_DIR = c.PROGRAM_DIR / ".encvault"; c.CONFIG = c.APP_DIR / "config.json"
got = next(r for r in d.load_registry() if r["id"] == ew["id"]); assert Path(got["path"]) == c.PROGRAM_DIR / ".Work.vault", got
os.rename(c.PROGRAM_DIR, home); c.PROGRAM_DIR = home; c.APP_DIR = home / ".encvault"; c.CONFIG = c.APP_DIR / "config.json"
w = home / ".Work.vault"; print("  ok  moved with the ENCVault folder")

# ---- copies of the same directory are never switched silently
shutil.copytree(f, tmp / "copy" / f.name, copy_function=lambda a, b: Path(b).write_bytes(Path(a).read_bytes()))
e = expect(d.DuplicateDirError, lambda: d.register_dir(tmp / "copy" / f.name), "second copy of the same directory"); assert str(f) in str(e) and "copy" in str(e)
res = d.scan_for_files([str(tmp)], lambda: False, lambda *a: None, lambda p: True)
assert list(d.duplicate_dirs(res["dirs"], d.load_registry())) == [ef["id"]]
assert Path(d.register_dir(tmp / "copy" / f.name, replace=True)["path"]).parent.name == "copy"; d.register_dir(f, replace=True); shutil.rmtree(tmp / "copy")

# ---- registry damage: last good copy is used, the damaged one is kept, directories are untouched
c.CONFIG.write_text('{"schema": 3, "dirs": [{"id": "x"'); rows = d.load_registry(); assert {r["name"] for r in rows} == {"Work", "Family"}
assert list(c.APP_DIR.glob("config.damaged-*")); c.CONFIG.write_text(json.dumps({"dirs": [{"id": "../x", "name": "a", "path": "b"}, 5, rows[0]]}))
assert len(d.load_registry()) == 1; d.save_registry(rows); print("  ok  damaged registry repaired")

# ---- ENCVault 2.x list of directories is taken over
old = tmp / "lad" / "ENCVault"; old.mkdir(parents=True); (old / "config.json").write_text(json.dumps({"dirs": [
    {"id": ef["id"], "name": "Family", "path": str(f)}, {"id": "0" * 32, "name": "gone", "path": str(tmp / "no")}]}))
c.CONFIG.unlink(); assert [r["name"] for r in d.load_registry()] == ["Family"]; shutil.rmtree(old); d.save_registry(rows); print("  ok  2.x directories imported")

# ---- scanning
src = mk(tmp / "doc.txt", b"hello" * 100)
r1 = c.encrypt_to_vault(src, w, tmp / "usb", "doc", PW, FAST); r2 = c.encrypt_to_vault(src, f, f, "locked", PW, FAST)
r3 = c.encrypt_to_vault(src, tmp / "a" / "Windows", tmp / "a" / "Windows", "loose", PW, FAST); r3.key_path.rename(tmp / "a" / "hidden-away.txt")
r1.key_path.rename(tmp / "usb" / "renamed.enckey"); mk(tmp / "junk.encvault", b"nope")
res = d.scan_for_files([str(tmp)], lambda: False, lambda *a: None, lambda p: p == w)
names = {v["path"].name for v in res["vaults"]}
assert names == {"doc.encvault", "loose.encvault"} and res["skipped_locked"] == 1 and res["invalid"] == 1, (names, res["skipped_locked"], res["invalid"])
pairs, ov, ok = d.pair_scan(res["vaults"], res["keys"])
assert [(v["path"].name, k[0]["path"].name) for v, k in pairs] == [("doc.encvault", "renamed.enckey")] and [v["path"].name for v in ov] == ["loose.encvault"]
assert d.find_matching_keys(c.read_vault_key_id(r1.vault_path), [tmp / "usb"]) == [tmp / "usb" / "renamed.enckey"]
assert d.scan_for_files([str(tmp)], lambda: True, lambda *a: None, lambda p: True)["stopped"]; print("  ok  scan, pairing by Key ID, locked directory not entered")

# ---- protection is reported as it really is, and purge works afterwards
p = d.protect_dir(f); print("  --  protection here:", p.level, "-", p.detail)
if os.name == "nt":
    assert p.deletion_blocked == (d.delete_allowed(f / d.LOCK_FILE) is False) and c._get_attrs(f) & (c.FA_HIDDEN | c.FA_SYSTEM)
assert d.protect_dir(tmp / "usb").level == "none", "ordinary folders are never touched"
assert d.unprotect_dir(f)
mk(f / "my-notes.docx"); assert [x.name for x in d.foreign_files(f)] == ["my-notes.docx"]
expect(c.WrongPasswordError, lambda: d.purge_vault_dir(f, "wrong-password", ef["id"]), "purge with wrong password"); assert f.exists()
with c.dest_locks(f): expect(c.BusyError, lambda: d.purge_vault_dir(f, "another-pass-2", ef["id"]), "purge while in use")
(f / "empty" / "deep").mkdir(parents=True); d.protect_dir(f); d.purge_vault_dir(f, "another-pass-2", ef["id"]); assert not f.exists()
shutil.rmtree(tmp, ignore_errors=True)
print("DIRECTORY TESTS PASSED")
