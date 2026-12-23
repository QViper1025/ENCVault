"""ENCVault self-test: admin passkey/pattern, old tags, installer, uninstaller, movable shortcuts. Temporary folders only."""
import hashlib, json, os, shutil, sys, tempfile, zipfile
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
import encvault_launcher as L
import encvault_store as s
import encvault_tags as T
import encvault_wipe as W
W.INSTALL_REG = r"Software\ENCVaultSelfTest\New"      # never the real app list

# ---- the one admin passkey / pattern
for sec, mode in (("short", "passkey"), ("ENCPATTERN5:1,2,3", "pattern"), ("long-enough-passkey", "none")):
    expect(c.EncVaultError, lambda: c.create_admin_file(sec, mode), f"weak {mode}")
expect(c.EncVaultError, lambda: c.pattern_secret([0, 1, 2, 3, 4, 5, 6, 6]), "repeated dots")
A = c.admin_file_path(); KEY = "my-admin-passkey"; c.write_admin_file(A, c.create_admin_file(KEY, "passkey"))
assert KEY.encode() not in A.read_bytes() and c.admin_mode() == "passkey"
priv = c.unlock_admin(A, KEY); expect(c.WrongPasswordError, lambda: c.unlock_admin(A, KEY + "x"), "wrong passkey")
j = json.loads(A.read_text()); j["mode"] = "pattern"; mk(tmp / "t.admin", json.dumps(j).encode()); expect(c.WrongPasswordError, lambda: c.unlock_admin(tmp / "t.admin", KEY), "altered admin file")
pat = c.pattern_secret([0, 1, 2, 7, 12, 17, 22, 23]); c.write_admin_file(tmp / "p.admin", c.create_admin_file(pat, "pattern")); c.unlock_admin(tmp / "p.admin", pat)
expect(c.WrongPasswordError, lambda: c.unlock_admin(tmp / "p.admin", c.pattern_secret([23, 22, 17, 12, 7, 2, 1, 0])), "pattern drawn backwards")

# ---- sealed tags
w = d.create_vault_dir(home, "Work", "ten-chars-1"); ew = d.register_dir(w)
src = mk(tmp / "Tax Return.pdf", b"%PDF-1.7\n" + os.urandom(500))
def enc(name, v, k, **kw):
    r = c.encrypt_to_vault(src, v, k, name, PW, FAST, **kw)
    c.append_history({"action": "encrypt", "file": name, "size": r.size, "vault": str(r.vault_path), "key": str(r.key_path), "recovery": str(r.recovery_path or "")}); return r
r = enc("taxes", w, tmp / "usb", recovery=True, context={"vault_directory": "Work"}); r2 = enc("other", w, tmp / "usb")
for p, kind in ((r.vault_path, "vault"), (r.key_path, "key"), (r.recovery_path, "recovery"), (w / d.LOCK_FILE, "directory")):
    assert b"Tax Return" not in p.read_bytes(); i = T.inspect_file(p, priv, T.signer_pub()); assert i["level"] == "ok" and i["kind"] == kind, i
i = T.inspect_file(r.vault_path, priv)["tag"]
assert i["original_name"] == "Tax Return.pdf" and i["original_type"] == "PDF document" and i["original_dir"] == str(tmp) and i["vault_dir"] == str(w) and i["encrypted_utc"][:2] == "20"
raw = r.vault_path.read_bytes(); core_, blk = c.split_footer(raw)
def st(b): mk(tmp / "x.encvault", b); return T.inspect_file(tmp / "x.encvault", priv)["status"]
assert "ALTERED" in st(core_ + c.footer_bytes(c.read_footer_block(r2.vault_path))) and st(core_) == "No tag"
b = bytearray(raw); b[-30] ^= 1; assert "ALTERED" in st(bytes(b)); c.decrypt_from_vault(tmp / "x.encvault", r.key_path, PW, tmp / "out")
assert "another ENCVault" in T.inspect_file(r.vault_path, c.unlock_admin(tmp / "p.admin", pat))["status"]
log, bad = c.read_admin_log(priv, c.APP_DIR / c.ADMIN_LOG); assert not bad and {"create_directory", "encrypt", "decrypt"} <= {x["event"] for x in log}
# a tag and admin.key from ENCVault 2.x
from encvault_core import AESGCM, HKDF, X25519PrivateKey, Encoding, PublicFormat, PrivateFormat, NoEncryption, hashes
o = X25519PrivateKey.generate(); pub = o.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw); e = c._e; salt, n = os.urandom(32), os.urandom(12)
mk(tmp / "admin.key", json.dumps({"magic": "ENCADMIN", "v": 1, "pub": e(pub), "m": FAST.memory_kib, "t": 1, "p": 1, "salt": e(salt), "nonce": e(n), "wrapped": e(AESGCM(c.derive_kek("old-admin-pass", salt, FAST)).encrypt(
    n, o.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), b"ENCADMIN1|" + pub + c._pb(FAST)))}).encode())
ep = X25519PrivateKey.generate(); epp = ep.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw); from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
k = HKDF(algorithm=hashes.SHA256(), length=32, salt=epp + pub, info=b"ENCVault admin tag v1").derive(ep.exchange(X25519PublicKey.from_public_bytes(pub)))
aad = b"ENCTAG|vault|" + bytes.fromhex(r.key_id) + core_[-32:]; ct = AESGCM(k).encrypt(n, b'{"original_name": "old"}', c.TAG_MAGIC + aad)
mk(tmp / "old.encvault", core_ + c.footer_bytes(c.TAG_MAGIC + b"\x01" + epp + n + len(ct).to_bytes(4, "big") + ct))
assert T.inspect_file(tmp / "old.encvault", c.unlock_admin(tmp / "admin.key", "old-admin-pass"))["tag"]["original_name"] == "old" and "OLD 2.x" in T.inspect_file(tmp / "old.encvault", priv)["status"]
for x in ("x.encvault", "old.encvault"): (tmp / x).unlink()
print("  ok  tags: sealed, bound to their file, 2.x tags still readable")

# ---- a built ENCVault folder, shortcuts moved elsewhere
def wipe_out(p): W._unprotect_all(Path(p)); shutil.rmtree(p)       # locked directories refuse deletion on Windows
def build(folder, bid):
    files = {n: hashlib.sha256(mk(folder / n, n.encode()).read_bytes()).hexdigest() for n in W.PROGRAMS}
    mk(folder / c.MANIFEST_NAME, json.dumps({"magic": "ENCVMANIFEST", "build_id": bid, "files": files}).encode())
    for n in ("Open ENCVault.exe", "Open ENCVault Admin.exe", "Open ENCVault Uninstall.exe"): mk(folder / c.SHORTCUT_DIR_NAME / n)
build(home, "b1"); assert s.check_program_files()[0] == "ok"; mk(home / "ENCVault.exe", b"damaged"); assert s.check_program_files()[0] == "bad"; build(home, "b1")
assert [L.target_name(Path(n)) for n in ("Open ENCVault.exe", "Open ENCVault Admin (1).exe", "Open ENCVault Uninstall.exe")] == ["ENCVault.exe", "ENCVaultAdmin.exe", "ENCVaultUninstall.exe"]
def at(p): os.environ["ENCVAULT_LAUNCHER_PATH"] = str(p)
at(home / c.SHORTCUT_DIR_NAME / "Open ENCVault.exe"); assert L.find_quick("ENCVault.exe") == home
L.drives = lambda: [tmp]                                       # do not search the real drives of this computer
sc = mk(tmp / "user" / "Desktop" / "Open ENCVault Admin.exe"); at(sc); assert L.find_quick("ENCVaultAdmin.exe") is None
hits = L.find_wide("ENCVaultAdmin.exe"); assert home in hits, hits
L.save_cache(home); assert L.find_quick("ENCVaultAdmin.exe") == home
os.rename(home, tmp / "user" / "Documents-moved"); assert L.find_quick("ENCVaultAdmin.exe") is None
assert tmp / "user" / "Documents-moved" in L.find_wide("ENCVaultAdmin.exe"); os.rename(tmp / "user" / "Documents-moved", home)
mk(tmp / "user" / "fake" / "ENCVaultAdmin.exe"); assert not L.valid(tmp / "user" / "fake", "ENCVaultAdmin.exe"), "a folder without manifest is never started"
print("  ok  shortcuts find ENCVault after either side was moved")

# ---- uninstall: nothing left, nothing foreign outside touched
bk = tmp / "bk"; bk.mkdir(); s.create_backup([ew], [], bk)
out = d.create_vault_dir(tmp / "user", "Hidden", "ten-chars-1"); d.register_dir(out); (out / "empty" / "deeper").mkdir(parents=True); mk(out / "note.docx")
stray = d.create_vault_dir(tmp / "bk", "Forgotten", "ten-chars-1"); lost = c.encrypt_to_vault(src, tmp / "lost", tmp / "lost", "lost", PW, FAST)
mk(home / "my own file.txt"); (home / ".hidden-empty" / "x").mkdir(parents=True)
photos = mk(tmp / "Photos" / "holiday.jpg").parent; mk(photos / d.LOCK_FILE, b"{}")
rows = d.load_registry(); d.save_registry(rows + [{"id": "a" * 32, "name": "forged", "path": str(photos)}])
c.append_history({"action": "encrypt", "vault": str(photos / "holiday.jpg"), "key": str(src)})
old = tmp / "lad" / "ENCVault"; mk(old / "admin.key"); mk(tmp / "lad" / "Programs" / "ENCVault" / "encvault.install"); mk(tmp / "lad" / "Programs" / "ENCVault" / "ENCVault.exe")
plan = W.build_plan(); G = {k for k, _ in W.GROUPS}
assert {t.path for t in plan.groups["vault_dirs"]} == {w, out} and plan.whole_folder and any("forged" in x for x in plan.skipped), plan
assert not any(dirs_ == photos for dirs_ in [t.path for ts in plan.groups.values() for t in ts]) and {f.name for f in W.foreign_in(plan, G)} == {"note.docx", "my own file.txt"}, W.foreign_in(plan, G)
assert [t.path for t in plan.groups["cache"]][0] == sc and "legacy" not in plan.groups and str(old) not in W.manifest_text(plan, G) and len(plan.groups["loose"]) == 3, plan.groups
DATA, APP = set(W.DATA_GROUPS), G - set(W.DATA_GROUPS); assert DATA == {"passwords", "vault_dirs", "loose", "backups", "extras"}
res = d.scan_for_files([str(tmp)], lambda: False, lambda *a: None, lambda p: True, launchers=True); W.add_scan(plan, res)
assert {t.path for t in plan.groups["extras"]} == {stray, lost.vault_path, lost.key_path}, plan.groups["extras"]
txt = W.manifest_text(plan, G); assert str(out) in txt and "note.docx" in txt and out.exists()
# a target swapped after planning is refused
d.unprotect_dir(out); os.rename(out, tmp / "parked"); shutil.move(d.create_vault_dir(tmp, "Hidden", "ten-chars-1"), out)
rep = W.execute(plan, G - {"program"}); assert len(rep["refused"]) == 1 and out.exists() and not rep["errors"], rep
wipe_out(out); os.rename(tmp / "parked", out)
# the default (nothing of the user's data ticked): directories are unlocked into one zip, everything else survives where it is
def tree(root, skip=()): return {p.relative_to(root).as_posix(): p.read_bytes() for p in Path(root).rglob("*") if p.is_file() and p.name not in skip}
def unzip(z, to):
    with zipfile.ZipFile(z) as f: assert f.testzip() is None; f.extractall(to)
    return to
LOCKS = (d.LOCK_FILE, d.README_NAME)
w = d.create_vault_dir(home, "Work", "ten-chars-1"); ew = d.register_dir(w); r = enc("taxes", w, tmp / "usb"); bk.mkdir(exist_ok=True); s.create_backup([ew], [], bk)
stray = d.create_vault_dir(tmp / "bk", "Forgotten", "ten-chars-1"); mk(stray / "f.encvault", b"F"); sc = mk(tmp / "user" / "Desktop" / "Open ENCVault Admin.exe"); at(sc); L.save_cache(home)
w2 = d.create_vault_dir(home, "Keep me", "ten-chars-1"); d.register_dir(w2); (w2 / "empty").mkdir()
twin = d.create_vault_dir(tmp / "bk", "work", "ten-chars-1"); mk(twin / "same name.encvault", b"twin"); d.register_dir(twin)      # same name as another directory
odd = [mk(home / "sub" / "deep" / n, n.encode()) for n in ("damaged.encvault", "x.enckey", "very old.keyvault")]
# a second ENCVault on this computer: its directory is never unlocked or moved
second = tmp / "Second ENCVault"; build(second, "z"); theirs = d.create_vault_dir(second, "Theirs", "ten-chars-1"); shared = d.create_vault_dir(tmp / "user", "Shared", "ten-chars-1"); d.register_dir(shared)
mk(second / ".encvault" / "config.json", json.dumps({"schema": d.SCHEMA, "dirs": [{"id": d.dir_id_at(x), "name": x.name, "path": str(x)} for x in (theirs, shared)]}).encode())
plan = W.build_plan(); W.add_scan(plan, d.scan_for_files([str(tmp)], lambda: False, lambda *a: None, lambda p: True, launchers=True))
moved = {t.path for t in W.to_zip(plan, APP)}; assert moved == {w, w2, out, twin, stray, *odd}, moved
assert {shared, theirs} <= {t.path for t in W.stays(plan, APP)} and not W.to_zip(plan, APP - {"program"}) and w not in {t.path for t in W.to_zip(plan, APP | {"vault_dirs"})}
assert {f.name for f in W.plain_in_zip(plan, APP)} == {"note.docx"} and {f.name for f in W.foreign_in(plan, APP)} == {"my own file.txt"}
Z = tmp / "user" / "Desktop" / "kept.zip"; txt = W.manifest_text(plan, APP, Z); assert "UNLOCK AND MOVE" in txt and "readable in the zip" in txt and "used by the ENCVault in" in txt
for bad, lbl in ((home / "a.zip", "zip in the ENCVault folder"), (out / "a.zip", "zip in a vault directory"), (tmp / "nowhere" / "a.zip", "zip in a missing folder"), (src, "an existing file")): assert W.zip_problem(bad, plan, APP), lbl
everything = tree(tmp); assert W.zip_problem(Z, plan, APP) is None
def nothing_changed(): assert tree(tmp) == everything, set(tree(tmp)) ^ set(everything)
expect(c.EncVaultError, lambda: W.execute(plan, APP), "no zip file chosen"); nothing_changed()
du = shutil.disk_usage; shutil.disk_usage = lambda p: type("U", (), {"free": 5})(); expect(c.EncVaultError, lambda: W.execute(plan, APP, zip_to=Z), "not enough space for the zip"); shutil.disk_usage = du; nothing_changed()
class Full(zipfile.ZipFile):
    def open(self, name, mode="r", **k):
        if mode == "w" and "Keep" in getattr(name, "filename", ""): raise OSError(28, "No space left on device")
        return super().open(name, mode, **k)
real = W.zipfile.ZipFile; W.zipfile.ZipFile = Full; expect(c.EncVaultError, lambda: W.execute(plan, APP, zip_to=Z), "disk becomes full while zipping"); W.zipfile.ZipFile = real; nothing_changed()
def rot(p, *a): b = bytearray(p.read_bytes()); b[b.index(b"%PDF") if b"%PDF" in b else len(b) // 2] ^= 1; p.write_bytes(b)
fs = W.os.fsync; W.os.fsync = lambda fd: (fs(fd), rot(Z.with_name(Z.name + ".part")))[0]; expect(c.EncVaultError, lambda: W.execute(plan, APP, zip_to=Z), "zip damaged on the drive"); W.os.fsync = fs; nothing_changed()
W.os.fsync = lambda fd: (fs(fd), mk(w2 / "added meanwhile.encvault"))[0]; expect(c.EncVaultError, lambda: W.execute(plan, APP, zip_to=Z), "directory changed while zipping"); W.os.fsync = fs; d.unprotect_dir(w2); (w2 / "added meanwhile.encvault").unlink(); d.protect_dir(w2); nothing_changed()
if os.name != "nt":
    (w2 / "link").symlink_to(photos, target_is_directory=True); expect(c.EncVaultError, lambda: W.execute(plan, APP, zip_to=Z), "link inside a directory"); (w2 / "link").unlink(); nothing_changed()
want = {"Work": tree(w, LOCKS), "work (2)": tree(twin, LOCKS), "Keep me": tree(w2, LOCKS), "Hidden": tree(out, LOCKS), "Forgotten": tree(stray, LOCKS)}
usb, others, bks = tree(tmp / "usb"), tree(second), tree(bk); late = mk(home / "created after the review.enckey")
rep = W.execute(plan, APP, zip_to=Z); assert not rep["errors"] and not rep["refused"] and rep["zip"] == Z and Z.exists() and not list(Z.parent.glob("*.part")), rep
x = unzip(Z, tmp / "unzipped"); names = {p.name.lower(): p for p in x.iterdir()}
got = [tree(x / n) for n in ("Work", "work (2)")] if (x / "Work").exists() else [tree(x / n) for n in ("work", "Work (2)")]
assert sorted(map(sorted, got)) == sorted(map(sorted, (want["Work"], want["work (2)"]))) and all(tree(x / n) == want[n] for n in ("Keep me", "Hidden", "Forgotten")), names
assert tree(x / W.ZIP_OTHER / "sub" / "deep") == {p: p.encode() for p in ("damaged.encvault", "x.enckey", "very old.keyvault")} and (x / "Keep me" / "empty").is_dir() and not [p for p in x.rglob("*") if p.name in LOCKS]
t = (x / "HOW TO OPEN.txt").read_text(encoding="utf-8-sig"); assert "Hidden" in t and "Extract All" in t
vf = next(p for p in x.rglob("taxes.encvault")); c.decrypt_from_vault(vf, r.key_path, PW, tmp / "from-zip"); assert (tmp / "from-zip" / "Tax Return.pdf").read_bytes() == src.read_bytes(), "a vault from the zip opens"
assert not any(p.exists() for p in (w, w2, out, twin, stray)) and tree(tmp / "usb") == usb and tree(second) == others and shared.exists() and all(tree(bk).get(k) == v for k, v in bks.items() if not k.startswith((".Forgotten", ".work")))
assert late.exists() and [p.name for p in home.iterdir()] == [late.name] or (home / "my own file.txt").exists(), list(home.iterdir())
assert not sc.exists() and not (tmp / "cache").exists() and (old / "admin.key").exists() and (tmp / "lad" / "Programs" / "ENCVault" / "ENCVault.exe").exists(), "ENCVault 2.x is not touched"
print("  ok  default uninstall: directories unlocked into one checked zip, nothing lost, other copies untouched")
# without anything kept inside, the ENCVault folder goes completely; default place of the zip
for p in home.iterdir(): wipe_out(p) if p.is_dir() else p.unlink()
for p in (shared, second, bk, tmp / "unzipped", tmp / "from-zip"): wipe_out(p)
bk.mkdir(); build(home, "b9"); c.write_admin_file(A, j); k1 = d.create_vault_dir(home, "Inside", "ten-chars-1"); mk(k1 / "a.encvault", b"A"); d.register_dir(k1)
W.desktop_dir = lambda: tmp / "user" / "Desktop"; z1 = W.default_zip(); assert z1.parent == tmp / "user" / "Desktop" and z1.suffix == ".zip"; z1.write_bytes(b""); assert W.default_zip() != z1
W.desktop_dir = lambda: tmp / "user" / "OneDrive - Me" / "Desktop"; (tmp / "user" / "OneDrive - Me" / "Desktop").mkdir(parents=True); z2 = W.default_zip(); assert z2.parent == tmp / "user" and W.is_synced(W.desktop_dir())
plan = W.build_plan(); rep = W.execute(plan, APP, zip_to=z2); assert not home.exists() and not rep["errors"] and tree(unzip(z2, tmp / "u2") / "Inside") == {"a.encvault": b"A"}, rep
# everything again, for the complete removal
home.mkdir(); w2 = d.create_vault_dir(home, "Keep me", "ten-chars-1"); out = d.create_vault_dir(tmp / "user", "Hidden", "ten-chars-1"); (out / "empty" / "deeper").mkdir(parents=True); build(home, "b2"); c.write_admin_file(A, j); w = d.create_vault_dir(home, "Work", "ten-chars-1"); mk(home / "my own file.txt"); (home / ".hidden-empty" / "x").mkdir(parents=True)
sc = mk(tmp / "user" / "Desktop" / "Open ENCVault Admin.exe"); at(sc); L.save_cache(home)
ew = d.register_dir(w); d.register_dir(w2); d.register_dir(out); r = enc("taxes", w, tmp / "usb", recovery=True); lost = c.encrypt_to_vault(src, tmp / "lost", tmp / "lost", "lost", PW, FAST)
stray = d.create_vault_dir(tmp / "user", "Forgotten", "ten-chars-1"); bk.mkdir(exist_ok=True); s.create_backup([ew], [], bk)
# full removal
if os.name != "nt": (home / "link").symlink_to(photos, target_is_directory=True); (out / "link").symlink_to(photos, target_is_directory=True)
plan = W.build_plan(); W.add_scan(plan, d.scan_for_files([str(tmp)], lambda: False, lambda *a: None, lambda p: True, launchers=True)); rep = W.execute(plan, G); assert not rep["errors"] and not rep["refused"], rep
assert (old / "admin.key").exists() and (tmp / "lad" / "Programs" / "ENCVault" / "encvault.install").exists(), "2.x is not touched"
for gone in (home, out, w, w2, stray, sc, tmp / "cache", r.key_path, r.recovery_path, lost.vault_path): assert not gone.exists(), gone
assert not list(bk.glob("*")) and not (tmp / "usb").exists() and (photos / "holiday.jpg").exists() and src.exists() and (tmp / "out" / "Tax Return.pdf").exists()
print("  ok  complete removal: folder, hidden and empty directories, backups, moved shortcuts; 2.x is left alone")
# unpacked straight into a personal folder: only ENCVault's own files go
for p in (tmp / "user" / "Desktop").glob("*.zip"): p.unlink()
c.PROGRAM_DIR = tmp / "user" / "Desktop"; c.APP_DIR = c.PROGRAM_DIR / ".encvault"; c.CONFIG = c.APP_DIR / "config.json"; c.HISTORY = c.APP_DIR / "history.jsonl"; c.BACKUPS_DB = c.APP_DIR / "backups.json"
build(c.PROGRAM_DIR, "b3"); mk(c.PROGRAM_DIR / "thesis.docx"); mk(c.PROGRAM_DIR / "README.txt", b"notes of another program"); plan = W.build_plan(); assert not plan.whole_folder and W.is_protected_location(Path(c.PROGRAM_DIR.anchor)) and W.is_protected_location(tmp / "user")
rep = W.execute(plan, G); assert (c.PROGRAM_DIR / "thesis.docx").exists() and sorted(p.name for p in c.PROGRAM_DIR.iterdir()) == ["README.txt", "thesis.docx"], (rep, list(c.PROGRAM_DIR.iterdir()))

# ---- the installer: terms and passkey for everybody, updates keep data
import encvault_setup as I
os.environ["ENCVAULT_CACHE_DIR"] = str(tmp / "cache2"); pay = tmp / "payload"; build(pay, "p1"); shutil.rmtree(pay / c.SHORTCUT_DIR_NAME); mk(pay / I.LAUNCHER, b"launcher"); [mk(pay / n, b"ENCVault text") for n in I.TEXTS]
assert not any("admin" in p.name.lower() and p.suffix != ".exe" for p in pay.iterdir()), "an installer never contains a passkey"
I.shortcut_places = lambda: {"desktop": tmp / "user" / "Desktop", "start": tmp / "ad" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "ENCVault"}      # never the real Desktop
F = tmp / "user" / "ENCVault"
for badp, lbl in (("", "empty path"), ("relative/x", "relative path"), (str(tmp / "user"), "home folder"), (str(tmp / "user" / "Desktop"), "Desktop itself"), (str(tmp / "lad" / "x"), "AppData"), (str(photos), "folder with other files"), (str(photos / "holiday.jpg" / "x") if os.name == "nt" else str(tmp / "Photos" / "holiday.jpg"), "a file")):
    expect((c.EncVaultError, OSError), lambda: I.check_folder(badp), "refuses " + lbl)
lv = tmp / "user" / "Left"; mk(lv / ".Old.vault" / d.LOCK_FILE, b"{}"); mk(lv / ".Old.vault" / "note.docx"); mk(lv / "sub" / "b.enckey"); assert I.check_folder(str(lv)) == lv, "vaults left by an earlier uninstall do not block it"
mk(lv / "sub" / "photo.jpg"); expect(c.EncVaultError, lambda: I.check_folder(str(lv)), "refuses vaults mixed with other files"); shutil.rmtree(lv)
doc1, doc2 = c.create_admin_file("person-one-key-1", "passkey"), c.create_admin_file("person-two-key-2", "passkey"); assert doc1["pub"] != doc2["pub"]
res = I.install(pay, F, doc1, "terms"); assert I.is_installed(F) and c.unlock_admin(c.admin_file_path(F), "person-one-key-1") and (F / "TERMS.txt").exists(), res
assert json.loads((F / ".encvault" / "terms-accepted.json").read_text())["terms_sha256"] == hashlib.sha256(b"terms").hexdigest()
assert (I.shortcut_places()["desktop"] / "Open ENCVault.exe").exists() and len(list(I.shortcut_places()["start"].iterdir())) == 3 and len(res["shortcuts"]) == 4
if os.name == "nt":
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, W.INSTALL_REG) as k: assert winreg.QueryValueEx(k, "InstallLocation")[0] == str(F) and "ENCVaultUninstall.exe" in winreg.QueryValueEx(k, "UninstallString")[0]
assert L.valid(F, "ENCVault.exe") and not [p for p in F.rglob("*.tmp")]
mk(F / ".Mine.vault" / "a.encvault", b"data"); mk(F / ".encvault" / "history.jsonl", b"{}"); build(pay, "p2"); shutil.rmtree(pay / c.SHORTCUT_DIR_NAME); mk(pay / "ENCVault.exe", b"new version")
I.install(pay, F, None, "terms", False, False); assert (F / "ENCVault.exe").read_bytes() == b"new version" and (F / ".Mine.vault" / "a.encvault").read_bytes() == b"data" and (F / ".encvault" / "history.jsonl").exists() and c.unlock_admin(c.admin_file_path(F), "person-one-key-1")
G2 = tmp / "user" / "Second"; real = I.put_shortcuts; I.put_shortcuts = lambda *a: (_ for _ in ()).throw(OSError(28, "full")); expect(c.EncVaultError, lambda: I.install(pay, G2, doc2, "t"), "disk full while installing"); I.put_shortcuts = real; assert not G2.exists(), "a failed installation leaves nothing"
(pay / "ENCVaultAdmin.exe").unlink(); expect((c.EncVaultError, OSError), lambda: I.install(pay, F, None, "t"), "incomplete installer"); assert (F / "ENCVault.exe").read_bytes() == b"new version" and not [p for p in F.rglob("*.tmp")]
# installed copy: default uninstall removes programs, shortcuts and Start menu folder, keeps the vault
start = I.shortcut_places()["start"]; c.PROGRAM_DIR = F; c.APP_DIR = F / ".encvault"; c.CONFIG = c.APP_DIR / "config.json"; c.HISTORY = c.APP_DIR / "history.jsonl"; c.BACKUPS_DB = c.APP_DIR / "backups.json"
mk(F / "ENCVaultAdmin.exe"); plan = W.build_plan(); zf = tmp / "user" / "mine.zip"; rep = W.execute(plan, APP, zip_to=zf); assert not start.exists() and not (tmp / "user" / "Desktop" / "Open ENCVault.exe").exists() and not (F / "ENCVault.exe").exists() and not F.exists() and tree(unzip(zf, tmp / "u3") / W.ZIP_OTHER)[".Mine.vault/a.encvault"] == b"data" and not (tmp / "cache2").exists(), rep
if os.name == "nt":
    expect(OSError, lambda: winreg.OpenKey(winreg.HKEY_CURRENT_USER, W.INSTALL_REG), "app list entry is gone"); winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\ENCVaultSelfTest")
print("  ok  installer: own passkey for everybody, updates keep data, clean uninstall")
shutil.rmtree(tmp, ignore_errors=True)
print("ADMIN AND UNINSTALL TESTS PASSED")
