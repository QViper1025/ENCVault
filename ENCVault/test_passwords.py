"""ENCVault self-test: password manager - encryption, tampering, import, backup, reinstall, uninstall. Temporary folders only."""
import json, os, shutil, sys, tempfile, zipfile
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
import encvault_passwords as P
import encvault_store as s
import encvault_wipe as W
assert str(c.APP_DIR).startswith(str(tmp)), "refusing to run outside the temp folder"
W.INSTALL_REG = r"Software\ENCVaultSelfTest\New"      # never the real app list
c.ADMIN_KDF = d.DIR_KDF = c.KdfParams(8 * 1024, 1, 1)
A = c.admin_file_path()

def expect(exc, fn, label):
    try:
        fn()
    except exc as e:
        print(f"  ok  {label}: {type(e).__name__}"); return e
    raise SystemExit(f"NOT REJECTED: {label}")

def names(st): return sorted((e["site"], e["username"], e["password"]) for e in st.entries)
def open_with(secret, path=None): return P.open_store(c.unlock_admin(A, secret)) if path is None else P.open_file(path, c.unlock_admin(path, secret))

# ---- first use, saving, reopening
ONE, TWO = "first-admin-passkey", "second-admin-passkey"
assert P.state() == "none"; expect(c.EncVaultError, lambda: P.PasswordStore(c.X25519PrivateKey.generate()).put("x", "", "y"), "no admin file")
c.write_admin_file(A, c.create_admin_file(ONE, "passkey")); st = open_with(ONE); assert not st.entries and P.state() == "none"
F = P.store_path(); a = st.put("  GitHub \n", "me@example.com", "S3cret-Ünïcode-🔑", "line 1\nline 2\n"); b = st.put("Bank", "", "pa ss{w}ord"); assert P.state() == "ok" and F.parent == c.APP_DIR
st.add_generated("Password", "gen-value-1"); st = open_with(ONE)
assert names(st) == [("Bank", "", "pa ss{w}ord"), ("GitHub", "me@example.com", "S3cret-Ünïcode-🔑")] and st.get(a)["notes"] == "line 1\nline 2" and st.generated[0]["value"] == "gen-value-1"
expect(c.WrongPasswordError, lambda: open_with("wrong-admin-passkey"), "wrong passkey")
expect(c.EncVaultError, lambda: st.put(" ", "u", "p"), "entry without a name"); expect(c.EncVaultError, lambda: st.put("x", "u", ""), "entry without a password")
t0 = st.get(b)["created"]; st.put("Bank", "me", "new", "", b); assert len(open_with(ONE).entries) == 2 and st.get(b)["created"] == t0 and st.get(b)["password"] == "new"
st.remove(b); assert [e["site"] for e in open_with(ONE).entries] == ["GitHub"]
for i in range(P.KEEP_GENERATED + 5): st.add_generated("Password", f"g{i}")
g = open_with(ONE).generated; assert len(g) == P.KEEP_GENERATED and g[0]["value"] == f"g{P.KEEP_GENERATED + 4}"; st.clear_generated(); assert not open_with(ONE).generated

# ---- nothing readable in any file, no signing key, a new key and nonce for every save
raw = F.read_text(); j = json.loads(raw)
for p in home.rglob("*"):
    if p.is_file():
        for word in ("GitHub", "me@example", "S3cret", "line 1", ONE): assert word.encode() not in p.read_bytes(), (p, word)
assert "sign" not in j["admin"] and json.loads(A.read_text())["sign"] not in raw; st.put("GitHub", "me@example.com", "S3cret-Ünïcode-🔑", "line 1\nline 2", a); k = json.loads(F.read_text()); assert j["salt"] != k["salt"] and j["nonce"] != k["nonce"]
print("  ok  nothing readable on the drive")

# ---- tampering: every single changed character is noticed
good = F.read_bytes(); priv = c.unlock_admin(A, ONE); doc = json.loads(good); hits = 0
for key in ("salt", "nonce", "data"):
    for i in (0, len(doc[key]) // 2, len(doc[key]) - 5):
        x = dict(doc); x[key] = x[key][:i] + ("A" if x[key][i] != "A" else "B") + x[key][i + 1:]; F.write_text(json.dumps(x))
        try: P.open_store(priv); raise SystemExit(f"tampering not noticed: {key} {i}")
        except c.EncVaultError: hits += 1
for key, v in (("mode", "pattern"), ("m", 16384), ("t", 2), ("salt", c._e(b"0" * 32))):
    x = json.loads(good); x["admin"][key] = v; F.write_text(json.dumps(x))
    try: P.open_store(priv); raise SystemExit(f"tampering not noticed: admin {key}")
    except c.EncVaultError: hits += 1
assert hits == 13; print("  ok  13 kinds of tampering noticed")
for bad in (b"", b"{}", b"[]", good[:200], b"\xff\xfe", good.replace(b'"v": 1', b'"v": 9', 1)): F.write_bytes(bad); assert P.state() == "damaged", bad[:20]
h = s.health(set()); assert "passwords_damaged" in {i["kind"] for i in h["issues"]} and ("Saved passwords", "bad") in {(n, x) for n, x, _ in h["checks"]}
aside = P.set_aside(); assert P.state() == "none" and aside.exists(); aside.unlink(); F.write_bytes(good); assert names(open_with(ONE)) == names(st)

# ---- a failed save changes neither the file nor the open list
before, rw, rp = F.read_bytes(), c.os.fsync, c.os.replace
c.os.fsync = lambda fd: (_ for _ in ()).throw(OSError(28, "No space left on device")); expect(c.EncVaultError, lambda: st.put("Lost", "", "x"), "disk full"); c.os.fsync = rw
c.os.replace = lambda *a: (_ for _ in ()).throw(PermissionError(13, "in use")); expect(c.EncVaultError, lambda: st.remove(a), "file in use"); c.os.replace = rp
def rot(fd):
    rw(fd); t = next(c.APP_DIR.glob("*.tmp")); b = bytearray(t.read_bytes()); b[-20] ^= 1; t.write_bytes(bytes(b))
c.os.fsync = rot; expect(c.EncVaultError, lambda: st.put("Lost", "", "x"), "written wrongly by the drive"); c.os.fsync = rw
assert F.read_bytes() == before and names(st) == names(open_with(ONE)) and not list(c.APP_DIR.glob("*.tmp")); print("  ok  failed saves change nothing")

# ---- backup and Dashboard
bk = tmp / "bk"; bk.mkdir(); w = lambda: {n: x for n, x, _ in s.health(set())["checks"]}["Saved passwords"]; assert w() == "warn"
b1 = s.create_backup([], [], bk)["folders"][0]; assert w() == "ok" and s.verify_backup(b1)["ok"] and (b1 / P.EXPORT_NAME).read_bytes() == F.read_bytes(); st.put("Added later", "x", "y"); assert w() == "warn"
rs = tmp / "rs"; rs.mkdir(); r = s.restore_backup(b1, rs); assert r["passwords"].name == P.EXPORT_NAME and r["passwords"].read_bytes() == (b1 / P.EXPORT_NAME).read_bytes() and "Added later" in {e["site"] for e in open_with(ONE).entries}

# ---- import: nothing overwritten, nothing doubled
assert st.merge(open_with(ONE, r["passwords"])) == (0, 1); st.put("GitHub", "me@example.com", "changed since", "", a)
assert st.merge(open_with(ONE, r["passwords"])) == (1, 0) and {("GitHub", "me@example.com", "changed since"), ("GitHub (imported)", "me@example.com", "S3cret-Ünïcode-🔑")} <= set(names(st)) and len({e["id"] for e in st.entries}) == 3
expect(c.WrongPasswordError, lambda: open_with(TWO, r["passwords"]), "import with the wrong passkey"); expect(c.FormatError, lambda: P.owner(A), "import of another kind of file")

# ---- admin file replaced: the list still opens with the passkey it was saved with, then moves to the new one
want, old = names(st), open_with(ONE); c.write_admin_file(A, c.create_admin_file(TWO, "passkey")); assert P.state() == "other"
expect(c.EncVaultError, lambda: st.put("x", "", "y"), "saving after the admin file was swapped"); assert names(open_with(ONE, F)) == want
new = P.PasswordStore(c.unlock_admin(A, TWO)); new.merge(old); assert P.state() == "ok" and names(open_with(TWO)) == want; expect(c.WrongPasswordError, lambda: c.unlock_admin(F, ONE), "earlier passkey no longer works")
dots = c.pattern_secret([0, 1, 2, 3, 4, 9, 14, 19]); pt = tmp / "pattern"; F.rename(pt); c.write_admin_file(A, c.create_admin_file(dots, "pattern")); q = open_with(dots); q.merge(open_with(TWO, pt)); assert names(open_with(dots)) == want and c.admin_mode(F) == "pattern"; print("  ok  passkey and pattern")

# ---- uninstall: not ticked = in the zip, still encrypted, and usable after a reinstall with a new passkey
def build(folder):
    files = {n: c.hashlib.sha256(n.encode()).hexdigest() for n in W.PROGRAMS}; [(folder / n).write_bytes(n.encode()) for n in W.PROGRAMS]
    (folder / c.MANIFEST_NAME).write_text(json.dumps({"magic": "ENCVMANIFEST", "build_id": "b1", "files": files}))
build(home); G = {k for k, _ in W.GROUPS}; APP = G - set(W.DATA_GROUPS); plan = W.build_plan(); assert [t.path for t in plan.groups["passwords"]] == [F] and not plan.groups["loose"] and [t.path for t in W.to_zip(plan, APP)] == [F]
txt = W.manifest_text(plan, APP); assert "[MOVE INTO ONE ZIP FILE]" in txt and "UNLOCK" not in txt; expect(c.EncVaultError, lambda: W.execute(plan, APP), "no zip file chosen"); assert F.exists()
(home / ".encvault" / f"passwords damaged{P.EXT}").write_bytes(b"old damaged file"); vd = d.create_vault_dir(home, "Extra", "ten-chars-1"); d.register_dir(vd); (vd / "v.encvault").write_bytes(b"v"); data = F.read_bytes()
plan = W.build_plan(); Z = tmp / "user" / "kept.zip"; rep = W.execute(plan, APP, zip_to=Z); assert not rep["errors"] and not rep["refused"] and not home.exists(), (rep, list(home.rglob("*")) if home.exists() else "")
with zipfile.ZipFile(Z) as z:
    n = z.namelist(); assert z.read(P.EXPORT_NAME) == data and f"{W.ZIP_OTHER}/.encvault/passwords damaged{P.EXT}" in n and "Extra/v.encvault" in n, n
    note = z.read("HOW TO OPEN.txt").decode("utf-8-sig"); assert "OLD admin passkey" in note and "Extract All" in note; z.extract(P.EXPORT_NAME, tmp / "x")
home.mkdir(); c.write_admin_file(A, c.create_admin_file(ONE, "passkey")); st = open_with(ONE); assert not st.entries and st.merge(open_with(dots, tmp / "x" / P.EXPORT_NAME))[0] == len(want) and names(open_with(ONE)) == want; print("  ok  uninstall, reinstall with a new passkey, import")
# ticked = deleted; a password file that appears after the review is kept
build(home); plan = W.build_plan(); assert W.count_data(plan, G) == 1 and not W.to_zip(plan, G); rep = W.execute(plan, G); assert not home.exists() and not rep["errors"], rep
home.mkdir(); c.write_admin_file(A, c.create_admin_file(ONE, "passkey")); build(home); plan = W.build_plan(); open_with(ONE).put("late", "", "x"); rep = W.execute(plan, APP); assert F.exists() and rep["kept"] and not (home / "ENCVault.exe").exists(), rep
# ENCVault in a shared folder: the passwords go into the zip as well
(home / c.MANIFEST_NAME).unlink(missing_ok=True); c.write_admin_file(A, c.create_admin_file(TWO, "passkey")); (home / "holiday.jpg").write_bytes(b"photo"); plan = W.build_plan(); assert not plan.whole_folder; Z2 = tmp / "user" / "two.zip"; rep = W.execute(plan, APP, zip_to=Z2)
assert not F.exists() and P.EXPORT_NAME in zipfile.ZipFile(Z2).namelist() and [p.name for p in home.iterdir()] == ["holiday.jpg"], (rep, list(home.iterdir())); print("  ok  saved passwords are never lost by uninstalling")
shutil.rmtree(tmp, ignore_errors=True)
print("PASSWORD MANAGER TESTS PASSED")
