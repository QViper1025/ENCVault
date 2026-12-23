"""ENCVault self-test: backup, restore, health checks, security report. Temporary folders only."""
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
import encvault_store as s

w = d.create_vault_dir(tmp, "Work", "ten-chars-1"); ew = d.register_dir(w)
src = mk(tmp / "doc.txt", b"hello" * 100); usb = tmp / "usb"; (tmp / "bk").mkdir(); (tmp / "kb").mkdir()
def enc(name, v, k, pw=PW, **kw):
    r = c.encrypt_to_vault(src, v, k, name, pw, FAST, **kw)
    c.append_history({"action": "encrypt", "file": name, "size": r.size, "vault": str(r.vault_path), "key": str(r.key_path), "recovery": str(r.recovery_path or "")}); return r
r1, r2, r3 = enc("in-dir", w, w), enc("other-pw", w, w, "a-different-password"), enc("loose", tmp / "loose", usb)

# ---- health: locked directory is "not checked", never "ok"
h = s.health(set()); st = {n: x for n, x, _ in h["checks"]}
assert h["overall"] != "ok" and st["Vaults and keys"] == "skipped" and h["counts"]["locked"] == 1, h["checks"]
h = s.health({ew["id"]}); assert h["counts"]["vaults"] == 3 and h["counts"]["missing_keys"] == 0 and h["counts"]["no_backup"] == 3, h["counts"]

# ---- backup, verification with trial decryption
b = s.create_backup([ew], s.known_loose_files(), tmp / "bk"); bf = b["folders"][0]; assert not b["vaults_without_key"]
assert s.health({ew["id"]})["counts"]["no_backup"] == 0
v = s.verify_backup(bf, password=PW); assert v["ok"] and v["tested"] == 2 and v["other_password"] == 1, v
b2 = s.create_backup([ew], s.known_loose_files(), tmp / "bk", tmp / "kb"); vf, kf = b2["folders"]
assert not list(vf.rglob("*.enckey")) and len(list(kf.rglob("*.enckey"))) == 3 and not list(kf.rglob("*.encvault"))
assert len(s.verify_backup(vf)["vaults_without_key"]) == 3 and not s.verify_backup(vf, kf)["vaults_without_key"]
expect(c.EncVaultError, lambda: s.verify_backup(vf, bf), "key backup of a different backup")
expect(c.EncVaultError, lambda: s.create_backup([ew], [], w), "backup into the directory itself")
expect(c.CancelledError, lambda: s.create_backup([ew], [], tmp / "bk", cancel=lambda: True), "cancelled backup")
assert not [p for p in (tmp / "bk").iterdir() if p.name.startswith(".")], "no half backup may stay behind"

# ---- damaged backups are caught and refused
t = next(bf.rglob("in-dir.encvault")); raw = t.read_bytes(); t.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1])); v = s.verify_backup(bf); assert not v["ok"], v
expect(c.EncVaultError, lambda: s.restore_backup(bf, tmp / "bk"), "restore from damaged backup")
assert any(i["kind"] == "backup_failed" for i in s.health({ew["id"]})["issues"]); t.write_bytes(raw)
t.unlink(); assert not s.verify_backup(bf)["ok"]; t.write_bytes(raw); assert s.verify_backup(bf)["ok"]
mf = bf / s.BACKUP_MANIFEST; good = mf.read_bytes(); m = json.loads(good)
m["files"][0]["sha256"] = "0" * 64; mf.write_text(json.dumps(m)); expect(c.FormatError, lambda: s.read_backup(bf), "edited manifest")
for evil in ("../../evil", "/abs", "C:/x", "a\\..\\b"):
    m = json.loads(good); m["files"][0]["rel"] = evil; m["digest"] = s._manifest_digest(m); mf.write_text(json.dumps(m)); expect(c.FormatError, lambda: s.read_backup(bf), f"path {evil}")
mf.write_bytes(good)

# ---- restore next to the original: verified, not registered twice; then as a move to a new computer
(tmp / "new").mkdir(); r = s.restore_backup(vf, tmp / "new", kf); assert not r["registered"] and "still in use" in r["not_registered"][0][1] and r["files"] == 8, r
x = c.decrypt_from_vault(next(r["folder"].rglob("in-dir.encvault")), next(r["folder"].rglob("in-dir.enckey")), PW, tmp / "out"); assert x.output_path.read_bytes() == src.read_bytes()
bs = s.create_backup([ew], s.known_loose_files(), tmp / "bk", include_settings=True)["folders"][0]
shutil.rmtree(c.APP_DIR); shutil.move(w, tmp / "old-computer")
assert not d.load_registry(); r = s.restore_backup(bs, tmp / "new", include_settings=True); assert r["registered"] == ["Work"], r
e2 = d.load_registry()[0]; assert Path(e2["path"]).name == ".Work.vault" and e2["id"] == ew["id"] and d.dir_status(e2)[0] == "ok" and d.verify_dir_password(e2["path"], "ten-chars-1")
assert any(h["action"] == "encrypt" for h in c.read_history()), "history travelled along"; print("  ok  moved to a new computer")

# ---- missing key, interrupted operation, moved directory show up as issues
u = {ew["id"]}; d.unprotect_dir(e2["path"])      # on Windows the locked directory refuses this, as it should
next(Path(e2["path"]).glob("in-dir.enckey")).rename(tmp / "stolen.enckey")
c.journal_begin("abc", {"kind": "encrypt", "source": str(src), "vault": "v", "key": "k", "vault_tmp": "", "key_tmp": ""}); mk(Path(e2["path"]) / ".x.part")
kinds = {i["kind"] for i in s.health(u)["issues"]}; assert {"missing_key", "transaction", "temp"} <= kinds, kinds
os.rename(e2["path"], home / Path(e2["path"]).name); kinds = {i["kind"] for i in s.health(u)["issues"]}; assert "dir_moved" in kinds, kinds
c.log_error("TEST", "failure in secret-file.txt"); h = s.health(u, full=True)
red, full = s.security_report(h), s.security_report(h, redact=False)
for word in ("secret-file", "Work", str(tmp), "in-dir", c._user() + "@"): assert word not in red, word
assert "Work" in full and "NOT CHECKED" in red; print("  ok  redacted report leaks no names")
shutil.rmtree(tmp, ignore_errors=True)
print("BACKUP TESTS PASSED")
