"""ENCVault self-test: hidden tags, their history across computers, tamper alerts. Temporary folders only."""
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
import encvault_tags as T

# ---- three computers in one test
def computer(name, passkey):
    def use():
        c.PROGRAM_DIR = tmp / name / "ENCVault"; c.APP_DIR = c.PROGRAM_DIR / ".encvault"; c.CONFIG = c.APP_DIR / "config.json"
        c.HISTORY = c.APP_DIR / "history.jsonl"; c.SETTINGS_FILE = c.APP_DIR / "settings.json"; c.BACKUPS_DB = c.APP_DIR / "backups.json"
        c.JOURNAL_DIR = c.APP_DIR / "journal"; c.ERRLOG = c.APP_DIR / "errors.jsonl"
        c.platform.node = lambda: name + "-PC"; c._user = lambda: name.lower()
    use.name = name; use(); c.PROGRAM_DIR.mkdir(parents=True); c.write_admin_file(c.admin_file_path(), c.create_admin_file(passkey, "passkey"))
    use.priv = c.unlock_admin(c.admin_file_path(), passkey); use.sign = T.signer_pub(); return use
anna, ben, cora = computer("Anna", "annas-admin-key"), computer("Ben", "bens-admin-key-1"), computer("Cora", "coras-admin-key")
def look(who, path):
    who(); rows, bad = c.read_admin_log(who.priv, c.APP_DIR / c.ADMIN_LOG); assert not bad
    r = T.inspect_file(path, who.priv, who.sign, T.log_index(rows)); r["text"] = T.report(r, rows); return r
def level(who, path, want, word=""):
    r = look(who, path); assert r["level"] == want and word in r["status"], (r["level"], r["status"], want, word); return r

anna(); src = mk(tmp / "Anna" / "secret-folder" / "Plan.txt", b"version one"); V = tmp / "Anna" / "out"
r = c.encrypt_to_vault(src, V, V, "plan", PW, FAST, recovery=True); FILES = (r.vault_path, r.key_path, r.recovery_path)
for f in FILES:
    raw = f.read_bytes(); assert b"Plan.txt" not in raw and b"Anna" not in raw and b"secret-folder" not in raw, "nothing readable in the open"
    x = level(anna, f, "ok", "Yours"); assert x["tag"]["original_name"] == "Plan.txt" and x["tag"]["original_dir"].endswith("secret-folder")
    y = level(ben, f, "info", "Tagged by another ENCVault"); assert T.short_id(anna.sign) in y["status"] and y["tag"] is None and "Plan" not in y["text"] and "Anna" not in y["text"].replace(str(tmp), "").replace(str(f), "").replace("Anna" + os.sep, "")
print("  ok  somebody else sees that there is a tag and whose, but not its contents")

# ---- Ben imports, exports; Anna gets it back; Cora copies it as well
ben(); B = tmp / "Ben" / "mine"; B.mkdir(); s.copy_verified(r.vault_path, B / "plan.encvault", event="imported"); s.copy_verified(r.key_path, B / "plan.enckey", event="imported")
assert c.split_footer((B / "plan.encvault").read_bytes())[0] == c.split_footer(r.vault_path.read_bytes())[0], "only the tag may change"
s.copy_verified(B / "plan.encvault", B / "renamed.encvault", event="exported")
x = level(ben, B / "renamed.encvault", "info", "2 later events"); assert "BEN-PC".lower() in x["text"].lower() and str(B) in x["text"] and "2 readable here" in x["status"]
x = level(anna, B / "renamed.encvault", "ok", "Yours, 2 later events"); assert "Ben-PC (ben)" in x["text"] and "Imported" in x["text"] and str(B) not in x["text"].replace(x["path"], ""), x["text"]
cora(); C = tmp / "Cora" / "x"; C.mkdir(); s.copy_verified(B / "renamed.encvault", C / "c.encvault", event="copied")
x = level(ben, C / "c.encvault", "info", "3 later events"); assert "sealed entry by" in x["text"], "Ben cannot read Cora's entry"
assert "Cora-PC" in level(anna, C / "c.encvault", "ok", "3 later")["text"]
for f in (B / "plan.encvault", C / "c.encvault"): anna(); assert c.decrypt_from_vault(f, r.key_path, PW, tmp / "Anna" / "o").tag_note == ""
c.decrypt_from_vault(r.vault_path, B / "plan.enckey", PW, tmp / "Anna" / "o"); print("  ok  history grows on every computer, vault contents untouched")

# ---- Ben changes the file and encrypts it again
ben(); y = c.decrypt_from_vault(B / "plan.encvault", B / "plan.enckey", PW, B); before = (B / "plan.encvault").read_bytes()
assert (B / "plan.encvault").read_bytes() == before; y.output_path.write_bytes(b"version two, by Ben"); r2 = c.encrypt_to_vault(y.output_path, B, B, "plan v2", "bens-own-password", FAST)
x = level(ben, r2.vault_path, "ok", "Yours"); assert "contents CHANGED" in x["text"] and "earlier vault" in x["text"], x["text"]
x = level(anna, r2.vault_path, "info", "another ENCVault"); assert "contents CHANGED" in x["text"] and "Ben-PC" in x["text"] and str(B) not in x["text"].replace(x["path"], ""), x["text"]
level(anna, r2.key_path, "info"); y = c.decrypt_from_vault(r2.vault_path, r2.key_path, "bens-own-password", tmp / "Anna" / "o2"); y.output_path.write_bytes(b"version three")
r3 = c.encrypt_to_vault(y.output_path, V, V, "plan v3", PW, FAST); x = level(anna, r3.vault_path, "ok"); assert x["text"].count("contents CHANGED") == 2 and len(x["history"]) == 4, x["text"]
level(ben, r3.vault_path, "info"); cora(); assert T.public_state(r3.vault_path)[0] == "ok"; print("  ok  changed and re-encrypted files continue the history, both ways")

# ---- damage and tampering: always an alert, and the vault still opens
def variants(f):
    raw = f.read_bytes(); body, block = c.split_footer(raw); doc = json.loads(block[7:]); n = len(body)
    def pack(d): return body + c.footer_bytes(T._pack(d))
    def edit(fn): d2 = json.loads(json.dumps(doc)); fn(d2); return pack(d2)
    flips = {f"byte {i}": raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:] for i in (n, n + 3, n + 6, n + 40, n + len(block) // 2, len(raw) - 13, len(raw) - 12, len(raw) - 9, len(raw) - 8, len(raw) - 1)}
    return {**flips, "cut off": raw[:-20], "half gone": raw[:n + len(block) // 2], "bytes added": raw + b"junk", "zeros": body + b"ENCTAG\x03" + bytes(200),
            "entry removed (first)": edit(lambda d: d["entries"].pop(0)), "entries swapped": edit(lambda d: d["entries"].reverse()), "creator changed": edit(lambda d: d["creator"].update(sign=c._e(ben.sign))),
            "entry copied": edit(lambda d: d["entries"].append(d["entries"][0])), "lineage added": edit(lambda d: d.update(lineage=[])), "no entries": edit(lambda d: d.update(entries=[])),
            "not a dict": body + c.footer_bytes(T.V3 + b"[1]"), "deep": body + c.footer_bytes(T.V3 + b"[" * 100000), "of another vault": body + c.footer_bytes(c.split_footer(r2.vault_path.read_bytes())[1])}
key = {".encvault": None, ".enckey": None}
for f in (C / "c.encvault", B / "plan.enckey"):
    t = tmp / ("t" + f.suffix)
    for name, data in variants(f).items():
        t.write_bytes(data)
        for who in (anna, ben, cora): level(who, t, "alert")
        anna(); v, k = (t, r.key_path) if f.suffix == ".encvault" else (r.vault_path, t); shutil.rmtree(tmp / "o3", ignore_errors=True)
        z = c.decrypt_from_vault(v, k, PW, tmp / "o3"); assert z.output_path.read_bytes() == b"version one", name
        if f.suffix == ".encvault": assert z.tag_note, name
        ben(); s.copy_verified(t, tmp / "copy" / t.name if (tmp / "copy").mkdir(exist_ok=True) is None else t, event="imported"); assert (tmp / "copy" / t.name).read_bytes() == data, "a damaged tag must not be repaired"; (tmp / "copy" / t.name).unlink()
print("  ok  every damaged or altered tag raises an alert for everybody; the vault still opens")

# ---- removed, replaced, forged, shortened
def strip(f, to): to.write_bytes(c.split_footer(f.read_bytes())[0]); return to
t = strip(r.vault_path, tmp / "s.encvault"); level(anna, t, "alert", "TAG REMOVED"); level(ben, t, "warn", "No tag"); ben(); assert "removed" in c.decrypt_from_vault(t, r.key_path, PW, tmp / "o4").tag_note
assert any(e["event"] == "tag_alert" for e in c.read_admin_log(ben.priv, c.APP_DIR / c.ADMIN_LOG)[0])
ben(); L0 = T.locate(t); c.append_footer(t, T.new_tag(L0.bind, {"original_name": "lie.txt", "vault_name": "s"})); level(anna, t, "alert", "TAG REPLACED"); level(ben, t, "ok"); level(cora, t, "info")
cora(); assert "replaced" in c.decrypt_from_vault(t, r.key_path, PW, tmp / "o4").tag_note
real_pub, real_sign = c.admin_pub(), T.signer_pub()          # Cora writes a tag that claims to come from Anna
strip(r.vault_path, t); L0 = T.locate(t); anna(); apub = c.admin_pub(); cora(); T_e = T._entry
doc = {"v": 3, "creator": {"pub": c._e(apub), "sign": c._e(cora.sign)}, "legacy": None, "lineage": None, "entries": []}
doc["entries"].append(T._entry(1, T._head(doc, L0.bind), {"original_name": "forged"}, {"original_name": "forged"}, [apub])); c.append_footer(t, T._pack(doc)); level(anna, t, "alert", "TAG FORGED")
doc["creator"]["sign"] = c._e(anna.sign); strip(r.vault_path, t); c.append_footer(t, T._pack(doc)); level(anna, t, "alert"); level(ben, t, "alert")
ben(); keep = B / "renamed.encvault"; full = keep.read_bytes(); d3 = json.loads(c.split_footer(full)[1][7:]); d3["entries"].pop(); body = c.split_footer(full)[0]
keep.write_bytes(body + c.footer_bytes(T._pack(d3))); level(ben, keep, "alert", "HISTORY SHORTENED"); keep.write_bytes(full); level(ben, keep, "info")
bad = mk(tmp / "broken.encvault", b"ENCVLT garbage"); level(anna, bad, "alert", "FILE DAMAGED"); level(anna, mk(tmp / "empty.enckey", b""), "alert", "FILE DAMAGED"); level(anna, mk(tmp / "x.txt", b"hello"), "warn", "Not an ENCVault")
print("  ok  removed, replaced, forged and shortened histories are noticed")

# ---- tags of ENCVault 3.0 (sealed, not signed): readable, and the history goes on
anna(); body = strip(r.vault_path, t).read_bytes(); L0 = T.locate(t); old = body + c.footer_bytes(c.seal(c.admin_pub(), c._j({"original_name": "old30.txt"}), L0.bind)); t.write_bytes(old)
assert level(anna, t, "ok", "older tag")["tag"]["original_name"] == "old30.txt"; level(ben, t, "info", "older tag")
ben(); s.copy_verified(t, B / "old.encvault", event="imported"); x = level(ben, B / "old.encvault", "info", "1 later event"); x = level(anna, B / "old.encvault", "ok", "1 later event"); assert x["tag"]["original_name"] == "old30.txt"
b = bytearray(old); b[-40] ^= 1; t.write_bytes(bytes(b)); level(anna, t, "alert")
doc = json.loads(anna() or c.admin_file_path().read_text()); doc.pop("sign"); c.write_admin_file(c.admin_file_path(), doc); assert T.signer_pub() and T.signer_pub() == T.signer_pub() and c.unlock_admin(c.admin_file_path(), "annas-admin-key")
c.write_admin_file(c.admin_file_path(), dict(doc, sign=doc.get("sign") or c._e(os.urandom(32)))); print("  ok  files and admin files of 3.0 are taken over")

# ---- vault directories, backup and restore
cora(); w = d.create_vault_dir(tmp / "Cora", "Work", "ten-chars-1"); e = d.register_dir(w); d.note_use(e, created=True); n0 = (w / d.LOCK_FILE).read_bytes(); d.note_use(d.load_registry()[0]); assert (w / d.LOCK_FILE).read_bytes() == n0
level(cora, w / d.LOCK_FILE, "ok", "Yours"); shutil.copytree(w, tmp / "Ben" / w.name, copy_function=lambda a, b: Path(b).write_bytes(Path(a).read_bytes())); ben(); e = d.register_dir(tmp / "Ben" / w.name); d.note_use(e); d.verify_dir_password(e["path"], "ten-chars-1")
assert "Ben-PC" in level(cora, Path(e["path"]) / d.LOCK_FILE, "ok", "1 later event")["text"]; n0 = (Path(e["path"]) / d.LOCK_FILE).read_bytes(); d.note_use(d.load_registry()[0]); assert (Path(e["path"]) / d.LOCK_FILE).read_bytes() == n0
j = json.loads(n0); j["tag"] = j["tag"][:-8] + "AAAAAAA="; (Path(e["path"]) / d.LOCK_FILE).write_text(json.dumps(j)); level(cora, Path(e["path"]) / d.LOCK_FILE, "alert"); d.verify_dir_password(e["path"], "ten-chars-1")
cora(); q = c.encrypt_to_vault(src, w, w, "inside", PW, FAST); (tmp / "bk").mkdir(); bf = s.create_backup([d.load_registry()[0]], [], tmp / "bk")["folders"][0]; assert next(bf.rglob("inside.encvault")).read_bytes() == q.vault_path.read_bytes(), "backups are exact copies"
rr = s.restore_backup(bf, tmp / "bk")["folder"]; assert "Restored from a backup" in level(cora, next(rr.rglob("inside.encvault")), "ok", "1 later")["text"]; assert s.verify_backup(bf)["ok"]
print("  ok  directories, backups and restores")

# ---- every single byte of a short tag matters
f = B / "plan.enckey"; good = f.read_bytes(); n = len(c.split_footer(good)[0]); t2 = tmp / "b.enckey"
for i in range(n, len(good)):
    t2.write_bytes(good[:i] + bytes([good[i] ^ (1 << (i % 8))]) + good[i + 1:]); assert T.public_state(t2)[0] == "damaged", (i - n, good[i:i + 1])
print("  ok  every single changed byte in a tag is noticed:", len(good) - n, "positions")
# ---- random corruption never crashes the Admin Tool and never passes as intact
import random
rnd = random.Random(3); good = (C / "c.encvault").read_bytes(); n = len(c.split_footer(good)[0])
for i in range(300):
    b = bytearray(good); [b.__setitem__(rnd.randrange(n, len(b)), rnd.randrange(256)) for _ in range(rnd.randint(1, 5))]
    if rnd.random() < .3: b = b[:rnd.randrange(n + 7, len(b))]
    if bytes(b) == good: continue
    t.write_bytes(bytes(b)); assert T.public_state(t)[0] == "damaged", i
c.clear_history(); assert T.lineage_for(src, "x") is None
shutil.rmtree(tmp, ignore_errors=True)
print("TAG TESTS PASSED")
