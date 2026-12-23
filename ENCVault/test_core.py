"""ENCVault self-test: encryption, tampering, crash safety. Uses temporary folders only."""
import errno, hashlib, hmac, os, random, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = Path(__file__).resolve().parent
CHILD = len(sys.argv) > 1 and sys.argv[1] == "--crash"
tmp = Path(sys.argv[3]) if CHILD else Path(tempfile.mkdtemp(prefix="encvault-test-"))
(tmp / "home").mkdir(exist_ok=True)
os.environ.update(ENCVAULT_HOME=str(tmp / "home"), ENCVAULT_CACHE_DIR=str(tmp / "cache"), LOCALAPPDATA=str(tmp / "lad"))
sys.path.insert(0, str(HERE))
import encvault_core as c
assert str(c.APP_DIR).startswith(str(tmp)), "refusing to run outside the temp folder"
FAST = c.KdfParams(8 * 1024, 1, 1)
PW = "correct-horse-battery-staple"
V, K, O = tmp / "v", tmp / "k", tmp / "out"

if CHILD:                                                   # die instantly at a given stage, like a power cut
    stage = sys.argv[2]
    c.FAULT_HOOK = lambda s: os._exit(77) if s == stage else None
    c.encrypt_to_vault(tmp / "crash.bin", V, K, "crash-" + stage, PW, FAST, recovery=True)
    sys.exit(0)

def expect(exc, fn, label):
    try:
        fn()
    except exc as e:
        print(f"  ok  {label}: {type(e).__name__}")
        return e
    raise SystemExit(f"NOT REJECTED: {label}")

def mk(name, data):
    p = tmp / name
    p.write_bytes(data)
    return p

def leftovers(*folders):
    return [p.name for d in folders if d.exists() for p in d.iterdir() if p.name.startswith(".")]

# ---- round trips
files = {"empty.bin": b"", "tiny.txt": b"hi", "exact.bin": os.urandom(c.CHUNK_SIZE), "multi.png": os.urandom(c.CHUNK_SIZE * 2 + 12345),
         "日本語 ünïcode.txt": "é".encode(), "no_extension": b"\0" * 99}
for n, d in files.items():
    r = c.encrypt_to_vault(mk(n, d), V, K, Path(n).stem, PW, FAST)
    res = c.decrypt_from_vault(r.vault_path, r.key_path, PW, O)
    assert res.output_path.read_bytes() == d and res.output_path.name == n, n
    assert (tmp / n).read_bytes() == d, "the original must never change"
assert not leftovers(V, K, O) and not c.journal_pending()
print("round trips ok:", len(files))

# ---- names: collisions never overwrite; long names keep their extension
r1 = c.encrypt_to_vault(mk("a.txt", b"one"), V, K, "same", PW, FAST)
r2 = c.encrypt_to_vault(mk("a.txt", b"two"), V, K, "same", PW, FAST)
assert r1.vault_path != r2.vault_path
c.decrypt_from_vault(r1.vault_path, r1.key_path, PW, O); x = c.decrypt_from_vault(r2.vault_path, r2.key_path, PW, O)
assert x.output_path.name == "a (1).txt" and (O / "a.txt").read_bytes() == b"one"
assert c.sanitize_filename("x" * 300 + ".docx").endswith(".docx") and len(c.sanitize_filename("x" * 300 + ".docx")) <= 200
for evil in ("../../evil.exe", "..\\..\\Windows\\x.dll", "CON", "nul.txt", "a:b?.txt", "", "..."):
    s = c.sanitize_filename(evil); assert s and not set(s) & set('/\\:?') and s.split(".")[0].upper() not in ("CON", "NUL"), s

# ---- hidden metadata, tampering in every region
r = c.encrypt_to_vault(mk("secret-plan.docx", os.urandom(c.CHUNK_SIZE * 2 + 10)), V, K, "t", PW, FAST)
good = r.vault_path.read_bytes(); assert b"secret-plan" not in good
bad = tmp / "bad.encvault"
def tampered(b): bad.write_bytes(bytes(b)); return lambda: c.decrypt_from_vault(bad, r.key_path, PW, tmp / "bad-out")
for off in (0, 7, 10, 28, 33, 50, 72, 80, len(good) // 2, len(good) - 40, len(good) - 1):
    b = bytearray(good); b[off] ^= 1; expect(c.EncVaultError, tampered(b), f"flipped byte {off}")
for label, b in (("truncated", good[:c.CHUNK_SIZE]), ("no trailer", good[:-32]), ("appended", good + b"x"), ("empty", b"")):
    expect(c.EncVaultError, tampered(b), label)
dek, kid = c.unwrap_dek(r.key_path.read_bytes(), PW)
_, mk_ = c.derive_subkeys(bytes(dek), good[38:70])
def resign(b): return b + hmac.new(mk_, b, hashlib.sha256).digest()
recs, off = [], 70
while off < len(good) - 32:
    n = struct.unpack(">I", good[off:off + 4])[0]; recs.append(good[off:off + 4 + n]); off += 4 + n
for label, rr in (("reordered records, valid HMAC", [recs[1], recs[0], *recs[2:]]), ("dropped last record, valid HMAC", recs[:-1]),
                  ("duplicated record, valid HMAC", [recs[0], *recs])):
    bad.write_bytes(resign(good[:70] + b"".join(rr)))
    expect(c.AuthenticationError, lambda: c.decrypt_vault(bad, dek, tmp / "bad-out"), label)
huge = good[:70] + struct.pack(">I", 0xFFFFFFF0) + good[74:-32]; bad.write_bytes(resign(huge))
expect(c.FormatError, lambda: c.decrypt_vault(bad, dek, None), "absurd record length refused before allocation")
assert not list((tmp / "bad-out").glob("*")) and not leftovers(tmp / "bad-out"), "a rejected vault must release nothing"

# ---- random corruption of both file types: always a clean ENCVault error, never a crash or an output
rnd = random.Random(7); small = c.encrypt_to_vault(mk("s.txt", b"fuzz" * 50), V, K, "fuzz", PW, FAST)
sv, sk = small.vault_path.read_bytes(), small.key_path.read_bytes(); sdek, _ = c.unwrap_dek(sk, PW)
for i in range(400):
    b = bytearray(sv if i % 2 else sk)
    for _ in range(rnd.randint(1, 6)): b[rnd.randrange(len(b))] = rnd.randrange(256)
    if rnd.random() < .3: b = b[:rnd.randrange(len(b))]
    if bytes(b) in (sv, sk): continue
    try:
        if i % 2: bad.write_bytes(bytes(b)); c.decrypt_vault(bad, sdek, None)
        else:
            p = c.parse_keyvault(bytes(b)); assert p.params.memory_kib <= 1 << 20
            if p.params == FAST: c.unwrap_dek(bytes(b), PW)
            else: continue
    except c.EncVaultError: continue
    raise SystemExit(f"corruption {i} was accepted")
print("fuzzing ok")

# ---- keys
expect(c.WrongPasswordError, lambda: c.decrypt_from_vault(r.vault_path, r.key_path, PW + "x", O), "wrong password")
expect(c.KeyMismatchError, lambda: c.decrypt_from_vault(r.vault_path, r1.key_path, PW, O), "key of another vault")
expect(c.EncVaultError, lambda: c.encrypt_to_vault(tmp / "a.txt", V, K, "z", "short", FAST), "short password")
u1, u2 = "caf\u00e9-caf\u00e9-caf\u00e9", "cafe\u0301-cafe\u0301-cafe\u0301"
ru = c.encrypt_to_vault(tmp / "a.txt", V, K, "uni", u1, FAST); c.decrypt_from_vault(ru.vault_path, ru.key_path, u2, O)

# ---- recovery key in a separate folder
rr = c.encrypt_to_vault(tmp / "a.txt", V, K, "rec", PW, FAST, recovery=True, recovery_dir=tmp / "elsewhere")
assert rr.recovery_path.parent == tmp / "elsewhere" and rr.recovery_code not in rr.recovery_path.read_bytes().decode("latin1")
rr.key_path.unlink()
assert c.decrypt_from_vault(rr.vault_path, rr.recovery_path, rr.recovery_code.lower().replace("-", " "), O).output_path.read_bytes() == b"two"
expect(c.WrongPasswordError, lambda: c.decrypt_from_vault(rr.vault_path, rr.recovery_path, c.new_recovery_code(), O), "wrong recovery code")
expect(c.WrongPasswordError, lambda: c.decrypt_from_vault(rr.vault_path, rr.recovery_path, "nonsense!", O), "malformed recovery code")

# ---- power cut at each stage (separate process killed on the spot)
src = mk("crash.bin", os.urandom(300_000)); before = src.read_bytes()
for stage, done in (("STARTED", False), ("VAULT_VERIFIED", False), ("KEY_VERIFIED", True), ("AFTER_KEY_RENAME", True)):
    rc = subprocess.run([sys.executable, __file__, "--crash", stage, str(tmp)]).returncode
    assert rc == 77, rc
    e = [j for j in c.journal_pending() if stage in j.get("vault", "")]; assert len(e) == 1, stage
    a = c.analyze_transaction(e[0]); assert a["can_complete"] is done, (stage, a)
    assert not Path(e[0]["vault"]).exists(), "an unfinished vault must never carry its final name"
    if done:
        c.complete_transaction(e[0]); assert not Path(e[0]["recovery"]).exists(), "a recovery key without a known code must not stay"
        got = c.decrypt_from_vault(e[0]["vault"], e[0]["key"], PW, tmp / ("rec-" + stage)); assert got.output_path.read_bytes() == before
    else:
        expect(c.EncVaultError, lambda: c.complete_transaction(e[0]), "refuses to complete unverified files")
        c.discard_transaction(e[0], delete_files=True)
    print("  ok  power cut at", stage, "->", "completed" if done else "discarded on request")
assert src.read_bytes() == before and not c.journal_pending() and not leftovers(V, K)

# ---- cancel, full disk, vanished drive, busy folder, not enough space
n = [0]
def stop_soon(): n[0] += 1; return n[0] > 2
big = mk("big.bin", os.urandom(c.CHUNK_SIZE * 5))
expect(c.CancelledError, lambda: c.encrypt_to_vault(big, V, K, "cancelled", PW, FAST, cancel=stop_soon), "cancel while encrypting")
assert not list(V.glob("cancelled*")) and not leftovers(V, K) and not c.journal_pending()
rb = c.encrypt_to_vault(big, V, K, "big", PW, FAST); n[0] = -6
expect(c.CancelledError, lambda: c.decrypt_from_vault(rb.vault_path, rb.key_path, PW, tmp / "c-out", cancel=stop_soon), "cancel while decrypting")
assert not leftovers(tmp / "c-out") and not list((tmp / "c-out").iterdir())
real = c.encrypt_file
def full(*a, **k): Path(a[1]).write_bytes(b"partial"); raise OSError(errno.ENOSPC, "No space left")
c.encrypt_file = full
expect(c.DiskSpaceError, lambda: c.encrypt_to_vault(big, V, K, "full", PW, FAST), "disk becomes full"); assert not leftovers(V, K)
def gone(*a, **k):
    Path(a[1]).write_bytes(b"partial"); os.rename(tmp / "usb", tmp / "usb-unplugged"); raise OSError(errno.EIO, "gone")
c.encrypt_file = gone
expect(c.EncVaultError, lambda: c.encrypt_to_vault(big, tmp / "usb", K, "gone", PW, FAST), "drive disconnected")
assert len(c.journal_pending()) == 1, "must be remembered: the partial file is still on the unplugged drive"
os.rename(tmp / "usb-unplugged", tmp / "usb"); assert c.discard_transaction(c.journal_pending()[0], True) >= 1 and not leftovers(tmp / "usb", K)
c.encrypt_file = real
with c.dest_locks(V): expect(c.BusyError, lambda: c.encrypt_to_vault(big, V, K, "busy", PW, FAST), "folder in use")
expect(c.DiskSpaceError, lambda: c.ensure_space([(tmp, 1 << 60)]), "not enough free space")
expect(FileExistsError, lambda: c.safe_rename(mk("m1", b"1"), mk("m2", b"2")), "rename never overwrites"); assert (tmp / "m2").read_bytes() == b"2"

# ---- deleting through links
if os.name != "nt":
    prec = mk("precious.txt", b"keep"); (tmp / "lnk").symlink_to(prec); c.secure_delete(tmp / "lnk"); assert prec.read_bytes() == b"keep"
    t = tmp / "tree"; (t / "sub").mkdir(parents=True); (t / "sub" / "f").write_bytes(b"x"); d2 = tmp / "outside"; d2.mkdir(); (d2 / "f").write_bytes(b"keep")
    (t / "link").symlink_to(d2, target_is_directory=True); rep = {"deleted": 0, "kept": [], "errors": []}; c.delete_tree(t, rep)
    assert not t.exists() and (d2 / "f").exists() and not rep["errors"], rep
    print("  ok  links are removed, their targets are not")

# ---- strength meter / generators / log limits
assert c.password_strength("password1234")[1] <= 1 and c.password_strength("aaaaaaaaaaaaaaaa")[1] <= 1
assert c.password_strength("sinner-headboard-procreate-shallow")[1] == 4 and c.password_strength("Zq7!" * 60)
w = c.load_wordlist(HERE / "eff_large_wordlist.txt"); ph, bits = c.generate_passphrase(w, 6); assert len(ph.split("-")) >= 6 and 77 < bits < 78
c.save_settings({"history_keep": 60})
for i in range(200): c.append_history({"action": "t", "n": i})
assert len(c.read_history(10**6)) <= 115 and c.read_history()[0]["n"] == 199

# ---- second copy of the app is detected
l1, l2 = c.InstanceLock(), c.InstanceLock(); assert l1.acquire() and not l2.acquire(); l1.release(); assert l2.acquire(); l2.release()
shutil.rmtree(tmp, ignore_errors=True)
print("CORE TESTS PASSED")
