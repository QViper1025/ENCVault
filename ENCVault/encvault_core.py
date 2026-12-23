"""
ENCVault core (no GUI): file formats, cryptography, transactions, portable layout, admin key and sealed tags.

Layers
  1. AES-256-GCM  - chunked (STREAM-style) authenticated encryption of the file bytes
  2. HMAC-SHA-256 - independent MAC over the whole .encvault package, verified FIRST
  3. Argon2id     - password -> KEK; the KEK wraps the random DEK (AES-256-GCM)
  4. HKDF-SHA-256 - DEK -> two independent subkeys (file-encryption key, HMAC key)

.enckey   (128 bytes + optional tag footer)
  header(68) = "ENCKEY" | ver u8 | kdf u8 | key_id[16] | mem_KiB u32 | iters u32 | lanes u32 | salt[32]
  nonce(12) | wrapped_dek(32) + gcm_tag(16)       (the 68 header bytes are the GCM AAD)
.encrec   (optional recovery key file, 83 bytes + optional tag footer)
  "ENCREC" | ver u8 | key_id[16] | nonce(12) | wrapped_dek(48)   - DEK wrapped with a random 256-bit recovery code
.encvault
  header(70) = "ENCVLT" | ver u8 | alg u8 | mac u8 | hkdf u8 | key_id[16] | chunk_size u32 | nonce_prefix[8] | hkdf_salt[32]
  record*    = len u32 | AES-GCM ciphertext+tag     (data records "D", then exactly one metadata record "M")
  hmac(32)   = HMAC-SHA-256(mac_key, header || all records)
  [optional hidden admin tag footer: block | len u32 | "ENCTAGFT"]  (outside the authenticated region by design)
  GCM AAD per record = header || kind("D"/"M") || index u64; nonce = nonce_prefix || index u32.

Portable layout: everything lives beside the programs.  <program folder>/encvault.admin  (hashed admin key),
<program folder>/.encvault/ (registry, history, journal, logs, saved passwords).  No installer, no registry, no AppData needed.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
import getpass
import hashlib
import hmac
import json
import mimetypes
import os
import platform
import re
import secrets
import shutil
import stat
import string
import struct
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

try:                                              # recognised offline password-strength estimator
    from zxcvbn import zxcvbn as _zxcvbn
except Exception:                                 # pragma: no cover
    _zxcvbn = None

# ----------------------------------------------------------------------------- constants
APP_VERSION = "3.3"
VAULT_MAGIC = b"ENCVLT"
KEY_MAGIC = b"ENCKEY"
REC_MAGIC = b"ENCREC"
VERSION = 1
ALG_AES256GCM, AUTH_HMAC_SHA256, AUTHKDF_HKDF_SHA256, KDF_ARGON2ID = 1, 1, 1, 1
KEY_ID_LEN, SALT_LEN, NONCE_LEN, TAG_LEN, MAC_LEN = 16, 32, 12, 16, 32
CHUNK_SIZE = 1 << 20            # 1 MiB plaintext per GCM record
MAX_CHUNK = 64 << 20
META_MAX = 64 << 10
MIN_PASSWORD_LEN = 12
ADMIN_PW_MIN = 12
PATTERN_GRID, PATTERN_MIN = 5, 8
TAG_TAIL_MAX = 4 << 20                      # the tag always sits within the last 4 MiB
TAG_MAGIC, FOOT_MAGIC = b"ENCTAG", b"ENCTAGFT"
ADMIN_FILE_NAME, MANIFEST_NAME = "encvault.admin", "encvault.manifest"
ADMIN_LOG = "admin_history.log"
DATA_DIRNAME = ".encvault"
SHORTCUT_DIR_NAME = "ENCVault Shortcuts"
LAUNCHER_PREFIX = "Open ENCVault"
FA_HIDDEN, FA_SYSTEM, FA_READONLY, FA_REPARSE = 0x02, 0x04, 0x01, 0x400
IS_NT = os.name == "nt"

_KHDR = struct.Struct(">6sBB16sIII32s")     # 68 bytes
_VHDR = struct.Struct(">6sBBBB16sI8s32s")   # 70 bytes
_RHDR = struct.Struct(">6sB16s")            # 23 bytes
KEYVAULT_SIZE = _KHDR.size + NONCE_LEN + 32 + TAG_LEN
RECOVERY_SIZE = _RHDR.size + NONCE_LEN + 32 + TAG_LEN

INFO_ENC = b"ENCVault v1 | AES-256-GCM file encryption key"
INFO_MAC = b"ENCVault v1 | HMAC-SHA-256 package authentication key"
FAULT_HOOK: Optional[Callable[[str], None]] = None      # tests only: simulate a crash at a named stage


def _fault(stage: str) -> None:
    if FAULT_HOOK:
        FAULT_HOOK(stage)


# ----------------------------------------------------------------------------- errors
class EncVaultError(Exception):
    pass


class FormatError(EncVaultError):
    pass


class WrongPasswordError(EncVaultError):
    pass


class KeyMismatchError(EncVaultError):
    pass


class CancelledError(EncVaultError):
    pass


class BusyError(EncVaultError):
    pass


class DiskSpaceError(EncVaultError):
    pass


class AuthenticationError(EncVaultError):
    """stage: 'hmac' | 'gcm' | 'hash' | 'tag'"""

    def __init__(self, stage: str, msg: str):
        super().__init__(msg)
        self.stage = stage


Progress = Callable[[float, str], None]


def explain_oserror(e: OSError, what: str = "") -> EncVaultError:
    """Turn raw OS errors into messages that say whether anything was lost."""
    if e.errno == errno.ENOSPC:
        return DiskSpaceError(f"The disk is full{(' (' + what + ')') if what else ''}. Nothing was lost: your original "
                              "file is untouched and incomplete output was removed.")
    if isinstance(e, PermissionError) or e.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
        return EncVaultError(f"Access denied or read-only location{(' (' + what + ')') if what else ''}: {e.filename or ''}")
    if e.errno in (errno.ENOENT, errno.ENODEV, errno.EIO):
        return EncVaultError(f"A drive or folder disappeared during the operation (disconnected?) "
                             f"{('(' + what + ') ') if what else ''}- {e.filename or e}. Your original file is untouched.")
    return EncVaultError(f"File error: {e}")


# ----------------------------------------------------------------------------- portable layout
def program_dir() -> Path:
    env = os.environ.get("ENCVAULT_HOME")                 # tests / advanced use
    if env:
        return Path(env)
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent


def host_cache_dir() -> Path:
    """The ONLY thing ENCVault may leave outside its own folder: a tiny hint file for the launcher shortcuts."""
    env = os.environ.get("ENCVAULT_CACHE_DIR")
    if env:
        return Path(env)
    base = os.environ.get("LOCALAPPDATA")
    return Path(base) / "ENCVault" if base else Path.home() / ".cache" / "encvault"


def fallback_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return (Path(base) / "ENCVault" / "data") if base else Path.home() / ".encvault"


def pick_data_dir(prog: Path) -> Path:
    """<program folder>/.encvault, unless that place is genuinely read-only (then the per-user fallback).
    os.access() always says yes for folders on Windows, so a real write is attempted."""
    d = prog / DATA_DIRNAME
    probe = (d if d.is_dir() else prog) / f".encvault-probe-{secrets.token_hex(4)}"
    try:
        with open(probe, "wb"):
            pass
        probe.unlink()
        return d
    except OSError:
        return fallback_data_dir()


PROGRAM_DIR = program_dir()
APP_DIR = pick_data_dir(PROGRAM_DIR)
HISTORY, CONFIG = APP_DIR / "history.jsonl", APP_DIR / "config.json"
SETTINGS_FILE, ERRLOG, BACKUPS_DB = APP_DIR / "settings.json", APP_DIR / "errors.jsonl", APP_DIR / "backups.json"
JOURNAL_DIR = APP_DIR / "journal"


def _get_attrs(path) -> int:
    if not IS_NT:
        return -1
    try:
        return ctypes.windll.kernel32.GetFileAttributesW(str(path)) & 0xFFFFFFFF
    except Exception:
        return -1


def _set_attrs(path, add: int = 0, remove: int = 0) -> bool:
    if not IS_NT:
        return True
    try:
        a = _get_attrs(path)
        if a in (-1, 0xFFFFFFFF):
            return False
        return bool(ctypes.windll.kernel32.SetFileAttributesW(str(path), (a | add) & ~remove & 0xFFFFFFFF))
    except Exception:
        return False


def is_reparse(path) -> bool:
    """Symlink / junction / mount point: never followed by destructive operations."""
    try:
        if os.path.islink(path):
            return True
        if IS_NT:
            a = _get_attrs(path)
            return a not in (-1, 0xFFFFFFFF) and bool(a & FA_REPARSE)
    except OSError:
        pass
    return False


def ensure_data_dir() -> Path:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    _set_attrs(APP_DIR, add=FA_HIDDEN)
    return APP_DIR


class InstanceLock:
    """Held while ENCVault is open. The uninstaller uses it to notice that the app is still running."""

    def __init__(self):
        self.f = None

    def acquire(self) -> bool:
        try:
            ensure_data_dir()
            self.f = open(APP_DIR / "app.lock", "a+b")
            self.f.seek(0)
            if IS_NT:
                import msvcrt
                msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            self.release()
            return False

    def release(self) -> None:
        if self.f:
            with contextlib.suppress(OSError):
                self.f.close()
            self.f = None


def remember_location() -> None:
    """Write this program folder into the host cache so launcher shortcuts can find it again (best effort)."""
    try:
        c = host_cache_dir()
        c.mkdir(parents=True, exist_ok=True)
        f = c / "locations.json"
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            doc = {}
        folders = [str(PROGRAM_DIR)] + [x for x in doc.get("folders", []) if x != str(PROGRAM_DIR)]
        doc = {"folders": folders[:5], "shortcuts": doc.get("shortcuts", [])}
        atomic_write(f, json.dumps(doc, indent=1).encode())
    except Exception:
        pass


# ----------------------------------------------------------------------------- tiny utilities
def _noop(*_a):
    pass


def _never() -> bool:
    return False


def _scaled(progress: Optional[Progress], lo: float, hi: float, text: str) -> Callable[[int, int], None]:
    progress = progress or _noop

    def cb(done: int, total: int):
        progress(lo + (hi - lo) * (done / total if total else 1.0), text)

    return cb

def _sub(progress: Optional[Progress], lo: float, hi: float) -> Progress:
    """Map a child Progress (0..1) into the [lo, hi] slice of a parent Progress."""
    progress = progress or _noop
    return lambda frac, text: progress(lo + (hi - lo) * frac, text)


# ----------------------------------------------------------------------------- KDF params / passwords
@dataclass(frozen=True)
class KdfParams:
    memory_kib: int
    iterations: int
    parallelism: int

    def validate(self):
        if not (8 * 1024 <= self.memory_kib <= 1024 * 1024):
            raise FormatError("Argon2 memory cost out of the accepted range (8 MiB - 1 GiB)")
        if not (1 <= self.iterations <= 12):
            raise FormatError("Argon2 iteration count out of range")
        if not (1 <= self.parallelism <= 16):
            raise FormatError("Argon2 parallelism out of range")

    def describe(self) -> str:
        return f"Argon2id {self.memory_kib // 1024} MiB, t={self.iterations}, p={self.parallelism}"

SECURITY_LEVELS = {
    "Standard  (256 MiB, t=3)": KdfParams(256 * 1024, 3, 4),
    "High  (512 MiB, t=4)": KdfParams(512 * 1024, 4, 4),
    "Maximum  (1 GiB, t=5)": KdfParams(1024 * 1024, 5, 4),
}

def normalize_password(pw: str) -> bytes:
    """NFKC-normalise so the same visible password always yields the same key."""
    return unicodedata.normalize("NFKC", pw).encode("utf-8")

def derive_kek(password: str, salt: bytes, p: KdfParams) -> bytes:
    p.validate()
    try:
        return hash_secret_raw(secret=normalize_password(password), salt=salt, time_cost=p.iterations,
                               memory_cost=p.memory_kib, parallelism=p.parallelism, hash_len=32,
                               type=Type.ID, version=19)
    except (HashingError, MemoryError) as e:
        raise EncVaultError(f"Not enough free memory for {p.describe()}. Close other programs and try again.") from e

def derive_subkeys(dek: bytes, hkdf_salt: bytes) -> tuple[bytes, bytes]:
    def one(info: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=hkdf_salt, info=info).derive(bytes(dek))

    return one(INFO_ENC), one(INFO_MAC)

def wipe(buf) -> None:
    """Best-effort zeroisation (Python cannot guarantee no other copies exist)."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0



def password_strength(pw: str, words: Optional[list] = None) -> tuple[str, int, str]:
    """(label, score 0-4, note). Uses the offline zxcvbn estimator (patterns, dictionaries, keyboard walks, reuse of
    common words) - NOT just length. Randomly generated passphrases should be judged by generation entropy instead."""
    if not pw:
        return "", 0, ""
    labels = ["Weak", "Weak", "Fair", "Strong", "Very strong"]
    if _zxcvbn is not None:
        r = _zxcvbn(pw[:72], user_inputs=words or [])
        s = int(r["score"])
        fb = r.get("feedback", {})
        note = (fb.get("warning") or (fb.get("suggestions") or [""])[0] or "")
        return labels[s], s, note
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]"))
    s = 0 if len(pw) < 10 else 1 if len(pw) < 14 else 2 if len(pw) < 20 else 3
    if len(set(pw)) < 5 or re.fullmatch(r"(.+?)\1+", pw):
        s = 0
    return labels[min(s + (classes >= 3), 3)], min(s + (classes >= 3), 3), "basic estimate (zxcvbn not installed)"


_INVALID = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}

def sanitize_filename(name: str) -> str:
    """Metadata is attacker-influenced input: strip directories, invalid chars and reserved device names."""
    name = name.replace("\\", "/").split("/")[-1]
    name = _INVALID.sub("_", name).strip(" .")
    if not name:
        name = "recovered_file"
    if name.split(".")[0].upper() in _RESERVED:
        name = "_" + name
    name = name.encode("utf-8", "replace").decode("utf-8")
    if len(name) > 200:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:199 - len(ext)] + "." + ext) if dot and len(ext) <= 20 else name[:200]
    return name

def unique_path(p: Path) -> Path:
    if not p.exists():
        return p
    for n in range(1, 10000):
        c = p.with_name(f"{p.stem} ({n}){p.suffix}")
        if not c.exists():
            return c
    raise EncVaultError("Could not find a free file name")

def secure_delete(path) -> None:
    """Best-effort: overwrite once with random bytes, then unlink. Not reliable on SSDs / journaling /
    copy-on-write file systems or cloud-synced folders."""
    p = Path(path)
    if is_reparse(p):                                  # a link: remove the link, never touch its target
        p.unlink(missing_ok=True)
        return
    try:
        n = p.stat().st_size
        with open(p, "r+b") as f:
            left = n
            while left > 0:
                k = min(1 << 20, left)
                f.write(secrets.token_bytes(k))
                left -= k
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    p.unlink(missing_ok=True)



def passphrase_entropy_bits(word_count: int, wordlist_size: int) -> float:
    import math
    return word_count * math.log2(wordlist_size)


def load_wordlist(path) -> list[str]:
    words = [w.strip() for w in Path(path).read_text(encoding="utf-8").splitlines() if w.strip()]
    if len(words) < 7000:
        raise EncVaultError("Word list is too small")
    return words

def generate_passphrase(words: list[str], count: int = 4, sep: str = "-") -> tuple[str, float]:
    import math
    phrase = sep.join(secrets.choice(words) for _ in range(count))
    return phrase, count * math.log2(len(words))

def generate_password(length: int = 24) -> str:
    sets = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+[]{};:,.?"]
    alphabet = "".join(sets)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in s for c in pw) for s in sets):
            return pw

def generate_key_hex() -> tuple[str, str]:
    k = secrets.token_bytes(32)
    return k.hex(), hashlib.sha256(k).hexdigest()


# ----------------------------------------------------------------------------- footers (hidden tags) - needed by key parsing
def _j(d: dict) -> bytes:
    return json.dumps(d, ensure_ascii=False, sort_keys=True).encode("utf-8")

def _e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def _d(s: str) -> bytes:
    return base64.b64decode(s)

def _pb(p: KdfParams) -> bytes:
    return struct.pack(">III", p.memory_kib, p.iterations, p.parallelism)

def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def local_date(utc: str) -> str:
    try:
        return datetime.fromisoformat(utc).astimezone().strftime("%Y-%m-%d")
    except (ValueError, TypeError):
        return "?"


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return ""

def split_footer(data: bytes):
    if len(data) > 12 and data[-8:] == FOOT_MAGIC:
        (n,) = struct.unpack(">I", data[-12:-8])
        if 0 < n <= len(data) - 12:
            return data[:len(data) - 12 - n], data[len(data) - 12 - n:len(data) - 12]
    return data, None

def footer_bytes(block: bytes) -> bytes:
    return block + struct.pack(">I", len(block)) + FOOT_MAGIC

def _footer_total(f, size: int) -> int:
    """Number of bytes behind the vault itself (the hidden tag). A damaged tag is still recognised by its start, so that
    it can be reported and never prevents the vault from being opened."""
    claimed = 0
    if size >= 12:
        f.seek(size - 12)
        tail = f.read(12)
        if tail[4:] == FOOT_MAGIC:
            (n,) = struct.unpack(">I", tail[:4])
            if 0 < n <= size - 12:
                claimed = n + 12
                f.seek(size - claimed)
                if f.read(6) == TAG_MAGIC:
                    return claimed
    start = max(0, size - TAG_TAIL_MAX)
    f.seek(start)
    hits = [m.start() for m in re.finditer(re.escape(TAG_MAGIC) + rb"[\x01-\x03]", f.read(size - start))]
    return size - (start + hits[-1]) if hits else claimed


def append_footer(path: Path, block: bytes) -> None:
    with open(path, "ab") as f:
        f.write(footer_bytes(block))
        f.flush()
        os.fsync(f.fileno())

def read_footer_block(path) -> Optional[bytes]:
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        total = _footer_total(f, size)
        if not total:
            return None
        if total > TAG_TAIL_MAX + 12:
            return b"too large"
        f.seek(size - total)
        data = f.read(total)
        return data[:-12] if data[-8:] == FOOT_MAGIC and data[-12:-8] == struct.pack(">I", total - 12) else data



# ----------------------------------------------------------------------------- .enckey
def create_keyvault(password: str, params: KdfParams, key_id: bytes, dek: bytes) -> bytes:
    salt = secrets.token_bytes(SALT_LEN)
    header = _KHDR.pack(KEY_MAGIC, VERSION, KDF_ARGON2ID, key_id, params.memory_kib,
                        params.iterations, params.parallelism, salt)
    kek = derive_kek(password, salt, params)
    nonce = secrets.token_bytes(NONCE_LEN)
    return header + nonce + AESGCM(kek).encrypt(nonce, bytes(dek), header)

@dataclass
class KeyvaultInfo:
    key_id: bytes
    params: KdfParams
    salt: bytes
    fingerprint: str     # SHA-256 of the whole file, hex

def parse_keyvault(blob: bytes) -> KeyvaultInfo:
    blob = blob[:KEYVAULT_SIZE]                  # ignore the hidden admin tag footer
    if len(blob) != KEYVAULT_SIZE:
        raise FormatError("Key file has the wrong size - not a valid .enckey")
    magic, ver, kdf, key_id, m, t, p, salt = _KHDR.unpack(blob[:_KHDR.size])
    if magic != KEY_MAGIC:
        raise FormatError("Not an ENCVault key file (bad header)")
    if ver != VERSION or kdf != KDF_ARGON2ID:
        raise FormatError("Unsupported key file version or KDF")
    params = KdfParams(m, t, p)
    params.validate()
    return KeyvaultInfo(key_id, params, salt, hashlib.sha256(blob).hexdigest())

def unwrap_dek(blob: bytes, password: str) -> tuple[bytearray, bytes]:
    blob = blob[:KEYVAULT_SIZE]
    info = parse_keyvault(blob)
    header = blob[:_KHDR.size]
    nonce = blob[_KHDR.size:_KHDR.size + NONCE_LEN]
    wrapped = blob[_KHDR.size + NONCE_LEN:]
    kek = derive_kek(password, info.salt, info.params)
    try:
        dek = AESGCM(kek).decrypt(nonce, wrapped, header)
    except InvalidTag:
        raise WrongPasswordError("Wrong password, or the key file has been modified.") from None
    return bytearray(dek), info.key_id

def fingerprint_of(path: os.PathLike | str) -> str:
    return parse_keyvault(Path(path).read_bytes()).fingerprint

def fmt_fingerprint(hexstr: str, groups: int = 8) -> str:
    return " ".join(hexstr[i:i + 4] for i in range(0, groups * 4, 4)).upper()



# ----------------------------------------------------------------------------- recovery key (.encrec)
def new_recovery_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(32)).decode().rstrip("=")
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def _recovery_raw(code: str) -> bytes:
    s = re.sub(r"[\s-]", "", code or "").upper()
    try:
        raw = base64.b32decode(s + "=" * (-len(s) % 8))
    except Exception:
        raise WrongPasswordError("That is not a valid recovery code.") from None
    if len(raw) != 32:
        raise WrongPasswordError("That is not a valid recovery code.")
    return raw


def _recovery_kek(raw: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ENCVault recovery key v1").derive(raw)


def create_recovery(dek: bytes, key_id: bytes) -> tuple[bytes, str]:
    """A second, independent wrapping of the same DEK under a random 256-bit recovery code (shown once)."""
    code = new_recovery_code()
    header = _RHDR.pack(REC_MAGIC, VERSION, key_id)
    nonce = secrets.token_bytes(NONCE_LEN)
    return header + nonce + AESGCM(_recovery_kek(_recovery_raw(code))).encrypt(nonce, bytes(dek), header), code


def parse_recovery(blob: bytes) -> bytes:
    blob = blob[:RECOVERY_SIZE]
    if len(blob) != RECOVERY_SIZE or blob[:6] != REC_MAGIC or blob[6] != VERSION:
        raise FormatError("Not a valid ENCVault recovery key file")
    return _RHDR.unpack(blob[:_RHDR.size])[2]


def unwrap_with_recovery(blob: bytes, code: str) -> tuple[bytearray, bytes]:
    key_id = parse_recovery(blob)
    blob = blob[:RECOVERY_SIZE]
    header, nonce, wrapped = blob[:_RHDR.size], blob[_RHDR.size:_RHDR.size + NONCE_LEN], blob[_RHDR.size + NONCE_LEN:]
    try:
        return bytearray(AESGCM(_recovery_kek(_recovery_raw(code))).decrypt(nonce, wrapped, header)), key_id
    except InvalidTag:
        raise WrongPasswordError("Wrong recovery code, or the recovery file was modified.") from None


# ----------------------------------------------------------------------------- vault header
@dataclass
class VaultHeader:
    key_id: bytes
    chunk_size: int
    prefix: bytes
    hkdf_salt: bytes

def _parse_vault_header(raw: bytes) -> VaultHeader:
    if len(raw) != _VHDR.size:
        raise FormatError("File is too short to be an .encvault")
    magic, ver, alg, mac, hk, key_id, chunk, prefix, salt = _VHDR.unpack(raw)
    if magic != VAULT_MAGIC:
        raise FormatError("Not an ENCVault file (bad header)")
    if ver != VERSION:
        raise FormatError(f"Unsupported vault version {ver}")
    if (alg, mac, hk) != (ALG_AES256GCM, AUTH_HMAC_SHA256, AUTHKDF_HKDF_SHA256):
        raise FormatError("Unsupported algorithm set")
    if not (4096 <= chunk <= MAX_CHUNK):
        raise FormatError("Invalid chunk size")
    return VaultHeader(key_id, chunk, prefix, salt)

def read_vault_key_id(path) -> bytes:
    with open(path, "rb") as f:
        return _parse_vault_header(f.read(_VHDR.size)).key_id

def read_keyvault_info(path) -> KeyvaultInfo:
    return parse_keyvault(Path(path).read_bytes())

def _nonce(prefix: bytes, idx: int) -> bytes:
    if idx >= 1 << 32:
        raise EncVaultError("File too large for this format")
    return prefix + struct.pack(">I", idx)



# ----------------------------------------------------------------------------- file-system helpers
_LOCK_REG = threading.Lock()
_HELD: set[str] = set()


def _norm(p) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


@contextlib.contextmanager
def dest_locks(*dirs):
    """Per-destination locks: two operations can never write into the same folder at the same time."""
    keys = sorted({_norm(d) for d in dirs})
    with _LOCK_REG:
        busy = [k for k in keys if k in _HELD]
        if busy:
            raise BusyError(f"Another ENCVault operation is already using: {busy[0]}")
        _HELD.update(keys)
    try:
        yield
    finally:
        with _LOCK_REG:
            _HELD.difference_update(keys)


def is_busy(path) -> bool:
    with _LOCK_REG:
        return _norm(path) in _HELD


def atomic_write(path, data: bytes, verify: bool = False) -> None:
    """Unique temp name in the same folder, flushed, then renamed over the target (never a fixed '.tmp' name).
    verify=True reads the new file back before it replaces the old one."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if verify and tmp.read_bytes() != data:
            raise EncVaultError(f"{path.name} was not written correctly (faulty drive?). The old file was kept.")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def safe_rename(src, dst) -> None:
    """Rename that NEVER overwrites an existing file (raises FileExistsError)."""
    if IS_NT:
        os.rename(src, dst)
        return
    try:
        os.link(src, dst)
        os.unlink(src)
    except FileExistsError:
        raise
    except OSError:
        if os.path.exists(dst):
            raise FileExistsError(dst) from None
        os.rename(src, dst)


def probe_writable(d) -> None:
    d = Path(d)
    p = d / f".encvault-probe-{secrets.token_hex(4)}"
    try:
        with open(p, "wb") as f:
            f.write(b"x")
        p.unlink()
    except OSError as e:
        raise EncVaultError(f"Cannot write to this folder (read-only, no permission or disconnected): {d}") from e


def _existing_ancestor(p: Path) -> Path:
    p = Path(p).absolute()
    while not p.exists() and p.parent != p:
        p = p.parent
    return p


def ensure_space(needs: list) -> None:
    """needs: [(folder, bytes_needed)]. Sums requirements per volume and refuses before writing anything."""
    per: dict = {}
    for folder, n in needs:
        anc = _existing_ancestor(Path(folder))
        key = os.stat(anc).st_dev
        per.setdefault(key, [anc, 0])[1] += n
    for anc, n in per.values():
        free = shutil.disk_usage(anc).free
        if free < n + (8 << 20):
            raise DiskSpaceError(f"Not enough free space on {anc}: about {n / 1048576:.1f} MiB needed, "
                                 f"{free / 1048576:.1f} MiB free. Nothing was changed.")


def check_path_length(*paths) -> None:
    if IS_NT:
        for p in paths:
            if len(str(Path(p).absolute())) > 235:
                raise EncVaultError(f"This path is too long for Windows (limit about 260 characters): {p}")


def _unique_pair_impl(vault_dir: Path, key_dir: Path, name: str, extra: tuple = ()) -> tuple[Path, Path]:
    base = sanitize_filename(name)
    for suf in (".encvault", ".enckey"):
        if base.lower().endswith(suf):
            base = base[:-len(suf)]
    base = base or "vault"
    for n in range(0, 10000):
        stem = base if n == 0 else f"{base} ({n})"
        v, k = vault_dir / f"{stem}.encvault", key_dir / f"{stem}.enckey"
        if not v.exists() and not k.exists() and not any((d / f"{stem}{s}").exists() for d, s in extra):
            return v, k
    raise EncVaultError("Could not find a free file name")


def unique_pair(vault_dir: Path, key_dir: Path, name: str) -> tuple[Path, Path]:
    return _unique_pair_impl(Path(vault_dir), Path(key_dir), name)


def delete_tree(path, report: dict, include_foreign: bool = True, secure_ext: tuple = (".enckey", ".encrec", ".encpass"),
                secure_names: tuple = (".vaultlock",), known_ext: tuple = (".encvault", ".enckey", ".encrec", ".part", ".tmp"),
                known_names: tuple = (".vaultlock", "!PROTECTED-ENCVAULT-DIRECTORY.txt"), keep: Iterable = ()) -> None:
    """Delete a folder tree completely - hidden, system, read-only and empty folders included.
    NEVER follows symlinks / junctions (the link itself is removed, never its target).
    include_foreign=False keeps files that are not ENCVault files (and the folders that hold them).
    keep: files or folders inside that must survive, whatever else happens."""
    path = Path(path)
    kept = {_norm(k) for k in keep}

    def is_kept(p) -> bool:
        n = _norm(p)
        return any(n == k or n.startswith(k.rstrip("\\/") + os.sep) for k in kept)

    if is_kept(path):
        return

    def clear(p):
        with contextlib.suppress(OSError):
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        _set_attrs(p, remove=FA_HIDDEN | FA_SYSTEM | FA_READONLY)

    def retry(fn, p):
        err = None
        for i in range(4):
            try:
                fn(p)
                return True
            except FileNotFoundError:
                return True
            except OSError as e:
                err = e
                clear(p)
                time.sleep(0.15 * (i + 1))
        report["errors"].append(f"{p}: {err}")
        return False

    def rm_file(p: Path):
        clear(p)
        if p.suffix.lower() in secure_ext or p.name in secure_names:
            secure_delete(p)
            if p.exists():
                retry(lambda q: Path(q).unlink(), p)
        else:
            retry(lambda q: Path(q).unlink(), p)
        if not p.exists():
            report["deleted"] += 1

    if is_reparse(path):
        clear(path)
        retry(lambda q: os.rmdir(q) if os.path.isdir(q) and not os.path.islink(q) else os.unlink(q), path)
        report["deleted"] += 1
        return
    if path.is_file():
        rm_file(path)
        return
    for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
        r = Path(root)
        if is_kept(r):
            continue
        for fn in files:
            p = r / fn
            if is_kept(p):
                continue
            if is_reparse(p):
                clear(p)
                retry(lambda q: os.unlink(q), p)
                report["deleted"] += 1
            elif include_foreign or p.suffix.lower() in known_ext or fn in known_names:
                rm_file(p)
            else:
                report["kept"].append(f"{p}  (not an ENCVault file - kept)")
        for dn in dirs:
            p = r / dn
            if is_reparse(p):                         # junction / symlinked folder: remove the link only
                clear(p)
                retry(lambda q: os.rmdir(q) if not os.path.islink(q) else os.unlink(q), p)
                report["deleted"] += 1
        if not (kept and any(r.iterdir())):
            clear(r)                                  # a folder that stays keeps its attributes
        try:
            os.rmdir(r)
            report["deleted"] += 1
        except OSError:
            pass                                      # not empty (kept foreign files) or still locked
    if path.exists() and include_foreign and not kept:
        report["errors"].append(f"{path}: could not be removed completely")


# ----------------------------------------------------------------------------- transaction journal
def _journal_path(opid: str) -> Path:
    return JOURNAL_DIR / f"{opid}.json"


def journal_begin(opid: str, info: dict, strict: bool = True) -> None:
    try:
        JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
        ensure_data_dir()
        atomic_write(_journal_path(opid), json.dumps(dict(info, id=opid, stage="STARTED", started_utc=_now_utc()), indent=1).encode())
    except OSError as e:
        if strict:
            raise EncVaultError("Cannot write ENCVault's operation journal (needed for crash safety): " + str(e)) from e


def journal_update(opid: str, stage: str, strict: bool = True, **extra) -> None:
    try:
        p = _journal_path(opid)
        doc = json.loads(p.read_text(encoding="utf-8"))
        doc.update(extra, stage=stage, updated_utc=_now_utc())
        atomic_write(p, json.dumps(doc, indent=1).encode())
    except (OSError, ValueError) as e:
        if strict:
            raise EncVaultError("Cannot update ENCVault's operation journal: " + str(e)) from e


def journal_end(opid: str) -> None:
    with contextlib.suppress(OSError):
        _journal_path(opid).unlink()


def _cleanup_temps(paths) -> bool:
    """Remove our own temp files. False if any might still exist (for example the drive vanished)."""
    clean = True
    for t in paths:
        if t is None:
            continue
        try:
            Path(t).unlink()
        except FileNotFoundError:
            clean = clean and Path(t).parent.is_dir()
        except OSError:
            clean = False
    return clean


def journal_pending() -> list[dict]:
    out = []
    if JOURNAL_DIR.is_dir():
        for p in sorted(JOURNAL_DIR.glob("*.json")):
            try:
                out.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                out.append({"id": p.stem, "kind": "unreadable", "stage": "UNREADABLE", "journal_file": str(p)})
    return out


def analyze_transaction(e: dict) -> dict:
    """Describe what is on disk for an unfinished operation. Never changes anything."""
    if e.get("kind") == "decrypt":
        tmp = Path(e.get("tmp", ""))
        return {"kind": "decrypt", "tmp": str(tmp), "tmp_exists": tmp.exists(), "can_complete": False,
                "advice": "An interrupted decryption left a partial (decrypted) temporary file. Review it, then securely delete it."}
    if e.get("kind") != "encrypt":
        return {"kind": "unknown", "can_complete": False, "advice": "Unreadable journal entry - keep it and ask for help."}
    paths = {k: Path(e[k]) if e.get(k) else None for k in ("vault", "key", "recovery", "vault_tmp", "key_tmp", "recovery_tmp")}
    ex = {k: bool(v and v.exists()) for k, v in paths.items()}
    stage = e.get("stage", "")
    conflict = (ex["vault_tmp"] and ex["vault"]) or (ex["key_tmp"] and ex["key"])
    have_v, have_k = ex["vault"] or ex["vault_tmp"], ex["key"] or ex["key_tmp"]
    can = stage in ("KEY_VERIFIED", "COMMITTING") and have_v and have_k and not conflict
    if stage in ("KEY_VERIFIED", "COMMITTING"):
        advice = ("Both files were fully verified before the interruption. Click 'Complete' to finish renaming them."
                  if can else "The commit was interrupted and the files are in a mixed state. Nothing was deleted; review the locations.")
    else:
        advice = ("The encryption was interrupted BEFORE it was verified. Your original file was never touched. The partial "
                  "files can be deleted after review.")
    return {"kind": "encrypt", "stage": stage, "exists": ex, "paths": {k: str(v) for k, v in paths.items() if v},
            "conflict": conflict, "can_complete": can, "advice": advice, "source": e.get("source", "")}


def complete_transaction(e: dict) -> str:
    a = analyze_transaction(e)
    if not a["can_complete"]:
        raise EncVaultError("This operation cannot be completed automatically.")
    for t, f in (("key_tmp", "key"), ("vault_tmp", "vault")):
        if e.get(t) and Path(e[t]).exists() and e.get(f):
            safe_rename(e[t], e[f])
    no_rec = ""
    for f in ("recovery_tmp", "recovery"):             # its one-time code was never shown, so the file is useless and misleading
        if e.get(f) and Path(e[f]).exists() and parse_recovery(Path(e[f]).read_bytes()) == read_vault_key_id(e["vault"]):
            Path(e[f]).unlink()
            no_rec = "\n\nThe recovery key was removed, because its code could not be shown before the interruption. Encrypt the file again if you want one."
    if read_vault_key_id(e["vault"]) != read_keyvault_info(e["key"]).key_id:
        raise KeyMismatchError("After completing, the vault and key do not match - files were kept; please investigate.")
    journal_end(e["id"])
    return f"Completed: {e['vault']}{no_rec}"


def discard_transaction(e: dict, delete_files: bool = False) -> int:
    """Explicit user decision only. With delete_files=True the leftover temp files are removed (plaintext ones wiped)."""
    n = 0
    if delete_files:
        for k in ("vault_tmp", "key_tmp", "recovery_tmp", "tmp"):
            p = e.get(k)
            if p and Path(p).exists():
                secure_delete(p) if k == "tmp" else Path(p).unlink()
                n += 1
    journal_end(e["id"])
    return n


def find_abandoned_temps(dirs: Iterable) -> list[Path]:
    """Leftover temp files in the given folders that no journal entry accounts for. Report only - never deleted."""
    known = set()
    for e in journal_pending():
        for k in ("vault_tmp", "key_tmp", "recovery_tmp", "tmp"):
            if e.get(k):
                known.add(_norm(e[k]))
    out = []
    for d in dirs:
        try:
            for p in Path(d).iterdir():
                if p.is_file() and (p.name.endswith((".part", ".encvault-part", ".tmp")) and p.name.startswith(".")) \
                        and _norm(p) not in known:
                    out.append(p)
        except OSError:
            pass
    return out


# ----------------------------------------------------------------------------- encryption
def encrypt_file(src: Path, dst: Path, dek: bytes, key_id: bytes, cb: Callable[[int, int], None] = _noop,
                 cancel: Callable[[], bool] = _never, extra: Optional[dict] = None) -> dict:
    """Encrypt src -> dst (dst is a unique TEMP name chosen by the caller). Returns the sealed metadata dict."""
    hkdf_salt, prefix = secrets.token_bytes(SALT_LEN), secrets.token_bytes(8)
    header = _VHDR.pack(VAULT_MAGIC, VERSION, ALG_AES256GCM, AUTH_HMAC_SHA256, AUTHKDF_HKDF_SHA256,
                        key_id, CHUNK_SIZE, prefix, hkdf_salt)
    enc_key, mac_key = derive_subkeys(dek, hkdf_salt)
    aead = AESGCM(enc_key)
    mac = hmac.new(mac_key, digestmod=hashlib.sha256)
    sha = hashlib.sha256()
    total = src.stat().st_size
    try:
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            def emit(b: bytes):
                fo.write(b)
                mac.update(b)

            def record(kind: bytes, idx: int, pt: bytes):
                ct = aead.encrypt(_nonce(prefix, idx), pt, header + kind + struct.pack(">Q", idx))
                emit(struct.pack(">I", len(ct)) + ct)

            emit(header)
            idx = done = 0
            while True:
                if cancel():
                    raise CancelledError("Cancelled by the user.")
                chunk = fi.read(CHUNK_SIZE)
                if not chunk:
                    break
                sha.update(chunk)
                record(b"D", idx, chunk)
                idx += 1
                done += len(chunk)
                cb(done, total)
            p = Path(src)
            meta = {"v": 1, "name": p.name, "ext": p.suffix, "size": done, "sha256": sha.hexdigest(),
                    "encrypted_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), **(extra or {})}
            record(b"M", idx, json.dumps(meta, ensure_ascii=False).encode("utf-8"))
            fo.write(mac.digest())
            fo.flush()
            os.fsync(fo.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            Path(dst).unlink()
        raise
    return meta


# ----------------------------------------------------------------------------- decryption / verification
def _verify_hmac(f, size: int, mac_key: bytes, cb, cancel) -> None:
    f.seek(0)
    m = hmac.new(mac_key, digestmod=hashlib.sha256)
    body = size - MAC_LEN
    done = 0
    while done < body:
        if cancel():
            raise CancelledError("Cancelled by the user.")
        b = f.read(min(1 << 20, body - done))
        if not b:
            raise FormatError("Unexpected end of file")
        m.update(b)
        done += len(b)
        cb(done, body)
    if not hmac.compare_digest(m.digest(), f.read(MAC_LEN)):
        raise AuthenticationError("hmac", "HMAC-SHA-256 verification FAILED - the file was modified or is "
                                          "corrupted, or the key does not belong to it. Nothing was decrypted.")


def _decrypt_records(f, size, header_raw, hdr, aead, sink, cb, cancel):
    end, pos = size - MAC_LEN, _VHDR.size
    f.seek(pos)
    limit = max(hdr.chunk_size, META_MAX) + TAG_LEN
    sha, written, idx, meta = hashlib.sha256(), 0, 0, None
    while pos < end:
        if cancel():
            raise CancelledError("Cancelled by the user.")
        if pos + 4 > end:
            raise FormatError("Corrupt record structure")
        (ln,) = struct.unpack(">I", f.read(4))
        if ln < TAG_LEN or ln > limit or pos + 4 + ln > end:       # length checked BEFORE any allocation
            raise FormatError("Corrupt record structure")
        ct = f.read(ln)
        pos += 4 + ln
        last = pos == end
        kind = b"M" if last else b"D"
        try:
            pt = aead.decrypt(_nonce(hdr.prefix, idx), ct, header_raw + kind + struct.pack(">Q", idx))
        except InvalidTag:
            raise AuthenticationError("gcm", "AES-GCM authentication FAILED - data is corrupt or tampered. "
                                             "No plaintext was released.") from None
        if last:
            try:
                meta = json.loads(pt.decode("utf-8"))
                assert isinstance(meta["name"], str) and isinstance(meta["size"], int) and meta["size"] >= 0 \
                    and isinstance(meta["sha256"], str)
            except Exception:
                raise FormatError("Unreadable metadata record") from None
        else:
            sha.update(pt)
            written += len(pt)
            if sink is not None:
                sink.write(pt)
            cb(pos, end)
        idx += 1
    if meta is None:
        raise FormatError("Vault contains no records")
    return meta, sha.hexdigest(), written


@dataclass
class DecryptResult:
    output_path: Optional[Path]
    name: str
    size: int
    sha256: str
    hmac_ok: bool = True
    gcm_ok: bool = True
    hash_ok: bool = True
    tag_by: str = ""              # ID of the ENCVault whose tag this vault should carry
    tag_note: str = ""            # warning if that tag is missing, replaced or damaged


def decrypt_vault(vault_path, dek: bytes, out_dir=None, progress: Optional[Progress] = None,
                  expected_key_id: Optional[bytes] = None, cancel: Optional[Callable[[], bool]] = None) -> DecryptResult:
    """HMAC first -> per-record GCM -> SHA-256 of recovered file. out_dir=None => verify only (writes nothing)."""
    progress, cancel = progress or _noop, cancel or _never
    with open(vault_path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        size -= _footer_total(f, size)                # hidden admin tag sits after the HMAC trailer
        f.seek(0)
        if size < _VHDR.size + 4 + TAG_LEN + MAC_LEN:
            raise FormatError("File is truncated")
        header_raw = f.read(_VHDR.size)
        hdr = _parse_vault_header(header_raw)
        if expected_key_id is not None and hdr.key_id != expected_key_id:
            raise KeyMismatchError("This key file does not belong to this vault (Key ID differs).")
        enc_key, mac_key = derive_subkeys(dek, hdr.hkdf_salt)
        _verify_hmac(f, size, mac_key, _scaled(progress, 0.0, 0.4, "Verifying HMAC-SHA-256"), cancel)
        aead = AESGCM(enc_key)
        sink = tmp = opid = None
        if out_dir is not None:
            out_dir = Path(out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            probe_writable(out_dir)
            ensure_space([(out_dir, size)])
            tmp = out_dir / f".{secrets.token_hex(8)}.encvault-part"
            check_path_length(tmp)
            sink = open(tmp, "wb")
            opid = secrets.token_hex(8)
            journal_begin(opid, {"kind": "decrypt", "tmp": str(tmp), "vault": str(vault_path), "dest_dir": str(out_dir)},
                          strict=False)
        try:
            meta, hexd, written = _decrypt_records(f, size, header_raw, hdr, aead, sink,
                                                   _scaled(progress, 0.4, 1.0, "Decrypting (AES-256-GCM)"), cancel)
            if written != meta["size"] or not hmac.compare_digest(hexd, meta["sha256"]):
                raise AuthenticationError("hash", "Recovered file does not match its stored size/SHA-256.")
            dest = None
            if sink is not None:
                sink.flush()
                os.fsync(sink.fileno())
                sink.close()
                sink = None
                for _ in range(20):                   # never overwrite: re-pick a name if one appeared meanwhile
                    dest = unique_path(out_dir / sanitize_filename(meta["name"]))
                    check_path_length(dest)
                    try:
                        safe_rename(tmp, dest)
                        break
                    except FileExistsError:
                        continue
                else:
                    raise EncVaultError("Could not find a free file name for the restored file")
                journal_end(opid)
            return DecryptResult(dest, meta["name"], written, hexd, tag_by=str(meta.get("tag_by", "")))
        except BaseException:
            if sink is not None:
                sink.close()
            if tmp is not None:
                with contextlib.suppress(OSError):
                    secure_delete(tmp)                # partial plaintext of an operation we know failed
                if opid and tmp.parent.is_dir() and not tmp.exists():
                    journal_end(opid)
            raise


# ----------------------------------------------------------------------------- high-level operations
@dataclass
class EncryptResult:
    vault_path: Path
    key_path: Path
    key_id: str
    fingerprint: str
    original_name: str
    size: int
    sha256: str
    kdf: str
    tagged: bool = False
    recovery_path: Optional[Path] = None
    recovery_code: Optional[str] = None


def encrypt_to_vault(src, vault_dir, key_dir, name: str, password: str, params: KdfParams,
                     progress: Optional[Progress] = None, context: Optional[dict] = None,
                     cancel: Optional[Callable[[], bool]] = None, on_stage: Optional[Callable[[str], None]] = None,
                     recovery: bool = False, recovery_dir=None) -> EncryptResult:
    """Transactional encryption. Stages: STARTED -> VAULT_VERIFIED -> KEY_VERIFIED -> COMMITTING -> COMMITTED.
    Everything is written under unique temp names, verified, and only then renamed into place (never overwriting).
    The original file is never modified or deleted by this function."""
    import encvault_tags as tags                       # (that module builds on this one)
    progress, cancel, on_stage = progress or _noop, cancel or _never, on_stage or _noop
    if len(password) < MIN_PASSWORD_LEN:
        raise EncVaultError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    src, vault_dir, key_dir = Path(src), Path(vault_dir), Path(key_dir)
    rec_dir = Path(recovery_dir) if recovery_dir else key_dir
    if not src.is_file():
        raise EncVaultError(f"Not a file: {src}")
    size = src.stat().st_size
    try:
        vault_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)
        probe_writable(vault_dir)
        probe_writable(key_dir)
        if recovery:
            rec_dir.mkdir(parents=True, exist_ok=True)
            probe_writable(rec_dir)
        ensure_space([(vault_dir, size + (size // CHUNK_SIZE + 2) * 64 + 8192), (key_dir, 64 * 1024)])
    except OSError as e:
        raise explain_oserror(e) from e
    with dest_locks(vault_dir, key_dir, *([rec_dir] if recovery else [])):
        vpath, kpath = _unique_pair_impl(vault_dir, key_dir, name, ((rec_dir, ".encrec"),) if recovery else ())
        rpath = rec_dir / (kpath.stem + ".encrec") if recovery else None
        opid = secrets.token_hex(8)
        vtmp = vpath.with_name(f".{vpath.name}.{opid}.part")
        ktmp = kpath.with_name(f".{kpath.name}.{opid}.part")
        rtmp = rpath.with_name(f".{rpath.name}.{opid}.part") if rpath else None
        check_path_length(vpath, kpath, vtmp, ktmp)
        key_id = secrets.token_bytes(KEY_ID_LEN)
        dek = bytearray(secrets.token_bytes(32))
        journal_begin(opid, {"kind": "encrypt", "source": str(src), "vault": str(vpath), "key": str(kpath),
                             "recovery": str(rpath) if rpath else "", "vault_tmp": str(vtmp), "key_tmp": str(ktmp),
                             "recovery_tmp": str(rtmp) if rtmp else ""})
        try:
            _fault("STARTED")
            on_stage("Running")
            progress(0.0, "Deriving key with Argon2id")
            key_blob = create_keyvault(password, params, key_id, dek)
            rec_blob = rec_code = None
            if recovery:
                rec_blob, rec_code = create_recovery(dek, key_id)
            sign = tags.signer_pub() if admin_pub() else None
            meta = encrypt_file(src, vtmp, dek, key_id, _scaled(progress, 0.08, 0.5, "Encrypting (AES-256-GCM)"), cancel,
                                {"tag_by": tags.short_id(sign)} if sign else None)
            on_stage("Verifying")
            res = decrypt_vault(vtmp, dek, None, _sub(progress, 0.5, 0.9), key_id, cancel)
            if res.sha256 != meta["sha256"]:
                raise AuthenticationError("hash", "Post-encryption verification failed (file changed while encrypting?)")
            journal_update(opid, "VAULT_VERIFIED")
            _fault("VAULT_VERIFIED")
            progress(0.9, "Verifying key file")
            fp = hashlib.sha256(key_blob).hexdigest()
            info = None
            if sign:                                   # hidden tags: sealed, signed, readable only in the Admin Tool
                info = build_tag_info(src, vpath, kpath, key_id, fp, meta, params, context)
                prev = tags.lineage_for(src, meta["sha256"])
                with open(vtmp, "rb") as f:
                    f.seek(-MAC_LEN, os.SEEK_END)
                    vmac = f.read(MAC_LEN)
                append_footer(vtmp, tags.new_tag(b"ENCTAG|vault|" + key_id + vmac, dict(info, kind="vault"), previous=prev))
                key_blob += footer_bytes(tags.new_tag(b"ENCTAG|key|" + key_id + bytes.fromhex(fp), dict(info, kind="key"), previous=prev))
                if rec_blob:
                    rec_blob += footer_bytes(tags.new_tag(b"ENCTAG|rec|" + key_id + hashlib.sha256(rec_blob).digest(),
                                                          dict(info, kind="recovery"), previous=prev))
            for p, blob in ((ktmp, key_blob), (rtmp, rec_blob)):
                if p is not None and blob is not None:
                    with open(p, "wb") as f:
                        f.write(blob)
                        f.flush()
                        os.fsync(f.fileno())
            dek2, kid2 = unwrap_dek(ktmp.read_bytes(), password)     # the FILE on disk must open with the password
            if not hmac.compare_digest(bytes(dek2), bytes(dek)) or kid2 != key_id:
                raise EncVaultError("Key file self-test failed")
            wipe(dek2)
            if rtmp is not None:
                dek3, _k = unwrap_with_recovery(rtmp.read_bytes(), rec_code)
                if not hmac.compare_digest(bytes(dek3), bytes(dek)):
                    raise EncVaultError("Recovery file self-test failed")
                wipe(dek3)
            if cancel():
                raise CancelledError("Cancelled by the user.")
            journal_update(opid, "KEY_VERIFIED")
            _fault("KEY_VERIFIED")
        except BaseException as e:
            # Failure BEFORE the commit: the status is known (incomplete), so only our own temp files are removed.
            if _cleanup_temps((vtmp, ktmp, rtmp)):
                journal_end(opid)                      # otherwise the entry stays, so Recovery can finish the job
            wipe(dek)
            if isinstance(e, OSError):
                raise explain_oserror(e, str(vault_dir)) from e
            raise
        # ---- commit: nothing is overwritten; key first, then recovery, then vault
        try:
            on_stage("Committing")
            journal_update(opid, "COMMITTING")
            for final in (vpath, kpath, rpath):
                if final is not None and final.exists():
                    raise EncVaultError(f"{final} appeared while encrypting - refusing to overwrite it.")
            safe_rename(ktmp, kpath)
            _fault("AFTER_KEY_RENAME")
            if rtmp is not None:
                safe_rename(rtmp, rpath)
            safe_rename(vtmp, vpath)
            journal_update(opid, "COMMITTED", strict=False)
            journal_end(opid)
        except BaseException as e:
            raise EncVaultError("The final rename step was interrupted. NOTHING was deleted: the verified files are kept "
                                f"(see the Recovery tab). Details: {e}") from e
        finally:
            wipe(dek)
    if info:
        admin_log(dict(info, event="encrypt"))
    on_stage("Completed")
    progress(1.0, "Done")
    return EncryptResult(vpath, kpath, key_id.hex(), fp, meta["name"], meta["size"], meta["sha256"], params.describe(),
                         bool(info), rpath, rec_code)


def decrypt_from_vault(vault_path, key_path, password: str, out_dir, progress: Optional[Progress] = None,
                       cancel: Optional[Callable[[], bool]] = None) -> DecryptResult:
    """key_path may be an .enckey (password) or an .encrec recovery file (the 'password' is then the recovery code)."""
    import encvault_tags as tags
    progress = progress or _noop
    ctx = {"vault": str(vault_path), "key": str(key_path), "output_dir": str(out_dir)}
    dek = None
    try:
        blob = Path(key_path).read_bytes()
        is_rec = blob[:6] == REC_MAGIC
        key_id = parse_recovery(blob) if is_rec else parse_keyvault(blob).key_id
        ctx["key_id"] = read_vault_key_id(vault_path).hex()
        if key_id.hex() != ctx["key_id"]:
            raise KeyMismatchError("This key file does not belong to this vault (Key ID differs).")
        progress(0.0, "Checking recovery code" if is_rec else "Deriving key with Argon2id")
        dek, kid = unwrap_with_recovery(blob, password) if is_rec else unwrap_dek(blob, password)
        res = decrypt_vault(vault_path, dek, out_dir, _sub(progress, 0.1, 1.0), kid, cancel)
    except EncVaultError as e:
        admin_log(dict(ctx, event="decrypt", result="cancelled" if isinstance(e, CancelledError) else "failed",
                       reason=type(e).__name__))
        raise
    except OSError as e:
        raise explain_oserror(e, str(out_dir)) from e
    finally:
        if dek is not None:
            wipe(dek)
    admin_log(dict(ctx, event="decrypt", result="success", original_name=res.name, size=res.size, output=str(res.output_path)))
    res.tag_note = tags.expected_vs_found(Path(vault_path), res.tag_by)
    if res.tag_note:
        admin_log(dict(ctx, event="tag_alert", result="ALERT", reason=res.tag_note, path=str(vault_path), name=Path(vault_path).name))
    if res.output_path:
        tags.remember_restored(res.output_path, res.sha256, Path(vault_path))
    return res


# ----------------------------------------------------------------------------- history / settings / error log
_HIST_LOCK = threading.RLock()
_REG_LOCK = threading.RLock()
DEFAULT_SETTINGS = {"history_keep": 1000, "asked_first_dir": False}


def load_settings() -> dict:
    try:
        d = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        return {**DEFAULT_SETTINGS, **{k: v for k, v in d.items() if k in DEFAULT_SETTINGS}}
    except Exception:
        return dict(DEFAULT_SETTINGS)


def save_settings(d: dict) -> None:
    with _HIST_LOCK:
        ensure_data_dir()
        atomic_write(SETTINGS_FILE, json.dumps({**load_settings(), **d}, indent=1).encode())


def _trim_jsonl(path: Path, keep: int) -> None:
    if keep <= 0 or not path.exists():
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) > keep + max(50, keep // 5):
        atomic_write(path, ("\n".join(lines[-keep:]) + "\n").encode("utf-8"))


def append_history(entry: dict) -> None:
    """Metadata only - never passwords, keys or plaintext. Serialised and trimmed to the retention setting."""
    with _HIST_LOCK:
        try:
            ensure_data_dir()
            entry = {"time": datetime.now().isoformat(timespec="seconds"), **entry}
            with open(HISTORY, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            _trim_jsonl(HISTORY, int(load_settings()["history_keep"]))
        except OSError:
            pass


def read_history(limit: int = 200) -> list[dict]:
    with _HIST_LOCK:
        if not HISTORY.exists():
            return []
        rows = []
        for line in HISTORY.read_text(encoding="utf-8").splitlines()[-limit:]:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
        return rows[::-1]


def export_history(dest) -> int:
    rows = read_history(10 ** 6)
    atomic_write(Path(dest), json.dumps(rows, indent=1, ensure_ascii=False).encode("utf-8"))
    return len(rows)


def clear_history() -> None:
    import encvault_tags as tags
    with _HIST_LOCK:
        HISTORY.unlink(missing_ok=True)
    tags.forget_restored()


def log_error(code: str, message: str, **ctx) -> None:
    """Local diagnostics only: operation errors (never passwords, keys or file contents)."""
    with _HIST_LOCK:
        try:
            ensure_data_dir()
            rec = {"time": datetime.now().isoformat(timespec="seconds"), "code": code, "message": message[:500], "context": ctx}
            with open(ERRLOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            _trim_jsonl(ERRLOG, 300)
        except OSError:
            pass


def recent_errors(n: int = 20) -> list[dict]:
    try:
        rows = [json.loads(l) for l in ERRLOG.read_text(encoding="utf-8").splitlines() if l.strip()]
        return rows[-n:][::-1]
    except (OSError, ValueError):
        return []


# ============================================================================= admin key (ONE passkey / pattern) + sealed tags
ADMIN_KDF = KdfParams(512 * 1024, 3, 4)


def pattern_secret(seq: list[int]) -> str:
    n = PATTERN_GRID
    if len(seq) < PATTERN_MIN or len(set(seq)) != len(seq) or any(not 0 <= i < n * n for i in seq):
        raise EncVaultError(f"A pattern needs at least {PATTERN_MIN} different dots.")
    return f"ENCPATTERN{n}:" + ",".join(map(str, seq))


def admin_file_path(base=None) -> Path:
    return Path(base or PROGRAM_DIR) / ADMIN_FILE_NAME


def create_admin_file(secret: str, mode: str) -> dict:
    """The one admin passkey / pattern. Stored ONLY as an Argon2id-hardened wrapper around the admin private key:
    the secret itself is never stored and cannot be recovered from the file."""
    if mode == "passkey":
        if len(secret) < ADMIN_PW_MIN:
            raise EncVaultError(f"The admin passkey must be at least {ADMIN_PW_MIN} characters.")
    elif mode == "pattern":
        m = re.fullmatch(rf"ENCPATTERN{PATTERN_GRID}:([\d,]+)", secret or "")
        if not m or len(set(m.group(1).split(","))) < PATTERN_MIN:
            raise EncVaultError(f"A pattern needs at least {PATTERN_MIN} different dots.")
    else:
        raise EncVaultError("mode must be 'passkey' or 'pattern'")
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    salt, nonce = secrets.token_bytes(SALT_LEN), secrets.token_bytes(NONCE_LEN)
    kek = derive_kek(secret, salt, ADMIN_KDF)
    wrapped = AESGCM(kek).encrypt(nonce, raw, b"ENCADMIN2|" + pub + mode.encode() + _pb(ADMIN_KDF))
    return {"magic": "ENCADMIN", "v": 2, "mode": mode, "pub": _e(pub), "m": ADMIN_KDF.memory_kib,
            "t": ADMIN_KDF.iterations, "p": ADMIN_KDF.parallelism, "salt": _e(salt), "nonce": _e(nonce),
            "wrapped": _e(wrapped), "created_utc": _now_utc(), "sign": _e(secrets.token_bytes(32))}


def write_admin_file(path, doc: dict) -> None:
    atomic_write(Path(path), json.dumps(doc, indent=1).encode())


def read_admin_file(path) -> dict:
    try:
        j = json.loads(Path(path).read_text(encoding="utf-8"))
        if j["magic"] == "ENCPASS":                       # a password file carries the wrapped admin key that opens it
            j = j["admin"]
        if j["magic"] != "ENCADMIN" or j["v"] != 2 or j["mode"] not in ("passkey", "pattern"):
            raise ValueError
        KdfParams(int(j["m"]), int(j["t"]), int(j["p"])).validate()
        _d(j["pub"]), _d(j["salt"]), _d(j["nonce"]), _d(j["wrapped"])
        return j
    except FileNotFoundError:
        raise FormatError(f"Admin key file not found: {path}") from None
    except EncVaultError:
        raise
    except Exception:
        raise FormatError("Not a valid ENCVault admin file.") from None


def admin_mode(path=None) -> str:
    return read_admin_file(path or admin_file_path())["mode"]


def admin_pub(path=None) -> Optional[bytes]:
    try:
        return _d(read_admin_file(path or admin_file_path())["pub"])
    except Exception:
        return None


def _unlock_admin_v1(j: dict, secret: str) -> X25519PrivateKey:
    """admin.key from ENCVault 2.x"""
    params = KdfParams(int(j["m"]), int(j["t"]), int(j["p"]))
    kek = derive_kek(secret, _d(j["salt"]), params)
    try:
        raw = AESGCM(kek).decrypt(_d(j["nonce"]), _d(j["wrapped"]), b"ENCADMIN1|" + _d(j["pub"]) + _pb(params))
    except InvalidTag:
        raise WrongPasswordError("Wrong admin password for this older admin key.") from None
    return X25519PrivateKey.from_private_bytes(raw)


def unlock_admin(path, secret: str) -> X25519PrivateKey:
    try:
        old = json.loads(Path(path).read_text(encoding="utf-8"))
        if old.get("magic") == "ENCADMIN" and old.get("v") == 1:
            return _unlock_admin_v1(old, secret)
    except (OSError, ValueError, KeyError, AttributeError):
        pass
    j = read_admin_file(path)
    params = KdfParams(int(j["m"]), int(j["t"]), int(j["p"]))
    kek = derive_kek(secret, _d(j["salt"]), params)
    try:
        raw = AESGCM(kek).decrypt(_d(j["nonce"]), _d(j["wrapped"]), b"ENCADMIN2|" + _d(j["pub"]) + j["mode"].encode() + _pb(params))
    except InvalidTag:
        raise WrongPasswordError("Wrong admin passkey / pattern (or the admin file was modified).") from None
    return X25519PrivateKey.from_private_bytes(raw)


def _kid(pub: bytes) -> bytes:
    return hashlib.sha256(pub).digest()[:8]


def seal(pub: bytes, plaintext: bytes, aad: bytes) -> bytes:
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + pub, info=b"ENCVault admin tag v2").derive(shared)
    nonce = secrets.token_bytes(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, TAG_MAGIC + aad)
    return TAG_MAGIC + b"\x02" + _kid(pub) + eph_pub + nonce + struct.pack(">I", len(ct)) + ct


def open_sealed(priv: X25519PrivateKey, block: bytes, aad: bytes) -> bytes:
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if len(block) >= 55 and block[:6] == TAG_MAGIC and block[6] == 1:             # written by ENCVault 2.x
        eph_pub, nonce, (n,) = block[7:39], block[39:51], struct.unpack(">I", block[51:55])
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + pub, info=b"ENCVault admin tag v1").derive(
            priv.exchange(X25519PublicKey.from_public_bytes(eph_pub)))
        try:
            return AESGCM(key).decrypt(nonce, block[55:55 + n], TAG_MAGIC + aad)
        except InvalidTag:
            raise AuthenticationError("tag_v1", "Old (2.x) tag: needs the old admin.key, or it was altered.") from None
    if len(block) < 63 or block[:6] != TAG_MAGIC or block[6] != 2:
        raise FormatError("Unreadable metadata tag")
    if block[7:15] != _kid(pub):
        raise AuthenticationError("tag_key", "This tag was sealed with a different admin key (another ENCVault build).")
    eph_pub, nonce = block[15:47], block[47:59]
    (n,) = struct.unpack(">I", block[59:63])
    ct = block[63:63 + n]
    if len(ct) != n:
        raise FormatError("Truncated metadata tag")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + pub, info=b"ENCVault admin tag v2").derive(
        priv.exchange(X25519PublicKey.from_public_bytes(eph_pub)))
    try:
        return AESGCM(key).decrypt(nonce, ct, TAG_MAGIC + aad)
    except InvalidTag:
        raise AuthenticationError("tag", "Tag altered, or it does not belong to this file.") from None


_SIGS = [(b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"),
         (b"%PDF-", "PDF document"), (b"PK\x03\x04", "ZIP archive / Office (OOXML) document"),
         (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"Rar!\x1a\x07", "RAR archive"),
         (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy Office (OLE2) document"), (b"MZ", "Windows executable (PE)"),
         (b"\x7fELF", "ELF executable"), (b"SQLite format 3\x00", "SQLite database"), (b"\x1f\x8b", "GZIP data"),
         (b"ID3", "MP3 audio"), (b"BM", "BMP image"), (b"OggS", "Ogg media")]

def sniff_type(path) -> tuple[str, str]:
    """(human description from file signature, MIME type guessed from the extension)"""
    mime = mimetypes.guess_type(str(path))[0] or ""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return "unknown", mime
    label = None
    if head[:4] == b"RIFF" and len(head) >= 12:
        label = {b"WEBP": "WebP image", b"WAVE": "WAV audio", b"AVI ": "AVI video"}.get(head[8:12], "RIFF container")
    elif head[4:8] == b"ftyp":
        label = "MP4 / QuickTime media"
    else:
        label = next((n for sig, n in _SIGS if head.startswith(sig)), None)
    if label is None:
        try:
            head.decode("utf-8")
            label = "Plain text" if head else "Empty file"
        except UnicodeDecodeError:
            label = "Unknown binary"
    return label, mime



def build_tag_info(src, vpath: Path, kpath: Path, key_id: bytes, fingerprint: str, meta: dict,
                   params: KdfParams, context: Optional[dict]) -> dict:
    label, mime = sniff_type(src)
    info = {
        "v": 1, "encrypted_utc": _now_utc(),
        "encrypted_local": datetime.now().astimezone().isoformat(timespec="seconds"),
        "original_name": meta["name"], "original_ext": meta["ext"], "original_type": label, "original_mime": mime,
        "original_size": meta["size"], "original_sha256": meta["sha256"],
        "original_dir": str(Path(src).resolve().parent),
        "vault_name": vpath.name, "vault_dir": str(vpath.parent), "key_name": kpath.name, "key_dir": str(kpath.parent),
        "key_id": key_id.hex(), "key_fingerprint": fingerprint, "kdf": params.describe(),
        "app_version": APP_VERSION, "host": platform.node(), "os_user": _user()}
    info.update(context or {})
    return info


_ADMIN_LOCK = threading.Lock()


def admin_log(event: dict) -> None:
    """Append one sealed record to the admin activity log (unreadable without the admin passkey)."""
    pub = admin_pub()
    if not pub:
        return
    with _ADMIN_LOCK:
        try:
            ensure_data_dir()
            line = _e(seal(pub, _j(dict(event, logged_utc=_now_utc(), host=platform.node(), os_user=_user())), b"ENCTAG|log"))
            with open(APP_DIR / ADMIN_LOG, "a", encoding="ascii") as f:
                f.write(line + "\n")
        except Exception:
            pass


def read_admin_log(priv: X25519PrivateKey, path) -> tuple[list[dict], int]:
    rows, bad = [], 0
    p = Path(path)
    if not p.exists():
        return rows, bad
    for line in p.read_text(encoding="ascii", errors="ignore").splitlines():
        try:
            rows.append(json.loads(open_sealed(priv, _d(line.strip()), b"ENCTAG|log")))
        except Exception:
            bad += 1
    return rows[::-1], bad
