"""ENCVault password manager (no GUI): saved and generated passwords in one encrypted file, opened with the admin passkey / pattern.

.encvault/passwords.encpass   (JSON)
  admin        a copy of the wrapped admin key from encvault.admin, without its signing key. So the file always opens with the admin
               passkey or pattern it was saved with, also after a reinstall or on another computer.
  salt, nonce  new random values for every save
  data         AES-256-GCM over all entries.  key = HKDF-SHA-256(admin key, salt).  Everything above is authenticated as well.

Nothing about the entries is readable without the passkey. They never go into the history, the logs or the hidden tags.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
from pathlib import Path
from typing import Callable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

import encvault_core as core
from encvault_core import AuthenticationError, EncVaultError, FormatError

FILE_NAME = "passwords.encpass"
EXT = ".encpass"
EXPORT_NAME = "Saved passwords.encpass"                 # its name in backups and in the uninstaller's zip file
KEEP_GENERATED = 50
FIELDS = ("site", "username", "password", "notes")
_WRAPPER = ("magic", "v", "mode", "pub", "m", "t", "p", "salt", "nonce", "wrapped")


def store_path() -> Path:
    return core.APP_DIR / FILE_NAME


def _hkdf(key: bytes, salt: Optional[bytes], info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(key)


def _root(priv: X25519PrivateKey) -> bytes:
    """What an open password list keeps in memory instead of the admin key itself."""
    return _hkdf(priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()), None, b"ENCVault password manager v1")


def _aad(admin: dict, salt: bytes) -> bytes:
    return b"ENCPASS1|" + core._j(admin) + salt


def _parse(blob: bytes) -> tuple[dict, bytes, bytes, bytes]:
    try:
        j = json.loads(blob.decode("utf-8"))
        if j["magic"] != "ENCPASS" or j["v"] != 1 or set(j["admin"]) != set(_WRAPPER):
            raise ValueError
        salt, nonce, data = core._d(j["salt"]), core._d(j["nonce"]), core._d(j["data"])
        if len(salt) != core.SALT_LEN or len(nonce) != core.NONCE_LEN or len(data) < core.TAG_LEN or len(core._d(j["admin"]["pub"])) != 32:
            raise ValueError
        return j["admin"], salt, nonce, data
    except (ValueError, KeyError, TypeError, AttributeError):
        raise FormatError("This is not an ENCVault password file, or it is damaged.") from None


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


class PasswordStore:
    """An unlocked password list. Every change is written at once; if that fails, the change is undone and the error raised."""

    def __init__(self, priv: X25519PrivateKey, entries: Optional[list] = None, generated: Optional[list] = None):
        self._root, self._pub = _root(priv), core._e(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self.entries, self.generated = entries or [], generated or []

    # ---- changes
    def _change(self, fn: Callable[[], object]):
        before = copy.deepcopy((self.entries, self.generated))
        try:
            out = fn()
            self.save()
            return out
        except BaseException:
            self.entries, self.generated = before
            raise

    def get(self, eid: str) -> Optional[dict]:
        return next((e for e in self.entries if e["id"] == eid), None)

    def put(self, site: str, username: str, password: str, notes: str = "", eid: Optional[str] = None) -> str:
        """Add an entry, or change the one with this ID."""
        site, username = _one_line(site), _one_line(username)
        if not site:
            raise EncVaultError("Enter a website or service name.")
        if not password:
            raise EncVaultError("Enter a password, or generate one.")
        now, new = core._now_utc(), {"site": site, "username": username, "password": password, "notes": notes.rstrip()}

        def do():
            e = self.get(eid) if eid else None
            if e is None:
                e = {"id": secrets.token_hex(12), "created": now}
                self.entries.append(e)
            e.update(new, changed=now)
            return e["id"]
        return self._change(do)

    def remove(self, eid: str) -> None:
        def do():
            self.entries = [e for e in self.entries if e["id"] != eid]
        self._change(do)

    def add_generated(self, kind: str, value: str) -> None:
        """The newest values, so that one that was used but not saved is not lost."""
        def do():
            self.generated = [{"id": secrets.token_hex(12), "kind": kind, "value": value, "time": core._now_utc()}, *self.generated][:KEEP_GENERATED]
        self._change(do)

    def clear_generated(self) -> None:
        def do():
            self.generated = []
        self._change(do)

    def merge(self, other: "PasswordStore") -> tuple[int, int]:
        """Take over the entries of another password file: (added, already there). Nothing is overwritten: an entry that differs from
        the one you have is added next to it."""
        def do():
            have = {tuple(e[f] for f in FIELDS) for e in self.entries}
            ids = {e["id"] for e in self.entries}
            added = 0
            for o in other.entries:
                k = tuple(o[f] for f in FIELDS)
                if k in have:
                    continue
                e = dict(o)
                if e["id"] in ids:                                  # an older or newer version of an entry that is still there
                    e.update(id=secrets.token_hex(12), site=f"{o['site']} (imported)")
                self.entries.append(e)
                have.add(k)
                ids.add(e["id"])
                added += 1
            known = {g["value"] for g in self.generated}
            self.generated = sorted(self.generated + [g for g in other.generated if g["value"] not in known],
                                    key=lambda g: g["time"], reverse=True)[:KEEP_GENERATED]
            return added, len(other.entries) - added
        return self._change(do)

    # ---- file
    def save(self) -> None:
        adm = core.read_admin_file(core.admin_file_path())
        if adm["pub"] != self._pub:
            raise EncVaultError("The admin file was replaced while the passwords were open. Nothing was saved. Lock the tab and open it again.")
        admin = {k: adm[k] for k in _WRAPPER}                       # never the signing key
        salt, nonce = secrets.token_bytes(core.SALT_LEN), secrets.token_bytes(core.NONCE_LEN)
        key, plain = _hkdf(self._root, salt, b"ENCVault passwords v1"), core._j({"entries": self.entries, "generated": self.generated})
        data = AESGCM(key).encrypt(nonce, plain, _aad(admin, salt))
        blob = json.dumps({"magic": "ENCPASS", "v": 1, "admin": admin, "salt": core._e(salt), "nonce": core._e(nonce),
                           "data": core._e(data)}, indent=1).encode()
        if _decrypt(self._root, blob) != {"entries": self.entries, "generated": self.generated}:
            raise EncVaultError("The password file could not be written correctly. Nothing was changed.")
        try:
            core.ensure_data_dir()
            core.atomic_write(store_path(), blob, verify=True)
        except OSError as e:
            raise core.explain_oserror(e, str(store_path().parent)) from e


def _decrypt(root: bytes, blob: bytes) -> dict:
    admin, salt, nonce, data = _parse(blob)
    try:
        d = json.loads(AESGCM(_hkdf(root, salt, b"ENCVault passwords v1")).decrypt(nonce, data, _aad(admin, salt)))
    except InvalidTag:
        raise AuthenticationError("passwords", "The password file was changed or damaged.") from None
    if not isinstance(d, dict) or not all(isinstance(d.get(k), list) for k in ("entries", "generated")) \
            or not all(isinstance(e, dict) and all(isinstance(e.get(f), str) for f in (*FIELDS, "id", "changed")) for e in d["entries"]) \
            or not all(isinstance(g, dict) and all(isinstance(g.get(f), str) for f in ("id", "kind", "value", "time")) for g in d["generated"]):
        raise FormatError("The password file has unknown contents.")
    return d


def owner(path) -> bytes:
    """Public part of the admin key that opens this file."""
    return core._d(_parse(Path(path).read_bytes())[0]["pub"])


def state() -> str:
    """none | ok | other (saved with an earlier admin passkey) | damaged"""
    p = store_path()
    if not p.exists():
        return "none"
    try:
        return "ok" if owner(p) == core.admin_pub() else "other"
    except (EncVaultError, OSError):
        return "damaged"


def open_file(path, priv: X25519PrivateKey) -> PasswordStore:
    """priv: result of core.unlock_admin() for this file, or for the encvault.admin it belongs to."""
    try:
        blob = Path(path).read_bytes()
    except OSError as e:
        raise core.explain_oserror(e, str(path)) from e
    d = _decrypt(_root(priv), blob)
    return PasswordStore(priv, d["entries"], d["generated"])


def open_store(priv: X25519PrivateKey) -> PasswordStore:
    """The password list of this ENCVault. An empty one if nothing was saved yet."""
    return open_file(store_path(), priv) if store_path().exists() else PasswordStore(priv)


def set_aside() -> Path:
    """Keep a file that cannot be read under another name, so that a new list can be started."""
    new = core.unique_path(store_path().with_name(f"passwords damaged{EXT}"))
    core.safe_rename(store_path(), new)
    return new


def digest() -> str:
    """Tells the Dashboard whether the current file is in a backup."""
    try:
        return hashlib.sha256(store_path().read_bytes()).hexdigest()
    except OSError:
        return ""
