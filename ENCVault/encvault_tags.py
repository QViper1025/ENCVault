"""ENCVault hidden tags: a signed, append-only history that travels with every vault, key and recovery file.

What a tag holds
  creator   public keys of the ENCVault that made the file (no names, only keys)
  entries   one per event: encrypted, imported, exported, copied, restored ...  Every entry is
              - sealed (unreadable) for everybody except the ENCVault that wrote it and the creator of the vault;
                the creator's copy leaves out folder paths
              - signed by the ENCVault that wrote it and chained to the entry before it
  lineage   the finished tags of earlier vaults, if this file was restored from a vault, changed and encrypted again

Everybody can see THAT a tag exists, which ENCVault (ID) created it, how many entries it has and whether it is intact.
Nobody can change, reorder or move entries to another file unnoticed.  Cutting off the newest entries, or the whole tag,
cannot be prevented; it is noticed where the activity log or the encrypted contents of the vault still know better.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import encvault_core as core
from encvault_core import AuthenticationError, EncVaultError, FormatError, _d, _e, _j

V3 = core.TAG_MAGIC + b"\x03"
MAX_ENTRIES = 500
MAX_BLOCK = 1 << 20
TAGGED_EXTS = (".encvault", ".enckey", ".encrec")
EVENT_TEXT = {"encrypted": "Encrypted", "created": "Directory created", "imported": "Imported", "exported": "Exported",
              "copied": "Copied", "restored": "Restored from a backup", "in_use": "Directory in use here"}
_LOCK = threading.RLock()


# ----------------------------------------------------------------------------- identity
def signer(path=None) -> Optional[Ed25519PrivateKey]:
    """The signing key of this ENCVault folder. Lives in encvault.admin; added on first use to files made by 3.0."""
    p = Path(path or core.admin_file_path())
    with _LOCK:
        try:
            doc = core.read_admin_file(p)
            if "sign" not in doc:
                doc["sign"] = _e(os.urandom(32))
                core.write_admin_file(p, doc)
            return Ed25519PrivateKey.from_private_bytes(_d(doc["sign"]))
        except (EncVaultError, OSError, ValueError, TypeError):
            return None


def _raw(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(core.Encoding.Raw, core.PublicFormat.Raw)


def signer_pub(path=None) -> Optional[bytes]:
    k = signer(path)
    return _raw(k) if k else None


def short_id(sign_pub: Optional[bytes]) -> str:
    if not sign_pub:
        return "unknown"
    h = hashlib.sha256(sign_pub).hexdigest().upper()
    return f"{h[:4]}-{h[4:8]}-{h[8:12]}"


# ----------------------------------------------------------------------------- where is the tag of a file?
@dataclass
class Located:
    kind: str                       # vault | key | recovery | directory
    ident: str                      # Key ID or directory ID (hex)
    bind: bytes                     # what ties the tag to exactly this file
    block: Optional[bytes]          # None = there is no tag


def locate(path) -> Located:
    p = Path(path)
    with open(p, "rb") as f:
        head = f.read(8)
    if head.startswith(core.VAULT_MAGIC):
        kid = core.read_vault_key_id(p)
        with open(p, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            total = core._footer_total(f, size)
            if size - total < core.MAC_LEN:
                raise FormatError("The vault is cut off")
            f.seek(size - total - core.MAC_LEN)
            mac = f.read(core.MAC_LEN)
        return Located("vault", kid.hex(), b"ENCTAG|vault|" + kid + mac, core.read_footer_block(p) if total else None)
    if head.startswith(core.KEY_MAGIC) or head.startswith(core.REC_MAGIC):
        raw = p.read_bytes()
        is_key = head.startswith(core.KEY_MAGIC)
        n = core.KEYVAULT_SIZE if is_key else core.RECOVERY_SIZE
        body, rest = raw[:n], raw[n:]
        kid = core.parse_keyvault(body).key_id if is_key else core.parse_recovery(body)
        block = core.split_footer(raw)[1] if rest else None
        if rest and (block is None or len(block) + 12 != len(rest)):
            block = rest                                                # damaged end: still a tag, will not verify
        return Located("key" if is_key else "recovery", kid.hex(),
                       (b"ENCTAG|key|" if is_key else b"ENCTAG|rec|") + kid + hashlib.sha256(body).digest(), block)
    if head.startswith(b"{"):
        j = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(j, dict) and j.get("magic") == "ENCVDIR":
            did = _d(j["id"])
            try:
                block = _d(j["tag"]) if "tag" in j else None
            except (ValueError, TypeError):
                block = b"damaged"
            return Located("directory", did.hex(), b"ENCTAG|lock|" + did, block)
    raise FormatError("Not an ENCVault file")


# ----------------------------------------------------------------------------- chain
def _head(doc: dict, bind: bytes) -> str:
    return hashlib.sha256(b"ENCTAG3|" + bind + b"|" + _j({k: doc.get(k) for k in ("creator", "legacy", "lineage")})).hexdigest()


def _link(e: dict) -> str:
    return hashlib.sha256(_j(e)).hexdigest()


def _aad(e: dict) -> bytes:
    return b"ENCTAG3|%d|" % e["n"] + e["prev"].encode()


def _entry(n: int, prev: str, full: dict, brief: dict, readers: list[bytes]) -> dict:
    key, me = signer(), core.admin_pub()
    if not key or not me:
        raise EncVaultError("No admin file - tags cannot be written.")
    e: dict = {"n": n, "by": _e(_raw(key)), "prev": prev}
    box = [_e(core.seal(me, _j(full), _aad(e)))]
    for r in readers:
        if r != me:
            with contextlib.suppress(ValueError):                       # an unusable public key only loses its own copy
                box.append(_e(core.seal(r, _j(brief), _aad(e))))
    e["box"] = box
    e["sig"] = _e(key.sign(b"ENCTAG3|" + _j(e)))
    return e


def _verify_chain(doc: dict, bind: bytes) -> None:
    es = doc["entries"]
    if not isinstance(es, list) or not 1 <= len(es) <= MAX_ENTRIES:
        raise ValueError("entries")
    prev = _head(doc, bind)
    for i, e in enumerate(es, 1):
        if _e(_d(e["sig"])) != e["sig"] or e["n"] != i or e["prev"] != prev or set(e) != {"n", "by", "prev", "box", "sig"}:
            raise ValueError("chain")
        Ed25519PublicKey.from_public_bytes(_d(e["by"])).verify(_d(e["sig"]), b"ENCTAG3|" + _j({k: v for k, v in e.items() if k != "sig"}))
        prev = _link(e)
    c = doc.get("creator")
    if c is not None and (set(c) != {"pub", "sign"} or len(_d(c["pub"])) != 32 or es[0]["by"] != c["sign"]):
        raise ValueError("creator")


def parse(block: bytes, bind: bytes) -> dict:
    """Read and fully check a version-3 tag. Needs no passkey. Raises AuthenticationError if anything is off."""
    try:
        if block[:len(V3)] != V3:
            raise ValueError("start")
        doc = json.loads(block[len(V3):].decode("utf-8"))
        if set(doc) != {"v", "creator", "legacy", "lineage", "entries"} or doc["v"] != 3 or _pack(doc) != block:
            raise ValueError("not the one canonical form")               # any changed byte must be noticed
    except (ValueError, KeyError, TypeError, RecursionError):
        raise AuthenticationError("tag_damaged", "The tag is damaged and can no longer be read.") from None
    try:
        items = doc.get("lineage") or []
        for i, it in enumerate(items):
            if set(it) != {"bind", "creator", "legacy", "entries"}:
                raise ValueError("lineage")
            _verify_chain({"creator": it.get("creator"), "legacy": it.get("legacy"), "lineage": items[:i] or None,
                           "entries": it["entries"]}, _d(it["bind"]))
        _verify_chain(doc, bind)
    except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise AuthenticationError("tag", "The tag was altered, or it belongs to a different file.") from None
    return doc


def _pack(doc: dict) -> bytes:
    return V3 + _j(doc)


def _readers(doc: dict) -> list[bytes]:
    """Creators along the line: the maker of this vault and of the vaults it came from."""
    out: list[bytes] = []
    for d in [*(doc.get("lineage") or []), doc]:
        if d.get("creator"):
            p = _d(d["creator"]["pub"])
            if p not in out:
                out.append(p)
    return out[:8]


def _device(event: str) -> dict:
    return {"event": event, "utc": core._now_utc(), "host": core.platform.node(), "os_user": core._user(), "app_version": core.APP_VERSION}


def new_tag(bind: bytes, info: dict, event: str = "encrypted", previous: Optional[dict] = None) -> bytes:
    """First entry of a new file. previous = result of lineage_for() if the file came out of an earlier vault."""
    doc: dict = {"v": 3, "creator": {"pub": _e(core.admin_pub()), "sign": _e(signer_pub())}, "legacy": None, "lineage": None, "entries": []}
    full, brief = dict(info, **_device(event)), dict(_device(event), file=info.get("vault_name") or info.get("name", ""))
    if previous:
        note = {"previous_vault": previous["vault"], "previous_key_id": previous["key_id"], "contents_changed": previous["changed"]}
        full.update(note)
        brief.update(note)
        if previous.get("lineage"):
            doc["lineage"] = previous["lineage"]
        else:
            full["previous_tag"] = previous["tag_state"]
    doc["entries"].append(_entry(1, _head(doc, bind), full, brief, _readers(doc)))
    block = _pack(doc)
    if len(block) > MAX_BLOCK and doc["lineage"]:                       # extremely long line: start again, but say so
        return new_tag(bind, dict(info, history_restarted=True), event, dict(previous, lineage=None, tag_state="too long"))
    return block


def _is_legacy(block: bytes) -> bool:
    """A complete tag of 2.x / 3.0: the length field must match exactly."""
    at = {core.TAG_MAGIC + b"\x01": 51, core.TAG_MAGIC + b"\x02": 59}.get(block[:7])
    return bool(at) and len(block) > at + 4 and int.from_bytes(block[at:at + 4], "big") == len(block) - at - 4


def public_state(path) -> tuple[str, Optional[dict], Located]:
    """('none' | 'legacy' | 'ok' | 'damaged', document, location) - what anybody can find out without a passkey."""
    loc = locate(path)
    if loc.block is None:
        return "none", None, loc
    if _is_legacy(loc.block):
        return "legacy", None, loc
    try:
        return "ok", parse(loc.block, loc.bind), loc
    except AuthenticationError:
        return "damaged", None, loc


def _extended(loc: Located, state: str, doc: Optional[dict], event: str, where: Path, source: str) -> Optional[tuple[bytes, int]]:
    if state == "legacy":
        doc = {"v": 3, "creator": None, "legacy": _e(loc.block), "lineage": None, "entries": []}
    es = doc["entries"]
    if len(es) >= MAX_ENTRIES:
        return None
    dev = _device(event)
    full = dict(dev, file=where.name, folder=str(where.parent), source=source, key_id=loc.ident)
    es.append(_entry(len(es) + 1, _link(es[-1]) if es else _head(doc, loc.bind), full, dict(dev, file=where.name), _readers(doc)))
    block = _pack(doc)
    return (block, len(es)) if len(block) <= MAX_BLOCK else None


def record_copy(tmp: Path, final: Path, source: Path, event: str) -> str:
    """Add an entry to a file that is being copied. tmp is the finished, still unnamed copy; existing files are never
    touched. Returns updated | none | damaged | unchanged. A damaged tag is left exactly as it is, never 'repaired'."""
    if final.suffix.lower() not in TAGGED_EXTS or not core.admin_pub():
        return "unchanged"
    try:
        state, doc, loc = public_state(tmp)
    except (EncVaultError, ValueError, KeyError):
        return "unchanged"
    log = {"kind": loc.kind, "key_id": loc.ident, "path": str(final), "source": str(source)}
    if state == "none":
        return "none"
    if state == "damaged":
        core.admin_log(dict(log, event="tag_alert", result="ALERT", reason="Tag damaged or altered", name=final.name))
        return "damaged"
    new = _extended(loc, state, doc, event, final, str(source))
    if new is None:
        return "unchanged"
    with open(tmp, "r+b") as f:
        size = os.fstat(f.fileno()).st_size
        f.truncate(size - core._footer_total(f, size))
    core.append_footer(tmp, new[0])
    if public_state(tmp)[0] != "ok":
        raise EncVaultError(f"The tag of {final.name} could not be written.")
    core.admin_log(dict(log, event="tag_update", action=event, entries=new[1], name=final.name))
    return "updated"


def record_directory(lock_file: Path) -> bool:
    """A vault directory is used at a new place or on a new computer: note it in the tag of its lock file."""
    if not core.admin_pub():
        return False
    try:
        state, doc, loc = public_state(lock_file)
        new = _extended(loc, state, doc, "in_use", lock_file.parent, "") if state in ("ok", "legacy") else None
        if state == "damaged":
            core.admin_log({"event": "tag_alert", "result": "ALERT", "reason": "Tag damaged or altered", "kind": "directory",
                            "name": lock_file.parent.name, "path": str(lock_file)})
        if new is None:
            return False
        j = json.loads(lock_file.read_text(encoding="utf-8"))
        j["tag"] = _e(new[0])
        core.atomic_write(lock_file, json.dumps(j, indent=1).encode())
        core.admin_log({"event": "tag_update", "action": "in_use", "kind": "directory", "key_id": loc.ident, "path": str(lock_file),
                        "entries": new[1], "name": lock_file.parent.name})
        return True
    except (EncVaultError, OSError, ValueError, KeyError):
        return False


# ----------------------------------------------------------------------------- restored -> changed -> encrypted again
def _restored_file() -> Path:
    return core.APP_DIR / "restored.json"


def _load_restored() -> list[dict]:
    try:
        d = json.loads(_restored_file().read_text(encoding="utf-8"))
        return [r for r in d if isinstance(r, dict) and {"path", "sha", "key_id", "vault", "state"} <= r.keys()]
    except (OSError, ValueError, TypeError):
        return []


def remember_restored(output: Path, sha: str, vault: Path) -> None:
    """Remember which vault a restored file came from, so that encrypting it again continues the same history."""
    if not core.admin_pub():
        return
    with _LOCK, contextlib.suppress(EncVaultError, OSError, ValueError, KeyError):
        state, _doc, loc = public_state(vault)
        row = {"path": core._norm(output), "sha": sha, "key_id": loc.ident, "vault": vault.name, "state": state}
        if state in ("ok", "legacy") and len(loc.block) <= 128 << 10:
            row.update(block=_e(loc.block), bind=_e(loc.bind))
        rows = [r for r in _load_restored() if r["path"] != row["path"]] + [row]
        core.ensure_data_dir()
        core.atomic_write(_restored_file(), json.dumps(rows[-300:]).encode())


def forget_restored() -> None:
    with _LOCK, contextlib.suppress(OSError):
        _restored_file().unlink()


def lineage_for(src: Path, sha: str) -> Optional[dict]:
    rows = _load_restored()[::-1]
    r = next((x for x in rows if x["path"] == core._norm(src)), None) or next((x for x in rows if x["sha"] == sha), None)
    if not r:
        return None
    out = {"vault": r["vault"], "key_id": r["key_id"], "changed": r["sha"] != sha, "tag_state": r["state"], "lineage": None}
    try:
        block, bind = _d(r["block"]), _d(r["bind"])
        if r["state"] == "ok":
            doc = parse(block, bind)
            item = {"bind": r["bind"], "creator": doc.get("creator"), "legacy": doc.get("legacy"), "entries": doc["entries"]}
            out["lineage"] = [*(doc.get("lineage") or []), item]
        elif r["state"] == "legacy":                                    # an old tag has no entries: wrap it as one
            loc = Located("vault", r["key_id"], bind, block)
            new = _extended(loc, "legacy", None, "restored", Path(r["path"]), r["vault"])
            doc = json.loads(new[0][len(V3):])
            out["lineage"] = [{"bind": r["bind"], "creator": None, "legacy": doc["legacy"], "entries": doc["entries"]}]
    except (EncVaultError, KeyError, ValueError, TypeError):
        pass
    return out


def expected_vs_found(vault: Path, tag_by: str) -> str:
    """Compare the note inside the encrypted contents with the tag outside. '' = fine, otherwise a warning."""
    try:
        state, doc, _loc = public_state(vault)
    except (EncVaultError, OSError, ValueError, KeyError):
        return ""
    if state == "damaged":
        return "The hidden history tag of this vault is damaged or was altered."
    if tag_by and state == "none":
        return "The hidden history tag of this vault was removed."
    if tag_by and state == "ok" and doc.get("creator") and short_id(_d(doc["creator"]["sign"])) != tag_by:
        return "The hidden history tag of this vault was replaced by another one."
    return ""


# ----------------------------------------------------------------------------- Admin Tool: read everything we may read
def log_index(rows: list[dict]) -> dict:
    """What the activity log (newest first) knows about files that were tagged here."""
    made, counts = set(), {}
    for r in rows:
        if r.get("event") == "encrypt" and r.get("key_id"):
            made.add(r["key_id"])
        elif r.get("event") == "tag_update" and r.get("path"):
            counts.setdefault((core._norm(r["path"]), r.get("key_id")), r.get("entries", 0))
    return {"made": made, "counts": counts}


def _open_entry(priv, e: dict) -> Optional[dict]:
    kid = core._kid(priv.public_key().public_bytes(core.Encoding.Raw, core.PublicFormat.Raw))
    for b in e["box"]:
        raw = _d(b)
        if raw[7:15] == kid:
            return json.loads(core.open_sealed(priv, raw, _aad(e)))
    return None


def _history(priv, doc: dict, mine: Optional[bytes], where: str) -> list[dict]:
    out = []
    for e in doc["entries"]:
        by = _d(e["by"])
        info = _open_entry(priv, e)
        out.append({"by": short_id(by), "mine": by == mine, "readable": info is not None, "where": where, "info": info or {}})
    return out


def inspect_file(path, priv, sign_pub: Optional[bytes] = None, index: Optional[dict] = None) -> dict:
    """Read-only. level: ok | info (somebody else's tag) | warn (no tag) | alert (damaged, altered, removed, forged)."""
    p = Path(path)
    r: dict = {"path": str(p), "kind": None, "key_id": "", "level": "ok", "status": "", "tag": None, "history": [], "creator": "",
               "alerts": []}
    index = index or {"made": set(), "counts": {}}

    def done(level, status):
        r["level"], r["status"] = level, status
        if level == "alert":
            r["alerts"].insert(0, status)
        return r

    try:
        state, doc, loc = public_state(p)
    except (EncVaultError, ValueError, KeyError, TypeError) as e:
        if p.suffix.lower() in TAGGED_EXTS or p.name == ".vaultlock":
            return done("alert", f"FILE DAMAGED: {e}")
        return done("warn", "Not an ENCVault file")
    except OSError as e:
        return done("warn", f"Unreadable: {e}")
    r["kind"], r["key_id"] = loc.kind, loc.ident
    ours = loc.ident in index["made"]
    if state == "none":
        return done("alert", "TAG REMOVED: this file was tagged when it was created here") if ours else done("warn", "No tag")
    if state == "damaged":
        return done("alert", "TAG DAMAGED OR ALTERED")
    if state == "legacy":
        return _inspect_legacy(r, done, priv, loc.block, loc.bind, "")
    # version 3: intact, now see what we may read
    try:
        for it in doc.get("lineage") or []:
            r["history"] += _history(priv, it, sign_pub, "earlier vault")
        cur = _history(priv, doc, sign_pub, "")
        r["history"] += cur
    except (AuthenticationError, FormatError, ValueError):
        return done("alert", "TAG FORGED: an entry addressed to this ENCVault cannot be opened")
    n = len(cur) - (doc.get("creator") is not None)                     # without the entry of the creation itself
    more = f", {n} later event{'' if n == 1 else 's'}" if n > 0 else ""
    counts = index["counts"].get((core._norm(p), loc.ident), 0)
    if doc.get("creator") is None:
        _inspect_legacy(r, done, priv, _d(doc["legacy"]), loc.bind, more)
        yours = r["tag"] is not None
        if r["level"] == "alert":
            return r
    else:
        c_sign = _d(doc["creator"]["sign"])
        r["creator"] = short_id(c_sign)
        my_pub = priv.public_key().public_bytes(core.Encoding.Raw, core.PublicFormat.Raw)
        yours = _d(doc["creator"]["pub"]) == my_pub
        if yours:
            r["tag"] = cur[0]["info"] or None
            if (sign_pub and c_sign != sign_pub) or not r["tag"]:
                return done("alert", "TAG FORGED: it names this ENCVault as its creator but was not written by it")
        elif ours:
            return done("alert", f"TAG REPLACED: created here, but the tag says {r['creator']}")
        else:
            seen = sum(1 for h in r["history"] if h["readable"])
            done("info", f"Tagged by another ENCVault ({r['creator']}){more}" + (f", {seen} readable here" if seen else ""))
        if yours:
            done("ok", "Yours" + more)
    if counts > len(cur):
        return done("alert", f"HISTORY SHORTENED: {counts} entries were written here, {len(cur)} are left")
    return r


def _inspect_legacy(r, done, priv, block: bytes, bind: bytes, more: str) -> dict:
    """Tags of 3.0 and 2.x: sealed, but without signature or history."""
    try:
        r["tag"] = json.loads(core.open_sealed(priv, block, bind))
        return done("ok", "Yours (older tag)" + more)
    except AuthenticationError as e:
        if e.stage == "tag_key":
            return done("info", "Tagged by another ENCVault (older tag, cannot be checked for changes)" + more)
        if e.stage == "tag_v1":
            return done("info", "OLD 2.x TAG: open the old admin.key to read it" + more)
        return done("alert", "TAG DAMAGED OR ALTERED")
    except (FormatError, ValueError):
        return done("alert", "TAG DAMAGED OR ALTERED")


_LABELS = [("original_name", "Original file"), ("original_type", "Type"), ("original_mime", "MIME type"), ("original_size", "Size (bytes)"),
           ("original_dir", "Original folder"), ("original_sha256", "SHA-256"), ("vault_name", "Vault"), ("vault_dir", "Vault stored in"),
           ("vault_directory", "Vault directory"), ("key_name", "Key"), ("key_dir", "Key stored in"), ("name", "Directory name"),
           ("directory", "Directory"), ("kdf", "Key hardening"), ("host", "Computer"), ("os_user", "Windows user"),
           ("app_version", "ENCVault version")]


def report(r: dict, log: Optional[list[dict]] = None) -> str:
    """Readable text for the detail pane."""
    L = [f"File:     {r['path']}", f"Result:   {r['status']}"]
    L += [f"ALERT:    {a}" for a in r["alerts"]]
    if r["key_id"]:
        L.append(f"ID:       {r['key_id']}")
    t = r["tag"]
    if r["level"] == "info":
        L += ["", "This file carries a hidden tag that was made by a different ENCVault. Its details (original name, folder, computer) are",
              "sealed and can only be opened by the person who created the vault."]
    if r["history"]:
        L += ["", "History in the tag"]
        for h in r["history"]:
            i = h["info"]
            who = "this ENCVault" if h["mine"] else f"ENCVault {h['by']}"
            if not h["readable"]:
                L.append(f"  - sealed entry by {who}" + (f" ({h['where']})" if h["where"] else ""))
                continue
            s = f"  - {i.get('utc', '').replace('T', ' ')[:19]}  {EVENT_TEXT.get(i.get('event'), i.get('event', ''))}  by {who}" \
                f"  on {i.get('host', '?')} ({i.get('os_user', '?')})"
            s += f"  as {i.get('file') or i.get('vault_name', '')}" + (f"  in {i['folder']}" if i.get("folder") else "")
            if i.get("previous_vault"):
                s += f"\n      made from {i['previous_vault']}, contents {'CHANGED' if i.get('contents_changed') else 'unchanged'}"
            L.append(s + (f"  [{h['where']}]" if h["where"] else ""))
    here = [x for x in log or [] if x.get("key_id") == r["key_id"] and r["key_id"]]
    if here:
        L += ["", "Activity on this device"]
        L += [f"  - {x.get('logged_utc', '').replace('T', ' ')[:19]}  {x.get('event', '')} {x.get('action', '')} {x.get('result', '')} {x.get('reason', '')}".rstrip()
              for x in here[:30]]
    if t:
        when = t.get("encrypted_utc") or t.get("created_utc") or t.get("utc", "")
        L += ["", "Recorded when it was created", f"Created:          {when.replace('T', ' ')[:19]} UTC"] + [f"{lbl + ':':<18}{t[k]}" for k, lbl in _LABELS if t.get(k) not in (None, "")]
    return "\n".join(L)


def is_tagged_name(name: str) -> bool:
    return (re.search(r"\.(encvault|enckey|encrec)$", name, re.I) is not None and not name.startswith(".")) or name == ".vaultlock"
