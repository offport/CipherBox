#!/usr/bin/env python3
"""Cipher Box reference decryptor.

A second, independent way to open .cbox files, so you never depend on the
web page alone. The format is described in FORMAT.md.

    pip install "cryptography>=44"
    python decrypt.py secret.pdf.cbox            # asks for the password
    python decrypt.py backup.cbox restored/      # choose the output folder
"""
import getpass
import hmac
import os
import re
import shutil
import struct
import sys
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"CIPHRBOX"
HEADER_LEN, MAC_LEN, TAG_LEN = 55, 32, 16
RESERVED = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$", re.I)


class CipherBoxError(Exception):
    pass


def derive_master(password, kdf_id, p1, p2, p3, salt):
    pw = unicodedata.normalize("NFC", password).encode("utf-8")
    if kdf_id == 2:
        if not (8 <= p1 <= 1048576 and 1 <= p2 <= 16 and 1 <= p3 <= 8):
            raise CipherBoxError("The file asks for unreasonable key settings.")
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        return Argon2id(salt=salt, length=32, iterations=p2, lanes=p3, memory_cost=p1).derive(pw)
    if kdf_id == 1:
        if not 1000 <= p1 <= 10_000_000:
            raise CipherBoxError("The file asks for unreasonable key settings.")
        return PBKDF2HMAC(hashes.SHA256(), 32, salt, p1).derive(pw)
    raise CipherBoxError("Unknown key method in the file header.")


def sub_key(master, file_nonce, info):
    return HKDF(hashes.SHA256(), 32, file_nonce, info).derive(master)


def safe_segment(seg):
    """One stored path segment as a name that is never a separator, "." or ".."."""
    if seg in ("", ".", ".."):
        raise CipherBoxError("Unsafe path inside the file.")
    seg = re.sub(r'[\\\x00-\x1f<>:"|?*]', "_", seg).rstrip(" .") or "_"
    return "_" + seg if RESERVED.match(seg) else seg


class Namer:
    """Hand out output paths so two stored entries never share one, ignoring letter case."""

    def __init__(self):
        self.root = {"kids": {}, "used": set()}
        self.renamed = 0

    def place(self, path, is_dir=False):
        segs, out, at = path.split("/"), [], self.root
        for i, seg in enumerate(segs):
            folder = is_dir or i < len(segs) - 1
            kid = at["kids"].get((folder, seg)) if folder else None  # a file always gets its own name
            if kid is None:
                want = safe_segment(seg)
                dot = want.rfind(".")
                stem, ext = (want[:dot], want[dot:]) if not folder and dot > 0 else (want, "")
                name, n = want, 2
                while unicodedata.normalize("NFC", name).lower() in at["used"]:
                    name, n = f"{stem} ({n}){ext}", n + 1
                self.renamed += name != seg
                at["used"].add(unicodedata.normalize("NFC", name).lower())
                kid = at["kids"][(folder, seg)] = {"kids": {}, "used": set(), "name": name}
            out.append(kid["name"])
            at = kid
        return out


def plain_chunks(f, size, key, chunk):
    """Yield decrypted chunks; raise if the file is damaged or cut short."""
    aes = AESGCM(key)
    pos, counter, ct_chunk = HEADER_LEN + MAC_LEN, 0, chunk + TAG_LEN
    while True:
        remaining = size - pos
        if remaining < TAG_LEN:
            raise CipherBoxError("The file is cut short or damaged.")
        final = remaining <= ct_chunk
        ct = f.read(min(remaining, ct_chunk))
        pos += len(ct)
        nonce = counter.to_bytes(11, "big") + (b"\x01" if final else b"\x00")
        try:
            yield aes.decrypt(nonce, ct, None)
        except InvalidTag:
            raise CipherBoxError("The file is damaged or was changed after it was encrypted.") from None
        counter += 1
        if final:
            return


class Reader:
    def __init__(self, chunks):
        self.chunks, self.cur, self.off = chunks, b"", 0

    def _fill(self):
        try:
            self.cur, self.off = next(self.chunks), 0
        except StopIteration:
            raise CipherBoxError("The file ends unexpectedly.") from None

    def take(self, n):
        out = bytearray()
        while len(out) < n:
            if self.off == len(self.cur):
                self._fill()
            k = min(n - len(out), len(self.cur) - self.off)
            out += self.cur[self.off:self.off + k]
            self.off += k
        return bytes(out)

    def pipe(self, n, write):
        while n > 0:
            if self.off == len(self.cur):
                self._fill()
            k = min(n, len(self.cur) - self.off)
            write(self.cur[self.off:self.off + k])
            self.off += k
            n -= k

    def at_end(self):
        return self.off == len(self.cur) and next(self.chunks, None) is None


def decrypt(src, password, out_dir):
    size = os.path.getsize(src)
    with open(src, "rb") as f:
        head = f.read(HEADER_LEN + MAC_LEN)
        if len(head) < HEADER_LEN + MAC_LEN or head[:8] != MAGIC:
            raise CipherBoxError("This is not a Cipher Box file.")
        if head[8] != 1:
            raise CipherBoxError("This file was made by a newer Cipher Box.")
        kdf_id = head[9]
        p1, p2, p3 = struct.unpack(">III", head[10:22])
        salt, chunk_log2, file_nonce = head[22:38], head[38], head[39:55]
        if not 16 <= chunk_log2 <= 24:
            raise CipherBoxError("The file header is damaged.")
        master = derive_master(password, kdf_id, p1, p2, p3, salt)
        mac = HMAC(sub_key(master, file_nonce, b"CipherBox v1 header"), hashes.SHA256())
        mac.update(head[:HEADER_LEN])
        if not hmac.compare_digest(mac.finalize(), head[HEADER_LEN:]):
            raise CipherBoxError("Wrong password, or the file is damaged.")
        key = sub_key(master, file_nonce, b"CipherBox v1 payload")

        os.makedirs(out_dir)  # fails if it exists: never overwrite anything
        try:
            return extract(Reader(plain_chunks(f, size, key, 1 << chunk_log2)), out_dir)
        except BaseException:  # including Ctrl+C: never leave half-checked files behind
            shutil.rmtree(out_dir, ignore_errors=True)  # only ever the folder created just above
            raise


def extract(r, out_dir):
    names, files = Namer(), 0
    while True:
        rec = r.take(1)[0]
        if rec == 0:
            break
        if rec not in (1, 2):
            raise CipherBoxError("The file contents are damaged.")
        path = r.take(struct.unpack(">H", r.take(2))[0]).decode("utf-8")
        fsize, mtime = struct.unpack(">Qq", r.take(16))
        target = os.path.join(out_dir, *names.place(path, rec == 2))
        if rec == 2:
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "xb") as w:
            r.pipe(fsize, w.write)
        if mtime > 0:
            os.utime(target, (mtime / 1000, mtime / 1000))
        files += 1
    if not r.at_end():
        raise CipherBoxError("The file has extra data after its end.")
    if names.renamed:
        print(f"{names.renamed} name(s) were changed so that no file replaces another.")
    return files


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    src = sys.argv[1]
    base = os.path.basename(src)
    default = (base[:-5] if base.lower().endswith(".cbox") else base) + " (decrypted)"
    out_dir = sys.argv[2] if len(sys.argv) == 3 else os.path.join(os.path.dirname(src), default)
    if os.path.exists(out_dir):
        sys.exit(f"'{out_dir}' already exists. Choose another output folder.")
    password = os.environ.get("CIPHERBOX_PASSWORD") or getpass.getpass("Password: ")
    try:
        n = decrypt(src, password, out_dir)
    except (CipherBoxError, UnicodeDecodeError, OSError) as e:
        sys.exit(f"Could not decrypt: {e}")
    print(f"Decrypted {n} file(s) into '{out_dir}'")


if __name__ == "__main__":
    main()
