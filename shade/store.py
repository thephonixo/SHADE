"""Encrypted on-disk state (identity keys, ratchets, contacts, groups, history).
scrypt(password) -> ChaCha20-Poly1305; atomic replace; file mode 0600. Weak password => offline guessable.

v26: `ram_only=True` makes the Store never touch the disk - the existing file (if any) is loaded
once for unlock, but `save()` becomes a no-op and `exists()` always reports the on-disk truth.
This is the 'burn-after-use' mode for journalists: nothing about the new session survives a
power loss, a confiscation or a Ctrl+C.

v28: DURESS PASSWORD (two slots in one file). The operator can bind a second password to a
DECOY state - a plausible, harmless chat with innocuous contacts. Under interrogation the user
gives the decoy password: the decoy chat opens, everything looks ordinary, and neither the real
state nor the fact that a decoy exists is revealed. Both slots are scrypt+AEAD ciphertext with
independent salts; from the file alone there is no way to tell which is which or that a second
slot exists at all. Without a decoy the file stays the plain v27 format (MAGIC header), so old
state files keep working unchanged.
"""
import json, os, struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .crypto import DecryptError

MAGIC = b"NXS1"
MAGIC2 = b"NXD2"          # v28: two-slot container (real slot + optional decoy slot)

# v31.3: default scrypt cost for NEW state files (log2 of N). Was 15 (32 MiB) -> 17 (128 MiB):
# 4x more memory/work per offline password guess. The cost byte travels inside every slot header,
# so files written by older builds (15) keep opening unchanged - only newly created files harden.
STATE_LOGN = 17


def _seal(password: str, logn: int, salt: bytes, obj: bytes) -> bytes:
    """One encrypted state slot: MAGIC | logn | salt(16) | nonce(12) | ct. Self-describing, so
    either slot can be opened independently of the other."""
    key = Scrypt(salt=salt, length=32, n=2 ** logn, r=8, p=1).derive(password.encode())
    nonce = os.urandom(12)
    head = MAGIC + bytes([logn]) + salt
    return head + nonce + ChaCha20Poly1305(key).encrypt(nonce, obj, head)


def _open_slot(blob: bytes, password: str) -> dict:
    if blob[:4] != MAGIC: raise DecryptError("not a SHADE state file")
    logn, salt, nonce = blob[4], blob[5:21], blob[21:33]
    key = Scrypt(salt=salt, length=32, n=2 ** logn, r=8, p=1).derive(password.encode())
    try: return json.loads(ChaCha20Poly1305(key).decrypt(nonce, blob[33:], blob[:21]))
    except InvalidTag: raise DecryptError("wrong password or corrupted state")


class Store:
    def __init__(self, path, password, logn=STATE_LOGN, ram_only=False):
        self.path = path; self.ram_only = ram_only
        self.duress_blob = b""            # the encrypted decoy slot, carried verbatim on every save
        self.real_blob = None             # the encrypted real slot (bytes) - rewritten on save
        self.active = "real"              # which slot the LAST load() opened ("real" / "decoy")
        self._pw = password               # the password this Store was opened with (real or decoy)
        self._keys = {}                   # salt -> derived key cache (scrypt is expensive: once per slot)
        if os.path.exists(path):
            with open(path, "rb") as f: data = f.read()
            if data[:4] == MAGIC2:                                  # v28 container: len + real + decoy
                n = struct.unpack(">H", data[4:6])[0]
                self.real_blob, self.duress_blob = data[6:6 + n], data[6 + n:]
            elif data[:4] == MAGIC:                                 # v27 single-slot file, kept as-is
                self.real_blob, self.duress_blob = data, b""
            else: raise DecryptError("not a SHADE state file")
            self.logn, self.salt = self.real_blob[4], self.real_blob[5:21]
        else:
            self.logn, self.salt = logn, os.urandom(16)
        self.key = self._derive(self.salt)                          # the active slot's key, derived once

    def _derive(self, salt) -> bytes:
        k = self._keys.get(salt)
        if k is None:
            k = Scrypt(salt=salt, length=32, n=2 ** self.logn, r=8, p=1).derive(self._pw.encode())
            self._keys[salt] = k
        return k

    def exists(self): return os.path.exists(self.path)

    def has_duress(self): return bool(self.duress_blob)

    def load(self) -> dict:
        """Open whichever slot the password belongs to. A duress unlock returns the DECOY state,
        and every later save in that session re-writes the decoy slot only - from inside, the
        decoy is a complete ordinary chat that behaves exactly like the real thing."""
        if not os.path.exists(self.path): raise DecryptError("no state file")
        try:
            d = _open_slot(self.real_blob, self._pw)
            self.active = "real"; return d
        except DecryptError:
            pass
        if self.duress_blob:
            d = _open_slot(self.duress_blob, self._pw)
            self.active = "decoy"; return d
        raise DecryptError("wrong password or corrupted state")

    def _write_container(self):
        head = MAGIC2 + struct.pack(">H", len(self.real_blob)) + self.real_blob + self.duress_blob
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(head); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def save(self, obj: dict):
        if self.ram_only: return                                   # v26: nothing is written to disk
        plain = json.dumps(obj).encode()
        if self.active == "decoy":
            # a duress session re-writes ONLY the decoy slot: it holds the decoy password, never
            # the real one, and must not disturb (nor even read) the real slot's ciphertext
            self.duress_blob = _seal(self._pw, self.logn, os.urandom(16), plain)
        else:
            self.real_blob = _seal(self._pw, self.logn, self.salt, plain)
        self._write_container()

    # -- v28: duress slot management (called from a REAL session, after unlock)
    def set_duress(self, decoy_password: str, decoy_state: dict):
        """Bind a decoy state to a second password. The decoy gets its own salt and the same
        scrypt cost; the file becomes the two-slot container."""
        if not decoy_password: raise DecryptError("empty decoy password")
        if decoy_password == self._pw: raise DecryptError("the decoy password must differ from the real one")
        self.duress_blob = _seal(decoy_password, self.logn, os.urandom(16), json.dumps(decoy_state).encode())
        self.save_dummy()                                          # rewrite the container now

    def remove_duress(self):
        """Drop the decoy slot (back to a plain single-state file)."""
        self.duress_blob = b""
        self.save_dummy()

    def save_dummy(self):
        """Rewrite the container file from the current slots (no state dict needed)."""
        if self.ram_only or self.real_blob is None: return
        self._write_container()
