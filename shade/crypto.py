"""S.H.A.D.E crypto core: identities, X3DH-style handshake, Double Ratchet.

Only standard primitives from `cryptography` are used (X25519, Ed25519,
HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305, scrypt). The *composition*
follows Signal's published X3DH / Double Ratchet specs but has NOT been
independently audited.
"""
import base64, hashlib, hmac, json, os, re, struct, time
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


class CryptoError(Exception): pass
class DecryptError(CryptoError): pass
class ReplayError(CryptoError): pass
class BadBundle(CryptoError): pass
class NoSession(CryptoError): pass


# v31.3: scrypt cost for ENCRYPTED IDENTITY BACKUPS (log2 of N). 15 (32 MiB) was cheap to brute
# force offline on a modern GPU rig; 17 (128 MiB) makes each guess 4x more expensive. The value is
# written into the NXB2 backup header, so old backups (NXB1, fixed 15) still import.
BACKUP_LOGN = 17


def b64e(b: bytes) -> str: return base64.b64encode(b).decode()
def b64d(s: str) -> bytes:
    if not isinstance(s, str): raise CryptoError("bad field")
    return base64.b64decode(s, validate=True)

def _hkdf(salt, ikm, info, n):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)

def _pub(priv) -> bytes: return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
def _raw(priv) -> bytes: return priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
def _dh(priv, pub: bytes) -> bytes: return priv.exchange(X25519PublicKey.from_public_bytes(pub))

def user_id_from_ed(ed_pub: bytes) -> str:
    return hashlib.sha256(ed_pub).digest()[:20].hex()

def fingerprint(ed_pub: bytes) -> str:
    h = hashlib.sha256(b"nexus-fp" + ed_pub).hexdigest()[:40].upper()
    return " ".join(h[i:i + 5] for i in range(0, 40, 5))


# ---------------------------------------------------------------- identity
class Identity:
    def __init__(self, ed=None, dh=None, spk=None):
        self.ed = ed or Ed25519PrivateKey.generate()
        self.dh = dh or X25519PrivateKey.generate()
        self.spk = spk or X25519PrivateKey.generate()

    @property
    def ed_pub(self): return _pub(self.ed)
    @property
    def id(self): return user_id_from_ed(self.ed_pub)
    @property
    def fingerprint(self): return fingerprint(self.ed_pub)

    def sign(self, msg: bytes) -> bytes: return self.ed.sign(msg)

    def to_dict(self) -> dict:
        return {"ed": b64e(_raw(self.ed)), "dh": b64e(_raw(self.dh)), "spk": b64e(_raw(self.spk))}

    @classmethod
    def from_dict(cls, d):
        return cls(Ed25519PrivateKey.from_private_bytes(b64d(d["ed"])),
                   X25519PrivateKey.from_private_bytes(b64d(d["dh"])),
                   X25519PrivateKey.from_private_bytes(b64d(d["spk"])))

    def bundle(self) -> dict:
        ik_dh, spk = _pub(self.dh), _pub(self.spk)
        sig = self.ed.sign(b"nexus-bundle" + ik_dh + spk)
        return {"ik_ed": b64e(self.ed_pub), "ik_dh": b64e(ik_dh), "spk": b64e(spk), "sig": b64e(sig)}

    # encrypted backup (scrypt + ChaCha20-Poly1305). Weak password => offline guessable.
    # v31.3: NXB2 raises the scrypt cost from n=2^15 to n=2^17 (4x more memory / work per offline
    # guess). The cost now travels IN the file (self-describing, so a future bump breaks nothing),
    # and old NXB1 backups (fixed n=2^15) still import unchanged.
    def export_encrypted(self, password: str) -> bytes:
        salt, nonce = os.urandom(16), os.urandom(12)
        head = b"NXB2" + bytes([BACKUP_LOGN]) + salt
        key = Scrypt(salt=salt, length=32, n=2 ** BACKUP_LOGN, r=8, p=1).derive(password.encode())
        blob = _raw(self.ed) + _raw(self.dh) + _raw(self.spk)
        return head + nonce + ChaCha20Poly1305(key).encrypt(nonce, blob, head)

    @classmethod
    def import_encrypted(cls, data: bytes, password: str):
        if data[:4] == b"NXB1":                                    # pre-v31.3 backup: fixed cost
            logn, salt, nonce, ct, ad = 15, data[4:20], data[20:32], data[32:], b"NXB1"
        elif data[:4] == b"NXB2":                                  # v31.3+: self-describing cost
            logn, salt, nonce, ct, ad = data[4], data[5:21], data[21:33], data[33:], data[:21]
        else: raise CryptoError("bad backup")
        key = Scrypt(salt=salt, length=32, n=2 ** logn, r=8, p=1).derive(password.encode())
        try: blob = ChaCha20Poly1305(key).decrypt(nonce, ct, ad)
        except InvalidTag: raise DecryptError("wrong password or corrupted backup")
        return cls(Ed25519PrivateKey.from_private_bytes(blob[:32]),
                   X25519PrivateKey.from_private_bytes(blob[32:64]),
                   X25519PrivateKey.from_private_bytes(blob[64:96]))


def verify_bundle(bundle: dict) -> str:
    """Check bundle signature; return the user id (hash of the Ed25519 key)."""
    try:
        ed, ik_dh, spk, sig = (b64d(bundle[k]) for k in ("ik_ed", "ik_dh", "spk", "sig"))
        if len(ed) != 32 or len(ik_dh) != 32 or len(spk) != 32: raise BadBundle("length")
        Ed25519PublicKey.from_public_bytes(ed).verify(sig, b"nexus-bundle" + ik_dh + spk)
    except (InvalidSignature, KeyError, ValueError, TypeError) as e:
        raise BadBundle("invalid bundle") from e
    return user_id_from_ed(ed)


# ---------------------------------------------------------- double ratchet
def _kdf_rk(rk, dh_out):
    o = _hkdf(rk, dh_out, b"nexus-rk", 64); return o[:32], o[32:]

def _kdf_ck(ck):
    return (hmac.new(ck, b"\x02", hashlib.sha256).digest(),
            hmac.new(ck, b"\x01", hashlib.sha256).digest())

def _keynonce(mk):
    m = _hkdf(None, mk, b"nexus-msg-key", 44); return m[:32], m[32:]

def _seal(mk, pt, ad):
    k, n = _keynonce(mk); return ChaCha20Poly1305(k).encrypt(n, pt, ad)

def _open(mk, ct, ad):
    k, n = _keynonce(mk)
    try: return ChaCha20Poly1305(k).decrypt(n, ct, ad)
    except InvalidTag: raise DecryptError("authentication failed")


class Ratchet:
    MAX_SKIP = 1000

    def __init__(s):
        s.dhs = s.dhr = s.rk = s.cks = s.ckr = None
        s.ns = s.nr = s.pn = 0
        s.skipped = {}

    def to_dict(s):
        f = lambda b: b64e(b) if b is not None else None
        return {"dhs": f(_raw(s.dhs)) if s.dhs is not None else None, "dhr": f(s.dhr), "rk": f(s.rk),
                "cks": f(s.cks), "ckr": f(s.ckr), "ns": s.ns, "nr": s.nr, "pn": s.pn,
                "sk": [[b64e(dh), n, b64e(mk)] for (dh, n), mk in s.skipped.items()]}

    @classmethod
    def from_dict(cls, d):
        r = cls(); g = lambda k: b64d(d[k]) if d.get(k) else None
        r.dhs = X25519PrivateKey.from_private_bytes(b64d(d["dhs"])) if d.get("dhs") else None
        r.dhr, r.rk, r.cks, r.ckr = g("dhr"), g("rk"), g("cks"), g("ckr")
        r.ns, r.nr, r.pn = int(d["ns"]), int(d["nr"]), int(d["pn"])
        r.skipped = {(b64d(a), int(n)): b64d(m) for a, n, m in d["sk"]}
        return r

    def clone(s):
        c = Ratchet(); c.__dict__.update(s.__dict__); c.skipped = dict(s.skipped); return c

    @classmethod
    def init_sender(cls, sk, remote_spk: bytes):
        r = cls(); r.dhs = X25519PrivateKey.generate(); r.dhr = remote_spk
        r.rk, r.cks = _kdf_rk(sk, _dh(r.dhs, remote_spk)); return r

    @classmethod
    def init_receiver(cls, sk, spk_priv):
        r = cls(); r.dhs = spk_priv; r.rk = sk; return r

    def encrypt(s, pt, ad):
        if s.cks is None: raise NoSession("cannot send before first receive")
        s.cks, mk = _kdf_ck(s.cks)
        hdr = _pub(s.dhs) + struct.pack(">II", s.pn, s.ns); s.ns += 1
        return hdr, _seal(mk, pt, ad + hdr)

    def decrypt(s, hdr, ct, ad):
        if len(hdr) != 40: raise DecryptError("bad header")
        c = s.clone(); pt = c._dec(hdr, ct, ad)      # commit only on success
        s.__dict__.update(c.__dict__); return pt

    def _dec(c, hdr, ct, ad):
        dh = hdr[:32]; pn, n = struct.unpack(">II", hdr[32:])
        if (dh, n) in c.skipped:
            return _open(c.skipped.pop((dh, n)), ct, ad + hdr)
        if dh != c.dhr:
            c._skip(pn)
            c.pn, c.ns, c.nr, c.dhr = c.ns, 0, 0, dh
            c.rk, c.ckr = _kdf_rk(c.rk, _dh(c.dhs, dh))
            c.dhs = X25519PrivateKey.generate()
            c.rk, c.cks = _kdf_rk(c.rk, _dh(c.dhs, dh))
        elif n < c.nr:
            raise ReplayError("message already processed")
        c._skip(n)
        c.ckr, mk = _kdf_ck(c.ckr); c.nr += 1
        return _open(mk, ct, ad + hdr)

    def _skip(c, until):
        if c.ckr is None: return
        if until - c.nr > c.MAX_SKIP: raise DecryptError("too many skipped messages")
        while c.nr < until:
            c.ckr, mk = _kdf_ck(c.ckr); c.skipped[(c.dhr, c.nr)] = mk; c.nr += 1
        while len(c.skipped) > 2000: c.skipped.pop(next(iter(c.skipped)))   # bounded memory


# ---------------------------------------------------------- padding / channel
def pad(b: bytes, block=256) -> bytes:
    return b + b"\x80" + b"\x00" * ((-(len(b) + 1)) % block)

def unpad(b: bytes) -> bytes:
    s = b.rstrip(b"\x00")
    if not s or s[-1] != 0x80: raise DecryptError("bad padding")
    return s[:-1]


class Session:
    def __init__(s, ratchet, remote_ed, remote_dh, pending_init=None):
        s.ratchet, s.remote_ed, s.remote_dh, s.pending_init = ratchet, remote_ed, remote_dh, pending_init

    def to_dict(s):
        return {"r": s.ratchet.to_dict(), "ed": b64e(s.remote_ed), "dh": b64e(s.remote_dh), "pi": s.pending_init}

    @classmethod
    def from_dict(cls, d): return cls(Ratchet.from_dict(d["r"]), b64d(d["ed"]), b64d(d["dh"]), d.get("pi"))


# ---------------------------------------------------------- profiles (self-signed, travels inside E2EE)
MAX_AVATAR_B64 = 90_000                                   # ~65 KB jpeg/png after base64

def profile_body(p: dict) -> bytes:
    return b"nexus-profile" + json.dumps({"n": p["n"], "s": p["s"], "a": p["a"], "ts": p["ts"]},
                                         sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def make_profile(ident: Identity, name: str, bio: str = "", avatar: str = "") -> dict:
    """Self-signed profile (name / bio / avatar). Recipients verify the signature with the sender's
    identity key, so nobody can forge or alter somebody else's profile."""
    p = {"n": str(name or "").strip()[:40], "s": str(bio or "").strip()[:200],
         "a": str(avatar or ""), "ts": int(time.time())}
    p["sig"] = b64e(ident.sign(profile_body(p)))
    return p

def verify_profile(ed_pub_b64: str, p) -> dict | None:
    """Check a received profile against the sender's identity key. Returns a cleaned dict or None."""
    try:
        if not isinstance(p, dict) or not isinstance(p.get("ts"), int) or p["ts"] > int(time.time()) + 60:
            return None
        n, s, a = p.get("n"), p.get("s"), p.get("a")
        if not all(isinstance(x, str) for x in (n, s, a)) or len(n) > 40 or len(s) > 200 or len(a) > MAX_AVATAR_B64:
            return None
        body = {"n": n, "s": s, "a": a, "ts": p["ts"]}
        Ed25519PublicKey.from_public_bytes(b64d(ed_pub_b64)).verify(b64d(p["sig"]), profile_body(body))
        return body
    except (InvalidSignature, KeyError, ValueError, TypeError, CryptoError):
        return None


# ---------------------------------------------------------- channel codes (shade1c:)
HANDLE_RE = re.compile(r"^[a-z0-9_]{3,32}$")

def channel_body(meta: dict, key_b64: str = None) -> bytes:
    """Canonical bytes signed by the channel's Ed25519 key. Meta (on servers) signs with its own k
    field ("" for private channels); the shareable code signs over the body *including* the
    encryption key, so a code is fully authenticated. The avatar (a) is covered only when present,
    which keeps every pre-avatar meta/code byte-identical to the old format."""
    k = meta.get("k", "") if key_b64 is None else key_b64
    body = {"h": meta["h"], "n": meta["n"], "d": meta["d"], "p": meta["p"], "k": k, "ts": meta["ts"]}
    if meta.get("a"): body["a"] = meta["a"]
    return b"nexus-channel" + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

MAX_CHAN_AVATAR_B64 = 34_000                                # ~24 KB jpeg after base64 (meta stays light)

def make_channel_meta(handle: str, name: str, desc: str, sign_priv, enc_key: bytes = None, avatar: str = "") -> dict:
    """Public channel description stored on servers. Signed by the channel key. enc_key (optional)
    publishes the read key inside the meta: that makes the channel PUBLIC - anyone with just the id
    can find and read it, while posting still needs the signing key. avatar is a small data: URL."""
    m = {"h": str(handle).strip().lower(), "n": str(name or "").strip()[:60],
         "d": str(desc or "").strip()[:280], "p": b64e(sign_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
         "ts": int(time.time())}
    if enc_key: m["k"] = b64e(enc_key)
    if avatar: m["a"] = str(avatar)[:MAX_CHAN_AVATAR_B64]
    m["sig"] = b64e(sign_priv.sign(channel_body(m)))
    return m

def verify_channel_meta(m) -> dict | None:
    """Verify a meta blob fetched from a server. Returns cleaned dict or None (forged / malformed)."""
    try:
        if not isinstance(m, dict) or not HANDLE_RE.match(m.get("h", "")): return None
        n, d = m.get("n"), m.get("d")
        if not isinstance(n, str) or not isinstance(d, str) or not isinstance(m.get("ts"), int): return None
        if len(n) > 60 or len(d) > 280 or not 0 < m["ts"] < int(time.time()) + 60: return None
        pub = b64d(m["p"])
        if len(pub) != 32: return None
        k = m.get("k", "")
        if k and (not isinstance(k, str) or len(b64d(k)) != 32): return None
        a = m.get("a", "")
        if a and (not isinstance(a, str) or not a.startswith("data:image/") or len(a) > MAX_CHAN_AVATAR_B64): return None
        Ed25519PublicKey.from_public_bytes(pub).verify(b64d(m["sig"]), channel_body(m))
        out = {"h": m["h"], "n": n, "d": d, "p": m["p"], "ts": int(m["ts"])}
        if k: out["k"] = k
        if a: out["a"] = a
        return out
    except (InvalidSignature, KeyError, ValueError, TypeError, CryptoError):
        return None

def make_channel_code(handle: str, name: str, desc: str, sign_priv, enc_key: bytes) -> str:
    """Shareable channel code (like a contact card): the ID plus everything needed to read it.
    Anyone holding it can read posts; only the holder of the channel's private key can post."""
    meta = make_channel_meta(handle, name, desc, sign_priv)
    code = dict(meta, k=b64e(enc_key))
    code["csig"] = b64e(sign_priv.sign(channel_body(meta, code["k"])))
    return "shade1c:" + base64.urlsafe_b64encode(json.dumps(code, ensure_ascii=False).encode()).decode()

def parse_channel_code(s: str) -> dict:
    try:
        if s.startswith("shade1c:"): s = s[len("shade1c:"):]          # new prefix (this build)
        elif s.startswith("nexus1c:"): s = s[len("nexus1c:"):]        # cards made by older builds still work
        else: raise ValueError("prefix")
        code = json.loads(base64.urlsafe_b64decode(s.encode()))
        if not HANDLE_RE.match(code.get("h", "")): raise ValueError("handle")
        pub = b64d(code["p"]); key = b64d(code["k"])
        if len(pub) != 32 or len(key) != 32: raise ValueError("keys")
        Ed25519PublicKey.from_public_bytes(pub).verify(b64d(code["csig"]),
                                                       channel_body(code, code["k"]))
        return {"h": code["h"], "n": code["n"][:60], "d": code["d"][:280], "p": code["p"],
                "k": code["k"], "ts": int(code["ts"])}
    except (InvalidSignature, KeyError, ValueError, TypeError, AttributeError, CryptoError) as e:
        raise BadBundle("invalid channel code") from e


def channel_post_sig(sign_priv, chan_hash: str, seq: int, ts: int, text: str, fh: str = "", q: str = "", prev: str = "") -> str:
    """Signature binding every post to the channel, its sequence number and its text.
    fh (optional) is the sha256 of the attached file manifest: without it any subscriber could
    swap the file behind a signed post, because the manifest is not covered by the text alone.
    q (optional) is the canonical string of the reply-quote: without it a read-key holder could
    re-encrypt a signed post with a forged quote (the quote itself would not be covered).
    v31 prev (optional) is the CHAIN HASH of the author's previous post (see chan_post_chain_hash):
    every post therefore commits to its predecessor, so withheld / rewritten / forked history is
    detectable by every subscriber - the "same unknown author since day one" guarantee the
    whistleblowing channel needs. Legacy posts signed without prev keep verifying (backward
    compatibility: the chain simply starts at the first v31 post)."""
    msg = (b"nexus-chan-post|" + chan_hash.encode() + b"|" + str(int(seq)).encode() + b"|" +
           str(int(ts)).encode() + b"|" + text.encode())
    if fh: msg += b"|" + str(fh).encode()
    if q: msg += b"|" + str(q).encode()
    if prev: msg += b"|" + str(prev).encode()
    return b64e(sign_priv.sign(msg))

def channel_post_ok(sign_pub_b64: str, chan_hash: str, seq: int, ts: int, text: str, sig: str, fh: str = "", q: str = "", prev: str = "") -> bool:
    try:
        msg = (b"nexus-chan-post|" + chan_hash.encode() + b"|" + str(int(seq)).encode() + b"|" +
               str(int(ts)).encode() + b"|" + text.encode())
        if fh: msg += b"|" + str(fh).encode()
        if q: msg += b"|" + str(q).encode()
        if prev: msg += b"|" + str(prev).encode()
        Ed25519PublicKey.from_public_bytes(b64d(sign_pub_b64)).verify(b64d(sig), msg)
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError, CryptoError):
        return False


def chan_post_chain_hash(seq: int, ts: int, text: str, fh: str = "", q: str = "") -> str:
    """v31: the CHAIN HASH of one post - sha256 over exactly the fields the signature binds
    (seq, ts, text, manifest hash, quote). Readers recompute it from decrypted content, so the
    chain is verifiable without any extra data: post N carries the chain hash of post N-1 in
    its signed `p` field. A tracker cannot withhold history silently any more (the next post
    proves the predecessor existed) and an equivocating author (two different posts at one seq)
    produces two different chain hashes - subscribers see the fork."""
    m = (b"nexus-chan-chain|" + str(int(seq)).encode() + b"|" + str(int(ts)).encode() + b"|" +
         str(text).encode())
    if fh: m += b"|" + str(fh).encode()
    if q: m += b"|" + str(q).encode()
    return hashlib.sha256(m).hexdigest()


# ------------------------------------------------------------ v31: channel key rotation
# The channel's Ed25519 key IS the anonymous identity: posts are signed with it, so "the same
# author since day one" means "the same key, verifiably". But a key can be LOST (a seized device,
# a panic wipe) or the owner may simply want a fresh one. Plain rotation would break continuity -
# or worse, let whoever grabs the old key claim to be the successor. So a rotation is a SIGNED
# statement by the OLD key that names the NEW key, co-signed by the NEW key (proof of possession):
# every subscriber can verify the whole chain of custody from the key they joined with to the key
# that signs today's posts, without ever learning anything about who holds the keys.

def channel_rotation_body(chan_hash: str, old_pub_b64: str, new_pub_b64: str, ts: int) -> bytes:
    return (b"nexus-chan-rotate|" + chan_hash.encode() + b"|" + old_pub_b64.encode() + b"|" +
            new_pub_b64.encode() + b"|" + str(int(ts)).encode())

def make_channel_rotation(chan_hash: str, old_priv, new_priv, ts: int = None) -> dict:
    """A signed hand-over record: old key -> new key, both signatures. Publish with chan_put
    kind=rotate; servers store and serve it alongside the meta."""
    o = b64e(old_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    n = b64e(new_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    if o == n: raise CryptoError("the new channel key must differ from the old one")
    body = channel_rotation_body(chan_hash, o, n, int(ts or time.time()))
    return {"o": o, "n": n, "ts": int(ts or time.time()),
            "sig": b64e(old_priv.sign(body)), "nsig": b64e(new_priv.sign(body))}

def verify_channel_rotation(rec, chan_hash: str, expect_old: str = None) -> str | None:
    """Verify a rotation record fetched from a server: both signatures valid, keys well-formed,
    actually a change, ts sane. expect_old pins the chain of custody (the record must hand over
    exactly the key the holder currently trusts). Returns the NEW public key (b64) or None."""
    try:
        if not isinstance(rec, dict): return None
        o, n, ts = rec.get("o"), rec.get("n"), rec.get("ts")
        if not isinstance(o, str) or not isinstance(n, str) or o == n: return None
        if len(b64d(o)) != 32 or len(b64d(n)) != 32: return None
        if not isinstance(ts, int) or not 0 < ts < int(time.time()) + 600: return None
        if expect_old is not None and o != expect_old: return None
        body = channel_rotation_body(chan_hash, o, n, ts)
        Ed25519PublicKey.from_public_bytes(b64d(o)).verify(b64d(rec["sig"]), body)
        Ed25519PublicKey.from_public_bytes(b64d(n)).verify(b64d(rec["nsig"]), body)
        return n
    except (InvalidSignature, KeyError, ValueError, TypeError, CryptoError):
        return None


# ------------------------------------------------------------ sealed sender
def seal(to_ik_dh: bytes, data: bytes) -> bytes:
    """Anonymous public-key box: only the holder of the matching X25519 key can open it, and the
    output carries nothing that names the sender or the recipient."""
    eph = X25519PrivateKey.generate(); ep = _pub(eph)
    k = _hkdf(ep, _dh(eph, to_ik_dh), b"nexus-seal", 32)
    return ep + ChaCha20Poly1305(k).encrypt(b"\x00" * 12, data, ep)

def unseal(ik_dh_priv, blob: bytes) -> bytes:
    if len(blob) < 32 + 16: raise DecryptError("too short")
    ep, ct = blob[:32], blob[32:]
    try:
        k = _hkdf(ep, _dh(ik_dh_priv, ep), b"nexus-seal", 32)
        return ChaCha20Poly1305(k).decrypt(b"\x00" * 12, ct, ep)
    except (InvalidTag, ValueError): raise DecryptError("not for us / corrupted")


# ------------------------------------------------------------ contact cards
def _card_body(box, ads): return b"nexus-card" + json.dumps({"box": box, "ads": ads}, sort_keys=True, separators=(",", ":")).encode()

def make_card(ident: Identity, box_b64: str, ads: list) -> str:
    """Self-signed, shareable (QR / link) contact card. Contacts are exchanged out-of-band; no server
    ever stores or looks up identities."""
    card = dict(ident.bundle(), v=1, box=box_b64, ads=ads, csig=b64e(ident.sign(_card_body(box_b64, ads))))
    return "shade1:" + base64.urlsafe_b64encode(json.dumps(card).encode()).decode()

def parse_card(s: str) -> dict:
    try:
        if s.startswith("shade1:"): s = s[len("shade1:"):]            # new prefix (this build)
        elif s.startswith("nexus1:"): s = s[len("nexus1:"):]          # cards made by older builds still work
        else: raise ValueError("prefix")
        card = json.loads(base64.urlsafe_b64decode(s.encode()))
        bundle = {k: card[k] for k in ("ik_ed", "ik_dh", "spk", "sig")}
        uid = verify_bundle(bundle)
        Ed25519PublicKey.from_public_bytes(b64d(bundle["ik_ed"])).verify(b64d(card["csig"]), _card_body(card["box"], card["ads"]))
        if len(b64d(card["box"])) != 32 or not isinstance(card["ads"], list): raise ValueError("box")
    except (InvalidSignature, KeyError, ValueError, TypeError, AttributeError, CryptoError) as e:
        raise BadBundle("invalid contact card") from e
    return {"id": uid, "bundle": bundle, "box": card["box"], "ads": card["ads"]}


# ---------------------------------------------------------- padding / channel
def pad(b: bytes, block=256) -> bytes:
    return b + b"\x80" + b"\x00" * ((-(len(b) + 1)) % block)

def unpad(b: bytes) -> bytes:
    s = b.rstrip(b"\x00")
    if not s or s[-1] != 0x80: raise DecryptError("bad padding")
    return s[:-1]

SEAL_BLOCK = 512


class Channel:
    """Per-user E2EE state: sessions with every contact. Wire format is a *sealed* blob: the sender id,
    the X3DH init and the ratchet header are all inside it, so a relay learns nothing but its size
    (rounded up to 512 bytes)."""
    def __init__(self, ident: Identity):
        self.ident = ident; self.sessions = {}; self.seen_eks = set()

    def to_dict(self):
        return {"s": {k: v.to_dict() for k, v in self.sessions.items()}, "eks": [b64e(e) for e in self.seen_eks]}

    @classmethod
    def from_dict(cls, ident, d):
        c = cls(ident); c.sessions = {k: Session.from_dict(v) for k, v in d["s"].items()}
        c.seen_eks = {b64d(e) for e in d["eks"]}; return c

    def _x3dh_sk(self, dh1, dh2, dh3):
        return _hkdf(b"\xff" * 32, dh1 + dh2 + dh3, b"nexus-x3dh", 32)

    def encrypt(self, to_id: str, plaintext: bytes, bundle: dict = None, sealed: bool = True) -> bytes:
        s = self.sessions.get(to_id)
        if s is None:
            if bundle is None: raise NoSession("need recipient bundle")
            if verify_bundle(bundle) != to_id: raise BadBundle("bundle does not match requested id")
            ik_dh, spk = b64d(bundle["ik_dh"]), b64d(bundle["spk"])
            ek = X25519PrivateKey.generate()
            sk = self._x3dh_sk(_dh(self.ident.dh, spk), _dh(ek, ik_dh), _dh(ek, spk))
            ek_pub, my_dh = _pub(ek), _pub(self.ident.dh)
            init = {"ik_ed": b64e(self.ident.ed_pub), "ik_dh": b64e(my_dh), "ek": b64e(ek_pub),
                    "sig": b64e(self.ident.sign(b"nexus-init" + my_dh + ek_pub))}
            s = Session(Ratchet.init_sender(sk, spk), b64d(bundle["ik_ed"]), ik_dh, init)
            self.sessions[to_id] = s
        ad = self.ident.ed_pub + s.remote_ed
        hdr, ct = s.ratchet.encrypt(pad(plaintext), ad)
        msg = {"v": 2, "from": self.ident.id, "h": b64e(hdr), "c": b64e(ct)}
        if s.pending_init: msg["init"] = s.pending_init
        raw = json.dumps(msg).encode()
        return seal(s.remote_dh, pad(raw, SEAL_BLOCK)) if sealed else raw

    def decrypt(self, wire: bytes, sealed: bool = True):
        if sealed: wire = unpad(unseal(self.ident.dh, wire))
        try:
            msg = json.loads(wire)
            sender, hdr, ct = msg["from"], b64d(msg["h"]), b64d(msg["c"])
            if msg.get("v") != 2 or not isinstance(sender, str): raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise DecryptError("malformed message") from e
        init = msg.get("init")
        if init is not None:
            try:
                ed, ik_dh, ek, sig = (b64d(init[k]) for k in ("ik_ed", "ik_dh", "ek", "sig"))
                Ed25519PublicKey.from_public_bytes(ed).verify(sig, b"nexus-init" + ik_dh + ek)
            except (InvalidSignature, KeyError, ValueError, TypeError) as e:
                raise DecryptError("bad init") from e
            if user_id_from_ed(ed) != sender: raise DecryptError("sender id mismatch")
            if ek not in self.seen_eks:
                sk = self._x3dh_sk(_dh(self.ident.spk, ik_dh), _dh(self.ident.dh, ek), _dh(self.ident.spk, ek))
                r = Ratchet.init_receiver(sk, self.ident.spk)
                pt = r.decrypt(hdr, ct, ed + self.ident.ed_pub)   # raises if forged
                self.seen_eks.add(ek)
                self.sessions[sender] = Session(r, ed, ik_dh)
                return sender, unpad(pt)
        s = self.sessions.get(sender)
        if s is None: raise NoSession("unknown sender")
        pt = s.ratchet.decrypt(hdr, ct, s.remote_ed + self.ident.ed_pub)
        s.pending_init = None          # peer answered => they have our init
        return sender, unpad(pt)
