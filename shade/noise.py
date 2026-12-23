"""Noise_XX_25519_ChaChaPoly_SHA256 (https://noiseprotocol.org), implemented on top of `cryptography`.

Used for TRANSPORT encryption between every pair of processes. Clients use a throw-away static key per
connection, so a connection carries no long-term identity at all. v28: the wire format is now verified
against the OFFICIAL Noise test vectors (noise-c's suite, see tests/noise_vectors.py + NoiseVectorTests) --
previously the implementation was only self-consistent. The handshake methods take optional payloads and
the constructor an optional prologue (both default to what SHADE always sent: empty), so the existing wire
stays byte-for-byte identical."""
import hashlib, hmac, struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

NAME = b"Noise_XX_25519_ChaChaPoly_SHA256"      # exactly 32 bytes => used directly as initial h / ck

class NoiseError(Exception): pass

def pub_of(k) -> bytes: return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def _dh(k, pub):
    try: return k.exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError as e: raise NoiseError("bad public key") from e

def _hmac(k, d): return hmac.new(k, d, hashlib.sha256).digest()
def _hkdf2(ck, ikm):
    t = _hmac(ck, ikm); o1 = _hmac(t, b"\x01"); return o1, _hmac(t, o1 + b"\x02")
def _nonce(n): return b"\x00" * 4 + struct.pack("<Q", n)


class CipherState:
    def __init__(s, k): s.n, s.c = 0, ChaCha20Poly1305(k)
    def encrypt(s, pt, ad=b""):
        ct = s.c.encrypt(_nonce(s.n), pt, ad); s.n += 1; return ct
    def decrypt(s, ct, ad=b""):
        try: pt = s.c.decrypt(_nonce(s.n), ct, ad)
        except InvalidTag: raise NoiseError("authentication failed")
        s.n += 1; return pt


class _Sym:
    def __init__(s): s.h = s.ck = NAME; s.k = None; s.n = 0
    def mix_hash(s, d): s.h = hashlib.sha256(s.h + d).digest()
    def mix_key(s, ikm): s.ck, s.k = _hkdf2(s.ck, ikm); s.n = 0
    def enc(s, pt):
        if s.k is None: s.mix_hash(pt); return pt
        ct = ChaCha20Poly1305(s.k).encrypt(_nonce(s.n), pt, s.h); s.n += 1; s.mix_hash(ct); return ct
    def dec(s, ct):
        if s.k is None: s.mix_hash(ct); return ct
        try: pt = ChaCha20Poly1305(s.k).decrypt(_nonce(s.n), ct, s.h)
        except InvalidTag: raise NoiseError("handshake authentication failed")
        s.n += 1; s.mix_hash(ct); return pt


class XX:
    """  -> e, payload      <- e, ee, s, es, payload      -> s, se, payload

    v28: payloads and a prologue are supported so the official Noise test vectors pass byte-for-byte.
    SHADE itself always sends empty payloads and an empty prologue - defaults keep the old wire."""
    def __init__(s, initiator: bool, static: X25519PrivateKey, prologue: bytes = b""):
        s.init, s.s, s.sp = initiator, static, pub_of(static)
        s.e = s.re = s.rs = None; s.sym = _Sym()
        if prologue: s.sym.mix_hash(prologue)

    @property
    def hash(s) -> bytes:
        """The Noise handshake hash after msg3 (Split's input)."""
        return s.sym.h

    def write1(s, payload: bytes = b"", ephemeral: X25519PrivateKey = None):
        s.e = ephemeral or X25519PrivateKey.generate(); ep = pub_of(s.e); s.sym.mix_hash(ep); return ep + s.sym.enc(payload)
    def read1(s, m):
        if len(m) < 32: raise NoiseError("bad msg1")
        s.re = m[:32]; s.sym.mix_hash(s.re); return s.sym.dec(m[32:])
    def write2(s, payload: bytes = b"", ephemeral: X25519PrivateKey = None):
        s.e = ephemeral or X25519PrivateKey.generate(); ep = pub_of(s.e); s.sym.mix_hash(ep)
        s.sym.mix_key(_dh(s.e, s.re)); out = ep + s.sym.enc(s.sp)
        s.sym.mix_key(_dh(s.s, s.re)); return out + s.sym.enc(payload)
    def read2(s, m):
        if len(m) < 96: raise NoiseError("bad msg2")
        s.re = m[:32]; s.sym.mix_hash(s.re); s.sym.mix_key(_dh(s.e, s.re))
        s.rs = s.sym.dec(m[32:80]); s.sym.mix_key(_dh(s.e, s.rs)); return s.sym.dec(m[80:])
    def write3(s, payload: bytes = b""):
        out = s.sym.enc(s.sp); s.sym.mix_key(_dh(s.s, s.re)); return out + s.sym.enc(payload)
    def read3(s, m):
        if len(m) < 64: raise NoiseError("bad msg3")
        s.rs = s.sym.dec(m[:48]); s.sym.mix_key(_dh(s.e, s.rs)); return s.sym.dec(m[48:])
    def split(s):
        a, b = (CipherState(k) for k in _hkdf2(s.sym.ck, b""))
        return (a, b) if s.init else (b, a)          # (send, recv)
