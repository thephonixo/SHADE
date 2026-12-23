"""v30 onion layer: seal a request so that ONLY its intended server can read it.

Why: in v27-v29 the "two-hop" chain was plain nested JSON - relay A decrypted the Noise tunnel of the client and
therefore read the whole inner request (mailbox hash, channel hash, chunk hash) next to the client's IP. That is exactly
the join (IP <-> chat pseudonym) the chain exists to prevent. Now the inner request is sealed to the key of the server
that must act on it (relay B in two-hop, the tracker / storing relay in one-hop). A relay in the middle forwards opaque
bytes and learns only "this IP talks to that next hop".

Construction (one round trip, nothing to negotiate): client makes a fresh X25519 key, does ECDH with the server's
static key (the same key pinned in every host:port#KEY line), derives a request key and a response key with HKDF-SHA256
(salt = ephemeral pub || server pub), and seals the JSON with ChaCha20-Poly1305 (AAD = the same two keys). The
plaintext is padded to a multiple of 256 bytes so the size does not tell a watcher which op it is. The response comes
back sealed under the response key, so the middle relay cannot read mailbox blobs or chunk data either.
Forward secrecy: the CLIENT side is ephemeral; the server side is its static key (a relay that is later seized
reveals old captured onions - rotate relay keys per launch, which hive nodes do)."""
import base64, json, os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PAD = 256
MAX_ONION = 1 << 20                    # a sealed request above 1 MiB is refused (chunk ops are ~128 KB)


def _b64e(b): return base64.b64encode(b).decode()
def _b64d(s): return base64.b64decode(s, validate=True)


def _keys(shared, epub, spub):
    def k(label): return HKDF(algorithm=hashes.SHA256(), length=32, salt=epub + spub, info=b"shade-onion-v1/" + label).derive(shared)
    return k(b"req"), k(b"resp")


def _pad(raw): return raw + b" " * ((-len(raw)) % PAD)       # trailing JSON whitespace: invisible to the parser


def seal(spub_hex, obj):
    """-> (message dict to send, response key). `spub_hex` is the server's 64-hex static key."""
    sp = bytes.fromhex(spub_hex)
    eph = X25519PrivateKey.generate(); ep = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    rk, sk = _keys(eph.exchange(X25519PublicKey.from_public_bytes(sp)), ep, sp)
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(rk).encrypt(nonce, _pad(json.dumps(obj, separators=(",", ":")).encode()), ep + sp)
    return {"op": "onion", "e": _b64e(ep), "c": _b64e(nonce + ct)}, sk


def unseal(static_priv, spub_hex, msg):
    """Server side. -> (inner object, response key). Raises on any malformation or forgery."""
    ep, blob = _b64d(msg["e"]), _b64d(msg["c"])
    if len(ep) != 32 or len(blob) < 28 or len(blob) > MAX_ONION: raise ValueError("bad onion")
    sp = bytes.fromhex(spub_hex)
    rk, sk = _keys(static_priv.exchange(X25519PublicKey.from_public_bytes(ep)), ep, sp)
    return json.loads(ChaCha20Poly1305(rk).decrypt(blob[:12], blob[12:], ep + sp)), sk


def seal_response(sk, obj):
    nonce = os.urandom(12)
    return _b64e(nonce + ChaCha20Poly1305(sk).encrypt(nonce, _pad(json.dumps(obj, separators=(",", ":")).encode()), b"resp"))


def open_response(sk, s):
    blob = _b64d(s)
    return json.loads(ChaCha20Poly1305(sk).decrypt(blob[:12], blob[12:], b"resp"))
