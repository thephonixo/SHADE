"""Framing + transport. Every connection = SOCKS5 (optional) -> (obfs wrap, optional) ->
Noise XX handshake -> encrypted records. Application frames are JSON; the server never learns
anything about the caller except its IP (hide that with a SOCKS5/Tor proxy).

v26: `OBFS` is a process-wide switch (set by Node.__init__). When on, every connect / accept
wraps the TCP stream in a thin obfuscation envelope so the Noise handshake does not appear on
the wire as a recognizable fingerprint. The envelope is:
  1. Each side sends 16 random bytes + 32 bytes of an ephemeral X25519 public key. (The 16 random
     bytes are pure noise - they exist only to make the first frame look like random bytes, not
     the very specific Noise_XX msg1 size.)
  2. Both sides ECDH their X25519 keys -> a 32-byte shared secret. They HKDF that into a
     keystream seed.
  3. From there on every byte written / read on the socket is XOR'd with SHA256(seed || counter)
     in 32-byte blocks. (Counter starts at 0 and increments per block, never repeats, never
     resets. ChaCha20 would be nicer but the standard library does not expose a streaming
     cipher; this is plenty for a defense against DPI size/byte-pattern fingerprinting - it is
     NOT a real cipher and we never rely on it for confidentiality, Noise already does that.)
  4. Each Noise record is still framed as `len || ct`, but the length is padded up to the next
     multiple of 64 so a wire observer cannot read the exact plaintext length off the ciphertext
     length distribution.
Both ends MUST have OBFS on (or both off) - a misconfigured peer simply fails the obfs handshake
(noise + ECDH key) and the connection drops. There is no downgrade."""
import asyncio, ipaddress, json, os, ssl, struct, hashlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .noise import XX, NoiseError

MAX_FRAME = 1 << 20
REC = 65535 - 16                 # max plaintext per Noise record
TAP = None                       # tests: list that receives every application frame BEFORE encryption
RAW = None                       # tests: list that receives every byte actually written to a socket
PROXY = None                     # default SOCKS5 proxy (host, port); per-call `proxy=` overrides, False disables
OBFS = False                     # v26: when True, every connect / accept wraps the TCP stream in the obfs envelope
PAD = 64                         # v26: each Noise record on the wire is padded to a multiple of this many bytes
# v28 TLS camouflage: when TLS is on, every connection is a REAL TLS 1.3 session and the SHADE
# Noise protocol is tunnelled inside it. To a censor this looks like ordinary HTTPS - there is no
# unknown-cipher-protocol fingerprint on a nonstandard port any more. The listener presents a
# certificate (a real one from Let's Encrypt for the operator's domain, or a self-signed one);
# the client does NOT verify the certificate by default - MITM protection stays with the Noise
# server key pinned in every bridge / tracker line (host:port#KEY). With a cert file set as
# TLS_CA the client pins the certificate chain as well (a hostile proxy is then also rejected
# at the TLS layer).
TLS = False
TLS_CERT = None                  # PEM cert chain the LISTENER presents (server side)
TLS_KEY = None                   # PEM private key of the listener
TLS_CA = None                    # optional PEM CA file the CLIENT pins (default: no cert check)
TLS_SNI = ""                     # optional SNI override the client sends (a real-looking domain name)
TLS_PORT = 443                   # the recommended camouflage port (advisory only - any port works)

_tls_srv_ctx = None
_tls_cli_ctx = None


def _server_ctx():
    """The listener's TLS context (built once; reloaded if the cert files changed)."""
    global _tls_srv_ctx
    if not (TLS_CERT and TLS_KEY): raise ValueError("TLS needs --tls-cert and --tls-key")
    stamp = (TLS_CERT, TLS_KEY)
    if _tls_srv_ctx is None or getattr(_tls_srv_ctx, "_shade_stamp", None) != stamp:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        ctx._shade_stamp = stamp
        _tls_srv_ctx = ctx
    return _tls_srv_ctx


def _client_ctx():
    """The client's TLS context: no certificate verification by default (the Noise pin is the
    MITM protection - the TLS layer exists to LOOK like normal HTTPS). With TLS_CA set the
    chain is pinned on top."""
    global _tls_cli_ctx
    if _tls_cli_ctx is None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if TLS_CA:
            ctx.load_verify_locations(TLS_CA)
            ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("DEFAULT")               # stock browser-like suite offer
        _tls_cli_ctx = ctx
    return _tls_cli_ctx


def tls_sni_for(host: str) -> str:
    """The SNI the client presents: an explicit override, else the host itself when it is a
    domain name. An IP address gets no SNI (browsers connecting to an IP do the same)."""
    if TLS_SNI: return TLS_SNI
    try:
        ipaddress.ip_address(host)
        return ""                                        # host is an IP: no SNI
    except ValueError:
        return host


_selfsigned = None


def self_signed_cert():
    """A fresh in-memory self-signed certificate (EC P-256), generated once per process.
    Every SHADE listener presents SOME certificate when TLS camouflage is on: an operator who
    wants real-world camouflage passes --tls-cert/--tls-key (a real domain's cert); everyone
    else gets this per-run self-signed one, which is just enough to make the session look like
    ordinary HTTPS. MITM protection never rests on the certificate: it is the Noise key pinned
    in every tracker / bridge line."""
    global _selfsigned
    if _selfsigned: return _selfsigned
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    key = ec.generate_private_key(ec.SECP256R1())
    cn = "node-" + os.urandom(6).hex() + ".local"
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    _selfsigned = (cert.public_bytes(Encoding.PEM),
                   key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return _selfsigned


def server_ssl_context():
    """The TLS context a listener serves with: the operator's cert when one was configured,
    else the per-run self-signed one."""
    if TLS_CERT and TLS_KEY:
        return _server_ctx()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    cert, key = self_signed_cert()
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        cp, kp = os.path.join(td, "c.pem"), os.path.join(td, "k.pem")
        with open(cp, "wb") as f: f.write(cert)
        with open(kp, "wb") as f: f.write(key)
        ctx.load_cert_chain(cp, kp)
    return ctx


def _xor_stream(seed: bytes, byte_offset: int, n: int) -> bytes:
    """A deterministic keystream of `n` bytes derived from `seed`, starting at byte offset
    `byte_offset` into the stream. The stream is conceptually one long sequence of bytes
    produced in 32-byte SHA256 blocks: block i = SHA256(seed + i). Consecutive calls (with
    byte_offset advancing by the number of bytes consumed) continue the SAME stream, so a
    write of 2 bytes followed by a write of 50 bytes produces the same keystream as one write
    of 52 bytes. Not a real cipher - we already have Noise for confidentiality. This exists
    only so the wire bytes do not carry the recognisable Noise_XX handshake fingerprint."""
    out = b""
    pos = 0
    while pos < n:
        block_idx = (byte_offset + pos) // 32
        offset_in_block = (byte_offset + pos) % 32
        block = hashlib.sha256(seed + struct.pack(">Q", block_idx)).digest()
        take = min(32 - offset_in_block, n - pos)
        out += block[offset_in_block:offset_in_block + take]
        pos += take
    return out


class _Obfs:
    """A bidirectional obfs wrapper around a StreamReader/StreamWriter pair. The first handshake
    exchange (16 random bytes + ephemeral X25519 pub) happens inside an async `handshake()` call,
    NOT in __init__ (readexactly is async on a StreamReader). After handshake every subsequent
    read / write is XOR'd with the per-direction keystream.

    The two keystreams are derived per-direction from the shared ECDH secret, tagged by role so
    the initiator's send_seed == the responder's recv_seed (and vice versa). The role marker
    is just the literal string 'i->r' / 'r->i' - it does not depend on which pub is larger, so
    both sides derive the same two seeds without comparing keys."""
    def __init__(self, r, w, initiator):
        self.r, self.w = r, w
        self.initiator = initiator
        self._epk = X25519PrivateKey.generate()
        self._my_pub = self._epk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.send_seed = self.recv_seed = None
        self.send_ctr = self.recv_ctr = 0

    async def handshake(self, timeout=10):
        """Exchange the 48-byte hello (16 noise bytes + 32-byte X25519 pub) and derive the two
        per-direction keystream seeds. Both sides write first, then read - that's safe because
        the underlying transport is full-duplex TCP and asyncio lets the writes interleave."""
        my_noise = os.urandom(16)                                          # pure padding, makes the first frame random-looking
        hello = my_noise + self._my_pub                                    # 48 bytes
        self.w.write(hello); await self.w.drain()
        theirs = await asyncio.wait_for(self.r.readexactly(48), timeout)
        their_pub = theirs[16:]
        shared = self._epk.exchange(X25519PublicKey.from_public_bytes(their_pub))
        if self.initiator:
            self.send_seed = hashlib.sha256(shared + b"obfs-i->r").digest()
            self.recv_seed = hashlib.sha256(shared + b"obfs-r->i").digest()
        else:
            self.send_seed = hashlib.sha256(shared + b"obfs-r->i").digest()
            self.recv_seed = hashlib.sha256(shared + b"obfs-i->r").digest()

    def write(self, data: bytes):
        ks = _xor_stream(self.send_seed, self.send_ctr, len(data))
        self.send_ctr += len(data)
        self.w.write(bytes(a ^ b for a, b in zip(data, ks)))

    async def drain(self): await self.w.drain()

    async def readexactly(self, n: int) -> bytes:
        raw = await self.r.readexactly(n)
        ks = _xor_stream(self.recv_seed, self.recv_ctr, n)
        self.recv_ctr += n
        return bytes(a ^ b for a, b in zip(raw, ks))

    def close(self):
        try: self.w.close()
        except Exception: pass


def parse_addr(s: str):
    """'host:port#serverkeyhex' -> (host, port, serverkeyhex|None)"""
    key = None
    if "#" in s: s, key = s.split("#", 1)
    host, port = s.rsplit(":", 1)
    return (host, int(port), key.lower() if key else None)

def _write(w, data):
    if RAW is not None: RAW.append(bytes(data))
    w.write(data)

async def _tls_client_wrap(r, w, host, timeout):
    """Upgrade an established plaintext StreamWriter pair to TLS (used inside SOCKS tunnels,
    where the TLS session must reach THROUGH the tunnel to the real target)."""
    loop = asyncio.get_running_loop()
    tr = w.transport
    proto = tr.get_protocol()
    sni = tls_sni_for(host)
    new_tr = await asyncio.wait_for(
        loop.start_tls(tr, proto, _client_ctx(), server_hostname=sni or None), timeout)
    return r, asyncio.StreamWriter(new_tr, proto, r, loop)


async def _open(host, port, proxy, timeout):
    if proxy is None: proxy = PROXY
    if not proxy:
        if TLS:                                          # v28: plain TCP + real TLS handshake to the target
            sni = tls_sni_for(host)
            return await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=_client_ctx(), server_hostname=sni or None), timeout)
        return await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    r, w = await asyncio.wait_for(asyncio.open_connection(*proxy), timeout)
    try:
        user = os.urandom(8).hex().encode()          # random SOCKS credentials => Tor gives a fresh circuit
        w.write(b"\x05\x02\x00\x02"); await w.drain()
        v, m = await asyncio.wait_for(r.readexactly(2), timeout)
        if v != 5 or m == 0xFF: raise ConnectionError("socks: no acceptable auth method")
        if m == 2:
            w.write(b"\x01" + bytes([len(user)]) + user + bytes([len(user)]) + user); await w.drain()
            if (await asyncio.wait_for(r.readexactly(2), timeout))[1] != 0: raise ConnectionError("socks: auth failed")
        hb = host.encode()
        w.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port)); await w.drain()
        _, rep, _, atyp = await asyncio.wait_for(r.readexactly(4), timeout)
        if rep != 0: raise ConnectionError(f"socks: connect failed ({rep})")
        skip = {1: 4, 4: 16}.get(atyp)
        if atyp == 3: skip = (await r.readexactly(1))[0]
        await r.readexactly(skip + 2)
        if TLS: r, w = await _tls_client_wrap(r, w, host, timeout)   # v28: TLS through the tunnel
        return r, w
    except BaseException:
        w.close(); raise


async def _hs_send(w, m): _write(w, struct.pack(">H", len(m)) + m); await w.drain()
async def _hs_recv(r, timeout):
    n = struct.unpack(">H", await asyncio.wait_for(r.readexactly(2), timeout))[0]
    return await asyncio.wait_for(r.readexactly(n), timeout)


async def _maybe_obfs(r, w, initiator, timeout):
    """If the OBFS module flag is on, run the obfs handshake on (r, w) and return a wrapper
    that XORs every subsequent byte. Otherwise return (r, w) unchanged."""
    if not OBFS: return r, w
    o = _Obfs(r, w, initiator)
    await o.handshake(timeout=timeout)                              # exchange hello + derive keystream seeds
    return o, o      # the wrapper presents the same StreamReader / StreamWriter-style API


class Secure:
    def __init__(s, r, w, send_cs, recv_cs, remote_static):
        s.r, s.w, s.scs, s.rcs, s.remote_static = r, w, send_cs, recv_cs, remote_static

    def _send_raw(s, buf):
        # v26 obfs: when OBFS is on, pad each plaintext chunk up to a multiple of PAD bytes so a
        # wire observer cannot read the exact plaintext length off the ciphertext length distribution.
        # The padding lives INSIDE the AEAD plaintext (so the tag covers it) and the receiver
        # simply ignores the trailing bytes. When OBFS is off the framing is byte-for-byte the
        # legacy format, so existing peers and tests are untouched.
        for i in range(0, len(buf), REC):
            chunk = buf[i:i + REC]
            if OBFS:
                pad = (-len(chunk)) % PAD                          # round up to next multiple of PAD
                if pad: chunk += os.urandom(pad)
            ct = s.scs.encrypt(chunk)
            _write(s.w, struct.pack(">H", len(ct)) + ct)

    async def send(s, obj):
        data = json.dumps(obj).encode()
        if len(data) > MAX_FRAME: raise ValueError("frame too large")
        if TAP is not None: TAP.append(data)
        s._send_raw(struct.pack(">I", len(data)) + data); await s.w.drain()

    async def _rec(s):
        n = struct.unpack(">H", await s.r.readexactly(2))[0]
        return s.rcs.decrypt(await s.r.readexactly(n))         # padding bytes are inside the
                                                              # Noise record, they decrypt and the
                                                              # AEAD tag covers them - they are
                                                              # simply trailing bytes the caller
                                                              # never reads.

    async def recv(s):
        buf = await s._rec()
        while len(buf) < 4: buf += await s._rec()
        n = struct.unpack(">I", buf[:4])[0]
        if n > MAX_FRAME: raise ValueError("frame too large")
        buf = buf[4:]
        while len(buf) < n: buf += await s._rec()
        if not OBFS and len(buf) != n: raise ValueError("trailing bytes")    # v26: obfs pads inside
        return json.loads(buf[:n])

    def close(s):
        try: s.w.close()
        except Exception: pass


async def connect(addr, timeout=10, proxy=None, static=None) -> Secure:
    """addr = (host, port[, server_key_hex]). With a key the server is pinned (MITM-proof).
    `static` presents a real identity instead of a throw-away key - used by the punch dial, where
    the receiving side must recognise WHICH relay is knocking.
    v26: when the OBFS module flag is on, every outbound connection runs the obfs handshake
    first, then Noise over the wrapped stream."""
    host, port = addr[0], addr[1]; pin = addr[2] if len(addr) > 2 else None
    r, w = await _open(host, port, proxy, timeout)
    try:
        r, w = await _maybe_obfs(r, w, initiator=True, timeout=timeout)
        hs = XX(True, static or X25519PrivateKey.generate())   # throw-away static: no identity on the wire
        await _hs_send(w, hs.write1()); hs.read2(await _hs_recv(r, timeout))
        if pin and hs.rs.hex() != pin.lower(): raise NoiseError("server key does not match pinned key")
        await _hs_send(w, hs.write3()); sc, rc = hs.split()
        return Secure(r, w, sc, rc, hs.rs)
    except BaseException:
        w.close(); raise

async def accept(r, w, static, timeout=10) -> Secure:
    r, w = await _maybe_obfs(r, w, initiator=False, timeout=timeout)
    hs = XX(False, static)
    hs.read1(await _hs_recv(r, timeout)); await _hs_send(w, hs.write2()); hs.read3(await _hs_recv(r, timeout))
    sc, rc = hs.split(); return Secure(r, w, sc, rc, hs.rs)

async def request(addr, obj, timeout=10, proxy=None):
    c = await connect(addr, timeout, proxy)
    try:
        await c.send(obj); return await asyncio.wait_for(c.recv(), timeout)
    finally: c.close()
