"""One server class for everything: the main tracker, relay nodes and every client's embedded node.
It stores only opaque blobs under pseudonymous mailbox keys. It has no user registry, no user ids, no
decryption keys; callers are anonymous (throw-away Noise keys), mailboxes are random Ed25519 keys that
are NOT the user's identity key, and message blobs are sealed (sender hidden).

Channels live here too, addressed only by sha256("nexus-channel|"+handle): the server never learns the
handle string from fetch traffic and cannot read post blobs (they arrive sealed with the channel key).
Channel *meta* (name/description/signing key) is the only public part, pinned first-writer-wins."""
import asyncio, base64, collections, hashlib, ipaddress, json, os, random, time
from collections.abc import MutableMapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .crypto import b64d, b64e, CryptoError, verify_channel_meta, verify_channel_rotation
from .noise import pub_of
from . import wire, onion

MAX_BLOB = 256 * 1024
MAX_BOX = 500
TTL = 7 * 86400
CHUNK_TTL = 7 * 86400          # unused chunks are dropped after this (same lifetime as mail)
GC_EVERY = 600                  # background sweep interval: expired mail / old chunks / stale NAT state
PEER_TTL = 86400
MAX_CHAN_META = 40 * 1024         # one signed meta blob per channel (avatar included)
MAX_CHAN_POST = 64 * 1024         # one sealed post blob
MAX_CHAN_POSTS = 200              # ring buffer per channel
MAX_CHAN_BYTES = 2 << 20          # per-channel storage cap
MAX_CHAN_ROT = 2 * 1024           # v31: one signed key-rotation record
MAX_CHAN_ROTS = 16                # v31: rotation records kept per channel (chain of custody)

# -- gossip (v24): the swarm syncing with itself. A relay hands a peer a compact summary of the
# mailboxes it holds (gx), the peer pulls the blobs it should also hold (gxget) and pushes the
# blobs the peer should hold instead (gxput). Only sealed blobs travel - hashes are the contract,
# so a hostile relay cannot poison a box. Every op is bounded; nothing here opens a socket: the
# DIALER drives the whole exchange over one outbound connection, so a client behind NAT/firewall
# gossips exactly like it polls - no port forwarding ever.
GX_MAX_BOXES = 128                # mailbox summaries per gossip hello (each direction)
GX_MAX_BLOBS = 32                 # blobs per gxget answer / gxput batch
GX_MAX_BYTES = 512 * 1024         # blob bytes per gxget answer / gxput batch
GX_MAX_HAVE = 512                 # blob hashes a gxget may exclude
GX_MAX_ADS = 12                   # v29 mesh: relay addresses a gx hello answer carries (each direction)


class MailStore(MutableMapping):
    """Disk-backed mailbox storage for relay nodes: sealed blobs live in content-addressed files,
    the box -> [(ts, sha)] index is a small JSON rewritten atomically. Mail now survives restarts
    and, because every hop re-stamps the entry time, stays alive for as long as the swarm needs
    it - capped by BYTES, not by refusal: when the cap is hit the OLDEST entries are evicted, so a
    full relay forgets old mail instead of refusing new mail (the tracker's RAM path keeps its
    refuse-when-full semantics; this class is the swarm's long-term memory during a blackout)."""

    def __init__(self, base, max_bytes=256 << 20, hot_bytes=16 << 20, ttl=TTL):
        self.base, self.max_bytes, self.hot_bytes, self.ttl = base, max_bytes, hot_bytes, ttl
        self.index = {}                       # box -> [[ts, sha], ...]
        self.sha_bytes = {}                   # sha -> file size on disk
        self.hot = collections.OrderedDict()  # sha -> blob, a small LRU so hot mail never touches the disk
        self.bytes = 0                        # unique bytes on disk under management
        self.dirty = False
        self._last_flush = 0.0
        self._hot_n = 0
        os.makedirs(base, exist_ok=True)
        self._load()

    # -- files
    def _ipath(self, sha): return os.path.join(self.base, sha[:2], sha[2:] + ".bin")

    def _write_file(self, sha, blob):
        if sha in self.sha_bytes: return
        p = self._ipath(sha)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(blob); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, p)
        self.sha_bytes[sha] = len(blob); self.bytes += len(blob)

    def _read_file(self, sha):
        b = self.hot.get(sha)
        if b is not None: self.hot.move_to_end(sha); return b
        try:
            with open(self._ipath(sha), "rb") as f: b = f.read()
        except OSError: return None
        self.hot[sha] = b; self._hot_n += len(b)
        while self.hot and (len(self.hot) > 256 or self._hot_n > self.hot_bytes):
            _, v = self.hot.popitem(last=False); self._hot_n -= len(v)
        return b

    def _forget(self, sha):
        n = self.sha_bytes.pop(sha, 0)
        self.bytes -= n
        if sha in self.hot: self._hot_n -= len(self.hot.pop(sha))
        try: os.remove(self._ipath(sha))
        except OSError: pass

    def _load(self):
        """Reload the index after a restart; drop entries whose file is gone, and delete orphan
        files (a crash between a put and the next index flush leaves at most a few)."""
        try:
            with open(os.path.join(self.base, "index.json")) as f: mail = (json.load(f) or {}).get("mail") or {}
        except (OSError, ValueError): mail = {}
        for box, lst in mail.items():
            if not isinstance(lst, list): continue
            keep = []
            for e in lst:
                try: ts, sha = float(e[0]), str(e[1])
                except (TypeError, ValueError, IndexError): continue
                if len(sha) == 64 and all(c in "0123456789abcdef" for c in sha): keep.append([ts, sha])
            if keep: self.index[box] = keep
        for sha in {sha for lst in self.index.values() for _, sha in lst}:
            try: n = os.path.getsize(self._ipath(sha)); self.sha_bytes[sha] = n; self.bytes += n
            except OSError: pass                                    # file lost: its entries are dropped below
        for box in list(self.index):
            keep = [e for e in self.index[box] if e[1] in self.sha_bytes]
            if keep: self.index[box] = keep
            else: del self.index[box]
        live = {sha for lst in self.index.values() for _, sha in lst}
        for root, _, files in os.walk(self.base):
            for fn in files:
                if not fn.endswith(".bin"): continue
                sha = os.path.basename(root) + fn[:-4]
                if sha not in live:
                    try: os.remove(os.path.join(root, fn))
                    except OSError: pass

    # -- the operations the server actually needs
    def put(self, box, blob, ts=None):
        """Store one blob (fresh ts = refreshed lifetime); evicts oldest mail when over the byte cap."""
        sha = hashlib.sha256(blob).hexdigest()
        self._write_file(sha, blob)
        self.index.setdefault(box, []).append([ts if ts is not None else time.time(), sha])
        if sha not in self.hot:
            self.hot[sha] = blob; self._hot_n += len(blob)
            while self.hot and (len(self.hot) > 256 or self._hot_n > self.hot_bytes):
                _, v = self.hot.popitem(last=False); self._hot_n -= len(v)
        self.dirty = True
        self._evict(); self._autoflush()

    def count(self, box): return len(self.index.get(box, []))

    def shas(self, box): return [sha for _, sha in self.index.get(box, [])]

    def blob(self, sha): return self._read_file(sha)

    def gc(self):
        """Drop expired entries (ts based - blobs are never loaded for this) and unreferenced files."""
        now, freed = time.time(), 0
        for box in list(self.index):
            keep = [e for e in self.index[box] if now - e[0] < self.ttl]
            if len(keep) != len(self.index[box]):
                freed += sum(self.sha_bytes.get(e[1], 0) for e in self.index[box] if now - e[0] >= self.ttl)
                if keep: self.index[box] = keep
                else: del self.index[box]
                self.dirty = True
        refs = collections.Counter(sha for lst in self.index.values() for _, sha in lst)
        for sha in [s for s in self.sha_bytes if not refs.get(s)]:
            freed += self.sha_bytes.get(sha, 0); self._forget(sha)
        self._autoflush()
        return freed

    def _evict(self):
        """Over the byte cap: drop the globally oldest entries until it fits (never refuse)."""
        if self.bytes <= self.max_bytes: return 0
        all_e = sorted((e[0], box, e[1]) for box, lst in self.index.items() for e in lst)
        dropped = 0
        while all_e and self.bytes > self.max_bytes:
            _, box, sha = all_e.pop(0)
            lst = [e for e in self.index.get(box, []) if e[1] != sha]
            if lst: self.index[box] = lst
            else: self.index.pop(box, None)
            self._forget(sha)          # bytes drop as we go, so the loop stops exactly at the cap
            dropped += 1
        if dropped: self.dirty = True
        return dropped

    def flush(self, force=False):
        if not (self.dirty or force): return
        tmp = os.path.join(self.base, "index.json.tmp")
        with open(tmp, "w") as f:
            json.dump({"v": 1, "mail": self.index}, f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, os.path.join(self.base, "index.json"))
        self.dirty = False; self._last_flush = time.time()

    def _autoflush(self):
        if self.dirty and time.time() - self._last_flush > 30: self.flush()

    # -- dict-like face (the server's RAM path and the tests treat self.mail as a plain dict)
    def __getitem__(self, box):
        out = []
        for ts, sha in self.index.get(box, []):
            b = self._read_file(sha)
            if b is not None: out.append((ts, b))
        return out

    def __setitem__(self, box, items):
        lst = []
        for ts, b in items:
            sha = hashlib.sha256(b).hexdigest(); self._write_file(sha, b); lst.append([ts, sha])
        if lst: self.index[box] = lst
        else: self.index.pop(box, None)
        self.dirty = True; self._evict()

    def __delitem__(self, box):
        self.index.pop(box, None); self.dirty = True
        refs = collections.Counter(sha for lst in self.index.values() for _, sha in lst)
        for sha in [s for s in self.sha_bytes if not refs.get(s)]: self._forget(sha)

    def __iter__(self): return iter(self.index)
    def __len__(self): return len(self.index)

# -- NAT relays: a client behind NAT cannot accept connections, so it can never be listed as a
# direct relay. It CAN still serve as one: it registers its embedded server key with the tracker,
# peers hand requests to the tracker, and the relay picks the work up over its own outbound
# polling (the same path its mail already flows). Everything here is bounded and rate-limited.
NAT_TTL = 300                     # registration lifetime (clients re-join every ~100 s)
MAX_NAT_RELAYS = 200
RELAY_QUEUE = 4                   # pending proxied requests per NAT relay
MAX_RELAY_REQ = 768 * 1024        # must fit in one wire frame (1 MiB) inside the envelope
MAX_RELAY_RESP = 768 * 1024
RELAY_RESULT_TTL = 60             # buffered responses wait this long for the asking peer
RELAY_BYTES = 24 << 20            # global cap: queued requests + buffered responses
BRIDGES_PER_ASKER = 5                 # bridges one asker (IP block) is shown per day
RELAY_OPS = ("put", "fetch", "put_chunk", "get_chunk", "peers")


def _ip_eq(h, *hosts):
    """True when `h` is the same address as any of `hosts` (handles 0.0.0.0 == the bound interface)."""
    try:
        a = ipaddress.ip_address(h)
        return any(a == ipaddress.ip_address(x) for x in hosts if x)
    except ValueError:
        return h in hosts

class Server:
    def __init__(self, host="127.0.0.1", port=0, tracker=True, accept=None, max_store=64 << 20, rate=200,
                 write_rate=60, static=None, store_chunks=True, directory_only=False, peer_ttl=PEER_TTL, chan_store=False,
                 peers_per_ip=0, mail_dir=None, mail_max=256 << 20,
                 invite_code=None, invite_strict=False, invite_relays=False,
                 pow_bits=0, tls_cert=None, tls_key=None):     # v27: invite-only bridges; v28: PoW + TLS
        self.host, self.port, self.is_tracker = host, port, tracker
        self.accept, self.max_store, self.rate, self.store_chunks = accept, max_store, rate, store_chunks
        self.write_rate = write_rate            # separate, tighter budget for storage ops (anti-flood)
        self.static = static or X25519PrivateKey.generate(); self.spub = pub_of(self.static).hex()
        self._disk_mail = mail_dir is not None   # relay mail on disk (restart-proof, evicts oldest when full)
        self.mail = MailStore(mail_dir, mail_max) if self._disk_mail else {}
        self._ram_bytes = 0
        self.chunks, self.nonces = {}, {}
        self.chunk_ts = {}                    # chunk hash -> last time it was put or served (for the TTL sweep)
        self.peers = {}                       # (host, port) -> (spub_hex, last_seen)   [PEX list]
        self.bridges = {}                     # (host, port) -> (spub_hex, last_seen)   reachable users who volunteered as bridges;
                                              # handed out (a few per asker) in the "bridges" field of a peers answer
        self._mail_ram_bytes = self.chunk_bytes = 0
        self.chans = {}                       # chan_hash -> {"meta": bytes|None, "posts": [(seq, ts, blob)],
                                              #   "bytes": n, "rot": [dict,...]}   [v31: rot = signed key hand-overs]
        self.chan_bytes = 0
        self.directory_only, self.peer_ttl, self.chan_store = directory_only, peer_ttl, chan_store
        # directory_only: only hands out the relay list, stores nothing (chan_store opts channels back in for LAN demos)
        self.nat = {}                         # spub_hex -> {"ip", "seen", "auth", "chal", "q", "intros"}  [NAT relays]
        self.results = {}                     # proxy request id -> {"resp": dict|None, "ts", "ev": Event, "n": bytes}
        self.relay_bytes = 0                  # memory currently parked in nat queues + results
        # live switches for the local control panel (-panel); defaults keep the plain behaviour
        self.pex = True                       # hand out the relay list (peers) and remember joins
        self.peers_per_ip = peers_per_ip      # bridge mode: one asker (IP block) only ever sees this many relays per day,
        self._sample_key = os.urandom(16)     # so one scanner cannot list the whole network (0 = hand out everything)
        self.nat_relay = not directory_only   # broker relay work through ourselves: a directory-only
                                              # tracker is NOT a relay, so this starts off with it
        self.punch = True                     # punch introducer: TELL a NAT relay who wants it so it
                                              # dials out itself - control plane only, no data, no queue
        self.punch_reqs = 0                   # introductions served (panel counter)
        self.on_inbound = None                # async hook (set by Node): claim a punched inbound session
        self.seen_conns = self.seen_reqs = 0  # panel counters
        # v25: channel-privacy proxy. A relay that accepts mail for others (accept is None) also
        # forwards channel requests to a tracker on behalf of the asker, so the tracker sees the
        # RELAY's IP, not the asker's. The asker's interest in a channel is chat identity; it must
        # never travel with the asker's own IP to the tracker. The relay cannot forge posts (the
        # channel key signs them) and cannot forge meta (the owner's signing key signs it).
        self.proxy_reqs = 0                   # channel requests forwarded for peers (panel + tests)
        # v27: invite-only bridges. The operator sets --invite-only CODE on run_tracker.py: a
        # `peers` request must then carry `inv` == CODE or the tracker returns NO bridges (just
        # the relay list). With --invite-only-strict the tracker returns NOTHING (no peers, no
        # bridges) without the code - the network is fully closed. The code is a short string the
        # operator distributes out-of-band (Signal, paper, etc.); a censor who does not have it
        # cannot enumerate bridges even with many IP blocks.
        self.invite_code = str(invite_code or "").strip().lower() or None
        self.invite_strict = bool(invite_strict) and self.invite_code is not None
        # v28: invite-gated relays. When the tracker is invite-only AND --invite-relays is set,
        # the RELAY LIST (not just the bridges) is hidden from askers without the code. A censor
        # who does not hold the code then sees nothing at all to block or infiltrate. Combined
        # with PoW (below), an asker without the code but willing to burn CPU can still bootstrap.
        self.invite_relays = bool(invite_relays) and self.invite_code is not None
        # v28: proof-of-work for relay registration (--pow BITS on the tracker). A `join` that
        # wants to be LISTED as a relay / bridge must present sha256(salt+nonce) with `bits`
        # leading zero bits. Raising 200 fake relays (a Sybil / eclipse attack) then costs real
        # CPU per identity; honest users solve it once per join in well under a second at 20 bits.
        self.pow_bits = max(0, min(32, int(pow_bits or 0)))
        self.tls_cert, self.tls_key = tls_cert, tls_key
        self.proxy_allow = True               # live switch (panel): may this relay forward for others?

    @property
    def can_proxy(self):
        """True when THIS server forwards channel requests for peers. Only a real relay
        (accept is None => it already carries mail for others) does this; a tracker never does
        (it would just be routing to itself), and a mailbox-only node (accept filters by box)
        is not a relay and does not proxy."""
        return self.proxy_allow and not self.is_tracker and self.accept is None

    @property
    def mail_bytes(self):
        """Bytes currently parked as mail. Disk mode: what the MailStore manages (unique files,
        dedup included). RAM mode: the classic counter the put/take/gc paths maintain."""
        return self.mail.bytes if self._disk_mail else self._mail_ram_bytes

    @mail_bytes.setter
    def mail_bytes(self, v):
        self._mail_ram_bytes = v

    async def start(self):
        ssl_ctx = None
        if wire.TLS:                                            # v28: HTTPS camouflage on the listener
            from . import wire as _w
            if self.tls_cert and self.tls_key:                  # the operator's own cert (a real domain)
                import ssl as _ssl
                ssl_ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
                ssl_ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
                ssl_ctx.load_cert_chain(self.tls_cert, self.tls_key)
            else:
                ssl_ctx = _w.server_ssl_context()               # per-run self-signed cert (in memory)
        self.srv = await asyncio.start_server(self._conn, self.host, self.port, ssl=ssl_ctx)
        self.port = self.srv.sockets[0].getsockname()[1]
        self._gc_task = asyncio.ensure_future(self._gc_loop())

    async def stop(self):
        t = getattr(self, "_gc_task", None)       # never started => nothing to close
        if t: t.cancel()
        if self._disk_mail:
            try: self.mail.flush()
            except Exception: pass
        srv = getattr(self, "srv", None)          # never started => nothing to close
        if srv: srv.close(); await srv.wait_closed()

    async def _gc_loop(self):
        """Periodic sweep. Without this the storage RAM only ever shrank when a box was fetched:
        mail whose owner never came back stayed forever, the 64 MB cap filled up, and every put
        was refused with 'quota' - clients saw 'no relay accepted the message' although the
        tracker was up (join/peers still answered). Chunks never expired at all, so file
        uploads died the same way. Now expired entries are dropped even unfetched."""
        while True:
            await asyncio.sleep(GC_EVERY)
            try:
                self._nat_prune(); self._mail_gc(); self._chunk_gc()
                if self._disk_mail: self.mail.flush()      # the index reaches the disk at least once per sweep
            except Exception: pass

    async def _conn(self, r, w):
        peer = w.get_extra_info("peername") or ("?", 0)
        self.seen_conns += 1
        write_ops = ("put", "put_chunk", "chan_put", "relay_req", "relay_resp", "gxput")
        taken = False
        try:
            c = await wire.accept(r, w, self.static)
            if self.on_inbound is not None:                     # a punched relay dialling OUT to us:
                try: taken = bool(await self.on_inbound(c))     # the Node claims the session (it drives
                except Exception: taken = False                 # it); only reached when it asked for one
            if not taken:
                win, cnt, wcnt = time.time(), 0, 0
                while True:
                    req = await asyncio.wait_for(c.recv(), 30)
                    now = time.time()
                    if now - win > 1: win, cnt, wcnt = now, 0, 0
                    cnt += 1; self.seen_reqs += 1
                    if isinstance(req, dict) and req.get("op") in write_ops: wcnt += 1
                    flood = cnt > self.rate or wcnt > self.write_rate
                    resp = {"ok": False, "err": "rate limit"} if flood else await self.handle(req, peer)
                    await c.send(resp)
                    if flood: break
        except Exception:      # malformed / hostile input only ever closes that connection
            pass
        finally:
            if not taken:
                w.close()

    # -- mailboxes
    def take(self, box):
        now = time.time(); items = self.mail.pop(box, [])
        if not self._disk_mail: self.mail_bytes -= sum(len(b) for _, b in items)
        return [b for t, b in items if now - t < TTL]

    def _mail_gc(self):
        """Drop expired mail (TTL) even when nobody ever fetches the box, and return the freed bytes.
        This is what keeps a long-running tracker from filling up and refusing every put."""
        if self._disk_mail: return self.mail.gc()          # ts-based, blobs never loaded for the sweep
        now = time.time(); freed = 0
        for box in list(self.mail):
            lst = self.mail[box]
            keep = [(t, b) for t, b in lst if now - t < TTL]
            if len(keep) == len(lst): continue
            freed += sum(len(b) for _, b in lst) - sum(len(b) for _, b in keep)
            if keep: self.mail[box] = keep
            else: del self.mail[box]
        self.mail_bytes -= freed; return freed

    def _chunk_gc(self, now=None):
        """Drop chunks nobody has used for CHUNK_TTL (last put OR last get counts)."""
        now = now or time.time()
        for h in [h for h, t in self.chunk_ts.items() if now - t > CHUNK_TTL]:
            b = self.chunks.pop(h, None)
            self.chunk_ts.pop(h, None)
            if b is not None: self.chunk_bytes -= len(b)

    def dump(self) -> bytes:
        """Everything this server could possibly leak (for tests)."""
        peers = [[h, p, s] for (h, p), (s, _) in self.peers.items()] + [["nat", k] for k in self.nat]
        parts = [json.dumps(peers).encode()]
        parts += [b for box in self.mail.values() for _, b in box] + [k.encode() for k in self.mail] + list(self.chunks.values())
        parts += [json.dumps(it["req"]).encode() for v in self.nat.values() for it in v["q"]]
        parts += [json.dumps(list(v["intros"])).encode() for v in self.nat.values() if v["intros"]]
        parts += [json.dumps(v["resp"]).encode() for v in self.results.values() if v["resp"]]
        for ch in self.chans.values():
            if ch["meta"]: parts.append(ch["meta"])
            parts += [b for _, _, b in ch["posts"]]
        return b"\n".join(parts)

    def _auth(self, box, ts, nonce, sig):
        if not isinstance(ts, (int, float)) or abs(time.time() - ts) > 60: return False
        if not isinstance(nonce, str) or len(nonce) > 64 or not isinstance(box, str): return False
        now = time.time(); self.nonces = {k: v for k, v in self.nonces.items() if now - v < 120}
        if (box, nonce) in self.nonces: return False          # replayed request
        try:
            pk = b64d(box)
            if len(pk) != 32: return False
            Ed25519PublicKey.from_public_bytes(pk).verify(b64d(sig), f"fetch|{box}|{ts}|{nonce}".encode())
        except (InvalidSignature, CryptoError, ValueError, TypeError): return False
        self.nonces[(box, nonce)] = now; return True

    def _bucket(self, ip):
        """Askers are grouped by network block (IPv4 /24, IPv6 /48): a scanner cannot just hop inside its own block."""
        try:
            a = ipaddress.ip_address(ip)
            return str(ipaddress.ip_network((a, 24 if a.version == 4 else 48), strict=False))
        except ValueError: return str(ip)

    # -- v28: proof-of-work for relay registration. A censor spinning up hundreds of fake
    # relays (Sybil / eclipse) must now burn real CPU per identity; an honest user solves the
    # challenge once per join in well under a second. The challenge is salted per server and
    # per join attempt, so solutions cannot be precomputed or replayed.
    def pow_challenge(self) -> dict:
        return {"salt": os.urandom(12).hex(), "bits": self.pow_bits}

    @staticmethod
    def pow_check(salt: str, nonce, bits: int) -> bool:
        """sha256(salt_bytes + nonce_text) must have `bits` leading zero BITS."""
        try:
            if not isinstance(salt, str) or not salt: return False
            n = str(nonce)
            if not 1 <= len(n) <= 32 or not all(c in "0123456789abcdef" for c in n): return False
            d = hashlib.sha256(bytes.fromhex(salt) + n.encode()).digest()
            zeros = 0
            for byte in d:
                if byte == 0: zeros += 8
                else: zeros += 8 - byte.bit_length(); break
            return zeros >= bits
        except (ValueError, TypeError): return False

    def _pow_ok(self, req) -> bool:
        p = req.get("pow")
        if self.pow_bits <= 0: return True
        if not isinstance(p, dict): return False
        return self.pow_check(str(p.get("salt") or ""), p.get("n"), self.pow_bits)

    def _sample(self, lst, ip, n=None):
        """Deterministic per asker and day: the same asker gets the same few relays (asking again reveals nothing new),
        different askers get different ones, so the network is spread over many askers instead of listable by one."""
        n = n or self.peers_per_ip
        if not n or len(lst) <= n: return lst
        day, b = int(time.time() // 86400), self._bucket(ip)
        key = lambda e: hashlib.sha256(self._sample_key + f"{b}|{day}|{e[2]}".encode()).digest()
        return sorted(lst, key=key)[:n]

    def _add_bridge(self, host, port, spub):
        now = time.time()
        self.bridges = {k: v for k, v in self.bridges.items() if now - v[1] < self.peer_ttl}
        if len(self.bridges) < 300 or (host, port) in self.bridges: self.bridges[(host, port)] = (spub, now)

    def _add_peer(self, host, port, spub):
        now = time.time()
        self.peers = {k: v for k, v in self.peers.items() if now - v[1] < self.peer_ttl}
        if len(self.peers) < 500 or (host, port) in self.peers: self.peers[(host, port)] = (spub, now)

    async def _connect_back(self, ip, port):
        try:
            c = await wire.connect((ip, port), timeout=3, proxy=False)
            try:
                await c.send({"op": "ping"})
                ok = (await asyncio.wait_for(c.recv(), 3)).get("ok") is True
                return ok, c.remote_static.hex()
            finally: c.close()
        except Exception: return False, None

    # -- NAT relays: clients that cannot accept connections but still serve as relays. Two separate
    #    services live here: (1) the PUNCH INTRODUCER (pure control plane - a few bytes telling the
    #    relay who wants it so it dials out itself) and (2) the WORK BROKER (relay_req / relay_work /
    #    relay_resp - the tracker actually queues and carries request envelopes, i.e. it acts as a
    #    relay). (1) belongs to a directory; (2) makes the tracker a relay, so --directory-only
    #    keeps (1) and turns (2) off.
    def _nat_prune(self):
        now = time.time()
        for k in [k for k, v in self.nat.items() if now - v["seen"] > NAT_TTL]:
            for it in self.nat.pop(k)["q"]: self.relay_bytes -= len(json.dumps(it["req"]))
        for r in [r for r, v in self.results.items() if now - v["ts"] > RELAY_RESULT_TTL]:
            self.relay_bytes -= self.results.pop(r)["n"]

    def _nat_register(self, srvkey, ip):
        """A relay=client whose socket we cannot dial back registers its embedded server key. We answer
        with an ephemeral X25519 challenge: only the holder of that server key can produce the matching
        proof on its next poll, so nobody can pick up someone else's work or introductions."""
        if not (self.nat_relay or self.punch): return None
        self._nat_prune()
        if not isinstance(srvkey, str) or len(srvkey) != 64 or any(c not in "0123456789abcdef" for c in srvkey): return None
        e = self.nat.get(srvkey)
        if e is None:
            if len(self.nat) >= MAX_NAT_RELAYS: return None
            e = self.nat[srvkey] = {"auth": False, "chal": None, "q": collections.deque(maxlen=RELAY_QUEUE),
                                    "intros": collections.deque(maxlen=4)}
        e["ip"], e["seen"] = ip, time.time()
        if not e["auth"]:
            e["chal"] = X25519PrivateKey.generate()
            return b64e(e["chal"].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        return None

    def _nat_auth(self, srvkey, proof):
        e = self.nat.get(srvkey)
        if not e: return False
        self._nat_prune()
        e = self.nat.get(srvkey)
        if not e or e["auth"]: return bool(e)
        if not e["chal"] or not isinstance(proof, str): return False
        try:
            shared = e["chal"].exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(srvkey)))
            ok = hashlib.sha256(shared).hexdigest() == proof
        except Exception: ok = False
        if ok: e["auth"], e["chal"] = True, None
        return ok

    def _nat_entry(self, req):
        k = req.get("srv")
        e = self.nat.get(k) if isinstance(k, str) else None
        return (k, e) if e else (None, None)

    async def handle(self, req, peer=("?", 0)):
        try:
            if not isinstance(req, dict): return {"ok": False, "err": "bad request"}
            op = req.get("op")
            if op == "ping": return {"ok": True}
            if op == "whoami": return {"ok": True, "host": peer[0], "port": peer[1]}
            if op == "peers":
                now = time.time()
                # v27: invite-only check. If the tracker was started with --invite-only CODE,
                # every `peers` request must carry `inv` == CODE. Without it:
                #   - non-strict mode: the relay list is still handed out (so the asker can reach
                #     relays it already knows), but NO bridges are returned. A censor without the
                #     code cannot enumerate bridges even with many IP blocks.
                #   - strict mode (--invite-only-strict): the tracker returns NOTHING. The network
                #     is fully closed to outsiders.
                # v28 (--invite-relays): the RELAY LIST is gated by the code as well, so a censor
                # without it has neither entrances nor relays to enumerate or infiltrate.
                inv_ok = (not self.invite_code) or (str(req.get("inv") or "").strip().lower() == self.invite_code)
                relays_ok = inv_ok or not self.invite_relays
                if self.invite_strict and not inv_ok:
                    return {"ok": False, "err": "invite required"}
                lst = [[h, p, s] for (h, p), (s, t) in self.peers.items() if now - t < self.peer_ttl] if (self.pex and relays_ok) else []
                if self.nat and (self.nat_relay or self.punch) and relays_ok:              # NAT relays: no dialable socket,
                    self._nat_prune()                                             # the asking client fills in OUR
                    lst += [["", 0, k, 1] for k, v in self.nat.items() if v["auth"]]   # address as the proxy hop
                lst = self._sample(lst, peer[0])
                random.shuffle(lst)
                br = [[h, p, sp] for (h, p), (sp, t) in self.bridges.items() if now - t < self.peer_ttl] if (self.pex and inv_ok) else []
                br = self._sample(br, peer[0], BRIDGES_PER_ASKER)             # a few per asker and day: not listable by one scanner
                return {"ok": True, "peers": lst[:30], "bridges": br[:BRIDGES_PER_ASKER] if inv_ok else [], "store": not self.directory_only,
                        "chan": not self.directory_only or self.chan_store,
                        "nat_relay": self.nat_relay, "punch": self.punch, "pex": self.pex,
                        "invite_required": bool(self.invite_code), "invite_ok": inv_ok,
                        "pow_bits": self.pow_bits}
            if op in ("probe", "join") and self.is_tracker:
                port = req["port"]
                if not isinstance(port, int) or not 0 < port < 65536: return {"ok": False, "err": "bad"}
                ok, spub = await self._connect_back(peer[0], port)     # only ever dials the caller's own IP
                # v28: proof-of-work gates LISTING (becoming a relay / bridge), not the probe:
                # an asker without a solution learns reachability but is not added to any list,
                # and is told the challenge so it can solve one and re-join. A censor flooding
                # the swarm with fake relays must burn real CPU per identity.
                listed = ok and self._pow_ok(req)
                if op == "join" and listed and self.pex and not req.get("unl"): self._add_peer(peer[0], port, spub)   # unl = reachable but not in the relay list
                if op == "join" and listed and self.pex and req.get("br"): self._add_bridge(peer[0], port, spub)     # br = volunteers as a bridge
                out = {"ok": True, "reachable": ok, "host": peer[0], "store": not self.directory_only,
                       "chan": not self.directory_only or self.chan_store,
                       "nat_relay": self.nat_relay, "punch": self.punch,
                       "pow_bits": self.pow_bits}
                if op == "join" and ok and not listed and self.pow_bits > 0:
                    out["pow_challenge"] = self.pow_challenge()         # solve this and re-join
                if op == "join" and not ok:                                    # cannot dial back => offer the
                    chal = self._nat_register(req.get("srv"), peer[0])         # NAT paths (challenge only
                    if chal: out["nat_chal"] = chal                            # when a server key was offered)
                return out
            if op == "punch" and self.is_tracker:                             # introduce a peer to a NAT relay:
                if not self.punch: return {"ok": False, "err": "punch off"}    # a few bytes of control plane;
                k, e = self._nat_entry(req)                                    # the traffic itself stays direct
                if not e: return {"ok": False, "err": "unknown relay"}
                port, lan = req.get("port"), req.get("lan")
                if not isinstance(port, int) or not 0 < port < 65536: return {"ok": False, "err": "bad"}
                if lan is not None and (not isinstance(lan, str) or len(lan) > 45): lan = ""
                self._nat_prune()
                if k not in self.nat: return {"ok": False, "err": "unknown relay"}
                self.punch_reqs += 1
                self.nat[k]["intros"].append({"ip": peer[0], "port": port, "lan": lan or "", "ts": time.time()})
                return {"ok": True, "same_ip": peer[0] == e["ip"]}
            if op == "relay_work" and self.is_tracker:                        # a NAT relay polls for work AND intros
                k, e = self._nat_entry(req)
                if not e or not self._nat_auth(k, req.get("proof")): return {"ok": True, "work": [], "intros": []}
                e["seen"] = time.time(); work = []
                while e["q"]:
                    it = e["q"].popleft(); self.relay_bytes -= len(json.dumps(it["req"]))
                    work.append(it)
                    if len(work) >= 8: break
                intros = []
                if self.punch:
                    now = time.time()
                    while e["intros"] and len(intros) < 4:
                        it = e["intros"].popleft()
                        if now - it["ts"] < 30: intros.append([it["ip"], it["port"], it["lan"]])
                return {"ok": True, "work": work, "intros": intros}
            if op == "relay_req" and self.is_tracker:                         # a peer hands work to a NAT relay
                if not self.nat_relay: return {"ok": False, "err": "relay off"}
                k, e = self._nat_entry(req)
                if not e or not e["auth"]: return {"ok": False, "err": "unknown relay"}
                rid, inner = req.get("id"), req.get("req")
                if not isinstance(rid, str) or not 8 <= len(rid) <= 32 or not isinstance(inner, dict): return {"ok": False, "err": "bad"}
                if inner.get("op") not in RELAY_OPS: return {"ok": False, "err": "op not relayed"}
                try: n = len(json.dumps(inner))
                except Exception: return {"ok": False, "err": "bad"}
                if n > MAX_RELAY_REQ: return {"ok": False, "err": "too large"}
                self._nat_prune()
                if self.relay_bytes + n > RELAY_BYTES or k not in self.nat: return {"ok": False, "err": "busy"}
                self.nat[k]["seen"] = time.time(); self.nat[k]["q"].append({"id": rid, "req": inner})
                self.relay_bytes += n
                return {"ok": True}
            if op == "relay_resp" and self.is_tracker:                        # the NAT relay's answers come back
                k, e = self._nat_entry(req)
                if not e or not e["auth"]: return {"ok": False, "err": "unknown relay"}
                e["seen"] = time.time()
                for it in (req.get("results") or [])[:8]:
                    if not isinstance(it, dict): continue
                    rid, resp = it.get("id"), it.get("resp")
                    if not isinstance(rid, str) or not 8 <= len(rid) <= 32 or not isinstance(resp, dict): continue
                    try: resp = json.loads(json.dumps(resp))                  # plain JSON only on the way back
                    except Exception: continue
                    if len(json.dumps(resp)) > MAX_RELAY_RESP: resp = {"ok": False, "err": "too large"}
                    n = len(json.dumps(resp))
                    old = self.results.get(rid)
                    if old: self.relay_bytes -= old["n"]
                    self.results[rid] = {"resp": resp, "ts": time.time(), "ev": old["ev"] if old else asyncio.Event(), "n": n}
                    self.relay_bytes += n; self.results[rid]["ev"].set()
                return {"ok": True}
            if op == "relay_result" and self.is_tracker:                      # the asking peer collects (long-poll)
                rid = req.get("id")
                if not isinstance(rid, str) or not 8 <= len(rid) <= 32: return {"ok": False, "err": "bad"}
                v = self.results.get(rid)
                if v is None:
                    try: wait = min(max(int(req.get("wait") or 0), 0), 5)
                    except (TypeError, ValueError): wait = 0
                    if wait <= 0: return {"ok": True, "done": False}
                    v = self.results[rid] = {"resp": None, "ts": time.time(), "ev": asyncio.Event(), "n": 0}
                    try: await asyncio.wait_for(v["ev"].wait(), wait)
                    except asyncio.TimeoutError: pass
                    v = self.results.get(rid)
                    if not v or v["resp"] is None:                           # still nothing: drop the placeholder
                        if v: self.results.pop(rid, None)
                        return {"ok": True, "done": False}
                if v["resp"] is None: return {"ok": True, "done": False}     # another waiter owns this id
                self.relay_bytes -= v["n"]; resp = v["resp"]; self.results.pop(rid, None)
                return {"ok": True, "done": True, "resp": resp}
            if self.directory_only and op in ("put", "fetch", "put_chunk", "get_chunk"): return {"ok": False, "err": "directory only"}
            if op == "put":
                box = req["box"]
                if len(b64d(box)) != 32: return {"ok": False, "err": "bad box"}
                if self.accept is not None and not self.accept(box): return {"ok": False, "err": "refused"}
                blob = base64.b64decode(req["blob"], validate=True)
                if len(blob) > MAX_BLOB: return {"ok": False, "err": "quota"}
                if self._disk_mail:                        # disk relay: evict-oldest instead of refuse,
                    if self.mail.count(box) >= MAX_BOX: return {"ok": False, "err": "mailbox full"}
                    self.mail.put(box, blob)
                    return {"ok": True}
                if self.mail_bytes + len(blob) > self.max_store:
                    self._mail_gc()            # expired mail held RAM forever: reclaim it before refusing
                    if self.mail_bytes + len(blob) > self.max_store: return {"ok": False, "err": "quota"}
                lst = self.mail.setdefault(box, [])
                if len(lst) >= MAX_BOX: return {"ok": False, "err": "mailbox full"}
                lst.append((time.time(), blob)); self.mail_bytes += len(blob); return {"ok": True}
            if op in ("gx", "gxget", "gxput"): return self._gossip(op, req)
            if op == "fetch":
                qs = req["reqs"]
                if not isinstance(qs, list) or len(qs) > 64: return {"ok": False, "err": "bad"}
                out = {}
                for q in qs:      # a bad signature is silently skipped: no oracle for "does this box exist"
                    if self._auth(q["box"], q["ts"], q["nonce"], q["sig"]):
                        out[q["box"]] = [base64.b64encode(b).decode() for b in self.take(q["box"])]
                return {"ok": True, "blobs": out}
            if self.directory_only and not self.chan_store and op in ("chan_put", "chan_meta", "chan_get"): return {"ok": False, "err": "directory only"}
            if op == "put_chunk" and self.store_chunks:
                blob = base64.b64decode(req["blob"], validate=True)
                if len(blob) > MAX_BLOB: return {"ok": False, "err": "quota"}
                h = hashlib.sha256(blob).hexdigest()
                if h not in self.chunks and self.chunk_bytes + len(blob) > self.max_store:
                    self._chunk_gc()           # old chunks never expired: reclaim before refusing
                    if self.chunk_bytes + len(blob) > self.max_store: return {"ok": False, "err": "quota"}
                if h not in self.chunks: self.chunks[h] = blob; self.chunk_bytes += len(blob)
                self.chunk_ts[h] = time.time()
                return {"ok": True, "h": h}
            if op == "get_chunk":
                b = self.chunks.get(req["h"])
                if b is not None: self.chunk_ts[req["h"]] = time.time()   # in active use: not garbage
                return {"ok": b is not None, "blob": base64.b64encode(b).decode() if b else None}
            if op == "chan_put": return self._chan_put(req)
            if op == "chan_meta":
                ch = self.chans.get(req.get("id"))
                m = ch.get("meta") if ch else None
                return {"ok": True, "meta": base64.b64encode(m).decode() if m else None,
                        "rot": self._chan_rot_out(ch)}                        # v31: key hand-over chain
            if op == "chan_get": return self._chan_get(req)
            if op == "proxy": return await self._proxy(req, peer)
            if op == "onion": return await self._onion(req, peer)      # v30: a request sealed to OUR key
            return {"ok": False, "err": "unknown op"}
        except Exception:
            return {"ok": False, "err": "bad request"}

    # -- gossip: the swarm syncing with itself (v24). The DIALER drives everything over one outbound
    # connection - a NAT'd relay gossips exactly like it polls. Only sealed blobs move; their sha256
    # is the contract, so neither side can hand the other junk. Every op is bounded and rate-limited.
    def _gossip(self, op, req):
        if self.directory_only or self.accept is not None:      # no storage / stores only its own boxes:
            return {"ok": False, "err": "no storage"}            # this node does not carry for others
        if op == "gx":                                          # hello: summaries of the boxes I hold
            boxes = req.get("boxes")
            if not isinstance(boxes, list) or len(boxes) > GX_MAX_BOXES: return {"ok": False, "err": "bad"}
            # v29 mesh: the hello may carry the dialer's relay addresses + tracker codes; the node
            # behind this server absorbs them (its callback is bound by Node.__init__). The server
            # itself never keeps a map - it just forwards the hello's payload to the owner.
            cb = getattr(self, "gx_absorb", None)
            if cb:
                try: cb(req)
                except Exception: pass
            mine = [[box, self.mail.count(box) if self._disk_mail else len(self.mail.get(box, []))]
                    for box in self.mail][:GX_MAX_BOXES]
            random.shuffle(mine)
            # v29 mesh: hand the peer a sample of OUR relay list too (the swarm shares its maps the
            # way it shares mail). Entries were public-filtered when they were learned; the mesh
            # caller filters again on ingest. Bounded, and only relays that carry mail answer gx.
            now = time.time()
            ads = [[h, p, s] for (h, p), (s, t) in self.peers.items() if now - t < self.peer_ttl][:GX_MAX_ADS]
            return {"ok": True, "boxes": mine, "store": not self.directory_only, "ads": ads}
        if op == "gxget":                                       # the peer pulls blobs of one box it lacks
            box = req.get("box")
            try:
                if len(b64d(box)) != 32: return {"ok": False, "err": "bad box"}
            except Exception: return {"ok": False, "err": "bad box"}
            have = req.get("have")
            if not isinstance(have, list) or len(have) > GX_MAX_HAVE \
                    or not all(isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h) for h in have):
                return {"ok": False, "err": "bad"}
            try: cap = min(int(req.get("max") or GX_MAX_BYTES), GX_MAX_BYTES)
            except (TypeError, ValueError): cap = GX_MAX_BYTES
            entries = self.mail.shas(box) if self._disk_mail else \
                [(t, hashlib.sha256(b).hexdigest()) for t, b in self.mail.get(box, [])]
            blob_of = (lambda sha: self.mail.blob(sha)) if self._disk_mail else \
                {hashlib.sha256(b).hexdigest(): b for _, b in self.mail.get(box, [])}.get
            out, n = [], 0                                      # oldest first: FIFO delivery order survives
            for t, sha in sorted(entries):
                if sha in have: continue
                b = blob_of(sha)
                if b is None: continue
                out.append([sha, base64.b64encode(b).decode()]); n += len(b)
                if len(out) >= GX_MAX_BLOBS or n >= cap: break
            return {"ok": True, "blobs": out}
        if op == "gxput":                                       # the peer hands me blobs of one box I should hold
            box = req.get("box")
            try:
                if len(b64d(box)) != 32: return {"ok": False, "err": "bad box"}
            except Exception: return {"ok": False, "err": "bad box"}
            if self.accept is not None and not self.accept(box): return {"ok": False, "err": "refused"}
            blobs = req.get("blobs")
            if not isinstance(blobs, list) or len(blobs) > GX_MAX_BLOBS: return {"ok": False, "err": "bad"}
            have = {sha for _, sha in (self.mail.shas(box) if self._disk_mail else
                    [(t, hashlib.sha256(b).hexdigest()) for t, b in self.mail.get(box, [])])}
            cnt = self.mail.count(box) if self._disk_mail else len(self.mail.get(box, []))
            if cnt >= MAX_BOX: return {"ok": False, "err": "mailbox full"}
            got = 0
            for it in blobs:
                if not isinstance(it, list) or len(it) != 2: continue
                sha, bl = it
                if not isinstance(sha, str) or len(sha) != 64 or sha in have: continue
                try:
                    blob = base64.b64decode(bl, validate=True)
                except Exception: continue
                if len(blob) > MAX_BLOB or hashlib.sha256(blob).hexdigest() != sha: continue   # hash is the contract
                if self._disk_mail: self.mail.put(box, blob)   # fresh ts: the lifetime refreshes at every hop
                else:
                    if self.mail_bytes + len(blob) > self.max_store:
                        self._mail_gc()
                        if self.mail_bytes + len(blob) > self.max_store: break
                    lst = self.mail.setdefault(box, []); lst.append((time.time(), blob)); self.mail_bytes += len(blob)
                have.add(sha); got += 1
                cnt = self.mail.count(box) if self._disk_mail else len(self.mail.get(box, []))
                if cnt >= MAX_BOX: break
            return {"ok": True, "got": got}
        return {"ok": False, "err": "bad"}

    # -- channels (public boards keyed by handle hash; blobs are opaque here)
    def _chan_ok(self, cid):
        """Channel address = sha256('nexus-channel|'+handle) as 64 hex chars. The server only ever
        sees this hash: it cannot list channels nor tie a fetch to a name."""
        return isinstance(cid, str) and len(cid) == 64 and all(c in "0123456789abcdef" for c in cid)

    def _chan_rot_out(self, ch):
        return [(r or {}) for r in (ch.get("rot") or [])] if ch else []

    def _chan_put_rot(self, cid, ch, blob):
        """v31: a signed key hand-over (old key -> new key, both signatures). Unlike posts this is
        PUBLIC by nature, so the server verifies it before storing: a hostile client cannot fill
        the rotation log with junk, and a rotation that does not chain onto the CURRENT key
        (the last accepted record's new key, or the meta's key if none yet) is refused. The
        record is then served with chan_meta / chan_get, so subscribers - including ones that
        were offline during the rotation - can bridge their pinned key to today's signing key."""
        if ch.get("meta") is None: return {"ok": False, "err": "no meta"}     # rotate only an existing channel
        try: rec = json.loads(blob)
        except Exception: return {"ok": False, "err": "bad json"}
        if not isinstance(rec, dict): return {"ok": False, "err": "bad rotation"}
        if any(r.get("n") == rec.get("n") and r.get("o") == rec.get("o") for r in ch["rot"]):
            return {"ok": True, "dup": True}                                   # replayed record: idempotent
        last = (ch["rot"][-1]["n"] if ch["rot"] else None)
        if last is None:
            try: last = json.loads(ch["meta"]).get("p")
            except Exception: last = None
        if not last or verify_channel_rotation(rec, cid, expect_old=last) is None:
            return {"ok": False, "err": "bad rotation"}
        if len(ch["rot"]) >= MAX_CHAN_ROTS: return {"ok": False, "err": "rot full"}
        ch["rot"].append(rec)
        return {"ok": True}

    def _chan_put(self, req):
        cid, kind = req.get("id"), req.get("kind")
        if not self._chan_ok(cid) or kind not in ("meta", "post", "rotate"): return {"ok": False, "err": "bad"}
        try: blob = base64.b64decode(req.get("blob", ""), validate=True)
        except Exception: return {"ok": False, "err": "bad blob"}
        cap = MAX_CHAN_META if kind == "meta" else (MAX_CHAN_ROT if kind == "rotate" else MAX_CHAN_POST)
        if len(blob) > cap or self.chan_bytes + len(blob) > self.max_store: return {"ok": False, "err": "quota"}
        ch = self.chans.setdefault(cid, {"meta": None, "posts": [], "bytes": 0, "rot": []})
        if kind == "rotate": return self._chan_put_rot(cid, ch, blob)
        if kind == "meta":
            if ch["meta"] is None:                                           # first writer wins: no channel takeover
                ch["meta"], self.chan_bytes, ch["bytes"] = blob, self.chan_bytes + len(blob), ch["bytes"] + len(blob)
                return {"ok": True, "first": True}
            # the pinned owner may update its own meta: same signing key + strictly newer ts (or a
            # different body within the same second), valid signature. Replays are idempotent;
            # anything else (new key, older ts, forged) is ignored.
            try:
                om, nm = json.loads(ch["meta"]), json.loads(blob)
                # v31: the CURRENT key is the last accepted rotation's new key (or the meta's key
                # when the channel never rotated) - so after a signed hand-over the owner updates
                # its meta with the NEW key, while a stranger's key is still ignored.
                cur = (ch["rot"][-1].get("n") if ch.get("rot") else None) or om.get("p")
                same_owner = cur == nm.get("p")
                same_body = json.dumps(om, sort_keys=True) == json.dumps(nm, sort_keys=True)
                newer = int(nm.get("ts", 0)) > int(om.get("ts", 0))
                equiv = int(nm.get("ts", 0)) == int(om.get("ts", 0)) and not same_body
            except Exception:
                same_owner = same_body = newer = equiv = False
            if same_owner and same_body: return {"ok": True, "first": False, "same": True}
            if not same_owner or not (newer or equiv) or verify_channel_meta(nm) is None:
                return {"ok": True, "first": False}
            self.chan_bytes += len(blob) - len(ch["meta"]); ch["bytes"] += len(blob) - len(ch["meta"])
            ch["meta"] = blob
            return {"ok": True, "first": True, "upd": True}
        try: seq = int(req.get("seq"))
        except (TypeError, ValueError): return {"ok": False, "err": "bad"}
        if not 0 <= seq < 2 ** 31 or any(s == seq for s, _, _ in ch["posts"]): return {"ok": True, "dup": True}
        ch["posts"].append((seq, time.time(), blob)); ch["posts"].sort(key=lambda x: x[0])
        ch["bytes"] += len(blob); self.chan_bytes += len(blob)
        while len(ch["posts"]) > MAX_CHAN_POSTS or ch["bytes"] > MAX_CHAN_BYTES:      # drop the oldest
            s, _, b = ch["posts"].pop(0); ch["bytes"] -= len(b); self.chan_bytes -= len(b)
        return {"ok": True}

    def _chan_get(self, req):
        cid = req.get("id")
        if not self._chan_ok(cid): return {"ok": False, "err": "bad"}
        try: since, limit = int(req.get("since", 0)), min(int(req.get("limit", 100)), 100)
        except (TypeError, ValueError): return {"ok": False, "err": "bad"}
        ch = self.chans.get(cid)
        posts = [(s, b) for s, _, b in (ch["posts"] if ch else []) if s > since][:limit]
        return {"ok": True, "posts": [(s, base64.b64encode(b).decode()) for s, b in posts],
                "meta": base64.b64encode(ch["meta"]).decode() if ch and ch["meta"] else None,
                "rot": self._chan_rot_out(ch)}                                # v31: key hand-over chain

    # -- v25: channel-privacy proxy. The asker's interest in a channel (which channel it polls,
    # posts to, or looks up) is chat identity. A direct request to the tracker couples that
    # identity to the asker's IP in the tracker's eyes. Routing the request through a relay
    # breaks that coupling: the tracker sees the relay's IP, the relay sees the asker's IP +
    # the channel hash. The relay is one peer among many (the asker rotates relays), so no
    # single party holds both the IP and the channel identity. Only channel ops are proxied:
    # mailboxes are random per-contact keys (not the user's identity), so put/fetch do NOT
    # couple the IP to the chat identity and stay direct.
    # v26 added put/fetch (mailbox pseudonyms are long-term behavioural fingerprints).
    # v29 added put_chunk/get_chunk (a chunk hash is a pseudonym too: "this IP uploaded /
    # fetched chunk H" joins two participants of a file transfer) and v27 "proxy" itself.
    _PROXY_OPS = ("chan_get", "chan_meta", "chan_put", "put", "fetch", "put_chunk", "get_chunk", "proxy", "onion")
    _PROXY_MAX_DEPTH = 2          # v27: a relay may forward a proxy to another relay at most once

    async def _onion(self, req, peer):
        """v30: unseal a request that was encrypted to OUR static key and answer it sealed. Only the ops a
        proxy may carry are accepted inside (never join / peers / relay_*): an onion is a hiding place for the
        request's CONTENT, not a new way to reach admin ops. The relay that carried it saw only opaque bytes."""
        try: inner, sk = onion.unseal(self.static, self.spub, req)
        except Exception: return {"ok": False, "err": "bad onion"}
        if not isinstance(inner, dict) or inner.get("op") not in self._PROXY_OPS or inner.get("op") == "onion":
            return {"ok": False, "err": "bad onion"}
        return {"ok": True, "oc": onion.seal_response(sk, await self.handle(inner, peer))}

    async def _proxy(self, req, peer):
        if not self.can_proxy: return {"ok": False, "err": "not a relay"}
        target = req.get("target")
        inner = req.get("req")
        if not isinstance(target, list) or len(target) not in (2, 3):
            return {"ok": False, "err": "bad target"}
        host, port = target[0], target[1]
        key = target[2] if len(target) == 3 else None
        if not isinstance(host, str) or len(host) > 255 or not isinstance(port, int) or not 0 < port < 65536:
            return {"ok": False, "err": "bad target"}
        if key is not None and not (isinstance(key, str) and len(key) == 64
                                   and all(c in "0123456789abcdef" for c in key)):
            return {"ok": False, "err": "bad key"}
        if not isinstance(inner, dict) or inner.get("op") not in self._PROXY_OPS:
            return {"ok": False, "err": "not a channel op"}
        # v27: depth cap. A nested proxy (inner.op == "proxy") is allowed up to _PROXY_MAX_DEPTH
        # hops, then the chain must terminate with a leaf op (chan_*, put, fetch). Without this
        # cap a hostile asker could build an arbitrarily long proxy chain to amplification-flood
        # the swarm, or to probe addresses through us. The depth field is set by the asker and
        # decremented by each relay; a relay refuses to forward a nested proxy at depth 0.
        depth = int(req.get("depth") or 0)
        if inner.get("op") == "proxy" and depth <= 0:
            return {"ok": False, "err": "depth exceeded"}
        # never forward to ourselves (a loop) and never forward to a private/loopback address
        # unless we ourselves are on a private network (LAN test / single-machine test): an
        # open relay on the internet must not be turned into an arbitrary-port scanner.
        if port == self.port and _ip_eq(host, self.host, self.host):
            return {"ok": False, "err": "loop"}
        if not self._proxy_target_ok(host):
            return {"ok": False, "err": "bad target"}
        addr = (host, port, key.lower()) if key else (host, port)
        try:
            self.proxy_reqs += 1
            # Use the Node's own SOCKS proxy if it set one on us (so a censored relay still reaches
            # the tracker through its tunnel). False = direct, None = global PROXY, tuple = that proxy.
            r = await wire.request(addr, inner, timeout=10, proxy=getattr(self, "_wire_proxy", False))
            return {"ok": True, "resp": r}
        except Exception:
            return {"ok": False, "err": "proxy failed"}

    def _proxy_target_ok(self, host):
        """An internet relay forwards only to public addresses: a stranger must not use us as a
        scanner of their own LAN. A relay on a private network (test / LAN) may forward to
        private addresses - the LAN is the whole point there. `allow_private` is set by the
        Node when the tracker itself is private (a LAN test)."""
        if getattr(self, "_allow_private_proxy", False): return True
        try:
            a = ipaddress.ip_address(host)
            return not (a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_reserved)
        except ValueError:
            return False
