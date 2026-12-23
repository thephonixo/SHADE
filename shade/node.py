"""A S.H.A.D.E node: client + embedded server. Encrypts before anything leaves the process.

Identity model: a user's identity (keys / id) exists only inside end-to-end encrypted payloads and on the
user's own disk. Servers see: anonymous Noise connections, random mailbox keys, sealed blobs, chunk
hashes. Contacts are exchanged as self-signed cards (QR / link), never through a directory."""
import asyncio, base64, collections, hashlib, ipaddress, json, math, os, random, re, socket, struct, time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from .crypto import (Channel, CryptoError, Identity, b64d, b64e, make_card, parse_card,
                     HANDLE_RE, MAX_AVATAR_B64, MAX_CHAN_AVATAR_B64, chan_post_chain_hash, channel_post_ok,
                     channel_post_sig, make_channel_code, make_channel_meta, make_channel_rotation,
                     make_profile, parse_channel_code, verify_channel_meta, verify_channel_rotation,
                     verify_profile)
from . import nat as natmap, onion
from .dht import closest, node_id
from .lsd import Lsd
from .noise import pub_of
from .server import MAX_CHAN_POST, Server, MAX_BOX, MAX_BLOB
from .store import Store, STATE_LOGN
from .wire import connect, request

CHUNK = 128 * 1024
K = 3                                   # replication factor on relays (storing trackers are used too)
K_OFFLINE = 16                          # no tracker confirmed storing (down / switches off): the swarm itself
                                        # carries the mail - put it on many more relays, so the recipient finds it
POLL_OFFLINE = 24                       # ...and polling covers even more relays than sending: the recipient's
                                        # relay list may differ a little from the sender's, polling wide beats that
POLL_WIDEN_EVERY = 10                   # every Nth poll round asks EVERY relay we know (not just the closest
POLL_WIDEN_MAX = 48                     # 24) - heals two relay lists that drifted apart while offline
DELIVER_WIDE_AFTER = 3                  # outbox tries after which a send widens past the closest K_OFFLINE
DELIVER_ALL_AFTER = 6                   # ...and after which it tries every relay it knows (capped)
GX_EVERY = 45                           # seconds between gossip rounds: the swarm syncing with itself
GX_BOXES = 96                           # mailbox summaries one gossip hello carries (each direction)
GX_PULL, GX_PUSH = 4, 4                 # boxes pulled from / pushed to one peer per round
GX_BLOBS = 32                           # blobs per pull / push batch
GX_BYTES = 512 * 1024                   # blob bytes per pull / push batch
MAX_TRACKERS = 100                      # a client may use up to this many trackers at once
POLL_TRACKERS = 8                       # trackers asked for mail per poll round (rotates through all of them)
PUT_WAIT = 8                            # a send returns after this many acks; the rest finish in the background
CHUNK_TRACKERS = 3                      # file chunks go to the 3 rendezvous-closest trackers (+ relays), not all 100
CONC = 16                               # max simultaneous tracker connections
MAX_KNOWN = 400                         # relay addresses remembered
BRIDGE_POOL_MAX = 50                    # learned bridges kept (and passed on)
CACHE_MAX, CACHE_AGE = 120, 14 * 86400   # relays kept on disk for the next start (no tracker needed to find them again)
# v29 ghost mode: the "no dictator can ever join IP <-> chat identity" setting. Every request that
# carries ANY identity-coupled payload (a mailbox key, a box hash, a channel hash, a chunk hash)
# rides at least one random relay - and, with the two relays two-hop gives, no single party holds
# both our IP and the request. Direct dials to TRACKERS carry only the identity-free bootstrap
# `peers` request, and only while we know no relay at all. Nothing is announced: no join, no probe,
# no punch registration, so no server ever holds "IP + transport key" for a ghost either.
# v33 THE MANDATE: since v33 the applications (start.py / web page / run_client.py) pin ghost AND
# hive ON for every user and refuse every opt-out - relay participation is mandatory (a network
# where everyone may stop relaying runs out of mailboxes and dies) and the IP<->identity link is
# never acceptable (that is the one thing ghost exists to prevent). The Node API keeps the two
# flags so the protocol mechanics stay testable and embeddable; no shipped entrance honours
# "off" any more.
GX_MESH_PEERS = 3                        # mesh mode: relays sync with this many peers per gossip round
GX_ADS = 12                              # relay addresses one mesh gossip hello carries (each direction)
GX_TRKS = 8                              # tracker codes one mesh gossip hello carries
LEARNED_MAX = 24                         # tracker codes learned from the mesh (RAM only - never saved)
LEARNED_AGE = 24 * 3600                  # ...and trusted for at most a day
class FetchError(Exception): pass


def friendly(ex):
    """(code, plain sentence) for a network error: what a normal user sees instead of 'no relay accepted the message - trackers up 0/1,...'.
    The technical line stays available (str(ex)) for the console and bug reports. The page translates by code."""
    s = str(ex or "")
    if isinstance(ex, FetchError): return "fetch", "The file could not be downloaded right now. Try again in a minute."
    if "no relay accepted" in s or "chunk upload" in s:
        return "no_route", "Couldn't reach the network right now. If this keeps happening, get a bridge link from a friend and paste it in Settings."
    return "conn", "Connection problem. Check your internet and try again."

_TRACKER_RE = re.compile(r"^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+):(\d{1,5})#([0-9a-fA-F]{64})$")

def tracker_code(t):
    """(host, port, key) -> 'host:port#key'"""
    h = f"[{t[0]}]" if ":" in t[0] else t[0]
    return f"{h}:{t[1]}" + (f"#{t[2]}" if len(t) > 2 and t[2] else "")

def parse_trackers(text):
    """Free text (codes separated by spaces / commas / lines; lines starting with # are comments)
    -> ([(host, port, key), ...] without duplicates, [invalid tokens]). A tracker key is mandatory: it pins the server."""
    ok, bad, seen = [], [], set()
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        for tok in re.split(r"[,;\s]+", line):
            if not tok: continue
            m = _TRACKER_RE.match(tok)
            if not m or not 0 < int(m.group(2)) < 65536: bad.append(tok[:80]); continue
            t = (m.group(1).strip("[]").lower(), int(m.group(2)), m.group(3).lower())
            if (t[0], t[1]) not in seen: seen.add((t[0], t[1])); ok.append(t)
    return ok, bad

def _tk(t): return (t[0], int(t[1]))            # a tracker's identity = host:port

def _norm_trackers(t):
    """None | one tuple | list of tuples -> list of tuples (no duplicates)"""
    if not t: return []
    if isinstance(t[0], str): t = [t]
    out, seen = [], set()
    for x in t:
        x = tuple(x)
        if _tk(x) not in seen: seen.add(_tk(x)); out.append(x)
    return out

def safe_name(name: str) -> str:
    n = re.sub(r"[^\w.\- ]", "_", os.path.basename(str(name))).lstrip(".")[:100] or "file"
    if n.lower().rsplit(".", 1)[-1] in {"exe", "bat", "cmd", "com", "scr", "ps1", "vbs", "js", "msi", "lnk", "jar", "sh"}:
        n += ".blocked"          # never auto-executable
    return n

MAX_CHAN_FILE = 800 * CHUNK                    # fits a file manifest inside one 64 KB channel post

OUTBOX_MAX = 200                        # undelivered envelopes queued on disk (the 'send anyway' queue)
OUTBOX_AGE = 30 * 86400                 # ...retried for a month; every retry re-puts, so relay TTLs stay fresh
OUTBOX_BATCH = 4                        # queue entries flushed per poll round (poll runs every ~2 s)
QUEUEABLE = ("m", "f", "gm", "gf")       # real content (1:1 + group messages/files): queued when nothing accepts
                                        # it now. Ephemeral things (typing, receipts, reactions, profile) still fail loud.
TTL_ALLOWED = {30, 300, 3600, 86400}          # self-destruct timers (seconds): 30s / 5m / 1h / 1d
MAX_RX_PER_MSG = 16                            # distinct emoji per message
MAX_RX_PER_EMOJI = 30                          # distinct reactors per emoji
MAX_Q_PREVIEW = 160                            # reply-quote preview chars

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

def _q_ok(q):
    """Validate a reply-quote riding on a message; returns the cleaned copy or None."""
    if not isinstance(q, dict): return None
    i, x = q.get("i"), q.get("x")
    if not isinstance(i, str) or not 1 <= len(i) <= 64: return None
    if not isinstance(x, str): return None
    return {"i": i, "x": x.strip()[:MAX_Q_PREVIEW]}

def _ttl_ok(t):
    """Validate a self-destruct timer; 0 / None means off."""
    if t in (None, "", 0): return 0
    try: t = int(t)
    except (TypeError, ValueError): return 0
    return t if t in TTL_ALLOWED else 0

def _rx_ok(e):
    """A reaction emoji: short, no control characters."""
    return isinstance(e, str) and 1 <= len(e) <= 8 and not any(ord(ch) < 32 for ch in e)

def _mf_hash(m: dict) -> str:
    """Canonical hash of a file manifest - what the channel signature binds."""
    return hashlib.sha256(json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

def _man_ok(m):
    """Validate a file manifest received inside a channel post; returns the cleaned copy or None.
    Only well-formed manifests survive, so the signed hash (see channel_post_sig) is computed over
    exactly the fields that will be used to download the file."""
    if not isinstance(m, dict): return None
    name, sha, key, chunks = m.get("name"), m.get("sha256"), m.get("key"), m.get("chunks")
    if not isinstance(name, str) or not 1 <= len(name) <= 200: return None
    if not isinstance(sha, str) or not _HEX64.match(sha): return None
    if not isinstance(key, str): return None
    try:
        if len(b64d(key)) != 32: return None
        size = int(m.get("size"))
    except (CryptoError, TypeError, ValueError): return None
    if not 1 <= size <= MAX_CHAN_FILE: return None
    if not isinstance(chunks, list) or not 1 <= len(chunks) <= 800: return None
    if not all(isinstance(c, str) and _HEX64.match(c) for c in chunks): return None
    ads = m.get("providers", [])
    if not isinstance(ads, list) or len(ads) > 4: return None
    for a in ads:
        if not (isinstance(a, list) and len(a) == 3 and isinstance(a[0], str) and len(a[0]) <= 255
                and isinstance(a[1], int) and 0 < a[1] < 65536 and isinstance(a[2], str) and _HEX64.match(a[2])):
            return None
    return {"name": name, "size": size, "sha256": sha, "key": key, "chunks": list(chunks),
            "providers": [list(a) for a in ads]}

def _w(p, b):
    with open(p, "wb") as f: f.write(b)
def _r(p):
    with open(p, "rb") as f: return f.read()
def _nonce(i): return b"\x00" * 8 + struct.pack(">I", i)

def _ed_raw(k): return b64e(k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
def _ed_load(s): return Ed25519PrivateKey.from_private_bytes(b64d(s))
def _ed_pub(k): return b64e(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
def _hexkey(s): return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


class Node:
    def __init__(self, ident, tracker, serve=True, host="127.0.0.1", port=0, relay=False, store=None, proxy=None,
                 isolate=True, advertise_host=None, advertise_port=None, allow_private=False, static=None,
                 add_trackers=None, poll_trackers=POLL_TRACKERS, unlisted=False, lsd=False, lsd_opts=None, peers_per_ip=8, upnp=True, bridge=False,
                 ram_only=False, obfs=False, cover_traffic=False, cover_kbps=4, rotate_static=False,
                 two_hop=False, ghost=False, mesh=False, invite_code="", tls=False, tls_sni="", hive=False,
                 chan_jitter=0):     # lsd: the apps switch it on, tests stay isolated; v31: seconds of random send delay
        """tracker: one (host, port, key) tuple or a list of them (the defaults, e.g. shipped with the app).
        add_trackers: extra ones the user chose. Both together are limited to MAX_TRACKERS.

        v26 privacy surface:
          * proxy: SOCKS5 (host, port). When set, the node is mailbox-only (no listening socket), every
                   outbound connection rides the tunnel, and the tracker / peers never see our IP.
          * ram_only: state and settings stay in RAM; nothing is written to disk after start.
          * obfs: wrap the Noise wire in a simple obfuscation layer (random handshake bytes + per-
                   connection XOR keystream + fixed-size frame padding). Defeats size-pattern DPI.
          * cover_traffic: emit a steady low-rate stream of dummy mailbox puts + fetches so the timing
                   of real sends is lost in the noise. Burns `cover_kbps` (1..64) kilobits per second.
          * rotate_static: generate a fresh static (server Noise) key per launch instead of persisting
                   the one from the saved state. Breaks the cross-session link a tracker could make.

        v27 privacy surface (added):
          * two_hop: route every proxied request (channel + mailbox ops) through TWO random relays
                   instead of one. The first relay sees only the second relay's IP; the second relay
                   sees the first relay's IP + the channel/box hash; the tracker sees only the second
                   relay's IP. No single party holds both your IP and your request. Costs an extra
                   hop of latency per request. Implemented as a nested proxy: client -> relay A ->
                   relay B -> target. The server's _PROXY_OPS now includes "proxy" itself (with a
                   depth cap of 2) so a relay can forward a proxy request to another relay.
          * invite_code: a short string an invite-only tracker demands before handing out bridges.
                   Sent in every `peers` request as the `inv` field. Trackers that are not
                   invite-only ignore it. Trackers that are invite-only return no bridges (and no
                   peer list, if the operator chose `--invite-only-strict`) without it.

        v29 privacy surface (added):
          * ghost: the "no dictator can ever join IP <-> chat identity" switch. No listening
                   socket, no announce (the tracker never learns our IP + transport key), every
                   identity-coupled request (put / fetch / chan_* / put_chunk / get_chunk /
                   tracker peers) rides at least one random relay, two-hop is forced on, and no
                   IP is kept or shared anywhere: cards and envelopes carry no address and
                   incoming addresses are dropped. One honest exception: while we know NO relay
                   at all, the identity-free bootstrap `peers` request goes direct (it links an
                   IP to "runs SHADE", never to a chat identity).
                   v33: every shipped entrance (start.py, the web page, run_client.py) pins this
                   ON - it is a rule now, not a preference. The flag survives for tests/embedding.
          * mesh: the meshtastic-style swarm mode for a national-internet blackout. Relays gossip
                   with up to GX_MESH_PEERS peers per round (not just when no tracker answers -
                   always), and the hello carries relay addresses AND tracker codes, so the swarm
                   re-builds its own directory: any one live relay re-seeds every survivor with
                   entrances, trackers and sealed mail."""
        self.ident, self.host, self.store = ident, host, store
        self.defaults, self.added, self.removed = _norm_trackers(tracker), _norm_trackers(add_trackers), []
        self.trackers, self._tstat, self._retry, self._cursor = [], {}, {}, 0
        self.poll_trackers, self._bg, self._sem_ = poll_trackers, set(), None
        self._rebuild_trackers()
        self.proxy, self.isolate, self.relay, self.allow_private = proxy, isolate, relay, allow_private
        # v29 ghost mode: the IP-unlinkability switch. A ghost node has NO listening socket (it can
        # never be listed, dialled back or punched), never announces (no join / probe ever carries
        # our IP + transport key to a tracker), routes every identity-coupled request (put, fetch,
        # channel ops, chunk ops, tracker `peers`) through at least one random relay, and keeps no
        # IP anywhere on disk: cards and envelopes are built WITHOUT our address and incoming
        # addresses are dropped on ingest. Ghost also forces two-hop, so no single relay holds
        # both our IP and a request. The bootstrap `peers` request (only while we know no relay
        # at all) is the one direct tracker dial - it carries no identity payload of any kind.
        self.ghost, self.mesh = bool(ghost), bool(mesh)
        # v30 HIVE: "everybody helps carry the network, like a Meshtastic mesh - but an IP is never a person".
        # A hive node is a ghost for everything that belongs to YOU (cards, envelopes, mailbox / channel /
        # chunk / tracker requests all ride two OTHER relays, no address on cards / envelopes / manifests /
        # disk) AND a relay for everybody else's traffic, under a transport key that is generated fresh each
        # launch and is derived from nothing about your chat identity. The tracker therefore learns
        # "this IP is a relay with random key K" - never "this IP is that chat identity". The two roles never
        # touch: _relays()/_proxy_relays() exclude our own key, so our own requests are never served by our own
        # socket (a request leaving a LISTED IP would join the two).
        # v33: hive is the mandated configuration everywhere (ghost without hive = a freeloader whose
        # network dies if everyone copies him; no ghost at all = an IP pinned to a chat identity). The
        # applications refuse to start either of those; only tests may still construct them directly.
        self.hive = bool(hive) and self.ghost
        if self.hive: relay = self.relay = True
        # v31 channel-send jitter: a real channel post is published only after a random delay of
        # 0..chan_jitter seconds (and the entry shows as pending until then). A hostile observer
        # (or a tracker colluding with the ISP) can no longer line up 'the journalist typed at
        # 21:47' with 'a post hit the trackers at 21:47' - every post could equally have been
        # written up to `chan_jitter` seconds earlier, and cover traffic fills the gaps.
        self.chan_jitter = max(0, min(3600, int(chan_jitter or 0)))
        self._ghost_direct = 0                                # direct tracker dials ghost had to make (bootstrap only)
        self.learned = []                                     # mesh: tracker codes gossiped by relays - RAM only
        if proxy or (self.ghost and not self.hive): serve = False         # a listening socket would expose the real IP: mailbox-only behind a proxy
        self.advertise_host, self.advertise_port = advertise_host, advertise_port
        self.chan = Channel(ident)
        self.contacts, self.groups, self.history = {}, {}, []
        self.profile, self.channels, self.group_invites = None, {}, {}   # my profile / subscribed channels / pending invites
        self._chan_sync = 0.0
        self.intro = [Ed25519PrivateKey.generate()]          # intro mailbox key(s); newest first
        self.known = {}                                      # PEX: (host, port) -> (spub, last_seen)
        self.seeds = {}                                      # bridges / seeds the user gave us: (host, port) -> spub (never forgotten)
        self.unlisted = unlisted                             # bridge: reachable relay the tracker does NOT hand out
        self._lsd_on, self._lsd_opts, self._lsd, self._lsd_seen = lsd, lsd_opts or {}, None, {}   # same-network discovery
        self.nat_known = {}                                  # PEX: spub -> {"trk": (host, port), "seen"}  [NAT relays via a tracker]
        self._nat_proof = {}                                 # tracker key -> proof of our NAT-relay registration
        self._nat_relay_ok = {}                              # tracker key -> does it broker relay work? (join/peers flag)
        self.nat_map = None                                  # router port mapping (nat.py) - makes us a normal relay
        self.upnp = upnp                                     # user switch: may we ask our router to open a port?
        self.bridge = bridge                                 # volunteer: the tracker may hand OUR address out as a bridge
        self.bridge_pool = {}                                # (host, port) -> (spub, ts): bridges learned from trackers / relays, passed on
        self.seed_default = set()                            # bridges shipped with the app: used, but never saved in the user's state
        self._t0 = time.time()                               # when this node started (for the 'no way in' hint)
        self._map_last = 0.0
        self._lan_ip = self._detect_lan()
        self._punched = {}                                   # spub -> (Secure session, ts): NAT relays that dialled OUT to us
        self._punch_wait = {}                                # spub -> Future waiting for that relay's inbound dial
        self._punch_intent = {}                              # spub -> ts of our last punch request (authorises the takeover)
        self._punch_locks = {}                               # (trk, spub) -> asyncio.Lock: one request at a time per session
        self._punch_dialed = {}                              # (ip, port) -> ts: intro dedupe, we never dial-storm
        self._punch_out = set()                              # tasks serving sessions we dialled out (bounded)
        self._work_cursor = 0
        self.fails = collections.Counter()
        self._lan_auto = False                               # tracker AND our own address are private: a LAN test, accept LAN peers
        self._fail_ts = {}                                   # key -> time of the last failure (cool-down, see _bad)
        self.seen_blobs, self.seen_mids = collections.OrderedDict(), collections.OrderedDict()
        self.typing_in, self.read_in = {}, {}                 # ephemeral: peer typing / peer read-up-to per conv
        self.outbox = []                                      # undelivered mail: encrypted blobs + their mailbox,
                                                              # retried every poll round until a path accepts them
        self._put_errs = []                                   # refusals of the last _put_many (for the send error text)
        self._heal_ts = 0.0                                   # last 'no relay accepted' self-heal (throttle)
        self.rejected, self.advert, self._bx, self._todo = 0, [], None, []
        self._poll_n = 0                                       # poll rounds (widened every POLL_WIDEN_EVERY)
        self._gx_ts = 0.0                                      # last gossip round (the swarm syncing with itself)
        self._gx_stats = {"rounds": 0, "peers": 0, "pulled": 0, "pushed": 0}
        self._wan_ip, self._wan_ts = None, 0.0               # router WAN IP cache (only when a mapping exists)
        self._last_refresh = 0
        # v25 channel privacy: channel ops (which channel you read / post to / look up) are CHAT
        # IDENTITY. A direct request to the tracker couples that identity to your IP in the
        # tracker's eyes. Routing the request through a random relay breaks that coupling: the
        # tracker sees the relay's IP, the relay sees your IP + the channel hash. The relay is one
        # peer among many (we rotate), so no single party holds both your IP and your channel
        # identity. Mailboxes stay direct: a mailbox key is a random per-contact Ed25519 key,
        # NOT the user's identity, so put/fetch do NOT couple the IP to the chat identity.
        self._proxied_chan_reqs = 0                           # channel requests that went through a relay (tests)
        self._direct_chan_reqs = 0                            # channel requests that had to fall back to direct
        # v26: the same privacy upgrade applied to 1:1 mailbox ops (put / fetch). A mailbox key is
        # not chat identity, but it IS a long-term pseudonym: a tracker sees "this IP fetches box X"
        # every poll round, every day, for the same box - that IS a behavioural fingerprint. Routing
        # put / fetch through a random relay breaks that fingerprint exactly like v25 did for
        # channels: the tracker sees only the relay's IP. Direct (no relay known, or a SOCKS proxy
        # user whose IP is already hidden) is the fallback.
        self._proxied_mail_reqs = 0
        self._direct_mail_reqs = 0
        # v26 privacy surface flags - surfaced in /api/me so the page shows the user his mode.
        self.obfs = bool(obfs)
        self.cover_traffic = bool(cover_traffic)
        self.cover_kbps = max(1, min(64, int(cover_kbps or 4)))
        self._cover_sent = 0                                  # cover-traffic bytes emitted (status bar)
        self._cover_stop = asyncio.Event() if self.cover_traffic else None    # set => the cover loop exits
        # v27: two-hop routing. When ON, every proxied request (channel + mailbox ops) rides TWO
        # random relays instead of one. The first relay forwards to a second relay, which forwards
        # to the target. No single relay holds both your IP and your request. Costs an extra hop
        # of latency. Implemented via the nested-proxy protocol: the client wraps the inner request
        # in a proxy-to-relay-B, then wraps THAT in a proxy-to-relay-A. Relay A's _proxy method
        # recognises the nested "proxy" op and forwards it to relay B, which forwards the innermost
        # op to the target. The server's _PROXY_OPS list now includes "proxy" with a depth cap.
        # v29: ghost mode forces two-hop on - "no single party holds both your IP and your
        # request" is the whole point of ghost.
        if self.ghost: two_hop = True
        self.two_hop = bool(two_hop)
        self._two_hop_reqs = 0                               # counter for the status bar
        # v27: invite code. Sent in every `peers` request as the `inv` field. An invite-only
        # tracker returns no bridges (and no peer list, if strict) without the right code. The
        # operator distributes the code out-of-band to friends. Trackers that are NOT invite-only
        # ignore the field entirely.
        self.invite_code = str(invite_code or "").strip()
        # v26: rotate the static (server Noise) key per launch when asked. The static key is the
        # Noise identity of our embedded server - it is what a tracker uses to address NAT-relay
        # requests to us, and what bridges pin to. Keeping it across restarts is the one cross-
        # session link a tracker can exploit ("this is the same node as yesterday"). When
        # rotate_static is on we generate a fresh one EACH launch - even if the saved state has
        # one - at the cost of losing bridge / NAT-relay / punch persistence. The user opts in
        # for safety. (Without this the static key would survive a restart, and a tracker that
        # relays through us once and sees the same static key next week has linked the two sessions.)
        if rotate_static or self.hive:
            static = X25519PrivateKey.generate()       # hive: the relay key is NEVER the identity key and never survives a restart
        # v26 obfs: install the wire-layer mask so every connection made through wire.connect /
        # wire.accept carries the obfs envelope. Set the global flag here (the App instance runs
        # single-process, so a module global is fine - tests flip it back).
        from . import wire as _wire
        _wire.OBFS = bool(obfs)
        # v28 TLS camouflage: every connection is a REAL TLS session and the Noise protocol is
        # tunnelled inside it - the wire looks like ordinary HTTPS. The listener presents the
        # operator's certificate when one was configured, else a per-run self-signed one from
        # RAM. MITM protection stays with the pinned Noise key (host:port#KEY), never the cert.
        _wire.TLS = bool(tls)
        _wire.TLS_SNI = str(tls_sni or "").strip()
        # v28: trackers may demand proof-of-work before LISTING us as a relay (anti-Sybil).
        # _announce() solves the challenge transparently - one short CPU burst per join.
        self._pow_bits = {}
        _mail_dir = (store.path + ".mail") if (store and serve and not ram_only) else None     # v26: RAM-only keeps relay mail in memory
        self.local = Server(host, port, tracker=False, accept=None if relay else (lambda b: b in self._boxes()),   # capped by
                            static=static, store_chunks=relay, peers_per_ip=peers_per_ip,                     # bytes, not refusal
                            mail_dir=_mail_dir) if serve else None
        if self.local:
            self.local.peers = self.known
            self.local.bridges = self.bridge_pool            # we pass learned bridges on to anyone who asks us
            self.local.on_inbound = self._inbound            # punched sessions knock on OUR socket
            self.local.gx_absorb = self._gx_absorb           # v29 mesh: hello maps land with their owner
            # v25: when the node is on a private network (a LAN test, or the tracker itself is
            # private) our relay is allowed to forward channel requests to private addresses
            # (the LAN tracker). An internet relay forwards only to public addresses, so a
            # stranger cannot turn it into a port scanner of their own LAN.
            self.local._allow_private_proxy = bool(allow_private)
            # v25: a relay that itself sits behind a SOCKS5/Tor proxy uses it for the channel
            # proxy hop too (a censored relay still reaches the tracker through its tunnel).
            self.local._wire_proxy = proxy

    def _detect_lan(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: s.connect(("10.255.255.255", 1)); return s.getsockname()[0]      # no packet is sent
        except OSError: return "127.0.0.1"
        finally: s.close()

    # ---------------------------------------------------------------- persistence
    @classmethod
    def open(cls, path, password, tracker, logn=STATE_LOGN, **kw):
        """Load (or create) a node whose entire state lives in an encrypted file."""
        ram_only = bool(kw.pop("ram_only", False))
        st = Store(path, password, logn, ram_only=ram_only)
        if not st.exists():
            n = cls(Identity(), tracker, store=st, **kw); n.save(); return n
        d = st.load()
        n = cls(Identity.from_dict(d["ident"]), tracker, store=st,
                static=X25519PrivateKey.from_private_bytes(b64d(d["nsk"])) if d.get("nsk") else None, **kw)
        n.chan = Channel.from_dict(n.ident, d["chan"])
        n._restore_trackers(d.get("tk_added") or [], d.get("tk_removed") or [])
        n.contacts, n.groups, n.history = d["contacts"], d["groups"], d["history"]
        n.profile, n.channels, n.group_invites = d.get("profile"), d.get("channels") or {}, d.get("ginv") or {}
        n.intro = [_ed_load(k) for k in d["intro"]]
        n.seen_blobs = collections.OrderedDict((h, None) for h in d["seen"])
        n.seen_mids = collections.OrderedDict((h, None) for h in d["mids"])
        n._restore_cache(d.get("relays") or [], d.get("seeds") or [], d.get("bridges") or [])
        n.read_in = {k: v for k, v in (d.get("reads") or {}).items() if isinstance(k, str) and isinstance(v, int)}
        for e in (d.get("outbox") or [])[:OUTBOX_MAX]:                 # undelivered mail lives longer than one run
            try:
                to, box, blob, ts, tries, conv, mid = e
                if isinstance(to, str) and isinstance(box, str) and isinstance(blob, str) and isinstance(conv, str) \
                        and isinstance(ts, (int, float)) and isinstance(tries, int):
                    n.outbox.append({"to": to, "box": box, "blob": blob, "ts": int(ts), "tries": max(0, tries),
                                     "next": 0, "conv": conv, "mid": mid if isinstance(mid, str) else None})
            except (ValueError, TypeError): pass
        return n

    def _restore_cache(self, relays, seeds, bridges=()):
        """Relays seen in earlier sessions + the user's own bridges: a blocked tracker no longer means 'no network'."""
        now = time.time()
        for e in seeds[:50]:
            try:
                h, p, s = e
                if isinstance(h, str) and isinstance(p, int) and _hexkey(s): self.seeds[(h, p)] = s.lower(); self.known[(h, p)] = (s.lower(), now)
            except (ValueError, TypeError): pass
        for e in list(bridges)[:BRIDGE_POOL_MAX]:
            try:
                h, p, s, ts = e
                if isinstance(h, str) and isinstance(p, int) and _hexkey(s) and isinstance(ts, (int, float)) \
                        and now - ts < CACHE_AGE and self._public_ok(h):
                    self.bridge_pool[(h, p)] = (s.lower(), ts); self.known.setdefault((h, p), (s.lower(), ts))
            except (ValueError, TypeError): pass
        for e in relays[:CACHE_MAX]:
            try:
                h, p, s, ts = e
                if isinstance(h, str) and isinstance(p, int) and _hexkey(s) and isinstance(ts, (int, float)) \
                        and now - ts < CACHE_AGE and self._public_ok(h): self.known.setdefault((h, p), (s.lower(), ts))
            except (ValueError, TypeError): pass

    def snapshot(self) -> dict:
        """The whole node state as one JSON-able dict (what save() encrypts). Also used by the
        duress decoy builder (a plausible fake state) and the sneakernet export."""
        raw = lambda k: b64e(k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
        return {"v": 1, "ident": self.ident.to_dict(), "chan": self.chan.to_dict(), "contacts": self.contacts,
                "groups": self.groups, "history": self.history[-5000:], "intro": [_ed_raw(k) for k in self.intro],
                "seen": list(self.seen_blobs)[-5000:], "mids": list(self.seen_mids)[-5000:],
                "profile": self.profile, "channels": self.channels, "ginv": self.group_invites,
                "nsk": raw(self.local.static) if self.local else None,
                "relays": [[h, p, s, int(ts)] for (h, p), (s, ts) in sorted(self.known.items(), key=lambda kv: -kv[1][1])
                           if (h, p) not in self._lsd_seen][:CACHE_MAX],       # same-network (LSD) finds change, not kept
                "bridges": [[h, p, s, int(ts)] for (h, p), (s, ts) in sorted(self.bridge_pool.items(), key=lambda kv: -kv[1][1])][:BRIDGE_POOL_MAX],
                "seeds": [[h, p, s] for (h, p), s in self.seeds.items() if (h, p) not in self.seed_default],
                "reads": dict(self.read_in),                                          # ✓✓ state survives a restart
                "outbox": [[e["to"], e["box"], e["blob"], e["ts"], e.get("tries", 0), e.get("conv") or e["to"],
                            e.get("mid")] for e in self.outbox[:OUTBOX_MAX]],   # undelivered mail: delivered later
                "tk_added": [tracker_code(t) for t in self.added], "tk_removed": [f"{h}:{p}" for h, p in self.removed]}

    def save(self):
        if not self.store: return
        self.store.save(self.snapshot())

    @property
    def id(self): return self.ident.id

    # ---------------------------------------------------------------- lifecycle / network
    async def start(self):
        if self.local: await self.local.start()
        await self._start_lsd()
        await self._map_router()
        await self._announce()
        await self.refresh_peers()
        t = asyncio.ensure_future(self._warmup_relays()); self._bg.add(t); t.add_done_callback(self._bg.discard)

    async def _map_router(self):
        """Router port mapping (NAT-PMP / UPnP): if our own router opens the port, we join as a fully
        normal relay and NO tracker ever has to carry anything for us. Skipped for LAN-only trackers
        (the tracker can dial our LAN socket anyway) and behind a proxy (no listening socket)."""
        if not (self.local and self.relay and self.upnp) or self.proxy or self.allow_private or (self.ghost and not self.hive): return
        if self.nat_map or self.advertise_port is not None: return
        m = await natmap.map_tcp(self.local.port)
        if m:
            self.nat_map, self.advertise_port = m, m["port"]

    async def _renew_map(self):
        """Keep the router mapping alive (lease refresh); on loss fall back to the NAT path."""
        if not self.nat_map: return
        if await natmap.renew(self.nat_map, self.local.port if self.local else 0): return
        self.nat_map = None; self.advertise_port = None

    async def _warmup_relays(self):
        """Relays that start at the same time as us are not in our FIRST peer list (the first client
        used to sit at 0 relays for a whole minute): re-check shortly after joining so every client
        sees the others (and is seen) within seconds."""
        for _ in range(2):
            await asyncio.sleep(2)
            try: await self.refresh_peers()
            except Exception: pass

    # ---------------------------------------------------------------- trackers (up to MAX_TRACKERS, all used together)
    def _rebuild_trackers(self):
        """Effective list = defaults that were not removed, then the user's own, capped at MAX_TRACKERS."""
        gone = set(self.removed); eff, seen = [], set()
        for t in [d for d in self.defaults if _tk(d) not in gone] + self.added:
            if _tk(t) not in seen: seen.add(_tk(t)); eff.append(t)
        self.trackers = eff[:MAX_TRACKERS]
        keep = {_tk(t) for t in self.trackers}
        for k in keep: self._tstat.setdefault(k, {"ok": False, "store": None, "last_ok": 0.0})
        for k in [k for k in self._tstat if k not in keep]: del self._tstat[k]; self._retry.pop(k, None)

    def _restore_trackers(self, added, removed):
        saved, _ = parse_trackers("\n".join(added))
        self.added = _norm_trackers(saved + self.added)
        mine = {_tk(t) for t in self.added}
        rem = []
        for r in removed:
            try: h, p = str(r).rsplit(":", 1); k = (h, int(p))
            except ValueError: continue
            if k not in mine and k not in rem: rem.append(k)
        self.removed = rem; self._rebuild_trackers()

    @property
    def tracker(self): return self.trackers[0] if self.trackers else None        # first tracker (compat)

    @property
    def tracker_ok(self): return any(s["ok"] for s in self._tstat.values())

    @property
    def tracker_store(self): return any(s["store"] is not False for s in self._tstat.values())

    def trackers_up(self):
        """(trackers that answered last time, trackers that also store mail)"""
        up = [s for s in self._tstat.values() if s["ok"]]
        return len(up), sum(1 for s in up if s["store"] is not False)

    def relay_roles(self):
        """(relay_on, nat_relay) for the status bar. relay_on = my mail is flowing, whatever the path:
        either a tracker dialled my own socket back (direct), or - behind NAT - my router mapping,
        a punched session to a relay, or a storing tracker carries it. nat_relay flags the second
        kind so the page can say so honestly. A node with no dialable socket and no usable path is
        not relayed at all (mail could not arrive), and that stays visible."""
        _, storing = self.trackers_up()
        punch = bool(self._nat_proof) or bool(self._punched)     # registered punch relay / live sessions
        nat = bool(not self.advert and (storing or punch))
        return bool((self.local and self.advert) or nat), nat

    def add_tracker(self, t):
        t = tuple(t); k = _tk(t)
        if k in {_tk(x) for x in self.trackers}: return "duplicate"
        if len(self.trackers) >= MAX_TRACKERS: raise CryptoError(f"tracker limit reached ({MAX_TRACKERS})")
        self.removed = [r for r in self.removed if r != k]
        if k not in {_tk(d) for d in self.defaults}: self.added.append(t)       # a removed default simply comes back
        self._rebuild_trackers(); self.save(); return "added"

    def remove_tracker(self, key):
        k = (key[0], int(key[1]))
        if k not in {_tk(x) for x in self.trackers}: return False
        if len(self.trackers) <= 1: raise CryptoError("keep at least one tracker")
        self.added = [t for t in self.added if _tk(t) != k]
        if k in {_tk(d) for d in self.defaults} and k not in self.removed: self.removed.append(k)
        self._rebuild_trackers(); self.save(); return True

    def tracker_info(self):
        dk = {_tk(d) for d in self.defaults}
        return [{"code": tracker_code(t), "host": t[0], "port": t[1], "ok": self._tstat[_tk(t)]["ok"],
                 "store": self._tstat[_tk(t)]["store"], "default": _tk(t) in dk, "fails": self.fails[_tk(t)]}
                for t in self.trackers]

    def _usable(self, t): return time.time() >= self._retry.get(_tk(t), 0)

    def _live_trackers(self):
        """Trackers not in back-off. If every one is (we are offline?) keep trying a few so we notice when it comes back.
        v29 mesh: when every REAL tracker failed, the tracker codes the relays gossiped to us step in
        (RAM-only, capped, one day old max) - the swarm re-seeds its own directory."""
        live = [t for t in self.trackers if self._usable(t)]
        if not live and self.learned:
            live = [t for t, ts in self.learned if time.time() - ts < LEARNED_AGE and self._usable(t)][:8]
        return live or random.sample(self.trackers, min(5, len(self.trackers)))

    def _absorb_trackers(self, codes):
        """v29 mesh: tracker codes another relay gossiped to us. They are NOT the user's own list:
        RAM-only (never saved), capped, one day old max, and used ONLY when every real tracker
        failed - so a hostile relay cannot silently re-point a healthy client at a fake tracker."""
        if not isinstance(codes, list): return
        now = time.time()
        ok, _ = parse_trackers("\n".join(c for c in codes if isinstance(c, str)))
        have = {_tk(t) for t in self.trackers}
        for t in ok:
            if _tk(t) in have: continue
            self.learned = [(x, ts) for x, ts in self.learned if _tk(x) != _tk(t)]
            self.learned.append((t, now))
        self.learned = [(x, ts) for x, ts in self.learned if now - ts < LEARNED_AGE][:LEARNED_MAX]

    def _mail_trackers(self, target=None, n=None):
        """Usable trackers that accept mail. With a target they are ranked by rendezvous hashing, so every client that
        has the same trackers agrees on the order (used to spread file chunks without asking all 100 of them)."""
        ts = [t for t in self.trackers if self._tstat[_tk(t)]["store"] is not False and self._usable(t)]
        if target is not None: ts.sort(key=lambda t: hashlib.sha256(target + f"{t[0]}:{t[1]}".encode()).digest())
        return ts if n is None else ts[:n]

    def _confirmed_storing(self):
        """True while at least one tracker has ANSWERED recently and not declared itself non-storing. A tracker that
        is down, or whose mailbox switch is off, makes this False - and then the relays are the mail system:
        sends fan out wide (K_OFFLINE) and polls cover every relay we know (POLL_OFFLINE), so two clients
        whose cached relay lists differ a little still find each other's mail without any tracker."""
        return any(s["ok"] and time.time() - s["last_ok"] < 60 and s["store"] is not False
                   for s in self._tstat.values())

    def _relay_k(self):
        """How many XOR-closest relays a blob is replicated on right now."""
        return K if self._confirmed_storing() else K_OFFLINE

    def _chan_trackers(self, n=None):
        """Usable trackers that store channels (a directory-only tracker can opt in via its `chan` flag)."""
        ts = [t for t in self.trackers if self._tstat[_tk(t)].get("chan", self._tstat[_tk(t)]["store"]) is not False and self._usable(t)]
        return ts if n is None else ts[:n]

    def _sem(self):
        if self._sem_ is None: self._sem_ = asyncio.Semaphore(CONC)
        return self._sem_

    async def _gather_limited(self, jobs):
        """jobs = [(server, request)] -> [(server, response|None)], at most CONC connections at a time"""
        async def one(srv, req):
            async with self._sem(): return srv, await self._server_call(srv, req)
        return await asyncio.gather(*(one(s, r) for s, r in jobs))

    async def _put_many(self, servers, req, need=PUT_WAIT):
        """Store `req` on many servers at once. Returns as soon as `need` of them said ok (or all answered);
        the stragglers keep going in the background. Returns the number of acks. Refusals (a server that
        answered but said no) are kept in self._put_errs so a failed send can say WHY."""
        async def one(s):
            async with self._sem(): return s, await self._server_call(s, req)
        self._put_errs = []
        pend, oks = {asyncio.ensure_future(one(s)) for s in servers}, 0
        try:
            while pend and oks < need:
                done, pend = await asyncio.wait(pend, return_when=asyncio.FIRST_COMPLETED)
                for d in done:
                    if d.cancelled(): continue
                    s, r = d.result()
                    if r and r.get("ok"): oks += 1
                    elif r and not r.get("ok") and r.get("err"):
                        self._put_errs.append(f"{s[0]}:{s[1]} {r.get('err')}")
        except BaseException:
            for t in pend: t.cancel()
            raise
        for t in pend: self._bg.add(t); t.add_done_callback(self._bg.discard)
        return oks

    async def _announce(self):
        """Tell every tracker we exist. A tracker that can dial us back proves we are reachable; with relay=True it also
        lists us as a relay. Reachable for any tracker => reachable. Behind NAT we offer our embedded server key: the
        tracker registers us for the punch introducer (it tells relays' seekers who we are; we dial OUT and serve the
        session) and - when it is allowed to broker at all - as a NAT relay carrying work through it.
        Ghost never announces: a join/probe would hand the tracker our IP next to our transport key, and
        being listed anywhere puts our address into lists that spread. A ghost is unreachable BY DESIGN."""
        if self.ghost and not self.hive: return                 # a plain ghost is unlisted; a hive relay is listed under its throw-away key
        if not self.local or not self.trackers: return
        if self.relay and self.upnp and self.nat_map is None and self.advertise_port is None \
                and not self.proxy and not self.allow_private and time.time() - self._map_last > 600:
            self._map_last = time.time(); await self._map_router()         # router started answering late / lease lost
        port = self.advertise_port or self.local.port
        serve_nat = bool(self.relay and self.local)      # relay work rides our existing tracker connections:
                                                         # it cannot cluster our own mailboxes (isolate is
                                                         # about OUR fetch connections, not foreign work)
        jobs = []
        for t in self._live_trackers():
            req = {"op": "join" if self.relay else "probe", "port": port}
            if serve_nat: req["srv"] = self.local.spub
            if self.bridge and self.relay: req["br"] = 1                        # volunteer as a bridge: the tracker hands us out (a few per asker)
            if self.unlisted and self.relay: req["unl"] = 1                    # bridge: the tracker verifies us but never lists us
            if self.relay and self._pow_bits.get(_tk(t)):                       # v28: re-join with a solved challenge
                sol = self._solve_pow(*self._pow_bits[_tk(t)])
                if sol: req["pow"] = sol
            jobs.append((t, req))
        rs = await self._gather_limited(jobs)
        answered = [(t, r) for t, r in rs if r is not None]
        if not answered: return                                                # every tracker down: keep what we had
        # v28: a tracker that demands proof-of-work hands us a challenge; solve it (a short,
        # bounded CPU burst) and re-announce so we get LISTED. Nothing else changes.
        retry = []
        for t, r in answered:
            bits = r.get("pow_bits") or 0
            ch = r.get("pow_challenge") or {}
            if bits and ch.get("salt"):
                self._pow_bits[_tk(t)] = (str(ch.get("salt")), int(bits))
                retry.append(t)
            elif not bits:
                self._pow_bits.pop(_tk(t), None)
        if retry:
            jobs = []
            for t in retry:
                req = {"op": "join", "port": port}
                if serve_nat: req["srv"] = self.local.spub
                if self.bridge and self.relay: req["br"] = 1
                if self.unlisted and self.relay: req["unl"] = 1
                sol = self._solve_pow(*self._pow_bits[_tk(t)])
                if sol: req["pow"] = sol
                jobs.append((t, req))
            retry_rs = await self._gather_limited(jobs)
            merged = dict(answered)
            for t, r in retry_rs:
                if r is not None: merged[t] = r
            answered = list(merged.items())
        for t, r in answered:
            self._tstat[_tk(t)]["store"] = r.get("store", True); self._tstat[_tk(t)]["chan"] = r.get("chan", r.get("store", True))
            self._set_nat_ok(t, bool(r.get("nat_relay", True)))        # may this tracker broker? (else: punch only)
            if self._is_lan(t[0]) and self._is_lan(r.get("host", "")): self._lan_auto = True     # tracker and I are both on a private net
            if self._lan_auto and self.local: self.local._allow_private_proxy = True             # a LAN relay may proxy to the LAN tracker
            chal = r.get("nat_chal")
            if chal and serve_nat:                                             # prove we own that server key (ECDH with
                try:                                                           # the tracker's fresh challenge)
                    shared = self.local.static.exchange(X25519PublicKey.from_public_bytes(b64d(chal)))
                    self._nat_proof[_tk(t)] = hashlib.sha256(shared).hexdigest()
                except Exception: self._nat_proof.pop(_tk(t), None)
        ok = [r for _, r in answered if r.get("reachable")]
        if ok:
            # The host we advertise is the public form every self-spreading route carries. When several
            # trackers answered, a globally-routable observation wins over a private/loopback one (a
            # tracker on our own machine only ever sees 127.0.0.1). With a router mapping but no outside
            # observer, the router's WAN IP is the honest public form (checked to be truly global).
            host = self.advertise_host or self._advert_host([str(r.get("host", "")) for r in ok])
            if not self.advertise_host and self._is_lan(host) and self.nat_map:
                wan = await self._wan()
                if wan: host = wan
            self.advert = [[host, port, self.local.spub]]
        else:
            self.advert = []

    @classmethod
    def _advert_host(cls, hosts):
        """The best observed host: a globally-routable one beats a private/loopback view."""
        pub = [h for h in hosts if not cls._is_lan(h)]
        return pub[0] if pub else hosts[0]

    @staticmethod
    def _solve_pow(salt: str, bits: int, budget=2_000_000):
        """Find a nonce so sha256(salt+nonce) has `bits` leading zero bits (the tracker's anti-
        Sybil demand). 20 bits ≈ a million hashes - a fraction of a second of CPU, but a censor
        spinning up thousands of fake relays pays for every one. Bounded so a hostile tracker
        cannot make us burn unbounded CPU."""
        import itertools
        salt_bytes = bytes.fromhex(str(salt))
        for n in range(budget):
            nonce = f"{n:x}"
            d = hashlib.sha256(salt_bytes + nonce.encode()).digest()
            zeros, ok = 0, True
            for byte in d:
                if byte == 0: zeros += 8
                else: zeros += 8 - byte.bit_length(); break
            if zeros >= bits: return {"salt": str(salt), "n": nonce}
        return None

    async def _wan(self):
        """Our router's WAN IP, cached for 10 minutes (asked only when a mapping exists but no tracker
        could observe a public address for us). A private router answer (CGNAT) is not a public form."""
        if time.time() - self._wan_ts < 600: return self._wan_ip or None
        self._wan_ts = time.time()
        wan = await natmap.external_ip_async(self.nat_map) or ""
        try: wan = wan if wan and ipaddress.ip_address(wan).is_global else ""
        except ValueError: pass                                             # not an IP literal: keep it
        self._wan_ip = wan
        return wan or None

    async def resync_trackers(self):
        await self._announce(); await self.refresh_peers()

    async def maintain(self, every=20):
        """Background upkeep: an early first refresh (co-started peers), then every `every`s;
        re-announce ourselves every 5th round. 20s keeps the relay list fresh when other
        clients join minutes after us (the tracker has no push)."""
        k = 0
        while True:
            await asyncio.sleep(min(3.0, every) if k == 0 else every); k += 1
            try:
                self._lsd_expire()
                await self.refresh_peers()
                try: await self._gossip_maybe()                              # no tracker? the swarm syncs itself
                except Exception: pass
                if k % 5 == 0:
                    await self._announce()
                    await self._renew_map()                                  # keep the router mapping alive
            except Exception: pass

    async def _ensure_relays(self):
        if not self._relays() and time.time() - self._last_refresh > 10: await self.refresh_peers()

    async def stop(self):
        for t in list(self._bg) + list(self._punch_out): t.cancel()
        for s, (c, _) in list(self._punched.items()):
            try: c.close()
            except Exception: pass
        self._punched.clear()
        if self._lsd: self._lsd.close(); self._lsd = None
        if self.local: await self.local.stop()

    # ---------------------------------------------------------------- bridges / seeds / same-network discovery
    _SEED = re.compile(r"\s*(?:shade-bridge:|nexus-bridge:)?\[?([^\s\[\]#/]+?)\]?:(\d{1,5})#([0-9a-fA-F]{64})\s*")

    def add_seed(self, line, default=False):
        """A bridge line  host:port#serverkey  (what a friend's /api/me or the page shows as 'my bridge'): a relay that is
        not on any tracker list. Kept for good, tried first when no tracker answers, and it pins the key it must answer with."""
        m = self._SEED.fullmatch(line or "")
        if not m or not 0 < int(m.group(2)) < 65536: raise ValueError("That bridge line doesn't look right (host:port#key).")
        h, p, sp = m.group(1), int(m.group(2)), m.group(3).lower()
        if self.local and sp == self.local.spub: raise ValueError("That is your own bridge line.")
        if len(self.seeds) >= 50 and (h, p) not in self.seeds: raise ValueError("Too many bridges (max 50).")
        if default and (h, p) in self.seeds and (h, p) not in self.seed_default: return      # the user's own copy wins
        self.seeds[(h, p)] = sp; self.known[(h, p)] = (sp, time.time()); self.fails.pop((h, p), None)
        if default: self.seed_default.add((h, p))
        else: self.seed_default.discard((h, p)); self.save()

    def remove_seed(self, line):
        m = self._SEED.fullmatch(line or "")
        if not m: return False
        k = (m.group(1), int(m.group(2)))
        if self.seeds.pop(k, None) is None: return False
        self.seed_default.discard(k); self.known.pop(k, None); self.save(); return True

    def set_default_seeds(self, lines, on=True):
        """Shipped bridges (default_bridges.txt): switched on/off by the user, never written to his state."""
        for k in list(self.seed_default):
            self.seeds.pop(k, None); self.known.pop(k, None)
        self.seed_default.clear()
        if not on: return 0
        n = 0
        for ln in lines:
            try: self.add_seed(ln, default=True); n += 1
            except ValueError: pass
        return n

    def bridge_line(self):
        """Our PUBLIC bridge line, if the outside can reach us (else there is nothing to hand to a friend).
        The host is the address a tracker observed when dialing us back (or the router-mapped port) - and
        a loopback/LAN observation (a tracker on our own machine or network) is NOT a public form: this is
        the line the page lets the user copy for the INTERNET, so anything that spreads on its own (tracker
        bridge handout, learned bridge pool, PEX, our card) carries only a globally reachable address."""
        if not self.advert: return ""
        h, p, s = self.advert[0]
        if self._is_lan(h): return ""          # local view only (e.g. the tracker runs on this machine):
        return f"{h}:{p}#{s}"                  # nothing that works over the internet - the page says so

    def bridge_local_only(self):
        """True when we do advertise an address but only a loopback/LAN one (e.g. the only tracker that
        answered runs on this very machine, so it can only ever see 127.0.0.1). The page uses it to
        explain WHY there is no public line yet instead of leaving a bare 'not reachable'."""
        return bool(self.advert) and self._is_lan(self.advert[0][0])

    def lan_line(self):
        """Our LAN bridge line: the same server key and port on the local network address - what a friend
        on the SAME Wi-Fi / network needs when the internet is down and no tracker answers. Strictly
        display-only: it is never announced, never stored, never handed to a tracker or a peer, so every
        route that spreads by itself keeps carrying the public address (see bridge_line)."""
        if not self.local: return ""
        try: ip = ipaddress.ip_address(natmap.lan_ip())
        except ValueError: return ""
        if not (ip.is_private and not ip.is_loopback and not ip.is_link_local): return ""   # no real LAN: nothing to show
        return f"{ip}:{self.local.port}#{self.local.spub}"

    # ---------------------------------------------------------------- live switches (the page's Settings)
    async def set_relay(self, on):
        """Help others (store sealed mail + chunks). Off: we only use the network, we do not carry for anyone."""
        on = bool(on)
        if on == self.relay: return
        self.relay = on
        if self.local:
            self.local.accept = None if on else (lambda b: b in self._boxes())
            self.local.store_chunks = on
        if not on:
            await self.set_lsd(False, remember=False)
            await self._drop_map()
        else:
            await self.set_lsd(self._lsd_on, remember=False)
            await self._map_router()
        await self._announce()

    async def set_lsd(self, on, remember=True):
        if remember: self._lsd_on = bool(on)
        if on and not self._lsd: await self._start_lsd()
        elif not on and self._lsd:
            self._lsd.close(); self._lsd = None
            for k in list(self._lsd_seen): self._lsd_seen.pop(k, None); self.known.pop(k, None)

    async def set_upnp(self, on):
        on = bool(on)
        if on == self.upnp: return
        self.upnp = on
        if on: self._map_last = time.time(); await self._map_router()      # one ask now; _announce() must not repeat it
        else: await self._drop_map()
        await self._announce()

    async def _drop_map(self):
        m, self.nat_map = self.nat_map, None
        if m:
            if self.local: await natmap.unmap(m, self.local.port)
            self.advertise_port = None; self.advert = []

    async def set_unlisted(self, on):
        on = bool(on)
        if on == self.unlisted: return
        self.unlisted = on; await self._announce()

    async def set_bridge(self, on):
        on = bool(on)
        if on == self.bridge: return
        self.bridge = on; await self._announce()

    def net_state(self):
        """What the page should tell a normal user, in one word:
        ok       - a tracker answers, or we know relays/bridges: all is well
        starting - just started, still looking
        no_tracker - no tracker answers but other ways in exist (remembered relays / bridges / contacts' addresses)
        isolated - nothing answers and we know no way in: the user needs a bridge from a friend"""
        up, _ = self.trackers_up()
        if up: return "ok"
        if time.time() - self._t0 < 8 or not self._last_refresh: return "starting"
        if self._relays() or self.nat_known: return "no_tracker"
        return "isolated"

    async def _start_lsd(self):
        if not (self._lsd_on and self.local and self.relay) or self.proxy: return       # behind a proxy we never open a socket
        try:
            l = Lsd(self.local.spub, self.local.port, self._lsd_peer, **self._lsd_opts); await l.start(); self._lsd = l
        except Exception: self._lsd = None                       # no multicast on this machine/network: simply not available

    def _lsd_peer(self, host, port, spub):
        if not _hexkey(spub) or (self.local and spub.lower() == self.local.spub): return
        k = (host, port)
        if k not in self._lsd_seen and len(self._lsd_seen) >= 64: return
        self._lsd_seen[k] = time.time(); self.known[k] = (spub.lower(), time.time())

    def _lsd_expire(self):
        now = time.time()
        for k in [k for k, t in self._lsd_seen.items() if now - t > 180]: self._lsd_seen.pop(k, None); self.known.pop(k, None)

    @staticmethod
    def _is_lan(h):
        try: ip = ipaddress.ip_address(h)
        except ValueError: return False
        return ip.is_private or ip.is_loopback or ip.is_link_local

    def _public_ok(self, h):
        if self.allow_private or self._lan_auto: return True
        try: ip = ipaddress.ip_address(h)
        except ValueError: return True
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_reserved)

    def _clean_ads(self, ads):
        out = []
        for a in (ads if isinstance(ads, list) else [])[:4]:
            try:
                h, p, s = a
                if isinstance(h, str) and len(h) <= 255 and isinstance(p, int) and 0 < p < 65536 and _hexkey(s) and self._public_ok(h):
                    out.append([h, p, s.lower()])
            except (ValueError, TypeError): continue
        return out

    def _fail(self, key):
        self.fails[key] += 1; self._fail_ts[key] = time.time()

    def _bad(self, key):
        """A relay with 3 failures is skipped - but only for a cool-down (45 s), then it gets another chance.
        Before, the counter never decayed: one bad minute (peer still starting, tracker switch off, punch that
        could not reach) blacklisted a relay for good and the page showed 0 relays until a restart."""
        n = self.fails.get(key, 0)
        if n < 3: return False
        if time.time() - self._fail_ts.get(key, 0) > 45:
            self.fails[key] = 2; return False
        return True

    def _set_nat_ok(self, trk, val):
        """The tracker's 'may I broker?' switch changed: failures recorded under the old mode say nothing about the new one."""
        k = tuple(trk[:2])
        if self._nat_relay_ok.get(k) is not None and self._nat_relay_ok[k] != val:
            for fk in [fk for fk in self.fails if len(fk) == 3 and fk[:2] == k]: self.fails.pop(fk, None)
        self._nat_relay_ok[k] = val

    def _relays(self):
        mine = self.local.spub if self.local else None
        now = time.time()
        direct = [(h, p, s) for (h, p), (s, _) in self.known.items() if s != mine and not self._bad((h, p))]
        nat = [(v["trk"][0], v["trk"][1], s, 1) for s, v in self.nat_known.items()          # relays we reach THROUGH
               if s != mine and now - v["seen"] < 300 and not self._bad(v["trk"] + (s,))]   # their tracker proxy
        return direct + nat

    async def _try(self, srv, req, timeout=5):
        k = tuple(srv[:2]); st = self._tstat.get(k)
        try:
            r = await request(tuple(srv), req, timeout, self.proxy); self.fails.pop(k, None); self._retry.pop(k, None)
            if st: st["ok"], st["last_ok"] = True, time.time()
            return r
        except Exception:
            self.fails[k] += 1
            if st: st["ok"] = False; self._retry[k] = time.time() + min(60, 4 * 2 ** min(self.fails[k], 6))   # back off dead trackers
            return None

    def _is_via(self, srv):
        """A NAT-relay entry: (tracker_host, tracker_port, spub, 1) - reached THROUGH the tracker proxy."""
        return len(srv) > 3

    def _is_tracker_addr(self, srv):
        """True when `srv` is one of OUR trackers (host:port in the tracker list). Ghost uses this
        to tell 'dial a relay directly (fine - it is the first hop by design)' apart from
        'dial a tracker directly (never: the tracker would log our IP next to the request)'."""
        k = tuple(srv[:2])
        return any(_tk(t) == k for t in self.trackers)

    async def _server_call(self, srv, req, timeout=5):
        """One request to a tracker, a direct relay, or - for NAT relays - through their tracker proxy
        when it brokers, otherwise (or when we already hold one) over our own punched session.
        Ghost refuses the NAT-via path: handing work to a NAT relay THROUGH its tracker means
        dialing that tracker directly with the request inside."""
        if self.ghost and len(srv) > 3: return None
        if self._is_via(srv):
            spub = srv[2]
            if self._live_punched(spub) or not self._nat_relay_ok.get(_tk(srv[:2]), True):
                return await self._punch_call(srv[:2], spub, req, timeout)
            return await self._via_call(srv[:2], spub, req, timeout)
        return await self._try(srv, req, timeout)

    # ------------------------------------------------------------ v25: channel privacy
    # A channel id (or its hash) is CHAT IDENTITY: it tells the tracker which public board you
    # subscribe to / post to / look up. Sending that id from your own IP couples the two in the
    # tracker's eyes. Every channel request is instead routed through a randomly-picked direct
    # relay: the tracker sees the relay's IP, the relay sees your IP + the channel hash. The
    # relay is one peer among many (we rotate per request), so no single party holds both your
    # IP and your channel identity. The relay cannot forge posts (signed by the channel key)
    # or meta (signed by the owner's key); it just forwards opaque bytes. Behind a SOCKS proxy
    # the asker's IP is already hidden from the tracker, so we skip the extra hop. Mailboxes
    # stay direct: a mailbox key is a random per-contact Ed25519 key, not the user's identity,
    # so put/fetch do NOT couple the IP to the chat identity.
    async def _sealed_via(self, relay, target, req, timeout):
        """v30: send `req` to `target` THROUGH `relay`, sealed to the target's key so the relay forwards opaque
        bytes (it sees our IP and the target, never the mailbox / channel / chunk hash). Returns the target's
        response dict, or None when sealing is impossible (target without a pinned key) or the target is an
        older node that does not speak onion."""
        key = target[2] if len(target) > 2 and target[2] else None
        if not key: return None
        try: sealed, sk = onion.seal(key, req)
        except Exception: return None
        r = await self._try(relay, {"op": "proxy", "target": [target[0], target[1], key], "req": sealed}, timeout=timeout)
        rr = r.get("resp") if r and r.get("ok") else None
        if isinstance(rr, dict) and isinstance(rr.get("oc"), str):
            try: return onion.open_response(sk, rr["oc"])
            except Exception: return None
        return None

    def _proxy_relays(self):
        """Direct relays (not NAT-via, not us, not in cool-down) we can route a channel request through."""
        mine = self.local.spub if self.local else None
        return [r for r in self._relays() if len(r) == 3 and r[2] != mine and not self._bad((r[0], r[1]))]

    async def _proxy_chan_call(self, tracker, req, timeout=12):
        """Route one channel request to `tracker` through a random relay, falling back to direct
        only when no relay is available or the relay refused. Returns the tracker's response dict
        (or None on failure). Socks-proxy users skip the extra hop: their IP is already hidden.
        v27: when self.two_hop is True, route through TWO random relays instead of one.
        v29 ghost: no direct fallback at all - a channel hash next to our IP on the tracker's log
        is exactly the link ghost exists to prevent. No relay wanted it: the request is dropped."""
        if self.two_hop:
            r = await self._proxy_two_hop_call(tracker, req, timeout=timeout)
            if r is not None:
                self._proxied_chan_reqs += 1     # _proxy_two_hop_call already counted mail; track chan too
            else:
                self._direct_chan_reqs += 1
            return r
        if self.proxy:                                          # the SOCKS proxy already hides our IP from the tracker
            self._direct_chan_reqs += 1
            return await self._try(tracker, req, timeout)
        relays = self._proxy_relays()
        if relays:
            relay = random.choice(relays)
            target = [tracker[0], tracker[1]] + ([tracker[2]] if len(tracker) > 2 and tracker[2] else [])
            sealed = await self._sealed_via(relay, tracker, req, timeout)          # v30: relay sees no content
            if sealed is not None:
                self._proxied_chan_reqs += 1
                return sealed
            if not self.ghost:                                                     # plain proxy: the relay READS the request,
                r = await self._try(relay, {"op": "proxy", "target": target, "req": req}, timeout=timeout)   # so a ghost never does this
                if r and r.get("ok") and isinstance(r.get("resp"), dict):
                    self._proxied_chan_reqs += 1
                    return r["resp"]
            # fall through: the relay refused / failed (not the tracker's fault)
        if self.ghost:
            self._ghost_direct += 1
            return None
        self._direct_chan_reqs += 1
        return await self._try(tracker, req, timeout)

    async def _proxy_gather(self, trackers, req):
        """Channel-privacy version of _gather_limited: each tracker request goes through its own
        randomly-picked relay (so no single relay sees all the channel hashes of one round)."""
        async def one(t):
            async with self._sem(): return t, await self._proxy_chan_call(t, req)
        return await asyncio.gather(*(one(t) for t in trackers))

    async def _proxy_put_many(self, trackers, req, need=PUT_WAIT):
        """Channel-privacy version of _put_many: each tracker put goes through a random relay."""
        async def one(t):
            async with self._sem(): return t, await self._proxy_chan_call(t, req)
        self._put_errs = []
        pend, oks = {asyncio.ensure_future(one(t)) for t in trackers}, 0
        try:
            while pend and oks < need:
                done, pend = await asyncio.wait(pend, return_when=asyncio.FIRST_COMPLETED)
                for d in done:
                    if d.cancelled(): continue
                    t, r = d.result()
                    if r and r.get("ok"): oks += 1
                    elif r and not r.get("ok") and r.get("err"):
                        self._put_errs.append(f"{t[0]}:{t[1]} {r.get('err')}")
        except BaseException:
            for t in pend: t.cancel()
            raise
        for t in pend: self._bg.add(t); t.add_done_callback(self._bg.discard)
        return oks

    # ------------------------------------------------------------ v26: 1:1 mailbox privacy
    # The same relay-routing upgrade v25 gave to channel ops, now applied to 1:1 mailbox ops.
    # A mailbox key is a per-contact Ed25519 random key (not the user's identity), but the tracker
    # still sees "this IP polls / puts to box X" every round, for as long as that contact lives.
    # That is a long-term behavioural fingerprint: a hostile tracker learns your polling pattern
    # and can correlate it with another IP that polls the SAME box (your contact). Routing each
    # put / fetch through a randomly-picked relay breaks that fingerprint exactly like v25 did
    # for channels: the tracker sees only the relay's IP, and since we rotate per request no
    # single relay holds both your IP and your box set. A relay that itself proxies cannot forge
    # a put (the blob is sealed by the ratchet) or steal a fetch (the box owner's signature is
    # checked). A SOCKS-proxy user already hides his IP from the tracker, so we skip the extra
    # hop there. The relay whitelist for the proxy op is the same list as for channels:
    # `_proxy_relays()` (direct relays, not us, not NAT-via, not in cool-down).
    _MAIL_PROXY_OPS = ("put", "fetch")

    async def _proxy_mail_call(self, server, req, timeout=12):
        """Route one 1:1 mailbox request (put / fetch) to `server` through a random relay, falling
        back to direct only when no relay is available or the relay refused. Returns the server's
        response dict (or None on failure). Socks-proxy users skip the extra hop.
        v27: when self.two_hop is True, route through TWO random relays instead of one."""
        if self.two_hop:
            return await self._proxy_two_hop_call(server, req, timeout=timeout)
        return await self._proxy_mail_call_onehop(server, req, timeout=timeout)

    async def _proxy_mail_put_many(self, servers, req, need=PUT_WAIT):
        """Channel-privacy version of _put_many for 1:1 mailbox puts: each put goes through a
        random relay so the tracker / direct relay cannot log 'this IP owns box X'."""
        async def one(s):
            async with self._sem(): return s, await self._proxy_mail_call(s, req)
        self._put_errs = []
        pend, oks = {asyncio.ensure_future(one(s)) for s in servers}, 0
        try:
            while pend and oks < need:
                done, pend = await asyncio.wait(pend, return_when=asyncio.FIRST_COMPLETED)
                for d in done:
                    if d.cancelled(): continue
                    s, r = d.result()
                    if r and r.get("ok"): oks += 1
                    elif r and not r.get("ok") and r.get("err"):
                        self._put_errs.append(f"{s[0]}:{s[1]} {r.get('err')}")
        except BaseException:
            for t in pend: t.cancel()
            raise
        for t in pend: self._bg.add(t); t.add_done_callback(self._bg.discard)
        return oks

    # ------------------------------------------------------------ v27: two-hop routing
    # When self.two_hop is True, every proxied request (channel + mailbox) rides TWO random relays
    # instead of one. The chain is: client -> relay A -> relay B -> target. Relay A forwards a
    # nested `proxy` op to relay B; relay B forwards the innermost op to the target. No single
    # party holds both the client's IP and the request:
    #   - the target (tracker) sees only relay B's IP;
    #   - relay B sees relay A's IP + the channel/box hash;
    #   - relay A sees the client's IP + relay B's address (but NOT the channel/box hash - it is
    #     encrypted inside the inner proxy payload, and relay A does not decrypt it, it just
    #     forwards opaque bytes through its own Noise tunnel to relay B).
    # The cost is one extra hop of latency per request. The server's _PROXY_OPS list now includes
    # "proxy" itself with a depth cap of 2, so a relay can forward a proxy request to another
    # relay exactly once - the second relay must forward a leaf op (chan_*, put, fetch).
    def _two_hop_relays(self, exclude_target=None):
        """Two distinct direct relays (not us, not NAT-via, not in cool-down, not the target),
        in DIFFERENT network blocks when possible (v28 anti-Sybil diversity: if both hops land
        in the same /24, one operator likely holds both - the two-hop guarantee collapses).
        Returns (relay_a, relay_b) or None if fewer than 2 relays are available."""
        mine = self.local.spub if self.local else None
        relays = [r for r in self._proxy_relays() if len(r) == 3 and r[2] != mine]
        if exclude_target:
            et = (exclude_target[0], exclude_target[1])
            relays = [r for r in relays if (r[0], r[1]) != et]
        if len(relays) < 2: return None
        a, b = random.sample(relays, 2)
        if self._prefix(a[0]) == self._prefix(b[0]):
            # same block: look for a partner outside a's block before accepting the weak pair
            others = [r for r in relays if r is not a and self._prefix(r[0]) != self._prefix(a[0])]
            if others: b = random.choice(others)
        return a, b

    @staticmethod
    def _prefix(host):
        """The network block a host belongs to (IPv4 /24, IPv6 /48, else the literal host):
        the cheap proxy for 'who probably operates this relay'."""
        try:
            a = ipaddress.ip_address(host)
            return str(ipaddress.ip_network((a, 24 if a.version == 4 else 48), strict=False))
        except ValueError:
            return str(host)

    async def _proxy_two_hop_call(self, target, inner_req, timeout=18):
        """Route one request to `target` through two random relays (A -> B -> target).
        Falls back to ONE-hop (the v26 path, NOT another two-hop attempt) if fewer than 2 relays
        are available or the two-hop chain failed. SOCKS-proxy users skip the extra hops."""
        if self.proxy:                                          # the SOCKS proxy already hides our IP
            self._direct_mail_reqs += 1
            return await self._try(target, inner_req, timeout)
        pair = self._two_hop_relays(exclude_target=target)
        if pair is None:
            # not enough relays for two-hop: fall back to one-hop DIRECTLY (not via _proxy_mail_call,
            # which would recurse back into _proxy_two_hop_call when two_hop is True).
            return await self._proxy_mail_call_onehop(target, inner_req, timeout=timeout)
        relay_a, relay_b = pair
        # Build the nested request: relay A forwards a `proxy` op to relay B; relay B forwards
        # the innermost `inner_req` to the target. The depth field caps the chain at 2.
        target_addr = [target[0], target[1]] + ([target[2]] if len(target) > 2 and target[2] else [])
        relay_b_addr = [relay_b[0], relay_b[1]] + ([relay_b[2]] if len(relay_b) > 2 and relay_b[2] else [])
        inner = {"op": "proxy", "target": target_addr, "req": inner_req, "depth": 1}
        # v30: the inner request is SEALED to relay B's key - relay A forwards opaque bytes and no longer reads the
        # mailbox / channel / chunk hash next to our IP (it did in v27-v29: the nesting was plain JSON).
        try: sealed, sk = onion.seal(relay_b[2], inner)
        except Exception: sealed = sk = None
        outer = {"op": "proxy", "target": relay_b_addr, "req": sealed, "depth": 2} if sealed else None
        r = await self._try(relay_a, outer, timeout=timeout) if outer else None
        if r and r.get("ok") and isinstance(r.get("resp"), dict) and isinstance(r["resp"].get("oc"), str):
            try: r = {"ok": True, "resp": onion.open_response(sk, r["resp"]["oc"])}
            except Exception: r = None
        else: r = None
        if r and r.get("ok") and isinstance(r.get("resp"), dict):
            self._two_hop_reqs += 1
            self._proxied_mail_reqs += 1
            # The response is doubly-nested: relay A returns {"ok":True,"resp": <relay B's response>},
            # and relay B's response is itself {"ok":True,"resp": <tracker's response>}. We must
            # unwrap TWO levels to reach the tracker's actual response.
            inner_resp = r["resp"]
            if inner_resp.get("ok") and isinstance(inner_resp.get("resp"), dict):
                return inner_resp["resp"]            # the tracker's actual response
            return inner_resp                        # relay B answered but the tracker did not; return what we have
        # two-hop failed (relay A or B refused / timed out): fall back to one-hop DIRECTLY
        return await self._proxy_mail_call_onehop(target, inner_req, timeout=timeout)

    async def _proxy_mail_call_onehop(self, server, req, timeout=12):
        """One-hop proxy path (the v26 behaviour). Used as the fallback from _proxy_two_hop_call
        so we do NOT recurse back into two-hop when the chain fails.
        v29 ghost: the direct fallback is refused for TRACKER targets (a box hash must never sit
        next to our IP in the tracker's log); a RELAY target may still be dialled directly - the
        relay is the first hop by design and sees our IP whatever we do."""
        if self.proxy:
            self._direct_mail_reqs += 1
            return await self._try(server, req, timeout)
        relays = self._proxy_relays()
        target_id = (server[0], server[1])
        relays = [r for r in relays if (r[0], r[1]) != target_id]
        if relays:
            relay = random.choice(relays)
            target = [server[0], server[1]] + ([server[2]] if len(server) > 2 and server[2] else [])
            sealed = await self._sealed_via(relay, server, req, timeout)           # v30: relay sees no content
            if sealed is not None:
                self._proxied_mail_reqs += 1
                return sealed
            if not self.ghost:
                r = await self._try(relay, {"op": "proxy", "target": target, "req": req}, timeout=timeout)
                if r and r.get("ok") and isinstance(r.get("resp"), dict):
                    self._proxied_mail_reqs += 1
                    return r["resp"]
        if self.ghost and self._is_tracker_addr(server):
            self._ghost_direct += 1
            return None
        self._direct_mail_reqs += 1
        return await self._try(server, req, timeout)

    # ------------------------------------------------------------ v26: cover traffic
    # A steady, low-rate stream of dummy mailbox puts + fetches so the timing of real sends is
    # lost in the noise. We pick a random mailbox key (never one we actually own - a dummy box)
    # and put a small random blob on a storing tracker / relay, then immediately poll back. To
    # an outside observer every round looks the same: the real 'send' is one put among many.
    # The dummy blobs are content-less (random bytes); they cannot be opened by anyone, they sit
    # on the relay for the 7-day TTL and are then GC'd. They never appear in our history because
    # we never sign a fetch for the dummy boxes we wrote to. The cost is `cover_kbps` of
    # bandwidth, ~4 KB/s by default - cheap relative to a chat picture.
    async def cover_loop(self, every=None):
        """Background task: emit a small dummy put + fetch at fixed cadence. Stops when stop()."""
        if not self.cover_traffic: return
        every = every or max(0.5, 8.0 / max(1, self.cover_kbps))         # ~one round per `every` s, scaled
        while not (self._cover_stop and self._cover_stop.is_set()):
            try:
                # a dummy mailbox key the swarm will not associate with us: it is a fresh random
                # 32-byte Ed25519 public key we own for ~one round. We never fetch it back.
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _Ed
                dummy_box = b64e(_Ed.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
                blob = os.urandom(random.randint(64, 256))               # small, random-sized
                req = {"op": "put", "box": dummy_box, "blob": b64e(blob)}
                # store on one storing tracker (or any relay if no tracker) - we don't need many
                servers = self._mail_trackers() or [r for r in self._relays() if len(r) == 3][:2]
                if servers:
                    s = random.choice(servers)
                    await self._proxy_mail_call(s, req, timeout=5)
                    self._cover_sent += len(blob) + 80
                # also emit one bogus fetch to a different random box: rounds out the receive pattern
                bogus = b64e(os.urandom(32))
                fr = {"op": "fetch", "reqs": [{"box": bogus, "ts": int(time.time()), "nonce": b64e(os.urandom(16)),
                                                "sig": b64e(os.urandom(64))}]}
                if servers:
                    s2 = random.choice(servers)
                    await self._proxy_mail_call(s2, fr, timeout=5)
                    self._cover_sent += 80
            except Exception:
                pass                                                        # never break the loop on a network error
            try: await asyncio.wait_for(self._cover_stop.wait(), every) if self._cover_stop else await asyncio.sleep(every)
            except asyncio.TimeoutError: pass

    async def _via_call(self, trk, spub, req, timeout=5):
        """Hand `req` to the NAT relay identified by `spub` via its tracker, then wait for the relay's
        answer (the relay polls the tracker over its own outbound connection). Tracker-unreachable
        failures do not count against the relay; only a relay that never answers does."""
        key = (trk[0], trk[1], spub); rid = os.urandom(8).hex()
        try:
            r0 = await request(trk, {"op": "relay_req", "srv": spub, "id": rid, "req": req}, timeout, self.proxy)
        except Exception:
            return None                                                        # proxy down: not the relay's fault
        if not (r0 or {}).get("ok"):
            if (r0 or {}).get("err") == "relay off": self._nat_relay_ok[tuple(trk[:2])] = False   # tracker stopped brokering: punch instead, not the relay's fault
            else: self._fail(key)
            return None
        deadline = time.time() + max(timeout + 3, 8)
        while time.time() < deadline:
            await asyncio.sleep(0.4)
            try:
                r = await request(trk, {"op": "relay_result", "id": rid, "wait": 3}, timeout, self.proxy)
            except Exception:
                return None
            if r.get("ok") and r.get("done"):
                self.fails.pop(key, None); return r.get("resp")
            if not r.get("ok"): break
        self._fail(key)
        return None

    async def _work_pump(self, every=0.4):
        """Keep serving NAT-relay work for as long as our own poll round runs (a peer's request can arrive at any
        moment of it); a single tick at one fixed point of the round is what made two NAT clients wait on each other."""
        if not (self.local and self.relay and self.trackers): return
        while True:
            await asyncio.sleep(every)
            try: await self._relay_work_tick()
            except Exception: pass

    async def _relay_work_tick(self):
        """As a NAT relay: pick up queued requests from one tracker per tick and answer them with our own
        embedded server, and honour punch introductions (dial the seeker OUT - the session is ours to
        serve, no tracker in the middle). This is what makes a client behind NAT a real relay.
        Ghost never registers as a NAT relay: the registration request itself dials the tracker directly."""
        if (self.ghost and not self.hive) or not (self.local and self.relay and self.trackers): return
        live = [t for t in self.trackers if self._usable(t)]
        if not live: return
        trk = live[self._work_cursor % len(live)]; self._work_cursor += 1
        req = {"op": "relay_work", "srv": self.local.spub}
        if self._nat_proof.get(_tk(trk)): req["proof"] = self._nat_proof[_tk(trk)]
        w = await self._try(trk, req, timeout=4)
        for it in ((w or {}).get("intros") or [])[:4]:
            await self._punch_dial(it)
        items = [it for it in ((w or {}).get("work") or []) if isinstance(it, dict) and isinstance(it.get("id"), str)
                 and isinstance(it.get("req"), dict)][:8]
        if not items: return
        out = []
        for it in items:
            try: resp = await self.local.handle(it["req"], peer=("relay", 0))
            except Exception: resp = {"ok": False, "err": "relay error"}
            out.append({"id": it["id"], "resp": resp if isinstance(resp, dict) else {"ok": False}})
        await self._try(trk, {"op": "relay_resp", "srv": self.local.spub, "results": out}, timeout=4)

    # ---------------------------------------------------------------- punch: NAT'd relays, no middleman
    def _live_punched(self, spub):
        """Our session to a NAT'd relay, if it is still alive."""
        e = self._punched.get(spub)
        if not e: return None
        c, ts = e
        try: closing = c.w.is_closing()
        except Exception: closing = True
        if time.time() - ts > 300 or closing:
            self._punched.pop(spub, None); return None
        return c

    async def _inbound(self, c):
        """A punched session knocked on OUR socket: the remote dialled out to us and presented its real
        server key. We only claim it when WE asked for an introduction to exactly that relay - a
        session nobody asked for is served by the normal server rules."""
        try: s = c.remote_static.hex()
        except Exception: return False
        if time.time() - self._punch_intent.get(s, 0) > 120: return False
        self._punched[s] = (c, time.time())
        fut = self._punch_wait.pop(s, None)
        if fut is not None and not fut.done(): fut.set_result(c)
        return True

    async def _punch_session(self, trk, spub, timeout=5):
        """Ask the tracker to introduce us to a NAT'd relay (a few bytes of control plane), then use the
        session the relay dials out to us. Success => that relay is a normal relay for us: requests ride
        our own socket pair and the tracker never sees them. The relay can only dial us when it shares
        our network (same NAT / LAN) - the tracker locks the dial target to the IP we came from."""
        c = self._live_punched(spub)
        if c is not None: return c
        fut = asyncio.get_running_loop().create_future()
        self._punch_wait[spub] = fut
        self._punch_intent[spub] = time.time()
        try:
            r = await self._try(trk, {"op": "punch", "srv": spub, "port": self.local.port if self.local else 0,
                                      "lan": self._lan_ip or ""}, timeout=4)
            if (r or {}).get("ok"): c = await asyncio.wait_for(fut, timeout + 6)
            else: c = None
        except Exception:
            c = None
        finally:
            self._punch_wait.pop(spub, None); self._punch_intent.pop(spub, None)
        if c is not None: self._punched[spub] = (c, time.time())
        return c

    async def _punch_call(self, trk, spub, req, timeout=5):
        """One request to a NAT'd relay over our punched session (created on demand)."""
        key = trk + (spub,)
        lock = self._punch_locks.setdefault(key, asyncio.Lock())
        async with lock:
            c = self._live_punched(spub)
            if c is None:
                c = await self._punch_session(trk, spub, timeout)
                if c is None: self._fail(key); return None
            try:
                await asyncio.wait_for(c.send(req), timeout)
                return await asyncio.wait_for(c.recv(), timeout + 5)
            except Exception:
                self._punched.pop(spub, None); self._fail(key); return None

    async def _punch_dial(self, it):
        """The tracker introduced a seeker to us: dial OUT to it (outbound always works through NAT)
        and serve that session - the peer drives it with requests, we answer with our embedded server.
        This is how a client behind NAT becomes a real relay while the tracker only ever sent a few
        bytes. The LAN address is tried first when we share a subnet with the seeker."""
        if not self.local or len(self._punch_out) >= 8: return
        try: ip, port = str(it[0]), int(it[1]); lan = it[2] if len(it) > 2 else ""
        except (TypeError, ValueError, IndexError): return
        if not 0 < port < 65536: return
        mine = self._lan_ip or ""
        cands = []
        if lan and mine and lan.rsplit(".", 1)[0] == mine.rsplit(".", 1)[0]: cands.append((lan, port))
        cands.append((ip, port))
        for t in cands:
            if time.time() - self._punch_dialed.get(t, 0) < 45: continue
            self._punch_dialed[t] = time.time()
            try: c = await connect(t, timeout=4, proxy=False, static=self.local.static)
            except Exception: continue
            task = asyncio.ensure_future(self._serve_punched(c)); self._punch_out.add(task)
            task.add_done_callback(self._punch_out.discard)
            return

    async def _serve_punched(self, c):
        """Serve the peer we dialled out to: roles are inverted on a punched session (the other side
        sends the requests). Exactly the server loop, on our outbound socket."""
        try:
            while True:
                req = await asyncio.wait_for(c.recv(), 600)          # idle sessions are closed
                resp = await self.local.handle(req, peer=("punch", 0))
                await c.send(resp)
        except Exception: pass
        finally:
            c.close()

    def _hints(self):
        """Addresses our contacts' cards carry: people we know can point us back into the network.
        Ghost never dials them: the envelope would arrive with our IP as its return address."""
        if self.ghost: return []
        out = []
        for c in self.contacts.values():
            for a in c.get("ads", []) or []:
                try: out.append((a[0], a[1], a[2]))
                except (IndexError, TypeError, KeyError): pass
        return out

    async def _peers_call(self, tracker, req, timeout=10):
        """One `peers` request to a tracker. Ghost routes it through a random relay (two relays -
        two-hop is forced in ghost), so the directory never learns which IP asked for the swarm.
        The one exception is the BOOTSTRAP: while we know no relay at all, the request goes
        direct - it carries no identity payload (no box, no key, no channel), so the worst it
        links is 'this IP runs SHADE', never 'this IP is this chat identity'."""
        if not self.ghost: return await self._try(tracker, req, timeout)
        if self._proxy_relays(): return await self._proxy_chan_call(tracker, req, timeout=timeout)
        self._ghost_direct += 1
        return await self._try(tracker, req, timeout)

    async def refresh_peers(self):
        """Peer exchange: learn relays from ALL trackers and from a few relays we already know. When the trackers give
        us nothing usable - down, blocked, or answering with a list that holds nobody but ourselves - we do not give up:
        the relays we remembered, our bridges and our contacts' addresses all get asked, and each of them hands out the
        relays IT knows - the network keeps finding itself without a tracker."""
        rel = self._relays()
        live = self._live_trackers()
        trk = {_tk(t) for t in live}
        # v27: include the invite code in every `peers` request so an invite-only tracker hands
        # out its bridges. A tracker that is NOT invite-only ignores the `inv` field entirely.
        peers_req = {"op": "peers"}
        if self.invite_code: peers_req["inv"] = self.invite_code
        rjobs = [(r, dict(peers_req)) for r in random.sample(rel, min(2, len(rel)))]
        # v29 ghost: tracker asks ride the relay path (_peers_call); the direct relay PEX asks stay
        # direct - a relay is the first hop by design.
        if self.ghost:
            async def gj(t):
                async with self._sem(): return t, await self._peers_call(t, dict(peers_req), timeout=8)
            trk_rs = list(await asyncio.gather(*(gj(t) for t in live)))
        else:
            trk_rs = await self._gather_limited([(t, dict(peers_req)) for t in live])
        jobs = [(t, dict(peers_req)) for t in live]        # keys for absorb() stay the trackers themselves
        absorb_rs = trk_rs + await self._gather_limited(rjobs)
        rp = self._rp = {"answers": 0, "trk": 0, "listed": 0, "private_dropped": 0, "me": 0, "pex": [], "fallback": 0, "bridges": 0}

        def absorb(results):
            for srv, r in results:
                st = self._tstat.get(tuple(srv[:2]))
                if st and r:
                    st["store"] = r.get("store", True); st["chan"] = r.get("chan", r.get("store", True))
                    self._set_nat_ok(srv, bool(r.get("nat_relay", True)))
                if r and len(srv) == 3 and tuple(srv[:2]) not in trk \
                        and (srv[0], srv[1]) in self.known and self.known[(srv[0], srv[1])][0] == srv[2].lower():
                    self.known[(srv[0], srv[1])] = (srv[2].lower(), time.time())   # a relay that just answered stays
                if r and self._tstat.get(tuple(srv[:2])):                          # cached: working relays never age out
                    rp["answers"] += 1
                    if tuple(srv[:2]) in trk: rp["trk"] += 1
                    rp["pex"].append("on" if r.get("pex", True) else "OFF")
                for e in (r or {}).get("bridges", [])[:10] if isinstance((r or {}).get("bridges", []), list) else []:
                    try:                                            # a bridge another user volunteered: keep it, use it, pass it on
                        h, p, sp = e
                        if isinstance(h, str) and len(h) <= 255 and isinstance(p, int) and 0 < p < 65536 and _hexkey(sp) \
                                and self._public_ok(h) and (not self.local or sp.lower() != self.local.spub):
                            self.bridge_pool[(h, p)] = (sp.lower(), time.time()); self.known[(h, p)] = (sp.lower(), time.time()); rp["bridges"] += 1
                    except (ValueError, TypeError): pass
                for e in (r or {}).get("peers", [])[:40]:
                    rp["listed"] += 1
                    try:
                        if isinstance(e, list) and len(e) == 3 and isinstance(e[0], str) and not self._public_ok(e[0]): rp["private_dropped"] += 1
                        if isinstance(e, list) and len(e) >= 3 and self.local and e[2] == self.local.spub: rp["me"] += 1
                        if isinstance(e, list) and len(e) == 4 and e[3] == 1 and _hexkey(e[2]):
                            # a NAT relay: ("", 0, spub, 1) from the tracker itself, or the proxy address when
                            # another relay passed it on. The tracker we asked is the trusted default hop.
                            h, p = (srv[0], srv[1]) if not e[0] else (e[0], e[1])
                            sp = e[2].lower()
                            if (not self.local or sp != self.local.spub) and self._public_ok(h):
                                self.nat_known[sp] = {"trk": (h, p), "seen": time.time()}
                            continue
                        h, p, sp = e
                        if isinstance(h, str) and isinstance(p, int) and _hexkey(sp) and self._public_ok(h) \
                                and (not self.local or sp != self.local.spub):
                            self.known[(h, p)] = (sp.lower(), time.time())
                    except (ValueError, TypeError): pass

        absorb(absorb_rs)
        # Ask bridges / remembered relays / contacts' addresses whenever the trackers left us without a
        # usable peer list: no tracker answered, OR every answer carried nobody but ourselves (a fresh
        # tracker, a filtered swarm - the 'only me: 1' case). Seeds are asked first: they exist exactly
        # for the moment when the tracker no longer helps.
        if rp["trk"] == 0 or rp["listed"] - rp["me"] <= 0:
            seen = {tuple(j[0][:2]) for j in jobs}
            pool = [x for x in [(h, p, sp) for (h, p), sp in self.seeds.items()] + [(h, p, v[0]) for (h, p), v in self.bridge_pool.items()]
                    + list(self._relays()) + self._hints()
                    if tuple(x[:2]) not in seen and len(x) == 3 and (not self.local or x[2] != self.local.spub)]
            random.shuffle(pool)
            seeds_first = sorted(pool, key=lambda x: not ((x[0], x[1]) in self.seeds or (x[0], x[1]) in self.bridge_pool))   # bridges before everything else
            fb = seeds_first[:8]; rp["fallback"] = len(fb)
            if fb: absorb(await self._gather_limited([(r, dict(peers_req)) for r in fb]))     # v27: invite code in fallback too
        for k in sorted(self.known, key=lambda k: self.known[k][1])[:-MAX_KNOWN]: del self.known[k]
        for (h, p), sp in self.seeds.items(): self.known[(h, p)] = (sp, time.time())          # bridges never age out
        now = time.time()                                                                       # learned bridges: newest 50, none older than 14 days
        for k in [k for k, v in self.bridge_pool.items() if now - v[1] > CACHE_AGE]: del self.bridge_pool[k]
        for k in sorted(self.bridge_pool, key=lambda k: self.bridge_pool[k][1])[:-BRIDGE_POOL_MAX]: del self.bridge_pool[k]
        self._last_refresh = time.time()

    def _servers(self, target: bytes, ntrackers=None):
        """Where a blob for `target` lives: storing trackers (rendezvous order; all, or the first `ntrackers`) + the K
        XOR-closest relays. Without a confirmed storing tracker the swarm takes over: K_OFFLINE relays instead of 3."""
        return self._mail_trackers(target, ntrackers) + closest(target, self._relays(), self._relay_k())

    def _poll_servers(self, target: bytes, window):
        """Where to look for mail for `target`: this round's trackers plus the closest relays - wider than the
        send width (POLL_OFFLINE vs K_OFFLINE) when no tracker is confirmed storing, so mail that landed on
        ANY relay the sender could have chosen is still found (the two cached lists never fully agree).
        Every POLL_WIDEN_EVERYth round asks EVERY relay we know instead of just the closest: the one
        cheap way to heal two lists that drifted apart while the network was dark."""
        if self._confirmed_storing(): return window + closest(target, self._relays(), K)
        rel = self._relays()
        if self.ghost: rel = [r for r in rel if len(r) == 3]     # ghost: no NAT-via dials through a tracker
        if len(rel) > POLL_OFFLINE and self._poll_n % POLL_WIDEN_EVERY == POLL_WIDEN_EVERY - 1:
            return window + random.sample(rel, min(POLL_WIDEN_MAX, len(rel)))
        return window + closest(target, rel, POLL_OFFLINE)

    # ---------------------------------------------------------------- gossip: the swarm carries the mail
    # With the tracker gone the relays ARE the mail system - so they must not just SIT on mail, they
    # must move it towards where the owner will look. Periodically one relay dials another (outbound
    # only - behind NAT/firewall this works exactly like polling), they exchange mailbox summaries,
    # and each side pulls what it should hold / pushes what the other should hold instead. The rank
    # rule below makes the copies converge onto the same closest relays on both sides of a send, so
    # sender and recipient find each other even when their relay lists never agreed.
    def _gx_ids(self, peer_spub=None):
        """The relay ids visible to me right now (me + every relay I know + the peer), deduped."""
        ids = {}
        if self.local: ids[self.local.spub] = node_id(self.local.spub)
        for (h, p), (s, ts) in self.known.items():
            if len(s) == 64: ids.setdefault(s.lower(), node_id(s))
        if peer_spub: ids.setdefault(peer_spub.lower(), node_id(peer_spub))
        return ids

    def _gx_decision(self, target: bytes, peer_spub: str, k=None):
        """(pull, push) for one mailbox against one peer. pull: I rank within the closest k of my
        visible swarm, so I should hold a copy of this mailbox too (a small island mirrors everything;
        a big swarm converges on the closest relays only). push: the peer ranks within the closest k
        AND is strictly closer than me, so my copy belongs on it. As PEX converges everybody's view,
        both sides of a send agree on WHERE the mail lives - no tracker needed."""
        k = K_OFFLINE if k is None else k
        t = int.from_bytes(target, "big")
        d = lambda i: int.from_bytes(i, "big") ^ t
        ids = self._gx_ids(peer_spub)
        mine = d(node_id(self.local.spub)) if self.local else 1 << 999
        theirs = d(node_id(peer_spub))
        pull = sum(1 for i in ids.values() if d(i) < mine) < k
        push = theirs < mine and sum(1 for i in ids.values() if d(i) < theirs) < k
        return pull, push

    def _box_count(self, box):
        m = self.local.mail
        return m.count(box) if hasattr(m, "count") else len(m.get(box, []))

    def _box_shas(self, box):
        m = self.local.mail
        return {sha for sha in m.shas(box)} if hasattr(m, "shas") else \
            {hashlib.sha256(b).hexdigest() for _, b in m.get(box, [])}

    def _gx_accept(self, box, blob):
        """Park one gossiped blob in my own relay store (already hash-checked by the caller)."""
        m = self.local.mail
        if hasattr(m, "put") and hasattr(m, "index"): m.put(box, blob); return True
        lst = m.setdefault(box, [])
        if len(lst) >= MAX_BOX: return False
        lst.append((time.time(), blob)); self.local.mail_bytes += len(blob); return True

    async def _gossip_maybe(self):
        """One gossip sync every GX_EVERY s while no tracker is confirmed storing: pick one direct
        relay, dial it, exchange. NAT'd / proxied peers gossip as dialers only - outbound works
        for everyone, no port forwarding ever enters the picture.
        v29 mesh mode: the swarm syncs ALWAYS (not only when trackers are gone) and each round
        touches up to GX_MESH_PEERS peers, so lists and mail spread like meshtastic floods."""
        if not (self.local and self.relay): return
        if not self.mesh and self._confirmed_storing(): return
        if time.time() - self._gx_ts < GX_EVERY * random.uniform(0.75, 1.25): return
        cands = [r for r in self._relays() if len(r) == 3 and not self._bad((r[0], r[1]))]
        if not cands: return
        self._gx_ts = time.time()
        peers = random.sample(cands, min(GX_MESH_PEERS if self.mesh else 1, len(cands)))
        for peer in peers:
            try:
                await self._gossip_with(peer)
                self._gx_stats["peers"] += 1
            except Exception:
                self._fail((peer[0], peer[1]))

    def _gx_absorb(self, hello):
        """v29 mesh: the RECEIVING side of a gossip hello absorbs the dialer's maps (relay
        addresses + tracker codes), so one round syncs both directions. Bound to our embedded
        server as `gx_absorb`. Mesh-gated, public-filtered, bounded exactly like the dialer's
        absorption of the answer."""
        if not self.mesh or not isinstance(hello, dict): return
        for e in (hello.get("ads") or [])[:GX_ADS]:
            try:
                h, p, s = e
                if isinstance(h, str) and isinstance(p, int) and _hexkey(s) and self._public_ok(h) \
                        and (not self.local or s.lower() != self.local.spub):
                    self.known[(h, p)] = (s.lower(), time.time())
            except (ValueError, TypeError): continue
        if isinstance(hello.get("trks"), list): self._absorb_trackers(hello["trks"][:GX_TRKS])

    async def _gossip_with(self, peer):
        """One anti-entropy round against `peer` (host, port, spub): hello -> pull -> push, all bounded.
        Every request is a plain outbound dial; the peer only ever answers.
        v29 mesh: the hello also carries a sample of our relay addresses and our tracker codes,
        and we absorb the peer's - the swarm shares its maps (lists) the same way it shares mail.
        Everything is public-filtered on ingest (a LAN address never spreads)."""
        now = time.time()
        boxes = list(self.local.mail)
        random.shuffle(boxes)
        hello = {"op": "gx", "boxes": [[b, self._box_count(b)] for b in boxes[:GX_BOXES]]}
        if self.mesh:
            ads = [[h, p, s] for (h, p), (s, ts) in sorted(self.known.items(), key=lambda kv: -kv[1][1])
                   if len(s) == 64 and self._public_ok(h)][:GX_ADS]
            if ads: hello["ads"] = ads
            if self.trackers: hello["trks"] = [tracker_code(t) for t in self.trackers[:GX_TRKS]]
        r = await self._try(peer, hello, timeout=8)
        if not (r and r.get("ok")): return
        self._gx_stats["rounds"] += 1
        if self.mesh:
            for e in (r.get("ads") or [])[:GX_ADS]:
                try:
                    h, p, s = e
                    if isinstance(h, str) and isinstance(p, int) and _hexkey(s) and self._public_ok(h) \
                            and (not self.local or s.lower() != self.local.spub):
                        self.known[(h, p)] = (s.lower(), time.time())
                except (ValueError, TypeError): continue
            if isinstance(r.get("trks"), list): self._absorb_trackers(r["trks"][:GX_TRKS])
        # PULL: boxes the peer holds that I should hold too (I rank in the closest, I have fewer copies)
        pulls = []
        for e in (r.get("boxes") or []):
            if len(pulls) >= GX_PULL: break
            if not (isinstance(e, list) and len(e) == 2 and isinstance(e[0], str) and isinstance(e[1], int)): continue
            box, cnt = e
            if cnt <= 0 or self._box_count(box) >= cnt: continue
            try: tb = b64d(box)
            except Exception: continue
            if len(tb) != 32: continue
            if self._gx_decision(hashlib.sha256(tb).digest(), peer[2])[0]: pulls.append(box)
        for box in pulls:
            rr = await self._try(peer, {"op": "gxget", "box": box, "have": sorted(self._box_shas(box))[:512],
                                        "max": GX_BYTES}, timeout=10)
            got = 0
            for it in (rr or {}).get("blobs") or []:
                if got >= GX_BLOBS: break
                if not (isinstance(it, list) and len(it) == 2 and isinstance(it[0], str) and isinstance(it[1], str)): continue
                sha, bl = it
                try: blob = b64d(bl)
                except Exception: continue
                if hashlib.sha256(blob).hexdigest() != sha: continue      # hash is the contract: no junk
                if self._gx_accept(box, blob): got += 1
            if got: self._gx_stats["pulled"] += got
        # PUSH: boxes I hold that the peer should hold instead (it ranks in the closest, closer than me)
        pushes = []
        for box in boxes[:GX_BOXES]:
            if len(pushes) >= GX_PUSH: break
            if not self._box_count(box): continue
            try: tb = b64d(box)
            except Exception: continue
            if len(tb) != 32: continue
            if self._gx_decision(hashlib.sha256(tb).digest(), peer[2])[1]: pushes.append(box)
        for box in pushes:
            entries = self.local.mail.get(box, []) if hasattr(self.local.mail, "get") and \
                not hasattr(self.local.mail, "index") else list(self.local.mail[box])
            blobs = [b for t, b in entries if now - t < 7 * 86400][:GX_BLOBS]
            payload, n = [], 0
            for b in blobs:
                payload.append([hashlib.sha256(b).hexdigest(), b64e(b)]); n += len(b)
                if n >= GX_BYTES: break
            rr = await self._try(peer, {"op": "gxput", "box": box, "blobs": payload}, timeout=10)
            if rr and rr.get("ok"): self._gx_stats["pushed"] += rr.get("got", 0)

    # ---------------------------------------------------------------- contacts / mailboxes
    def _boxes(self):
        if self._bx is None:
            self._bx = {_ed_pub(k): k for k in self.intro}
            for c in self.contacts.values():
                if c.get("my_box"): k = _ed_load(c["my_box"]); self._bx[_ed_pub(k)] = k
        return self._bx

    def card(self):
        # v29 ghost: the card carries the identity, never an address. In ghost mode no advert can
        # exist (announce is off), and the empty-ads form is enforced here so the invariant
        # "ghost card has no IP" holds no matter how the node was configured.
        return make_card(self.ident, _ed_pub(self.intro[0]), [] if self.ghost else self.advert)

    def rotate_intro(self):
        """New intro mailbox for future cards; the two previous ones keep being polled."""
        self.intro = [Ed25519PrivateKey.generate()] + self.intro[:2]; self._bx = None; self.save()

    def _new_box(self, c):
        c["my_box"] = _ed_raw(Ed25519PrivateKey.generate()); self._bx = None

    def add_contact(self, card, name=None):
        pc = parse_card(card)
        if pc["id"] == self.id: raise CryptoError("that is your own card")
        c = self.contacts.setdefault(pc["id"], {"id": pc["id"], "my_box": None, "ads": []})
        c.update(bundle=pc["bundle"], card=card, box=pc["box"], stub=False)
        if name: c["name"] = name
        c.setdefault("name", None)
        # v29 ghost: an IP on disk is a liability - if this device is ever seized, stored contact
        # addresses would hand out our friends' IPs. Ghost keeps the cards, never the addresses.
        c["ads"] = [] if self.ghost else (self._clean_ads(pc["ads"]) or c["ads"])
        self.save(); return pc["id"]

    def find(self, key):
        """contact id by exact id, id prefix or name"""
        hits = [i for i, c in self.contacts.items() if i == key or i.startswith(key) or c.get("name") == key]
        return hits[0] if len(hits) == 1 else None

    def block(self, pid, on=True): self.contacts[pid]["blocked"] = on; self.save()
    def verify(self, pid, on=True): self.contacts[pid]["verified"] = on; self.save()

    # ---------------------------------------------------------------- profile (self-signed, shown to everyone)
    def display_name(self, pid):
        """Best name for a user: local name, else their signed profile name, else id prefix."""
        if pid == self.id: return (self.profile or {}).get("n") or "me"
        c = self.contacts.get(pid) or {}
        return c.get("name") or (c.get("pfp") or {}).get("n") or pid[:8]

    def set_profile(self, name, bio="", avatar=""):
        """Create/update my profile. Signed with my identity key; recipients verify it."""
        self.profile = make_profile(self.ident, name, bio, avatar)
        for c in self.contacts.values(): c["pf_out"] = 0; c["pf_try"] = 0      # everyone gets the new one with the next message
        self.save(); return self.profile

    async def push_profile(self):
        """Fan the current profile out to contacts that have not reliably received it yet."""
        if not self.profile: return
        await self._push_pf([i for i, c in self.contacts.items() if c.get("card")])

    async def _push_pf(self, targets):
        """Send {t: pf, card} to the given contacts; mark pf_out only for deliveries that succeeded
        (poll re-tries the rest every 30 s, so a friend who was offline still gets name + photo)."""
        if not self.profile or not targets: return
        now = int(time.time())
        targets = [i for i in targets if self.contacts[i].get("pf_out") != self.profile["ts"]]
        if not targets: return
        for i in targets: self.contacts[i]["pf_try"] = now
        try: res = await self._fan(targets, {"t": "pf", "pf": self.profile, "card": self.card()})
        except ConnectionError: return
        for i, how in res.items():
            if how != "failed": self.contacts[i]["pf_out"] = self.profile["ts"]
        self.save()

    def _card_in(self, sender, card):
        """A self-signed card rode inside an E2EE envelope from this sender. Install it only when we
        know them just from incoming mail (stub): the envelope is authenticated end-to-end and the card
        binds id to keys, so the signed profile can then verify and the contact becomes a full friend
        (name + photo in the list, selectable for groups). A contact that already has a card is never
        touched here, so nothing can be swapped underneath an existing relationship."""
        c = self.contacts.get(sender)
        if c is None or c.get("card"): return
        try: pc = parse_card(card)
        except CryptoError: return
        if pc["id"] != sender: return
        c.update(bundle=pc["bundle"], card=card, box=pc["box"], stub=False)
        # v29 ghost: even a friend's self-signed card installs no address on a ghost device.
        c["ads"] = [] if self.ghost else (self._clean_ads(pc["ads"]) or c.get("ads", []))

    def _profile_in(self, sender, env):
        c = self.contacts.get(sender); p = env.get("pf")
        if not c or not isinstance(p, dict): return
        ed = (c.get("bundle") or {}).get("ik_ed")                  # only verifiable with the sender's signed card
        if not ed: return
        vp = verify_profile(ed, p)
        if vp and (not c.get("pfp") or vp["ts"] >= c["pfp"]["ts"]): c["pfp"] = vp; self.save()

    def safety_number(self, pid):
        c = self.contacts[pid]
        ed = b64d(c["bundle"]["ik_ed"]) if c.get("bundle") else self.chan.sessions[pid].remote_ed
        h = hashlib.sha256(b"nexus-safety" + b"".join(sorted([self.ident.ed_pub, ed]))).hexdigest()[:30].upper()
        return " ".join(h[i:i + 5] for i in range(0, 30, 5))

    # ---------------------------------------------------------------- sending
    def _log(self, conv, frm, kind, text, d, **extra):
        e = {"conv": conv, "from": frm, "kind": kind, "text": text, "dir": d, "ts": int(time.time()), **extra}
        self.history.append(e); return e

    @staticmethod
    def _env_ts(env):
        """The sender's clock for an incoming envelope (it rides inside the E2EE payload). Logging the
        incoming message with THIS ts puts both sides on the same timeline: the read receipt the peer
        sends back references a ts the SENDER can compare against its own message ts, so ✓✓ works no
        matter how far the two machines' clocks have drifted (before, the receipt could never catch up
        when the reader's clock ran behind). Peers from older builds send no ts: local clock as before."""
        now = int(time.time())
        try: ts = int(env.get("ts"))
        except (TypeError, ValueError): return now
        return ts if 0 < ts <= now + 3600 else now

    def _ttl_extra(self, ttl):
        return {"ttl": ttl} if ttl else {}

    def _q_extra(self, q):
        return {"q": q} if q else {}

    def _find_by_id(self, conv, mid, kinds=("msg", "group_msg", "file", "group_file"), dirs=None):
        if not isinstance(mid, str): return None
        for e in reversed(self.history):
            if e["conv"] == conv and e.get("id") == mid and e["kind"] in kinds \
                    and (dirs is None or e["dir"] in dirs): return e
        return None

    def _purge_ttl(self):
        """Drop messages whose self-destruct timer has passed (timer runs from send time, so an
        offline recipient simply never sees it - privacy wins over delivery)."""
        now = int(time.time())
        keep = [e for e in self.history if not (e.get("ttl") and now >= e["ts"] + e["ttl"])]
        if len(keep) != len(self.history): self.history = keep; self.save()

    async def send(self, to_id, text, ttl=0, reply=None):
        mid = os.urandom(8).hex()
        ttl, q = _ttl_ok(ttl), _q_ok(reply)
        env = {"t": "m", "x": text, "i": mid}
        if ttl: env["ttl"] = ttl
        if q: env["q"] = q
        how = await self._send_env(to_id, env)
        self._log(to_id, self.id, "msg", text, "out", id=mid, **self._ttl_extra(ttl), **self._q_extra(q),
                  **({"pend": 1} if how == "queued" else {}))
        self.save(); return how

    async def edit(self, to_id, mid, text):
        """Edit my own 1:1 message in place and re-send it flagged as an edit."""
        e = self._find_by_id(to_id, mid, kinds=("msg",), dirs=("out",))
        if not e: raise CryptoError("message not found")
        e["text"], e["ed"] = text, 1
        await self._send_env(to_id, {"t": "m", "x": text, "i": mid, "ed": 1})
        self.save()

    async def delete_msg(self, to_id, mid):
        """Delete my own message for everyone: my copy becomes a tombstone and the peer is told."""
        e = self._find_by_id(to_id, mid, dirs=("out",))
        if not e: raise CryptoError("message not found")
        e.update(kind="deleted", text="")
        for k in ("manifest", "q", "rx"): e.pop(k, None)
        await self._send_env(to_id, {"t": "del", "i": mid}); self.save()

    async def react(self, to_id, mid, emoji, on=True):
        """React to a message (mine or my peer's) and fan the reaction out."""
        if not _rx_ok(emoji): raise CryptoError("bad reaction")
        e = self._find_by_id(to_id, mid)
        if not e: raise CryptoError("message not found")
        rx = e.setdefault("rx", {})
        ids = rx.setdefault(emoji, [])
        if on and self.id not in ids: ids.append(self.id)
        if not on and self.id in ids: ids.remove(self.id)
        if not ids: del rx[emoji]
        if not rx: e.pop("rx", None)
        await self._send_env(to_id, {"t": "rm", "i": mid, "e": emoji, "on": 1 if on else 0}); self.save()

    async def send_typing(self, to_id):
        try: await self._send_env(to_id, {"t": "ty"})
        except (CryptoError, ConnectionError): pass

    async def send_read(self, to_id, upto):
        """Tell the peer I have read everything up to `upto` (a message ts in this conversation)."""
        try: await self._send_env(to_id, {"t": "rd", "ts": int(upto)})
        except (CryptoError, ConnectionError): pass

    async def _send_env(self, to_id, env):
        c = self.contacts.get(to_id)
        if not c or c.get("blocked"): raise CryptoError("unknown or blocked contact")
        if not c.get("my_box"): self._new_box(c)
        # Our self-signed card rides on EVERY envelope: whoever can receive our mail must be able to
        # add us back (group creation, profile verification, name display all need it). Without this,
        # a friend who was added by card never learns OUR card unless we happen to push a profile -
        # so they stayed a stub forever and could not pick us for a new group. The receiver only ever
        # installs a card it does not have yet (_card_in), so this cannot swap an existing identity.
        env = dict(env, card=self.card())
        env.setdefault("ts", int(time.time()))                   # sender's clock inside the E2EE payload: the
                                                                 # receiver logs the message with THIS ts, so
                                                                 # read receipts (✓✓) survive clock skew between
                                                                 # machines (a "rd" receipt keeps its own ts)
        if self.profile and c.get("bundle") and c.get("pf_out") != self.profile["ts"]:
            env = dict(env, pf=self.profile); c["pf_out"] = self.profile["ts"]     # profile rides inside E2EE until confirmed
        env = dict(env, rb=_ed_pub(_ed_load(c["my_box"])),
                   ad=[] if self.ghost else self.advert)   # reply mailbox inside E2EE; v29 ghost: no address rides along
        wire_blob = self.chan.encrypt(to_id, json.dumps(env).encode(), c.get("bundle"))
        self.save()                                                           # ratchet advanced
        try:
            return await self._deliver(c, wire_blob)
        except ConnectionError:
            if env.get("t") in QUEUEABLE and c.get("box"):
                self._queue(to_id, c, env, wire_blob)                          # the message is NOT lost: it will
                return "queued"                                               # keep trying (see _flush_outbox)
            raise

    # ---------------------------------------------------------------- outbox: undelivered mail keeps trying
    def _queue(self, to_id, c, env, wire_blob):
        """Park an undeliverable envelope (already sealed) for later. Every poll round flushes a few entries;
        a queued message survives restarts and is delivered the moment ANY path exists - a relay comes back,
        the tracker returns, the friend gets a port open. Relays hold mail 7 days, but every retry re-puts,
        so a message circulates for as long as this node lives (capped: OUTBOX_MAX entries, OUTBOX_AGE)."""
        mid = env.get("i")
        e = {"to": to_id, "box": c.get("box"), "blob": b64e(wire_blob), "ts": int(time.time()), "tries": 0,
             "next": 0, "mid": mid if isinstance(mid, str) else None,
             "conv": env.get("g") if isinstance(env.get("g"), str) else to_id}
        self.outbox = [x for x in self.outbox if x["blob"] != e["blob"]]       # the same envelope only once
        self.outbox.append(e)
        del self.outbox[:-OUTBOX_MAX]
        self.save()

    async def _flush_outbox(self):
        """Deliver queued mail as soon as any path accepts it. A few entries per round (oldest first), each with
        its own back-off so a message that cannot go through yet does not hammer the network; delivered entries
        are dropped and their chat bubble's pending flag is cleared (⏳ becomes ✓)."""
        if not self.outbox: return
        now = int(time.time())
        todo, self.outbox = self.outbox[:], []          # entries queued while we work land on the fresh list
        todo.sort(key=lambda e: (len(e.get("blob") or "") // 1024, e.get("ts", 0)))   # small messages first:
                                                                                      # they must not wait behind a
                                                                                      # big file manifest's retries
        sent, kept = 0, []
        for e in todo:
            c = self.contacts.get(e["to"])
            if not c or c.get("blocked") or now - e["ts"] > OUTBOX_AGE: continue     # gone / blocked / expired
            if sent >= OUTBOX_BATCH or e.get("next", 0) > now:
                kept.append(e); continue
            try:
                tr = e.get("tries", 0)
                wide = 0 if tr < DELIVER_WIDE_AFTER else (1 if tr < DELIVER_ALL_AFTER else 2)
                await self._deliver(c, b64d(e["blob"]), box=e["box"], wide=wide)
                sent += 1
                if e.get("mid"):
                    for h in reversed(self.history):                    # ⏳ -> ✓ in the chat that sent it
                        if h["conv"] == e["conv"] and h.get("id") == e["mid"] and h["dir"] == "out" and h.get("pend"):
                            h.pop("pend", None); break
            except ConnectionError:
                e["tries"] = e.get("tries", 0) + 1
                e["next"] = now + min(600, 4 ** min(e["tries"], 5))     # 4 s .. 10 min, forever after
                kept.append(e)
            except Exception: kept.append(e)
        self.outbox = kept + self.outbox
        if sent or len(self.outbox) != len(kept): self.save()

    def _deliver_servers(self, tgt: bytes, wide=0):
        """Where a delivery attempt puts the envelope. wide=0: the classic set (storing trackers + the
        K / K_OFFLINE closest relays). wide=1 (a few failed tries): an extra random ring around them.
        wide=2 (still nothing): EVERY relay we know, closest first - a recipient whose list we never
        agreed with still gets reached, whatever the drift."""
        if not (wide and not self._confirmed_storing()): return self._servers(tgt)
        rel = self._relays()
        near = closest(tgt, rel, K_OFFLINE)
        rest = [r for r in rel if r not in near]; random.shuffle(rest)
        rel = near + (rest[:8] if wide == 1 else rest)
        return self._mail_trackers(tgt) + rel[:80]

    async def _deliver(self, c, wire_blob, box=None, wide=0):
        box = box or c.get("box")
        if not box: raise ConnectionError("no mailbox known for this contact")
        req = {"op": "put", "box": box, "blob": b64e(wire_blob)}
        # v29 ghost: never dial a contact's own socket - the envelope would arrive with our IP as
        # its return address, and the contact's device (or its logs) then holds IP + identity.
        # Everything rides the mailboxes and the relays, exactly as the sealed blob model intends.
        if c.get("ads") and not self.ghost:              # 1) straight to the recipient's own node - all
            ads = list(c.get("ads"))[:4]                 # addresses AT ONCE (the old sequential tries
            res = await asyncio.gather(*(self._try(ad, req, timeout=3) for ad in ads))   # made every stale
            for ad, r in zip(ads, res):                  # address add 3 s to every single send)
                if r and r.get("ok"): return "direct"
        await self._ensure_relays()
        tgt = hashlib.sha256(b64d(box)).digest()         # 2) every storing tracker + the K XOR-closest relays
        servers = self._deliver_servers(tgt, wide)
        fast = [s for s in servers if not self._is_via(s)]              # trackers + direct relays answer fast;
        slow = [] if self.ghost else [s for s in servers if self._is_via(s)]   # NAT relays answer through the proxy
        # v26: 1:1 mailbox puts go through a random relay too (proxied_mail_put_many), so the
        # tracker / direct relay cannot log "this IP owns box X". Same upgrade v25 gave channels.
        oks = await self._proxy_mail_put_many(fast, req)
        if oks and slow:                                               # fast path secured: NAT-relay copies are
            bg = asyncio.ensure_future(self._put_many(slow, req))      # pure redundancy - replicate without
            self._bg.add(bg); bg.add_done_callback(self._bg.discard)   # stalling the send
        elif not oks and slow:
            oks = await self._put_many(slow, req)                      # nothing fast answered: NAT relays it is
        if not oks:                                                    # self-heal once: forget old relay failures, re-announce,
            self._forgive()                                            # re-read the relay list and try every relay again
            if time.time() - self._heal_ts > 10:                       # (throttled: the outbox flush retries often)
                self._heal_ts = time.time()
                try: await self._announce(); await self.refresh_peers()
                except Exception: pass
            servers = self._servers(tgt)
            if self.ghost:                                             # ghost: the retry stays on the relay path too
                oks = await self._proxy_mail_put_many([x for x in servers if not self._is_via(x)], req)
            else:
                oks = await self._put_many([x for x in servers if not self._is_via(x)] + [x for x in servers if self._is_via(x)], req)
        if not oks and self.local and self.advert and self.relay:
            # v31.2 LAST-RESORT SELF-HOLD (the ghost dead-end fix). A ghost whose only relays are
            # NAT-via can reach nothing: handing work to a NAT relay means dialing the tracker with
            # a box hash inside (refused by design) and dialing the tracker directly is refused too
            # (a box hash must never sit next to our IP). Without a direct relay every send died
            # here with "no relay accepted" - while the non-ghost path below already accepts "a copy
            # on us is enough to proceed" for chunks. Same rule for mail now: hold the sealed
            # envelope in OUR OWN relay store. No privacy cost: nothing leaves this machine, no
            # server learns the box hash, our own poll never drains foreign boxes, and a recipient
            # that lists us as a relay fetches from us directly (a relay is the first hop by
            # design). Mesh gossip re-spreads the copy when closer relays appear.
            try:
                if self._gx_accept(box, wire_blob):
                    self._self_held = getattr(self, "_self_held", 0) + 1
                    return "mailbox"                     # stored in a mailbox - ours
            except Exception:
                pass
        if not oks:
            why = self.why()
            if self._put_errs: why += ", refused: " + ", ".join(self._put_errs[:3])   # e.g. a tracker whose storage is full
            raise ConnectionError("no relay accepted the message - " + why)
        return "mailbox"

    def _forgive(self):
        """Drop every relay failure (trackers keep their own back-off): a fresh start for the relay list."""
        tk = {_tk(t) for t in self.trackers}
        for k in [k for k in self.fails if k not in tk]: self.fails.pop(k, None); self._fail_ts.pop(k, None)

    # ---------------------------------------------------------------- sneakernet (v28)
    # The last-resort path when even the national internet is closed: mail rides a USB stick.
    # A village with one connected machine, a courier crossing a checkpoint, two laptops on the
    # same bus - the file carries sealed envelopes and relay mail the same way the swarm does.
    # Everything in the file is already sealed (the mail is ciphertext, the outbox envelopes are
    # E2EE); nothing plaintext ever rides the stick, so a seized stick leaks nothing. The mesh
    # picks the mail up from whichever node imports the file and it flows exactly like mail that
    # arrived over the network - no server ever sees more than the usual opaque blobs.
    SNEAK_MAX_BLOBS = 2000                    # relay blobs carried per file (oldest dropped first)
    SNEAK_MAX_BYTES = 256 << 20               # total blob budget of one file

    def sneakernet_export(self, path) -> dict:
        """Write one portable mail bundle: our undelivered outbox + the sealed relay mail we hold.
        Returns a small summary (counts) for the UI."""
        mail, total = [], 0
        if self.local:
            for box in list(self.local.mail):
                try: items = self.local.mail[box]
                except Exception: continue
                if not items: continue
                blobs = [b for _, b in items][-self.SNEAK_MAX_BLOBS:]
                if blobs: mail.append([box, [b64e(b) for b in blobs]]); total += len(blobs)
                if total >= self.SNEAK_MAX_BLOBS: break
        out = {"v": 1, "app": "shade-sneakernet", "ts": int(time.time()),
               "outbox": [e for e in self.outbox[:OUTBOX_MAX]],
               "mail": mail[:self.SNEAK_MAX_BLOBS]}
        blob = json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode()
        tmp = str(path) + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(blob)
        os.replace(tmp, str(path))
        return {"outbox": len(out["outbox"]), "boxes": len(out["mail"]),
                "blobs": sum(len(m[1]) for m in out["mail"]), "bytes": len(blob), "path": str(path)}

    def sneakernet_import(self, path) -> dict:
        """Ingest a bundle written by sneakernet_export (here or on another node): relay mail
        lands in our own relay store (it circulates from here on), undelivered envelopes join
        our outbox and keep retrying the normal delivery paths. Duplicates are dropped by the
        blob hash - importing the same stick twice is harmless."""
        with open(str(path), "rb") as f: d = json.loads(f.read())
        if not isinstance(d, dict) or d.get("app") != "shade-sneakernet": raise CryptoError("not a SHADE sneakernet file")
        got_mail = got_out = 0
        if self.local and self.relay:
            for box, blobs in (d.get("mail") or [])[:self.SNEAK_MAX_BLOBS]:
                if not (isinstance(box, str) and isinstance(blobs, list)): continue
                try:
                    if len(b64d(box)) != 32: continue
                except CryptoError: continue
                have = self._box_shas(box) if hasattr(self, "_box_shas") else set()      # already holding it?
                for bl in blobs[-MAX_BOX:]:
                    try: blob = b64d(bl)
                    except CryptoError: continue
                    if len(blob) > MAX_BLOB: continue
                    if hashlib.sha256(blob).hexdigest() in have: continue                 # duplicate: importing twice is a no-op
                    if self._gx_accept(box, blob): got_mail += 1
        known = {e["blob"] for e in self.outbox}
        for e in (d.get("outbox") or [])[:OUTBOX_MAX]:
            if not isinstance(e, dict) or not isinstance(e.get("blob"), str): continue
            if e["blob"] in known: continue
            try:
                to, box = str(e["to"]), str(e.get("box") or "")
                ts = int(e.get("ts") or 0); tries = max(0, int(e.get("tries") or 0))
                if time.time() - ts > OUTBOX_AGE: continue
            except (TypeError, ValueError): continue
            self.outbox.append({"to": to, "box": box, "blob": e["blob"], "ts": ts, "tries": tries,
                                "next": 0, "conv": str(e.get("conv") or to),
                                "mid": e.get("mid") if isinstance(e.get("mid"), str) else None})
            got_out += 1
        if got_out: self.save()
        return {"mail": got_mail, "outbox": got_out}

    def why(self):
        """One line the page can show when nothing could be delivered: what this node knows right now."""
        up, storing = self.trackers_up()
        direct = [r for r in self._relays() if len(r) == 3]; via = [r for r in self._relays() if len(r) == 4]
        brok = [("yes" if self._nat_relay_ok.get(_tk(t), True) else "no") for t in self.trackers]
        rp = getattr(self, "_rp", {})
        return (f"trackers up {up}/{len(self.trackers)}, direct relays {len(direct)}, relays via tracker {len(via)}, "
                f"tracker brokers [{', '.join(brok)}], my socket {'reachable' if self.advert else 'not reachable (NAT/firewall)'}, "
                f"registered as NAT relay {'yes' if self._nat_proof else 'no'}, "
                f"queued {len(self.outbox)}, self-held {getattr(self, '_self_held', 0)}, "
                f"last peer list: {rp.get('listed', 0)} entries from {rp.get('answers', 0)} tracker(s) "
                f"(only me: {rp.get('me', 0)}, dropped as private address: {rp.get('private_dropped', 0)}, "
                f"tracker relay-list switch: {'/'.join(rp.get('pex', [])) or '?'}), "
                f"private addresses accepted: {'yes' if self.allow_private or self._lan_auto else 'NO'}, "
                f"bridges {len(self.seeds)}, same-network finds {len(self._lsd_seen)}, "
                f"{'trackers gave no usable peer list: asked ' + str(rp.get('fallback', 0)) + ' bridge/relay/contact instead' if rp.get('fallback', 0) else 'tracker answered'}")

    # ---------------------------------------------------------------- receiving
    def _sign_fetch(self, box, key):
        ts, nonce = int(time.time()), os.urandom(8).hex()
        return {"box": box, "ts": ts, "nonce": nonce, "sig": b64e(key.sign(f"fetch|{box}|{ts}|{nonce}".encode()))}

    async def poll(self):
        # Serve NAT-relay work FIRST and concurrently with our own fetch: two clients behind NAT reach each
        # other only through the tracker proxy, and each fetch waits for the OTHER side's relay tick. If the tick
        # ran after the fetch (as before), both polls waited for each other until timeout, the relay's fail counter
        # hit 3 and the relay vanished from the list (relays = 0, no message could be sent).
        try: await self._relay_work_tick()                                # one tick right away (registers / authenticates us)
        except Exception: pass
        work = asyncio.ensure_future(self._work_pump())                   # ...then keep ticking while this round runs
        await self._ensure_relays()
        self._poll_n += 1                                                 # widened rounds scan every relay we know
        self._purge_ttl()                                                 # self-destruct timers first
        # retry profile pushes that failed / reach newly added contacts (throttled), and
        # refresh everyone now and then in case an old mailbox blob was lost on the trackers.
        if self.profile:
            now = int(time.time())
            due = [i for i, c in self.contacts.items() if c.get("card")
                   and c.get("pf_out") != self.profile["ts"] and now - c.get("pf_try", 0) > 30]
            if due: self._todo.append(self._push_pf(due))
            elif now - getattr(self, "_pf_refresh", 0) > 900:
                self._pf_refresh = now
                for c in self.contacts.values(): c["pf_out"] = 0
        boxes, blobs = dict(self._boxes()), []
        if self.local:
            for b in boxes: blobs += self.local.take(b)
        trk = self._mail_trackers(); n = len(trk)         # with many trackers ask a few per round and rotate through all of them
        if n <= self.poll_trackers: window = trk
        else: window = [trk[(self._cursor + i) % n] for i in range(self.poll_trackers)]; self._cursor = (self._cursor + self.poll_trackers) % n
        plan = {}
        for b in boxes:
            for srv in self._poll_servers(hashlib.sha256(b64d(b)).digest(), window): plan.setdefault(tuple(srv), []).append(b)
        sem = asyncio.Semaphore(8)

        async def fetch(srv, bs):
            async with sem:
                # v26: route fetches through a relay so the tracker cannot log "this IP polls
                # box X" - the same privacy upgrade v25 gave to channel ops.
                r = await self._proxy_mail_call(srv, {"op": "fetch", "reqs": [self._sign_fetch(b, boxes[b]) for b in bs]})
            try:
                if r and r.get("ok"):
                    for lst in r["blobs"].values(): blobs.extend(base64.b64decode(x, validate=True) for x in lst)
            except Exception: pass
        # isolate => one connection per mailbox, so a relay cannot cluster our mailboxes by connection
        jobs = [fetch(s, [b]) for s, bs in plan.items() for b in bs] if self.isolate else \
               [fetch(s, bs[:64]) for s, bs in plan.items()]
        await asyncio.gather(*jobs)
        try: await self._flush_outbox()                                   # mail we could not send before: try again now
        except Exception: pass
        out = []
        for blob in blobs:
            h = hashlib.sha256(blob).hexdigest()
            if h in self.seen_blobs: continue                     # same blob via another relay
            try:
                sender, pt = self.chan.decrypt(blob); env = json.loads(pt)
                if not isinstance(env, dict): raise ValueError
            except (CryptoError, ValueError): self.rejected += 1; continue      # forged / replay / corrupt
            self.seen_blobs[h] = None
            while len(self.seen_blobs) > 5000: self.seen_blobs.popitem(last=False)
            ev = self._dispatch(sender, env)
            if ev: out.append(ev)
        todo, self._todo = self._todo, []
        for coro in todo:
            try: await coro
            except Exception: pass
        if out or blobs: self.save()
        work.cancel()                                                     # stop the pump once our own round is done
        try: await work
        except BaseException: pass
        try: await self._relay_work_tick()                                # final tick, exactly as before (serve as a NAT relay)
        except Exception: pass
        try: await self.sync_channels()                                   # channels are pull-only: fetch on demand
        except Exception: pass
        return out

    def _rx_in(self, sender, env):
        """A reaction arrived: {t:rm, i:mid, e:emoji, on:0/1} (+ g for groups)."""
        mid, emoji = env.get("i"), env.get("e")
        if not _rx_ok(emoji) or not isinstance(mid, str): return
        conv = env.get("g") if isinstance(env.get("g"), str) else sender
        e = self._find_by_id(conv, mid)
        if not e: return
        rx = e.setdefault("rx", {})
        ids = rx.setdefault(emoji, [])
        if env.get("on"):
            if sender not in ids and len(ids) < MAX_RX_PER_EMOJI and len(rx) <= MAX_RX_PER_MSG: ids.append(sender)
        elif sender in ids: ids.remove(sender)
        if not ids: del rx[emoji]
        if not rx: e.pop("rx", None)

    def _del_in(self, sender, env):
        """The sender deleted their own message for everyone."""
        conv = env.get("g") if isinstance(env.get("g"), str) else sender
        e = self._find_by_id(conv, env.get("i"), dirs=("in",))
        if not e: return
        e.update(kind="deleted", text="")
        for k in ("manifest", "q", "rx", "ttl"): e.pop(k, None)

    def _dispatch(self, sender, env):
        c = self.contacts.get(sender)
        if c is None: c = self.contacts[sender] = {"id": sender, "name": None, "box": None, "my_box": None, "ads": [], "stub": True}
        if c.get("blocked"): return None
        rb = env.get("rb")
        try:
            if isinstance(rb, str) and len(b64d(rb)) == 32: c["box"] = rb
        except (CryptoError, ValueError): pass
        ads = self._clean_ads(env.get("ad"))
        if ads and not self.ghost: c["ads"] = ads       # v29 ghost: incoming IPs are dropped, not stored
        if isinstance(env.get("card"), str): self._card_in(sender, env["card"])   # install a stub sender's self-signed card
        if isinstance(env.get("pf"), dict): self._profile_in(sender, env)      # a profile may ride on any envelope
        t = env.get("t")
        gid = env.get("g")
        if t == "rm": self._rx_in(sender, env); return None
        if t == "del": self._del_in(sender, env); return None
        if t == "ty":                                          # ephemeral typing ping, never stored
            self.typing_in[gid if isinstance(gid, str) and gid in self.groups else sender] = time.time(); return None
        if t == "rd":                                          # ephemeral read receipt
            ts = env.get("ts")
            # the ts references a message WE sent (sender's clock, now riding inside every envelope):
            # it may sit up to an hour in our future when the reader's clock lags - that is exactly
            # the skew this receipt exists to bridge, so the old +60 s window rejected it forever.
            if isinstance(ts, int) and 0 < ts <= int(time.time()) + 3600:
                conv = gid if isinstance(gid, str) and gid in self.groups else sender
                self.read_in[conv] = max(self.read_in.get(conv, 0), ts)
            return None
        q, ttl = _q_ok(env.get("q")), _ttl_ok(env.get("ttl"))
        if t == "m" and isinstance(env.get("x"), str) and isinstance(env.get("i"), str):
            if env.get("ed"):
                e = self._find_by_id(sender, env["i"], kinds=("msg",), dirs=("in",))
                if e: e["text"], e["ed"] = env["x"], 1; self.save()
                return None
            return self._log(sender, sender, "msg", env["x"], "in", id=env["i"][:32], ts=self._env_ts(env),
                             **self._ttl_extra(ttl), **self._q_extra(q))
        if t == "f" and isinstance(env.get("m"), dict):
            m = env["m"]
            return self._log(sender, sender, "file", m.get("name", "file"), "in", manifest=m,
                             id=str(env.get("i") or "")[:32] or None, ts=self._env_ts(env),
                             **self._ttl_extra(ttl), **self._q_extra(q))
        if t == "gf" and isinstance(env.get("m"), dict):                     # a file inside a group
            mid = env.get("i")
            if not isinstance(mid, str) or mid in self.seen_mids: return None
            self.seen_mids[mid] = None
            while len(self.seen_mids) > 5000: self.seen_mids.popitem(last=False)
            m = env["m"]
            return self._log(gid if isinstance(gid, str) and gid in self.groups else sender,
                             sender, "group_file", m.get("name", "file"), "in", manifest=m, id=mid[:32],
                             gid=gid, ts=self._env_ts(env), **self._ttl_extra(ttl), **self._q_extra(q))
        if t in ("gi", "gm", "gl"): return self._group_in(sender, t, env)
        if t == "gq": return self._group_invite_in(sender, env)
        if t == "gok": return self._group_ok_in(sender, env)
        if t == "gno": return self._group_no_in(sender, env)
        return None                                                            # t == "pf" was handled above

    # ---------------------------------------------------------------- groups (invite + approval; servers see 1:1 sealed blobs)
    # Groups have no server-side id: everything is fanned out as sealed 1:1 mail to their members, and
    # joining always needs an explicit approval from the invited user (gq -> gok/gno -> membership).
    async def _fan(self, targets, env):
        res = await asyncio.gather(*(self._send_env(m, env) for m in targets), return_exceptions=True)
        if targets and all(isinstance(r, Exception) for r in res): raise ConnectionError("group message reached nobody")
        return {m: (r if not isinstance(r, Exception) else "failed") for m, r in zip(targets, res)}

    def _cards_for(self, members):
        cards = {self.id: self.card()}
        for m in members:
            if m != self.id and self.contacts.get(m, {}).get("card"): cards[m] = self.contacts[m]["card"]
        return cards

    def _g_public(self, gid):
        """The shareable view of a group: never includes pending/declined lists."""
        g = self.groups[gid]
        return {"gid": gid, "name": g["name"], "admin": g["admin"], "members": list(g["members"]), "v": g["v"],
                "d": g.get("d", ""), "a": g.get("a", "")}

    @staticmethod
    def _ga_ok(a):
        return isinstance(a, str) and len(a) <= MAX_AVATAR_B64 and (not a or a.startswith("data:image/"))

    async def _broadcast_group(self, gid, extra=()):
        g = self.groups[gid]; targets = [m for m in list(g["members"]) + list(extra) if m != self.id]
        return await self._fan(targets, {"t": "gi", "g": self._g_public(gid), "cards": self._cards_for(g["members"])})

    async def create_group(self, name, member_ids, desc="", avatar=""):
        name = str(name).strip()[:40]
        desc, avatar = str(desc or "").strip()[:280], str(avatar or "")
        if avatar and not self._ga_ok(avatar): raise CryptoError("bad group photo")
        member_ids = [m for m in dict.fromkeys(member_ids) if m != self.id]
        if not name: raise CryptoError("the group needs a name")
        if not member_ids: raise CryptoError("pick at least one friend")
        for m in member_ids:
            if not self.contacts.get(m, {}).get("card"): raise CryptoError("every member must be a contact added from a card")
        gid = os.urandom(8).hex(); now = int(time.time())
        self.groups[gid] = {"name": name, "admin": self.id, "members": [self.id], "v": 1, "d": desc, "a": avatar,
                            "pending": {m: now for m in member_ids}, "declined": [], "state": "member"}
        try: await self._fan(member_ids, {"t": "gq", "g": gid, "n": name, "v": 1, "card": self.card()})     # approval requests
        except ConnectionError: pass                                                  # can be re-sent later
        self._log(gid, self.id, "group_created", name, "out", gid=gid); self.save(); return gid

    async def add_member(self, gid, pid):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if g["admin"] != self.id: raise CryptoError("only the admin can change members")
        if not self.contacts.get(pid, {}).get("card"): raise CryptoError("member must be a contact added from a card")
        if pid == self.id or pid in g["members"]: return
        if pid in g.get("declined", []): g["declined"].remove(pid)
        g.setdefault("pending", {})[pid] = int(time.time())
        try: await self._fan([pid], {"t": "gq", "g": gid, "n": g["name"], "v": g["v"], "card": self.card()})
        except ConnectionError: pass
        self.save()

    async def remove_member(self, gid, pid):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if g["admin"] != self.id: raise CryptoError("only the admin can change members")
        if pid == self.id: raise CryptoError("use leave_group")
        if pid in g.get("pending", {}): del g["pending"][pid]; self.save(); return        # cancel a pending invite
        if pid in g["members"]:
            g["members"].remove(pid); g["v"] += 1
            await self._broadcast_group(gid, extra=[pid]); self.save()      # removed member learns it too

    def cancel_invite(self, gid, pid):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if g["admin"] != self.id: raise CryptoError("only the admin can change members")
        if pid in g.get("pending", {}): del g["pending"][pid]; self.save(); return True
        return False

    async def accept_invite(self, gid):
        inv = self.group_invites.get(gid)
        if not inv: raise CryptoError("no pending invite for this group")
        await self._fan([inv["admin"]], {"t": "gok", "g": gid})                      # tell the admin we are in
        self.groups[gid] = {"name": inv["name"], "admin": inv["admin"], "members": [inv["admin"], self.id],
                            "v": int(inv.get("v") or 1), "pending": {}, "declined": [], "state": "joining"}
        del self.group_invites[gid]
        self._log(gid, inv["admin"], "group_joining", inv["name"], "out", gid=gid); self.save()

    async def decline_invite(self, gid):
        inv = self.group_invites.get(gid)
        if not inv: raise CryptoError("no pending invite for this group")
        try: await self._fan([inv["admin"]], {"t": "gno", "g": gid})
        except ConnectionError: pass
        del self.group_invites[gid]; self.save()

    async def resend_join(self, gid):
        g = self.groups.get(gid)
        if not g or g.get("state") != "joining": raise CryptoError("nothing to resend")
        await self._fan([g["admin"]], {"t": "gok", "g": gid}); self.save()

    async def set_group_info(self, gid, name=None, desc=None, avatar=None):
        """Admin renames the group or changes its description / photo: v is bumped so every member
        applies the newer broadcast (gi is accepted only from the admin with a strictly newer v)."""
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if g["admin"] != self.id: raise CryptoError("only the admin can change the group profile")
        if self.id not in g["members"] or g.get("state") == "joining": raise CryptoError("you are not in this group (yet)")
        nm = str(g["name"] if name is None else name).strip()[:40]
        dd = str(g.get("d", "") if desc is None else desc).strip()[:280]
        av = str(g.get("a", "") if avatar is None else avatar)
        if not nm: raise CryptoError("the group needs a name")
        if not self._ga_ok(av): raise CryptoError("bad group photo")
        if (nm, dd, av) == (g["name"], g.get("d", ""), g.get("a", "")): return
        g["name"], g["d"], g["a"] = nm, dd, av
        g["v"] += 1
        await self._broadcast_group(gid); self.save()

    async def leave_group(self, gid):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if g["admin"] == self.id:                                    # the owner leaving disbands the group
            others = [m for m in g["members"] if m != self.id]
            g["members"] = [self.id]; g["v"] += 1
            await self._fan(others, {"t": "gi", "g": self._g_public(gid), "cards": {}})   # everyone learns: disbanded
            del self.groups[gid]
        else:
            del self.groups[gid]
            await self._fan([g["admin"]], {"t": "gl", "g": gid})
        self.save()

    async def group_send(self, gid, text, ttl=0, reply=None):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if self.id not in g["members"] or g.get("state") == "joining": raise CryptoError("you are not in this group (yet)")
        mid = os.urandom(8).hex()
        ttl, q = _ttl_ok(ttl), _q_ok(reply)
        env = {"t": "gm", "g": gid, "x": text, "i": mid}
        if ttl: env["ttl"] = ttl
        if q: env["q"] = q
        r = await self._fan([m for m in g["members"] if m != self.id], env)
        self._log(gid, self.id, "group_msg", text, "out", id=mid, gid=gid, **self._ttl_extra(ttl), **self._q_extra(q),
                  **({"pend": 1} if r and all(v == "queued" for v in r.values()) else {}))
        self.save(); return r

    async def group_send_file(self, gid, path, ttl=0, reply=None):
        """Send a file (e.g. a voice message) into a group: every member gets the manifest in a
        group envelope, so the file shows up inside the group conversation on both sides."""
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if self.id not in g["members"] or g.get("state") == "joining": raise CryptoError("you are not in this group (yet)")
        m = await self._chunk_file(path)
        ttl, q = _ttl_ok(ttl), _q_ok(reply)
        mid = os.urandom(8).hex()
        env = {"t": "gf", "g": gid, "m": m, "i": mid}
        if ttl: env["ttl"] = ttl
        if q: env["q"] = q
        r = await self._fan([x for x in g["members"] if x != self.id], env)
        self._log(gid, self.id, "group_file", m["name"], "out", manifest=m, id=mid, gid=gid,
                  **self._ttl_extra(ttl), **self._q_extra(q),
                  **({"pend": 1} if r and all(v == "queued" for v in r.values()) else {})); self.save()

    async def group_edit(self, gid, mid, text):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        e = self._find_by_id(gid, mid, kinds=("group_msg",), dirs=("out",))
        if not e: raise CryptoError("message not found")
        e["text"], e["ed"] = text, 1
        await self._fan([m for m in g["members"] if m != self.id], {"t": "gm", "g": gid, "x": text, "i": mid, "ed": 1})
        self.save()

    async def group_delete(self, gid, mid):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        e = self._find_by_id(gid, mid, dirs=("out",))
        if not e: raise CryptoError("message not found")
        e.update(kind="deleted", text="")
        for k in ("manifest", "q", "rx"): e.pop(k, None)
        await self._fan([m for m in g["members"] if m != self.id], {"t": "del", "g": gid, "i": mid})
        self.save()

    async def group_react(self, gid, mid, emoji, on=True):
        g = self.groups.get(gid)
        if not g: raise CryptoError("unknown group")
        if not _rx_ok(emoji): raise CryptoError("bad reaction")
        e = self._find_by_id(gid, mid)
        if not e: raise CryptoError("message not found")
        rx = e.setdefault("rx", {})
        ids = rx.setdefault(emoji, [])
        if on and self.id not in ids: ids.append(self.id)
        if not on and self.id in ids: ids.remove(self.id)
        if not ids: del rx[emoji]
        if not rx: e.pop("rx", None)
        await self._fan([m for m in g["members"] if m != self.id], {"t": "rm", "g": gid, "i": mid, "e": emoji, "on": 1 if on else 0})
        self.save()

    async def group_typing(self, gid):
        g = self.groups.get(gid)
        if not g: return
        try: await self._fan([m for m in g["members"] if m != self.id], {"t": "ty", "g": gid})
        except ConnectionError: pass

    async def group_read(self, gid, upto):
        g = self.groups.get(gid)
        if not g: return
        try: await self._fan([m for m in g["members"] if m != self.id], {"t": "rd", "g": gid, "ts": int(upto)})
        except ConnectionError: pass

    def _group_invite_in(self, sender, env):
        gid, name = env.get("g"), env.get("n")
        if not isinstance(gid, str) or len(gid) != 16 or not isinstance(name, str) or not name.strip(): return None
        if gid in self.groups: return None                             # already a member / joining
        try: v = int(env.get("v") or 1)
        except (TypeError, ValueError): v = 1
        old = self.group_invites.get(gid)
        self.group_invites[gid] = {"name": name.strip()[:40], "admin": sender, "v": v, "ts": int(time.time())}
        self.save()
        return None if old else self._log("inv:" + gid, sender, "group_request", name.strip()[:40], "in", gid=gid)

    def _group_ok_in(self, sender, env):
        g = self.groups.get(env.get("g"))
        if not g or g["admin"] != self.id: return None
        if sender in g["members"]:
            if g.get("pending", {}).pop(sender, None): self.save()
            self._todo.append(self._broadcast_group(env["g"]))          # they missed the last broadcast: resend it
            return None
        if sender not in g.get("pending", {}): return None              # not invited (or declined before): ignore
        del g["pending"][sender]; g["members"].append(sender); g["v"] += 1
        self._todo.append(self._broadcast_group(env["g"]))
        self.save()
        return self._log(env["g"], sender, "group_member_ok", g["name"], "in", gid=env["g"])

    def _group_no_in(self, sender, env):
        g = self.groups.get(env.get("g"))
        if not g or g["admin"] != self.id: return None
        if sender in g.get("pending", {}):
            del g["pending"][sender]
            if sender not in g["declined"]: g["declined"].append(sender)
            self.save()
            return self._log(env["g"], sender, "group_declined", g["name"], "in", gid=env["g"])
        return None

    def _group_in(self, sender, t, env):
        if t == "gi":
            g = env.get("g")
            try:
                gid, name, admin, members, v = g["gid"], g["name"], g["admin"], g["members"], g["v"]
                assert all(isinstance(x, str) for x in (gid, name, admin)) and isinstance(v, int)
                assert isinstance(members, list) and all(isinstance(x, str) for x in members) and admin in members
            except (KeyError, TypeError, AssertionError): return None
            desc = g.get("d", "")
            avatar = g.get("a", "")
            if not isinstance(desc, str) or len(desc) > 280: desc = ""
            if not self._ga_ok(avatar): avatar = ""                    # forged / oversized photo: ignore it
            old = self.groups.get(gid)
            if old and (sender != old["admin"] or v <= old["v"]): return None
            if not old: return None            # membership broadcasts never auto-join: only an accepted invite does
            if self.id not in members:
                del self.groups[gid]; return self._log(gid, sender, "group_removed", old["name"], "in", gid=gid)
            for mid, card in (env.get("cards") or {}).items():       # learn other members from their self-signed cards
                try:
                    pc = parse_card(card)
                    if pc["id"] != mid or mid == self.id or mid not in members or self.contacts.get(mid, {}).get("card"): continue
                    c = self.contacts.setdefault(mid, {"id": mid, "name": None, "my_box": None, "ads": []})
                    c.update(bundle=pc["bundle"], card=card, box=pc["box"], stub=False)
                    c["ads"] = [] if self.ghost else self._clean_ads(pc["ads"])   # v29 ghost: no addresses on disk
                except CryptoError: continue
            first = old.get("state") == "joining"
            self.groups[gid] = {"name": name, "admin": admin, "members": members, "v": v, "d": desc, "a": avatar,
                                "pending": old.get("pending") or {}, "declined": old.get("declined") or [],
                                "state": "member"}
            if first: return self._log(gid, sender, "group_joined", name, "in", gid=gid)
            return self._log(gid, sender, "group_update", name, "in", gid=gid)
        g = self.groups.get(env.get("g"))
        if not g or sender not in g["members"]: return None
        if t == "gm":
            mid = env.get("i")
            if not isinstance(env.get("x"), str) or not isinstance(mid, str): return None
            if env.get("ed"):                                   # edit of an existing group message
                e = self._find_by_id(env["g"], mid, kinds=("group_msg",), dirs=("in",))
                if e: e["text"], e["ed"] = env["x"], 1; self.save()
                return None
            if mid in self.seen_mids: return None
            self.seen_mids[mid] = None
            while len(self.seen_mids) > 5000: self.seen_mids.popitem(last=False)
            q, ttl = _q_ok(env.get("q")), _ttl_ok(env.get("ttl"))
            return self._log(env["g"], sender, "group_msg", env["x"], "in", id=mid, gid=env["g"], ts=self._env_ts(env),
                             **self._ttl_extra(ttl), **self._q_extra(q))
        if t == "gl" and g["admin"] == self.id and sender != self.id:          # member asks to leave
            g["members"].remove(sender); g["v"] += 1
            self._todo.append(self._broadcast_group(env["g"], extra=[sender]))
            return self._log(env["g"], sender, "group_left", g["name"], "in", gid=env["g"])
        return None

    # ---------------------------------------------------------------- channels (public boards with an id, fetched from trackers)
    # A channel is addressed by its id (handle) but the wire only ever carries
    # sha256("nexus-channel|"+handle): the server cannot tie fetches to a name and cannot read posts
    # (they arrive sealed with the channel's key, which only channel-code holders have).
    @staticmethod
    def chan_hash(handle): return hashlib.sha256(("nexus-channel|" + str(handle).strip().lower()).encode()).hexdigest()

    @staticmethod
    def _ch_avatar_ok(a):
        return isinstance(a, str) and len(a) <= MAX_CHAN_AVATAR_B64 and (not a or a.startswith("data:image/"))

    async def create_channel(self, handle, name, desc="", public=False, avatar=""):
        handle = str(handle).strip().lower()
        # Sharing model: a PRIVATE channel lives on its code alone - nobody ever needs its id, so an
        # empty id gets a random one. A PUBLIC channel is found by its id, so the id is mandatory.
        if not handle and public: raise CryptoError("a public channel needs an id (people find it by that id)")
        if not handle:
            while handle in self.channels or not HANDLE_RE.match(handle):
                handle = "c" + os.urandom(6).hex()                    # 13 chars, a-z0-9 - nobody needs to type it
        if not HANDLE_RE.match(handle): raise CryptoError("channel id must be 3-32 chars: a-z, 0-9, _")
        if handle in self.channels: raise CryptoError("you already have this channel")
        desc, avatar = str(desc or "").strip()[:280], str(avatar or "")
        if avatar and not self._ch_avatar_ok(avatar): raise CryptoError("bad channel photo (small JPEG/PNG, max 24 KB)")
        hsh = self.chan_hash(handle); key = Ed25519PrivateKey.generate(); enc = os.urandom(32)
        # public channel: the signed meta carries the READ key too, so anyone with just the id can find
        # and read it (posting still needs the signing key). Private channels keep the code-only model.
        meta = make_channel_meta(handle, name, desc, key, enc_key=enc if public else None, avatar=avatar)
        await self._ensure_relays()
        req = {"op": "chan_put", "id": hsh, "kind": "meta", "blob": b64e(json.dumps(meta, ensure_ascii=False).encode())}
        res = await self._proxy_gather(self._chan_trackers(), req)              # v25: hide our IP from the tracker
        if not any(r and r.get("ok") for _, r in res): raise ConnectionError("no tracker accepted the channel")
        for t, r in res:                                                  # id already used on some tracker?
            if not (r and r.get("ok") and r.get("first") is False): continue
            m = await self._proxy_chan_call(t, {"op": "chan_meta", "id": hsh})  # v25: route through a relay too
            mm = None
            if m and m.get("meta"):
                try: mm = verify_channel_meta(json.loads(b64d(m["meta"])))
                except Exception: mm = None
            if not mm or mm["p"] != meta["p"]: raise CryptoError("this channel id is already taken")
        code = make_channel_code(handle, meta["n"], meta["d"], key, enc)
        self.channels[handle] = {"n": meta["n"], "d": meta["d"], "p": meta["p"], "k": b64e(enc), "ts": meta["ts"],
                                 "mts": meta["ts"], "a": meta.get("a", ""), "pub": bool(public),
                                 "secret": _ed_raw(key), "last_seq": 0, "mine": True, "code": code,
                                 "chain": "", "pend_seq": 0, "rot": 0}          # v31: chain + rotation bookkeeping
        self.save(); return code

    async def update_channel(self, handle, name=None, desc=None, avatar=None, public=None):
        """Owner edits the channel profile: a freshly signed meta with a newer ts replaces the old one
        on every tracker (the server only accepts updates signed by the SAME channel key)."""
        ch = self.channels.get(handle)
        if not ch: raise CryptoError("not subscribed to this channel")
        if not ch.get("mine") or not ch.get("secret"): raise CryptoError("only the channel owner can edit")
        nm = str(ch["n"] if name is None else name).strip()[:60]
        dd = str(ch.get("d", "") if desc is None else desc).strip()[:280]
        av = str(ch.get("a", "") if avatar is None else avatar)
        pb = bool(ch.get("pub")) if public is None else bool(public)
        if not nm: raise CryptoError("the channel needs a name")
        if av and not self._ch_avatar_ok(av): raise CryptoError("bad channel photo (small JPEG/PNG, max 24 KB)")
        key = _ed_load(ch["secret"]); hsh = self.chan_hash(handle)
        meta = make_channel_meta(handle, nm, dd, key, enc_key=b64d(ch["k"]) if pb else None, avatar=av)
        await self._ensure_relays()
        req = {"op": "chan_put", "id": hsh, "kind": "meta", "blob": b64e(json.dumps(meta, ensure_ascii=False).encode())}
        res = await self._proxy_gather(self._chan_trackers(), req)              # v25: hide our IP from the tracker
        if not any(r and r.get("ok") for _, r in res): raise ConnectionError("no tracker accepted the update")
        if not any(r and r.get("ok") and (r.get("upd") or r.get("same")) for _, r in res):
            raise CryptoError("the update was not accepted - try again in a moment")
        ch["n"], ch["d"], ch["a"], ch["ts"], ch["pub"] = meta["n"], meta["d"], meta.get("a", ""), meta["ts"], pb
        ch["code"] = make_channel_code(handle, meta["n"], meta["d"], key, b64d(ch["k"]))      # keep the shared code in step
        self.save(); return {"ok": True}

    async def find_channel(self, handle):
        """Look a channel up by id (no code): returns its signed public meta or None."""
        handle = str(handle).strip().lower()
        if not HANDLE_RE.match(handle): raise CryptoError("that is not a valid channel id")
        await self._ensure_relays()
        hsh = self.chan_hash(handle)
        for t in self._chan_trackers():
            r = await self._proxy_chan_call(t, {"op": "chan_meta", "id": hsh})  # v25: hide our IP from the tracker
            if r and r.get("ok") and r.get("meta"):
                try:
                    m = verify_channel_meta(json.loads(b64d(r["meta"])))
                    if m and m["h"] == handle: return m
                except Exception: pass
        return None

    async def join_channel(self, code):
        """Subscribe with a full channel code (shade1c:). With just an id, returns the public info only."""
        code = str(code).strip()
        pc, meta = None, None
        if code.startswith(("shade1c:", "nexus1c:")):
            pc = parse_channel_code(code); handle = pc["h"]
        else:
            handle = code.lower()
            if not HANDLE_RE.match(handle): raise CryptoError("paste a channel code (shade1c:…) or an id (a-z 0-9 _)")
        if handle in self.channels: raise CryptoError("already subscribed to this channel")
        hsh = self.chan_hash(handle)
        await self._ensure_relays()
        for t in self._chan_trackers():                                   # cross-check the id's public meta
            r = await self._proxy_chan_call(t, {"op": "chan_meta", "id": hsh})  # v25: hide our IP from the tracker
            if r and r.get("ok") and r.get("meta"):
                rot_list = r.get("rot") or []                             # v31: signed hand-over chain
                try:
                    meta = verify_channel_meta(json.loads(b64d(r["meta"])))
                    if meta and meta["h"] != handle: meta = None
                except Exception: meta = None
                if meta: break
        if meta and pc and meta["p"] != pc["p"]:
            # v31: the key may have been SIGNED over to a new one while our code was travelling.
            # The chan_meta answer carries the hand-over chain (rot); only a chain that starts at
            # the key our code pins can bridge us - anything else stays a hijack attempt.
            stub = {"p": pc["p"], "rot": 0}
            cur = self._apply_rotations(stub, hsh, rot_list or [])
            if cur != meta["p"]:
                raise CryptoError("this tracker lists a different key for this id - refusing (possible hijack)")
            hops = stub["rot"]
            pc = dict(pc, p=cur)                                   # pin the CURRENT key, keep reading from the code
        else:
            hops = 0
        if meta and pc and meta.get("k") and meta["k"] != pc["k"]:
            raise CryptoError("this tracker lists a different read key for this id - refusing (possible hijack)")
        if not pc:
            if not meta: raise ConnectionError("channel not found on any tracker")
            k = meta.get("k")
            if k:                                                   # public channel: the id alone is enough to read
                self.channels[handle] = {"n": meta["n"], "d": meta["d"], "p": meta["p"], "k": k, "ts": meta["ts"],
                                         "mts": meta["ts"], "a": meta.get("a", ""), "pub": True, "last_seq": 0, "mine": False}
                self.save(); return {"joined": True, "h": handle, "n": meta["n"], "d": meta["d"]}
            return {"info": True, "h": handle, "n": meta["n"], "d": meta["d"], "ts": meta["ts"],
                    "a": meta.get("a", "")}                          # private: needs the code to read
        base = meta or {"h": handle, "n": pc["n"], "d": pc["d"], "ts": pc["ts"]}
        self.channels[handle] = {"n": base["n"], "d": base["d"], "p": pc["p"], "k": pc["k"], "ts": base["ts"],
                                 "mts": base["ts"], "a": base.get("a", ""), "pub": bool((meta or {}).get("k")),
                                 "last_seq": 0, "mine": False, "rot": hops,                     # v31: hand-overs we bridged
                                 "pchain": [pc["p"]]}
        self.save(); return {"joined": True, "h": handle, "n": base["n"], "d": base["d"]}

    def leave_channel(self, handle):
        if handle not in self.channels: raise CryptoError("not subscribed")
        del self.channels[handle]
        self.history = [e for e in self.history if e["conv"] != "ch:" + handle]
        self.save()

    async def post_channel(self, handle, text, reply=None):
        ch = self.channels.get(handle)
        if not ch: raise CryptoError("not subscribed to this channel")
        if not ch.get("mine") or not ch.get("secret"): raise CryptoError("only the channel owner can post")
        text = str(text).strip()
        if not text: raise CryptoError("empty post")
        if len(text) > 4000: raise CryptoError("post too long (max 4000 chars)")
        return await self._chan_post(handle, ch, text, None, _q_ok(reply))    # v31: may be {"queued": ...}

    async def post_channel_file(self, handle, path, caption=""):
        """The owner sends a file to the channel: chunks are encrypted + stored content-addressed
        (like 1:1 files) and the manifest rides inside a signed, sealed channel post. Every subscriber
        can then pull the chunks from the trackers, but nobody can swap the file: the post signature
        covers the manifest hash."""
        ch = self.channels.get(handle)
        if not ch: raise CryptoError("not subscribed to this channel")
        if not ch.get("mine") or not ch.get("secret"): raise CryptoError("only the channel owner can post")
        caption = str(caption or "").strip()[:4000]
        if not os.path.isfile(path): raise CryptoError("file not found")
        if os.path.getsize(path) > MAX_CHAN_FILE: raise CryptoError("file too big for a channel post (max 100 MB)")
        m = await self._chunk_file(path)
        await self._chan_post(handle, ch, caption, m)
        return m

    async def _chan_post(self, handle, ch, text, manifest=None, q=None):
        """v31: build the post, sign it bound to the previous post's CHAIN HASH, then publish.
        The chain (`p` field inside the signed payload) makes the channel's history verifiable:
        every subscriber can check that the post follows exactly the post it claims to follow,
        so a tracker silently withholding history and an author (or a key thief) rewriting it
        both become visible. Publishing rides the usual relay path (v25/v30: our IP never meets
        the channel hash). With chan_jitter > 0 (the page default) the actual publish waits a
        random 0..N seconds: the moment the journalist writes no longer matches the moment a
        post lands on the trackers. The entry is logged with pend=1 immediately and the flag is
        dropped when the flush succeeds."""
        key = _ed_load(ch["secret"]); hsh = self.chan_hash(handle)
        fh = _mf_hash(manifest) if manifest else ""
        qj = json.dumps(q, sort_keys=True, separators=(",", ":"), ensure_ascii=False) if q else ""
        # Reserve the next sequence number BEFORE publishing: several posts may queue inside the
        # jitter window, and the chain (seq order = author order) must stay the order they were
        # written in, not the order the random delays happen to release them.
        seq = max(int(ch.get("last_seq", 0)), int(ch.get("pend_seq", 0))) + 1
        ch["pend_seq"] = seq
        ts = int(time.time())
        prev = str(ch.get("chain") or "")
        post = {"seq": seq, "ts": ts, "x": text,
                "sig": channel_post_sig(key, hsh, seq, ts, text, fh, qj, prev)}
        if prev: post["p"] = prev
        if manifest: post["m"] = manifest
        if q: post["q"] = q
        blob = ChaCha20Poly1305(b64d(ch["k"])).encrypt(_nonce(seq), json.dumps(post, ensure_ascii=False).encode(), b"nexus-chan")
        if len(blob) > MAX_CHAN_POST: raise CryptoError("post too big for this channel")
        entry = self._log("ch:" + handle, handle, "chan_file" if manifest else "chan_msg", text, "out",
                          id=os.urandom(8).hex(), seq=seq, pend=1,
                          **({"manifest": manifest} if manifest else {}), **self._q_extra(q))
        req = {"op": "chan_put", "id": hsh, "kind": "post", "seq": seq, "blob": b64e(blob)}
        chain_hash = chan_post_chain_hash(seq, ts, text, fh, qj)
        delay = random.uniform(0, self.chan_jitter) if self.chan_jitter > 0 else 0.0
        if self.chan_jitter > 0:                                              # v31: decoupled sending (always queued)
            task = asyncio.ensure_future(self._chan_flush(handle, ch, req, seq, chain_hash, entry, delay))
            self._bg.add(task); task.add_done_callback(self._bg.discard)
            return {"queued": True, "delay": int(delay), "seq": seq}
        await self._chan_flush(handle, ch, req, seq, chain_hash, entry, 0.0)
        return None

    async def _chan_flush(self, handle, ch, req, seq, chain_hash, entry, delay):
        """Publish one built channel post (v31). After the jitter delay (if any) the sealed blob
        rides the relays to the trackers; a short retry loop keeps a relay hiccup from leaving a
        permanent hole in the chain. Success drops the entry's pend flag and commits the chain
        hash; permanent failure keeps pend and records the error - the subscriber side will then
        show an honest gap at this seq, not a silent loss."""
        try:
            if delay > 0: await asyncio.sleep(delay)
            await self._ensure_relays()
            oks = 0
            for attempt in range(3):
                oks = await self._proxy_put_many(self._chan_trackers(), req)
                if oks: break
                if attempt < 2: await asyncio.sleep(2 + 4 * attempt)
            if oks:
                ch["last_seq"] = max(int(ch.get("last_seq", 0)), seq)
                ch["chain"] = chain_hash
                entry.pop("pend", None)
            else:
                entry["err"] = "no relay accepted the post - it was not published"
            self.save()
        except Exception:
            pass

    async def rotate_channel_key(self, handle):
        """v31: hand the channel over to a fresh signing key with a SIGNED chain of custody
        (old key -> new key, co-signed by the new key). Every subscriber verifies the hand-over
        through the chain of keys without learning anything about who holds them: the channel
        stays 'the same anonymous author'. A stolen old key stops being able to speak for the
        channel once the swarm adopts the new one, and a lost key (seized device, panic wipe)
        no longer bricks the channel. A fresh meta signed with the new key follows, and the
        shareable code is rebuilt so new joiners pin the new key directly."""
        ch = self.channels.get(handle)
        if not ch: raise CryptoError("not subscribed to this channel")
        if not ch.get("mine") or not ch.get("secret"): raise CryptoError("only the channel owner can rotate")
        old, new = _ed_load(ch["secret"]), Ed25519PrivateKey.generate()
        hsh = self.chan_hash(handle)
        rec = make_channel_rotation(hsh, old, new)
        await self._ensure_relays()
        req = {"op": "chan_put", "id": hsh, "kind": "rotate", "blob": b64e(json.dumps(rec, ensure_ascii=False).encode())}
        res = await self._proxy_gather(self._chan_trackers(), req)              # our IP stays off the tracker log
        if not any(r and r.get("ok") for _, r in res): raise ConnectionError("no tracker accepted the rotation")
        ch["secret"], ch["p"] = _ed_raw(new), rec["n"]
        ch["rot"] = int(ch.get("rot", 0)) + 1
        ch.setdefault("pchain", []).append(rec["n"])                     # v31: full key history for stale-meta tolerance
        ch["code"] = make_channel_code(handle, ch["n"], ch.get("d", ""), new, b64d(ch["k"]))
        # refresh the public meta under the new key (same body, newer ts): find_channel then
        # serves the new key, and the rotation record bridges everyone who joined before.
        try:
            meta = make_channel_meta(handle, ch["n"], ch.get("d", ""), new,
                                     enc_key=b64d(ch["k"]) if ch.get("pub") else None, avatar=ch.get("a", ""))
            mreq = {"op": "chan_put", "id": hsh, "kind": "meta", "blob": b64e(json.dumps(meta, ensure_ascii=False).encode())}
            await self._proxy_gather(self._chan_trackers(), mreq)
            ch["ts"], ch["mts"] = meta["ts"], meta["ts"]
        except Exception:
            pass                                                                # the rotation record already bridges
        self.save(); return {"ok": True, "rot": ch["rot"]}

    def _apply_rotations(self, ch, hsh, rots):
        """v31: walk a signed key hand-over chain (chan_meta / chan_get `rot` list) starting from
        the key we pinned when we joined. Every record must be co-signed by exactly the key we
        currently trust (expect_old), so a stranger cannot bridge to their own key and a hostile
        tracker cannot skip links. Returns the final adopted key; the channel keeps the whole
        key history (pchain) so a STALE meta from a tracker that missed a rotation is tolerated
        while a stranger's key never is."""
        cur = ch["p"]
        ch.setdefault("pchain", [cur])
        for rec in (rots or []):
            nxt = verify_channel_rotation(rec, hsh, expect_old=cur)
            if nxt and nxt != cur:
                cur = nxt
                ch["pchain"].append(nxt)
                ch["rot"] = int(ch.get("rot", 0)) + 1
        return cur

    async def sync_channels(self, force=False):
        """Pull new posts for every subscribed channel, straight from the trackers (on demand).
        v31: posts are also chain-verified - each post carries (inside its signature) the chain
        hash of the author's previous post, so withheld / rewritten / forked history is flagged
        on the channel (chain_bad / gap) instead of slipping through silently."""
        if not self.channels: return []
        if not force and time.time() - self._chan_sync < 30: return []
        self._chan_sync = time.time()
        await self._ensure_relays()
        out = []
        for handle, ch in list(self.channels.items()):
            hsh, key = self.chan_hash(handle), b64d(ch["k"])
            # v31: ask from the CONTIGUOUS watermark (not the highest seq seen) so a hostile
            # high-seq post cannot hide the real ones behind a permanent hole; `seen` dedups.
            reqs = [{"op": "chan_get", "id": hsh, "since": int(ch.get("last_seq", 0)), "limit": 100}]
            seen_before = set(ch.get("seen") or [])
            seen = set(seen_before)
            res = await self._proxy_gather(self._chan_trackers()[:8], reqs[0])    # v25: hide our IP from the tracker
            got = {}
            for _, resp in res:
                if not resp or not resp.get("ok"): continue
                if resp.get("meta"):
                    try: m = verify_channel_meta(json.loads(b64d(resp["meta"])))
                    except Exception: m = None
                    if m and m["h"] == handle:
                        if m["p"] != ch["p"]:
                            if m["p"] in (ch.get("pchain") or []):
                                pass   # v31: a STALE meta from a tracker that missed the rotation - tolerated
                            else:
                                # v31: the owner may have rotated the signing key while we were away.
                                # Bridge our pinned key to the meta's key through the SIGNED hand-over
                                # chain the tracker served; anything else is still a hijack attempt.
                                adopted = self._apply_rotations(ch, hsh, resp.get("rot") or [])
                                if adopted != m["p"]:
                                    raise CryptoError(f"channel {handle}: tracker lists a different key - refusing")
                                ch["p"] = adopted                  # the hand-over chain ends exactly at the meta's key
                                self.save()
                        mk = m.get("k")
                        if mk:
                            if ch.get("pub") and mk != ch["k"]: raise CryptoError(f"channel {handle}: tracker lists a different read key - refusing")
                            if not ch.get("pub"): ch["pub"], ch["k"] = True, mk    # the owner made it public
                        if m["ts"] > ch.get("mts", 0) or (m["ts"] == ch.get("mts", 0) and
                                (m["n"], m["d"], m.get("a", "")) != (ch.get("n"), ch.get("d", ""), ch.get("a", ""))):
                            ch["n"], ch["d"], ch["mts"] = m["n"], m["d"], m["ts"]
                            ch["a"] = m.get("a", "")
                for seq, blob in (resp.get("posts") or []):
                    try: seq = int(seq)
                    except (TypeError, ValueError): continue
                    if seq <= ch.get("last_seq", 0): continue
                    try:
                        pt = json.loads(ChaCha20Poly1305(key).decrypt(_nonce(seq), base64.b64decode(blob, validate=True), b"nexus-chan"))
                    except (InvalidTag, ValueError): continue                       # forged / not this channel
                    ts, x, sig = pt.get("ts"), pt.get("x"), pt.get("sig")
                    if pt.get("seq") != seq or not isinstance(ts, int) or not isinstance(x, str): continue
                    if len(x) > 4000 or ts > int(time.time()) + 300: continue
                    m = _man_ok(pt.get("m")) if pt.get("m") is not None else None   # file post: the manifest must be sane
                    if pt.get("m") is not None and m is None: continue
                    q = _q_ok(pt.get("q"))                            # reply-quote: signature-bound like the manifest
                    qj = json.dumps(q, sort_keys=True, separators=(",", ":"), ensure_ascii=False) if q else ""
                    if pt.get("q") is not None and q is None: continue
                    pv = pt.get("p")                                   # v31: chain hash of the author's previous post
                    if pv is not None and (not isinstance(pv, str) or len(pv) != 64): continue
                    if not channel_post_ok(ch["p"], hsh, seq, ts, x, sig, _mf_hash(m) if m else "", qj, pv or ""):
                        continue                                                     # only the owner's signature counts
                    v = (ts, x, m, q, pv)
                    if seq in got:
                        if got[seq] != v:
                            # v31 equivocation: two trackers served two DIFFERENT validly-signed posts
                            # for the same seq. Only the key holder can produce both - a fork of the
                            # history (compromised key, or a rewritten past). Flag the channel; the
                            # first copy still displays, honestly marked.
                            ch["chain_bad"] = True
                        continue
                    got[seq] = v
            for seq in sorted(got):
                ts, x, m, q, pv = got[seq]
                if seq in seen: continue                                     # already accepted in an earlier round
                seen.add(seq)
                # v31 chain check, in seq order: a post that names a predecessor other than the
                # last post we verified means the history forked (or was rewritten by whoever
                # holds the key) - the channel is flagged, the post still shows but marked.
                expected = str(ch.get("chain") or "")
                if pv:
                    if expected and pv != expected: ch["chain_bad"] = True
                    elif pv == expected: ch["chain_bad"] = False
                ch["chain"] = chan_post_chain_hash(seq, ts, x, _mf_hash(m) if m else "",
                                                   json.dumps(q, sort_keys=True, separators=(",", ":"), ensure_ascii=False) if q else "")
                if m is not None:   # the owner posted a file: log it with its (signature-bound) manifest
                    self._log("ch:" + handle, handle, "chan_file", x, "in", id=os.urandom(8).hex(), seq=seq, ts=ts,
                              manifest=m, **({"bad": 1} if ch.get("chain_bad") else {}), **self._q_extra(q))
                else:
                    self._log("ch:" + handle, handle, "chan_msg", x, "in", id=os.urandom(8).hex(), seq=seq, ts=ts,
                              **({"bad": 1} if ch.get("chain_bad") else {}), **self._q_extra(q))
                # v31: the watermark only advances through CONTIGUOUS posts. A hostile post at
                # seq 999 (whoever holds the key can sign one) must not be able to silence the
                # real seq 3..998 - the reader keeps asking from its watermark until the hole
                # fills, and `seen` keeps the refetched posts from being logged twice.
                if seq == int(ch.get("last_seq", 0)) + 1: ch["last_seq"] = seq
            if got:
                if len(seen) > 5000: seen = set(sorted(seen)[-4000:])
                ch["seen"] = sorted(seen)
                ch["max_seq"] = max(int(ch.get("max_seq", 0)), max(got))
                # v31: a hole exists whenever posts were accepted above the contiguous watermark
                # (withheld by a tracker, expired from the ring, or hostile high-seq spam).
                ch["gap"] = int(ch.get("max_seq", 0)) > int(ch.get("last_seq", 0))
                out.append({"h": handle, "n": len([s for s in got if s not in seen_before])}); self.save()
        return out

    # ---------------------------------------------------------------- files (chunked, encrypted, content-addressed)
    async def _store(self, ct, need=2):
        """Store one encrypted chunk on the trackers + relays closest to its hash. `need` acks are enough
        to proceed: the fetcher scans the same set in the same order (and then the rest), so waiting for
        every server to confirm only slowed the upload without adding reliability.
        v29 ghost: chunk hashes are pseudonyms too - "this IP uploaded / holds chunk H" is exactly the
        fingerprint ghost exists to break, so every chunk op rides the relay proxy like mail does."""
        h = hashlib.sha256(ct).hexdigest()
        if self.local: self.local.chunks[h] = ct
        req = {"op": "put_chunk", "blob": b64e(ct)}
        await self._ensure_relays()
        tgt = bytes.fromhex(h); ranked = self._mail_trackers(tgt)
        relays = closest(tgt, self._relays(), self._relay_k())     # no storing tracker: more relays hold the chunk
        if self.ghost:                                             # ghost: chunks ride relays, never our IP
            oks = await self._proxy_mail_put_many([r for r in relays if len(r) == 3] + ranked, req, need=need)
            if not oks and not (self.local and self.advert and self.relay):            # v31.2: same provider rule as the non-ghost path below -
                raise ConnectionError("chunk upload failed")   # the chunk is already self-held (above), so a recipient that lists us
            return h                                           # as a relay fetches it from us; only give up when we cannot self-hold
        fast_relays = [r for r in relays if not self._is_via(r)]
        slow_relays = [r for r in relays if self._is_via(r)]
        oks = await self._put_many(ranked[:CHUNK_TRACKERS] + fast_relays, req, need=need)
        if not oks and slow_relays: oks = await self._put_many(slow_relays, req, need=need)   # no tracker/direct relay took it
        elif oks and slow_relays:
            bg = asyncio.ensure_future(self._put_many(slow_relays, req, need=need))          # NAT-relay copies in the background
            self._bg.add(bg); bg.add_done_callback(self._bg.discard)
        for i in range(CHUNK_TRACKERS, min(len(ranked), CHUNK_TRACKERS * 6), CHUNK_TRACKERS):       # nobody took it: widen
            if oks: break
            oks = await self._put_many(ranked[i:i + CHUNK_TRACKERS], req, need=1)
        # we are a provider ourselves when reachable (like a torrent seeder), so a copy on us is enough to proceed
        if not oks and not (self.local and self.advert and self.relay): raise ConnectionError("chunk upload failed")
        return h

    async def _chunk_file(self, path):
        """Read + encrypt + spread a file as content-addressed chunks; returns its download manifest.
        Chunks upload a few at a time (the old strictly one-by-one loop paid a full tracker round trip
        per 128 KB, which is what made file sends crawl on real internet latency)."""
        data = _r(path); key = os.urandom(32); aead = ChaCha20Poly1305(key)
        n = max(1, math.ceil(len(data) / CHUNK)); hs = [None] * n
        sem = asyncio.Semaphore(4)
        async def one(i):
            async with sem:
                ct = aead.encrypt(_nonce(i), data[i * CHUNK:(i + 1) * CHUNK], b"nexus-file")
                hs[i] = await self._store(ct)
        await asyncio.gather(*(one(i) for i in range(n)))
        return {"name": os.path.basename(path), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "key": b64e(key), "chunks": hs, "providers": [] if self.ghost else self.advert}   # v30: a hive relay's address must never ride inside a file manifest

    async def send_file(self, to_id, path, ttl=0, reply=None):
        m = await self._chunk_file(path)
        ttl, q = _ttl_ok(ttl), _q_ok(reply)
        env = {"t": "f", "m": m, "i": os.urandom(8).hex()}
        if ttl: env["ttl"] = ttl
        if q: env["q"] = q
        how = await self._send_env(to_id, env)
        self._log(to_id, self.id, "file", m["name"], "out", manifest=m, id=env["i"],
                  **self._ttl_extra(ttl), **self._q_extra(q), **({"pend": 1} if how == "queued" else {})); self.save()

    async def fetch_file(self, manifest, dest_dir, tmp_dir=None):
        os.makedirs(dest_dir, exist_ok=True)
        key = base64.b64decode(manifest["key"]); aead = ChaCha20Poly1305(key)
        tmp = tmp_dir or os.path.join(dest_dir, ".part-" + manifest["sha256"][:16]); os.makedirs(tmp, exist_ok=True)
        # v29 ghost: providers are skipped - they are the SENDER's own sockets, and dialing one
        # hands it our IP together with the chunk hash of a file inside our conversation. Chunks
        # come from the relay / tracker pool through the proxy path instead.
        provs = [] if self.ghost else [tuple(p) for p in self._clean_ads(manifest["providers"])]
        sem = asyncio.Semaphore(6)

        async def one(i, h):
            f = os.path.join(tmp, f"{i}.bin")
            if os.path.exists(f): return               # resume: already have it
            cands = list(dict.fromkeys(provs + [tuple(s) for s in self._servers(bytes.fromhex(h))]))
            if self.ghost: cands = [c for c in cands if len(c) == 3]   # ghost: no NAT-via dials through a tracker
            head, tail = cands[:5], cands[5:]            # spread load over the first few, then try everyone else in order
            if head: r_ = i % len(head); cands = head[r_:] + head[:r_] + tail
            async with sem:
                for k in range(len(cands)):            # fail over on error/bad data
                    addr = cands[k]
                    r = await (self._proxy_mail_call(addr, {"op": "get_chunk", "h": h}) if self.ghost
                               else self._server_call(addr, {"op": "get_chunk", "h": h}))
                    try: ct = base64.b64decode(r["blob"]) if r and r.get("ok") else None
                    except Exception: continue
                    if ct and hashlib.sha256(ct).hexdigest() == h:
                        try: pt = aead.decrypt(_nonce(i), ct, b"nexus-file")
                        except InvalidTag: continue
                        _w(f, pt); return
                raise FetchError(f"chunk {i} unavailable or corrupted")
        await asyncio.gather(*(one(i, h) for i, h in enumerate(manifest["chunks"])))
        data = b"".join(_r(os.path.join(tmp, f"{i}.bin")) for i in range(len(manifest["chunks"])))
        if hashlib.sha256(data).hexdigest() != manifest["sha256"] or len(data) != manifest["size"]:
            raise FetchError("final integrity check failed")
        out = os.path.join(dest_dir, safe_name(manifest["name"]))
        base, ext = os.path.splitext(out); k = 1
        while os.path.exists(out): out = f"{base}({k}){ext}"; k += 1
        _w(out, data)
        for fn in os.listdir(tmp): os.remove(os.path.join(tmp, fn))
        os.rmdir(tmp); return out
