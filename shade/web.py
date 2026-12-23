"""Local browser UI for S.H.A.D.E: a tiny HTTP server bound to 127.0.0.1 only (no extra dependencies).

Protections against other web pages talking to it: random per-run token (header or ?t=), Host header must be
127.0.0.1/localhost with our port (blocks DNS rebinding), Origin must match for POST, strict CSP, no CORS."""
import asyncio, base64, json, os, secrets, shutil, tempfile, time, urllib.parse

from .crypto import CryptoError, DecryptError
from .node import Node, FetchError, safe_name, parse_trackers, friendly, MAX_TRACKERS
from .store import STATE_LOGN

MAX_UPLOAD = 100 << 20
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src data:; media-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
STATUS = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
          413: "Payload Too Large", 502: "Bad Gateway"}


# User switches (Settings). Everything that CAN be automatic is on by default; the user may turn each off.
# "unlisted" (be a hidden bridge) is the one thing the program never decides alone, so it starts off.
# Relaying ("help others") is NOT a switch: it is how the network exists, so it is always on.
# "animations" is pure UI (the page's motion/effects) - the node has no part in it.
# v26 "use_tor" defaults to False: in censored countries (e.g. Iran) Tor is often blocked, so the
# user must explicitly enable it AND type the SOCKS5 address (a Tor Browser's 9050, an ArtKit bridge,
# a friend's SSH tunnel pretending to be SOCKS5). When enabled the node becomes mailbox-only and
# every outbound connection rides the tunnel - tracker, relays, peers.
# v26 "cover_traffic" is also off by default: it burns extra bandwidth on dummy traffic, so the
# user opts in only when timing analysis matters more than throughput.
# v26 "obfs" is off by default: only useful against DPI scanning, and adds a wrapping layer that a
# peer without the same setting cannot speak. Trackers/relays set it from the command line.
DEFAULTS = {"bridge": True, "upnp": True, "lsd": True, "default_bridges": True, "unlisted": False, "help_hint": True,
            "animations": True,
            "use_tor": False, "tor_addr": "127.0.0.1:9050",      # v26: SOCKS5 tunnel switch
            "cover_traffic": True, "cover_kbps": 4,               # v26: fixed-rate dummy traffic (v30: ON by default - timing is the classic IP<->identity join)
            "obfs": False,                                        # v26: simple wire obfuscation
            "ram_only": False,                                    # v27: nothing touches disk after start
            "two_hop": True,                                      # v27: each request rides 2 random relays (v30: ON by default)
            "invite_code": "",                                    # v27: code an invite-only tracker demands
            "tls": False, "tls_sni": "",                          # v28: HTTPS camouflage (real TLS on the wire)
            "journalist": False,                                  # v28: the censored-country preset
            "ghost": True,                                        # v29: IP never joins the chat identity (v30: ON by default;
                                                                  #  v33: always on - the mandate: it is not a switch any more)
            "mesh": True,
            "hive": True,                                         # v29: the swarm syncs its maps + mail like meshtastic
                                                                  #  (v33: always on - relaying is mandatory, under the throw-away key)
            "chan_jitter": 45}                                    # v31: random 0..N s delay before a channel post is published
                                                                  # (decouples 'the journalist typed' from 'a post landed')


# Settings keys that are NOT boolean (a string / int) - kept in settings.json verbatim.
_NON_BOOL = {"tor_addr": str, "cover_kbps": int, "invite_code": str, "tls_sni": str, "chan_jitter": int}


def load_settings(data_dir):
    """What the user chose in the page earlier (settings.json: plain, nothing secret in it).
    Booleans stay bools; v26 also persists `tor_addr` (string) and `cover_kbps` (int).
    v33: `ghost` and `hive` are no longer the user's to choose - an older settings.json may
    still carry a stale "false" for them, and it is dropped here so the defaults (ON) win.
    A network where everyone may stop relaying (or may expose IP<->identity) dies or leaks;
    both switches are mandatory now."""
    try:
        with open(os.path.join(data_dir, "settings.json")) as f: d = json.load(f)
    except (OSError, ValueError): return {}
    if not isinstance(d, dict): return {}
    out = {}
    for k, v in d.items():
        if k not in DEFAULTS: continue
        if k in ("ghost", "hive"): continue                     # v33: the mandate - never read from disk
        want = _NON_BOOL.get(k)
        if want is bool: out[k] = bool(v)
        elif want is int and isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = int(v)
        elif want is str and isinstance(v, str):
            out[k] = v
        elif want is None:
            out[k] = bool(v)
    return out


class Fail(Exception):
    def __init__(self, msg, code=400): super().__init__(msg); self.code = code


# ------------------------------------------------------------------ v28 endpoint hardening
def build_decoy_state(real_node):
    """A plausible, harmless state the duress password opens: a fresh identity, one ordinary
    contact, a short everyday conversation, a profile. Built from the REAL node's tracker list
    (so the decoy's Trackers page looks consistent with the machine it lives on) but otherwise
    shares nothing with the real state."""
    from .crypto import Identity, make_card, make_profile, b64e
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    decoy = Node(Identity(), real_node.trackers, store=None, serve=False, relay=False, lsd=False)
    friend = Identity()
    box = b64e(Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    cid = decoy.add_contact(make_card(friend, box, []), None)
    decoy.contacts[cid]["name"] = "Aryan"
    now = int(time.time())
    decoy.history = [
        {"conv": cid, "from": cid, "kind": "msg", "text": "salam, farda football mibinim?", "dir": "in", "ts": now - 5400},
        {"conv": cid, "from": decoy.id, "kind": "msg", "text": "are, saat 9 too cafe mishinim", "dir": "out", "ts": now - 5300},
        {"conv": cid, "from": cid, "kind": "msg", "text": "mersi, man miram kharid baad miyam", "dir": "in", "ts": now - 5200},
    ]
    decoy.profile = make_profile(decoy.ident, "Ordinary User", "just here for the memes")
    return decoy.snapshot()


def panic_wipe(data_dir, keep_ui=True):
    """Destroy everything on disk this app wrote in `data_dir`: the state file (both duress
    slots), settings, tracker keys, downloads. Used by the panic button - the one response that
    still works when a device is about to be seized. Returns what was removed (for the log)."""
    removed = []
    targets = ["me.nxs", "me.nxs.tmp", "settings.json", "settings.json.tmp", "tracker.key", "config.json"]
    for name in targets:
        p = os.path.join(data_dir, name)
        try:
            if os.path.isfile(p): os.remove(p); removed.append(name)
        except OSError: pass
    dl = os.path.join(data_dir, "downloads")
    try:
        if os.path.isdir(dl):
            import shutil
            shutil.rmtree(dl, ignore_errors=True); removed.append("downloads/")
    except OSError: pass
    # relay mail lives next to the state file (me.nxs.mail): wipe it too
    import shutil
    for extra in ("me.nxs.mail",):
        p = os.path.join(data_dir, extra)
        try:
            if os.path.isdir(p): shutil.rmtree(p, ignore_errors=True); removed.append(extra + "/")
            elif os.path.isfile(p): os.remove(p); removed.append(extra)
        except OSError: pass
    return removed


def _av_ok(av, raw_cap):
    """A small data:-URL JPEG/PNG (same rules as user profiles; cap in raw bytes)."""
    if not av: return True
    if not (isinstance(av, str) and av.startswith("data:image/") and ";base64," in av
            and len(av) <= int(raw_cap * 1.4) + 32): return False
    try: raw = base64.b64decode(av.split(";base64,", 1)[1], validate=True)
    except Exception: return False
    return 8 < len(raw) <= raw_cap and (raw[:3] == b"\xff\xd8\xff" or raw[:4] == b"\x89PNG")


class App:
    def __init__(self, data_dir, ui_path, trackers=None, port=8765, relay=True, listen=0,
                 advertise=None, allow_private=False, interval=2.0, logn=STATE_LOGN, bridges=None, unlisted=False, lsd=True,
                 settings=None, default_bridges=None, ram_only=False):
        """trackers: list of (host, port, key) shipped with the app. Users can add/remove their own (saved in their
        encrypted state), up to MAX_TRACKERS in total.
        v26 ram_only: nothing is written to disk - state, settings, relay mail all stay in RAM and
        disappear when the program quits. The user must unlock an existing state (or start fresh);
        his identity is also gone on exit, so this is for a single session's safety, not a routine mode."""
        self.data, self.ui_path, self.trackers = data_dir, ui_path, list(trackers or [])
        self.port, self.relay, self.listen, self.advertise = port, relay, listen, advertise
        self.allow_private, self.interval, self.logn = allow_private, interval, logn
        self.bridges = list(bridges or [])                                             # --bridge lines from the command line
        self.default_bridges = list(default_bridges or [])                             # default_bridges.txt (shipped with the app)
        self.settings = {**DEFAULTS, "lsd": lsd, "unlisted": unlisted, **(settings or {})}
        # v33 relay mandate: ghost (no server may ever join IP <-> chat identity) and hive
        # (everybody relays for everybody, under a throw-away per-launch relay key) are pinned
        # ON. They are not settings any more - not from the page, not from settings.json, not
        # from the constructor. The page still SHOWS them (locked, checked); /api/settings
        # refuses to change them. Being listed as "a SHADE relay" is the accepted price; being
        # listed as "this person" is what never happens again.
        self.settings["ghost"] = True
        self.settings["hive"] = True
        self.ram_only = ram_only                                                       # v26: --ram-only flag, never persists anything
        self.saved = {} if ram_only else load_settings(data_dir)                       # only what the user flipped himself
        self.state_path = os.path.join(data_dir, "me.nxs"); self.downloads = os.path.join(data_dir, "downloads")
        self.token = os.environ.get("SHADE_TOKEN") or secrets.token_urlsafe(16)
        self.node = None; self.tasks = []; self.read_ts = {}; self._rd_sent = {}; self.busy = set(); self.done = {}
        self.error = ""; self.error_code = ""; self.quit = asyncio.Event()

    # ------------------------------------------------------------ lifecycle
    async def start(self, tries=20):
        for k in range(tries):
            try:
                self.srv = await asyncio.start_server(self._conn, "127.0.0.1", self.port + k)
                self.port += k; return
            except OSError: continue
        raise OSError("no free port for the local web page")

    @property
    def url(self): return f"http://127.0.0.1:{self.port}/?t={self.token}"

    async def stop(self):
        for t in self.tasks: t.cancel()
        if self.node: await self.node.stop()
        self.srv.close()

    async def _unlock(self, password, tracker_text):
        if self.node: return
        typed, bad = parse_trackers(tracker_text)
        if bad: raise Fail("That tracker code doesn't look right: " + bad[0])
        if not self.trackers and not typed and not os.path.exists(self.state_path): raise Fail("Please paste a tracker code first.")
        if not password: raise Fail("Please type a password.")
        # v26: resolve the Tor toggle. When ON the node becomes mailbox-only and every outbound
        # connection rides the SOCKS5 tunnel; the user must have a working SOCKS5 endpoint
        # (Tor Browser's 9050, an obfs4 bridge in front of Tor, a friend's SSH -L tunnel, ...).
        # In a censored country where the public Tor relays are blocked, the user must FIRST
        # get an obfs4 bridge line from Tor Project's email/Telegram bridge distribution and
        # start a Tor client on it - we then point at its SOCKS5 port. The tunnel is the user's
        # responsibility; we only use it.
        proxy = None
        if self.settings.get("use_tor"):
            ta = str(self.settings.get("tor_addr") or "").strip()
            try:
                h, p = ta.rsplit(":", 1); p = int(p)
                if h and 0 < p < 65536: proxy = (h, p)
                else: raise Fail("Tor address looks wrong - it should be like  127.0.0.1:9050")
            except (ValueError, AttributeError):
                raise Fail("Tor address looks wrong - it should be like  127.0.0.1:9050")
        # v26/v27: privacy-surface flags passed straight to Node. ram_only is read from BOTH the
        # CLI flag (App.ram_only, set by --ram-only) AND the settings page (self.settings["ram_only"]):
        # either source turns it on for this session.
        obfs = bool(self.settings.get("obfs"))
        cover = bool(self.settings.get("cover_traffic"))
        cover_kbps = max(1, min(64, int(self.settings.get("cover_kbps") or 4)))
        ram_only = bool(self.ram_only or self.settings.get("ram_only"))
        two_hop = bool(self.settings.get("two_hop"))
        invite_code = str(self.settings.get("invite_code") or "").strip()
        # v28 TLS camouflage: every connection is a real TLS session; the Noise pin stays the MITM guard.
        tls = bool(self.settings.get("tls"))
        tls_sni = str(self.settings.get("tls_sni") or "").strip()
        # v29 ghost + mesh / v33 the mandate: ghost = the IP-unlinkability rule. It is no longer
        # read from the settings - it is pinned ON (see __init__). Everyone is a ghost for
        # everything that is his own, and everyone is a hive relay for everybody else's sealed
        # mail, under a key that has nothing to do with any chat identity. A network of
        # freeloaders (ghost without hive) has no mailboxes; a network of non-ghosts puts IPs
        # next to identities. Neither is allowed to exist any more.
        ghost = True
        mesh = bool(self.settings.get("mesh"))
        hive = True                                              # v33: relaying is mandatory (hive, throw-away key)
        # v31 channel-send jitter (seconds): a channel post is published only after a random
        # 0..N s delay, so the moment the journalist writes does not match the moment a post
        # hits the trackers. The journalist preset raises it to at least a minute.
        chan_jitter = max(0, min(3600, int(self.settings.get("chan_jitter") if self.settings.get("chan_jitter") is not None else 45)))
        # v28 journalist preset (the censored-country one-tap): RAM-only + cover traffic + two-hop
        # routing in one switch. v29: it now also implies ghost + mesh - under a national internet
        # the swarm must carry the mail without any IP ever joining an identity. TLS stays an
        # explicit choice (it must match the tracker's setup).
        if self.settings.get("journalist"):
            ram_only = cover = two_hop = ghost = mesh = True
            chan_jitter = max(chan_jitter, 60)
        try:
            n = Node.open(self.state_path, password, self.trackers, logn=self.logn, serve=True, host="0.0.0.0", port=self.listen,
                          relay=True, allow_private=self.allow_private, advertise_host=self.advertise, add_trackers=typed,
                          unlisted=self.settings["unlisted"], lsd=self.settings["lsd"], upnp=self.settings["upnp"],
                          bridge=self.settings["bridge"],
                          proxy=proxy, ram_only=ram_only, obfs=obfs, cover_traffic=cover, cover_kbps=cover_kbps,
                          two_hop=two_hop, ghost=ghost, mesh=mesh, hive=hive, invite_code=invite_code, tls=tls, tls_sni=tls_sni,
                          chan_jitter=chan_jitter,
                          rotate_static=True)                                      # v26: per-launch static key (no cross-session link)
        except DecryptError: raise Fail("Wrong password.", 401)
        if not n.trackers: raise Fail("Please paste a tracker code first.")      # old state without any tracker saved
        for b in self.bridges:                                                  # --bridge lines given on the command line
            try: n.add_seed(b)
            except ValueError as e: print("[shade] ignored bridge:", e, flush=True)
        n.set_default_seeds(self.default_bridges, self.settings["default_bridges"])        # shipped bridges: on unless the user switched them off
        await n.start()
        self.node = n; now = int(time.time())
        for e in n.history: self.read_ts[e["conv"]] = now
        self.tasks = [asyncio.create_task(self._poller()), asyncio.create_task(n.maintain())]
        if cover: self.tasks.append(asyncio.create_task(n.cover_loop()))            # v26: fixed-cadence dummy traffic

    async def _poller(self):
        while True:
            try: await self.node.poll(); self.error = self.error_code = ""
            except Exception as ex: self.error_code, self.error = friendly(ex)
            await asyncio.sleep(self.interval)

    # ------------------------------------------------------------ settings
    async def _apply_settings(self, d):
        """Flip switches live (no restart) and remember them for next time.
        v26: `use_tor`, `cover_traffic`, `obfs` and `tor_addr` / `cover_kbps` are accepted too.
        Some switches cannot be flipped live because they change how connections are made:
        they are stored for the next launch instead, and `needs_restart` is reported back so the
        page can tell the user."""
        n = self.node
        needs_restart = []
        for k, v in d.items():
            if k not in DEFAULTS: raise Fail("Unknown setting.")
            if k in ("ghost", "hive"):                    # v33: like "relay" before it - not a switch any more
                raise Fail("This one is always on: your IP never joins your chat identity, and "
                           "everyone relays sealed mail under a key unrelated to any identity. "
                           "It is what keeps the network alive and you untraceable.")
            want = _NON_BOOL.get(k)
            if want is bool:
                if not isinstance(v, bool): raise Fail("Bad value.")
            elif want is int:
                if not isinstance(v, (int, float)) or isinstance(v, bool): raise Fail("Bad value.")
                v = int(v)
            elif want is str:
                if not isinstance(v, str): raise Fail("Bad value.")
            else:
                if not isinstance(v, bool): raise Fail("Bad value.")
            self.settings[k] = v
            if not self.ram_only: self.saved[k] = v
            # switches that flip live:
            if k == "upnp": await n.set_upnp(v)
            elif k == "lsd": await n.set_lsd(v)
            elif k == "unlisted": await n.set_unlisted(v)
            elif k == "bridge": await n.set_bridge(v)
            elif k == "default_bridges": n.set_default_seeds(self.default_bridges, v); self.tasks.append(asyncio.create_task(n.refresh_peers()))
            elif k == "chan_jitter": n.chan_jitter = max(0, min(3600, int(v)))   # v31: flips live, no restart
            # switches that take effect on next launch (they change the wire / tunnel / routing):
            elif k in ("use_tor", "tor_addr", "cover_traffic", "cover_kbps", "obfs",
                       "ram_only", "two_hop", "invite_code", "tls", "tls_sni", "journalist",
                       "mesh"):
                needs_restart.append(k)
        if not self.ram_only:
            try:
                tmp = os.path.join(self.data, "settings.json.tmp")
                with open(tmp, "w") as f: json.dump(self.saved, f)
                os.replace(tmp, os.path.join(self.data, "settings.json"))
            except OSError: pass
        return {"needs_restart": needs_restart}

    def settings_info(self):
        n = self.node
        return {"settings": dict(self.settings),
                "info": {"relay_on": n.relay_roles()[0], "reachable": bool(n.advert), "mapped": bool(n.nat_map),
                         "map_how": (n.nat_map or {}).get("how", ""), "lsd_peers": len(n._lsd_seen),
                         "default_bridges_available": len(self.default_bridges), "default_bridges_active": len(n.seed_default),
                         "can_bridge": bool(n.bridge_line()), "bridge": n.bridge_line(), "bridge_lan": n.lan_line(), "bridge_local_only": n.bridge_local_only(), "learned_bridges": len(n.bridge_pool)}}

    # ------------------------------------------------------------ helpers
    def _name(self, i):
        n = self.node
        if i == n.id: return (n.profile or {}).get("n") or "me"
        return n.display_name(i)

    def _conv(self, key):
        n = self.node
        if key.startswith("inv:") and key[4:] in n.group_invites: return key[4:], "inv"
        if key.startswith("ch:") and key[3:] in n.channels: return key[3:], "ch"
        if key in n.contacts: return key, "c"
        if key in n.groups: return key, "g"
        raise Fail("Unknown chat.", 404)

    def _unread(self, cid):
        t = self.read_ts.get(cid, 0)
        return sum(1 for e in self.node.history if e["conv"] == cid and e["dir"] == "in" and e["ts"] > t
                   and e["kind"] in ("msg", "group_msg", "file", "group_file", "chan_msg", "chan_file", "group_request"))

    @staticmethod
    def _last_text(e):
        """One-line preview for the chat list."""
        if not e: return ""
        if e["kind"] == "deleted": return "🚫"
        if e["kind"] in ("file", "group_file", "chan_file"):
            return "📎 " + ((e.get("manifest") or {}).get("name") or e["text"])
        return e["text"]

    def chats(self):
        n = self.node; last = {}
        for e in n.history: last[e["conv"]] = e
        out = []
        for i, c in n.contacts.items():
            e = last.get(i)
            out.append({"id": i, "kind": "c", "name": self._name(i), "verified": bool(c.get("verified")),
                        "blocked": bool(c.get("blocked")), "request": bool(c.get("stub")), "named": bool(c.get("name")),
                        "avatar": (c.get("pfp") or {}).get("a", ""),
                        "last": self._last_text(e),
                        "typing": time.time() - n.typing_in.get(i, 0) < 6,
                        "ts": e["ts"] if e else 0, "unread": self._unread(i)})
        for g, v in n.groups.items():
            e = last.get(g)
            out.append({"id": g, "kind": "g", "name": v["name"], "members": [self._name(m) for m in v["members"]],
                        "member_ids": list(v["members"]), "desc": v.get("d", ""), "avatar": v.get("a", ""),
                        "admin_id": v["admin"],
                        "pending": [self._name(m) for m in v.get("pending", {})],
                        "pending_ids": list(v.get("pending", {}).keys()),
                        "joining": v.get("state") == "joining", "admin": v["admin"] == n.id,
                        "last": self._last_text(e), "typing": time.time() - n.typing_in.get(g, 0) < 6,
                        "ts": e["ts"] if e else 0, "unread": self._unread(g)})
        for h, ch in n.channels.items():
            e = last.get("ch:" + h)
            out.append({"id": "ch:" + h, "kind": "ch", "name": ch.get("n") or h, "handle": h, "mine": bool(ch.get("mine")),
                        "desc": ch.get("d", ""), "avatar": ch.get("a", ""), "pub": bool(ch.get("pub")),
                        "last": self._last_text(e), "ts": e["ts"] if e else 0,
                        "unread": self._unread("ch:" + h),
                        # v31 authenticity surface: the verifiable post chain, gap / fork alerts and
                        # how many signed key hand-overs the channel has been through.
                        "chain_bad": bool(ch.get("chain_bad")), "gap": bool(ch.get("gap")),
                        "rot": int(ch.get("rot", 0)), "pend": bool(ch.get("pend_seq", 0) > ch.get("last_seq", 0))})
        for gid, inv in n.group_invites.items():
            out.append({"id": "inv:" + gid, "kind": "inv", "name": inv.get("name", ""), "admin": self._name(inv.get("admin", "")),
                        "ts": inv.get("ts", 0), "unread": 1})
        out.sort(key=lambda c: -c["ts"]); return out

    def messages(self, cid):
        conv, kind = self._conv(cid); out = []
        self.node._purge_ttl()
        read_up = self.node.read_in.get(cid, 0)
        for e in self.node.history:
            if e["conv"] != cid: continue
            m = {"dir": e["dir"], "from": self._name(e["from"]), "kind": e["kind"], "text": e["text"], "ts": e["ts"]}
            if e.get("id"): m["id"] = e["id"]
            if e.get("seq"): m["seq"] = e["seq"]
            if e.get("q"): m["q"] = e["q"]
            if e.get("ttl"): m["ttl"] = e["ttl"]
            if e.get("ed"): m["ed"] = 1
            if e.get("pend"): m["pend"] = 1                       # queued (nothing accepted it yet): ⏳ instead of ✓
            if e.get("bad"): m["bad"] = 1                         # v31: chain check failed on this post (fork / rewrite alert)
            if e.get("err"): m["err"] = e["err"]                  # v31: a queued post that never got published
            if e.get("rx"): m["rx"] = {em: {"n": len(ids), "me": self.node.id in ids} for em, ids in e["rx"].items()}
            if e["dir"] == "out" and e["kind"] in ("msg", "group_msg") and kind in ("c", "g"):
                m["seen"] = read_up >= e["ts"]
            if kind == "ch": m["from"] = self.node.channels.get(conv, {}).get("n") or conv
            if kind == "c" and e["dir"] == "in":
                m["avatar"] = (self.node.contacts.get(e["from"], {}).get("pfp") or {}).get("a", "")
            if e["kind"] in ("file", "group_file", "chan_file") and e.get("manifest"):
                mf = e["manifest"]; m["file"] = {"sha": mf["sha256"], "size": mf["size"],
                                                 "name": mf.get("name") or e["text"],
                                                 "saved": self.done.get(mf["sha256"]), "busy": mf["sha256"] in self.busy}
            out.append(m)
        return out[-300:]

    def search(self, cid, q):
        """Full-history search inside one conversation (server side: the page only holds the last 300)."""
        self._conv(cid); q = q.strip().lower()
        if len(q) < 2: raise Fail("Type at least two characters.")
        hits = []
        for e in reversed(self.node.history):
            if e["conv"] != cid: continue
            hay = e["text"]
            if e["kind"] in ("file", "group_file", "chan_file") and e.get("manifest"): hay = (hay + " " + e["manifest"].get("name", "")).strip()
            if q in (hay or "").lower():
                hits.append({"kind": e["kind"], "from": self._name(e["from"]), "text": hay,
                             "ts": e["ts"], "dir": e["dir"], "id": e.get("id")})
                if len(hits) >= 60: break
        return {"q": q, "hits": hits}

    # ------------------------------------------------------------ API
    async def api(self, method, path, q, body):
        n = self.node
        if path == "/api/status":
            # need_tracker: ONLY a brand-new install with no tracker anywhere has to type a code.
            # Once a state file exists, the tracker(s) saved inside it are used - so on every later
            # launch the login page asks just for the password and never for the code again
            # (more trackers can still be added in the page under "Trackers").
            return {"unlocked": n is not None, "new": not os.path.exists(self.state_path),
                    "need_tracker": not self.trackers and not os.path.exists(self.state_path),
                    "animations": bool(self.settings.get("animations", True))}
        if path == "/api/unlock" and method == "POST":
            d = json.loads(body or b"{}"); await self._unlock(d.get("password", ""), d.get("tracker")); return {"ok": True}
        if n is None: raise Fail("Locked.", 401)
        d = json.loads(body) if body and path not in ("/api/upload", "/api/sneakernet_import") else {}
        if path == "/api/me":
            # Role of this client for the status bar. "relay on" whenever mail actually flows: either
            # a tracker proved our own socket reachable (direct), or -- behind NAT -- a storing VPS
            # tracker carries it over our outbound connection. nat_relay marks that second path.
            up, storing = n.trackers_up()
            relay_on, nat_relay = n.relay_roles()
            return {"card": n.card(), "direct": bool(n.advert), "relays": len(n._relays()) + storing,
                    "relay_on": relay_on, "nat_relay": nat_relay,
                    "tracker_ok": n.tracker_ok, "trackers": len(n.trackers), "trackers_up": up, "tracker_limit": MAX_TRACKERS,
                    "error": self.error, "id": n.id, "invites": len(n.group_invites),
                    "profile": n.profile or {},
                    "bridge": n.bridge_line(), "bridge_lan": n.lan_line(), "bridge_local_only": n.bridge_local_only(), "bridges": [f"{h}:{p}#{sp}" for (h, p), sp in n.seeds.items()],
                    "unlisted": n.unlisted, "lsd": n._lsd is not None, "lsd_peers": len(n._lsd_seen),
                    "net": n.net_state(), "help_hint": self.settings["help_hint"], "error_code": self.error_code,
                    "queued": len(n.outbox),
                    "gossip": dict(getattr(n, "_gx_stats", {}) or {}),
                    "default_bridges": len(n.seed_default), "mapped": bool(n.nat_map),
                    "bridge_on": bool(n.bridge and n.advert), "learned_bridges": len(n.bridge_pool),
                    # v26: privacy surface - whether the node is on a tunnel / emitting cover traffic
                    # / wrapped in obfs. The page shows them so the user can SEE the mode he is in.
                    "use_tor": bool(getattr(n, "proxy", None)), "tor_addr": self.settings.get("tor_addr") or "",
                    "cover_traffic": bool(getattr(n, "cover_traffic", False)),
                    "obfs": bool(getattr(n, "obfs", False)),
                    "ram_only": bool(self.ram_only or self.settings.get("ram_only")),
                    "cover_sent": int(getattr(n, "_cover_sent", 0)),
                    "cover_kbps": int(self.settings.get("cover_kbps") or 4),
                    # v27: two-hop + invite code surfaced so the page shows the mode
                    "two_hop": bool(getattr(n, "two_hop", False)),
                    "invite_code": bool(self.settings.get("invite_code")),
                    # v28: TLS camouflage + journalist preset. has_duress is only reported to a
                    # REAL session: a decoy session must be indistinguishable from an ordinary one.
                    "tls": bool(getattr(n, "tls", False)) or bool(self.settings.get("tls")),
                    "journalist": bool(self.settings.get("journalist")),
                    # v29: ghost (IP never joins the identity) + mesh (the swarm syncs its maps)
                    "ghost": bool(getattr(n, "ghost", False)),
                    "hive": bool(getattr(n, "hive", False)),
                    "mesh": bool(getattr(n, "mesh", False)),
                    "ghost_direct": int(getattr(n, "_ghost_direct", 0)),
                    "has_duress": bool(n.store and getattr(n.store, "active", "real") == "real" and n.store.has_duress()),
                    "proxied_mail_reqs": int(getattr(n, "_proxied_mail_reqs", 0)),
                    "direct_mail_reqs": int(getattr(n, "_direct_mail_reqs", 0))}
        if path == "/api/settings":
            if method == "POST":
                r = await self._apply_settings(d)
                return {**self.settings_info(), **r}
            return self.settings_info()
        if path == "/api/bridge_add":
            added = 0
            for line in [x for x in str(d.get("line", "")).replace(",", "\n").splitlines() if x.strip()][:50]:     # one or several lines at once
                try: n.add_seed(line.strip()); added += 1
                except ValueError as e:
                    if added == 0: raise Fail(str(e))
            self.tasks.append(asyncio.create_task(n.refresh_peers()))            # ask the new bridge for its relays right away
            return {"ok": True, "bridges": len(n.seeds)}
        if path == "/api/bridge_remove": return {"ok": n.remove_seed(d.get("line", ""))}
        if path == "/api/trackers": return {"trackers": n.tracker_info(), "limit": MAX_TRACKERS}
        if path == "/api/tracker_add":
            good, bad = parse_trackers(d.get("codes", "")); added = dup = full = 0
            for t in good:
                try:
                    if n.add_tracker(t) == "added": added += 1
                    else: dup += 1
                except CryptoError: full += 1
            if added: self.tasks.append(asyncio.create_task(n.resync_trackers()))     # introduce ourselves to the new ones
            return {"added": added, "duplicate": dup, "invalid": bad[:5], "invalid_count": len(bad), "full": full,
                    "total": len(n.trackers), "limit": MAX_TRACKERS}
        if path == "/api/tracker_remove":
            good, _ = parse_trackers(d.get("code", ""))
            if not good: raise Fail("Unknown tracker.", 404)
            if not n.remove_tracker(good[0]): raise Fail("Unknown tracker.", 404)
            return {"total": len(n.trackers)}
        if path == "/api/chats": return self.chats()
        if path == "/api/messages": return self.messages(q.get("chat", ""))
        if path == "/api/search": return self.search(q.get("chat", ""), q.get("q", ""))
        if path == "/api/read":
            cid = d["chat"]
            upto = int(d.get("upto") or 0)
            # max(): a message can carry the SENDER's ts (read receipts must survive clock skew), so
            # "now" alone would leave a slightly-future-stamped message unread while the chat is open.
            self.read_ts[cid] = max(int(time.time()) + 1, upto + 1)
            if upto > self._rd_sent.get(cid, 0):
                self._rd_sent[cid] = upto
                try:
                    _, k = self._conv(cid)
                    if k == "c": self.tasks.append(asyncio.create_task(n.send_read(cid, upto)))
                    elif k == "g": self.tasks.append(asyncio.create_task(n.group_read(cid, upto)))
                except Fail: pass
            return {"ok": True}
        if path == "/api/typing":
            cid, k = self._conv(d["chat"])
            if k == "c": self.tasks.append(asyncio.create_task(n.send_typing(cid)))
            elif k == "g": self.tasks.append(asyncio.create_task(n.group_typing(cid)))
            return {"ok": True}
        if path == "/api/react":
            cid, k = self._conv(d["chat"])
            emoji = str(d.get("emoji", "")); on = bool(d.get("on", True)); mid = str(d.get("mid", ""))
            if k == "c": await n.react(cid, mid, emoji, on)
            elif k == "g": await n.group_react(cid, mid, emoji, on)
            else: raise Fail("Reactions are for chats and groups.")
            return {"ok": True}
        if path == "/api/del":
            cid, k = self._conv(d["chat"])
            if k == "c": await n.delete_msg(cid, str(d.get("mid", "")))
            elif k == "g": await n.group_delete(cid, str(d.get("mid", "")))
            else: raise Fail("Channel posts cannot be deleted (the board is append-only).")
            return {"ok": True}
        if path == "/api/edit":
            cid, k = self._conv(d["chat"])
            text = str(d.get("text", ""))
            if not text.strip(): raise Fail("Empty message.")
            if len(text) > 4000: raise Fail("Message too long (max 4000 chars).")
            if k == "c": await n.edit(cid, str(d.get("mid", "")), text)
            elif k == "g": await n.group_edit(cid, str(d.get("mid", "")), text)
            else: raise Fail("Channel posts cannot be edited (the board is append-only).")
            return {"ok": True}
        if path == "/api/add":
            pid = n.add_contact(d.get("card", "").strip(), (d.get("name") or "").strip() or None)
            n.save()
            await n.push_profile()          # the new friend immediately learns our name + photo
            return {"id": pid}
        if path == "/api/rename":
            cid, k = self._conv(d["chat"])
            if k == "c": n.contacts[cid]["name"] = d["name"].strip()[:40] or None
            elif k == "g": n.groups[cid]["name"] = d["name"].strip()[:40]
            else: raise Fail("This chat cannot be renamed.")
            n.save(); return {"ok": True}
        if path == "/api/send":
            cid, k = self._conv(d["chat"]); text = d.get("text", "")
            if not text.strip(): raise Fail("Empty message.")
            if len(text) > 4000: raise Fail("Message too long (max 4000 chars).")
            ttl, rep = d.get("ttl") or 0, d.get("reply") or None
            if rep is not None:
                rep = {"i": str(rep.get("i", ""))[:64], "x": str(rep.get("x", ""))[:200]}
                if not rep["i"]: rep = None
            if k == "c": how = await n.send(cid, text, ttl=ttl, reply=rep)
            elif k == "g": how = await n.group_send(cid, text, ttl=ttl, reply=rep)
            else:
                r = await n.post_channel(cid, text, reply=rep)
                how = "queued" if isinstance(r, dict) and r.get("queued") else "posted"   # v31: jitter delays the publish
            return {"how": how if isinstance(how, str) else "sent"}
        if path == "/api/group":
            ids = [self._conv(m)[0] for m in d.get("members", [])]
            if not d.get("name", "").strip() or not ids: raise Fail("Give the group a name and pick friends.")
            av = str(d.get("avatar", "") or "")
            if not _av_ok(av, 66_000): raise Fail("Avatar must be a small JPEG or PNG image.")
            return {"id": await n.create_group(d["name"].strip()[:40], ids, desc=str(d.get("desc", "") or ""), avatar=av)}
        if path == "/api/group_info" and method == "POST":
            cid, k = self._conv(d["chat"])
            if k != "g": raise Fail("Not a group.")
            av = str(d.get("avatar", "") or "")
            if not _av_ok(av, 66_000): raise Fail("Avatar must be a small JPEG or PNG image.")
            await n.set_group_info(cid, name=d.get("name"), desc=d.get("desc"), avatar=d.get("avatar"))
            return {"ok": True}
        if path == "/api/profile" and method == "POST":
            name = str(d.get("name", "")).strip()[:40]
            bio = str(d.get("bio", "")).strip()[:200]
            avatar = str(d.get("avatar", "") or "")
            if avatar:
                ok = avatar.startswith("data:image/") and ";base64," in avatar and len(avatar) <= 92_000
                if ok:
                    try: raw = base64.b64decode(avatar.split(";base64,", 1)[1], validate=True)
                    except Exception: ok = False
                    ok = ok and 8 < len(raw) <= 66_000 and (raw[:3] == b"\xff\xd8\xff" or raw[:4] == b"\x89PNG")
                if not ok: raise Fail("Avatar must be a small JPEG or PNG image.")
            n.set_profile(name, bio, avatar); await n.push_profile()
            return {"ok": True}
        if path == "/api/invite_accept":
            if not str(d.get("chat", "")).startswith("inv:"): raise Fail("Not an invite.")
            gid = d["chat"][4:]
            await n.accept_invite(gid); return {"ok": True, "id": gid}
        if path == "/api/invite_decline":
            if not str(d.get("chat", "")).startswith("inv:"): raise Fail("Not an invite.")
            await n.decline_invite(d["chat"][4:]); return {"ok": True}
        if path == "/api/group_join_resend":
            cid, k = self._conv(d["chat"])
            if k != "g": raise Fail("Not a group.")
            await n.resend_join(cid); return {"ok": True}
        if path == "/api/group_add":
            cid, k = self._conv(d["chat"])
            if k != "g": raise Fail("Not a group.")
            pid, pk = self._conv(d["member"])
            if pk != "c": raise Fail("Pick a friend to add.")
            await n.add_member(cid, pid); return {"ok": True}
        if path == "/api/group_remove":
            cid, k = self._conv(d["chat"])
            if k != "g": raise Fail("Not a group.")
            pid, pk = self._conv(d["member"])
            if pk != "c": raise Fail("Pick a member to remove.")
            await n.remove_member(cid, pid); return {"ok": True}
        if path == "/api/group_cancel_invite":
            cid, k = self._conv(d["chat"])
            if k != "g": raise Fail("Not a group.")
            return {"ok": n.cancel_invite(cid, self._conv(d["member"])[0])}
        if path == "/api/group_leave":
            cid, k = self._conv(d["chat"])
            if k != "g": raise Fail("Not a group.")
            await n.leave_group(cid); return {"ok": True}
        if path == "/api/channel_new" and method == "POST":
            av = str(d.get("avatar", "") or "")
            if not _av_ok(av, 24_000): raise Fail("Channel photo must be a small JPEG or PNG image.")
            hid, pub = str(d.get("id", "")).strip().lower(), bool(d.get("public"))
            if pub and not hid: raise Fail("A public channel needs an id - that is how people find it.")
            if not hid:                                                        # private: the code is everything,
                hid = "c" + os.urandom(6).hex()                                # a random id nobody has to type
                while hid in n.channels: hid = "c" + os.urandom(6).hex()
            code = await n.create_channel(hid, str(d.get("name", "")), str(d.get("desc", "")),
                                          public=pub, avatar=av)
            return {"id": hid, "code": code}
        if path == "/api/channel_update" and method == "POST":
            cid, k = self._conv(d["chat"])
            if k != "ch": raise Fail("Not a channel.")
            av = str(d.get("avatar", "") or "")
            if not _av_ok(av, 24_000): raise Fail("Channel photo must be a small JPEG or PNG image.")
            await n.update_channel(cid, name=d.get("name"), desc=d.get("desc"), avatar=d.get("avatar"), public=d.get("public"))
            return {"ok": True}
        if path == "/api/channel_join" and method == "POST":
            return await n.join_channel(str(d.get("code", "")))
        if path == "/api/channel_find" and method == "POST":
            m = await n.find_channel(str(d.get("id", "")))
            if not m: return {"found": False}
            return {"found": True, "h": m["h"], "n": m["n"], "d": m["d"], "ts": m["ts"],
                    "pub": bool(m.get("k")), "avatar": m.get("a", "")}
        if path == "/api/channel_code":
            cid, k = self._conv(d["chat"])
            if k != "ch" or not n.channels[cid].get("code"): raise Fail("Only the owner has the channel code.")
            return {"code": n.channels[cid]["code"]}
        if path == "/api/channel_leave":
            cid, k = self._conv(d["chat"])
            if k != "ch": raise Fail("Not a channel.")
            n.leave_channel(cid); return {"ok": True}
        if path == "/api/channel_sync":
            got = await n.sync_channels(force=True)
            return {"got": got}
        if path == "/api/channel_rotate" and method == "POST":                     # v31: signed key hand-over
            cid, k = self._conv(d["chat"])
            if k != "ch": raise Fail("Not a channel.")
            return await n.rotate_channel_key(cid)
        if path == "/api/safety":
            cid, k = self._conv(q.get("chat", ""))
            if k != "c": raise Fail("Only for friends.")
            return {"number": n.safety_number(cid)}
        if path == "/api/verify": n.verify(self._conv(d["chat"])[0], bool(d.get("on", True))); return {"ok": True}
        if path == "/api/block": n.block(self._conv(d["chat"])[0], bool(d.get("on", True))); return {"ok": True}
        if path == "/api/rotate": n.rotate_intro(); return {"card": n.card()}
        if path == "/api/duress_setup" and method == "POST":
            # v28: bind a decoy state to a second password (only a REAL session may do this).
            # The decoy is a plausible, harmless chat generated fresh; from the file alone no one
            # can tell the two slots apart.
            pw = str(d.get("password") or "")
            if len(pw) < 4: raise Fail("The duress password needs at least 4 characters.")
            if not n.store or getattr(n.store, "active", "real") != "real": raise Fail("Not available.")
            n.store.set_duress(pw, build_decoy_state(n))
            return {"ok": True, "has_duress": n.store.has_duress()}
        if path == "/api/duress_remove" and method == "POST":
            if not n.store or getattr(n.store, "active", "real") != "real" or not n.store.has_duress(): raise Fail("No duress password is set.")
            n.store.remove_duress(); return {"ok": True, "has_duress": False}
        if path == "/api/panic" and method == "POST":
            # v28: panic wipe - destroy the state file (both slots), the settings and every
            # downloaded file, then quit. No confirmation dialog survives this point: the page
            # confirms BEFORE calling.
            wiped = panic_wipe(self.data, keep_ui=True)
            self.quit.set()
            return {"ok": True, "wiped": wiped}
        if path == "/api/sneakernet_import" and method == "POST":
            # v28: the uploaded bundle's mail enters our relay store + outbox and flows on.
            # The body is the raw bundle file (posted as binary, like /api/upload).
            blob = body or b""
            if not blob: raise Fail("Empty bundle.")
            tmp = os.path.join(tempfile.gettempdir(), "shade-import-" + secrets.token_hex(6) + ".shadebundle")
            try:
                with open(tmp, "wb") as f: f.write(blob)
                r = n.sneakernet_import(tmp)
            finally:
                try: os.remove(tmp)
                except OSError: pass
            return {"ok": True, **r}
        if path == "/api/upload" and method == "POST":
            cid, k = self._conv(q.get("chat", ""))
            if not body: raise Fail("Empty file.")
            tmp = tempfile.mkdtemp(prefix="nx-")
            try:
                p = os.path.join(tmp, safe_name(q.get("name", "file")) or "file")
                with open(p, "wb") as f: f.write(body)
                if k == "c":
                    await n.send_file(cid, p)
                elif k == "ch":
                    if not n.channels.get(cid, {}).get("mine"):
                        raise Fail("Only the channel owner can post files.")
                    await n.post_channel_file(cid, p, str(q.get("cap", "")))
                elif k == "g":
                    g = n.groups.get(cid)
                    if not g or n.id not in g["members"] or g.get("state") == "joining":
                        raise Fail("You are not in this group (yet).")
                    await n.group_send_file(cid, p)
                else:
                    raise Fail("Files can be sent to one friend or a group you belong to.")
            finally: shutil.rmtree(tmp, ignore_errors=True)
            return {"ok": True}
        if path == "/api/get_file":
            sha = d["sha"]
            mf = next((e["manifest"] for e in n.history if e["kind"] in ("file", "group_file", "chan_file")
                       and e.get("manifest", {}).get("sha256") == sha), None)
            if not mf: raise Fail("Unknown file.", 404)
            if sha in self.busy: return {"ok": True}
            self.busy.add(sha)
            try: self.done[sha] = os.path.basename(await n.fetch_file(mf, self.downloads))
            finally: self.busy.discard(sha)
            return {"name": self.done[sha]}
        if path == "/api/quit": self.quit.set(); return {"ok": True}
        raise Fail("Not found.", 404)

    # ------------------------------------------------------------ HTTP plumbing
    def _ok_host(self, h): return h in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    async def _conn(self, r, w):
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            hd = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
            u = urllib.parse.urlsplit(target); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            ln = int(hd.get("content-length", 0) or 0)
            if ln > MAX_UPLOAD: return await self._send(w, 413, "text/plain", b"too large")
            body = await asyncio.wait_for(r.readexactly(ln), 300) if ln else b""
            await self._route(w, method, u.path, q, hd, body)
        except Exception: pass
        finally:
            try: w.close()
            except Exception: pass

    async def _send(self, w, code, ctype, data, extra=()):
        h = [f"HTTP/1.1 {code} {STATUS.get(code, 'OK')}", f"Content-Type: {ctype}", f"Content-Length: {len(data)}",
             "Cache-Control: no-store", "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer",
             f"Content-Security-Policy: {CSP}", "Connection: close", *extra]
        w.write(("\r\n".join(h) + "\r\n\r\n").encode("latin-1") + data); await w.drain()

    async def _json(self, w, code, obj): await self._send(w, code, "application/json", json.dumps(obj).encode())

    async def _route(self, w, method, path, q, hd, body):
        if not self._ok_host(hd.get("host", "")): return await self._send(w, 403, "text/plain", b"forbidden host")
        tok = hd.get("x-token") or q.get("t") or ""
        if not secrets.compare_digest(tok.encode(), self.token.encode()):
            return await self._send(w, 403, "text/plain", b"open the link printed by the program")
        if method == "POST":
            o = hd.get("origin")
            if o and o not in (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"):
                return await self._send(w, 403, "text/plain", b"forbidden origin")
        if path == "/":
            with open(self.ui_path, "rb") as f: return await self._send(w, 200, "text/html; charset=utf-8", f.read())
        if path == "/api/dl":
            name = os.path.basename(q.get("name", "")); p = os.path.join(self.downloads, name)
            if not name or not os.path.isfile(p): return await self._send(w, 404, "text/plain", b"not found")
            with open(p, "rb") as f: data = f.read()
            return await self._send(w, 200, "application/octet-stream", data,
                                    (f"Content-Disposition: attachment; filename*=UTF-8''{urllib.parse.quote(name)}",))
        if path == "/api/sneakernet_export" and self.node:                      # v28: the USB-stick mail bundle
            name = "shade-mail-" + str(int(time.time())) + ".shadebundle"
            p = os.path.join(tempfile.gettempdir(), name)
            try:
                self.node.sneakernet_export(p)
                with open(p, "rb") as f: data = f.read()
            finally:
                try: os.remove(p)
                except OSError: pass
            return await self._send(w, 200, "application/octet-stream", data,
                                    (f"Content-Disposition: attachment; filename*=UTF-8''{name}",))
        try: await self._json(w, 200, await self.api(method, path, q, body))
        except Fail as e: await self._json(w, e.code, {"error": str(e)})
        except CryptoError as e: await self._json(w, 400, {"error": str(e)})
        except (ConnectionError, FetchError) as e:
            detail = str(e)
            if detail: print("[shade] send failed:", detail, flush=True)                  # the console shows WHY (for bug reports)
            code, msg = friendly(e)                                                       # the page shows a plain sentence, translated by code
            await self._json(w, 502, {"error": msg, "code": code, "detail": detail})
        except (KeyError, IndexError, TypeError, ValueError): await self._json(w, 400, {"error": "That didn't work."})
        except OSError as e: await self._json(w, 400, {"error": f"File problem: {e}"})
