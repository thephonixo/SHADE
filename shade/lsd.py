"""Local service discovery (the idea of BitTorrent's BEP 14): relays on the same network find each other by a tiny
multicast announcement - no tracker, no internet needed. This is what keeps a LAN (or a country cut off from the
outside world) usable when every tracker is unreachable.

v24: every announcement ALSO goes out as a plain UDP broadcast (255.255.255.255). Many home/office routers and
access points silently swallow multicast but forward broadcast - so the two ways in double each other's blind
spots. The announcement is tiny and TTL 1 / link-local: it never leaves the local network.

An announcement is {"nx": "lsd1", "port": <our listening port>, "spub": <our server key>}. The receiver takes the
sender's address from the datagram itself (so a packet can only ever point at its own sender) and the key pins who must
answer the Noise handshake there: a forged announcement can at worst waste one failed connection. Multicast with TTL 1
never leaves the local link."""
import asyncio, json, socket, struct, time

GROUP, PORT = "239.192.152.143", 6771          # the group/port BitTorrent LSD uses
BCAST = "255.255.255.255"                       # plain broadcast fallback (multicast-hostile routers)
MAX_DGRAM = 300


class Lsd(asyncio.DatagramProtocol):
    def __init__(self, spub, port, on_peer, group=GROUP, mport=PORT, iface="0.0.0.0", interval=30):
        self.spub, self.port, self.on_peer = spub, port, on_peer
        self.group, self.mport, self.iface, self.interval = group, mport, iface, interval
        self.transport, self._task, self._last = None, None, {}

    async def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try: s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError: pass
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)   # the broadcast fallback needs this to send
        s.bind(("", self.mport))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(self.group) + socket.inet_aton(self.iface))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.iface))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)        # never leaves the local link
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)       # same-computer peers hear each other too
        s.setblocking(False)
        self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, sock=s)
        self.announce()
        self._task = asyncio.ensure_future(self._loop())

    def announce(self):
        if not self.transport: return
        msg = json.dumps({"nx": "lsd1", "port": self.port, "spub": self.spub}).encode()
        try: self.transport.sendto(msg, (self.group, self.mport))
        except OSError: pass
        if self.iface in ("", "0.0.0.0"):                                # broadcast fallback only on the default
            try:                                                         # interface; a pinned iface (tests, multi-homed
                self.transport.sendto(msg, (BCAST, self.mport))          # boxes) keeps multicast only
            except OSError: pass

    async def _loop(self):
        while True:
            await asyncio.sleep(self.interval)
            self.announce()

    def datagram_received(self, data, addr):
        try:
            if len(data) > MAX_DGRAM: return
            m = json.loads(data)
            if not isinstance(m, dict) or m.get("nx") != "lsd1": return
            port, spub = m.get("port"), m.get("spub")
            if not isinstance(port, int) or not 0 < port < 65536 or not isinstance(spub, str) or spub == self.spub: return
            now = time.time()
            if now - self._last.get((addr[0], port), 0) < 2: return           # one sender cannot flood us
            self._last[(addr[0], port)] = now
            if len(self._last) > 512: self._last = {k: v for k, v in self._last.items() if now - v < 60}
            self.on_peer(addr[0], port, spub)
        except Exception: pass

    def close(self):
        if self._task: self._task.cancel()
        if self.transport: self.transport.close(); self.transport = None
