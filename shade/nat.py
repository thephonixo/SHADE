"""Router port mapping (NAT-PMP, then UPnP) - the honest way for a client behind NAT to become a
fully normal relay. Instead of asking a tracker to carry traffic for us, we ask OUR OWN ROUTER to
open a path. If the router agrees (NAT-PMP on Apple / many Linux firmwares, UPnP on most consumer
routers), the node announces the mapped port to its trackers, the dial-back probe succeeds, and it
is listed as an ordinary relay: a --directory-only tracker then never has to carry anything for it.

Every step is best-effort with short timeouts. On any failure we return None and the node falls
back to the tracker-coordinated punch (node._punch_session), which is best-effort too. Nothing in
here is ever a dependency. Set  SHADE_NO_MAP=1  to opt out entirely."""
import asyncio, os, re as _re, socket, struct, time, urllib.parse, urllib.request

LIFETIME = 3600                                # mapping lease (s); the node renews it in maintain()
SSDP_ADDR, SSDP_PORT = "239.255.255.250", 1900
_TIMEOUT = 2.0


def lan_ip():
    """Our LAN address (no packet leaves the machine)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect(("10.255.255.255", 1)); return s.getsockname()[0]
    except OSError: return "127.0.0.1"
    finally: s.close()


def default_gateway():
    """Best-effort default gateway (Linux /proc; elsewhere SSDP discovery fills the gap)."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and int(p[3], 16) & 2:
                    return socket.inet_ntoa(struct.pack("<L", int(p[2], 16)))
    except (OSError, ValueError): pass
    return None


def _ssdp(timeout=_TIMEOUT):
    """Discover UPnP internet gateway devices -> [(device_ip, description_url), ...]."""
    out, seen = [], set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
        msg = (f"M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
               'MAN: "ssdp:discover"\r\nMX: 1\r\nST: %s\r\n\r\n')
        for st in ("urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                   "urn:schemas-upnp-org:service:WANIPConnection:1"):
            s.sendto((msg % st).encode(), (SSDP_ADDR, SSDP_PORT))
        end = time.time() + timeout
        while time.time() < end:
            s.settimeout(max(0.1, end - time.time()))
            try: data, addr = s.recvfrom(4096)
            except socket.timeout: break
            loc = None
            for ln in data.decode("latin-1").split("\r\n"):
                if ln.lower().startswith("location:"): loc = ln.split(":", 1)[1].strip()
            if loc and loc not in seen:
                seen.add(loc)
                host = urllib.parse.urlsplit(loc).hostname
                if host and host not in [h for h, _ in out]: out.append((host, loc))
    except OSError: pass
    return out


def _pmp_map(gw, port, lifetime=LIFETIME):
    """NAT-PMP: map external TCP `port` -> us. Returns the external port or None."""
    if not gw: return None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(_TIMEOUT)
        s.sendto(struct.pack(">BBHHHI", 0, 2, 0, port, port, lifetime), (gw, 5351))   # op 2 = TCP map
        d, _ = s.recvfrom(16)
        if len(d) >= 12 and d[0] == 0 and d[1] == 130 and int.from_bytes(d[2:4], "big") == 0:
            return int.from_bytes(d[10:12], "big")
    except (OSError, struct.error): pass
    return None


def _upnp_map(location, port, lifetime=LIFETIME):
    """UPnP: AddPortMapping (TCP) via the gateway's control URL. Returns the external port or None."""
    try:
        xml = urllib.request.urlopen(location, timeout=_TIMEOUT).read().decode("utf-8", "replace")
    except Exception: return None
    base = location.rsplit("/", 1)[0] + "/"
    for stype, curl in _services(xml):
        if "WANIPConnection" not in stype and "WANPPPConnection" not in stype: continue
        url = urllib.parse.urljoin(base, curl.strip())
        for ext in (port, port + 1, port + 2):                     # some routers keep the port busy
            if _upnp_add(url, stype, ext, port, lan_ip(), lifetime): return ext
    return None


def _services(xml):
    """(serviceType, controlURL) pairs of the gateway description document."""
    return _re.findall(r"<serviceType>([^<]+)</serviceType>.*?<controlURL>([^<]+)</controlURL>",
                       xml, _re.S | _re.I)


def _upnp_add(url, stype, ext, internal, client, lifetime):
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            f'<u:AddPortMapping xmlns:u="{stype}"><u:newRemoteHost></u:newRemoteHost>'
            f"<u:newExternalPort>{ext}</u:newExternalPort><u:newProtocol>TCP</u:newProtocol>"
            f"<u:newInternalPort>{internal}</u:newInternalPort><u:newInternalClient>{client}</u:newInternalClient>"
            f"<u:newEnabled>1</u:newEnabled><u:newPortMappingDescription>S.H.A.D.E</u:newPortMappingDescription>"
            f"<u:newLeaseDuration>{lifetime}</u:newLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>")
    try:
        req = urllib.request.Request(url, data=body.encode(),
                                     headers={"Content-Type": 'text/xml; charset="utf-8"',
                                              "SOAPACTION": f'"{stype}#AddPortMapping"'})
        urllib.request.urlopen(req, timeout=_TIMEOUT).read(); return True
    except Exception: return False


def external_ip(m=None):
    """Our router's WAN IP (what the internet sees): NAT-PMP opcode 0 at the gateway first, then UPnP
    GetExternalIPAddress at the discovered gateway device. Best effort - None on any failure. `m` is an
    existing mapping whose gateway / description URL we ask first; without one both are discovered fresh.
    Blocking - call it from a thread (external_ip_async below does)."""
    gws = [m["gw"]] if m and m.get("gw") else []
    locs = [m["loc"]] if m and m.get("loc") else []
    if not gws:
        g = default_gateway()
        if g: gws.append(g)
    if not locs: locs = [loc for _, loc in _ssdp()]
    for gw in gws:                                              # NAT-PMP: opcode 0 = public address request
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(_TIMEOUT)
            s.sendto(struct.pack(">BB", 0, 0), (gw, 5351))
            d, _ = s.recvfrom(16)
            if len(d) >= 12 and d[0] == 0 and d[1] == 128 and int.from_bytes(d[2:4], "big") == 0:
                return socket.inet_ntoa(d[8:12])                # 12-byte reply: ..., sec(4), ip(4)
        except (OSError, struct.error): pass
    for loc in locs:                                            # UPnP: GetExternalIPAddress
        try: xml = urllib.request.urlopen(loc, timeout=_TIMEOUT).read().decode("utf-8", "replace")
        except Exception: continue
        base = loc.rsplit("/", 1)[0] + "/"
        for stype, curl in _services(xml):
            if "WANIPConnection" not in stype and "WANPPPConnection" not in stype: continue
            body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                    f'<u:GetExternalIPAddress xmlns:u="{stype}"></u:GetExternalIPAddress></s:Body></s:Envelope>')
            try:
                req = urllib.request.Request(urllib.parse.urljoin(base, curl.strip()), data=body.encode(),
                                             headers={"Content-Type": 'text/xml; charset="utf-8"',
                                                      "SOAPACTION": f'"{stype}#GetExternalIPAddress"'})
                out = urllib.request.urlopen(req, timeout=_TIMEOUT).read().decode("utf-8", "replace")
                ip = _re.search(r"<NewExternalIPAddress>\s*([0-9a-fA-F.:]+)\s*</NewExternalIPAddress>", out)
                if ip: return ip.group(1)
            except Exception: continue
    return None


async def external_ip_async(m=None):
    try: return await asyncio.wait_for(asyncio.to_thread(external_ip, m), 8)
    except Exception: return None


def map_tcp_sync(port, lifetime=LIFETIME):
    """Try NAT-PMP at the gateway(s), then UPnP. Returns  {"port", "how", "gw", "loc"}  or None.
    Blocking - call it from a thread (map_tcp below does)."""
    if os.environ.get("SHADE_NO_MAP", os.environ.get("NEXUS_NO_MAP")): return None
    gws = [g for g in [default_gateway()] if g]
    devs = _ssdp()
    for host, _ in devs:
        if host not in gws: gws.append(host)       # SSDP also finds the gateway on Windows / macOS
    for gw in gws:
        ext = _pmp_map(gw, port, lifetime)
        if ext: return {"port": ext, "how": "pmp", "gw": gw, "loc": None}
    for _, loc in devs:
        ext = _upnp_map(loc, port, lifetime)
        if ext: return {"port": ext, "how": "upnp", "gw": None, "loc": loc}
    return None


async def map_tcp(port, lifetime=LIFETIME):
    """Async wrapper with a hard overall timeout: a mapping or a clean None, never a hang."""
    try: return await asyncio.wait_for(asyncio.to_thread(map_tcp_sync, port, lifetime), 15)
    except Exception: return None


async def renew(m, port, lifetime=LIFETIME):
    """Re-assert an existing mapping (lease refresh). True when the router still answers."""
    if not m: return False
    def job():
        if m["how"] == "pmp": return _pmp_map(m["gw"], port, lifetime) is not None
        if m["how"] == "upnp": return _upnp_map(m["loc"], port, lifetime) is not None
        return False
    try: return await asyncio.wait_for(asyncio.to_thread(job), 15)
    except Exception: return False


def _upnp_del(url, stype, ext):
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            f'<u:DeletePortMapping xmlns:u="{stype}"><u:NewRemoteHost></u:NewRemoteHost>'
            f"<u:NewExternalPort>{ext}</u:NewExternalPort><u:NewProtocol>TCP</u:NewProtocol>"
            "</u:DeletePortMapping></s:Body></s:Envelope>")
    try:
        req = urllib.request.Request(url, data=body.encode(),
                                     headers={"Content-Type": 'text/xml; charset="utf-8"',
                                              "SOAPACTION": f'"{stype}#DeletePortMapping"'})
        urllib.request.urlopen(req, timeout=_TIMEOUT).read(); return True
    except Exception: return False


async def unmap(m, port):
    """Close a mapping we opened (user switched 'open my router port' off). Best effort, never raises."""
    if not m: return False
    def job():
        if m["how"] == "pmp": _pmp_map(m["gw"], port, 0); return True      # lifetime 0 = delete
        if m["how"] == "upnp":
            try: xml = urllib.request.urlopen(m["loc"], timeout=_TIMEOUT).read().decode("utf-8", "replace")
            except Exception: return False
            base = m["loc"].rsplit("/", 1)[0] + "/"
            for stype, curl in _services(xml):
                if "WANIPConnection" in stype or "WANPPPConnection" in stype:
                    if _upnp_del(urllib.parse.urljoin(base, curl.strip()), stype, m["port"]): return True
        return False
    try: return await asyncio.wait_for(asyncio.to_thread(job), 15)
    except Exception: return False
