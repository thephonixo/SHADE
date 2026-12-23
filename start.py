"""S.H.A.D.E core launcher (backend for Native Rust client / optional web UI).

    Preferred desktop client:  cd rust-client && cargo run
    (or build: cargo build --release)

    python start.py                    starts core + opens browser UI (legacy)
    python start.py --no-browser       core only (used by Rust client)
    python start.py --tracker CODE     tracker HOST:PORT#KEY (repeatable)
    python start.py --with-tracker     TEST ONLY: also run a local tracker

Tracker process (separate):  python run_tracker.py

Relaying is always on (v33). Data lives in shade_data/."""
import argparse, asyncio, ipaddress, json, os, socket, subprocess, sys, webbrowser

# When frozen into the Windows EXE (PyInstaller), data must live next to the real exe,
# while read-only bundled files (ui.html, default_*.txt) live inside the unpacked bundle.
FROZEN = getattr(sys, "frozen", False)
BUNDLE = getattr(sys, "_MEIPASS", None)          # None when running from source
HERE = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
os.chdir(HERE); sys.path.insert(0, HERE)


def ensure_deps():
    if FROZEN: return                             # the EXE already ships cryptography (and has no pip)
    try: import cryptography  # noqa
    except ImportError:
        print("Installing the one thing S.H.A.D.E needs (cryptography)... one moment.")
        try: subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "cryptography>=44"])
        except Exception: sys.exit("Could not install it automatically. Run:  pip install cryptography")


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect(("10.255.255.255", 1)); return s.getsockname()[0]      # no packet is sent
    except OSError: return "127.0.0.1"
    finally: s.close()


def is_private(host):
    try: ip = ipaddress.ip_address(host)
    except ValueError: return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def read_json(path):
    try:
        with open(path) as f: return json.load(f)
    except (OSError, ValueError): return {}


def _bundled_or_here(name):
    """A copy placed next to the exe (editable by the user) wins over the copy shipped inside it."""
    for base in ([HERE, BUNDLE] if BUNDLE else [HERE]):
        try:
            with open(os.path.join(base, name)) as f: return f.read()
        except OSError: pass
    return ""


def read_default_trackers():
    """default_tracker.txt: any number of codes (one per line, or separated by spaces/commas); '#' lines are comments."""
    return _bundled_or_here("default_tracker.txt")


def read_default_bridges():
    """default_bridges.txt: bridge lines (host:port#key), one per line; '#' lines are comments.
    They are only used when the user leaves "Built-in bridges" on, and they are never copied into his own data."""
    out = []
    for ln in (_bundled_or_here("default_bridges.txt") or "").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"): out.append(ln)
    return out[:50]


def tracker_key(path):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    if os.path.exists(path):
        with open(path, "rb") as f: return X25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().decode().strip()))
    k = X25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex().encode())
    return k


async def main(a):
    from shade.server import Server
    from shade.node import parse_trackers
    from shade.web import App, DEFAULTS, load_settings

    if a.data == "shade_data" and not os.path.exists(a.data) and os.path.exists("nexus_data"):
        a.data = "nexus_data"                                       # keep data from an older build working
    os.makedirs(a.data, exist_ok=True)
    eff = {**DEFAULTS, **load_settings(a.data)}                  # defaults, then what the user chose in the page earlier ...
    if a.no_relay: print("note: --no-relay is ignored - helping others is always on (it is how the network exists).")
    if a.no_lsd: eff["lsd"] = False
    if a.no_upnp: eff["upnp"] = False
    if a.no_bridge: eff["bridge"] = False
    if a.no_default_bridges: eff["default_bridges"] = False
    if a.unlisted: eff["unlisted"] = True
    # v26: command-line privacy switches that win over the saved settings for THIS run.
    if a.tor:
        eff["use_tor"] = True; eff["tor_addr"] = a.tor
    if a.cover_traffic: eff["cover_traffic"] = True
    if a.cover_kbps is not None: eff["cover_kbps"] = max(1, min(64, a.cover_kbps))
    if a.obfs: eff["obfs"] = True
    # v27: --two-hop and --invite-code CLI flags (also toggleable from the page).
    if a.two_hop: eff["two_hop"] = True
    if a.invite_code: eff["invite_code"] = a.invite_code
    # v28: TLS camouflage, the journalist preset, and sneakernet one-shots.
    if a.tls: eff["tls"] = True
    if a.tls_sni: eff["tls_sni"] = a.tls_sni
    # v29: the ghost + mesh switches (also toggleable from the page).
    if a.ghost: eff["ghost"] = True
    if a.mesh: eff["mesh"] = True
    # v33 relay mandate: ghost and hive are NOT optional any more. If every user may turn ghost
    # into "ghost without relaying", the network runs out of mailboxes and dies; if every user
    # may turn ghost off, IPs sit next to chat identities again. Both are pinned ON below, so
    # the two opt-out flags are accepted (old scripts keep working) but ignored.
    if a.no_hive:
        print("note: --no-hive is ignored - relaying is mandatory (v33): everyone carries sealed mail "
              "under a throw-away relay key that is unrelated to any chat identity.")
    if a.no_ghost:
        print("note: --no-ghost is ignored - ghost is mandatory (v33): no server may ever join your IP "
              "to your chat identity. Use Settings -> Tor if you need to hide even that you run SHADE.")
    if a.no_serve:
        print("note: --no-serve is ignored - a listening socket is how you relay for others (v33). "
              "Behind Tor/SOCKS the socket is skipped automatically (a tunnel cannot accept calls).")
    if a.no_mesh: eff["mesh"] = False
    if a.no_cover_traffic: eff["cover_traffic"] = False
    if a.no_two_hop and not eff.get("ghost"): eff["two_hop"] = False
    # v31: channel-send jitter (random 0..N s delay before a channel post is published). Default
    # ON at 45 s in the page; a relay/bridge box or an impatient test run can shorten it.
    if a.chan_jitter is not None: eff["chan_jitter"] = max(0, min(3600, a.chan_jitter))
    if a.journalist:
        # the censored-country preset in one flag: nothing on disk, cover traffic against timing
        # analysis, two-hop so no single relay holds both your IP and your request - and since
        # v29 it also goes GHOST (no announce, no direct tracker dial with identity-coupled
        # payloads, no IP on cards or envelopes) and MESH (the swarm keeps re-seeding its own
        # relay lists, tracker codes and mail while the national internet is dark).
        eff["journalist"] = True; eff["ram_only"] = True; eff["cover_traffic"] = True; eff["two_hop"] = True
        eff["ghost"] = True; eff["mesh"] = True; eff["chan_jitter"] = max(int(eff.get("chan_jitter") or 0), 60)
    # v33: the mandate itself - after every flag and preset has had its say, these two are ON.
    # ghost: an IP never joins a chat identity. hive: everyone relays (under the throw-away key).
    eff["ghost"] = True
    eff["hive"] = True
    dbridges = read_default_bridges()
    # v30: say plainly, once, what this run protects and what it does not.
    def _on(k): return "ON " if eff.get(k) else "OFF"
    print("[privacy] hive %s | ghost %s | two-hop %s | cover traffic %s | mesh %s | RAM-only %s | TLS %s | Tor/SOCKS %s" % (
        "ON ", "ON ", "ON " if (eff.get("two_hop") or eff.get("ghost")) else "OFF", _on("cover_traffic"),
        _on("mesh"), "ON " if (eff.get("ram_only") or a.ram_only) else "OFF", _on("tls"), _on("use_tor")))
    print("[privacy] v33: ghost and hive are mandatory - every user relays under a throw-away key, and no IP")
    print("[privacy]        ever joins a chat identity. Your IP is visible as 'a SHADE relay', never as 'you'.")
    if not dbridges and not a.bridge:
        print("[privacy] note: no bridge is configured (default_bridges.txt is empty). The very first start asks a\n"
              "          tracker for relays directly (an identity-free ask: it says 'this IP runs SHADE', nothing more).")
    if not eff.get("use_tor"):
        print("[privacy] note: that first tracker ask (and every relay you dial) still sees your IP - it can say \"this IP runs\n"
              "          SHADE\" but never which chat identity. For even that to vanish, route through Tor/a VPN (Settings -> Tor).")
    cfg = read_json(os.path.join(a.data, "config.json"))
    local = None
    panel = None
    # v28: TLS camouflage must be decided BEFORE any listener is created (the TLS context is
    # built at listener start, unlike obfs which is negotiated per connection). This makes the
    # built-in test tracker speak TLS automatically when the chat is started with --tls.
    if eff.get("tls"):
        from shade import wire as _wire
        _wire.TLS = True
        _wire.TLS_SNI = str(eff.get("tls_sni") or "")
    if a.panel and not a.with_tracker:
        print("note: -panel shows a control panel for the local test tracker - combine it with --with-tracker.")
    if a.with_tracker:
        host = lan_ip()
        local = Server("0.0.0.0", a.tracker_port, static=tracker_key(os.path.join(a.data, "tracker.key")),
                       directory_only=True, store_chunks=False, peer_ttl=900, chan_store=True)
        try: await local.start()
        except OSError: sys.exit(f"Port {a.tracker_port} is busy. Another test tracker is probably running: use --tracker CODE.")
        mine = f"{host}:{local.port}#{local.spub}"
        print(f"[test tracker] other computers on your network can use:  python start.py --tracker {mine}")
        if a.panel:
            from shade.panel import Panel
            panel = Panel(local, port=a.panel_port, public_host=host)
            try: await panel.start()
            except OSError as e: print(f"[panel] could not start ({e}); the test tracker keeps running.")
            else:
                print(f"[panel] control panel for the test tracker (only this computer):\n  {panel.url}")
                if not a.no_browser: webbrowser.open(panel.url)
    texts = ["\n".join(a.tracker or []), read_default_trackers(), cfg.get("tracker") or ""]     # command line, shipped file, legacy config
    trackers, bad = parse_trackers("\n".join(([mine] if a.with_tracker else []) + texts))
    if bad: sys.exit("This tracker code doesn't look right: %s\nIt should look like  1.2.3.4:7777#<64 hex characters>" % bad[0])
    trackers = trackers[:100]

    if a.terminal:
        from shade.cli import open_node, chat
        # v26: in terminal mode the privacy switches are honoured directly by open_node, the same
        # way the web App honours them in _unlock(). rotate_static defaults to True whenever a
        # proxy / RAM-only mode is active (the user clearly wants to leave no trace).
        proxy = None
        if eff.get("use_tor"):
            try:
                h, p = str(eff.get("tor_addr") or "").rsplit(":", 1); proxy = (h, int(p))
            except (ValueError, AttributeError):
                sys.exit("Tor address looks wrong - it should be like  127.0.0.1:9050")
        n = open_node(os.path.join(a.data, "me.nxs"), trackers, serve=True, host="0.0.0.0", port=a.listen,
                      relay=True, proxy=proxy, allow_private=bool(trackers) and all(is_private(t[0]) for t in trackers),
                      advertise_host=a.advertise, unlisted=eff["unlisted"], lsd=eff["lsd"], upnp=eff["upnp"], bridge=eff["bridge"],
                      ram_only=a.ram_only or eff.get("ram_only"), obfs=bool(eff.get("obfs")),
                      cover_traffic=bool(eff.get("cover_traffic")), cover_kbps=int(eff.get("cover_kbps") or 4),
                      two_hop=bool(eff.get("two_hop")), ghost=bool(eff.get("ghost")), mesh=bool(eff.get("mesh")), hive=bool(eff.get("hive")),
                      invite_code=str(eff.get("invite_code") or ""),
                      tls=bool(eff.get("tls")), tls_sni=str(eff.get("tls_sni") or ""),
                      rotate_static=True)
        n.set_default_seeds(dbridges, eff["default_bridges"])
        for b in a.bridge:
            try: n.add_seed(b)
            except ValueError as e: print("ignored bridge:", e)
        if a.sneakernet_import:                                             # v28: mail rides in from a USB stick
            try: r = n.sneakernet_import(a.sneakernet_import)
            except Exception as e: print("sneakernet import failed:", e)
            else: print(f"[sneakernet] imported {r['outbox']} undelivered message(s), {r['mail']} relay blob(s)")
        if a.sneakernet_export:                                             # v28: mail rides out on a USB stick
            try: r = n.sneakernet_export(a.sneakernet_export)
            except Exception as e: print("sneakernet export failed:", e)
            else: print(f"[sneakernet] wrote {r['path']} ({r['outbox']} undelivered, {r['blobs']} relay blobs)")
        try: await chat(n)
        finally:
            if panel: await panel.stop()
            if local: await local.stop()
        return

    ui_html = os.path.join(BUNDLE, "shade", "ui.html") if BUNDLE else os.path.join(HERE, "shade", "ui.html")
    app = App(a.data, ui_html, trackers=trackers, port=a.ui_port,
              listen=a.listen, advertise=a.advertise, bridges=a.bridge, settings=eff, default_bridges=dbridges,
              ram_only=a.ram_only,
              allow_private=bool(trackers) and all(is_private(t[0]) for t in trackers))      # LAN testing only if ALL are private
    await app.start()
    print(f"\nS.H.A.D.E is running. Your browser should open now.\nIf not, open this address:\n\n  {app.url}\n\n"
          "Keep this window open while you chat. Close it (or press Ctrl+C) to quit.")
    if not a.no_browser: webbrowser.open(app.url)
    try: await app.quit.wait()
    finally:
        await app.stop()
        if panel: await panel.stop()
        if local: await local.stop()
    print("Bye.")


if __name__ == "__main__":
    ensure_deps()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tracker", action="append", help="tracker code HOST:PORT#KEY (repeat for several, up to 100)")
    ap.add_argument("--with-tracker", action="store_true", help="TEST ONLY: also run a tracker on this computer")
    ap.add_argument("--tracker-port", type=int, default=7777)
    ap.add_argument("-panel", "--panel", dest="panel", action="store_true",
                    help="with --with-tracker: open a local control panel (127.0.0.1 only) for the test tracker")
    ap.add_argument("--panel-port", type=int, default=7788, help="first port to try for the control panel (default 7788)")
    ap.add_argument("--terminal", action="store_true", help="text-mode chat instead of the browser page")
    ap.add_argument("--data", default="shade_data", help="folder for all your data (default shade_data; the old nexus_data is used if it exists)")
    ap.add_argument("--ui-port", type=int, default=8765, help="port of the local web page (default 8765)")
    ap.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    ap.add_argument("--bridge", action="append", default=[], metavar="HOST:PORT#KEY",
                    help="a bridge relay a friend gave you (works even when every tracker is blocked); repeat for several")
    ap.add_argument("--unlisted", action="store_true", help="be a bridge: relay for others but never appear on a tracker's list")
    ap.add_argument("--no-lsd", action="store_true", help="do not announce/look for other S.H.A.D.E relays on the local network")
    ap.add_argument("--no-relay", action="store_true", help="ignored: relaying is always on")
    ap.add_argument("--no-bridge", action="store_true", help="don't volunteer as a bridge (default: if others can reach you, the tracker may hand your address out as an entrance)")
    ap.add_argument("--no-upnp", action="store_true", help="don't ask the router to open a port automatically (UPnP / NAT-PMP)")
    ap.add_argument("--no-default-bridges", action="store_true", help="ignore the bridges shipped in default_bridges.txt")
    ap.add_argument("--listen", type=int, default=0, help="fixed port for incoming connections (default: random)")
    ap.add_argument("--advertise", help="public host/DNS name others should use to reach you")
    ap.add_argument("--no-serve", action="store_true", help="ignored (v33): a listening socket is how you relay for others. Behind Tor/SOCKS it is skipped automatically.")
    # v26: privacy switches
    ap.add_argument("--tor", metavar="HOST:PORT", help="v26: route all traffic through a SOCKS5 proxy (e.g. Tor's 127.0.0.1:9050). Default OFF - in some countries Tor itself is blocked, so enable it only when you have a working tunnel.")
    ap.add_argument("--ram-only", action="store_true", help="v26: nothing is written to disk - state, settings and relay mail all stay in RAM and vanish on exit (for emergencies)")
    ap.add_argument("--cover-traffic", action="store_true", help="v26: emit a low-rate stream of dummy mail so the timing of real sends is lost in the noise (defeats timing analysis)")
    ap.add_argument("--cover-kbps", type=int, default=None, help="v26: rate of cover traffic in kbps (1..64; default 4)")
    ap.add_argument("--obfs", action="store_true", help="v26: wrap the wire in a simple obfuscation layer so DPI cannot fingerprint the Noise handshake. Both ends must use it.")
    # v27: two-hop routing + invite code (also toggleable from the page)
    ap.add_argument("--two-hop", action="store_true", help="v27: route every proxied request through TWO random relays instead of one. No single party holds both your IP and your request. Costs an extra hop of latency.")
    ap.add_argument("--invite-code", metavar="CODE", default=None, help="v27: an invite code an invite-only tracker demands before handing out bridges. Paste the code a friend gave you here.")
    # v28: HTTPS camouflage + the journalist preset + sneakernet
    ap.add_argument("--tls", action="store_true", help="v28: wrap every connection in a real TLS session (the wire looks like ordinary HTTPS). The tracker/relay you talk to must run TLS too - give its operator a cert with --tls-cert/--tls-key.")
    ap.add_argument("--tls-sni", metavar="DOMAIN", default=None, help="v28: the SNI the TLS client presents (a real-looking domain name). Optional: the host from the address is used when it is a domain.")
    ap.add_argument("--journalist", action="store_true", help="v28: the censored-country preset in one flag: RAM-only + cover traffic + two-hop routing together.")
    # v29: ghost (IP never joins the chat identity) + mesh (the swarm syncs its maps like meshtastic)
    ap.add_argument("--ghost", action="store_true", help="v29: never let any server join your IP to your chat identity. No announce (the tracker never learns your IP + transport key), every mailbox / channel / chunk / tracker-peers request rides at least one random relay (two when available), no IP on cards, envelopes or disk. One honest exception: while NO relay is known yet, the identity-free bootstrap peers request goes direct.")
    ap.add_argument("--mesh", action="store_true", help="v29: meshtastic-style swarm sync. Relays exchange relay lists AND tracker codes AND sealed mail with several peers per round, always (not only when the tracker is gone) - a blackout re-seeds the whole network from any one live relay.")
    # v30: opt-OUT switches (the privacy switches above are default-on now)
    ap.add_argument("--no-ghost", action="store_true", help="ignored (v33): ghost is mandatory - no server may ever join your IP to your chat identity. Hide even 'this IP runs SHADE' with Settings -> Tor.")
    ap.add_argument("--no-hive", action="store_true", help="ignored (v33): relaying is mandatory - everyone carries sealed mail under a throw-away relay key that is unrelated to any chat identity. If running a relay is dangerous for you, route the app through Tor/a VPN (then you carry no one's traffic).")
    ap.add_argument("--no-mesh", action="store_true", help="v30: turn mesh OFF for this run")
    ap.add_argument("--no-cover-traffic", action="store_true", help="v30: turn cover traffic OFF (saves ~40 MB/day at the default 4 kbps)")
    ap.add_argument("--no-two-hop", action="store_true", help="v30: turn two-hop OFF (ignored while ghost is on: ghost forces two-hop)")
    # v31: verifiable channel history + signed key rotation + send jitter
    ap.add_argument("--chan-jitter", type=int, default=None, metavar="SECONDS", help="v31: publish a channel post only after a random 0..N second delay (default 45, 0 = off): the moment you write no longer matches the moment a post lands on the trackers.")
    ap.add_argument("--sneakernet-export", metavar="PATH", default=None, help="v28 (terminal mode): write a mail bundle for a USB stick (sealed envelopes + relay mail), then keep chatting.")
    ap.add_argument("--sneakernet-import", metavar="PATH", default=None, help="v28 (terminal mode): ingest a bundle from a USB stick; its mail circulates from this node on.")
    try: asyncio.run(main(ap.parse_args()))
    except (KeyboardInterrupt, EOFError): print("\nBye.")
