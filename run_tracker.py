"""S.H.A.D.E tracker - run this ONCE on your VPS.   python run_tracker.py --public-host YOUR.VPS.IP
It hands out the IP:port of reachable users (relay list) and, by default, keeps sealed mail / encrypted file chunks in
RAM for users behind NAT (--directory-only turns that off). It never sees plaintext, user ids or contact lists.
Run several of these on different servers: clients can use up to 100 trackers together.
On first start it creates tracker.key; put the printed code into  default_tracker.txt  of the client you ship.
Add  -panel  to also open a local control panel in your browser (127.0.0.1 only): flip relay-list / mail / chunks /
channels / NAT-relay switches live, tune the limits and wipe the RAM - nothing is saved, a restart uses the flags."""
import argparse, asyncio, os, webbrowser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from shade.server import Server

ap = argparse.ArgumentParser(); ap.add_argument("--host", default="0.0.0.0"); ap.add_argument("--port", type=int, default=7777,
    help="v28: run on 443 with --tls so a censor sees ordinary HTTPS instead of a nonstandard port")
ap.add_argument("--key", default="tracker.key"); ap.add_argument("--public-host", default="YOUR.HOST")
ap.add_argument("--store", action="store_true", help="legacy-compatible no-op: storage is enabled by default")
ap.add_argument("--directory-only", action="store_true",
                help="pure directory: no storage AND no relay brokering - the tracker is never a relay. "
                     "Clients behind NAT still serve on their own: via their router's port mapping "
                     "(NAT-PMP/UPnP) or the tracker's punch introducer (a few bytes, never data)")
ap.add_argument("--peer-ttl", type=int, default=900, help="forget a relay that has not re-announced for N seconds")
ap.add_argument("--peers-per-ip", type=int, default=0, help="bridge mode: each asker (IPv4 /24 block) sees only N relays per day instead of the whole list (0 = all). Makes the relay list hard to enumerate")
ap.add_argument("--invite-only", metavar="CODE", default=None,
                help="v27: invite-only bridges. A `peers` request must carry `inv` == CODE or the tracker returns NO bridges "
                     "(just the relay list). A censor without the code cannot enumerate bridges even with many IP blocks. "
                     "Distribute the code out-of-band (Signal, paper, etc.) to friends.")
ap.add_argument("--invite-only-strict", action="store_true",
                help="v27: stricter mode. Without the invite code the tracker returns NOTHING - no peers, no bridges. "
                     "The network is fully closed to outsiders. Implies --invite-only (you must still pass a CODE).")
ap.add_argument("--invite-relays", action="store_true",
                help="v28: with --invite-only, gate the RELAY LIST by the code as well (not just the bridges). A censor "
                     "without the code sees neither entrances nor relays. Without this flag the relay list stays public.")
ap.add_argument("--pow", type=int, default=0, metavar="BITS",
                help="v28: anti-Sybil proof-of-work: a client must solve a sha256 challenge with BITS leading zero bits "
                     "before it is LISTED as a relay/bridge (recommended: 20 - a fraction of a second for users, real "
                     "CPU for a censor spinning up fake relays). 0 = off.")
ap.add_argument("--tls-cert", metavar="PEM", default=None,
                help="v28: HTTPS camouflage - serve REAL TLS with this certificate chain (a real domain's Let's Encrypt "
                     "cert works: the censor sees ordinary HTTPS). Combine with --port 443.")
ap.add_argument("--tls-key", metavar="PEM", default=None, help="v28: the private key of --tls-cert.")
ap.add_argument("--tls", action="store_true",
                help="v28: HTTPS camouflage with a fresh self-signed certificate generated in RAM (no domain needed - the "
                     "censor sees TLS, clients pin the Noise key). --tls-cert/--tls-key override this.")
ap.add_argument("-panel", "--panel", dest="panel", action="store_true", default=True,
                help="open the password-protected local admin dashboard (enabled by default)")
ap.add_argument("--no-panel", dest="panel", action="store_false",
                help="disable the web admin dashboard")
ap.add_argument("--panel-port", type=int, default=7788, help="first port to try for the admin dashboard (default 7788)")
ap.add_argument("--admin-pass", default=os.environ.get("SHADE_ADMIN_PASS"),
                help="admin password for the tracker web dashboard (otherwise set on first web visit)")
a = ap.parse_args()

if a.invite_only_strict and not a.invite_only:
    ap.error("--invite-only-strict requires --invite-only CODE")
if a.invite_relays and not a.invite_only:
    ap.error("--invite-relays requires --invite-only CODE")

if a.tls_cert or a.tls_key: a.tls = True
if a.tls:
    from shade import wire
    wire.TLS = True
    if a.tls_cert: wire.TLS_CERT, wire.TLS_KEY = a.tls_cert, a.tls_key

if os.path.exists(a.key):
    with open(a.key, "rb") as f: static = X25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().decode().strip()))
else:
    static = X25519PrivateKey.generate()
    fd = os.open(a.key, os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(static.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex().encode())

async def main():
    store_enabled = not a.directory_only
    s = Server(a.host, a.port, static=static, directory_only=not store_enabled, store_chunks=store_enabled,
               peer_ttl=a.peer_ttl, peers_per_ip=a.peers_per_ip,
               invite_code=a.invite_only, invite_strict=a.invite_only_strict, invite_relays=a.invite_relays,
               pow_bits=a.pow, tls_cert=a.tls_cert, tls_key=a.tls_key); await s.start()
    mode = 'relay list + mail' if store_enabled else 'relay list only - never a relay: NAT clients serve via port-map / punch'
    tls_note = " + TLS (HTTPS camouflage)" if a.tls else ""
    print(f"tracker listening on {a.host}:{s.port}{tls_note}  ({mode})")
    if a.tls and not a.tls_cert:
        print("TLS: presenting a fresh self-signed certificate (in RAM). For real-world camouflage run a real")
        print("     domain with --tls-cert/--tls-key on port 443 - clients pin the Noise key, never the cert.")
    if a.pow: print(f"anti-Sybil proof-of-work ON: relays must solve a {a.pow}-bit challenge to be listed")
    if a.invite_only:
        strict_note = " (STRICT: no peers, no bridges without the code)" if a.invite_only_strict else " (bridges hidden without the code)"
        if a.invite_relays: strict_note += " (relay list gated by the code too)"
        print(f"invite-only: code = {a.invite_only}{strict_note}")
        print(f"  give the code to friends out-of-band (Signal, paper, ...). They paste it in Settings -> Invite code.")
    print(f"tracker code (put it in default_tracker.txt):\n  {a.public_host}:{s.port}#{s.spub}")
    panel = None
    if a.panel:
        from shade.panel import Panel
        panel = Panel(s, port=a.panel_port, public_host=a.public_host, admin_pass=a.admin_pass)
        try: await panel.start()
        except OSError as e: print(f"control panel could not start ({e}); the tracker keeps running.")
        else:
            print(f"control panel - only this computer can open it:\n  {panel.url}\n"
                  f"on a headless VPS:  ssh -L {panel.port}:127.0.0.1:{panel.port} user@your-vps   then open the link at home")
            webbrowser.open(panel.url)
    try: await asyncio.Event().wait()
    finally:
        if panel: await panel.stop()
asyncio.run(main())
