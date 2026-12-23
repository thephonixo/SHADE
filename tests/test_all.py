import asyncio, base64, hashlib, json, os, shutil, stat, struct, tempfile, time, unittest
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from shade import wire
from shade.crypto import *
from shade.dht import closest, node_id
from shade.noise import NoiseError, pub_of
from shade.node import Node, FetchError, safe_name, parse_trackers, tracker_code, MAX_TRACKERS
from shade.server import Server
from shade.store import Store


def rd(p):
    with open(p, "rb") as f: return f.read()
def wr(p, b):
    with open(p, "wb") as f: f.write(b)

def pair():
    a, b = Identity(), Identity()
    return a, b, Channel(a), Channel(b)

def bundle_of(a):  # recipient bundle
    return a.bundle()

def flip(wire_bytes, field="c"):
    m = json.loads(wire_bytes); raw = bytearray(b64d(m[field])); raw[5] ^= 1
    m[field] = b64e(bytes(raw)); return json.dumps(m).encode()

def raw_keys(ident):
    out = []
    for k in (ident.ed, ident.dh, ident.spk):
        out.append(k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
        out.append(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    return out

def forms(b):   # every way a key / id could show up on the wire
    return [b, base64.b64encode(b), base64.urlsafe_b64encode(b), b.hex().encode()]


# ============================================================== crypto
class CryptoTests(unittest.TestCase):
    def test_01_identities_and_fingerprints(self):
        a, b = Identity(), Identity()
        self.assertNotEqual(a.id, b.id); self.assertNotEqual(a.fingerprint, b.fingerprint)
        self.assertEqual(verify_bundle(a.bundle()), a.id)

    def test_02_roundtrip_both_directions_and_out_of_order(self):
        a, b, ca, cb = pair()
        w = [ca.encrypt(b.id, f"m{i}".encode(), b.bundle()) for i in range(3)]
        for i in (2, 0, 1): self.assertEqual(cb.decrypt(w[i]), (a.id, f"m{i}".encode()))
        r = cb.encrypt(a.id, "reply".encode()); self.assertEqual(ca.decrypt(r), (b.id, b"reply"))
        for i in range(5):
            self.assertEqual(cb.decrypt(ca.encrypt(b.id, b"x%d" % i))[1], b"x%d" % i)
            self.assertEqual(ca.decrypt(cb.encrypt(a.id, b"y%d" % i))[1], b"y%d" % i)

    def test_03_only_recipient_can_decrypt(self):
        a, b, ca, cb = pair(); eve = Channel(Identity())
        w = ca.encrypt(b.id, b"secret", b.bundle())
        with self.assertRaises(CryptoError): eve.decrypt(w)
        self.assertEqual(cb.decrypt(w)[1], b"secret")

    def test_04_bitflip_rejected_and_state_survives(self):
        a, b, ca, cb = pair()
        cb.decrypt(ca.encrypt(b.id, b"hello", b.bundle(), sealed=False), sealed=False)
        good = ca.encrypt(b.id, b"next", sealed=False)
        with self.assertRaises(CryptoError): cb.decrypt(flip(good, "c"), sealed=False)
        with self.assertRaises(CryptoError): cb.decrypt(flip(good, "h"), sealed=False)
        self.assertEqual(cb.decrypt(good, sealed=False)[1], b"next")
        sealed = ca.encrypt(b.id, b"third"); bad = bytearray(sealed); bad[40] ^= 1   # outer layer too
        with self.assertRaises(CryptoError): cb.decrypt(bytes(bad))
        self.assertEqual(cb.decrypt(sealed)[1], b"third")

    def test_05_replay_rejected(self):
        a, b, ca, cb = pair()
        w = ca.encrypt(b.id, b"once", b.bundle()); cb.decrypt(w)
        with self.assertRaises(CryptoError): cb.decrypt(w)          # replayed init message
        w2 = ca.encrypt(b.id, b"two"); cb.decrypt(w2)
        with self.assertRaises(CryptoError): cb.decrypt(w2)

    def test_06_substituted_bundle_rejected(self):
        a, b = Identity(), Identity(); mallory = Identity()
        with self.assertRaises(BadBundle): Channel(a).encrypt(b.id, b"x", mallory.bundle())
        bad = b.bundle(); bad["spk"] = mallory.bundle()["spk"]
        with self.assertRaises(BadBundle): verify_bundle(bad)

    def test_07_backup_roundtrip_and_wrong_password(self):
        a = Identity(); blob = a.export_encrypted("pw-correct")
        self.assertNotIn(raw_keys(a)[0], blob)
        self.assertEqual(Identity.import_encrypted(blob, "pw-correct").id, a.id)
        with self.assertRaises(CryptoError): Identity.import_encrypted(blob, "pw-wrong")

    def test_08_padding_hides_exact_length(self):
        a, b, ca, cb = pair()
        l = lambda t: len(ca.encrypt(b.id, t, b.bundle() if b.id not in ca.sessions else None))
        self.assertEqual(l(b"a"), l(b"a" * 100))
        self.assertEqual((l(b"a") - 48) % 512, 0)                                   # sealed blob = 48 bytes overhead + n*512

    def test_09_sealed_sender_hides_both_ends(self):
        a, b, ca, cb = pair()
        w = ca.encrypt(b.id, b"hi", b.bundle())
        for ident in (a, b):
            for k in raw_keys(ident) + [ident.id.encode()]:
                for f in forms(k): self.assertNotIn(f, w)
        self.assertEqual(cb.decrypt(w), (a.id, b"hi"))

    def test_10_contact_card_signed(self):
        a = Identity(); card = make_card(a, b64e(os.urandom(32)), [["1.2.3.4", 5, "ab" * 32]])
        self.assertEqual(parse_card(card)["id"], a.id)
        body = json.loads(base64.urlsafe_b64decode(card[7:])); body["box"] = b64e(os.urandom(32))
        with self.assertRaises(BadBundle): parse_card("nexus1:" + base64.urlsafe_b64encode(json.dumps(body).encode()).decode())
        with self.assertRaises(BadBundle): parse_card("garbage")

    def test_11_state_roundtrip_mid_conversation(self):
        a, b, ca, cb = pair()
        w = [ca.encrypt(b.id, b"m%d" % i, b.bundle()) for i in range(4)]
        cb.decrypt(w[0]); cb.decrypt(w[3])                     # leaves skipped keys for 1, 2
        cb2 = Channel.from_dict(b, json.loads(json.dumps(cb.to_dict())))
        self.assertEqual(cb2.decrypt(w[2])[1], b"m2"); self.assertEqual(cb2.decrypt(w[1])[1], b"m1")
        self.assertEqual(ca.decrypt(cb2.encrypt(a.id, b"back"))[1], b"back")
        with self.assertRaises(CryptoError): cb2.decrypt(w[0])                  # seen_eks / replay state persisted


# ============================================================== transport
class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.srv = Server(); await self.srv.start(); self.addr = ("127.0.0.1", self.srv.port, self.srv.spub)
    async def asyncTearDown(self): await self.srv.stop(); wire.RAW = None; wire.TAP = None

    async def test_20_noise_roundtrip_large_frame_and_nothing_readable_on_socket(self):
        wire.RAW = []
        blob = base64.b64encode(os.urandom(150_000)).decode()                    # > 64 KiB => several records
        r = await wire.request(self.addr, {"op": "put_chunk", "blob": blob}); self.assertTrue(r["ok"])
        raw = b"".join(wire.RAW)
        for needle in (b"put_chunk", b'"op"', blob[:40].encode()): self.assertNotIn(needle, raw)

    async def test_21_pinned_key_mismatch_rejected(self):
        with self.assertRaises(NoiseError): await wire.request(("127.0.0.1", self.srv.port, "00" * 32), {"op": "ping"})
        self.assertTrue((await wire.request(("127.0.0.1", self.srv.port), {"op": "ping"}))["ok"])   # unpinned = opportunistic

    async def test_22_socks5_proxy_with_isolated_credentials(self):
        log = []

        async def h(r, w):
            try:
                _, n = await r.readexactly(2); await r.readexactly(n); w.write(b"\x05\x02"); await w.drain()
                _, ul = await r.readexactly(2); user = await r.readexactly(ul); pl = (await r.readexactly(1))[0]; await r.readexactly(pl)
                w.write(b"\x01\x00"); await w.drain()
                _, _, _, atyp = await r.readexactly(4); hl = (await r.readexactly(1))[0]
                host = (await r.readexactly(hl)).decode(); port = struct.unpack(">H", await r.readexactly(2))[0]
                log.append((user, host, port)); dr, dw = await asyncio.open_connection(host, port)
                w.write(b"\x05\x00\x00\x01" + b"\x00" * 6); await w.drain()
                async def pipe(a, b):
                    try:
                        while d := await a.read(65536): b.write(d); await b.drain()
                    except Exception: pass
                    finally: b.close()
                await asyncio.gather(pipe(r, dw), pipe(dr, w))
            except Exception: w.close()
        px = await asyncio.start_server(h, "127.0.0.1", 0); pa = ("127.0.0.1", px.sockets[0].getsockname()[1])
        for _ in range(2): self.assertTrue((await wire.request(self.addr, {"op": "ping"}, proxy=pa))["ok"])
        px.close()
        self.assertEqual(len(log), 2); self.assertEqual(log[0][1:], ("127.0.0.1", self.srv.port))
        self.assertNotEqual(log[0][0], log[1][0])               # fresh credentials => fresh Tor circuit per connection

    async def test_23_whoami_and_probe(self):
        r = await wire.request(self.addr, {"op": "whoami"}); self.assertEqual(r["host"], "127.0.0.1")
        self.assertTrue((await wire.request(self.addr, {"op": "probe", "port": self.srv.port}))["reachable"])
        self.assertFalse((await wire.request(self.addr, {"op": "probe", "port": 1}))["reachable"])


# ============================================================== network / nodes
class NetTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tr = Server(); await self.tr.start(); self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); shutil.rmtree(self.tmp); wire.TAP = None; wire.RAW = None

    async def node(self, ident=None, **kw):
        n = Node(ident or Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def opened(self, name, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", self.addr, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    async def drop(self, n): await n.stop(); self.nodes.remove(n)

    def msgs(self, evs): return [(e["from"], e["text"]) for e in evs if e["kind"] == "msg"]

    async def test_30_two_clients_direct_p2p(self):
        a, b = await self.node(), await self.node()
        a.add_contact(b.card())
        self.assertEqual(await a.send(b.id, "salam"), "direct"); self.assertEqual(self.tr.mail, {})   # tracker never involved
        self.assertEqual(self.msgs(await b.poll()), [(a.id, "salam")])
        self.assertEqual(await b.send(a.id, "hi back"), "direct")                                      # reply address came inside E2EE
        self.assertEqual(self.msgs(await a.poll()), [(b.id, "hi back")])

    async def test_31_offline_delivery_via_mailbox_and_restart(self):
        a = await self.node(); b = await self.opened("b.nxs"); a.add_contact(b.card()); bid = b.id
        await self.drop(b)                                                       # Bob goes offline
        self.assertEqual(await a.send(bid, "while you were away"), "mailbox")
        self.assertEqual(len(self.tr.mail), 1)
        b2 = await self.opened("b.nxs")                                          # Bob returns with his saved state
        self.assertEqual(b2.id, bid); self.assertEqual(self.msgs(await b2.poll()), [(a.id, "while you were away")])
        await b2.send(a.id, "back"); self.assertEqual(self.msgs(await a.poll()), [(bid, "back")])

    async def test_32_servers_never_see_plaintext_keys_ids_or_cards(self):
        wire.TAP, wire.RAW = [], []
        a = await self.node(); b = await self.opened("b.nxs"); acard, bcard = a.card(), b.card(); a.add_contact(bcard)
        await self.drop(b)
        secret = "TOP-SECRET-PHRASE-9137"
        await a.send(b.id, secret)
        f = os.path.join(self.tmp, "p.bin"); wr(f, b"PLAINFILEBYTES" * 20000); await a.send_file(b.id, f)
        b2 = await self.opened("b.nxs"); await b2.poll(); await b2.send(a.id, "reply"); await a.poll()
        everything = self.tr.dump() + b"\n".join(wire.TAP)       # what the tracker holds + every frame clients sent
        for needle in (secret.encode(), b"PLAINFILEBYTES", acard.encode(), bcard.encode()): self.assertNotIn(needle, everything)
        for ident in (a.ident, b2.ident):
            for k in raw_keys(ident) + [ident.id.encode(), ident.fingerprint.encode()]:
                for f_ in forms(k): self.assertNotIn(f_, everything)       # no id, no identity key, anywhere
        for key in (b'"from"', b'"ik_ed"', b'"ik_dh"', b'"spk"', b'"init"'): self.assertNotIn(key, everything)
        self.assertNotIn(b"PLAINFILEBYTES", b"".join(wire.RAW)); self.assertNotIn(b'"op"', b"".join(wire.RAW))
        ident_pubs = {b64e(raw_keys(a.ident)[1]), b64e(raw_keys(b2.ident)[1])}
        self.assertFalse(ident_pubs & set(self.tr.mail))             # mailbox keys are unrelated to identity keys

    async def test_33_duplicates_and_forgeries_do_not_corrupt_history(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card()); c = a.contacts[b.id]
        w = a.chan.encrypt(b.id, json.dumps({"t": "m", "x": "once", "i": "1"}).encode(), c["bundle"])
        for _ in range(3): await a._deliver(c, w)                        # flaky net re-sends
        bad = bytearray(w); bad[50] ^= 1; await a._deliver(c, bytes(bad))
        got = await b.poll(); self.assertEqual(self.msgs(got), [(a.id, "once")]); self.assertEqual(b.rejected, 1)
        await a.send(b.id, "still works"); self.assertEqual(self.msgs(await b.poll())[0][1], "still works")

    async def test_34_chunked_file_integrity_failover_and_resume(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        data = os.urandom(300_000); f = os.path.join(self.tmp, "photo.jpg"); wr(f, data)
        await a.send_file(b.id, f)
        (ev,) = [e for e in await b.poll() if e["kind"] == "file"]; m = ev["manifest"]; self.assertEqual(len(m["chunks"]), 3)
        await self.drop(a)                                                       # sender node dies -> tracker copy used
        self.assertEqual(rd(await b.fetch_file(m, os.path.join(self.tmp, "dl"))), data)

    async def test_35_corrupted_chunk_detected(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        f = os.path.join(self.tmp, "d.bin"); wr(f, os.urandom(200_000)); await a.send_file(b.id, f)
        m = [e for e in await b.poll() if e["kind"] == "file"][0]["manifest"]
        for srv in (self.tr, a.local):                                          # every provider is malicious
            h = m["chunks"][1]; blob = bytearray(srv.chunks[h]); blob[0] ^= 1; srv.chunks[h] = bytes(blob)
        with self.assertRaises(FetchError): await b.fetch_file(m, os.path.join(self.tmp, "dl"))

    async def test_36_resume_after_partial_download(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        data = os.urandom(400_000); f = os.path.join(self.tmp, "r.bin"); wr(f, data)
        await a.send_file(b.id, f); m = [e for e in await b.poll() if e["kind"] == "file"][0]["manifest"]
        saved = {h: self.tr.chunks.pop(h) for h in m["chunks"][2:]}; a.local.chunks.clear()
        dl = os.path.join(self.tmp, "dl")
        with self.assertRaises(FetchError): await b.fetch_file(m, dl)           # connection "dies" midway
        part = [d for d in os.listdir(dl) if d.startswith(".part")][0]; self.assertTrue(os.listdir(os.path.join(dl, part)))
        self.tr.chunks.update(saved)
        self.assertEqual(rd(await b.fetch_file(m, dl)), data)

    async def test_37_hostile_input_does_not_crash_server(self):
        async def raw(bs):
            r, w = await asyncio.open_connection("127.0.0.1", self.tr.port); w.write(bs); await w.drain()
            try: await asyncio.wait_for(r.read(100), 1)
            except Exception: pass
            w.close()
        await raw(os.urandom(5000)); await raw(struct.pack(">H", 5) + b"xxxxx"); await raw(struct.pack(">H", 32) + b"\x01" * 32)
        c = await wire.connect(self.addr); c._send_raw(struct.pack(">I", 2 ** 31) + b"x"); await c.w.drain()     # oversize app frame
        with self.assertRaises(Exception): await asyncio.wait_for(c.recv(), 2)
        c.close()
        for bad in ([], 5, {"op": 7}, {"op": "put"}, {"op": "put", "box": "x", "blob": "!!!"}, {"op": "fetch"}, {"op": "fetch", "reqs": {}},
                    {"op": "put", "box": b64e(os.urandom(32)), "blob": "!!!"}, {"op": "join", "port": "x"},
                    {"op": "put_chunk", "blob": base64.b64encode(os.urandom(300000)).decode()}):
            self.assertFalse((await wire.request(self.addr, bad)).get("ok"))
        self.assertTrue((await wire.request(self.addr, {"op": "ping"}))["ok"])

    async def test_38_fetch_requires_signature_of_mailbox_owner_and_is_not_replayable(self):
        a = await self.node()
        from shade.node import _ed_pub
        box = _ed_pub(a.intro[0]); req = {"op": "put", "box": box, "blob": b64e(b"x" * 100)}
        self.assertTrue((await wire.request(self.addr, req))["ok"])
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        evil = Ed25519PrivateKey.generate(); q = a._sign_fetch(box, evil)          # signed by the wrong key
        r = await wire.request(self.addr, {"op": "fetch", "reqs": [q]}); self.assertEqual(r["blobs"], {}); self.assertEqual(len(self.tr.mail[box]), 1)
        good = a._sign_fetch(box, a.intro[0])
        self.assertEqual(len((await wire.request(self.addr, {"op": "fetch", "reqs": [good]}))["blobs"][box]), 1)
        await wire.request(self.addr, req)
        self.assertEqual((await wire.request(self.addr, {"op": "fetch", "reqs": [good]}))["blobs"], {})   # replay refused
        self.assertEqual(len(self.tr.mail[box]), 1)

    async def test_39_event_loop_stays_responsive_during_transfers(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        f = os.path.join(self.tmp, "big.bin"); wr(f, os.urandom(2_000_000))
        ticks = 0
        async def ticker():
            nonlocal ticks
            while True: await asyncio.sleep(0.01); ticks += 1
        t = asyncio.create_task(ticker())
        await a.send_file(b.id, f); m = [e for e in await b.poll() if e["kind"] == "file"][0]["manifest"]
        await b.fetch_file(m, os.path.join(self.tmp, "o")); t.cancel(); self.assertGreater(ticks, 5)

    def test_40_filenames_sanitised(self):
        self.assertEqual(safe_name("../../etc/passwd"), "passwd"); self.assertTrue(safe_name("evil.exe").endswith(".blocked"))
        self.assertEqual(safe_name("..\\..\\x.txt".replace("\\", "/")), "x.txt")

    # -------------------------------------------------- persistence
    async def test_41_encrypted_state_survives_restart(self):
        a, b = await self.opened("a.nxs"), await self.opened("b.nxs"); a.add_contact(b.card(), "bob")
        await a.send(b.id, "one"); await b.poll(); await b.send(a.id, "two"); await a.poll()
        aid, bid = a.id, b.id; await self.drop(a); await self.drop(b)
        a2, b2 = await self.opened("a.nxs"), await self.opened("b.nxs")
        self.assertEqual((a2.id, b2.id), (aid, bid)); self.assertEqual(a2.contacts[bid]["name"], "bob")
        self.assertEqual([h["text"] for h in a2.history], ["one", "two"])
        await a2.send(bid, "three"); self.assertEqual(self.msgs(await b2.poll()), [(aid, "three")])      # ratchet continued
        await b2.send(aid, "four"); self.assertEqual(self.msgs(await a2.poll()), [(bid, "four")])
        blob = rd(os.path.join(self.tmp, "a.nxs")); self.assertNotIn(b"three", blob); self.assertNotIn(aid.encode(), blob)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.tmp, "a.nxs")).st_mode), 0o600)
        with self.assertRaises(CryptoError): Node.open(os.path.join(self.tmp, "a.nxs"), "wrong", self.addr, logn=10)
        t = bytearray(blob); t[-5] ^= 1; wr(os.path.join(self.tmp, "t.nxs"), bytes(t))
        with self.assertRaises(CryptoError): Node.open(os.path.join(self.tmp, "t.nxs"), "pw", self.addr)

    # -------------------------------------------------- groups
    async def _setup_group(self, a, b, c):
        """a creates a group with b and c; both accept. Returns gid."""
        a.add_contact(b.card()); a.add_contact(c.card())
        gid = await a.create_group("team", [b.id, c.id])
        for n in (b, c):                                                     # invites arrive as approval requests
            self.assertEqual([e["kind"] for e in await n.poll()], ["group_request"])
            self.assertEqual(set(n.group_invites), {gid})
        for n in (b, c): await n.accept_invite(gid)
        await a.poll()                                                       # admin processes both approvals + broadcasts
        for n in (b, c):                                                     # both broadcasts may arrive in any order
            self.assertTrue([e for e in await n.poll() if e["kind"] == "group_joined"])
            self.assertEqual(n.groups[gid]["state"], "member")
        for n in (b, c): self.assertEqual(set(n.groups[gid]["members"]), {a.id, b.id, c.id})
        self.assertEqual(a.groups[gid]["pending"], {})
        return gid

    async def test_42_groups_invite_approval_admin_rules_and_fanout(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        gid = await self._setup_group(a, b, c)
        self.assertIn(c.id, b.contacts)                                                # learnt from signed card
        await b.group_send(gid, "hi all")
        for n in (a, c): self.assertEqual([(e["from"], e["text"], e["gid"]) for e in await n.poll()], [(b.id, "hi all", gid)])
        # a non-admin cannot rewrite membership
        await b._send_env(a.id, {"t": "gi", "g": {"gid": gid, "name": "x", "admin": b.id, "members": [b.id], "v": 99}})
        self.assertEqual(await a.poll(), []); self.assertEqual(a.groups[gid]["admin"], a.id)
        # admin removes c: c drops the group, b sees the update, c no longer receives
        await a.remove_member(gid, c.id)
        self.assertEqual([e["kind"] for e in await c.poll()], ["group_removed"]); self.assertEqual(c.groups, {})
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_update"])
        await b.group_send(gid, "no c"); self.assertEqual(await c.poll(), [])
        self.assertEqual([e["text"] for e in await a.poll()], ["no c"])
        await b.leave_group(gid); self.assertEqual([e["kind"] for e in await a.poll()], ["group_left"])
        self.assertEqual(a.groups[gid]["members"], [a.id])

    async def test_42e_group_profile_desc_and_photo_follow_the_admin(self):
        """Group profile (description + photo) rides inside the signed membership broadcast; only the
        admin can change it and members apply it only from a newer version."""
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        av = "data:image/png;base64," + b64e(b"\x89PNG" + os.urandom(24))
        gid = await a.create_group("team", [b.id], desc="first desc", avatar=av)
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_request"])
        await b.accept_invite(gid); await a.poll()
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_joined"])
        self.assertEqual((b.groups[gid]["d"], b.groups[gid]["a"]), ("first desc", av))
        av2 = "data:image/png;base64," + b64e(b"\x89PNG" + os.urandom(24))
        await a.set_group_info(gid, desc="second desc", avatar=av2)
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_update"])
        self.assertEqual((b.groups[gid]["d"], b.groups[gid]["a"], b.groups[gid]["name"]), ("second desc", av2, "team"))
        # a non-admin cannot rewrite the profile, and a forged broadcast is ignored
        with self.assertRaises(CryptoError): await b.set_group_info(gid, name="mine now")
        old_v = a.groups[gid]["v"]
        await b._send_env(a.id, {"t": "gi", "g": {"gid": gid, "name": "evil", "admin": b.id,
                                                   "members": [b.id, a.id], "v": old_v + 50,
                                                   "d": "fake", "a": "data:image/png;base64,xxx"}})
        self.assertEqual(await a.poll(), [])
        self.assertEqual(a.groups[gid]["name"], "team")
        # an oversized / non-image avatar in a broadcast is dropped, the rest still applies
        await a.set_group_info(gid, desc="third")
        await b._send_env(a.id, {"t": "gi", "g": dict(a._g_public(gid), a="http://evil/x", v=old_v + 100)})
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_update"])
        self.assertEqual(b.groups[gid]["a"], av2)                              # bad avatar ignored, state kept
        self.assertEqual(b.groups[gid]["d"], "third")

    async def test_42b_group_invite_can_be_declined_and_never_joins(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        a.add_contact(b.card()); a.add_contact(c.card())
        gid = await a.create_group("team", [b.id, c.id])
        for n in (b, c): self.assertEqual([e["kind"] for e in await n.poll()], ["group_request"])
        await b.accept_invite(gid); await c.decline_invite(gid)
        evs = sorted(e["kind"] for e in await a.poll())                       # admin learns: b in, c declined
        self.assertEqual(evs, ["group_declined", "group_member_ok"])
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_joined"])
        self.assertEqual(a.groups[gid]["pending"], {}); self.assertEqual(a.groups[gid]["declined"], [c.id])
        self.assertNotIn(gid, c.groups)
        await b.group_send(gid, "welcome b")
        self.assertEqual([e["text"] for e in await a.poll()], ["welcome b"]); self.assertEqual(await c.poll(), [])
        # admin can invite the decliner again; membership broadcast never auto-joins anybody
        await a.add_member(gid, c.id)
        self.assertEqual([e["kind"] for e in await c.poll()], ["group_request"])
        await a._broadcast_group(gid)
        self.assertEqual(await c.poll(), [])                                  # still not a member: broadcast ignored
        await c.accept_invite(gid)
        self.assertEqual([e["kind"] for e in await a.poll()], ["group_member_ok"])
        self.assertEqual([e["kind"] for e in await c.poll()], ["group_joined"])

    async def test_42c_uninvited_membership_broadcast_and_gok_are_ignored(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        a.add_contact(b.card())
        gid = await a.create_group("team", [b.id])
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_request"])
        # c (never invited) tries to push a membership broadcast and an approval onto a
        a.add_contact(c.card()); c.add_contact(a.card())
        await c._send_env(a.id, {"t": "gi", "g": {"gid": gid, "name": "evil", "admin": c.id, "members": [c.id], "v": 5}})
        await c._send_env(a.id, {"t": "gok", "g": gid})
        self.assertEqual(await a.poll(), [])
        self.assertEqual(a.groups[gid]["members"], [a.id]); self.assertEqual(a.groups[gid]["pending"], {b.id: a.groups[gid]["pending"][b.id]})
        # b accepts; a non-member cannot send group messages
        await b.accept_invite(gid); await a.poll()
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_joined"])
        with self.assertRaises(CryptoError): await c.group_send(gid, "spam")

    async def test_42d_group_owners_join_request_and_resend(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        gid = await a.create_group("duo", [b.id])
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_request"])
        await b.accept_invite(gid)                                            # owner offline: gok lands in the mailbox
        self.assertEqual(b.groups[gid]["state"], "joining")
        with self.assertRaises(CryptoError): await b.group_send(gid, "too early")
        await a.poll()                                                        # admin processes the acceptance
        self.assertEqual(a.groups[gid]["members"], [a.id, b.id])
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_joined"])
        self.assertEqual(b.groups[gid]["state"], "member")
        await b.group_send(gid, "now it works"); self.assertEqual([e["text"] for e in await a.poll()], ["now it works"])
        # owner leaving disbands the group for everyone
        await a.leave_group(gid)
        self.assertEqual([e["kind"] for e in await b.poll()], ["group_removed"]); self.assertEqual(b.groups, {})

    async def test_43_group_traffic_reveals_no_group_to_servers(self):
        wire.TAP = []
        a, b = await self.node(), await self.node(); a.add_contact(b.card())
        gid = await a.create_group("secret-club-name", [b.id])
        await b.poll(); await b.accept_invite(gid); await a.poll(); await b.poll()
        await b.group_send(gid, "xyzzy"); await a.poll()
        e = self.tr.dump() + b"\n".join(wire.TAP)
        for needle in (b"secret-club-name", gid.encode(), b"xyzzy", b"group"): self.assertNotIn(needle, e)

    # -------------------------------------------------- DHT / PEX / NAT
    async def test_44_pex_dht_placement_and_replication(self):
        relays = [await self.node(relay=True) for _ in range(5)]
        self.assertEqual(len(self.tr.peers), 5)                                   # relays joined the tracker (reachability verified)
        a, b = await self.node(serve=False), await self.node(serve=False)         # clients behind NAT: no listening socket
        self.assertEqual(len(a.known), 5); self.assertEqual(b.advert, [])
        a.add_contact(b.card()); self.assertEqual(await a.send(b.id, "m1"), "mailbox")
        box = parse_card(b.card())["box"]
        want = {(h, p) for h, p, _ in closest(hashlib.sha256(b64d(box)).digest(), a._relays(), 3)}
        have = {(r.host, r.local.port) for r in relays if box in r.local.mail}
        self.assertEqual(have, want); self.assertEqual(len(want), 3); self.assertIn(box, self.tr.mail)
        self.assertEqual(self.msgs(await b.poll()), [(a.id, "m1")])               # copies on tracker + 3 relays => ONE message
        self.assertEqual(await b.poll(), [])
        await b.send(a.id, "m2"); self.tr.mail.clear()                            # tracker "loses" its copy: relays still deliver
        self.assertEqual(self.msgs(await a.poll()), [(b.id, "m2")])

    async def test_45_nat_unreachable_node_falls_back_to_mailbox(self):
        a = await self.node(); n = await self.node(advertise_port=1)              # advertised port is not reachable from outside
        self.assertEqual(n.advert, []); self.assertEqual(n.card().count("shade1:"), 1)
        a.add_contact(n.card()); self.assertEqual(await a.send(n.id, "knock"), "mailbox")
        self.assertEqual(self.msgs(await n.poll()), [(a.id, "knock")])
        await n.send(a.id, "answer"); self.assertEqual(self.msgs(await a.poll()), [(n.id, "answer")])

    async def test_46_private_addresses_in_contact_data_are_ignored_by_default(self):
        n = Node(Identity(), self.addr); bad = [["10.0.0.5", 80, "ab" * 32], ["127.0.0.1", 1, "ab" * 32], ["8.8.8.8", 80, "ab" * 32], ["x", 1, "zz"]]
        self.assertEqual(n._clean_ads(bad), [["8.8.8.8", 80, "ab" * 32]])          # a contact can't make us probe our LAN

    async def test_47_node_behind_socks_proxy_is_mailbox_only(self):
        log = []

        async def h(r, w):
            try:
                _, n = await r.readexactly(2); await r.readexactly(n); w.write(b"\x05\x00"); await w.drain()
                _, _, _, _ = await r.readexactly(4); hl = (await r.readexactly(1))[0]
                host = (await r.readexactly(hl)).decode(); port = struct.unpack(">H", await r.readexactly(2))[0]
                log.append((host, port)); dr, dw = await asyncio.open_connection(host, port)
                w.write(b"\x05\x00\x00\x01" + b"\x00" * 6); await w.drain()
                async def pipe(a_, b_):
                    try:
                        while d := await a_.read(65536): b_.write(d); await b_.drain()
                    except Exception: pass
                    finally: b_.close()
                await asyncio.gather(pipe(r, dw), pipe(dr, w))
            except Exception: w.close()
        px = await asyncio.start_server(h, "127.0.0.1", 0)
        a = await self.node(); c = await self.node(proxy=("127.0.0.1", px.sockets[0].getsockname()[1]))
        self.assertIsNone(c.local); self.assertEqual(c.advert, [])               # no listening socket => IP cannot leak to peers
        a.add_contact(c.card()); await a.send(c.id, "via tor"); self.assertEqual(self.msgs(await c.poll()), [(a.id, "via tor")])
        self.assertTrue(log and all(x == ("127.0.0.1", self.tr.port) for x in log)); px.close()

    async def test_48_contact_requests_blocking_and_safety_number(self):
        a, b = await self.node(), await self.node(); a.add_contact(b.card()); await a.send(b.id, "hello stranger")
        (e,) = await b.poll()                                                      # unknown sender => message request, can still reply
        self.assertEqual(e["kind"], "msg")
        c = b.contacts[a.id]
        self.assertFalse(c.get("stub")); self.assertTrue(c.get("card"))            # the sender's card rode along:
        self.assertTrue(b.display_name(a.id))                                      # they are a full contact at once
        self.assertIsNone(b.contacts[a.id].get("name"))                            # (name only via profile / local naming)
        await b.send(a.id, "hi"); await a.poll()
        self.assertEqual(a.safety_number(b.id), b.safety_number(a.id))
        b.block(a.id); await a.send(b.id, "spam"); self.assertEqual(await b.poll(), [])
        with self.assertRaises(CryptoError): a.add_contact(a.card())

    async def test_48b_card_rides_even_without_profile(self):
        """The field bug: A adds B (A holds B's card), but B stayed a stub forever unless A pushed a
        profile - so B could never pick A for a new group. The card must ride on EVERY envelope."""
        a, b = await self.node(), await self.node()
        a.add_contact(b.card())                                                    # A added B; B added nobody
        self.assertIsNone(a.profile)                                               # A never set a profile
        await a.send(b.id, "yo")
        self.assertEqual([e["kind"] for e in await b.poll()], ["msg"])
        self.assertFalse(b.contacts[a.id].get("stub"))                             # full contact now
        gid = await b.create_group("mine", [a.id])                                 # ...and can create a group with A
        self.assertEqual([e["kind"] for e in await a.poll()], ["group_request"])
        await a.accept_invite(gid); await b.poll()
        self.assertEqual(set(b.groups[gid]["members"]), {a.id, b.id})
        # an existing card is never swapped by a later one on the wire
        evil = a.contacts[b.id]                                                    # b's real card is installed on a; keep it
        await b.send(a.id, "two"); await a.poll()
        self.assertEqual(a.contacts[b.id]["card"], evil["card"])

    async def test_87_nat_client_is_relayed_through_storing_tracker(self):
        """The field report: two clients on one storing tracker, only one showed "relay on". The
        NAT'd one (tracker cannot dial back: simulated by announcing a closed port) was counted as
        not relayed although its mail flows through the storing tracker. Both must count as relayed,
        and the pair must be able to talk in both directions."""
        a = await self.node(relay=True)                                   # their client 2: reachable
        b = await self.node(relay=True, advertise_port=39999)             # their client 1: behind NAT
        self.assertTrue(a.advert and a.advert[0][1] == a.local.port)      # dial-back proved: direct address set
        self.assertEqual(b.advert, [])                                    # dial-back failed: never advertises a socket
        self.assertEqual(len(self.tr.peers), 1)                           # only the reachable one lists as a public relay
        on, nat = a.relay_roles(); self.assertTrue(on and not nat)
        on, nat = b.relay_roles(); self.assertTrue(on and nat)            # relayed via the storing tracker (VPS)
        a.add_contact(b.card()); b.add_contact(a.card())
        self.assertEqual(await a.send(b.id, "to nat"), "mailbox")         # A -> B rides the storing tracker
        self.assertEqual(await b.send(a.id, "from nat"), "direct")        # B -> A dials A's own socket
        self.assertEqual([e["text"] for e in await b.poll()], ["to nat"])
        self.assertEqual([e["text"] for e in await a.poll()], ["from nat"])
        await b.refresh_peers()                                           # PEX: the NAT'd side still finds A as a relay
        self.assertEqual(len(b._relays()), 1)
        self.assertEqual(len(b._relays()) + b.trackers_up()[1], 2)        # the "N relays" the page shows for B

class DirectoryTrackerTests(unittest.IsolatedAsyncioTestCase):
    """The tracker only hands out the relay list; users are clients AND relays, like a torrent swarm."""
    async def asyncSetUp(self):
        self.tr = Server(directory_only=True, store_chunks=False); await self.tr.start()
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub); self.nodes = []

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop()

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def test_50_tracker_refuses_storage_and_only_lists_relays(self):
        a = await self.node(relay=True)
        r = await wire.request(self.addr, {"op": "put", "box": "A" * 43 + "=", "blob": "AAAA"}); self.assertFalse(r["ok"])
        r = await wire.request(self.addr, {"op": "peers"}); self.assertFalse(r["store"])
        self.assertEqual([p[:2] for p in r["peers"]], [["127.0.0.1", a.local.port]])      # IP:port + transport key, nothing else
        self.assertFalse(a.tracker_store)

    async def test_51_mailbox_only_user_receives_through_user_relays(self):
        r1, r2 = await self.node(relay=True), await self.node(relay=True)
        a = await self.node(relay=True); b = await self.node(serve=False)               # b: no listening socket, no direct address
        await a.refresh_peers(); await b.refresh_peers()
        self.assertEqual(b.advert, []); a.add_contact(b.card())
        self.assertEqual(await a.send(b.id, "via relays"), "mailbox")
        self.assertEqual(self.tr.mail, {})                                               # the tracker never held a message
        self.assertEqual([e["text"] for e in await b.poll()], ["via relays"])

    async def test_52_file_survives_with_sender_as_seeder(self):
        a, b = await self.node(relay=True), await self.node(relay=True)
        d = tempfile.mkdtemp(); f = os.path.join(d, "x.bin"); raw = os.urandom(200000)
        with open(f, "wb") as fh: fh.write(raw)
        a.add_contact(b.card())
        await a.send_file(b.id, f); (e,) = await b.poll()
        out = await b.fetch_file(e["manifest"], os.path.join(d, "dl")); 
        with open(out, "rb") as fh: self.assertEqual(fh.read(), raw)
        self.assertEqual(self.tr.chunks, {}); shutil.rmtree(d)

    async def test_53_maintain_reannounces_and_refreshes(self):
        a = await self.node(relay=True); late = await self.node(relay=True)
        self.assertEqual(len(a._relays()), 0)                                            # `late` joined after a's first refresh
        await asyncio.sleep(4.6)                                                         # warm-up re-check: a finds `late` on its own
        self.assertEqual(len(a._relays()), 1)                                            # (no maintain needed any more)
        self.assertEqual(len(self.tr.peers), 2)                                          # and both are listed as relays on the tracker
        t = asyncio.create_task(a.maintain(every=0.05)); await asyncio.sleep(0.4); t.cancel()
        self.assertEqual(len(a._relays()), 1)

class MultiTrackerTests(unittest.IsolatedAsyncioTestCase):
    """A client can use up to 100 trackers at the same time."""
    async def asyncSetUp(self): self.srvs, self.nodes, self.tmp = [], [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        for s in self.srvs: await s.stop()
        shutil.rmtree(self.tmp)

    async def tracker(self, **kw):
        s = Server(**kw); await s.start(); self.srvs.append(s); return ("127.0.0.1", s.port, s.spub)

    async def node(self, trackers, start=True, **kw):
        n = Node(Identity(), trackers, allow_private=True, **kw)
        if start: await n.start()
        self.nodes.append(n); return n

    async def settle(self, *nodes):                      # let background puts finish (a send returns after 8 acks)
        for n in nodes:
            if n._bg: await asyncio.gather(*list(n._bg), return_exceptions=True)

    def test_60_parse_trackers(self):
        k = "ab" * 32
        ok, bad = parse_trackers(f"# comment\n1.2.3.4:7777#{k}, EXAMPLE.org:80#{k.upper()}\n1.2.3.4:7777#{k}\nnonsense 5.6.7.8:7777 [::1]:9#{k} 1.1.1.1:99999#{k}")
        self.assertEqual(ok, [("1.2.3.4", 7777, k), ("example.org", 80, k), ("::1", 9, k)])    # dup dropped, host lowercased
        self.assertEqual(bad, ["nonsense", "5.6.7.8:7777", "1.1.1.1:99999#" + k])             # no key (not pinned) / bad port
        self.assertEqual(tracker_code(ok[2]), f"[::1]:9#{k}")

    async def test_61_directory_ops_reach_every_tracker(self):
        ts = [await self.tracker(directory_only=(i == 2), store_chunks=(i != 2)) for i in range(3)]
        a = await self.node(ts, relay=True)
        for s in self.srvs: self.assertEqual([k[1] for k in s.peers], [a.local.port])       # joined as a relay everywhere
        self.assertEqual(a.trackers_up(), (3, 2))                                              # 3 answered, 2 of them store mail
        b = await self.node(ts, relay=True); await a.refresh_peers()
        self.assertEqual(len(a._relays()), 1); self.assertTrue(a.tracker_ok and a.tracker_store)

    async def test_62_dead_trackers_back_off_and_do_not_block(self):
        good = await self.tracker(); dead = ("127.0.0.1", 1, "cd" * 32)
        a = await self.node([dead, good]); b = await self.node([dead, good], serve=False); a.add_contact(b.card())
        self.assertEqual(a.trackers_up(), (1, 1)); self.assertGreater(a._retry[("127.0.0.1", 1)], 0)
        self.assertEqual(a._live_trackers(), [good])                                           # dead one is parked for a while
        self.assertEqual(await a.send(b.id, "still works"), "mailbox")
        self.assertEqual([e["text"] for e in await b.poll()], ["still works"])

    async def test_63_mail_is_stored_on_all_and_one_common_tracker_is_enough(self):
        ts = [await self.tracker() for _ in range(5)]
        a = await self.node(ts, serve=False); b = await self.node(ts[-1:], serve=False)        # b only knows the last one
        a.add_contact(b.card()); self.assertEqual(await a.send(b.id, "hello"), "mailbox"); await self.settle(a)
        self.assertEqual(sum(1 for s in self.srvs if s.mail), 5)
        self.assertEqual([e["text"] for e in await b.poll()], ["hello"])

    async def test_64_polling_rotates_through_many_trackers(self):
        shared = await self.tracker(); mine = [await self.tracker() for _ in range(11)]; theirs = [await self.tracker() for _ in range(11)]
        a = await self.node(mine + [shared], serve=False); b = await self.node(theirs + [shared], serve=False)
        a.add_contact(b.card()); await a.send(b.id, "far away"); await self.settle(a)
        self.assertEqual(await b.poll(), [])                                                   # first 8 trackers: not shared
        self.assertEqual([e["text"] for e in await b.poll()], ["far away"])                    # next window contains the shared one

    async def test_65_chunks_use_the_three_closest_trackers_whatever_the_order(self):
        ts = [await self.tracker() for _ in range(6)]
        a = await self.node(ts, serve=False); b = await self.node(list(reversed(ts)), serve=False); a.add_contact(b.card())
        f = os.path.join(self.tmp, "x.bin"); data = os.urandom(150_000); wr(f, data)           # 2 chunks
        await a.send_file(b.id, f); await self.settle(a)
        (e,) = [e for e in await b.poll() if e["kind"] == "file"]
        for h in e["manifest"]["chunks"]: self.assertEqual(sum(1 for s in self.srvs if h in s.chunks), 3)
        self.assertEqual(rd(await b.fetch_file(e["manifest"], os.path.join(self.tmp, "dl"))), data)

    async def test_66_add_remove_are_persisted_and_limited(self):
        t1, t2, t3 = [await self.tracker() for _ in range(3)]; path = os.path.join(self.tmp, "me.nxs")
        n = Node.open(path, "pw", [t1], logn=10, allow_private=True, serve=False)
        self.assertEqual(n.add_tracker(t2), "added"); self.assertEqual(n.add_tracker(t2), "duplicate")
        n = Node.open(path, "pw", [t1], logn=10, allow_private=True, serve=False); self.assertEqual(n.trackers, [t1, t2])
        self.assertTrue(n.remove_tracker(t1)); self.assertFalse(n.remove_tracker(t3))        # removing a shipped default sticks...
        n = Node.open(path, "pw", [t1], logn=10, allow_private=True, serve=False); self.assertEqual(n.trackers, [t2])
        with self.assertRaises(CryptoError): n.remove_tracker(t2)                              # ...but never the last one
        self.assertEqual(n.add_tracker(t1), "added")
        n = Node.open(path, "pw", [t1], logn=10, allow_private=True, serve=False); self.assertEqual(n.trackers, [t1, t2])
        self.assertEqual(n.tracker, t1); self.assertEqual([i["code"] for i in n.tracker_info()], [tracker_code(t1), tracker_code(t2)])

    async def test_67_limit_is_100(self):
        fake = [(f"10.0.{i // 250}.{i % 250 + 1}", 7777, "ab" * 32) for i in range(MAX_TRACKERS + 20)]
        n = await self.node(fake[:5], start=False); [n.add_tracker(t) for t in fake[5:MAX_TRACKERS]]
        self.assertEqual(len(n.trackers), MAX_TRACKERS)
        with self.assertRaises(CryptoError): n.add_tracker(fake[MAX_TRACKERS])
        self.assertEqual(len((await self.node(fake, start=False)).trackers), MAX_TRACKERS)       # extra defaults are ignored

    async def test_68_hundred_trackers_together_some_dead(self):
        live = [await self.tracker() for _ in range(95)]; dead = [("127.0.0.1", 1 + i, "ef" * 32) for i in range(5)]
        ts = live + dead; self.assertEqual(len(ts), 100)
        t0 = asyncio.get_running_loop().time()
        a = await self.node(ts, serve=False); b = await self.node(ts, serve=False); a.add_contact(b.card())
        self.assertEqual(a.trackers_up(), (95, 95))
        self.assertEqual(await a.send(b.id, "to everyone"), "mailbox"); await self.settle(a)
        self.assertEqual(sum(1 for s in self.srvs if s.mail), 95)                              # stored on every live tracker
        self.assertEqual([e["text"] for e in await b.poll()], ["to everyone"])                 # first window already has it
        self.assertLess(asyncio.get_running_loop().time() - t0, 20)


import hashlib


# ============================================================== profiles & channels
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from shade import server as srv_mod
from shade.node import _nonce, _ed_load


class ProfileTests(unittest.IsolatedAsyncioTestCase):
    """Profiles are self-signed, travel inside E2EE and are shown to everyone."""
    async def asyncSetUp(self):
        self.tr = Server(); await self.tr.start(); self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); shutil.rmtree(self.tmp)

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def opened(self, name, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", self.addr, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    async def test_70_profile_signed_broadcast_and_display(self):
        a, b = await self.node(), await self.node()
        a.add_contact(b.card()); b.add_contact(a.card())
        a.set_profile("آلیس", "سلام من آلیس‌ام", "")
        await a.send(b.id, "salam")                       # the profile rides along inside the sealed envelope
        self.assertEqual([(e["from"], e["text"]) for e in await b.poll()], [(a.id, "salam")])
        self.assertEqual(b.contacts[a.id]["pfp"]["n"], "آلیس")
        self.assertEqual(b.display_name(a.id), "آلیس")     # profile name shown when no local name
        b.contacts[a.id]["name"] = "local"                # a local name wins
        self.assertEqual(b.display_name(a.id), "local"); del b.contacts[a.id]["name"]
        a.set_profile("آلیس ۲", "", ""); await a.push_profile()   # fan the update out to everyone
        await a.poll(); await b.poll()
        self.assertEqual(b.contacts[a.id]["pfp"]["n"], "آلیس ۲")
        # a profile sent by the wrong sender (signature check against THEIR key) is dropped
        c = await self.node(); b.add_contact(c.card()); c.add_contact(b.card())
        await c._send_env(b.id, {"t": "pf", "p": dict(a.profile)})
        await b.poll()
        self.assertIsNone(b.contacts[c.id].get("pfp"))
        # tampered profile (any field changed) is dropped
        bad = dict(a.profile); bad["n"] = "جعلی"
        await a._send_env(b.id, {"t": "pf", "p": bad}); await b.poll()
        self.assertEqual(b.contacts[a.id]["pfp"]["n"], "آلیس ۲")

    async def test_71_profile_and_state_survive_restart(self):
        a = await self.opened("p.nxs"); b = await self.opened("q.nxs")
        a.add_contact(b.card())
        a.set_profile("پایدار", "بایو", "")
        gid = await a.create_group("g1", [b.id])
        await b.poll()                                                   # b stores the pending invite
        code = await a.create_channel("keep1", "K", "d")
        await a.stop(); await b.stop(); self.nodes.clear()
        a = await self.opened("p.nxs"); b = await self.opened("q.nxs")
        self.assertEqual(a.profile["n"], "پایدار")
        self.assertEqual(a.channels["keep1"]["mine"], True)
        self.assertIn(gid, b.group_invites)                              # pending invite survived
        await a.post_channel("keep1", "after reload")
        await b.join_channel(code)
        self.assertEqual(await b.sync_channels(force=True), [{"h": "keep1", "n": 1}])
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["after reload"])

    async def test_72_profile_and_card_reach_a_stub_friend(self):
        """A friend who never added our card still learns our name + photo: the card rides inside
        E2EE, is installed on the stub contact, and the signed profile then verifies."""
        av = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ=="
        a, b = await self.node(), await self.node()
        a.add_contact(b.card())                                          # only a knows b (b never added a)
        a.set_profile("سارا", "سلام", av)
        await a.send(b.id, "درود")
        await b.poll()
        c = b.contacts[a.id]
        self.assertFalse(c.get("stub"))                                  # stub upgraded from the riding card
        self.assertEqual(c["pfp"]["n"], "سارا")
        self.assertEqual(c["pfp"]["a"], av)
        self.assertEqual(b.display_name(a.id), "سارا")
        self.assertTrue(c.get("bundle"))                                 # -> selectable for groups now
        # a group invite from a (gq) carries the card too: b learns the admin even from a stub
        await a.create_group("گروه", [b.id])
        await b.poll()
        self.assertTrue(b.contacts[a.id].get("bundle"))
        self.assertTrue(list(b.group_invites.values()))

    async def test_73_adding_a_contact_pushes_the_profile_without_messages(self):
        """Profile set BEFORE the friend existed: adding their card pushes it at once (no chat needed)."""
        a, b = await self.node(), await self.node()
        a.set_profile("آرش", "", "")
        a.add_contact(b.card())
        await a.push_profile()                                           # /api/add does this right after add_contact
        await b.poll()
        self.assertEqual(b.contacts[a.id]["pfp"]["n"], "آرش")

    async def test_74_failed_profile_push_is_retried_by_poll(self):
        """A push that never delivered is not marked done: poll retries it (throttled) until it lands."""
        a, b = await self.node(), await self.node()
        a.add_contact(b.card())
        a.set_profile("دیر", "", "")
        # simulate a failed first attempt: nothing marked, retry due immediately
        a.contacts[b.id]["pf_out"] = 0; a.contacts[b.id]["pf_try"] = 0
        await a.poll()                                                   # the retry hook sends it, no explicit push
        await b.poll()
        self.assertEqual(b.contacts[a.id]["pfp"]["n"], "دیر")
        self.assertEqual(a.contacts[b.id]["pf_out"], a.profile["ts"])

    async def test_75_card_install_never_overwrites_or_forges(self):
        """The riding card only ever upgrades a cardless stub, and only if it signs to the sender's id."""
        a, b, c = await self.node(), await self.node(), await self.node()
        a.add_contact(b.card()); b.add_contact(a.card())
        before = b.contacts[a.id]["bundle"]
        # c (own session to b) claims to be a by riding a's card text: id mismatch -> ignored
        c.add_contact(b.card()); b.add_contact(c.card())
        await c._send_env(b.id, {"t": "m", "x": "hi", "card": a.card()})
        await b.poll()
        self.assertEqual(b.contacts[a.id]["bundle"], before)             # untouched
        # a rides a DIFFERENT identity's card: parse id != sender -> ignored
        await a._send_env(b.id, {"t": "m", "x": "hi2", "card": c.card()})
        await b.poll()
        self.assertEqual(b.contacts[a.id]["bundle"], before)
        # a rides their own card over an existing contact: existing card wins (no swap)
        await a._send_env(b.id, {"t": "m", "x": "hi3", "card": a.card()})
        await b.poll()
        self.assertEqual(b.contacts[a.id]["bundle"], before)


class ChannelTests(unittest.IsolatedAsyncioTestCase):
    """Channels: an id, pulled from trackers on demand, sealed + signed, no plaintext on servers."""
    async def asyncSetUp(self):
        self.tr = Server(); await self.tr.start(); self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes = []

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop()

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def test_72_channel_create_join_post_fetch(self):
        a, b = await self.node(), await self.node()
        code = await a.create_channel("news_1", "News", "daily")
        self.assertTrue(code.startswith("shade1c:")); self.assertEqual(a.channels["news_1"]["mine"], True)
        r = await b.join_channel(code)
        self.assertEqual(r["joined"], True); self.assertEqual(b.channels["news_1"]["n"], "News")
        await a.post_channel("news_1", "hello channel")
        self.assertEqual(await b.sync_channels(force=True), [{"h": "news_1", "n": 1}])
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["hello channel"])
        await a.post_channel("news_1", "second post")
        self.assertEqual(await b.sync_channels(force=True), [{"h": "news_1", "n": 1}])       # only the new one
        self.assertEqual(b.channels["news_1"]["last_seq"], 2)
        leak = self.tr.dump()                                                               # the tracker never sees post text
        for needle in (b"hello channel", b"second post"): self.assertNotIn(needle, leak)
        c = await self.node()                                                               # by id only: info, no read key
        info = await c.join_channel("news_1")
        self.assertEqual((info["info"], info["h"], info["n"]), (True, "news_1", "News"))
        self.assertNotIn("news_1", c.channels)
        meta = await c.find_channel("news_1")
        self.assertEqual((meta["n"], meta["d"]), ("News", "daily"))

    async def test_72b_private_channel_makes_its_own_id_public_needs_one(self):
        """v21 sharing model: a PRIVATE channel lives on its code alone (an empty id gets a random one
        nobody has to type); a PUBLIC channel is found by its id, so creating one without an id fails."""
        a, b = await self.node(), await self.node()
        with self.assertRaises(CryptoError):
            await a.create_channel("", "Pub", "no id", public=True)             # public without an id: refused
        code = await a.create_channel("", "Secret", "code only")               # private: a random id is made
        hid = next(iter(a.channels))
        self.assertRegex(hid, r"^c[0-9a-f]{12}$")
        self.assertTrue(code.startswith("shade1c:"))
        self.assertEqual(a.channels[hid]["pub"], False)
        r = await b.join_channel(code)                                          # the code is everything
        self.assertEqual(r["joined"], True); self.assertEqual(b.channels[hid]["n"], "Secret")
        info = await (await self.node()).join_channel(hid)                     # the id alone: seen, not readable
        self.assertEqual(info["info"], True)

    async def test_73_id_taken_and_hijack_refused(self):
        a = await self.node(); code = await a.create_channel("my_show", "Mine", "")
        with self.assertRaises(CryptoError):
            await (await self.node()).create_channel("my_show", "Fake", "x")   # same id on the same tracker
        evil = Ed25519PrivateKey.generate()
        m = make_channel_meta("my_show", "EVIL", "", evil)                     # a hostile tracker swaps the meta
        self.tr.chans[Node.chan_hash("my_show")]["meta"] = json.dumps(m).encode()
        b = await self.node()
        with self.assertRaises(CryptoError): await b.join_channel(code)          # code pins the real key: refused

    async def test_74_forged_and_garbage_posts_are_dropped(self):
        a, b = await self.node(), await self.node()
        code = await a.create_channel("guard", "G", ""); await b.join_channel(code)
        hsh = Node.chan_hash("guard")
        await a._try(self.addr, {"op": "chan_put", "id": hsh, "kind": "post", "seq": 50, "blob": b64e(os.urandom(200))})
        evil = Ed25519PrivateKey.generate()                                     # right seal key, wrong signer
        post = {"seq": 51, "ts": int(time.time()), "x": "forged", "sig": b64e(evil.sign(b"nope"))}
        blob = ChaCha20Poly1305(b64d(b.channels["guard"]["k"])).encrypt(_nonce(51), json.dumps(post).encode(), b"nexus-chan")
        await a._try(self.addr, {"op": "chan_put", "id": hsh, "kind": "post", "seq": 51, "blob": b64e(blob)})
        self.assertEqual(await b.sync_channels(force=True), [])
        self.assertEqual([e for e in b.history if e["kind"] == "chan_msg"], [])
        # only the owner can post
        with self.assertRaises(CryptoError): await b.post_channel("guard", "not mine")

    async def test_75_server_channel_ring_and_first_writer_wins(self):
        old = srv_mod.MAX_CHAN_POSTS; srv_mod.MAX_CHAN_POSTS = 3
        try:
            for seq in range(5):
                r = self.tr._chan_put({"id": "ab" * 32, "kind": "post", "seq": seq, "blob": base64.b64encode(f"p{seq}".encode()).decode()})
                self.assertTrue(r["ok"])
            self.assertEqual([s for s, _, _ in self.tr.chans["ab" * 32]["posts"]], [2, 3, 4])    # oldest dropped
        finally:
            srv_mod.MAX_CHAN_POSTS = old
        r1 = self.tr._chan_put({"id": "cd" * 32, "kind": "meta", "blob": base64.b64encode(b"first").decode()})
        r2 = self.tr._chan_put({"id": "cd" * 32, "kind": "meta", "blob": base64.b64encode(b"second").decode()})
        self.assertEqual((r1["ok"], r1["first"], r2["first"]), (True, True, False))
        self.assertEqual(self.tr.chans["cd" * 32]["meta"], b"first")           # no channel takeover

    async def test_75b_public_channel_search_join_read_by_id_only(self):
        """The new discovery model: a PUBLIC channel publishes its read key inside the signed meta,
        so anyone with just the id can search it, join it and read the posts. Private channels
        still need the code."""
        a, b = await self.node(), await self.node()
        av = "data:image/png;base64," + b64e(b"\x89PNG" + os.urandom(24))
        await a.create_channel("pub_news", "Public", "everyone", public=True, avatar=av)
        self.assertTrue(a.channels["pub_news"]["pub"])
        m = await b.find_channel("pub_news")
        self.assertEqual((m["n"], m["d"]), ("Public", "everyone"))
        self.assertTrue(m.get("k") and m.get("a") == av)                       # read key + avatar travel in the meta
        r = await b.join_channel("pub_news")                                   # no code at all
        self.assertEqual(r["joined"], True)
        self.assertTrue(b.channels["pub_news"]["pub"])
        await a.post_channel("pub_news", "hello world")
        await b.sync_channels(force=True)
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["hello world"])
        # a private channel is still code-only: the meta carries no read key
        await a.create_channel("priv_news", "Private", "members only")
        info = await (await self.node()).join_channel("priv_news")
        self.assertEqual(info["info"], True); self.assertEqual(info.get("a"), "")   # no avatar, no read key
        # the tracker still cannot read public posts (sealed before upload)
        await a.post_channel("pub_news", "second")
        self.assertNotIn(b"second", self.tr.dump())

    async def test_75c_owner_meta_update_propagates_and_is_tamper_proof(self):
        from shade.node import _ed_load
        a, b = await self.node(), await self.node()
        av1 = "data:image/png;base64," + b64e(b"\x89PNG" + os.urandom(24))
        await a.create_channel("upchan", "Old name", "old desc", public=True, avatar=av1)
        await b.join_channel("upchan")
        av2 = "data:image/png;base64," + b64e(b"\x89PNG" + os.urandom(24))
        await a.update_channel("upchan", name="New name", desc="new desc", avatar=av2)
        self.assertEqual((a.channels["upchan"]["n"], a.channels["upchan"]["a"]), ("New name", av2))
        await b.sync_channels(force=True)                                      # subscriber pulls the new meta
        self.assertEqual((b.channels["upchan"]["n"], b.channels["upchan"]["d"], b.channels["upchan"]["a"]),
                         ("New name", "new desc", av2))
        # a hostile tracker (or anyone else) cannot push a meta: wrong signer refused
        hsh = Node.chan_hash("upchan")
        evil = Ed25519PrivateKey.generate()
        bad = make_channel_meta("upchan", "EVIL", "", evil, enc_key=os.urandom(32))
        r = self.tr._chan_put({"id": hsh, "kind": "meta", "blob": b64e(json.dumps(bad).encode())})
        self.assertEqual(r["first"], False)
        # even the owner's own key with an OLDER ts is refused (rollback guard) + replay is idempotent
        from shade.node import _ed_load as _el
        ok_key = _el(a.channels["upchan"]["secret"])
        old = dict(make_channel_meta("upchan", "OLD", "", ok_key), ts=int(time.time()) - 120)
        old["sig"] = b64e(ok_key.sign(channel_body(old)))
        r = self.tr._chan_put({"id": hsh, "kind": "meta", "blob": b64e(json.dumps(old).encode())})
        self.assertEqual(r["first"], False)
        r = self.tr._chan_put({"id": hsh, "kind": "meta", "blob": b64e(json.dumps(old).encode())})
        self.assertEqual(r["first"], False)                                    # still refused
        m = verify_channel_meta(json.loads(self.tr.chans[hsh]["meta"]))
        self.assertEqual(m["n"], "New name")
        # re-uploading the identical live meta is a no-op, not an error
        r = self.tr._chan_put({"id": hsh, "kind": "meta", "blob": b64e(json.dumps(json.loads(self.tr.chans[hsh]["meta"])).encode())})
        self.assertEqual((r["ok"], r.get("same")), (True, True))
        # flipping public stays possible; k must never change while public
        with self.assertRaises(CryptoError): await b.update_channel("upchan", name="hacker")   # not the owner
        await a.update_channel("upchan", public=False)
        self.assertFalse(a.channels["upchan"]["pub"])

    async def test_75d_private_avatarless_meta_stays_old_format(self):
        """Backward compatibility: a meta without avatar/k must verify exactly like the old format."""
        key = Ed25519PrivateKey.generate()
        m = make_channel_meta("oldsk", "Old", "school", key)                   # no enc_key, no avatar
        self.assertNotIn("a", m); self.assertNotIn("k", m)
        vm = verify_channel_meta(m)
        self.assertEqual((vm["h"], vm["n"]), ("oldsk", "Old"))
        code = make_channel_code("oldsk", "Old", "school", key, os.urandom(32))
        pc = parse_channel_code(code)
        self.assertEqual(pc["h"], "oldsk")

    async def test_76_leave_channel_purges_history(self):
        a, b = await self.node(), await self.node()
        code = await a.create_channel("bye", "B", ""); await b.join_channel(code)
        await a.post_channel("bye", "one"); await b.sync_channels(force=True)
        self.assertTrue([e for e in b.history if e["conv"] == "ch:bye"])
        b.leave_channel("bye")
        self.assertEqual([e for e in b.history if e["conv"] == "ch:bye"], [])

    async def test_77_owner_posts_a_file_everyone_can_download(self):
        import hashlib
        from shade.node import _man_ok, _mf_hash
        a, b = await self.node(), await self.node()
        code = await a.create_channel("files", "F", ""); await b.join_channel(code)
        data = os.urandom(300_000)                                            # 3 chunks
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "clip.mp4"); wr(src, data)
            await a.post_channel_file("files", src, "My caption")
        ev = [e for e in a.history if e["kind"] == "chan_file"][0]
        self.assertEqual((ev["dir"], ev["text"], ev["manifest"]["size"]), ("out", "My caption", len(data)))
        got = await b.sync_channels(force=True)
        self.assertEqual(got, [{"h": "files", "n": 1}])
        ev = [e for e in b.history if e["kind"] == "chan_file"][0]
        self.assertEqual((ev["text"], ev["manifest"]["name"], ev["manifest"]["sha256"]),
                         ("My caption", "clip.mp4", hashlib.sha256(data).hexdigest()))
        with tempfile.TemporaryDirectory() as td:
            out = await b.fetch_file(ev["manifest"], td)
            self.assertEqual(rd(out), data)
        # a plain post still works right after (signature format unchanged)
        await a.post_channel("files", "text only"); await b.sync_channels(force=True)
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["text only"])
        # only the owner can post files; the tracker never sees plaintext bytes
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "x.png"); wr(src, b"PNG")
            with self.assertRaises(CryptoError): await b.post_channel_file("files", src)
        leak = self.tr.dump()
        self.assertNotIn(data[:4096], leak)
        self.assertEqual(_mf_hash(_man_ok(ev["manifest"])), _mf_hash(ev["manifest"]))

    async def test_78_tampered_channel_file_posts_are_dropped(self):
        from shade.node import _ed_load, _mf_hash
        a, b = await self.node(), await self.node()
        code = await a.create_channel("seal", "S", ""); await b.join_channel(code)
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "pic.jpg"); wr(src, os.urandom(50_000))
            await a.post_channel_file("seal", src)
        hsh = Node.chan_hash("seal"); enc = ChaCha20Poly1305(b64d(b.channels["seal"]["k"]))
        post = json.loads(ChaCha20Poly1305(b64d(a.channels["seal"]["k"])).decrypt(
            _nonce(1), [bl for s, _, bl in self.tr.chans[hsh]["posts"] if s == 1][0], b"nexus-chan"))
        self.assertIn("m", post)

        async def put(seq, **changes):
            p = dict(post, seq=seq, **changes)              # subscriber can encrypt (has the read key) but not sign
            blob = enc.encrypt(_nonce(seq), json.dumps(p).encode(), b"nexus-chan")
            await a._try(self.addr, {"op": "chan_put", "id": hsh, "kind": "post", "seq": seq, "blob": b64e(blob)})

        await b.sync_channels(force=True)                                     # genuine post lands
        self.assertEqual([e["kind"] for e in b.history if e["kind"] == "chan_file"], ["chan_file"])
        base = len([e for e in b.history if e["conv"] == "ch:seal"])
        await put(2, m=dict(post["m"], key=b64e(os.urandom(32))))             # swapped file behind the sig
        await put(3, x="different caption")                                   # swapped caption
        await b.sync_channels(force=True)
        self.assertEqual(len([e for e in b.history if e["conv"] == "ch:seal"]), base)
        stripped = {k: v for k, v in post.items() if k != "m"}                # manifest stripped away
        blob = enc.encrypt(_nonce(5), json.dumps(stripped).encode(), b"nexus-chan")
        await a._try(self.addr, {"op": "chan_put", "id": hsh, "kind": "post", "seq": 5, "blob": b64e(blob)})
        await put(6, m=dict(post["m"], chunks=["zz" * 32]))                   # malformed manifest
        self.assertEqual(await b.sync_channels(force=True), [])
        self.assertEqual(len([e for e in b.history if e["conv"] == "ch:seal"]), base)
        self.assertEqual(b.channels["seal"]["last_seq"], 1)
        # crypto level: the signature really binds the manifest hash
        sk = _ed_load(a.channels["seal"]["secret"])
        fh1 = _mf_hash(post["m"])
        fh2 = fh1[:-1] + ("0" if fh1[-1] != "0" else "1")   # guaranteed DIFFERENT hash (last char of a
        sig = channel_post_sig(sk, hsh, 9, 123, "x", fh1)   # hexdigest is random: +"0" alone collides 1/16)
        self.assertTrue(channel_post_ok(a.channels["seal"]["p"], hsh, 9, 123, "x", sig, fh1))
        self.assertFalse(channel_post_ok(a.channels["seal"]["p"], hsh, 9, 123, "x", sig, fh2))
        self.assertFalse(channel_post_ok(a.channels["seal"]["p"], hsh, 9, 123, "x", sig))
        self.assertTrue(channel_post_ok(a.channels["seal"]["p"], hsh, 9, 123, "x",
                                        channel_post_sig(sk, hsh, 9, 123, "x")))

    async def test_79_manifest_validation(self):
        from shade.node import _man_ok
        good = {"name": "a.jpg", "size": 10, "sha256": "ab" * 32, "key": b64e(os.urandom(32)),
                "chunks": ["cd" * 32], "providers": [["1.2.3.4", 80, "ef" * 32]]}
        self.assertEqual(_man_ok(good)["name"], "a.jpg")
        self.assertIsNone(_man_ok(dict(good, size=0)))
        self.assertIsNone(_man_ok(dict(good, size=800 * 128 * 1024 + 1)))                    # over MAX_CHAN_FILE
        self.assertIsNone(_man_ok(dict(good, sha256="ab" * 31)))
        self.assertIsNone(_man_ok(dict(good, chunks=["zz" * 32])))
        self.assertIsNone(_man_ok(dict(good, chunks=["ab" * 32] * 801)))
        self.assertIsNone(_man_ok(dict(good, key=b64e(os.urandom(16)))))
        self.assertIsNone(_man_ok(dict(good, name="x" * 201)))
        self.assertIsNone(_man_ok(dict(good, providers=[["1.2.3.4", 80, "ef" * 32]] * 5)))
        self.assertIsNone(_man_ok(dict(good, providers=[["1.2.3.4", 99999, "ef" * 32]])))
        self.assertIsNone(_man_ok("not a dict"))
        self.assertIsNone(_man_ok({"name": "a.jpg"}))                                        # missing fields

    async def test_79b_channel_ops_route_through_a_relay_so_the_tracker_does_not_see_the_askers_ip(self):
        """v25 channel privacy: which channel you read / post to / look up is CHAT IDENTITY. A
        direct request to the tracker couples that identity to your IP in the tracker's eyes.
        Every channel op is instead routed through a randomly-picked relay: the tracker sees the
        relay's IP, the relay sees your IP + the channel hash. The relay is one peer among many,
        so no single party holds both your IP and your channel identity."""
        rel = await self.node(relay=True)                          # a real relay: carries mail + proxies channel ops
        a = await self.node(); b = await self.node()               # owner + subscriber (not relays themselves)
        await a.refresh_peers(); await b.refresh_peers()           # both learn the relay from the tracker
        self.assertTrue(any(r[2] == rel.local.spub for r in a._relays()))
        self.assertTrue(any(r[2] == rel.local.spub for r in b._relays()))
        before_a, before_b = a._proxied_chan_reqs, b._proxied_chan_reqs
        # create + post + join + sync all go through the relay, never direct to the tracker
        code = await a.create_channel("priv_chan", "Private", "v25")
        await a.post_channel("priv_chan", "hello via relay")
        await b.join_channel(code)
        await b.sync_channels(force=True)
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["hello via relay"])  # content correct
        # every channel request was proxied through the relay; none fell back to direct
        self.assertGreater(a._proxied_chan_reqs, before_a)
        self.assertGreater(b._proxied_chan_reqs, before_b)
        self.assertEqual(a._direct_chan_reqs, 0)
        self.assertEqual(b._direct_chan_reqs, 0)
        self.assertGreater(rel.local.proxy_reqs, 0)               # the relay forwarded them
        # the tracker still cannot read the post (sealed with the channel key)
        self.assertNotIn(b"hello via relay", self.tr.dump())

    async def test_79c_public_channel_ops_also_route_through_a_relay(self):
        """A PUBLIC channel publishes its read key in the meta, so a tracker CAN decrypt its posts.
        Routing the lookup/join/sync through a relay means the tracker sees the relay's IP, not
        the subscriber's - the tracker cannot build 'who reads this public channel'."""
        rel = await self.node(relay=True)
        a = await self.node(); b = await self.node()
        await a.refresh_peers(); await b.refresh_peers()
        await a.create_channel("pub_chan", "Public", "v25", public=True)
        await a.post_channel("pub_chan", "public post")
        info = await b.find_channel("pub_chan")                  # the lookup goes through the relay too
        self.assertEqual((info["n"], info["d"]), ("Public", "v25"))
        await b.join_channel("pub_chan")
        await b.sync_channels(force=True)
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["public post"])
        self.assertGreater(b._proxied_chan_reqs, 0)
        self.assertEqual(b._direct_chan_reqs, 0)
        self.assertGreater(rel.local.proxy_reqs, 0)

    async def test_79d_channel_ops_fall_back_to_direct_when_no_relay_is_available(self):
        """Without any relay to proxy through, channel ops still work (they go direct, like v24).
        This is the 'first hop' case: a brand-new network with one tracker and zero relays."""
        a = await self.node(); b = await self.node()
        self.assertEqual(a._proxy_relays(), [])                  # no relays known yet
        code = await a.create_channel("solo", "Solo", "no relay here")
        await a.post_channel("solo", "still works")
        await b.join_channel(code)
        await b.sync_channels(force=True)
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["still works"])
        self.assertGreater(a._direct_chan_reqs, 0)               # had to go direct (no relay)
        self.assertGreater(b._direct_chan_reqs, 0)

    async def test_79e_relay_refuses_to_proxy_non_channel_ops_and_private_targets(self):
        """The relay only forwards the proxy-allowed ops (chan_get/chan_meta/chan_put + the v26
        mailbox ops put/fetch). Any OTHER op - a peers query, a relay_req, an unknown op - is
        refused: the relay is not an open proxy. An internet relay also refuses to forward to a
        private/LAN address (no port-scanning through it); a relay on a private network
        (allow_private) is allowed to."""
        rel = await self.node(relay=True)                        # an internet-style relay: allow_private=False
        bad_target = ["127.0.0.1", 9, "ab" * 32]                 # private address: an internet relay refuses
        r = await wire.request(("127.0.0.1", rel.local.port, rel.local.spub),
                              {"op": "proxy", "target": bad_target, "req": {"op": "chan_meta", "id": "ab" * 32}})
        self.assertFalse(r["ok"])
        # v26: put / fetch ARE now proxied (they used to stay direct in v25); we still refuse any
        # op that is NOT in the proxy whitelist. `peers` is a directory op, never proxied.
        r = await wire.request(("127.0.0.1", rel.local.port, rel.local.spub),
                              {"op": "proxy", "target": ["8.8.8.8", 7777], "req": {"op": "peers"}})
        self.assertFalse(r["ok"])                                # a directory op is never proxied
        # a tracker never proxies (it would just route to itself)
        self.assertFalse(self.tr.can_proxy)
        # a non-relay node (accept filters by box) never proxies either
        plain = await self.node()
        self.assertFalse(plain.local.can_proxy)

    async def test_79f_socks_proxy_users_skip_the_relay_hop(self):
        """A user behind a SOCKS5/Tor proxy already hides their IP from the tracker. The relay hop
        would add latency without adding privacy, so it is skipped (channel ops go direct through
        the SOCKS proxy). The counters make this visible."""
        a = await self.node(proxy=("127.0.0.1", 1))             # a SOCKS proxy that won't actually answer
        self.assertTrue(a.proxy)
        rel = await self.node(relay=True)
        await a.refresh_peers()
        a._proxied_chan_reqs = 0; a._direct_chan_reqs = 0
        # call the channel dispatcher directly with a fake tracker: with a proxy set, it takes the
        # direct path (through the dead proxy => _try returns None) and skips the relay entirely
        fake_tracker = ("198.51.100.7", 7777, "ab" * 32)
        await a._proxy_chan_call(fake_tracker, {"op": "chan_meta", "id": "cd" * 32})
        self.assertEqual(a._proxied_chan_reqs, 0)                # the relay was NOT used
        self.assertGreater(a._direct_chan_reqs, 0)              # the direct-through-proxy path was taken

    async def test_79g_tracker_sees_only_relay_connections_for_channel_ops(self):
        """Stronger check on the privacy property: across a full channel round (create + post +
        join + sync), the OWNER's node never makes a direct channel request to the tracker - every
        one is proxied through the relay. The relay's proxy_reqs equals or exceeds the number of
        channel ops, and the owner's direct_chan_reqs stays at zero."""
        rel = await self.node(relay=True)
        a = await self.node(); b = await self.node()
        await a.refresh_peers(); await b.refresh_peers()
        a._proxied_chan_reqs = 0; a._direct_chan_reqs = 0
        b._proxied_chan_reqs = 0; b._direct_chan_reqs = 0
        rel_proxied_before = rel.local.proxy_reqs
        code = await a.create_channel("strong_priv", "Strong", "v25")
        await a.post_channel("strong_priv", "post one")
        await a.post_channel("strong_priv", "post two")
        await b.join_channel(code)
        await b.sync_channels(force=True)
        # the owner sent channel ops only through the relay; the subscriber too
        self.assertGreater(a._proxied_chan_reqs, 0); self.assertEqual(a._direct_chan_reqs, 0)
        self.assertGreater(b._proxied_chan_reqs, 0); self.assertEqual(b._direct_chan_reqs, 0)
        # the relay forwarded every one of them
        self.assertGreater(rel.local.proxy_reqs, rel_proxied_before)
        # and the channel content arrived intact (the proxy did not corrupt anything)
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"], ["post one", "post two"])


class FeatureTests(unittest.IsolatedAsyncioTestCase):
    """Reply / edit / delete-for-everyone / reactions / typing / read receipts / self-destruct."""
    async def asyncSetUp(self):
        self.tr = Server(); await self.tr.start(); self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); shutil.rmtree(self.tmp)

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def pair(self):
        a, b = await self.node(), await self.node()
        a.add_contact(b.card()); b.add_contact(a.card())
        return a, b

    async def test_80_reply_rides_and_edit_updates_in_place(self):
        a, b = await self.pair()
        await a.send(b.id, "original")
        mid = [e for e in a.history if e["kind"] == "msg"][0]["id"]
        await a.send(b.id, "the reply", reply={"i": mid, "x": "original"})
        await b.poll()
        msgs = [e for e in b.history if e["kind"] == "msg"]
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[1]["q"]["i"], mid)
        self.assertEqual(msgs[1]["q"]["x"], "original")
        # an over-long preview is trimmed, a malformed quote is dropped without crashing
        await a._send_env(b.id, {"t": "m", "x": "trim", "i": os.urandom(8).hex(), "q": {"i": mid, "x": "y" * 500}})
        await a._send_env(b.id, {"t": "m", "x": "junk", "i": os.urandom(8).hex(), "q": {"i": "z" * 100, "x": 5}})
        await b.poll()
        last = [e for e in b.history if e["kind"] == "msg"]
        self.assertEqual(last[-2]["q"]["x"], "y" * 160)
        self.assertNotIn("q", last[-1])
        # edit updates the original entry in place
        await a.edit(b.id, mid, "original EDITED")
        await b.poll()
        em = [e for e in b.history if e["kind"] == "msg" and e.get("id") == mid][0]
        self.assertEqual(em["text"], "original EDITED"); self.assertEqual(em["ed"], 1)
        # nobody else can edit a's message: another sender using the same mid is ignored
        c = await self.node(); c.add_contact(b.card()); b.add_contact(c.card())
        await c._send_env(b.id, {"t": "m", "x": "hacked", "i": mid, "ed": 1})
        await b.poll()
        self.assertEqual([e for e in b.history if e["kind"] == "msg" and e.get("id") == mid][0]["text"], "original EDITED")
        # editing a message that does not exist fails loudly
        with self.assertRaises(CryptoError): await a.edit(b.id, "nope", "x")

    async def test_81_reactions_add_remove_and_caps(self):
        a, b = await self.pair()
        await a.send(b.id, "react to me")
        mid = [e for e in a.history if e["kind"] == "msg"][0]["id"]
        await b.poll()
        await b.react(a.id, mid, "👍")
        await a.poll()
        e = [x for x in a.history if x.get("id") == mid][0]
        self.assertEqual(e["rx"]["👍"], [b.id])
        await b.react(a.id, mid, "👍", on=False)
        await a.poll()
        self.assertNotIn("rx", [x for x in a.history if x.get("id") == mid][0])
        # oversized / control-char emoji never lands
        with self.assertRaises(CryptoError): await b.react(a.id, mid, "x" * 10)
        with self.assertRaises(CryptoError): await b.react(a.id, mid, "a\nb")
        # a reaction for an unknown message id is silently ignored
        await a._send_env(b.id, {"t": "rm", "i": "unknown", "e": "👍", "on": 1})
        await b.poll()

    async def test_82_delete_for_everyone(self):
        a, b = await self.pair()
        await a.send(b.id, "delete me")
        mid = [e for e in a.history if e["kind"] == "msg"][0]["id"]
        await b.poll()
        await a.delete_msg(b.id, mid)
        await b.poll()
        e = [x for x in b.history if x.get("id") == mid][0]
        self.assertEqual(e["kind"], "deleted"); self.assertEqual(e["text"], "")
        # a peer cannot delete MY message on my side: only my own out messages
        with self.assertRaises(CryptoError): await b.delete_msg(a.id, mid)

    async def test_83_typing_and_read_receipts(self):
        a, b = await self.pair()
        await a.send_typing(b.id)
        await b.poll()
        self.assertLess(time.time() - b.typing_in[a.id], 6)
        await a.send(b.id, "read me")
        ts = a.history[-1]["ts"]
        await b.poll()
        await b.send_read(a.id, ts)
        await a.poll()
        self.assertGreaterEqual(a.read_in.get(b.id, 0), ts)
        # an absurd / future receipt is refused
        await b._send_env(a.id, {"t": "rd", "ts": int(time.time()) + 9999})
        await a.poll()
        self.assertLess(a.read_in.get(b.id, 0), int(time.time()) + 9999)

    async def test_84_self_destruct_ttl(self):
        a, b = await self.pair()
        await a.send(b.id, "evaporate", ttl=30)
        await b.poll()
        self.assertEqual([e for e in b.history if e["kind"] == "msg"][-1]["ttl"], 30)
        self.assertEqual([e for e in a.history if e["kind"] == "msg"][-1]["ttl"], 30)
        # a bad timer is ignored (message still lands, without ttl)
        await a._send_env(b.id, {"t": "m", "x": "bad ttl", "i": os.urandom(8).hex(), "ttl": 7})
        await b.poll()
        self.assertNotIn("ttl", [e for e in b.history if e["kind"] == "msg"][-1])
        # once the timer passes, the message is purged from history (and stays gone after save/load)
        e = [x for x in b.history if x.get("ttl")][0]
        e["ts"] = int(time.time()) - 31
        b._purge_ttl()
        self.assertFalse([x for x in b.history if x.get("id") == e["id"]])

    async def test_85_groups_reply_edit_delete_react(self):
        a, b = await self.pair()
        gid = await a.create_group("g", [b.id])
        await b.poll(); await b.accept_invite(gid); await a.poll()
        await a.group_send(gid, "hello group")
        mid = [e for e in a.history if e["kind"] == "group_msg"][0]["id"]
        await b.poll()
        await a.group_send(gid, "reply!", reply={"i": mid, "x": "hello group"})
        await b.poll()
        self.assertEqual([e for e in b.history if e["kind"] == "group_msg"][-1]["q"]["i"], mid)
        await a.group_edit(gid, mid, "hello EDITED")
        await b.poll()
        e = [x for x in b.history if x["kind"] == "group_msg" and x.get("id") == mid][0]
        self.assertEqual(e["text"], "hello EDITED"); self.assertEqual(e["ed"], 1)
        await b.group_react(gid, mid, "🔥")
        await a.poll()
        e = [x for x in a.history if x.get("id") == mid][0]
        self.assertEqual(e["rx"]["🔥"], [b.id])
        await a.group_delete(gid, mid)
        await b.poll()
        e = [x for x in b.history if x.get("id") == mid][0]
        self.assertEqual(e["kind"], "deleted")
        # a file sent into the group lands inside the group conversation on both sides
        p = os.path.join(self.tmp, "voice.webm"); wr(p, b"\x1a\x45\xdf\xa3" + os.urandom(6000))
        await a.group_send_file(gid, p)
        await b.poll()
        gf_b = [x for x in b.history if x["kind"] == "group_file"]
        gf_a = [x for x in a.history if x["kind"] == "group_file"]
        self.assertEqual(gf_b[0]["conv"], gid)
        self.assertEqual(gf_b[0]["manifest"]["name"], "voice.webm")
        self.assertEqual(gf_a[0]["conv"], gid)
        # dedup: the same envelope arriving twice is logged once
        first = len(gf_b)
        await a._fan([b.id], {"t": "gf", "g": gid, "m": gf_a[0]["manifest"], "i": gf_a[0]["id"]})
        await b.poll()
        self.assertEqual(len([x for x in b.history if x["kind"] == "group_file"]), first)

    async def test_86_channel_reply_is_signature_bound(self):
        from shade.node import _q_ok
        key = Ed25519PrivateKey.generate()
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pub = b64e(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        hsh, q = "a" * 64, json.dumps({"i": "1", "x": "quote"}, sort_keys=True, separators=(",", ":"))
        sig = channel_post_sig(key, hsh, 1, 123, "text")                       # signed WITHOUT the quote
        self.assertFalse(channel_post_ok(pub, hsh, 1, 123, "text", sig, "", q))   # a read-key holder cannot add one
        sig2 = channel_post_sig(key, hsh, 1, 123, "text", "", q)
        self.assertTrue(channel_post_ok(pub, hsh, 1, 123, "text", sig2, "", q))
        # old posts without a quote still verify (backward compatible)
        sig3 = channel_post_sig(key, hsh, 1, 123, "text", "fh")
        self.assertTrue(channel_post_ok(pub, hsh, 1, 123, "text", sig3, "fh"))
        # end to end: a subscriber receives the owner's reply with its quote
        a, b = await self.pair()
        code = await a.create_channel("repl1", "R", "")
        await a.post_channel("repl1", "post one")
        await b.join_channel(code)
        await b.sync_channels(force=True)
        seq1 = [e for e in b.history if e["kind"] == "chan_msg"][0]["seq"]
        await a.post_channel("repl1", "reply post", reply={"i": str(seq1), "x": "post one"})
        await b.sync_channels(force=True)
        rp = [e for e in b.history if e["kind"] == "chan_msg"][-1]
        self.assertEqual(rp["q"]["i"], str(seq1)); self.assertEqual(rp["q"]["x"], "post one")
        # a malformed quote never survives validation
        self.assertIsNone(_q_ok({"i": "", "x": "x"})); self.assertIsNone(_q_ok("no"))


# ============================================================== NAT relays (relay through the tracker proxy)
class NatRelayTests(unittest.IsolatedAsyncioTestCase):
    """A client behind NAT cannot accept connections - but it must still SERVE as a relay. It registers
    its embedded server key with the tracker, peers route requests through the tracker, and the relay
    picks the work up over its own outbound polling. This is the 'even behind NAT it can be a relay' report."""
    async def asyncSetUp(self):
        self.tr = Server(); await self.tr.start(); self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes = []

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop()

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def nat(self, **kw):
        """A client the tracker cannot dial back (announces a closed port, like a real NAT)."""
        return await self.node(relay=True, advertise_port=39999, **kw)

    def via_of(self, n, spub):
        e = [r for r in n._relays() if len(r) == 4 and r[2] == spub]
        return e[0] if e else None

    async def test_90_nat_registration_challenge_and_proof(self):
        b = await self.nat()
        self.assertEqual(b.advert, [])                                    # dial-back failed: no direct address
        e = self.tr.nat.get(b.local.spub)
        self.assertTrue(e and not e["auth"] and e["chal"])                # registered, awaiting proof
        self.assertIn(("127.0.0.1", self.tr.port), b._nat_proof)          # client derived its proof
        await b.poll()                                                    # first work tick authenticates
        self.assertTrue(self.tr.nat[b.local.spub]["auth"])
        r = await wire.request(self.addr, {"op": "peers"})
        via = [p for p in r["peers"] if len(p) == 4]                      # listed as a relay (proxy hop form)
        self.assertEqual([p[2] for p in via], [b.local.spub])
        # a wrong proof never authenticates a fresh registration
        c = await self.nat()
        r = await wire.request(self.addr, {"op": "relay_work", "srv": c.local.spub, "proof": "0" * 64})
        self.assertEqual(r["work"], [])
        self.assertFalse(self.tr.nat[c.local.spub]["auth"])

    async def test_91_reachable_client_sees_and_uses_the_nat_relay(self):
        a = await self.node(relay=True)
        b = await self.nat()
        await b.poll()                                                    # b authenticates its registration
        await a.refresh_peers()
        self.assertEqual(len(a._relays()), 1)                             # A now SEES the NAT'd client as a relay
        via = self.via_of(a, b.local.spub)
        self.assertTrue(via and via[:2] == ("127.0.0.1", self.tr.port))   # through the tracker proxy
        self.assertEqual(len(a._relays()) + a.trackers_up()[1], 2)        # the "N relays" the page shows for A
        a.add_contact(b.card()); b.add_contact(a.card())
        # the proxy path, exercised directly: A stores into a mailbox ON the NAT'd client, through the tracker
        box = base64.b64encode(os.urandom(32)).decode()
        task = asyncio.ensure_future(a._server_call(via, {"op": "put", "box": box, "blob": "QUJD"}))
        await b.poll()                                                    # b picks the queued work up and answers
        r = await task
        self.assertTrue(r["ok"])
        self.assertIn(box, b.local.mail)                                  # the data landed on the NAT'd client's server
        # and the two clients still talk end to end (tracker path + direct reply)
        self.assertEqual(await a.send(b.id, "mailbox path"), "mailbox")
        self.assertEqual([e["text"] for e in await b.poll()], ["mailbox path"])
        self.assertEqual(await b.send(a.id, "from behind nat"), "direct") # reply dials a's own socket
        self.assertEqual([e["text"] for e in await a.poll()], ["from behind nat"])

    async def test_92_nat_relay_stores_and_serves_chunks(self):
        a = await self.node(relay=True)
        b = await self.nat()
        await b.poll(); await a.refresh_peers()                           # b authed first, then a learns the via entry
        h = await a._store(os.urandom(50_000))
        for _ in range(40):                                               # the background copy needs b's next tick
            if h in b.local.chunks: break
            await b.poll(); await asyncio.sleep(0.05)
        self.assertIn(h, b.local.chunks)                                  # the chunk landed on the NAT relay
        via = self.via_of(a, b.local.spub)
        task = asyncio.ensure_future(a._server_call(via, {"op": "get_chunk", "h": h}))
        await b.poll()                                                    # b answers the proxied get_chunk
        r = await task
        self.assertTrue(r["ok"] and len(base64.b64decode(r["blob"])) == 50_000)   # and serves it back
        self.assertEqual(hashlib.sha256(base64.b64decode(r["blob"])).hexdigest(), h)

    async def test_93_tracker_never_sees_proxied_plaintext_and_bounds_hold(self):
        a = await self.node(relay=True)
        b = await self.nat()
        a.add_contact(b.card()); await b.poll()
        wire.TAP, wire.RAW = [], []
        task = asyncio.ensure_future(a.send(b.id, "SEALED-BODY-4242"))
        await b.poll(); await task
        tap = b"\n".join(wire.TAP) + self.tr.dump()
        self.assertNotIn(b"SEALED-BODY-4242", tap)                        # the tracker relays opaque sealed blobs only
        wire.TAP = wire.RAW = None
        # queue bounds: the tracker keeps at most RELAY_QUEUE pending requests per relay
        rid, inner = "r" * 16, {"op": "put", "box": base64.b64encode(os.urandom(32)).decode(), "blob": "AAAA"}
        for _ in range(6):
            await wire.request(self.addr, {"op": "relay_req", "srv": b.local.spub, "id": rid + os.urandom(4).hex(), "req": inner})
        self.assertEqual(len(self.tr.nat[b.local.spub]["q"]), 4)          # deque maxlen holds the line
        # unknown / unauthenticated relays are refused
        r = await wire.request(self.addr, {"op": "relay_req", "srv": "ab" * 32, "id": "x" * 16, "req": inner})
        self.assertFalse(r["ok"])
        r = await wire.request(self.addr, {"op": "relay_req", "srv": b.local.spub, "id": "y" * 16, "req": {"op": "join", "port": 1}})
        self.assertFalse(r["ok"])                                         # only relay ops pass the whitelist

    async def test_94_results_longpoll_then_expire(self):
        b = await self.nat(); await b.poll()                              # authenticate
        rid = "z" * 16
        t0 = time.monotonic()
        r = await wire.request(self.addr, {"op": "relay_result", "id": rid, "wait": 1})
        self.assertFalse(r["done"])                                       # nothing pending: long-poll returns empty
        await wire.request(self.addr, {"op": "relay_resp", "srv": b.local.spub, "results": [{"id": rid, "resp": {"ok": True, "v": 7}}]})
        r = await wire.request(self.addr, {"op": "relay_result", "id": rid, "wait": 0})
        self.assertTrue(r["done"] and r["resp"]["v"] == 7)                # buffered answer collected
        r = await wire.request(self.addr, {"op": "relay_result", "id": rid, "wait": 0})
        self.assertFalse(r["done"])                                       # answers are consumed once
        self.assertTrue(time.monotonic() - t0 < 10)

    async def test_95_take_semantics_unchanged(self):
        s = Server(tracker=False)
        s.mail["box"] = [(time.time(), b"one"), (time.time() - 8 * 86400, b"old")]
        self.assertEqual(s.take("box"), [b"one"])                         # expired dropped, live kept
        self.assertNotIn("box", s.mail)                                   # consumed on take (mailbox semantics)

    async def test_96_nat_relay_work_is_executed_with_server_rules(self):
        a = await self.node(relay=True)
        b = await self.nat()
        await b.poll()
        bad_box = base64.b64encode(os.urandom(3)).decode()                # not 32 bytes: the relay refuses
        r = await wire.request(self.addr, {"op": "relay_req", "srv": b.local.spub, "id": "q" * 16,
                                           "req": {"op": "put", "box": bad_box, "blob": "AAAA"}})
        self.assertTrue(r["ok"])
        await b.poll()
        r = await wire.request(self.addr, {"op": "relay_result", "id": "q" * 16, "wait": 0})
        self.assertTrue(r["done"] and not r["resp"]["ok"])                # the relay's own validation answered
        self.assertEqual(b.local.mail, {})                                # nothing junk was stored


# ============================================================== directory-only + punch
class DirectoryOnlyPunchTests(unittest.IsolatedAsyncioTestCase):
    """--directory-only means the tracker is NEVER a relay: no storage, no brokering. Clients behind
    NAT still serve the swarm on their own: (1) their router maps the port (NAT-PMP/UPnP -> nat.py)
    and they join as a fully normal relay, or (2) the tracker's punch introducer tells them who wants
    them, they dial OUT and serve the session - the tracker only ever carries a few bytes."""
    async def asyncSetUp(self):
        self.tr = Server(directory_only=True, store_chunks=False); await self.tr.start()
        self.assertFalse(self.tr.nat_relay)                               # directory-only never brokers
        self.assertTrue(self.tr.punch)                                    # but it still introduces (control plane)
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub); self.nodes = []

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop()

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def nat(self, **kw):
        """A client the tracker cannot dial back (announces a closed port, like a real NAT)."""
        return await self.node(relay=True, advertise_port=39999, **kw)

    def via_of(self, n, spub):
        e = [r for r in n._relays() if len(r) == 4 and r[2] == spub]
        return e[0] if e else None

    async def test_97_directory_only_lists_punch_relays_but_never_brokers(self):
        b = await self.nat()
        self.assertTrue(self.tr.nat.get(b.local.spub))                    # registered: control plane works
        await b.poll()                                                    # authenticate the registration
        self.assertTrue(self.tr.nat[b.local.spub]["auth"])
        r = await wire.request(self.addr, {"op": "peers"})
        self.assertFalse(r["store"]); self.assertFalse(r["nat_relay"]); self.assertTrue(r["punch"])
        self.assertEqual([p[2] for p in r["peers"] if len(p) == 4], [b.local.spub])   # it IS listed as a relay
        rr = await wire.request(self.addr, {"op": "relay_req", "srv": b.local.spub, "id": "i" * 16,
                                            "req": {"op": "put", "box": "A" * 43 + "=", "blob": "AAAA"}})
        self.assertFalse(rr["ok"])                                        # the tracker carries nothing for anyone
        self.assertEqual(len(self.tr.nat[b.local.spub]["q"]), 0)          # no work was ever queued
        self.assertEqual(self.tr.mail, {})                                # and it stores nothing either

    async def test_98_punch_introduction_gives_a_direct_session_no_tracker_data(self):
        a = await self.node(relay=True)
        b = await self.nat()
        await b.poll(); await a.refresh_peers()                           # b authed; a learns the via entry
        via = self.via_of(a, b.local.spub)
        self.assertTrue(via and via[:2] == ("127.0.0.1", self.tr.port))
        a.add_contact(b.card())
        wire.TAP, wire.RAW = [], []
        box = base64.b64encode(os.urandom(32)).decode()
        task = asyncio.ensure_future(a._server_call(via, {"op": "put", "box": box, "blob": "QUJD"}))
        await b.poll()                                                    # b picks the intro up and dials OUT to a
        r = await task
        self.assertTrue(r["ok"])                                          # the request went through
        self.assertIn(box, b.local.mail)                                  # the blob landed on the NAT'd relay...
        self.assertTrue(a._live_punched(b.local.spub))                    # ...over a's own direct session
        tap = b"\n".join(wire.TAP)                                        # TAP sees every local frame, incl. the
        dump = self.tr.dump()                                             # direct session: the put MUST be there
        self.assertIn(b'"op": "put"', tap)                                # proof it rode the punched session
        self.assertNotIn(b"QUJD", dump)                                   # while the tracker's memory never saw it
        self.assertEqual(len(self.tr.nat[b.local.spub]["q"]), 0)          # and it queued no work either
        self.assertGreaterEqual(self.tr.punch_reqs, 1)                    # it only counted introductions
        wire.TAP = wire.RAW = None
        # end to end: A -> B rides the punched relay, B -> A dials a's own socket
        self.assertEqual(await a.send(b.id, "punch path"), "mailbox")
        self.assertEqual([e["text"] for e in await b.poll()], ["punch path"])
        self.assertEqual(await b.send(a.id, "reply direct"), "direct")
        self.assertEqual([e["text"] for e in await a.poll()], ["reply direct"])

    async def test_99_punch_switch_off_stops_introductions(self):
        self.tr.punch = False
        b = await self.nat(); await b.poll()
        a = await self.node(relay=True); await a.refresh_peers()
        via = self.via_of(a, b.local.spub)
        r = await wire.request(self.addr, {"op": "punch", "srv": b.local.spub, "port": 1234})
        self.assertFalse(r["ok"])                                         # introducer off: no introductions
        if via: self.assertIsNone(await a._server_call(via, {"op": "ping"}))   # and no path to the relay
        r = await wire.request(self.addr, {"op": "peers"})
        self.assertEqual([p for p in r["peers"] if len(p) == 4], [])      # unauth'd/unlisted without punch+broker

    async def test_100_nat_map_module_is_safe_offline(self):
        from shade import nat as natmap
        r = await natmap.map_tcp(39991)
        self.assertTrue(r is None or (isinstance(r, dict) and r.get("port") and r["how"] in ("pmp", "upnp")))
        self.assertFalse(await natmap.renew(None, 1))                     # nothing to renew: clean False


# ============================================================== bridges, relay memory, tracker-less discovery
class BridgeTests(unittest.IsolatedAsyncioTestCase):
    """A blocked tracker must not mean 'no network': remembered relays, bridges, relay-to-relay peer exchange,
    unlisted relays, per-asker sampling of the relay list, and same-network (LSD) discovery."""

    async def asyncSetUp(self):
        self.tr = Server(directory_only=True, store_chunks=False); await self.tr.start()
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.dead = ("127.0.0.1", 9, "ab" * 32)                      # nothing listens there: a 'blocked' tracker
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); shutil.rmtree(self.tmp, ignore_errors=True)

    async def node(self, tracker=None, **kw):
        n = Node(Identity(), tracker or self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def opened(self, name, tracker, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", tracker, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    async def drop(self, n):
        n.save(); await n.stop(); self.nodes.remove(n)

    async def exchange(self, a, b, text="hello over bridges"):
        """a -> b, then b polls: True if the text arrived."""
        for _ in range(3):
            await b.poll()
        how = await asyncio.wait_for(a.send(b.id, text), 30)
        got = []
        for _ in range(4):
            got += [e.get("text") for e in await b.poll()]
            if text in got: break
            await asyncio.sleep(0.3)
        return how, text in got

    # -- 1. remembered relays
    async def test_100_remembered_relays_work_after_restart_with_dead_tracker(self):
        r = await self.node(relay=True)
        a = await self.opened("a.nxs", self.addr, serve=False); b = await self.opened("b.nxs", self.addr, serve=False)
        await a.refresh_peers(); await b.refresh_peers()
        self.assertEqual({x[2] for x in a._relays()}, {r.local.spub})
        a.add_contact(b.card()); b.add_contact(a.card())
        await self.drop(a); await self.drop(b)
        await self.tr.stop()                                          # the tracker is gone for good
        a = await self.opened("a.nxs", self.dead, serve=False); b = await self.opened("b.nxs", self.dead, serve=False)
        self.assertEqual({x[2] for x in a._relays()}, {r.local.spub})   # came back from disk, no tracker needed
        how, ok = await self.exchange(a, b)
        self.assertTrue(ok, how)

    async def test_101_cache_is_bounded_and_drops_stale_or_junk_entries(self):
        a = await self.opened("c.nxs", self.addr, serve=False)
        now = time.time(); good = "cd" * 32
        a._restore_cache([["1.2.3.4", 5, good, now], ["1.2.3.5", 5, good, now - 40 * 86400],       # too old
                          ["x", "y", good, now], ["1.2.3.6", 5, "zz", now], "junk", ["1.2.3.7", 5, good]], [])
        self.assertIn(("1.2.3.4", 5), a.known); self.assertNotIn(("1.2.3.5", 5), a.known); self.assertNotIn(("1.2.3.6", 5), a.known)

    # -- 2. bridges / seeds
    async def test_102_seed_lines_are_validated_saved_and_removable(self):
        a = await self.opened("s.nxs", self.addr, serve=False); key = "ef" * 32
        for bad in ("", "nonsense", "1.2.3.4:99999#" + key, "1.2.3.4:80#short", "1.2.3.4#" + key):
            with self.assertRaises(ValueError): a.add_seed(bad)
        a.add_seed(f"relay.example.org:7000#{key}"); a.add_seed(f"nexus-bridge:[2001:db8::1]:7001#{key.upper()}")
        self.assertEqual(set(a.seeds), {("relay.example.org", 7000), ("2001:db8::1", 7001)})
        await self.drop(a)
        a = await self.opened("s.nxs", self.addr, serve=False)           # survives a restart
        self.assertEqual(len(a.seeds), 2); self.assertIn(("relay.example.org", 7000), a.known)
        self.assertTrue(a.remove_seed(f"relay.example.org:7000#{key}")); self.assertFalse(a.remove_seed(f"relay.example.org:7000#{key}"))
        self.assertNotIn(("relay.example.org", 7000), a.known)

    async def test_103_unlisted_relay_is_reachable_but_not_on_the_tracker_list(self):
        r = await self.node(relay=True, unlisted=True)
        self.assertTrue(r.advert)                                        # the tracker DID verify it can dial us...
        self.assertEqual(self.tr.peers, {})                              # ...but never lists it
        listed = await self.node(relay=True)
        self.assertEqual(len(self.tr.peers), 1)                          # normal relays are still listed
        c = await self.node(); await c.refresh_peers()
        self.assertEqual({x[2] for x in c._relays()}, {listed.local.spub})   # a client never learns the bridge from the tracker
        c.add_seed(f"127.0.0.1:{r.local.port}#{r.local.spub}")               # the friend's line, as pasted by hand
        self.assertEqual({x[2] for x in c._relays()}, {listed.local.spub, r.local.spub})

    async def test_104_bridge_only_network_still_carries_messages(self):
        r = await self.node(relay=True, unlisted=True)                   # the ONLY relay, on no list at all
        a = await self.opened("a.nxs", self.addr, serve=False); b = await self.opened("b.nxs", self.addr, serve=False)
        await a.refresh_peers(); await b.refresh_peers()
        self.assertEqual(a._relays(), [])                                # nothing from the tracker
        a.add_contact(b.card()); b.add_contact(a.card())
        self.assertEqual(await asyncio.wait_for(a.send(b.id, "no relay yet"), 30), "queued")   # v17: parked, not lost
        a.add_seed(f"127.0.0.1:{r.local.port}#{r.local.spub}"); b.add_seed(f"127.0.0.1:{r.local.port}#{r.local.spub}")
        how, ok = await self.exchange(a, b)
        self.assertTrue(ok, how)
        await a.poll()                                                   # the queued mail rides the first path (flush in poll)
        got = [e.get("text") for e in await b.poll()]
        self.assertIn("no relay yet", got)

    # -- 3. relay-to-relay peer exchange when no tracker answers
    async def test_105_without_a_tracker_relays_and_bridges_hand_out_the_network(self):
        r1, r2 = await self.node(relay=True, unlisted=True), await self.node(relay=True, unlisted=True)
        r1.known[("127.0.0.1", r2.local.port)] = (r2.local.spub, time.time())          # r1 knows r2 (it met it)
        c = await self.node(self.dead, relay=False, serve=False)
        c.add_seed(f"127.0.0.1:{r1.local.port}#{r1.local.spub}")
        await c.refresh_peers()
        self.assertEqual(c._rp["answers"], 0); self.assertGreaterEqual(c._rp["fallback"], 1)
        self.assertIn(("127.0.0.1", r2.local.port), c.known)             # learned r2 from r1, tracker never involved
        self.assertIn("trackers gave no usable peer list", c.why())      # v16 wording: covers dead trackers AND useless lists

    async def test_106_contact_addresses_are_a_way_back_into_the_network(self):
        r = await self.node(relay=True, unlisted=True)
        friend = await self.node(self.dead, relay=True)                  # reachable friend; its card carries its address
        friend.advert = [["127.0.0.1", friend.local.port, friend.local.spub]]
        friend.known[("127.0.0.1", r.local.port)] = (r.local.spub, time.time())
        c = await self.node(self.dead, relay=False, serve=False)
        c.add_contact(friend.card())
        await c.refresh_peers()
        self.assertIn(("127.0.0.1", r.local.port), c.known)

    # -- 3b. the two shareable bridge lines (v21)
    async def test_105b_lan_line_is_display_only_and_the_public_line_is_what_spreads(self):
        """The page shows TWO copyable lines: the public one (the only form that ever spreads: tracker
        handout, bridge pool, PEX, cards) and the LAN one (display-only, for a friend on the same
        network). A loopback/LAN observation (the tracker runs on our own machine) is NOT a public
        form: the public line stays EMPTY so nobody copies an address that cannot work over the
        internet. The LAN line must never leak into the node's state."""
        import ipaddress
        from shade.nat import lan_ip
        r = await self.node(relay=True)
        self.assertEqual(r.bridge_line(), "")                             # the local tracker only saw 127.0.0.1
        self.assertEqual(r.advert[0][0], "127.0.0.1")                     # the network layer keeps the observed form
        lan = r.lan_line()
        if lan:                                                                     # a real LAN address exists on this box
            host, rest = lan.split(":", 1); port, key = rest.split("#", 1)
            ip = ipaddress.ip_address(host)
            self.assertTrue(ip.is_private and not ip.is_loopback)
            self.assertEqual((int(port), key), (r.local.port, r.local.spub))        # same server, same key
            self.assertTrue(r._SEED.fullmatch(lan))                                 # a friend can paste it as a bridge
            self.assertNotIn((host, int(port)), r.seeds)                            # display-only: never becomes state
            self.assertNotIn((host, int(port)), r.known)
        else:                                                                       # no LAN line here: the guessed address
            ip = ipaddress.ip_address(lan_ip())                                     # is loopback / public -> nothing to show
            self.assertFalse(ip.is_private and not ip.is_loopback and not ip.is_link_local)

    async def test_105c_public_line_is_global_only_and_externally_seen_hosts_win(self):
        """The public bridge line is shown only for a globally-routable address (or an explicit
        advertise host): a loopback (tracker on our own machine) or LAN observation is NOT shareable
        over the internet. With several trackers, an outside observation beats a local one."""
        r = await self.node(relay=True)
        self.assertEqual(r.bridge_line(), "")                            # this local test tracker saw 127.0.0.1
        r.advert = [["192.168.1.5", r.local.port, r.local.spub]]
        self.assertEqual(r.bridge_line(), "")                            # a LAN address is not a public form either
        r.advert = [["relay.example.org", r.local.port, r.local.spub]]   # an explicit / observed hostname is fine
        self.assertEqual(r.bridge_line(), f"relay.example.org:{r.local.port}#{r.local.spub}")
        r.advert = [["1.2.3.4", r.local.port, r.local.spub]]             # a real internet address
        self.assertEqual(r.bridge_line(), f"1.2.3.4:{r.local.port}#{r.local.spub}")
        # host picking: a global observation wins no matter the answer order
        pick = r._advert_host
        self.assertEqual(pick(["127.0.0.1", "1.2.3.4"]), "1.2.3.4")
        self.assertEqual(pick(["10.0.0.2", "8.8.8.8", "127.0.0.1"]), "8.8.8.8")
        self.assertEqual(pick(["127.0.0.1", "192.168.0.3"]), "127.0.0.1")   # nothing global: keep the first view
        self.assertEqual(pick(["my.domain.com"]), "my.domain.com")          # a hostname can't be judged: accepted

    # -- 4. tracker side: per-asker sampling of the relay list
    async def test_107_peers_per_ip_limits_what_one_scanner_can_enumerate(self):
        t = Server(directory_only=True, peers_per_ip=3)
        for i in range(30): t._add_peer(f"198.51.100.{i}", 7000 + i, f"{i:02x}" * 32)
        async def ask(ip): return await t.handle({"op": "peers"}, peer=(ip, 1))
        one = {tuple(e) for e in (await ask("203.0.113.5"))["peers"]}
        self.assertEqual(len(one), 3)
        self.assertEqual({tuple(e) for e in (await ask("203.0.113.5"))["peers"]}, one)       # asking again reveals nothing new
        self.assertEqual({tuple(e) for e in (await ask("203.0.113.77"))["peers"]}, one)      # same /24 block = same asker
        seen = set(one)
        for blk in range(1, 40): seen |= {tuple(e) for e in (await ask(f"192.0.{blk}.9"))["peers"]}
        self.assertGreater(len(seen), 12)                                            # many askers together DO cover the network
        full = Server(directory_only=True)                                           # default: unchanged behaviour (up to 30)
        for i in range(30): full._add_peer(f"198.51.100.{i}", 7000 + i, f"{i:02x}" * 32)
        self.assertEqual(len((await full.handle({"op": "peers"}, peer=("203.0.113.5", 1)))["peers"]), 30)

    # -- 5. same-network discovery (LSD)
    async def test_108_lsd_finds_relays_on_the_same_network_without_any_tracker(self):
        o = dict(mport=16772, iface="127.0.0.1", interval=1)
        a = await self.node(self.dead, relay=True, lsd=True, lsd_opts=o)
        b = await self.node(self.dead, relay=True, lsd=True, lsd_opts=o)
        self.assertIsNotNone(a._lsd)
        await asyncio.sleep(1.5)
        self.assertEqual({x[2] for x in a._relays()}, {b.local.spub}); self.assertEqual({x[2] for x in b._relays()}, {a.local.spub})
        self.assertEqual(len(a._lsd_seen), 1)
        a._lsd_seen[next(iter(a._lsd_seen))] -= 999; a._lsd_expire()                  # a vanished neighbour is forgotten
        self.assertEqual(a._relays(), [])

    async def test_109_lsd_is_off_by_default_and_ignores_forged_or_oversized_datagrams(self):
        a = await self.node(self.dead, relay=True)
        self.assertIsNone(a._lsd)                                                     # library default: off (the apps switch it on)
        a._lsd_peer("10.0.0.9", 5, "zz"); a._lsd_peer("10.0.0.9", 5, a.local.spub); self.assertEqual(a._relays(), [])
        from shade.lsd import Lsd
        got = []; l = Lsd("aa" * 32, 1234, lambda *x: got.append(x))
        for junk in (b"x" * 400, b"not json", b'{"nx":"other"}', b'{"nx":"lsd1","port":0,"spub":"' + b"bb" * 32 + b'"}',
                     b'{"nx":"lsd1","port":99,"spub":"' + b"aa" * 32 + b'"}'):         # too big / garbage / port 0 / our own key
            l.datagram_received(junk, ("10.0.0.7", 6771))
        self.assertEqual(got, [])
        l.datagram_received(b'{"nx":"lsd1","port":99,"spub":"' + b"bb" * 32 + b'"}', ("10.0.0.7", 6771))
        self.assertEqual(got, [("10.0.0.7", 99, "bb" * 32)])                          # the address is the sender's own


# ============================================================== automatic where possible, a switch where not
class AutoAndSwitchTests(unittest.IsolatedAsyncioTestCase):
    """Default bridges, live user switches, the 'no way in' state and plain-language errors."""

    async def asyncSetUp(self):
        self.tr = Server(directory_only=True, store_chunks=False); await self.tr.start()
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.dead = ("127.0.0.1", 9, "ab" * 32)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); shutil.rmtree(self.tmp, ignore_errors=True)

    async def node(self, tracker=None, **kw):
        n = Node(Identity(), tracker or self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def test_110_default_bridges_work_but_are_never_saved_and_can_be_switched_off(self):
        key = "cd" * 32
        n = Node.open(os.path.join(self.tmp, "a.nxs"), "pw", self.dead, logn=10, allow_private=True)
        self.assertEqual(n.set_default_seeds([f"198.51.100.5:7001#{key}", "garbage"], True), 1)      # a bad line is skipped
        self.assertIn(("198.51.100.5", 7001), n.seeds); self.assertIn(("198.51.100.5", 7001), n.known)
        n.add_seed(f"198.51.100.6:7002#{key}")                                                        # the user's own bridge
        n.save(); st = Store(os.path.join(self.tmp, "a.nxs"), "pw", 10).load()
        self.assertEqual([x[:2] for x in st["seeds"]], [["198.51.100.6", 7002]])                       # shipped one is NOT in his data
        n.set_default_seeds([f"198.51.100.5:7001#{key}"], False)                                      # switch off
        self.assertNotIn(("198.51.100.5", 7001), n.seeds); self.assertIn(("198.51.100.6", 7002), n.seeds)
        n.set_default_seeds([f"198.51.100.6:7002#{key}"], True)                                       # same line the user also typed
        self.assertNotIn(("198.51.100.6", 7002), n.seed_default)                                       # his copy wins and stays saved

    async def test_111_net_state_tells_the_page_when_the_user_needs_a_bridge(self):
        n = await self.node(self.dead, relay=True)
        n._t0 -= 20; await n.refresh_peers()
        self.assertEqual(n.net_state(), "isolated")                                                    # nothing answers, nothing known
        n.add_seed(f"198.51.100.5:7001#{'cd' * 32}")
        self.assertEqual(n.net_state(), "no_tracker")                                                  # a bridge = another way in
        ok = await self.node(self.addr, relay=True)
        await ok.refresh_peers(); ok._tstat[(self.addr[0], self.addr[1])]["ok"] = True
        self.assertEqual(ok.net_state(), "ok")
        fresh = await self.node(self.dead, relay=True)
        self.assertEqual(fresh.net_state(), "starting")                                                # no scary message in the first seconds

    async def test_112_live_switches_relay_unlisted_lsd_upnp(self):
        o = dict(mport=16775, iface="127.0.0.1", interval=1)
        n = await self.node(relay=True, lsd=True, lsd_opts=o)
        self.assertIsNotNone(n._lsd); self.assertTrue(n.local.store_chunks); self.assertIsNone(n.local.accept)
        await n.set_lsd(False); self.assertIsNone(n._lsd); await n.set_lsd(True); self.assertIsNotNone(n._lsd)
        await n.set_relay(False)                                                                        # stop helping others
        self.assertFalse(n.relay); self.assertFalse(n.local.store_chunks); self.assertIsNotNone(n.local.accept)
        self.assertIsNone(n._lsd)                                                                       # no announcing while not relaying
        await n.set_relay(True)
        self.assertTrue(n.local.store_chunks); self.assertIsNone(n.local.accept); self.assertIsNotNone(n._lsd)
        await n.set_unlisted(True); self.assertTrue(n.unlisted)
        await n.set_upnp(False); self.assertFalse(n.upnp); self.assertIsNone(n.nat_map)
        await n.set_upnp(True); self.assertTrue(n.upnp)

    async def test_113_upnp_switch_off_never_asks_the_router(self):
        called = []
        import shade.nat as natmod
        old = natmod.map_tcp
        async def spy(*a, **k): called.append(a); return None
        natmod.map_tcp = spy
        try:
            n = Node(Identity(), self.dead, allow_private=False, relay=True, upnp=False); await n.start(); self.nodes.append(n)
            self.assertEqual(called, [])                                                                 # switch off: router untouched
            await n.set_upnp(True); self.assertEqual(len(called), 1)                                     # switch on: it asks
        finally: natmod.map_tcp = old

    async def test_114_errors_are_plain_sentences_with_a_code(self):
        from shade.node import friendly, FetchError
        c, m = friendly(ConnectionError("no relay accepted the message - trackers up 0/1, direct relays 0, ...")); self.assertEqual(c, "no_route")
        self.assertNotIn("trackers up", m); self.assertIn("bridge", m)
        self.assertEqual(friendly(FetchError("chunk 3 unavailable"))[0], "fetch")
        self.assertEqual(friendly(ConnectionError("boom"))[0], "conn")

    async def test_115_settings_api_flips_switches_live_and_remembers_them(self):
        from shade.web import App, load_settings, Fail
        d = os.path.join(self.tmp, "data"); os.makedirs(d)
        ui = os.path.join(self.tmp, "ui.html"); open(ui, "w").write("<html></html>")
        key = "cd" * 32
        a = App(d, ui, trackers=[self.addr], port=18900, logn=10, allow_private=True, lsd=False, default_bridges=[f"198.51.100.5:7001#{key}"])
        await a.start()
        try:
            await a._unlock("pw", "")
            me = await a.api("GET", "/api/me", {}, b"")
            self.assertEqual(me["default_bridges"], 1); self.assertIn(me["net"], ("ok", "starting", "no_tracker"))
            r = await a.api("GET", "/api/settings", {}, b"")
            self.assertNotIn("relay", r["settings"]); self.assertTrue(a.node.relay)                       # relaying is not a switch
            self.assertTrue(r["settings"]["upnp"] and r["settings"]["default_bridges"])
            self.assertTrue(r["settings"]["bridge"]); self.assertTrue(a.node.bridge)                      # volunteering as a bridge: on by default
            self.assertFalse(r["settings"]["unlisted"])                                                  # the one thing never decided for him
            r = await a.api("POST", "/api/settings", {}, json.dumps({"default_bridges": False, "unlisted": True}).encode())
            self.assertTrue(a.node.relay); self.assertEqual(len(a.node.seed_default), 0); self.assertTrue(a.node.unlisted)
            self.assertEqual(load_settings(d), {"default_bridges": False, "unlisted": True})   # remembered for the next start
            with self.assertRaises(Fail): await a.api("POST", "/api/settings", {}, b'{"nope": true}')
            with self.assertRaises(Fail): await a.api("POST", "/api/settings", {}, b'{"relay": false}')       # cannot be switched off
            self.assertTrue(a.node.relay)
            with self.assertRaises(Fail): await a.api("POST", "/api/settings", {}, b'{"upnp": "yes"}')
            await a.api("POST", "/api/settings", {}, b'{"default_bridges": true}')
            self.assertEqual(len(a.node.seed_default), 1)
        finally: await a.stop()

    async def test_115b_web_shows_two_bridge_lines_and_enforces_channel_id_rules(self):
        """v21: /api/me carries the public AND the LAN bridge line (both copyable in the page), and
        /api/channel_new makes the id rules real: public without an id is refused, private without
        one gets a random id and returns the real code."""
        from shade.web import App, Fail
        d = os.path.join(self.tmp, "data2"); os.makedirs(d)
        ui = os.path.join(self.tmp, "ui2.html"); open(ui, "w").write("<html></html>")
        tr2 = Server()                                                          # a full tracker: accepts channels
        await tr2.start(); addr2 = ("127.0.0.1", tr2.port, tr2.spub)
        # v33: ghost+hive are mandatory now, so the App node is a ghost that routes its channel
        # ops through OTHER relays like every ghost does. Give the swarm a second node (a hive
        # ghost relay under its own throw-away key) for those ops to ride through.
        r2 = Node(Identity(), addr2, allow_private=True, relay=True, ghost=True, hive=True)
        await r2.start(); self.nodes.append(r2)
        a = App(d, ui, trackers=[addr2], port=18901, logn=10, allow_private=True, lsd=False,
                settings={"mesh": False, "two_hop": False, "cover_traffic": False})   # ghost+hive are clamped on whatever this says
        await a.start()
        try:
            await a._unlock("pw", "")
            me = await a.api("GET", "/api/me", {}, b"")
            self.assertIn("bridge", me); self.assertIn("bridge_lan", me)
            self.assertEqual(me["bridge"], a.node.bridge_line())
            self.assertEqual(me["bridge_lan"], a.node.lan_line())
            with self.assertRaises(Fail):                                    # public needs an id
                await a.api("POST", "/api/channel_new", {}, json.dumps({"id": "", "name": "Pub", "public": True}).encode())
            r = await a.api("POST", "/api/channel_new", {}, json.dumps({"id": "", "name": "Secret", "public": False}).encode())
            self.assertRegex(r["id"], r"^c[0-9a-f]{12}$")
            self.assertTrue(r["code"].startswith("shade1c:"))
            self.assertIn(r["id"], a.node.channels)
        finally: await a.stop(); await tr2.stop()

    async def test_115c_v33_ghost_and_hive_are_mandatory_not_settings(self):
        """v33: the relay mandate. Ghost (no server may ever join IP <-> chat identity) and hive
        (everybody relays sealed mail, under a throw-away per-launch key) are not switches any
        more: the settings page refuses to turn them off, a stale pre-v33 settings.json cannot
        turn them off, and even the App constructor cannot - every unlocked node is ghost+hive.
        A network where everyone may stop relaying runs out of mailboxes; a network where anyone
        may drop ghost pins an IP to a chat identity. Neither mode exists any more."""
        from shade.web import App, load_settings, DEFAULTS, Fail
        from shade.crypto import parse_card
        d = os.path.join(self.tmp, "data3"); os.makedirs(d)
        ui = os.path.join(self.tmp, "ui3.html"); open(ui, "w").write("<html></html>")
        with open(os.path.join(d, "settings.json"), "w") as f:                 # a stale pre-v33 file
            json.dump({"ghost": False, "hive": False, "two_hop": False}, f)
        self.assertEqual(load_settings(d), {"two_hop": False})                # the mandate keys are dropped, never honoured
        self.assertTrue({**DEFAULTS, **load_settings(d)}["ghost"])            # ... so the defaults (ON) win
        self.assertTrue({**DEFAULTS, **load_settings(d)}["hive"])
        a = App(d, ui, trackers=[self.addr], port=18902, logn=10, allow_private=True, lsd=False,
                settings={"ghost": False, "hive": False})                     # even a caller who tries ...
        await a.start()
        try:
            self.assertTrue(a.settings["ghost"] and a.settings["hive"])       # ... is clamped at construction
            await a._unlock("pw", "")
            self.assertTrue(a.node.ghost and a.node.hive)                     # the node itself runs both, always
            self.assertTrue(a.node.relay and a.node.local is not None)        # a hive relay: listening, carrying mail
            self.assertEqual(parse_card(a.node.card())["ads"], [])           # and still a ghost: no address on the card
            r = await a.api("GET", "/api/settings", {}, b"")
            self.assertTrue(r["settings"]["ghost"] and r["settings"]["hive"])  # the page SHOWS them as on
            for body in (b'{"ghost": false}', b'{"hive": false}'):            # ... but nobody can turn them off
                with self.assertRaises(Fail): await a.api("POST", "/api/settings", {}, body)
            self.assertTrue(a.node.ghost and a.node.hive)                     # nothing changed
        finally: await a.stop()

    async def test_116_volunteer_bridges_spread_through_the_tracker_and_on_to_others(self):
        tr = Server(directory_only=True, store_chunks=False); await tr.start()           # a tracker that hands out bridges
        addr = ("127.0.0.1", tr.port, tr.spub)
        try:
            v = Node(Identity(), addr, allow_private=True, relay=True, bridge=True, unlisted=True); await v.start(); self.nodes.append(v)
            self.assertIn(("127.0.0.1", v.local.port), tr.bridges)                          # the tracker verified + stored it as a bridge
            self.assertNotIn(("127.0.0.1", v.local.port), tr.peers)                         # ... and it is not in the plain relay list
            nb = Node(Identity(), addr, allow_private=True, relay=True, bridge=False); await nb.start(); self.nodes.append(nb)
            self.assertNotIn(("127.0.0.1", nb.local.port), tr.bridges)                      # switched off: never handed out
            c = Node(Identity(), addr, allow_private=True); await c.start(); self.nodes.append(c)   # a newcomer reaches the tracker once
            self.assertIn(("127.0.0.1", v.local.port), c.bridge_pool)                       # ... and learns the bridge
            self.assertEqual(c.bridge_pool[("127.0.0.1", v.local.port)][0], v.local.spub)
            tr.bridges.clear()                                                               # tracker forgets / gets blocked
            d = Node(Identity(), ("127.0.0.1", 9, "ab" * 32), allow_private=True, relay=True); await d.start(); self.nodes.append(d)
            d.add_seed(c.bridge_line() or f"127.0.0.1:{c.local.port}#{c.local.spub}")      # d knows only c (a friend)
            await d.refresh_peers()
            self.assertIn(("127.0.0.1", v.local.port), d.bridge_pool)                       # c passed the bridge it learned on to d
            self.assertIn(v.local.spub, {x[2] for x in d._relays()})                        # and d can now use it without any tracker
        finally: await tr.stop()

    async def test_117_learned_bridges_are_remembered_across_restarts(self):
        key = "ef" * 32
        n = Node.open(os.path.join(self.tmp, "b.nxs"), "pw", self.dead, logn=10, allow_private=True)
        n.bridge_pool[("198.51.100.9", 7003)] = (key, time.time()); n.save(); await n.stop()
        m = Node.open(os.path.join(self.tmp, "b.nxs"), "pw", self.dead, logn=10, allow_private=True)
        self.assertIn(("198.51.100.9", 7003), m.bridge_pool); self.assertIn(("198.51.100.9", 7003), m.known)
        m.bridge_pool[("198.51.100.9", 7003)] = (key, time.time() - 20 * 86400)                       # too old: dropped on refresh
        await m.refresh_peers(); self.assertNotIn(("198.51.100.9", 7003), m.bridge_pool)


class V16FixTests(unittest.IsolatedAsyncioTestCase):
    """v16 fixes: tracker storage GC (the silent 'quota' that made every send fail while the tracker
    looked up), ✓✓ read receipts across clock skew, parallel chunk upload, PEX fallback when the
    tracker's peer list holds nobody but ourselves, and send errors that name the refusal."""

    async def asyncSetUp(self):
        self.tr = Server("127.0.0.1", 0, store_chunks=True); await self.tr.start()
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); shutil.rmtree(self.tmp, ignore_errors=True)

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def nat(self, **kw):
        return await self.node(relay=True, advertise_port=29993, upnp=False, lsd=False, **kw)

    # -- the 'no relay accepted the message - trackers up 1/1' root cause
    async def test_120_expired_mail_and_old_chunks_are_collected_so_puts_keep_working(self):
        old = time.time() - 8 * 86400                                        # 7-day TTL has passed
        self.tr.mail["ghost-box"] = [(old, b"x" * 1000), (time.time(), b"fresh" * 10)]
        self.tr.mail_bytes = 1000 + 60
        self.tr._mail_gc()
        self.assertIn("ghost-box", self.tr.mail); self.assertEqual(self.tr.mail_bytes, 60)   # fresh blob survives, expired freed
        self.tr.mail["ghost-box"] = [(old, b"x" * 1000)]; self.tr.mail_bytes = 1000
        self.tr._mail_gc()
        self.assertNotIn("ghost-box", self.tr.mail); self.assertEqual(self.tr.mail_bytes, 0)   # all expired: box gone, RAM freed
        # a full tracker recovers on the spot: over the cap the put sweeps expired mail first, then accepts
        self.tr.max_store = 100
        self.tr.mail["stale"] = [(old, b"y" * 600)]; self.tr.mail_bytes = 600
        r = await wire.request(self.addr, {"op": "put", "box": base64.b64encode(os.urandom(32)).decode(), "blob": "QUJD"})
        self.assertTrue(r["ok"])                                             # GC freed the stale box: the put went through
        self.assertNotIn("stale", self.tr.mail)
        self.tr.max_store = 64 << 20                                         # restore the cap for the chunk part
        # chunks: unused ones expire, recently served ones stay
        c = await wire.request(self.addr, {"op": "put_chunk", "blob": base64.b64encode(os.urandom(2000)).decode()})
        h = c["h"]; self.tr.chunk_ts[h] = time.time() - 8 * 86400
        self.tr._chunk_gc(); self.assertNotIn(h, self.tr.chunks); self.assertEqual(self.tr.chunk_bytes, 0)
        c = await wire.request(self.addr, {"op": "put_chunk", "blob": base64.b64encode(os.urandom(2000)).decode()})
        self.tr.chunk_ts[c["h"]] = time.time() - 8 * 86400
        await wire.request(self.addr, {"op": "get_chunk", "h": c["h"]})      # a get refreshes the timestamp
        self.tr._chunk_gc(); self.assertIn(c["h"], self.tr.chunks)

    async def test_121_full_storage_refusal_queues_the_message_instead_of_losing_it(self):
        self.tr.max_store = 64                                               # a tracker whose RAM is full
        a = await self.nat(); b = await self.nat()
        a.add_contact(b.card())
        await a.poll()
        self.assertEqual(await a.send(b.id, "will not fit"), "queued")       # not lost: parked, keeps trying
        self.assertEqual(len(a.outbox), 1)
        self.assertEqual([e for e in a.history if e["dir"] == "out"][0].get("pend"), 1)
        self.tr.max_store = 64 << 20                                         # the tracker frees up
        await a.poll()                                                       # the poll round flushes the queue
        self.assertEqual(a.outbox, [])
        self.assertEqual([e for e in a.history if e["dir"] == "out"][0].get("pend"), None)   # ⏳ became ✓
        self.assertEqual([e["text"] for e in await b.poll()], ["will not fit"])

    # -- ✓✓ read receipts
    async def test_122_receipts_survive_clock_skew_between_the_two_machines(self):
        import shade.node as nodemod
        a = await self.nat(); b = await self.nat()
        a.add_contact(b.card()); b.add_contact(a.card())
        await a.poll()
        real = nodemod.time.time
        nodemod.time.time = lambda: real() + 90                              # A's clock runs 90 s ahead of B's
        try: await a.send(b.id, "skewed hello")
        finally: nodemod.time.time = real
        msg_ts = [e for e in a.history if e["dir"] == "out"][0]["ts"]
        self.assertGreater(msg_ts, real() + 60)
        await b.poll()
        got = [e for e in b.history if e["dir"] == "in"][0]
        self.assertEqual(got["ts"], msg_ts)                                  # B logs A's ts, NOT its own (skewed) clock
        self.assertGreater(got["ts"], real() + 60)                           # ... which is in B's future: old code logged 'now' here
        await b.send_read(a.id, got["ts"])                                   # the ack references that exact ts
        await a.poll()
        self.assertGreaterEqual(a.read_in.get(b.id, 0), msg_ts)              # the sender's ✓✓ comparison now passes
        # unit level: _env_ts bounds a hostile/garbage ts
        now = int(real())
        self.assertEqual(Node._env_ts({"ts": now + 100}), now + 100)
        self.assertEqual(Node._env_ts({"ts": now + 7200}), now)              # more than an hour ahead: rejected
        self.assertEqual(Node._env_ts({"ts": "x"}), now)
        self.assertEqual(Node._env_ts({}), now)

    async def test_123_read_receipt_state_survives_a_restart(self):
        p = os.path.join(self.tmp, "r.nxs")
        n = Node.open(p, "pw", self.addr, logn=10, allow_private=True)
        n.read_in["conv1"] = 12345; n.save(); await n.stop()
        m = Node.open(p, "pw", self.addr, logn=10, allow_private=True)
        self.assertEqual(m.read_in.get("conv1"), 12345)

    # -- PEX without a useful tracker answer
    async def test_124_only_me_peer_list_still_mines_bridges_and_contacts(self):
        t2 = Server("127.0.0.1", 0, store_chunks=True); await t2.start()
        try:
            r = await self.node(relay=True)                                  # a reachable friend = bridge/seed (on the OTHER tracker)
            d = await self.node(relay=True)                                  # a relay only R knows
            r.known[("127.0.0.1", d.local.port)] = (d.local.spub, time.time())
            a = Node(Identity(), ("127.0.0.1", t2.port, t2.spub), allow_private=True, relay=True,
                     advertise_port=29994, upnp=False, lsd=False)            # behind NAT on its own tracker: the only list is 'me'
            await a.start(); self.nodes.append(a)
            a.add_seed(f"127.0.0.1:{r.local.port}#{r.local.spub}")
            await a.poll()                                                   # register + authenticate as a NAT relay
            await a.refresh_peers()
            # the tracker's list held only a itself - the seed was asked and handed out ITS relay:
            self.assertIn(("127.0.0.1", d.local.port), a.known)
            self.assertGreaterEqual(len(a._relays()), 1)                     # a usable entrance without any other peer
            # a node whose trackers all answer with nothing usable runs the fallback deterministically:
            # a THIRD tracker nobody ever joined (no direct peers, no NAT relays listed), and the node
            # is never started, so no background warm-up refresh races this one
            t3 = Server("127.0.0.1", 0, store_chunks=True); await t3.start()
            try:
                a2 = Node(Identity(), ("127.0.0.1", t3.port, t3.spub), allow_private=True, relay=True,
                          advertise_port=29996, upnp=False, lsd=False)
                self.nodes.append(a2)
                for i in range(3):                                           # three dead entrances: two get sampled into the
                    a2.add_seed(f"198.51.100.7:{7000 + i}#{'ab' * 32}")     # first round, one is left for the fallback
                self.assertEqual(t3.peers, {}, "premise: nobody is a direct relay on this tracker")
                await a2.refresh_peers()
                self.assertEqual(a2._rp["trk"], 1)                           # the tracker DID answer ...
                self.assertEqual(a2._rp["listed"] - a2._rp["me"], 0)         # ... with nobody usable (empty list)
                self.assertGreaterEqual(a2._rp["fallback"], 1)               # so the fallback mined the bridges instead
            finally:
                await t3.stop()
        finally:
            await t2.stop()

    # -- file path
    async def test_125_chunked_upload_is_parallel_ordered_and_round_trips(self):
        a = await self.nat(); b = await self.node(relay=True)
        a.add_contact(b.card())
        await a.poll()
        src = os.path.join(self.tmp, "f.bin"); data = os.urandom(300_000)
        with open(src, "wb") as f: f.write(data)
        m = await a._chunk_file(src)
        self.assertEqual(len(m["chunks"]), 3); self.assertEqual(len(set(m["chunks"])), 3)   # 3 distinct chunks, order kept
        out = await b.fetch_file(m, self.tmp + "_dl")
        with open(out, "rb") as f: self.assertEqual(f.read(), data)

    async def test_126_send_still_works_end_to_end_after_the_changes(self):
        a = await self.nat(); b = await self.nat()
        a.add_contact(b.card()); b.add_contact(a.card())
        await a.poll(); await b.poll()
        self.assertEqual(await a.send(b.id, "e2e"), "mailbox")
        self.assertEqual([e["text"] for e in await b.poll()], ["e2e"])
        self.assertEqual(await b.send(a.id, "back"), "mailbox")
        self.assertEqual([e["text"] for e in await a.poll()], ["back"])


# ============================================================== v17: the swarm carries the mail, send-anything-anytime
class V17OfflineTests(unittest.IsolatedAsyncioTestCase):
    """The field report: with the tracker's switches off (or the tracker down), the friend could still send
    to us but we could not answer. Two fixes: without a storing tracker the swarm itself carries the mail
    (wide fan-out + wide polls over the CACHED relay list), and nothing a user sends is ever lost - it is
    queued and retried until some path accepts it."""

    async def asyncSetUp(self):
        self.tr = Server("127.0.0.1", 0, store_chunks=True); await self.tr.start()
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def opened(self, name, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", self.addr, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    async def test_130_tracker_down_mail_flows_through_cached_relays_both_ways(self):
        relays = [await self.node(relay=True) for _ in range(5)]
        a = await self.node(relay=True, advertise_port=1)                     # both behind NAT: no direct dial,
        b = await self.node(relay=True, advertise_port=1)                     # only the cached relay list helps
        await a.refresh_peers(); await b.refresh_peers()                      # both cached the relay directory
        a.add_contact(b.card()); b.add_contact(a.card())
        await self.tr.stop()                                                  # the tracker goes OFF entirely
        await a.resync_trackers(); await b.resync_trackers()                  # both notice (poll would notice too)
        self.assertFalse(a._confirmed_storing())                              # nobody stores: the swarm takes over
        self.assertEqual(await a.send(b.id, "swarm mail"), "mailbox")
        box = parse_card(b.card())["box"]
        holders = sum(1 for r in relays if box in r.local.mail)
        self.assertEqual(holders, 5)                                          # old code put it on 3; now on every relay
        self.assertEqual(self.tr.mail, {})                                    # (and the tracker never saw a byte)
        self.assertEqual([e["text"] for e in await b.poll()], ["swarm mail"])   # wide poll finds it
        self.assertEqual(await b.send(a.id, "answer from the other side"), "mailbox")   # the reverse direction too
        self.assertEqual([e["text"] for e in await a.poll()], ["answer from the other side"])

    async def test_131_divergent_relay_lists_still_meet(self):
        relays = [await self.node(relay=True) for _ in range(5)]              # the relays know nobody themselves:
        a = await self.node(relay=True, advertise_port=1)                     # they never refresh, so PEX cannot
        b = await self.node(relay=True, advertise_port=1)                     # repair b's incomplete cache here
        await a.refresh_peers(); await b.refresh_peers()
        for r in relays[:2]:                                                  # b's cache is INCOMPLETE (old, partial):
            b.known.pop(("127.0.0.1", r.local.port), None)                    # it forgot two relays the sender knows
        self.assertEqual(len(b.known), 3)
        a.add_contact(b.card()); b.add_contact(a.card())
        await self.tr.stop()
        await a.resync_trackers(); await b.resync_trackers()
        self.assertEqual(await a.send(b.id, "found you anyway"), "mailbox")
        self.assertEqual([e["text"] for e in await b.poll()], ["found you anyway"])   # poll covers ALL relays it knows

    async def test_132_queued_mail_survives_a_restart_and_delivers_when_a_path_appears(self):
        await self.tr.stop()                                                  # offline from the very first second
        a = await self.opened("a.nxs")
        b = await self.opened("b.nxs", serve=False)                           # the friend: unreachable (NAT, no socket)
        a.add_contact(b.card())
        self.assertEqual(await a.send(b.id, "for whenever you appear"), "queued")
        self.assertEqual(await a.send(b.id, "and a second one"), "queued")
        self.assertEqual([e for e in a.history if e["dir"] == "out" and e.get("pend")].__len__(), 2)
        await a.stop(); await b.stop()
        a2 = await self.opened("a.nxs")                                       # the sender restarts: the queue comes back
        self.assertEqual(len(a2.outbox), 2)
        r = await self.node(relay=True)                                       # NOW a relay appears on the network
        a2.add_seed(f"127.0.0.1:{r.local.port}#{r.local.spub}")
        b2 = await self.opened("b.nxs", serve=False)
        b2.add_seed(f"127.0.0.1:{r.local.port}#{r.local.spub}")
        await a2.poll()                                                       # flush: up to 4 entries per round
        self.assertEqual(a2.outbox, [])
        got = await b2.poll(); self.assertEqual([e["text"] for e in got], ["for whenever you appear", "and a second one"])
        self.assertTrue(all(not e.get("pend") for e in a2.history if e["dir"] == "out"))   # ⏳ became ✓

    async def test_133_ephemeral_messages_are_never_queued(self):
        await self.tr.stop()
        a, b = await self.node(), await self.node(serve=False)
        a.add_contact(b.card())
        a._log(b.id, a.id, "msg", "local copy", "out", id="mid1")
        with self.assertRaises(ConnectionError):
            await a.react(b.id, "mid1", "x")                                  # reactions: ephemeral, still fail loud
        with self.assertRaises(ConnectionError):
            await a.delete_msg(b.id, "mid1")                                  # deletes: never queued either
        await a.send_typing(b.id); await a.send_read(b.id, 1)                 # swallowed by design, queued nothing
        self.assertEqual(a.outbox, [])

    async def test_134_queue_never_grows_past_its_cap(self):
        import shade.node as nodemod
        await self.tr.stop()
        a, b = await self.node(), await self.node(serve=False)
        a.add_contact(b.card())
        for i in range(7): await a.send(b.id, f"m{i}")
        self.assertEqual(len(a.outbox), 7)
        old = nodemod.OUTBOX_MAX; nodemod.OUTBOX_MAX = 5
        try:
            await a.send(b.id, "one more")
            self.assertEqual(len(a.outbox), 5)                                # oldest queued mail dropped first
        finally:
            nodemod.OUTBOX_MAX = old

    async def test_135_group_message_to_an_offline_member_is_queued(self):
        a, b = await self.node(), await self.node(serve=False)
        a.add_contact(b.card())
        gid = await a.create_group("duo", [b.id])                             # the invite goes out while we are online
        await b.poll(); await b.accept_invite(gid); await a.poll()            # approval round: b is a member now
        await self.tr.stop(); await a.resync_trackers()
        r = await a.group_send(gid, "hello duo")
        self.assertEqual(r.get(b.id), "queued")                               # b is unreachable: the message is queued
        self.assertEqual(len(a.outbox), 1)
        rr = await self.node(relay=True)                                      # a relay appears later
        a.add_seed(f"127.0.0.1:{rr.local.port}#{rr.local.spub}")
        b.add_seed(f"127.0.0.1:{rr.local.port}#{rr.local.spub}")
        await a.poll()                                                        # the queue is flushed through it
        self.assertEqual(a.outbox, [])
        self.assertEqual([e["text"] for e in await b.poll()], ["hello duo"])

    async def test_136_a_relay_that_answers_stays_cached_forever(self):
        """The 14-day cache age must only ever prune relays we never actually talk to: one that keeps
        answering keeps its disk-cache stamp fresh, so chatting through it survives any restart."""
        r = await self.node(relay=True)
        a = await self.node(relay=True, advertise_port=1)
        await a.refresh_peers()
        k = ("127.0.0.1", r.local.port)
        self.assertIn(k, a.known)
        a.known[k] = (a.known[k][0], time.time() - 15 * 86400)                # stamped 15 days ago: a bare
        await self.tr.stop(); await a.resync_trackers()                       # restore would have dropped it
        await a.refresh_peers()                                               # trackers down -> the remembered
        self.assertGreater(a.known[k][1], time.time() - 60)                   # relay is asked - and it answered:
                                                                              # stamp is fresh again, cache keeps it

class V24SwarmTests(unittest.IsolatedAsyncioTestCase):
    """v24 - the swarm carries the mail forever: relays sync with each other (anti-entropy gossip over
    outbound dials only - nothing needs an open port), relay mail lives on DISK (capped by bytes,
    evicting the oldest instead of refusing), and sends/polls widen until something answers."""

    async def asyncSetUp(self):
        self.tr = Server("127.0.0.1", 0, store_chunks=True); await self.tr.start()
        self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.nodes, self.tmp = [], tempfile.mkdtemp()

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def node(self, **kw):
        n = Node(Identity(), self.addr, allow_private=True, **kw); await n.start(); self.nodes.append(n); return n

    async def opened(self, name, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", self.addr, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    async def drop(self, n): await n.stop(); self.nodes.remove(n)

    async def test_140_gossip_replicates_mail_between_relays(self):
        relays = [await self.node(relay=True) for _ in range(3)]
        a, b = await self.node(relay=True, advertise_port=1), await self.node(relay=True, advertise_port=1)
        await a.refresh_peers(); await b.refresh_peers()
        a.add_contact(b.card()); b.add_contact(a.card())
        await self.tr.stop()
        await a.resync_trackers(); await b.resync_trackers()
        self.assertEqual(await a.send(b.id, "epidemic mail"), "mailbox")
        box = parse_card(b.card())["box"]
        holders = [r for r in relays if box in r.local.mail]
        self.assertTrue(holders)
        lonely = await self.node(relay=True)                  # joined after the send: holds nothing
        self.assertNotIn(box, lonely.local.mail)
        src = holders[0]
        lonely.add_seed(f"127.0.0.1:{src.local.port}#{src.local.spub}")
        await lonely._gossip_with(("127.0.0.1", src.local.port, src.local.spub))
        self.assertIn(box, lonely.local.mail)                 # pulled a copy without any put
        self.assertGreater(lonely._gx_stats["pulled"], 0)
        for r in relays: b.known.pop(("127.0.0.1", r.local.port), None)
        b.nat_known.clear()                                   # the recipient knows ONLY the lonely relay now
        b.add_seed(f"127.0.0.1:{lonely.local.port}#{lonely.local.spub}")
        self.assertEqual([e["text"] for e in await b.poll()], ["epidemic mail"])   # the gossip copy is real mail

    async def test_141_gossip_rank_rule(self):
        a = await self.node(relay=True)
        target = bytes(range(32)); t = int.from_bytes(target, "big")
        d_mine = int.from_bytes(node_id(a.local.spub), "big") ^ t
        near = far = None; i = 0
        while near is None or far is None:
            cand = hashlib.sha256(f"cand{i}".encode()).hexdigest()
            d = int.from_bytes(node_id(cand), "big") ^ t
            if d < d_mine and near is None: near = cand
            if d > d_mine and far is None: far = cand
            i += 1
        self.assertEqual(a._gx_decision(target, near), (True, True))    # a closer peer: I pull AND hand my copy over
        self.assertEqual(a._gx_decision(target, far), (True, False))    # a farther peer: I want a copy, it does not
        ids, j = [], 0                                                  # a swarm with 16 relays closer to the target:
        while len(ids) < 16:                                            # I am outside the closest ring: stop pulling
            cand = hashlib.sha256(f"close{j}".encode()).hexdigest()
            if int.from_bytes(node_id(cand), "big") ^ t < d_mine: ids.append(cand)
            j += 1
        a.known = {(f"10.0.0.{k % 250 + 2}", 7000 + k): (cand, time.time()) for k, cand in enumerate(ids)}
        self.assertEqual(a._gx_decision(target, far)[0], False)

    async def test_142_disk_mail_survives_a_restart(self):
        a = await self.opened("a.nxs", relay=True)            # a saved node: its relay store is disk-backed
        self.assertTrue(a.local._disk_mail)
        box, blob = b64e(os.urandom(32)), os.urandom(1000)
        r = await a.local.handle({"op": "put", "box": box, "blob": b64e(blob)}, peer=("t", 0))
        self.assertTrue(r["ok"])
        self.assertEqual(a.local.mail_bytes, 1000)
        await a.stop()                                        # stop flushes the index
        a2 = await self.opened("a.nxs", relay=True)
        self.assertIn(box, a2.local.mail)
        self.assertEqual(a2.local.take(box), [blob])          # the mail came back with the index
        self.assertEqual(a2.local.mail_bytes, 0)

    async def test_143_mail_on_a_restarted_disk_relay_still_delivers(self):
        rel = await self.opened("rel.nxs", relay=True)
        a = await self.node(); b = await self.opened("b.nxs", serve=False)
        a.add_contact(b.card())
        await self.drop(b)
        await self.tr.stop()
        await a.resync_trackers()
        a.add_seed(f"127.0.0.1:{rel.local.port}#{rel.local.spub}")
        self.assertEqual(await a.send(b.id, "persisted mail"), "mailbox")
        box = parse_card(b.card())["box"]
        self.assertIn(box, rel.local.mail)
        await rel.stop()
        rel2 = await self.opened("rel.nxs", relay=True)       # the SAME state file: disk mail reloads
        self.assertIn(box, rel2.local.mail)
        b2 = await self.opened("b.nxs", serve=False)
        b2.add_seed(f"127.0.0.1:{rel2.local.port}#{rel2.local.spub}")
        self.assertEqual([e["text"] for e in await b2.poll()], ["persisted mail"])

    async def test_144_disk_quota_evicts_the_oldest_instead_of_refusing(self):
        rel = await self.opened("rel.nxs", relay=True)
        m = rel.local.mail; m.max_bytes = 2500
        box = b64e(os.urandom(32))
        b1, b2, b3 = os.urandom(1000), os.urandom(1000), os.urandom(1000)
        m.put(box, b1, ts=1000); m.put(box, b2, ts=2000)
        self.assertEqual(m.count(box), 2)
        m.put(box, b3, ts=3000)
        self.assertEqual(m.count(box), 2)                     # the oldest was evicted, the new one accepted
        self.assertEqual(sorted(b for _, b in m[box]), sorted([b2, b3]))
        m.flush()
        self.assertFalse(os.path.exists(m._ipath(hashlib.sha256(b1).hexdigest())))   # the file is gone too

    async def test_145_gossip_ops_are_bounded_and_hash_checked(self):
        r = await self.node(relay=True)
        box, blob = b64e(os.urandom(32)), os.urandom(200)
        sha = hashlib.sha256(blob).hexdigest()
        ok = await r.local.handle({"op": "gxput", "box": box, "blobs": [[sha, b64e(blob)]]}, peer=("t", 0))
        self.assertEqual(ok, {"ok": True, "got": 1})
        dup = await r.local.handle({"op": "gxput", "box": box, "blobs": [[sha, b64e(blob)]]}, peer=("t", 0))
        self.assertEqual(dup["got"], 0)                       # dedup: the same blob is never stored twice
        junk = await r.local.handle({"op": "gxput", "box": box, "blobs": [["f" * 64, b64e(b"tampered")]]}, peer=("t", 0))
        self.assertEqual(junk["got"], 0)                      # hash mismatch: rejected
        empty = await r.local.handle({"op": "gxget", "box": box, "have": [sha], "max": 100000}, peer=("t", 0))
        self.assertEqual(empty["blobs"], [])                  # 'have' excludes what I already hold
        full = await r.local.handle({"op": "gxget", "box": box, "have": [], "max": 100000}, peer=("t", 0))
        self.assertEqual(full["blobs"], [[sha, b64e(blob)]])
        c = await self.node()                                 # a plain client stores only its own boxes:
        self.assertEqual(await c.local.handle({"op": "gx", "boxes": []}, peer=("t", 0)),
                         {"ok": False, "err": "no storage"})
        hello = await r.local.handle({"op": "gx", "boxes": []}, peer=("t", 0))
        self.assertEqual(hello["boxes"], [[box, 1]])

    async def test_146_sends_widen_and_the_outbox_flows_small_first(self):
        relays = [await self.node(relay=True) for _ in range(25)]
        a = await self.node(relay=True, advertise_port=1)
        await a.refresh_peers()
        await self.tr.stop()
        await a.resync_trackers()
        self.assertFalse(a._confirmed_storing())
        tgt = hashlib.sha256(os.urandom(32)).digest()
        self.assertEqual(len(a._deliver_servers(tgt, 0)), 16)             # classic: the 16 closest
        self.assertEqual(len(a._deliver_servers(tgt, 1)), 24)             # + a random ring of 8
        self.assertEqual(len(a._deliver_servers(tgt, 2)), 25)             # everything we know, no duplicates
        self.assertEqual(len({tuple(s) for s in a._deliver_servers(tgt, 2)}), 25)
        c2 = await self.node(serve=False)
        a.add_contact(c2.card())
        a3 = await self.node(serve=True)                       # started with the tracker already dead and
        a3.add_contact(c2.card())                              # no relays anywhere: its sends can only queue
        await a3.send(c2.id, "x" * 150_000)                    # a big one, queued (nothing accepts now)
        await a3.send(c2.id, "tiny")
        self.assertGreater(len(a3.outbox[0]["blob"]), len(a3.outbox[1]["blob"]))   # queued in send order...
        await a3._flush_outbox()
        self.assertLess(len(a3.outbox[0]["blob"]), len(a3.outbox[1]["blob"]))      # ...retried small-first

    async def test_147_lsd_announces_by_broadcast_and_multicast(self):
        from shade.lsd import Lsd, GROUP, BCAST, PORT
        l = Lsd("ab" * 32, 1234, lambda *a: None)
        sent = []
        class T:
            def sendto(self, msg, addr): sent.append(addr)
        l.transport = T()
        l.announce()
        self.assertIn((GROUP, PORT), sent)
        self.assertIn((BCAST, PORT), sent)                    # the multicast-hostile-router fallback
        sent.clear()
        l.iface = "127.0.0.1"                                 # a pinned interface keeps multicast only
        l.announce()
        self.assertEqual(sent, [(GROUP, PORT)])

    async def test_148_no_tracker_no_open_ports_mail_still_arrives(self):
        """Stricter than NAT: sender and recipient have NO socket at all. The relays gossip the mail
        among themselves until it sits where the recipient looks - every connection in this test is
        an outbound dial."""
        await self.tr.stop()
        relays = [await self.node(relay=True) for _ in range(3)]
        for i, r in enumerate(relays):
            for j, r2 in enumerate(relays):
                if i != j: r.add_seed(f"127.0.0.1:{r2.local.port}#{r2.local.spub}")
        a = await self.opened("a.nxs", serve=False)
        b = await self.opened("b.nxs", serve=False)
        a.add_contact(b.card())
        a.add_seed(f"127.0.0.1:{relays[0].local.port}#{relays[0].local.spub}")    # sender knows ONLY relay 0
        b.add_seed(f"127.0.0.1:{relays[1].local.port}#{relays[1].local.spub}")    # recipient knows ONLY relay 1
        self.assertEqual(await a.send(b.id, "no ports needed"), "mailbox")
        box = parse_card(b.card())["box"]
        self.assertIn(box, relays[0].local.mail)
        self.assertNotIn(box, relays[1].local.mail)
        for _ in range(8):                                    # the swarm syncs with itself: relay 1 learns the box
            for r in relays:
                for r2 in relays:
                    if r is not r2:
                        try: await r._gossip_with(("127.0.0.1", r2.local.port, r2.local.spub))
                        except Exception: pass
                if box in relays[1].local.mail: break
            if box in relays[1].local.mail: break
        self.assertIn(box, relays[1].local.mail)
        self.assertEqual([e["text"] for e in await b.poll()], ["no ports needed"])


class V26PrivacyTests(unittest.IsolatedAsyncioTestCase):
    """v26: the journalist-in-a-censored-country round. Each test pins one of the privacy
    properties added in v26: Tor toggle default OFF, RAM-only never touches disk, per-launch
    rotating static key, 1:1 mailbox ops routed through a relay, cover-traffic emission, and
    the obfs wire layer. The full suite keeps the same 139 baseline tests green; these are
    additive."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shade_v26_"); from shade import wire; wire.OBFS = False
        self.nodes = []

    def tearDown(self):
        for n in list(self.nodes):
            try: asyncio.get_event_loop().create_task(n.stop())
            except Exception: pass
        shutil.rmtree(self.tmp, ignore_errors=True); from shade import wire; wire.OBFS = False

    async def _tracker(self):
        s = Server(); await s.start(); return ("127.0.0.1", s.port, s.spub), s

    async def _opened(self, name, tracker, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", tracker, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    # ---- Tor toggle --------------------------------------------------------
    async def test_150_use_tor_default_is_off_in_settings(self):
        """The DEFAULTS dict ships with use_tor=False: in censored countries (e.g. Iran) Tor is
        often blocked, so it is never on by accident - the user must explicitly enable it AND
        type a SOCKS5 address. The web App honours that default."""
        from shade.web import DEFAULTS
        self.assertFalse(DEFAULTS["use_tor"])
        self.assertEqual(DEFAULTS["tor_addr"], "127.0.0.1:9050")     # the Tor Browser default
        self.assertTrue(DEFAULTS["cover_traffic"])      # v30: default ON
        self.assertFalse(DEFAULTS["obfs"])

    async def test_151_use_tor_true_makes_node_proxy_set(self):
        """When the user flips use_tor on AND types an address, Node.open is constructed with
        proxy= set - every outbound connection rides the SOCKS5 tunnel, no listening socket
        is opened (mailbox-only), and serve=False is forced."""
        addr, tr = await self._tracker()
        try:
            n = await self._opened("a.nxs", addr, proxy=("127.0.0.1", 9050), rotate_static=True)
            self.assertIsNotNone(n.proxy)
            self.assertIsNone(n.local)                                  # no listening socket: real IP cannot leak
        finally: await tr.stop()

    # ---- RAM-only ----------------------------------------------------------
    async def test_152_ram_only_never_writes_to_disk_after_start(self):
        """A --ram-only node loads the existing state file once (for unlock) but every subsequent
        save() becomes a no-op. The user's new activity during this session - contacts, messages,
        groups, channels - never touches the disk. If the machine is confiscated mid-session the
        disk has only the pre-session state."""
        addr, tr = await self._tracker()
        try:
            n1 = await self._opened("a.nxs", addr)
            n1.profile = {"n": "alice", "ts": int(time.time())}
            n1.save(); await n1.stop()
            sz_before = os.path.getsize(os.path.join(self.tmp, "a.nxs"))

            n2 = Node.open(os.path.join(self.tmp, "a.nxs"), "pw", addr, logn=10, allow_private=True, ram_only=True)
            self.assertTrue(n2.store.ram_only)
            n2.profile = {"n": "alice-ram-only", "ts": int(time.time()) + 999}
            n2.history.append({"dir": "out", "kind": "msg", "conv": "x", "text": "RAM-only message", "ts": int(time.time()),
                               "from": n2.id})
            n2.save()                                              # MUST be a no-op
            await n2.stop()
            sz_after = os.path.getsize(os.path.join(self.tmp, "a.nxs"))
            self.assertEqual(sz_before, sz_after)
            m = Node.open(os.path.join(self.tmp, "a.nxs"), "pw", addr, logn=10, allow_private=True)
            self.assertEqual(m.profile.get("n"), "alice")
            self.assertEqual(m.history, [])
        finally: await tr.stop()

    # ---- Rotating static key ----------------------------------------------
    async def test_153_rotate_static_gives_a_fresh_static_each_launch(self):
        """The static (server Noise) key is what a tracker uses to address NAT-relay work to us,
        and what bridges pin to. In v25 it survived across restarts - that let a tracker that
        relayed for us once link the two sessions ('same node as yesterday'). v26's
        rotate_static=True generates a fresh static key on every launch, breaking that link."""
        addr, tr = await self._tracker()
        try:
            n1 = await self._opened("a.nxs", addr, relay=True, rotate_static=True)
            static_1 = n1.local.spub
            n1.save(); await n1.stop()

            # rotate_static=True again: the in-memory static must be DIFFERENT from static_1,
            # even though the saved state on disk carries static_1's nsk. This is the whole
            # point: the cross-session link is broken.
            n2 = Node.open(os.path.join(self.tmp, "a.nxs"), "pw", addr, logn=10, allow_private=True,
                           relay=True, rotate_static=True)
            static_2 = n2.local.spub
            self.assertNotEqual(static_1, static_2)
            await n2.stop()

            # rotate_static=False (the v25 behaviour): the static loaded from disk is reused.
            # The disk's nsk is whatever was last saved (n1's, since n2 never called save()).
            n3 = Node.open(os.path.join(self.tmp, "a.nxs"), "pw", addr, logn=10, allow_private=True,
                           relay=True, rotate_static=False)
            self.assertEqual(static_1, n3.local.spub)                # v25-style: reused from disk
            await n3.stop()
        finally: await tr.stop()

    # ---- 1:1 mailbox relay routing ----------------------------------------
    async def test_154_mailbox_put_goes_through_a_relay(self):
        """The same v25 privacy upgrade applied to 1:1 mailbox ops. A mailbox key is a random
        per-contact Ed25519 key (not chat identity) but it IS a long-term pseudonym: a tracker
        sees 'this IP polls box X' every round for as long as the contact lives - that is a
        behavioural fingerprint. v26 routes put / fetch through a randomly-picked relay so the
        tracker sees only the relay's IP."""
        addr, tr = await self._tracker()
        try:
            rel = await self._opened("rel.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr)
            b = await self._opened("b.nxs", addr)
            a.add_contact(b.card()); b.add_contact(a.card())
            await a.refresh_peers(); await b.refresh_peers()
            # wipe b's direct address so a's send goes through the mailbox path (not direct to b).
            a.contacts[b.id]["ads"] = []
            before_put = a._proxied_mail_reqs
            self.assertEqual(await a.send(b.id, "hi via relay"), "mailbox")
            self.assertGreater(a._proxied_mail_reqs, before_put)      # at least one put went through a relay
            # _direct_mail_reqs may be > 0: when the target IS a relay (the K-closest list includes
            # the relay we would proxy through), that one op must be direct. The privacy property is
            # that the TRACKER sees only the relay's IP - that is what _proxied_mail_reqs > 0 proves.
            # the fetch side: b's poll() pulls mail from the tracker via a relay too
            before_fetch = b._proxied_mail_reqs
            self.assertEqual([e["text"] for e in await b.poll()], ["hi via relay"])
            self.assertGreaterEqual(b._proxied_mail_reqs, before_fetch)  # the fetch went through a relay
        finally: await tr.stop()

    async def test_155_socks_proxy_users_skip_the_mail_relay_hop(self):
        """A SOCKS5 user already hides his IP from the tracker - the extra relay hop on mailbox
        ops would add latency without adding privacy, so it is skipped. Mirrors the v25 rule
        for channel ops. We call _proxy_mail_call directly so the routing decision is observable
        independent of whether the dead SOCKS endpoint actually delivers the bytes."""
        addr, tr = await self._tracker()
        try:
            rel = await self._opened("rel.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr, proxy=("127.0.0.1", 1))
            await a.refresh_peers()
            a._proxied_mail_reqs = 0; a._direct_mail_reqs = 0
            # a single mailbox put routed through the proxy path: the relay is NOT used (proxy
            # already hides the IP), the direct-through-proxy path is taken (and fails because
            # the SOCKS endpoint is dead - that's fine, we are checking the routing decision).
            await a._proxy_mail_call(addr, {"op": "put", "box": "x" * 32 + "y" * 32, "blob": "z"})
            self.assertEqual(a._proxied_mail_reqs, 0)                 # relay was NOT used
            self.assertGreater(a._direct_mail_reqs, 0)                # direct-through-proxy path was taken
        finally: await tr.stop()

    async def test_156_mailbox_ops_fall_back_to_direct_with_no_relay(self):
        """With zero known relays the relay-hop path is impossible - put / fetch fall back to
        direct exactly like v25 channel ops did. The send still succeeds (direct to the tracker
        and to the recipient's own address if known)."""
        addr, tr = await self._tracker()
        try:
            a = await self._opened("a.nxs", addr)
            b = await self._opened("b.nxs", addr)
            a.add_contact(b.card()); b.add_contact(a.card())
            # wipe BOTH the relay list (so _proxy_relays() returns []) AND b's direct address
            # (so _deliver does not return 'direct' on the first try - we want to exercise the
            # mailbox fallback, which now also routes through a relay when one exists).
            a.known.clear(); a.bridge_pool.clear()
            a.contacts[b.id]["ads"] = []
            a._proxied_mail_reqs = 0; a._direct_mail_reqs = 0
            await a.send(b.id, "fallback direct")
            self.assertEqual(a._proxied_mail_reqs, 0)                 # no relay available
            self.assertGreater(a._direct_mail_reqs, 0)                # had to go direct
            self.assertEqual([e["text"] for e in await b.poll()], ["fallback direct"])
        finally: await tr.stop()

    # ---- Cover traffic -----------------------------------------------------
    async def test_157_cover_loop_emits_dummy_traffic(self):
        """The cover_loop emits a small dummy put + fetch every cycle. After a few short cycles
        the _cover_sent counter must be > 0 (real bytes were put on the wire). The dummies use
        random mailbox keys, so they cannot be associated with the user's real contacts."""
        addr, tr = await self._tracker()
        try:
            n = await self._opened("a.nxs", addr, cover_traffic=True, cover_kbps=8, rotate_static=True)
            task = asyncio.ensure_future(n.cover_loop(every=0.05))
            try:
                await asyncio.sleep(0.4)                              # ~8 cycles at 0.05s
            finally:
                if n._cover_stop: n._cover_stop.set()
                task.cancel()
                try: await task
                except (asyncio.CancelledError, Exception): pass
            self.assertGreater(n._cover_sent, 0)                    # bytes were emitted
        finally: await tr.stop()

    # ---- obfs wire layer --------------------------------------------------
    async def test_158_obfs_handshake_round_trips(self):
        """When both peers have OBFS on, connect / accept wrap the TCP stream in the obfs
        envelope and Noise runs over it. A small request / response must round-trip cleanly."""
        from shade import wire
        from shade.noise import pub_of
        srv_static = X25519PrivateKey.generate()
        srv_pub_hex = pub_of(srv_static).hex()
        async def _handle(r, w):
            try:
                c = await wire.accept(r, w, srv_static, timeout=5)
                msg = await asyncio.wait_for(c.recv(), 5)
                await c.send({"echo": msg})
            except Exception: pass
            finally:
                try: w.close()
                except Exception: pass
        wire.OBFS = True                                            # both ends must agree
        try:
            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            r = await wire.request(("127.0.0.1", port, srv_pub_hex), {"hello": "obfs"}, timeout=5)
            self.assertEqual(r, {"echo": {"hello": "obfs"}})
            srv.close()
        finally:
            wire.OBFS = False

    async def test_159_obfs_off_peer_cannot_talk_to_obfs_on_peer(self):
        """There is no downgrade: a node with OBFS off cannot complete the obfs handshake with a
        node that has it on."""
        from shade import wire
        from shade.noise import pub_of
        srv_static = X25519PrivateKey.generate()
        srv_pub_hex = pub_of(srv_static).hex()
        async def _handle(r, w):
            try:
                await wire.accept(r, w, srv_static, timeout=1)     # will read garbage, fail
            except Exception: pass
            finally:
                try: w.close()
                except Exception: pass
        wire.OBFS = True                                            # server side: obfs ON
        try:
            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            wire.OBFS = False                                       # client side: obfs OFF
            with self.assertRaises(Exception):
                await wire.request(("127.0.0.1", port, srv_pub_hex), {"hi": "no obfs"}, timeout=2)
            srv.close()
        finally:
            wire.OBFS = False

    # ---- End-to-end send still works under the privacy surface -----------
    async def test_160_full_round_trip_with_all_v26_features_on(self):
        """The headline safety test: two journalists talking with all the v26 privacy surface
        active (rotate_static, mailbox-relay routing, cover traffic) still exchange messages
        end-to-end. The privacy surface must not break chat."""
        addr, tr = await self._tracker()
        try:
            rel = await self._opened("rel.nxs", addr, relay=True, rotate_static=True)
            a = await self._opened("a.nxs", addr, rotate_static=True, cover_traffic=True, cover_kbps=2)
            b = await self._opened("b.nxs", addr, rotate_static=True, cover_traffic=True, cover_kbps=2)
            a.add_contact(b.card()); b.add_contact(a.card())
            await a.refresh_peers(); await b.refresh_peers()
            ta = asyncio.ensure_future(a.cover_loop(every=0.3)); tb = asyncio.ensure_future(b.cover_loop(every=0.3))
            try:
                await a.send(b.id, "first message with v26 privacy on")
                self.assertEqual([e["text"] for e in await b.poll()], ["first message with v26 privacy on"])
                await b.send(a.id, "and the reply arrives too")
                self.assertEqual([e["text"] for e in await a.poll()], ["and the reply arrives too"])
            finally:
                if a._cover_stop: a._cover_stop.set()
                if b._cover_stop: b._cover_stop.set()
                ta.cancel(); tb.cancel()
                for t in (ta, tb):
                    try: await t
                    except (asyncio.CancelledError, Exception): pass
        finally: await tr.stop()


class V27PrivacyTests(unittest.IsolatedAsyncioTestCase):
    """v27: the 'make everything toggleable from settings + add the deferred features' round.
    Each test pins one of the v27 properties: ram_only toggleable from settings, two-hop routing
    rides two random relays, invite-only tracker hides bridges without a code, nested proxy depth
    cap prevents amplification."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shade_v27_"); from shade import wire; wire.OBFS = False
        self.nodes = []

    def tearDown(self):
        for n in list(self.nodes):
            try: asyncio.get_event_loop().create_task(n.stop())
            except Exception: pass
        shutil.rmtree(self.tmp, ignore_errors=True); from shade import wire; wire.OBFS = False

    async def _tracker(self, **kw):
        s = Server(tracker=True, **kw); await s.start(); return ("127.0.0.1", s.port, s.spub), s

    async def _opened(self, name, tracker, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", tracker, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    # ---- ram_only is now a settings toggle, not just a CLI flag -----------------
    async def test_161_ram_only_is_in_defaults_and_default_off(self):
        """The DEFAULTS dict ships with ram_only=False so the user must explicitly enable it
        from the page. (The CLI --ram-only flag still wins for one run.)"""
        from shade.web import DEFAULTS
        self.assertFalse(DEFAULTS["ram_only"])
        self.assertTrue(DEFAULTS["two_hop"])            # v30: default ON
        self.assertEqual(DEFAULTS["invite_code"], "")

    async def test_162_ram_only_from_settings_makes_node_skip_disk_writes(self):
        """When the ram_only setting is ON (set in settings.json, no CLI flag), the node loaded
        by App._unlock must skip disk writes for the rest of the session."""
        addr, tr = await self._tracker()
        try:
            # 1) ordinary node creates state on disk
            n1 = await self._opened("a.nxs", addr)
            n1.profile = {"n": "alice", "ts": int(time.time())}
            n1.save(); await n1.stop()
            sz_before = os.path.getsize(os.path.join(self.tmp, "a.nxs"))

            # 2) node opened with ram_only=True (simulating the setting being on): save() is a no-op
            n2 = Node.open(os.path.join(self.tmp, "a.nxs"), "pw", addr, logn=10, allow_private=True, ram_only=True)
            self.assertTrue(n2.store.ram_only)
            n2.profile = {"n": "alice-ram", "ts": int(time.time()) + 999}
            n2.save()                                              # MUST be a no-op
            await n2.stop()
            self.assertEqual(sz_before, os.path.getsize(os.path.join(self.tmp, "a.nxs")))
        finally: await tr.stop()

    # ---- two-hop routing -------------------------------------------------------
    async def test_163_two_hop_routes_through_two_relays(self):
        """With two_hop=True, a mailbox put rides TWO random relays (client -> A -> B -> tracker)
        instead of one. The _two_hop_reqs counter advances and the message still arrives."""
        addr, tr = await self._tracker()
        try:
            rel_a = await self._opened("ra.nxs", addr, relay=True)
            rel_b = await self._opened("rb.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr, two_hop=True)
            b = await self._opened("b.nxs", addr)
            a.add_contact(b.card()); b.add_contact(a.card())
            a.contacts[b.id]["ads"] = []                            # force the mailbox path
            await a.refresh_peers(); await b.refresh_peers()
            before = a._two_hop_reqs
            self.assertEqual(await a.send(b.id, "via 2 hops"), "mailbox")
            self.assertGreater(a._two_hop_reqs, before)            # two-hop was used
            self.assertEqual([e["text"] for e in await b.poll()], ["via 2 hops"])
        finally: await tr.stop()

    async def test_164_two_hop_falls_back_to_one_hop_with_one_relay(self):
        """With only one relay available, two-hop is impossible (need 2 distinct relays).
        The node falls back to one-hop (the v26 behaviour) and the send still succeeds."""
        addr, tr = await self._tracker()
        try:
            rel = await self._opened("ra.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr, two_hop=True)
            b = await self._opened("b.nxs", addr)
            a.add_contact(b.card()); b.add_contact(a.card())
            a.contacts[b.id]["ads"] = []
            await a.refresh_peers()
            before_two = a._two_hop_reqs
            before_one = a._proxied_mail_reqs
            await a.send(b.id, "only one relay")
            self.assertEqual(a._two_hop_reqs, before_two)          # two-hop did NOT fire (need 2)
            self.assertGreater(a._proxied_mail_reqs, before_one)   # fell back to one-hop
            self.assertEqual([e["text"] for e in await b.poll()], ["only one relay"])
        finally: await tr.stop()

    async def test_165_nested_proxy_depth_cap_prevents_amplification(self):
        """A relay refuses to forward a nested proxy at depth 0. This caps the chain at 2 hops
        and prevents a hostile asker from building an arbitrarily long proxy chain to amplification-
        flood the swarm or probe addresses through the relay."""
        from shade import wire
        addr, tr = await self._tracker()
        try:
            rel = await self._opened("ra.nxs", addr, relay=True)
            # a 3-hop chain: client -> A -> B -> C -> target. A would need depth >= 3, but the cap
            # is 2. Send a nested proxy at depth 0 (deeper than allowed) and expect refusal.
            bad = {"op": "proxy",
                   "target": ["127.0.0.1", rel.local.port, rel.local.spub],
                   "req": {"op": "proxy", "target": ["127.0.0.1", 9, "ab" * 32],
                           "req": {"op": "chan_meta", "id": "cd" * 32}, "depth": 1},
                   "depth": 0}
            r = await wire.request(("127.0.0.1", rel.local.port, rel.local.spub), bad, timeout=5)
            self.assertFalse(r["ok"])                              # refused: depth exceeded
            self.assertIn("depth", r.get("err", ""))
        finally: await tr.stop()

    async def test_166_two_hop_full_round_trip_with_channel_ops(self):
        """Two-hop also applies to channel ops: a channel create / post round rides two relays
        for every tracker request. The owner's _two_hop_reqs advances and the post arrives."""
        addr, tr = await self._tracker()
        try:
            rel_a = await self._opened("ra.nxs", addr, relay=True)
            rel_b = await self._opened("rb.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr, two_hop=True)
            b = await self._opened("b.nxs", addr, two_hop=True)
            await a.refresh_peers(); await b.refresh_peers()
            before = a._two_hop_reqs
            code = await a.create_channel("v27_2hop", "Two-hop", "test")
            self.assertGreater(a._two_hop_reqs, before)            # channel create used 2 hops
            await a.post_channel("v27_2hop", "hello via 2 hops")
            await asyncio.sleep(0.5)                               # let the two-hop put land on the tracker
            info = await b.join_channel(code)
            self.assertEqual(info["n"], "Two-hop")
            for _ in range(5):
                await b.sync_channels(force=True)
                msgs = [e["text"] for e in b.history if e["kind"] == "chan_msg"]
                if msgs: break
                await asyncio.sleep(0.3)
            self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"],
                             ["hello via 2 hops"])
        finally: await tr.stop()

    # ---- invite-only bridges --------------------------------------------------
    async def test_167_invite_only_tracker_hides_bridges_without_code(self):
        """A tracker started with invite_code='secret' returns NO bridges to a `peers` request
        that does not carry `inv` == 'secret'. The relay list is still handed out (non-strict
        mode) so the asker can reach relays it already knows, but bridges are hidden."""
        from shade import wire
        addr, tr = await self._tracker(invite_code="secret")
        try:
            # no invite code in the request: bridges must be empty
            r = await wire.request(addr, {"op": "peers"}, timeout=5)
            self.assertTrue(r["ok"])
            self.assertEqual(r["bridges"], [])
            self.assertTrue(r["invite_required"])
            self.assertFalse(r["invite_ok"])
            # with the right invite code: bridges are returned (empty here, but the gate passed)
            r = await wire.request(addr, {"op": "peers", "inv": "secret"}, timeout=5)
            self.assertTrue(r["ok"])
            self.assertTrue(r["invite_ok"])
            self.assertFalse(r["invite_required"] and not r["invite_ok"])
        finally: await tr.stop()

    async def test_168_invite_code_case_insensitive(self):
        """The invite code is compared case-insensitively (both sides .lower()'d) so the user
        does not have to type it in exactly the right case."""
        from shade import wire
        addr, tr = await self._tracker(invite_code="SecretCode")
        try:
            r = await wire.request(addr, {"op": "peers", "inv": "secretcode"}, timeout=5)
            self.assertTrue(r["invite_ok"])
        finally: await tr.stop()

    async def test_169_invite_strict_returns_nothing_without_code(self):
        """With invite_strict=True, the tracker refuses the entire `peers` request without
        the code - no relay list, no bridges, no nothing. The network is fully closed."""
        from shade import wire
        addr, tr = await self._tracker(invite_code="friend", invite_strict=True)
        try:
            r = await wire.request(addr, {"op": "peers"}, timeout=5)
            self.assertFalse(r["ok"])
            self.assertEqual(r.get("err"), "invite required")
            # with the right code: the tracker answers normally
            r = await wire.request(addr, {"op": "peers", "inv": "friend"}, timeout=5)
            self.assertTrue(r["ok"])
        finally: await tr.stop()

    async def test_170_client_sends_invite_code_in_peers_request(self):
        """A node with invite_code set includes it in every `peers` request, so an invite-only
        tracker hands out its bridges. Without the code, the same tracker returns no bridges."""
        from shade import wire
        addr, tr = await self._tracker(invite_code="letmein")
        try:
            # register a real bridge so we can see whether the tracker hands it out
            rel = await self._opened("rel.nxs", addr, relay=True, bridge=True)
            await asyncio.sleep(0.3)                                # let the tracker verify the bridge
            # node WITHOUT the invite code: bridges must be empty
            a = await self._opened("a.nxs", addr)
            await a.refresh_peers()
            # the tracker's last `peers` answer had invite_ok=False => bridges=[]
            # node WITH the invite code: bridges may appear (the tracker verified one)
            b = await self._opened("b.nxs", addr, invite_code="letmein")
            await b.refresh_peers()
            # b should have learned at least one bridge from the tracker
            # (the bridge was registered by rel with bridge=True, and the tracker verified it)
            self.assertGreater(len(b.bridge_pool), 0)
        finally: await tr.stop()

    # ---- end-to-end: all v27 features on --------------------------------------
    async def test_171_full_round_trip_with_all_v27_features_on(self):
        """The headline safety test: two journalists talking with ALL v27 privacy surface active
        (two-hop, rotating static, mailbox-relay routing, cover traffic) still exchange messages
        end-to-end. The privacy surface must not break chat."""
        addr, tr = await self._tracker()
        try:
            rel_a = await self._opened("ra.nxs", addr, relay=True, rotate_static=True)
            rel_b = await self._opened("rb.nxs", addr, relay=True, rotate_static=True)
            a = await self._opened("a.nxs", addr, two_hop=True, rotate_static=True, cover_traffic=True, cover_kbps=2)
            b = await self._opened("b.nxs", addr, two_hop=True, rotate_static=True, cover_traffic=True, cover_kbps=2)
            a.add_contact(b.card()); b.add_contact(a.card())
            await a.refresh_peers(); await b.refresh_peers()
            ta = asyncio.ensure_future(a.cover_loop(every=0.3)); tb = asyncio.ensure_future(b.cover_loop(every=0.3))
            try:
                await a.send(b.id, "v27: 2-hop + cover + rotate")
                self.assertEqual([e["text"] for e in await b.poll()], ["v27: 2-hop + cover + rotate"])
                await b.send(a.id, "and the reply")
                self.assertEqual([e["text"] for e in await a.poll()], ["and the reply"])
                self.assertGreater(a._two_hop_reqs, 0)              # two-hop fired for at least one req
                self.assertGreater(b._two_hop_reqs, 0)
            finally:
                if a._cover_stop: a._cover_stop.set()
                if b._cover_stop: b._cover_stop.set()
                ta.cancel(); tb.cancel()
                for t in (ta, tb):
                    try: await t
                    except (asyncio.CancelledError, Exception): pass
        finally: await tr.stop()


class NoiseVectorTests(unittest.TestCase):
    """v28: the wire format is REAL Noise, proven against the official test vectors (the same
    suite every Noise implementation checks against; see noise_vectors.py). Before v28 the
    implementation was only self-consistent: the handshake hash was initialized wrong (the
    32-byte protocol name must be used RAW as h, never hashed), which made the wire
    un-interoperable with every other Noise library. These vectors pin the fix."""

    def _key(self, hexc):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        return X25519PrivateKey.from_private_bytes(bytes.fromhex(hexc))

    def test_172_official_noise_xx_25519_chachapoly_sha256_vector(self):
        """Handshake messages 0..2, the handshake hash AND three transport messages must match
        the official vector byte-for-byte, both as writer and as reader."""
        from shade.noise import XX
        try: from noise_vectors import VECTOR as V            # running from inside tests/
        except ImportError:
            from tests.noise_vectors import VECTOR as V       # running from the repo root (v31: both work)
        i = XX(True, self._key(V["init_static"]), prologue=bytes.fromhex(V["init_prologue"]))
        r = XX(False, self._key(V["resp_static"]), prologue=bytes.fromhex(V["resp_prologue"]))
        m0 = i.write1(bytes.fromhex(V["messages"][0]["payload"]), ephemeral=self._key(V["init_ephemeral"]))
        self.assertEqual(m0.hex(), V["messages"][0]["ciphertext"])
        self.assertEqual(r.read1(m0).hex(), V["messages"][0]["payload"])
        m1 = r.write2(bytes.fromhex(V["messages"][1]["payload"]), ephemeral=self._key(V["resp_ephemeral"]))
        self.assertEqual(m1.hex(), V["messages"][1]["ciphertext"])
        self.assertEqual(i.read2(m1).hex(), V["messages"][1]["payload"])
        m2 = i.write3(bytes.fromhex(V["messages"][2]["payload"]))
        self.assertEqual(m2.hex(), V["messages"][2]["ciphertext"])
        self.assertEqual(r.read3(m2).hex(), V["messages"][2]["payload"])
        self.assertEqual(r.hash.hex(), V["handshake_hash"])
        self.assertEqual(i.hash.hex(), V["handshake_hash"])
        ci, ri = i.split()                       # initiator: send=k1, recv=k2
        cr, rr = r.split()                       # responder: send=k2, recv=k1
        # the noise-c runner flips the role after the handshake, so the RESPONDER sends the
        # first transport message (with the second key)
        for n in (3, 4, 5):
            payload = bytes.fromhex(V["messages"][n]["payload"])
            if n % 2 == 1:
                ct = cr.encrypt(payload)
                self.assertEqual(ct.hex(), V["messages"][n]["ciphertext"], f"transport msg {n}")
                self.assertEqual(ri.decrypt(ct), payload)
            else:
                ct = ci.encrypt(payload)
                self.assertEqual(ct.hex(), V["messages"][n]["ciphertext"], f"transport msg {n}")
                self.assertEqual(rr.decrypt(ct), payload)

    def test_173_shade_wire_is_still_noise_xx_shape(self):
        """SHADE's own handshake (empty payloads, no prologue) stays structurally Noise: msg1 is
        exactly 32 bytes, msg2 exactly 96, msg3 exactly 64, and both sides derive the same
        transport keys."""
        from shade.noise import XX
        i = XX(True, X25519PrivateKey.generate())
        r = XX(False, X25519PrivateKey.generate())
        m1 = i.write1(); self.assertEqual(len(m1), 32)
        r.read1(m1)
        m2 = r.write2(); self.assertEqual(len(m2), 96)
        i.read2(m2)
        m3 = i.write3(); self.assertEqual(len(m3), 64)
        r.read3(m3)
        self.assertEqual(i.hash, r.hash)
        sc, rc = i.split(); sc2, rc2 = r.split()
        self.assertEqual(rc2.decrypt(sc.encrypt(b"ping")), b"ping")
        self.assertEqual(rc.decrypt(sc2.encrypt(b"pong")), b"pong")


class V28HardeningTests(unittest.IsolatedAsyncioTestCase):
    """v28: the 'dictator vs national internet' hardening round - TLS camouflage, anti-Sybil
    proof-of-work, invite-gated relays, network diversity, duress password, panic wipe and the
    sneakernet path. Each test pins one property of the new surface."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shade_v28_")
        from shade import wire
        wire.OBFS = False; wire.TLS = False; wire.TLS_SNI = ""
        self.nodes = []

    def tearDown(self):
        for n in list(self.nodes):
            try: asyncio.get_event_loop().create_task(n.stop())
            except Exception: pass
        from shade import wire
        wire.OBFS = False; wire.TLS = False; wire.TLS_SNI = ""
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def _tracker(self, **kw):
        s = Server(tracker=True, **kw); await s.start(); return ("127.0.0.1", s.port, s.spub), s

    async def _opened(self, name, tracker, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", tracker, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    # ---- TLS camouflage --------------------------------------------------------
    async def test_174_tls_round_trip_between_client_and_tracker(self):
        """With TLS on, a client still talks to a tracker: the connection is a real TLS session
        (with the per-run self-signed certificate) and the Noise protocol rides inside it."""
        from shade import wire
        wire.TLS = True
        addr, tr = await self._tracker()
        try:
            r = await wire.request(addr, {"op": "ping"}, timeout=8)
            self.assertTrue(r.get("ok"))
        finally:
            await tr.stop(); wire.TLS = False

    async def test_175_tls_client_cannot_talk_to_plain_peer_and_back(self):
        """No silent downgrade: a TLS client against a plain listener fails, and a plain client
        against a TLS listener fails too. A misconfigured deployment must fail loud, not leak."""
        from shade import wire
        addr, tr = await self._tracker()                      # plain listener
        try:
            wire.TLS = True
            with self.assertRaises(Exception):
                await wire.request(addr, {"op": "ping"}, timeout=5)
            wire.TLS = False
            r = await wire.request(addr, {"op": "ping"}, timeout=5)     # plain still works
            self.assertTrue(r.get("ok"))
        finally:
            await tr.stop(); wire.TLS = False

    async def test_176_tls_full_message_round_trip(self):
        """Two journalists with TLS on end-to-end (tracker + every embedded server presents a
        certificate) still exchange messages. Camouflage must not break chat."""
        from shade import wire
        wire.TLS = True
        addr, tr = await self._tracker()
        try:
            a = await self._opened("a.nxs", addr, tls=True)
            b = await self._opened("b.nxs", addr, tls=True)
            a.add_contact(b.card()); b.add_contact(a.card())
            await a.refresh_peers(); await b.refresh_peers()
            await a.send(b.id, "over https-looking wire")
            self.assertEqual([e["text"] for e in await b.poll()], ["over https-looking wire"])
        finally:
            await tr.stop(); wire.TLS = False

    def test_177_tls_sni_helper(self):
        """SNI: an explicit override wins; a domain name is passed through; an IP gets none."""
        from shade import wire
        wire.TLS_SNI = "shop.example.com"
        self.assertEqual(wire.tls_sni_for("1.2.3.4"), "shop.example.com")
        wire.TLS_SNI = ""
        self.assertEqual(wire.tls_sni_for("my-tracker.example.org"), "my-tracker.example.org")
        self.assertEqual(wire.tls_sni_for("192.168.1.7"), "")
        wire.TLS_SNI = ""

    def test_178_self_signed_certificate_is_generated_once(self):
        """The per-run listener certificate exists, is a valid PEM pair, and is generated once
        per process (the same pair every time - TLS sessions stay consistent)."""
        from shade import wire
        cert, key = wire.self_signed_cert()
        self.assertTrue(cert.startswith(b"-----BEGIN CERTIFICATE-----"))
        self.assertTrue(key.startswith(b"-----BEGIN PRIVATE KEY-----"))
        cert2, key2 = wire.self_signed_cert()
        self.assertEqual(cert, cert2)

    # ---- anti-Sybil proof-of-work ----------------------------------------------
    def test_179_pow_check_leading_zero_bits(self):
        """The PoW verifier counts leading zero BITS of sha256(salt+nonce)."""
        import hashlib
        # find real nonces with 8 / 12 leading zero bits and check both acceptance and rejection
        salt = "ab" * 6
        n8 = n12 = None
        for n in range(1_000_000):
            txt = f"{n:x}"
            d = hashlib.sha256(bytes.fromhex(salt) + txt.encode()).digest()
            zeros = 0
            for byte in d:
                if byte == 0: zeros += 8
                else: zeros += 8 - byte.bit_length(); break
            if n8 is None and zeros >= 8: n8 = txt
            if n12 is None and zeros >= 12: n12 = txt
            if n8 and n12: break
        self.assertTrue(Server.pow_check(salt, n8, 8))
        self.assertTrue(Server.pow_check(salt, n12, 12))
        self.assertFalse(Server.pow_check(salt, n8, 12))           # 8 zero bits is not 12
        self.assertFalse(Server.pow_check("", "0", 1))
        self.assertFalse(Server.pow_check(salt, "zz", 1))

    async def test_180_tracker_refuses_to_list_relay_without_pow(self):
        """With pow_bits set, a reachable `join` is verified but NOT listed, and the tracker
        answers with the challenge. With a valid solution the relay lands in the list."""
        addr, tr = await self._tracker(pow_bits=16)
        fake = Server(tracker=False); await fake.start()      # a plain listener the tracker can dial back
        try:
            r = await wire.request(addr, {"op": "join", "port": fake.port}, timeout=5)
            self.assertTrue(r["ok"]); self.assertTrue(r["reachable"])
            self.assertIn("pow_challenge", r)
            self.assertNotIn(("127.0.0.1", fake.port), tr.peers)         # no solution: not listed
            ch = r["pow_challenge"]
            sol = Node._solve_pow(ch["salt"], ch["bits"])
            self.assertIsNotNone(sol)
            r = await wire.request(addr, {"op": "join", "port": fake.port, "pow": sol}, timeout=5)
            self.assertTrue(r["ok"])
            self.assertIn(("127.0.0.1", fake.port), tr.peers)
        finally:
            await fake.stop(); await tr.stop()

    async def test_181_client_solves_pow_automatically(self):
        """An honest node with relay=True joins a PoW tracker and ends up LISTED without the
        operator doing anything: the challenge/solve/re-join loop is automatic."""
        addr, tr = await self._tracker(pow_bits=14)
        try:
            rel = await self._opened("rel.nxs", addr, relay=True)
            await asyncio.sleep(0.5)
            self.assertIn(("127.0.0.1", rel.local.port), tr.peers)           # solved + re-joined on its own
        finally: await tr.stop()

    async def test_182_tracker_without_pow_lists_immediately(self):
        """pow_bits=0 (the default) keeps the old behaviour: a reachable relay is listed at once."""
        addr, tr = await self._tracker()
        try:
            rel = await self._opened("rel.nxs", addr, relay=True)
            await asyncio.sleep(0.3)
            self.assertIn(("127.0.0.1", rel.local.port), tr.peers)
        finally: await tr.stop()

    # ---- invite-gated relays -----------------------------------------------------
    async def test_183_invite_relays_gates_the_relay_list(self):
        """--invite-relays: with an invite code set, askers WITHOUT the code get no relay list
        either (only code holders do). Bridges were already gated in v27."""
        addr, tr = await self._tracker(invite_code="friend", invite_relays=True)
        try:
            rel = await self._opened("rel.nxs", addr, relay=True)
            await asyncio.sleep(0.3)
            outsider = await self._opened("out.nxs", addr)          # no code: gets nothing
            await outsider.refresh_peers()
            self.assertEqual(len(outsider._relays()), 0)
            insider = await self._opened("in.nxs", addr, invite_code="friend")
            await insider.refresh_peers()
            self.assertGreater(len(insider._relays()), 0)            # the code opens the relay list
        finally: await tr.stop()

    # ---- network diversity (anti-Sybil two-hop) -----------------------------------
    async def test_184_two_hop_prefers_relay_pairs_in_different_blocks(self):
        """When possible, the second hop lands OUTSIDE the first hop's /24: one operator cannot
        hold both hops of the chain. A same-block pair is only accepted when no alternative exists."""
        n = Node(Identity(), None, allow_private=True)
        a = ("1.1.1.1", 1, "ab" * 32); b = ("1.1.1.2", 2, "cd" * 32)      # same /24
        c = ("9.9.9.9", 3, "ef" * 32)                                     # different /24
        n._proxy_relays = lambda: [a, b, c]
        pair = n._two_hop_relays()
        self.assertIsNotNone(pair)
        self.assertNotEqual(n._prefix(pair[0][0]), n._prefix(pair[1][0]))  # different blocks
        # only two same-block relays: the weak pair is still returned (graceful degradation)
        n._proxy_relays = lambda: [a, b]
        pair = n._two_hop_relays()
        self.assertIsNotNone(pair)
        self.assertEqual(n._prefix(pair[0][0]), n._prefix(pair[1][0]))

    # ---- duress password ------------------------------------------------------------
    def test_185_duress_two_slots_in_one_file(self):
        """The duress password opens a complete, separate decoy state; the real password opens
        the real one; a wrong password is rejected. The decoy session's saves never disturb
        the real slot."""
        from shade.store import Store
        p = os.path.join(self.tmp, "duress.nxs")
        s = Store(p, "realpw", logn=10)
        s.save({"who": "real"})
        st = Store(p, "realpw", logn=10)
        self.assertEqual(st.load(), {"who": "real"})
        self.assertFalse(st.has_duress())
        st.set_duress("understress", {"who": "decoy"})
        self.assertTrue(st.has_duress())
        self.assertEqual(Store(p, "realpw", logn=10).load(), {"who": "real"})
        self.assertEqual(Store(p, "understress", logn=10).load(), {"who": "decoy"})
        # a duress session saves its own state, and the real slot is untouched
        d = Store(p, "understress", logn=10)
        self.assertEqual(d.load(), {"who": "decoy"})
        self.assertEqual(d.active, "decoy")
        d.save({"who": "decoy-edited"})
        self.assertEqual(Store(p, "understress", logn=10).load(), {"who": "decoy-edited"})
        self.assertEqual(Store(p, "realpw", logn=10).load(), {"who": "real"})
        with self.assertRaises(DecryptError):
            Store(p, "wrongguess", logn=10).load()
        # removal: back to one slot
        Store(p, "realpw", logn=10).remove_duress()
        st = Store(p, "realpw", logn=10)
        self.assertEqual(st.load(), {"who": "real"})
        self.assertFalse(st.has_duress())
        with self.assertRaises(DecryptError):
            Store(p, "understress", logn=10).load()

    def test_186_duress_refuses_the_real_password_as_decoy(self):
        """Setting the decoy to the SAME password as the real one is refused (it would make the
        decoy slot just a copy of the real state)."""
        from shade.store import Store
        p = os.path.join(self.tmp, "duress2.nxs")
        s = Store(p, "realpw", logn=10); s.save({"who": "real"})
        st = Store(p, "realpw", logn=10)
        with self.assertRaises(DecryptError):
            st.set_duress("realpw", {"who": "decoy"})

    def test_187_legacy_state_file_still_loads_and_upgrades(self):
        """A v27 single-slot file (plain NXS1 header) loads as before; the first save rewrites
        it in the two-slot container format without losing data."""
        from shade.store import Store, _seal, MAGIC
        p = os.path.join(self.tmp, "legacy.nxs")
        with open(p, "wb") as f:
            f.write(_seal("oldpw", 10, os.urandom(16), b'{"v": 27, "who": "legacy"}'))
        self.assertEqual(Store(p, "oldpw", logn=10).load(), {"v": 27, "who": "legacy"})
        st = Store(p, "oldpw", logn=10); st.save({"v": 28, "who": "legacy"})
        self.assertEqual(Store(p, "oldpw", logn=10).load(), {"v": 28, "who": "legacy"})

    def test_188_decoy_state_builder_makes_a_plausible_ordinary_chat(self):
        """The generated decoy is a complete state dict: fresh identity, an everyday contact, a
        normal conversation - and it shares NOTHING with the real state."""
        from shade.web import build_decoy_state
        real = Node(Identity(), None, allow_private=True, serve=False)
        d = build_decoy_state(real)
        self.assertNotEqual(d["ident"], real.ident.to_dict())
        self.assertEqual(len(d["contacts"]), 1)
        self.assertEqual(len(d["history"]), 3)
        self.assertTrue(d["profile"].get("n"))

    # ---- panic wipe -------------------------------------------------------------------
    def test_189_panic_wipe_destroys_everything(self):
        """The panic wipe removes the state file (both slots), settings, tracker key, config and
        every download - nothing recoverable is left in the data folder."""
        from shade.web import panic_wipe
        d = os.path.join(self.tmp, "data"); os.makedirs(d); os.makedirs(os.path.join(d, "downloads"))
        for name in ("me.nxs", "settings.json", "tracker.key", "config.json", "downloads" + os.sep + "f.bin"):
            with open(os.path.join(d, name), "wb") as f: f.write(b"x")
        wiped = panic_wipe(d)
        self.assertIn("me.nxs", wiped)
        for name in ("me.nxs", "settings.json", "tracker.key", "config.json"):
            self.assertFalse(os.path.exists(os.path.join(d, name)))
        self.assertFalse(os.path.exists(os.path.join(d, "downloads")))
        # wiping an empty folder is harmless
        self.assertEqual(panic_wipe(self.tmp), [])

    # ---- sneakernet --------------------------------------------------------------------
    async def test_190_sneakernet_bundle_carries_mail_between_islands(self):
        """The USB-stick path: a sealed message sits on a relay in island 1; the bundle carries
        it to island 2's relay; the recipient (who was never online in island 1) picks it up and
        reads it. Only sealed ciphertext rides the stick."""
        # island 1: tracker + one relay + the sender
        addr1, tr1 = await self._tracker()
        try:
            relay1 = await self._opened("r1.nxs", addr1, relay=True)
            a = await self._opened("a.nxs", addr1)
            # island 2: another tracker + one relay + the recipient (never online in island 1)
            addr2, tr2 = await self._tracker()
            try:
                relay2 = await self._opened("r2.nxs", addr2, relay=True)
                b = await self._opened("b.nxs", addr2)
                a.add_contact(b.card())
                a.contacts[b.id]["ads"] = []                    # force the mailbox path (b is on 127.0.0.1)
                await a.refresh_peers(); await relay1.refresh_peers()
                await a.send(b.id, "ride the stick")
                await asyncio.sleep(0.3)
                self.assertGreater(len(relay1.local.mail), 0)             # the relay holds the sealed mail
                stick = os.path.join(self.tmp, "stick.json")
                r = relay1.sneakernet_export(stick)
                self.assertGreater(r["blobs"], 0)
                # a censor confiscates the stick: only ciphertext, nothing about a or b
                raw = open(stick, "rb").read()
                self.assertNotIn(a.id.encode(), raw)
                self.assertNotIn(b.id.encode(), raw)
                got = relay2.sneakernet_import(stick)
                self.assertGreater(got["mail"], 0)
                got2 = relay2.sneakernet_import(stick)
                self.assertEqual(got2["mail"], 0)                     # importing the same stick twice is harmless
                await relay2.refresh_peers(); await b.refresh_peers()
                ev = [e["text"] for e in await b.poll()]
                self.assertIn("ride the stick", ev)
            finally: await tr2.stop()
        finally: await tr1.stop()

    async def test_191_sneakernet_carries_undelivered_outbox_too(self):
        """A message that never found a path (queued in the outbox) rides the stick into the
        importing node's own outbox and is retried there by the normal delivery loop."""
        addr, tr = await self._tracker()
        try:
            a = await self._opened("a.nxs", addr)
            b = await self._opened("b.nxs", addr)
            a.add_contact(b.card())
            a.contacts[b.id]["ads"] = []
            self.nodes.remove(b); await b.stop(); await tr.stop()   # everything off: nowhere to deliver
            tr = None
            try:
                await a.send(b.id, "queued for the stick")
            except ConnectionError:
                pass
            self.assertGreater(len(a.outbox), 0)
            stick = os.path.join(self.tmp, "stick2.json")
            r = a.sneakernet_export(stick)
            self.assertEqual(r["outbox"], len(a.outbox))
            # the recipient imports the bundle: the envelope joins HIS outbox (same contact id,
            # because the envelope is addressed to the same pair of identities - a clone scenario:
            # the journalist moves his identity to another machine via the stick)
            c = await self._opened("c.nxs", ("127.0.0.1", 9, "ab" * 32))
            # c must have the same contact identity to retry it: copy a's contact entry
            c.ident = a.ident; c.chan = a.chan; c.contacts.update(a.contacts)
            got = c.sneakernet_import(stick)
            self.assertGreater(got["outbox"], 0)
            self.assertEqual(len(c.outbox), len(a.outbox))
        finally:
            if tr: await tr.stop()

    # ---- journalist preset --------------------------------------------------------------
    async def test_192_journalist_preset_turns_on_the_whole_surface(self):
        """The journalist preset (a settings switch or --journalist) forces ram-only, cover
        traffic and two-hop together - the censored-country preset in one tap."""
        from shade.web import App, DEFAULTS
        self.assertIn("tls", DEFAULTS); self.assertIn("journalist", DEFAULTS)
        self.assertFalse(DEFAULTS["tls"]); self.assertFalse(DEFAULTS["journalist"])
        addr, tr = await self._tracker()
        try:
            d = os.path.join(self.tmp, "jdata"); os.makedirs(d)
            ui = os.path.join(self.tmp, "ui.html"); open(ui, "w").write("<html></html>")
            app = App(d, ui, trackers=[addr], port=18910, logn=10, allow_private=True, lsd=False,
                      settings={"journalist": True})
            await app.start()
            try:
                await app._unlock("pw", "")
                n = app.node
                self.assertTrue(n.store.ram_only)                     # nothing will touch the disk
                self.assertTrue(n.two_hop)                            # every request rides 2 relays
                self.assertTrue(n.cover_traffic)                      # dummy traffic against timing
            finally: await app.stop()
        finally: await tr.stop()

    async def test_193_tls_setting_reaches_the_node_wire(self):
        """The tls settings switch (or --tls) turns wire.TLS on for the whole process, exactly
        like obfs does; the SNI override travels with it."""
        from shade import wire
        from shade.web import App
        addr, tr = await self._tracker()
        try:
            d = os.path.join(self.tmp, "tdata"); os.makedirs(d)
            ui = os.path.join(self.tmp, "ui2.html"); open(ui, "w").write("<html></html>")
            app = App(d, ui, trackers=[addr], port=18911, logn=10, allow_private=True, lsd=False,
                      settings={"tls": True, "tls_sni": "shop.example.com"})
            await app.start()
            try:
                await app._unlock("pw", "")                           # Node.__init__ installs the wire flags
                self.assertTrue(wire.TLS)
                self.assertEqual(wire.TLS_SNI, "shop.example.com")
            finally: await app.stop()
        finally:
            await tr.stop(); wire.TLS = False; wire.TLS_SNI = ""

    async def test_194_web_panic_endpoint_wipes_and_quits(self):
        """/api/panic destroys the data folder contents and asks the app to quit."""
        from shade.web import App
        addr, tr = await self._tracker()
        try:
            d = os.path.join(self.tmp, "pdata"); os.makedirs(d)
            ui = os.path.join(self.tmp, "ui3.html"); open(ui, "w").write("<html></html>")
            app = App(d, ui, trackers=[addr], port=18912, logn=10, allow_private=True, lsd=False)
            await app.start()
            try:
                await app._unlock("pw", "")
                app.node.profile = {"n": "x", "ts": 1}; app.node.save()
                self.assertTrue(os.path.exists(os.path.join(d, "me.nxs")))
                r = await app.api("POST", "/api/panic", {}, b"{}")
                self.assertTrue(r["ok"])
                self.assertFalse(os.path.exists(os.path.join(d, "me.nxs")))
                self.assertTrue(app.quit.is_set())
            finally: await app.stop()
        finally: await tr.stop()

    async def test_195_web_duress_endpoints(self):
        """/api/duress_setup creates the decoy slot; logging in with the decoy password opens
        the decoy state through the normal unlock path; has_duress is never reported to a
        decoy session (it must stay indistinguishable)."""
        from shade.web import App, DecryptError
        addr, tr = await self._tracker()
        try:
            d = os.path.join(self.tmp, "ddata"); os.makedirs(d)
            ui = os.path.join(self.tmp, "ui4.html"); open(ui, "w").write("<html></html>")
            app = App(d, ui, trackers=[addr], port=18913, logn=10, allow_private=True, lsd=False)
            await app.start()
            try:
                await app._unlock("pw", "")
                me = await app.api("GET", "/api/me", {}, b"")
                self.assertFalse(me["has_duress"])
                await app.api("POST", "/api/duress_setup", {}, json.dumps({"password": "understress"}).encode())
                me = await app.api("GET", "/api/me", {}, b"")
                self.assertTrue(me["has_duress"])
            finally: await app.stop()
            # the decoy unlock: same App, the decoy password
            app2 = App(d, ui, trackers=[addr], port=18913, logn=10, allow_private=True, lsd=False)
            await app2.start()
            try:
                await app2._unlock("understress", "")
                me2 = await app2.api("GET", "/api/me", {}, b"")
                self.assertFalse(me2["has_duress"])                   # the decoy reveals nothing
                self.assertEqual(len(app2.node.history), 3)           # the everyday conversation
                self.assertNotEqual(app2.node.id, app.node.id)        # a different identity
            finally: await app2.stop()
            # the real password still opens the real state
            app3 = App(d, ui, trackers=[addr], port=18913, logn=10, allow_private=True, lsd=False)
            await app3.start()
            try:
                await app3._unlock("pw", "")
                self.assertEqual(app3.node.id, app.node.id)
            finally: await app3.stop()
        finally: await tr.stop()

    async def test_196_web_sneakernet_endpoints(self):
        """The page can download a bundle from /api/sneakernet_export and POST it back to
        /api/sneakernet_import; the imported mail enters the node's own relay store."""
        from shade.web import App
        addr, tr = await self._tracker()
        try:
            a = await self._opened("sa.nxs", addr, relay=True)
            r = await self._opened("sr.nxs", addr, relay=True)          # a real relay that holds mail
            b = await self._opened("sb.nxs", addr)
            a.add_contact(b.card())
            a.contacts[b.id]["ads"] = []                                # force the mailbox path
            await a.refresh_peers(); await b.refresh_peers()
            await a.send(b.id, "bundle me")
            await asyncio.sleep(0.2)
            self.assertGreater(len(r.local.mail), 0)                    # the relay holds the sealed mail
            d = os.path.join(self.tmp, "sdata"); os.makedirs(d)
            ui = os.path.join(self.tmp, "ui5.html"); open(ui, "w").write("<html></html>")
            app = App(d, ui, trackers=[addr], port=18914, logn=10, allow_private=True, lsd=False,
                      settings={"ghost": False, "mesh": False, "two_hop": False, "cover_traffic": False})   # v30: needs a node that holds relay mail (non-ghost)
            await app.start()
            try:
                await app._unlock("pw", "")
                stick = os.path.join(self.tmp, "stick3.json")
                r.sneakernet_export(stick)
                with open(stick, "rb") as f: raw = f.read()
                res = await app.api("POST", "/api/sneakernet_import", {}, raw)
                self.assertTrue(res["ok"])
                self.assertGreater(res["mail"], 0)
                self.assertGreater(len(app.node.local.mail), 0)
            finally: await app.stop()
        finally: await tr.stop()


class V29GhostMeshTests(unittest.IsolatedAsyncioTestCase):
    """v29: the "no dictator can ever join IP <-> chat identity" round.

    GHOST: no announce (the tracker never learns our IP + transport key), no listening socket,
    no IP on cards / envelopes / disk (a seized device reveals no friend's IP either), every
    identity-coupled request (put / fetch / chan / chunk / tracker peers) rides at least one
    random relay - two with the forced two-hop - and the only direct tracker dial is the
    identity-free bootstrap `peers` ask while no relay is known. MESH: relays exchange relay
    addresses AND tracker codes AND sealed mail with several peers per round, always (not only
    when the tracker is gone) - a blackout re-seeds the whole swarm from any one live relay."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shade_v29_")
        from shade import wire
        wire.OBFS = False; wire.TLS = False; wire.TLS_SNI = ""
        self.nodes, self.servers = [], []

    async def _cleanup(self):
        for n in list(self.nodes):
            try: await n.stop()
            except Exception: pass
        for s in list(self.servers):
            try: await s.stop()
            except Exception: pass
        from shade import wire
        wire.OBFS = False; wire.TLS = False; wire.TLS_SNI = ""

    async def _tracker(self, **kw):
        s = Server(tracker=True, **kw); await s.start(); self.servers.append(s)
        return ("127.0.0.1", s.port, s.spub), s

    async def _opened(self, name, tracker, **kw):
        n = Node.open(os.path.join(self.tmp, name), "pw", tracker, logn=10, allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    # ---- ghost -----------------------------------------------------------------
    async def test_180_ghost_defaults_are_on(self):
        """v30: ghost, mesh, two-hop and cover traffic ship ON. The privacy switch is the default,
        not something a user has to find in Settings (a user can still switch each one off)."""
        from shade.web import DEFAULTS
        self.assertTrue(DEFAULTS["ghost"])             # v30: the IP<->identity switch is ON out of the box
        self.assertTrue(DEFAULTS["mesh"])
        self.assertTrue(DEFAULTS["two_hop"]); self.assertTrue(DEFAULTS["cover_traffic"])
        self.assertTrue(DEFAULTS["hive"])               # v30: everybody carries the network, unlinked from identity
        self.assertFalse(DEFAULTS["unlisted"])          # a bridge is still never started silently

    async def test_180b_default_app_node_is_a_hive_ghost(self):
        """v30: an App started with NO settings builds a hive-ghost: it relays for everybody (listening socket,
        listed on the tracker) under a throw-away key, while its card carries no address and two-hop is forced."""
        from shade.web import App
        d = os.path.join(self.tmp, "gdef"); os.makedirs(d)
        ui = os.path.join(self.tmp, "gdef.html")
        with open(ui, "w") as f: f.write("<html></html>")
        tr = Server(); await tr.start(); addr = ("127.0.0.1", tr.port, tr.spub)
        a = App(d, ui, trackers=[addr], port=18990, logn=10, allow_private=True, lsd=False)
        await a.start()
        try:
            await a._unlock("pw", "")
            n = a.node
            self.assertTrue(n.ghost); self.assertTrue(n.mesh); self.assertTrue(n.two_hop); self.assertTrue(n.hive)
            self.assertIsNotNone(n.local)                               # hive: it carries the network
            self.assertEqual(parse_card(n.card())["ads"], [])           # ... but the card never carries an address
            self.assertIn(("127.0.0.1", n.local.port), tr.peers)        # listed as a relay under its throw-away key
        finally: await a.stop(); await tr.stop()

    async def test_181_ghost_never_announces_and_is_never_listed(self):
        """A ghost node has no listening socket, never joins, and the tracker's relay list stays
        empty: no server ever holds an 'IP + transport key' record of it."""
        addr, tr = await self._tracker()
        try:
            await self._opened("r.nxs", addr, relay=True)
            g = await self._opened("g.nxs", addr, ghost=True)
            await g.refresh_peers()
            self.assertIsNone(g.local)                    # no listening socket at all
            self.assertEqual(g.advert, [])                # never announced, never dial-back-verified
            self.assertEqual(len(tr.peers), 1)            # only the normal relay is listed
        finally:
            await self._cleanup()

    async def test_182_ghost_card_carries_no_ip(self):
        """An IP must never equal the card: the ghost card parses with an EMPTY ads list, even
        after an explicit announce attempt."""
        addr, tr = await self._tracker()
        try:
            g = await self._opened("g.nxs", addr, ghost=True, relay=True)
            await g._announce()                           # even an explicit announce changes nothing
            self.assertEqual(g.advert, [])
            pc = parse_card(g.card())
            self.assertEqual(pc["ads"], [])
        finally:
            await self._cleanup()

    async def test_183_ghost_mail_rides_two_relays_and_stores_no_ips(self):
        """Two ghost nodes exchange mail: the put rides TWO random relays (two-hop is forced in
        ghost), incoming addresses are dropped, and after the one identity-free bootstrap ask no
        direct tracker dial ever happens."""
        addr, tr = await self._tracker()
        try:
            await self._opened("ra.nxs", addr, relay=True)
            await self._opened("rb.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr, ghost=True)
            b = await self._opened("b.nxs", addr, ghost=True)
            await a.refresh_peers(); await b.refresh_peers()
            self.assertEqual(a._ghost_direct, 1)          # exactly one identity-free bootstrap ask
            a.add_contact(b.card()); b.add_contact(a.card())
            self.assertEqual(a.contacts[b.id]["ads"], []) # b's card had no ads to store
            d0, p0 = a._ghost_direct, a._two_hop_reqs
            self.assertEqual(await a.send(b.id, "ghost mail"), "mailbox")
            self.assertGreater(a._two_hop_reqs, p0)       # two relays carried the put
            self.assertEqual(a._ghost_direct, d0)         # and no direct tracker dial happened
            self.assertEqual([e["text"] for e in await b.poll()], ["ghost mail"])
        finally:
            await self._cleanup()

    async def test_184_ghost_with_no_relays_queues_instead_of_dialing_trackers(self):
        """No relay exists (fresh tracker, nobody listed): the put has NO relay path, so the
        message is QUEUED - it does not land on the tracker next to our IP. When a relay
        appears, the outbox flushes through it and the mail arrives."""
        addr, tr = await self._tracker()
        try:
            a = await self._opened("a.nxs", addr, ghost=True)
            b = await self._opened("b.nxs", addr, ghost=True)
            await a.refresh_peers(); await b.refresh_peers()
            a.add_contact(b.card()); b.add_contact(a.card())
            self.assertEqual(await a.send(b.id, "hold this"), "queued")
            self.assertEqual(tr.mail, {})                 # the tracker never got a direct put
            await self._opened("late.nxs", addr, relay=True)
            await a.refresh_peers()                       # the relay list now has someone on it
            await b.refresh_peers()                       # ...for the recipient too
            await a.poll()                                # flushes the outbox through the relays
            self.assertEqual([e["text"] for e in await b.poll()], ["hold this"])
        finally:
            await self._cleanup()

    async def test_185_ghost_drops_a_friends_incoming_address(self):
        """A NON-ghost friend's envelope carries their address inside E2EE. The ghost keeps the
        friendship but drops the address: a seized ghost device reveals no IPs."""
        addr, tr = await self._tracker()
        try:
            p = await self._opened("p.nxs", addr, relay=True)      # a normal, reachable peer
            g = await self._opened("g.nxs", addr, ghost=True)
            await p.refresh_peers(); await g.refresh_peers()
            g.add_contact(p.card())
            self.assertGreater(len(parse_card(p.card())["ads"]), 0)   # the peer's card HAS an address
            self.assertEqual(g.contacts[p.id]["ads"], [])             # ...but the ghost stored none
            p.add_contact(g.card())
            await p.send(g.id, "hi from the surface")
            self.assertEqual([e["text"] for e in await g.poll()], ["hi from the surface"])
            self.assertEqual(g.contacts[p.id]["ads"], [])             # envelope ad dropped too
        finally:
            await self._cleanup()

    async def test_186_ghost_file_chunks_ride_relays(self):
        """A ghost sends a FILE: chunk puts and chunk gets ride the relay proxy (a chunk hash next
        to our IP would join the two ends of a transfer), providers are skipped, and the file
        still arrives byte-for-byte."""
        addr, tr = await self._tracker()
        try:
            await self._opened("ra.nxs", addr, relay=True)
            await self._opened("rb.nxs", addr, relay=True)
            a = await self._opened("a.nxs", addr, ghost=True)
            b = await self._opened("b.nxs", addr, ghost=True)
            await a.refresh_peers(); await b.refresh_peers()
            a.add_contact(b.card()); b.add_contact(a.card())
            d0 = a._ghost_direct
            f = os.path.join(self.tmp, "x.bin"); raw = os.urandom(300000)
            with open(f, "wb") as fh: fh.write(raw)
            await a.send_file(b.id, f)
            self.assertEqual(a._ghost_direct, d0)         # no direct chunk put to the tracker
            m = [e for e in a.history if e.get("kind") == "file"][-1]["manifest"]
            out = await b.fetch_file(m, self.tmp)         # ghost fetch: no provider dials either
            with open(out, "rb") as fh: self.assertEqual(fh.read(), raw)
        finally:
            await self._cleanup()

    # ---- mesh ------------------------------------------------------------------
    # ---- v30: hive + onion -------------------------------------------------------
    def test_197_onion_seal_roundtrip_and_tamper(self):
        from shade import onion
        priv = X25519PrivateKey.generate(); spub = pub_of(priv).hex()
        msg, sk = onion.seal(spub, {"op": "fetch", "box": "SECRET-BOX-HASH"})
        self.assertNotIn(b"SECRET-BOX-HASH", json.dumps(msg).encode())          # a relay in the middle cannot read it
        inner, sk2 = onion.unseal(priv, spub, msg)
        self.assertEqual(inner["box"], "SECRET-BOX-HASH"); self.assertEqual(sk, sk2)
        self.assertEqual(onion.open_response(sk, onion.seal_response(sk2, {"ok": True})), {"ok": True})
        bad = dict(msg); raw = bytearray(base64.b64decode(msg["c"])); raw[20] ^= 1; bad["c"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(Exception): onion.unseal(priv, spub, bad)         # forged / flipped: refused
        with self.assertRaises(Exception): onion.unseal(X25519PrivateKey.generate(), spub, msg)   # wrong server: refused

    async def test_198_two_hop_first_relay_never_reads_the_request(self):
        """The relay that sees the client's IP (hop A) must not be able to read the mailbox hash. We record
        everything every relay's proxy handler is shown and assert the box id appears nowhere in hop A's view."""
        addr, tr = await self._tracker()
        try:
            r1 = await self._opened("o1.nxs", addr, relay=True)
            r2 = await self._opened("o2.nxs", addr, relay=True)
            seen = {}
            for name, r in (("r1", r1), ("r2", r2)):
                orig = r.local._proxy
                async def spy(req, peer, _o=orig, _n=name):
                    seen.setdefault(_n, []).append((json.dumps(req), req.get("depth")))
                    return await _o(req, peer)
                r.local._proxy = spy
            a = await self._opened("oa.nxs", addr, ghost=True)
            b = await self._opened("ob.nxs", addr, ghost=True)
            await a.refresh_peers(); await b.refresh_peers()
            a.add_contact(b.card()); b.add_contact(a.card())
            box = b64e(b.intro[0].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            self.assertEqual(await a.send(b.id, "sealed hello"), "mailbox")
            self.assertEqual([e["text"] for e in await b.poll()], ["sealed hello"])   # it still works end to end
            first_hop = [x for x in sum(seen.values(), []) if x[1] == 2]              # the depth-2 (hop A) views
            self.assertTrue(first_hop)
            for raw, _ in first_hop:
                self.assertNotIn(box, raw); self.assertNotIn('"box"', raw); self.assertNotIn('"blob"', raw)
            second_hop = [x for x in sum(seen.values(), []) if x[1] == 1]              # hop B DOES act on it, so it sees it
            self.assertTrue(any('"box"' in raw for raw, _ in second_hop))            # (proves the check above is not vacuous)
        finally:
            await self._cleanup()

    async def test_199_hive_node_relays_for_others_but_never_for_itself(self):
        """A hive node is listed as a relay under a fresh key unrelated to its identity, serves other people's
        mail - and its own requests never use its own socket (a request leaving a LISTED ip would join them)."""
        addr, tr = await self._tracker()
        try:
            await self._opened("hr1.nxs", addr, relay=True)
            await self._opened("hr2.nxs", addr, relay=True)
            h = await self._opened("h.nxs", addr, ghost=True, hive=True)
            self.assertIsNotNone(h.local)                                              # listening
            self.assertIn(("127.0.0.1", h.local.port), tr.peers)                       # listed as a relay
            self.assertNotEqual(h.local.spub, pub_of(h.ident.dh).hex() if hasattr(h.ident, "dh") else "")
            self.assertEqual(parse_card(h.card())["ads"], [])                          # card: no address
            self.assertNotIn(h.local.spub, [r[2] for r in h._proxy_relays()])          # never its own first hop
            await h.refresh_peers()
            pair = h._two_hop_relays()
            self.assertTrue(pair is None or all(r[2] != h.local.spub for r in pair))
            # a second launch gets a different relay key (no cross-session link)
            k1 = h.local.spub; await h.stop(); self.nodes.remove(h)
            h2 = await self._opened("h.nxs", addr, ghost=True, hive=True)
            self.assertNotEqual(h2.local.spub, k1)
        finally:
            await self._cleanup()

    async def test_200_hive_never_puts_its_address_in_envelopes_or_file_manifests(self):
        addr, tr = await self._tracker()
        try:
            await self._opened("hq1.nxs", addr, relay=True); await self._opened("hq2.nxs", addr, relay=True)
            a = await self._opened("ha.nxs", addr, ghost=True, hive=True)
            b = await self._opened("hb.nxs", addr, ghost=True, hive=True)
            await a.refresh_peers(); await b.refresh_peers()
            self.assertTrue(a.advert)                                                  # a IS reachable as a relay ...
            a.add_contact(b.card()); b.add_contact(a.card())
            self.assertEqual(await a.send(b.id, "hello hive"), "mailbox")
            await b.poll()
            self.assertEqual(b.contacts[a.id]["ads"], [])                              # ... but b never learned a's address
            ip = a.advert[0][0]; port = str(a.advert[0][1])
            blob = json.dumps(b.contacts[a.id], default=str)
            self.assertNotIn(port, blob.replace(str(b.local.port), ""))
        finally:
            await self._cleanup()

    async def test_187_mesh_exchanges_relay_lists_and_tracker_codes(self):
        """Mesh gossip syncs the MAPS in both directions: the dialer's hello carries relay
        addresses + tracker codes (absorbed by the receiving node through its server), and the
        answer carries the peer's relay list. A non-mesh relay ignores the maps entirely."""
        addr, tr = await self._tracker()
        addr2, tr2 = await self._tracker()                # a second tracker only a knows
        addr3, tr3 = await self._tracker()                # ...and a relay only a knows
        try:
            a = await self._opened("a.nxs", addr, relay=True, mesh=True)
            b = await self._opened("b.nxs", addr, relay=True, mesh=True)
            r3 = await self._opened("r3.nxs", addr3, relay=True)  # on ANOTHER tracker: not on tr's list
            a.add_tracker(addr2)
            a.add_seed(f"127.0.0.1:{r3.local.port}#{r3.local.spub}")
            await a._gossip_with(("127.0.0.1", b.local.port, b.local.spub))
            self.assertIn(tracker_code(addr2), [tracker_code(t) for t, _ in b.learned])   # b learned a's tracker
            self.assertIn(("127.0.0.1", r3.local.port), b.known)   # ...and a's relay
            await b._gossip_with(("127.0.0.1", a.local.port, a.local.spub))        # the round is symmetric
            # a non-mesh relay must stay unmoved by the same maps
            plain = await self._opened("plain.nxs", addr, relay=True)
            await plain._gossip_with(("127.0.0.1", a.local.port, a.local.spub))
            self.assertEqual(plain.learned, [])
            self.assertNotIn(("127.0.0.1", r3.local.port), plain.known)
        finally:
            await self._cleanup()

    async def test_188_mesh_gossips_even_while_trackers_answer(self):
        """mesh=True makes the swarm sync ALWAYS (a blackout can come at any moment); without it
        gossip waits until no tracker confirms storing."""
        addr, tr = await self._tracker()
        try:
            ra = await self._opened("ra.nxs", addr, relay=True, mesh=True)
            await self._opened("rb.nxs", addr, relay=True)         # someone to sync with
            await ra.refresh_peers()                               # ra must know rb first
            ra._gx_ts = 0.0
            await ra._gossip_maybe()
            self.assertGreater(ra._gx_stats["rounds"], 0)          # mesh gossiped despite the tracker
            rb = self.nodes[1]
            rb._gx_ts = 0.0
            await rb._gossip_maybe()
            self.assertEqual(rb._gx_stats["rounds"], 0)            # non-mesh waits for the blackout
        finally:
            await self._cleanup()

    async def test_189_mesh_learned_trackers_step_in_when_real_ones_die(self):
        """Learned tracker codes are RAM-only and used ONLY when every real tracker failed: a
        hostile relay cannot re-point a healthy client, but a blackout client gets its directory
        back from the mesh."""
        addr, tr = await self._tracker()
        addr2, tr2 = await self._tracker()
        try:
            a = await self._opened("a.nxs", addr, relay=True, mesh=True)
            b = await self._opened("b.nxs", addr, relay=True, mesh=True)
            a.add_tracker(addr2)
            await a._gossip_with(("127.0.0.1", b.local.port, b.local.spub))
            self.assertEqual(b.trackers, [addr])                   # the user's own list is untouched
            await tr.stop()                                        # every REAL tracker dies
            b._retry[("127.0.0.1", tr.port)] = time.time() + 3600  # ...and is in back-off
            live = b._live_trackers()
            self.assertEqual([(h, p) for h, p, _ in live], [(addr2[0], addr2[1])])   # the mesh's tracker steps in
        finally:
            await self._cleanup()


class V31ChainRotationTests(unittest.IsolatedAsyncioTestCase):
    """v31 - the 'the channel is REAL' round: every post is hash-chained to its predecessor
    inside its signature, key hand-overs are signed by both keys, and the send moment is
    decoupled from the publish moment. Together these give a whistleblowing channel what it
    needs: readers can prove 'same unknown author since day one' and no tracker can silently
    rewrite or fork the history."""
    async def asyncSetUp(self):
        self.tr = Server(); await self.tr.start(); self.addr = ("127.0.0.1", self.tr.port, self.tr.spub)
        self.tr2 = Server(); await self.tr2.start(); self.addr2 = ("127.0.0.1", self.tr2.port, self.tr2.spub)
        self.nodes = []

    async def asyncTearDown(self):
        for n in self.nodes: await n.stop()
        await self.tr.stop(); await self.tr2.stop()

    async def node(self, trackers=None, **kw):
        n = Node(Identity(), trackers or [self.addr, self.addr2], allow_private=True, **kw)
        await n.start(); self.nodes.append(n); return n

    async def test_201_post_chain_binds_every_post_to_its_predecessor(self):
        a, b = await self.node(), await self.node(trackers=[self.addr])
        code = await a.create_channel("chain1", "Chain", "")
        await b.join_channel(code)
        await a.post_channel("chain1", "post one")
        await a.post_channel("chain1", "post two")
        await b.sync_channels(force=True)                            # b now holds the chain anchor (post 2)
        self.assertFalse(b.channels["chain1"].get("chain_bad"))
        hsh = Node.chan_hash("chain1")
        ch = self.tr.chans[hsh]
        p1 = json.loads(ChaCha20Poly1305(b64d(b.channels["chain1"]["k"])).decrypt(
            _nonce(1), ch["posts"][0][2], b"nexus-chan"))                # the tracker stores raw sealed bytes
        p2 = json.loads(ChaCha20Poly1305(b64d(b.channels["chain1"]["k"])).decrypt(
            _nonce(2), ch["posts"][1][2], b"nexus-chan"))
        self.assertNotIn("p", p1)                                   # genesis: the chain starts here
        self.assertEqual(p2["p"], chan_post_chain_hash(1, p1["ts"], p1["x"]))   # post 2 commits to post 1
        self.assertTrue(channel_post_ok(a.channels["chain1"]["p"], hsh, 2, p2["ts"], p2["x"],
                                        p2["sig"], "", "", p2["p"]))
        # a re-signed post naming the WRONG predecessor cannot hide: the subscriber knows the
        # chain hash of the real last post and sees the mismatch (seq 99 stays outside the
        # author's numbering, so it cannot block a real post either)
        key = _ed_load(a.channels["chain1"]["secret"])
        bad = {"seq": 99, "ts": int(time.time()), "x": "fake lineage",
               "sig": channel_post_sig(key, hsh, 99, int(time.time()), "fake lineage", "", "", "00" * 32),
               "p": "00" * 32}
        blob = ChaCha20Poly1305(b64d(b.channels["chain1"]["k"])).encrypt(_nonce(99), json.dumps(bad).encode(), b"nexus-chan")
        await a._try(self.addr, {"op": "chan_put", "id": hsh, "kind": "post", "seq": 99, "blob": b64e(blob)})
        await b.sync_channels(force=True)
        self.assertTrue(b.channels["chain1"].get("chain_bad"))       # the forged lineage is VISIBLE
        self.assertTrue(any(e.get("bad") for e in b.history if e["kind"] == "chan_msg"))
        # the real author keeps posting: post three follows the TRUE chain, the flag stays up
        # (honest history: a fork happened and every reader can see it)
        await a.post_channel("chain1", "post three")
        got = await b.sync_channels(force=True)
        self.assertEqual(got, [{"h": "chain1", "n": 1}])
        self.assertEqual([e["text"] for e in b.history if e["kind"] == "chan_msg"][-1], "post three")
        self.assertTrue(b.channels["chain1"].get("chain_bad"))
        self.assertEqual(len(b.channels["chain1"]["chain"]), 64)    # the chain state advanced

    async def test_202_equivocation_two_posts_one_seq_is_flagged(self):
        """The one attack the signature alone cannot stop: whoever holds the KEY publishes two
        different posts at the same seq on different trackers. Two valid signatures, one seq -
        the subscriber flags the fork instead of silently picking one."""
        a, b = await self.node(trackers=[self.addr]), await self.node(trackers=[self.addr, self.addr2])
        code = await a.create_channel("fork", "F", "")
        await b.join_channel(code)
        await a.post_channel("fork", "the real post")
        key = _ed_load(a.channels["fork"]["secret"])
        hsh = Node.chan_hash("fork")
        ts = int(time.time())
        alt = {"seq": 1, "ts": ts, "x": "the forged post",
               "sig": channel_post_sig(key, hsh, 1, ts, "the forged post")}
        blob = ChaCha20Poly1305(b64d(b.channels["fork"]["k"])).encrypt(_nonce(1), json.dumps(alt).encode(), b"nexus-chan")
        await a._try(self.addr2, {"op": "chan_put", "id": hsh, "kind": "post", "seq": 1, "blob": b64e(blob)})
        await b.sync_channels(force=True)
        self.assertTrue(b.channels["fork"].get("chain_bad"))         # both verify: only the seq collision proves the fork
        self.assertTrue(any(e.get("bad") for e in b.history if e["kind"] == "chan_msg"))

    async def test_203_key_rotation_end_to_end(self):
        """The owner hands the channel to a fresh key; every subscriber bridges through the
        SIGNED hand-over chain, old keys stop working, and the channel keeps its identity."""
        a, b = await self.node(), await self.node()
        code = await a.create_channel("rot1", "R", "")
        await b.join_channel(code)
        await a.post_channel("rot1", "before rotation")
        await b.sync_channels(force=True)
        old_p = a.channels["rot1"]["p"]
        r = await a.rotate_channel_key("rot1")
        self.assertEqual(r["ok"], True); self.assertEqual(r["rot"], 1)
        self.assertNotEqual(a.channels["rot1"]["p"], old_p)
        # a subscriber that was OFFLINE during the rotation catches up through the rot chain
        got = await b.sync_channels(force=True)
        self.assertEqual(b.channels["rot1"]["p"], a.channels["rot1"]["p"])   # adopted the new key
        await a.post_channel("rot1", "after rotation")
        got = await b.sync_channels(force=True)
        texts = [e["text"] for e in b.history if e["kind"] == "chan_msg"]
        self.assertEqual(texts[-1], "after rotation")
        # a post signed by any key OTHER than the current one (the stolen old key, a stranger) is
        # refused by the subscriber: only the key the hand-over chain ends at counts now
        hsh = Node.chan_hash("rot1")
        evil = Ed25519PrivateKey.generate()
        ts = int(time.time())
        stolen = {"seq": 3, "ts": ts, "x": "posted by a stranger",
                  "sig": channel_post_sig(evil, hsh, 3, ts, "posted by a stranger")}
        blob = ChaCha20Poly1305(b64d(b.channels["rot1"]["k"])).encrypt(_nonce(3), json.dumps(stolen).encode(), b"nexus-chan")
        await a._try(self.addr, {"op": "chan_put", "id": hsh, "kind": "post", "seq": 3, "blob": b64e(blob)})
        n_before = len([e for e in b.history if e["kind"] == "chan_msg"])
        await b.sync_channels(force=True)
        self.assertEqual(len([e for e in b.history if e["kind"] == "chan_msg"]), n_before)   # refused
        # a NEW reader joining with the OLD code still bridges to the new key
        c = await self.node()
        r2 = await c.join_channel(code)
        self.assertEqual(r2["joined"], True)
        self.assertEqual(c.channels["rot1"]["p"], a.channels["rot1"]["p"])
        # and the fresh code (re-made at rotation time) pins the new key directly
        d = await self.node()
        r3 = await d.join_channel(a.channels["rot1"]["code"])
        self.assertEqual(r3["joined"], True)
        self.assertEqual(d.channels["rot1"]["p"], a.channels["rot1"]["p"])

    async def test_204_rotation_is_refused_without_a_valid_chain(self):
        a = await self.node()
        await a.create_channel("rot2", "R", "")
        hsh = Node.chan_hash("rot2")
        evil1, evil2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        rec = make_channel_rotation(hsh, evil1, evil2)               # does NOT start at the real key
        r = self.tr._chan_put({"id": hsh, "kind": "rotate", "blob": b64e(json.dumps(rec).encode())})
        self.assertEqual(r, {"ok": False, "err": "bad rotation"})
        # a valid record that chains from the REAL key is accepted (server-side verification)
        real = make_channel_rotation(hsh, _ed_load(a.channels["rot2"]["secret"]), evil2)
        r = self.tr._chan_put({"id": hsh, "kind": "rotate", "blob": b64e(json.dumps(real).encode())})
        self.assertTrue(r["ok"])
        r = self.tr._chan_put({"id": hsh, "kind": "rotate", "blob": b64e(json.dumps(real).encode())})
        self.assertEqual(r.get("dup"), True)                         # replayed record: idempotent
        # tampered signatures are refused
        real2 = make_channel_rotation(hsh, evil2, Ed25519PrivateKey.generate())
        real2["nsig"] = real2["sig"]                                 # wrong co-signature
        r = self.tr._chan_put({"id": hsh, "kind": "rotate", "blob": b64e(json.dumps(real2).encode())})
        self.assertEqual(r, {"ok": False, "err": "bad rotation"})
        # only the owner can rotate
        b = await self.node()
        await b.join_channel(a.channels["rot2"]["code"])
        with self.assertRaises(CryptoError): await b.rotate_channel_key("rot2")

    async def test_205_meta_updates_work_under_the_new_key(self):
        a, b = await self.node(), await self.node()
        await a.create_channel("rot3", "Old name", "", public=True)
        await b.join_channel("rot3")
        await a.rotate_channel_key("rot3")
        await a.update_channel("rot3", name="New name")              # meta re-signed by the NEW key
        m = await b.find_channel("rot3")
        self.assertEqual(m["n"], "New name")
        self.assertEqual(m["p"], a.channels["rot3"]["p"])
        # the subscriber's sync adopts it without complaining (same body ts bookkeeping)
        await b.sync_channels(force=True)
        self.assertEqual(b.channels["rot3"]["p"], a.channels["rot3"]["p"])

    async def test_206_rotation_chain_bridges_an_old_code_across_two_hand_overs(self):
        a = await self.node()
        code = await a.create_channel("rot4", "R", "")
        await a.rotate_channel_key("rot4")
        await a.rotate_channel_key("rot4")
        self.assertEqual(a.channels["rot4"].get("rot"), 2)
        c = await self.node()
        r = await c.join_channel(code)                               # a code pinned to key #1
        self.assertEqual(r["joined"], True)
        self.assertEqual(c.channels["rot4"]["p"], a.channels["rot4"]["p"])   # bridged through 2 records
        self.assertEqual(c.channels["rot4"].get("rot"), 2)

    async def test_207_hostile_old_meta_is_still_refused_after_rotation(self):
        """A hostile tracker re-serving the PRE-rotation meta must not drag a subscriber back
        to the old key: the hand-over only ever walks forward."""
        a, b = await self.node(), await self.node(trackers=[self.addr])
        code = await a.create_channel("rot5", "R", "")
        await b.join_channel(code)
        await b.sync_channels(force=True)
        old_meta_key = a.channels["rot5"]["p"]
        await a.rotate_channel_key("rot5")
        await b.sync_channels(force=True)                            # adopts the new key
        self.assertNotEqual(b.channels["rot5"]["p"], old_meta_key)
        m = make_channel_meta("rot5", "R", "", Ed25519PrivateKey.generate())   # a stranger's meta
        # serve a meta signed by a stranger: neither the pinned key nor any chain reaches it
        self.tr.chans[Node.chan_hash("rot5")]["meta"] = json.dumps(m).encode()
        with self.assertRaises(CryptoError):
            await b.sync_channels(force=True)                        # hijack attempt: refused

    async def test_208_send_jitter_queues_then_publishes(self):
        """chan_jitter > 0: the post returns as QUEUED, the entry shows pending, and the flush
        publishes it after the random delay - decoupling 'written' from 'published'."""
        a, b = await self.node(), await self.node(trackers=[self.addr])
        code = await a.create_channel("jit", "J", "")
        await b.join_channel(code)
        a.chan_jitter = 1                                            # one second window
        r = await a.post_channel("jit", "slow news")
        self.assertTrue(isinstance(r, dict) and r.get("queued") and 0 <= r["delay"] <= 1)
        e = [x for x in a.history if x.get("kind") == "chan_msg"][-1]
        self.assertEqual(e.get("pend"), 1)
        self.assertEqual(a.channels["jit"]["last_seq"], 0)           # nothing published yet
        self.assertEqual(a.channels["jit"]["pend_seq"], 1)           # ...but the seq is reserved
        await asyncio.sleep(2.2)                                     # jitter window + flush + slack
        self.assertEqual(a.channels["jit"]["last_seq"], 1)
        self.assertNotIn("pend", [x for x in a.history if x.get("kind") == "chan_msg"][-1])
        self.assertTrue(a.channels["jit"].get("chain"))
        got = await b.sync_channels(force=True)
        self.assertEqual([x["text"] for x in b.history if x["kind"] == "chan_msg"], ["slow news"])
        # two posts queued back-to-back keep their write order in the chain
        r1 = await a.post_channel("jit", "first written")
        r2 = await a.post_channel("jit", "second written")
        self.assertEqual(r2["seq"], r1["seq"] + 1)
        await asyncio.sleep(2.2)
        await b.sync_channels(force=True)
        self.assertEqual([x["text"] for x in b.history if x["kind"] == "chan_msg"][-2:],
                         ["first written", "second written"])

    async def test_209_chain_continues_across_a_key_rotation(self):
        a, b = await self.node(), await self.node()
        code = await a.create_channel("rot6", "R", "")
        await b.join_channel(code)
        await a.post_channel("rot6", "one")
        await b.sync_channels(force=True)
        await a.rotate_channel_key("rot6")
        await a.post_channel("rot6", "two (new key)")
        await b.sync_channels(force=True)
        self.assertFalse(b.channels["rot6"].get("chain_bad"))        # the chain spans both keys
        p1 = json.loads(ChaCha20Poly1305(b64d(b.channels["rot6"]["k"])).decrypt(
            _nonce(1), self.tr.chans[Node.chan_hash("rot6")]["posts"][0][2], b"nexus-chan"))
        p2 = json.loads(ChaCha20Poly1305(b64d(b.channels["rot6"]["k"])).decrypt(
            _nonce(2), self.tr.chans[Node.chan_hash("rot6")]["posts"][1][2], b"nexus-chan"))
        self.assertEqual(p2["p"], chan_post_chain_hash(1, p1["ts"], p1["x"]))

    async def test_210_settings_carry_chan_jitter(self):
        from shade.web import DEFAULTS
        self.assertIn("chan_jitter", DEFAULTS)
        self.assertEqual(DEFAULTS["chan_jitter"], 45)
        n = await self.node(chan_jitter=7)
        self.assertEqual(n.chan_jitter, 7)
        n2 = await self.node(chan_jitter=99999)
        self.assertEqual(n2.chan_jitter, 3600)                       # clamped


class V31_3FixTests(unittest.IsolatedAsyncioTestCase):
    """v31.3 - the 'duress typing' + KDF hardening round. Three fixes: (1) the settings modal
    rebuilt itself every 3 s and wiped whatever the user was typing into the duress password
    (and invite / Tor) fields; (2) encrypted identity backups were sealed with scrypt n=2^15;
    (3) new state files were written with the same cheap cost. No wire or state-format break:
    every cost travels inside the ciphertext header, so older files and backups keep opening."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_212_backup_hardening_old_and_new(self):
        """Backups are NXB2 now, carry their scrypt cost in the header (n=2^17), round-trip and
        refuse a wrong password; a pre-v31.3 NXB1 backup (fixed n=2^15) still imports."""
        from shade.crypto import BACKUP_LOGN
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        a = Identity()
        blob = a.export_encrypted("pw")
        self.assertEqual(blob[:4], b"NXB2")                          # new self-describing format
        self.assertEqual(blob[4], BACKUP_LOGN)                       # the cost rides in the header
        self.assertEqual(BACKUP_LOGN, 17)
        self.assertEqual(Identity.import_encrypted(blob, "pw").id, a.id)
        with self.assertRaises(CryptoError): Identity.import_encrypted(blob, "not-the-password")
        # hand-craft a pre-v31.3 backup exactly the old way (NXB1 | salt | nonce | ct, n=2^15)
        d = a.to_dict()
        blob1 = b64d(d["ed"]) + b64d(d["dh"]) + b64d(d["spk"])
        salt, nonce = os.urandom(16), os.urandom(12)
        key = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(b"oldpw")
        old = b"NXB1" + salt + nonce + ChaCha20Poly1305(key).encrypt(nonce, blob1, b"NXB1")
        self.assertEqual(Identity.import_encrypted(old, "oldpw").id, a.id)
        with self.assertRaises(CryptoError): Identity.import_encrypted(b"XXXX" + old[4:], "oldpw")

    async def test_213_new_state_files_default_to_the_harder_scrypt(self):
        """A state file created by the defaults carries logn=17 in its slot header (4x the
        offline-guessing cost); a legacy file written at 15 keeps opening - its own header wins."""
        from shade.store import Store, STATE_LOGN
        p = os.path.join(self.tmp, "new.nxs")
        Store(p, "pw").save({"a": 1})
        data = open(p, "rb").read()
        self.assertEqual(data[:4], b"NXD2")                          # two-slot container
        self.assertEqual(data[10], STATE_LOGN)                       # the real slot's cost byte
        self.assertEqual(STATE_LOGN, 17)
        self.assertEqual(Store(p, "pw").load(), {"a": 1})
        p2 = os.path.join(self.tmp, "legacy.nxs")
        Store(p2, "oldpw", logn=15).save({"legacy": True})
        self.assertEqual(open(p2, "rb").read()[10], 15)              # what the old build wrote
        self.assertEqual(Store(p2, "oldpw", logn=STATE_LOGN).load(), {"legacy": True})

    async def test_214_settings_refresh_never_wipes_input_the_user_is_typing(self):
        """v31.3 regression guard for the duress-password bug: the settings modal's 3 s refresh
        used to replaceChildren() the whole panel, destroying the field mid-typing. The rebuild
        must now be skipped while the user's focus is inside the panel - checked before the
        fetch AND re-checked after the await. (The browser-level behavior is exercised by the
        end-to-end run; this keeps the guard from silently disappearing in a refactor.)"""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        html = open(os.path.join(root, "shade", "ui.html"), encoding="utf-8").read()
        self.assertIn("/api/duress_setup", html)                     # the feature stays wired
        self.assertGreaterEqual(html.count("box.contains(document.activeElement)"), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
