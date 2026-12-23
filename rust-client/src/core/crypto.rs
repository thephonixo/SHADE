//! S.H.A.D.E crypto core: Identity, X3DH, Double Ratchet, Sealed Sender, Cards, Profiles, Channels.
//! Byte-for-byte compatible with shade/crypto.py.

use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE as B64_URL},
    Engine,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};

type HmacSha256 = Hmac<Sha256>;

pub const SEAL_BLOCK: usize = 512;
pub const MAX_AVATAR_B64: usize = 90_000;
pub const MAX_CHAN_AVATAR_B64: usize = 34_000;

pub fn b64e(b: &[u8]) -> String {
    B64.encode(b)
}

pub fn b64d(s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s).map_err(|e| format!("bad base64: {e}"))
}

pub fn b64d32(s: &str) -> Result<[u8; 32], String> {
    let v = b64d(s)?;
    if v.len() != 32 {
        return Err("expected 32 bytes".into());
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Ok(a)
}

fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], n: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = vec![0u8; n];
    hk.expand(info, &mut out).expect("hkdf expand");
    out
}

pub fn xpub(priv_k: &XSecret) -> [u8; 32] {
    XPublic::from(priv_k).to_bytes()
}

pub fn xdh(priv_k: &XSecret, pub_bytes: &[u8; 32]) -> [u8; 32] {
    priv_k.diffie_hellman(&XPublic::from(*pub_bytes)).to_bytes()
}

pub fn user_id_from_ed(ed_pub: &[u8; 32]) -> String {
    let d = Sha256::digest(ed_pub);
    hex::encode(&d[..20])
}

pub fn fingerprint(ed_pub: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"nexus-fp");
    h.update(ed_pub);
    let hex_str = hex::encode_upper(h.finalize());
    let s = &hex_str[..40];
    s.as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct Identity {
    pub ed: SigningKey,
    pub dh: XSecret,
    pub spk: XSecret,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            ed: SigningKey::generate(&mut OsRng),
            dh: XSecret::random_from_rng(OsRng),
            spk: XSecret::random_from_rng(OsRng),
        }
    }

    pub fn ed_pub(&self) -> [u8; 32] {
        self.ed.verifying_key().to_bytes()
    }

    pub fn id(&self) -> String {
        user_id_from_ed(&self.ed_pub())
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.ed_pub())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.ed.sign(msg).to_bytes()
    }

    pub fn to_dict(&self) -> Value {
        json!({
            "ed": b64e(&self.ed.to_bytes()),
            "dh": b64e(&self.dh.to_bytes()),
            "spk": b64e(&self.spk.to_bytes()),
        })
    }

    pub fn from_dict(d: &Value) -> Result<Self, String> {
        let ed_b = b64d32(d["ed"].as_str().ok_or("missing ed")?)?;
        let dh_b = b64d32(d["dh"].as_str().ok_or("missing dh")?)?;
        let spk_b = b64d32(d["spk"].as_str().ok_or("missing spk")?)?;
        Ok(Self {
            ed: SigningKey::from_bytes(&ed_b),
            dh: XSecret::from(dh_b),
            spk: XSecret::from(spk_b),
        })
    }

    pub fn bundle(&self) -> Value {
        let ik_dh = xpub(&self.dh);
        let spk = xpub(&self.spk);
        let mut msg = Vec::with_capacity(12 + 64);
        msg.extend_from_slice(b"nexus-bundle");
        msg.extend_from_slice(&ik_dh);
        msg.extend_from_slice(&spk);
        let sig = self.sign(&msg);
        json!({
            "ik_ed": b64e(&self.ed_pub()),
            "ik_dh": b64e(&ik_dh),
            "spk": b64e(&spk),
            "sig": b64e(&sig),
        })
    }
}

pub fn verify_bundle(bundle: &Value) -> Result<String, String> {
    let ed = b64d32(bundle["ik_ed"].as_str().ok_or("bad bundle")?)?;
    let ik_dh = b64d32(bundle["ik_dh"].as_str().ok_or("bad bundle")?)?;
    let spk = b64d32(bundle["spk"].as_str().ok_or("bad bundle")?)?;
    let sig_v = b64d(bundle["sig"].as_str().ok_or("bad bundle")?)?;
    if sig_v.len() != 64 {
        return Err("bad sig len".into());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_v);
    let vk = VerifyingKey::from_bytes(&ed).map_err(|_| "bad ed key".to_string())?;
    let mut msg = Vec::with_capacity(12 + 64);
    msg.extend_from_slice(b"nexus-bundle");
    msg.extend_from_slice(&ik_dh);
    msg.extend_from_slice(&spk);
    vk.verify(&msg, &Signature::from_bytes(&sig_arr))
        .map_err(|_| "invalid bundle signature".to_string())?;
    Ok(user_id_from_ed(&ed))
}

// ---------------------------------------------------------- Double Ratchet

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let o = hkdf_sha256(Some(rk), dh_out, b"nexus-rk", 64);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&o[..32]);
    b.copy_from_slice(&o[32..64]);
    (a, b)
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut m1 = <HmacSha256 as Mac>::new_from_slice(ck).unwrap();
    m1.update(&[0x02]);
    let mut m2 = <HmacSha256 as Mac>::new_from_slice(ck).unwrap();
    m2.update(&[0x01]);
    (m1.finalize().into_bytes().into(), m2.finalize().into_bytes().into())
}

fn keynonce(mk: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let m = hkdf_sha256(None, mk, b"nexus-msg-key", 44);
    let mut k = [0u8; 32];
    let mut n = [0u8; 12];
    k.copy_from_slice(&m[..32]);
    n.copy_from_slice(&m[32..44]);
    (k, n)
}

fn ratchet_seal(mk: &[u8; 32], pt: &[u8], ad: &[u8]) -> Result<Vec<u8>, String> {
    let (k, n) = keynonce(mk);
    ChaCha20Poly1305::new(Key::from_slice(&k))
        .encrypt(Nonce::from_slice(&n), Payload { msg: pt, aad: ad })
        .map_err(|_| "ratchet encrypt failed".into())
}

fn ratchet_open(mk: &[u8; 32], ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, String> {
    let (k, n) = keynonce(mk);
    ChaCha20Poly1305::new(Key::from_slice(&k))
        .decrypt(Nonce::from_slice(&n), Payload { msg: ct, aad: ad })
        .map_err(|_| "authentication failed".into())
}

#[derive(Clone)]
pub struct Ratchet {
    pub dhs: Option<XSecret>,
    pub dhr: Option<[u8; 32]>,
    pub rk: Option<[u8; 32]>,
    pub cks: Option<[u8; 32]>,
    pub ckr: Option<[u8; 32]>,
    pub ns: u32,
    pub nr: u32,
    pub pn: u32,
    pub skipped: HashMap<([u8; 32], u32), [u8; 32]>,
}

impl Ratchet {
    const MAX_SKIP: u32 = 1000;

    pub fn new() -> Self {
        Self {
            dhs: None,
            dhr: None,
            rk: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
        }
    }

    pub fn to_dict(&self) -> Value {
        let sk: Vec<Value> = self
            .skipped
            .iter()
            .map(|((dh, n), mk)| json!([b64e(dh), n, b64e(mk)]))
            .collect();
        json!({
            "dhs": self.dhs.as_ref().map(|k| b64e(&k.to_bytes())),
            "dhr": self.dhr.as_ref().map(|b| b64e(b)),
            "rk": self.rk.as_ref().map(|b| b64e(b)),
            "cks": self.cks.as_ref().map(|b| b64e(b)),
            "ckr": self.ckr.as_ref().map(|b| b64e(b)),
            "ns": self.ns,
            "nr": self.nr,
            "pn": self.pn,
            "sk": sk,
        })
    }

    pub fn from_dict(d: &Value) -> Result<Self, String> {
        let opt32 = |k: &str| -> Result<Option<[u8; 32]>, String> {
            match d.get(k).and_then(|v| v.as_str()) {
                Some(s) if !s.is_empty() => Ok(Some(b64d32(s)?)),
                _ => Ok(None),
            }
        };
        let dhs = opt32("dhs")?.map(XSecret::from);
        let mut skipped = HashMap::new();
        if let Some(arr) = d.get("sk").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_array() {
                    if t.len() == 3 {
                        if let (Some(a), Some(n), Some(m)) =
                            (t[0].as_str(), t[1].as_u64(), t[2].as_str())
                        {
                            if let (Ok(dh), Ok(mk)) = (b64d32(a), b64d32(m)) {
                                skipped.insert((dh, n as u32), mk);
                            }
                        }
                    }
                }
            }
        }
        Ok(Self {
            dhs,
            dhr: opt32("dhr")?,
            rk: opt32("rk")?,
            cks: opt32("cks")?,
            ckr: opt32("ckr")?,
            ns: d["ns"].as_u64().unwrap_or(0) as u32,
            nr: d["nr"].as_u64().unwrap_or(0) as u32,
            pn: d["pn"].as_u64().unwrap_or(0) as u32,
            skipped,
        })
    }

    pub fn init_sender(sk: &[u8; 32], remote_spk: &[u8; 32]) -> Self {
        let mut r = Self::new();
        let dhs = XSecret::random_from_rng(OsRng);
        let (rk, cks) = kdf_rk(sk, &xdh(&dhs, remote_spk));
        r.dhs = Some(dhs);
        r.dhr = Some(*remote_spk);
        r.rk = Some(rk);
        r.cks = Some(cks);
        r
    }

    pub fn init_receiver(sk: &[u8; 32], spk_priv: XSecret) -> Self {
        let mut r = Self::new();
        r.dhs = Some(spk_priv);
        r.rk = Some(*sk);
        r
    }

    pub fn encrypt(&mut self, pt: &[u8], ad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let cks = self.cks.ok_or("cannot send before first receive")?;
        let dhs = self.dhs.as_ref().ok_or("missing dhs")?;
        let (new_cks, mk) = kdf_ck(&cks);
        self.cks = Some(new_cks);
        let mut hdr = Vec::with_capacity(40);
        hdr.extend_from_slice(&xpub(dhs));
        hdr.extend_from_slice(&self.pn.to_be_bytes());
        hdr.extend_from_slice(&self.ns.to_be_bytes());
        self.ns += 1;
        let mut full_ad = Vec::with_capacity(ad.len() + 40);
        full_ad.extend_from_slice(ad);
        full_ad.extend_from_slice(&hdr);
        let ct = ratchet_seal(&mk, pt, &full_ad)?;
        Ok((hdr, ct))
    }

    pub fn decrypt(&mut self, hdr: &[u8], ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, String> {
        if hdr.len() != 40 {
            return Err("bad header".into());
        }
        let mut c = self.clone();
        let pt = c.dec_inner(hdr, ct, ad)?;
        *self = c;
        Ok(pt)
    }

    fn dec_inner(&mut self, hdr: &[u8], ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, String> {
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&hdr[..32]);
        let pn = u32::from_be_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
        let n = u32::from_be_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);

        let mut full_ad = Vec::with_capacity(ad.len() + 40);
        full_ad.extend_from_slice(ad);
        full_ad.extend_from_slice(hdr);

        if let Some(mk) = self.skipped.remove(&(dh, n)) {
            return ratchet_open(&mk, ct, &full_ad);
        }

        if self.dhr != Some(dh) {
            self.skip(pn)?;
            self.pn = self.ns;
            self.ns = 0;
            self.nr = 0;
            self.dhr = Some(dh);
            let rk = self.rk.ok_or("missing rk")?;
            let dhs = self.dhs.as_ref().ok_or("missing dhs")?;
            let (rk1, ckr) = kdf_rk(&rk, &xdh(dhs, &dh));
            let new_dhs = XSecret::random_from_rng(OsRng);
            let (rk2, cks) = kdf_rk(&rk1, &xdh(&new_dhs, &dh));
            self.rk = Some(rk2);
            self.ckr = Some(ckr);
            self.cks = Some(cks);
            self.dhs = Some(new_dhs);
        } else if n < self.nr {
            return Err("message already processed".into());
        }

        self.skip(n)?;
        let ckr = self.ckr.ok_or("missing ckr")?;
        let (new_ckr, mk) = kdf_ck(&ckr);
        self.ckr = Some(new_ckr);
        self.nr += 1;
        ratchet_open(&mk, ct, &full_ad)
    }

    fn skip(&mut self, until: u32) -> Result<(), String> {
        let Some(mut ckr) = self.ckr else {
            return Ok(());
        };
        if until.saturating_sub(self.nr) > Self::MAX_SKIP {
            return Err("too many skipped messages".into());
        }
        let dhr = self.dhr.ok_or("missing dhr")?;
        while self.nr < until {
            let (next_ckr, mk) = kdf_ck(&ckr);
            ckr = next_ckr;
            self.skipped.insert((dhr, self.nr), mk);
            self.nr += 1;
        }
        self.ckr = Some(ckr);
        if self.skipped.len() > 2000 {
            let keys: Vec<_> = self.skipped.keys().take(self.skipped.len() - 2000).cloned().collect();
            for k in keys {
                self.skipped.remove(&k);
            }
        }
        Ok(())
    }
}

pub fn pad(b: &[u8], block: usize) -> Vec<u8> {
    let rem = (b.len() + 1) % block;
    let zeros = if rem == 0 { 0 } else { block - rem };
    let mut out = Vec::with_capacity(b.len() + 1 + zeros);
    out.extend_from_slice(b);
    out.push(0x80);
    out.resize(b.len() + 1 + zeros, 0);
    out
}

pub fn unpad(b: &[u8]) -> Result<Vec<u8>, String> {
    let mut end = b.len();
    while end > 0 && b[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 || b[end - 1] != 0x80 {
        return Err("bad padding".into());
    }
    Ok(b[..end - 1].to_vec())
}

#[derive(Clone)]
pub struct Session {
    pub ratchet: Ratchet,
    pub remote_ed: [u8; 32],
    pub remote_dh: [u8; 32],
    pub pending_init: Option<Value>,
}

impl Session {
    pub fn to_dict(&self) -> Value {
        json!({
            "r": self.ratchet.to_dict(),
            "ed": b64e(&self.remote_ed),
            "dh": b64e(&self.remote_dh),
            "pi": self.pending_init,
        })
    }

    pub fn from_dict(d: &Value) -> Result<Self, String> {
        Ok(Self {
            ratchet: Ratchet::from_dict(&d["r"])?,
            remote_ed: b64d32(d["ed"].as_str().ok_or("missing ed")?)?,
            remote_dh: b64d32(d["dh"].as_str().ok_or("missing dh")?)?,
            pending_init: d.get("pi").cloned().filter(|v| !v.is_null()),
        })
    }
}

pub fn seal_sender(to_ik_dh: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    let eph = XSecret::random_from_rng(OsRng);
    let ep = xpub(&eph);
    let shared = xdh(&eph, to_ik_dh);
    let k = hkdf_sha256(Some(&ep), &shared, b"nexus-seal", 32);
    let ct = ChaCha20Poly1305::new(Key::from_slice(&k))
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload { msg: data, aad: &ep },
        )
        .map_err(|_| "seal failed".to_string())?;
    let mut out = Vec::with_capacity(32 + ct.len());
    out.extend_from_slice(&ep);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unseal_sender(ik_dh_priv: &XSecret, blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 48 {
        return Err("too short".into());
    }
    let mut ep = [0u8; 32];
    ep.copy_from_slice(&blob[..32]);
    let shared = xdh(ik_dh_priv, &ep);
    let k = hkdf_sha256(Some(&ep), &shared, b"nexus-seal", 32);
    ChaCha20Poly1305::new(Key::from_slice(&k))
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &blob[32..],
                aad: &ep,
            },
        )
        .map_err(|_| "not for us / corrupted".into())
}

#[derive(Clone)]
pub struct Channel {
    pub ident: Identity,
    pub sessions: HashMap<String, Session>,
    pub seen_eks: HashSet<[u8; 32]>,
}

impl Channel {
    pub fn new(ident: Identity) -> Self {
        Self {
            ident,
            sessions: HashMap::new(),
            seen_eks: HashSet::new(),
        }
    }

    pub fn to_dict(&self) -> Value {
        let mut s_map = Map::new();
        for (k, v) in &self.sessions {
            s_map.insert(k.clone(), v.to_dict());
        }
        let eks: Vec<Value> = self.seen_eks.iter().map(|e| json!(b64e(e))).collect();
        json!({
            "s": Value::Object(s_map),
            "eks": eks,
        })
    }

    pub fn from_dict(ident: Identity, d: &Value) -> Result<Self, String> {
        let mut c = Self::new(ident);
        if let Some(obj) = d.get("s").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                c.sessions.insert(k.clone(), Session::from_dict(v)?);
            }
        }
        if let Some(arr) = d.get("eks").and_then(|v| v.as_array()) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    if let Ok(b) = b64d32(s) {
                        c.seen_eks.insert(b);
                    }
                }
            }
        }
        Ok(c)
    }

    fn x3dh_sk(dh1: &[u8; 32], dh2: &[u8; 32], dh3: &[u8; 32]) -> [u8; 32] {
        let mut ikm = [0u8; 96];
        ikm[..32].copy_from_slice(dh1);
        ikm[32..64].copy_from_slice(dh2);
        ikm[64..96].copy_from_slice(dh3);
        let out = hkdf_sha256(Some(&[0xffu8; 32]), &ikm, b"nexus-x3dh", 32);
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&out);
        sk
    }

    pub fn encrypt(
        &mut self,
        to_id: &str,
        plaintext: &[u8],
        bundle: Option<&Value>,
    ) -> Result<Vec<u8>, String> {
        if !self.sessions.contains_key(to_id) {
            let b = bundle.ok_or_else(|| "need recipient bundle".to_string())?;
            if verify_bundle(b)? != to_id {
                return Err("bundle does not match requested id".into());
            }
            let ik_ed = b64d32(b["ik_ed"].as_str().unwrap())?;
            let ik_dh = b64d32(b["ik_dh"].as_str().unwrap())?;
            let spk = b64d32(b["spk"].as_str().unwrap())?;

            let ek = XSecret::random_from_rng(OsRng);
            let sk = Self::x3dh_sk(
                &xdh(&self.ident.dh, &spk),
                &xdh(&ek, &ik_dh),
                &xdh(&ek, &spk),
            );
            let ek_pub = xpub(&ek);
            let my_dh = xpub(&self.ident.dh);
            let mut sig_in = Vec::with_capacity(10 + 64);
            sig_in.extend_from_slice(b"nexus-init");
            sig_in.extend_from_slice(&my_dh);
            sig_in.extend_from_slice(&ek_pub);
            let init = json!({
                "ik_ed": b64e(&self.ident.ed_pub()),
                "ik_dh": b64e(&my_dh),
                "ek": b64e(&ek_pub),
                "sig": b64e(&self.ident.sign(&sig_in)),
            });
            let sess = Session {
                ratchet: Ratchet::init_sender(&sk, &spk),
                remote_ed: ik_ed,
                remote_dh: ik_dh,
                pending_init: Some(init),
            };
            self.sessions.insert(to_id.to_string(), sess);
        }

        let s = self.sessions.get_mut(to_id).unwrap();
        let mut ad = Vec::with_capacity(64);
        ad.extend_from_slice(&self.ident.ed_pub());
        ad.extend_from_slice(&s.remote_ed);
        let (hdr, ct) = s.ratchet.encrypt(&pad(plaintext, 256), &ad)?;

        let mut msg = json!({
            "v": 2,
            "from": self.ident.id(),
            "h": b64e(&hdr),
            "c": b64e(&ct),
        });
        if let Some(pi) = &s.pending_init {
            msg["init"] = pi.clone();
        }
        let raw = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
        seal_sender(&s.remote_dh, &pad(&raw, SEAL_BLOCK))
    }

    pub fn decrypt(&mut self, wire: &[u8]) -> Result<(String, Vec<u8>), String> {
        let unsealed = unseal_sender(&self.ident.dh, wire)?;
        let raw = unpad(&unsealed)?;
        let msg: Value = serde_json::from_slice(&raw).map_err(|_| "malformed message".to_string())?;
        if msg["v"].as_i64() != Some(2) {
            return Err("malformed message".into());
        }
        let sender = msg["from"].as_str().ok_or("malformed message")?.to_string();
        let hdr = b64d(msg["h"].as_str().ok_or("malformed message")?)?;
        let ct = b64d(msg["c"].as_str().ok_or("malformed message")?)?;

        if let Some(init) = msg.get("init").filter(|v| !v.is_null()) {
            let ed = b64d32(init["ik_ed"].as_str().ok_or("bad init")?)?;
            let ik_dh = b64d32(init["ik_dh"].as_str().ok_or("bad init")?)?;
            let ek = b64d32(init["ek"].as_str().ok_or("bad init")?)?;
            let sig_v = b64d(init["sig"].as_str().ok_or("bad init")?)?;
            if sig_v.len() != 64 {
                return Err("bad init sig".into());
            }
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(&sig_v);
            let vk = VerifyingKey::from_bytes(&ed).map_err(|_| "bad init ed".to_string())?;
            let mut sig_in = Vec::with_capacity(10 + 64);
            sig_in.extend_from_slice(b"nexus-init");
            sig_in.extend_from_slice(&ik_dh);
            sig_in.extend_from_slice(&ek);
            vk.verify(&sig_in, &Signature::from_bytes(&sig_arr))
                .map_err(|_| "bad init".to_string())?;
            if user_id_from_ed(&ed) != sender {
                return Err("sender id mismatch".into());
            }
            if !self.seen_eks.contains(&ek) {
                let sk = Self::x3dh_sk(
                    &xdh(&self.ident.spk, &ik_dh),
                    &xdh(&self.ident.dh, &ek),
                    &xdh(&self.ident.spk, &ek),
                );
                let mut r = Ratchet::init_receiver(&sk, self.ident.spk.clone());
                let mut ad = Vec::with_capacity(64);
                ad.extend_from_slice(&ed);
                ad.extend_from_slice(&self.ident.ed_pub());
                let pt = r.decrypt(&hdr, &ct, &ad)?;
                // Deterministic tie-breaker for simultaneous X3DH open:
                // if both peers sent an unacknowledged `init`, the lexicographically smaller ID
                // keeps its outgoing session (so both sides converge on the same ratchet) while
                // still delivering the peer's message without loss.
                let keep_local_init = self
                    .sessions
                    .get(&sender)
                    .map(|s| s.pending_init.is_some() && self.ident.id() < sender)
                    .unwrap_or(false);
                if !keep_local_init {
                    self.seen_eks.insert(ek);
                    self.sessions.insert(
                        sender.clone(),
                        Session {
                            ratchet: r,
                            remote_ed: ed,
                            remote_dh: ik_dh,
                            pending_init: None,
                        },
                    );
                }
                return Ok((sender, unpad(&pt)?));
            }
        }

        let s = self
            .sessions
            .get_mut(&sender)
            .ok_or_else(|| "unknown sender".to_string())?;
        let mut ad = Vec::with_capacity(64);
        ad.extend_from_slice(&s.remote_ed);
        ad.extend_from_slice(&self.ident.ed_pub());
        let pt = s.ratchet.decrypt(&hdr, &ct, &ad)?;
        s.pending_init = None;
        Ok((sender, unpad(&pt)?))
    }
}

// ---------------------------------------------------------- Profiles & Cards

pub fn profile_body(p: &Value) -> Vec<u8> {
    let mut map = Map::new();
    map.insert("a".into(), p["a"].clone());
    map.insert("n".into(), p["n"].clone());
    map.insert("s".into(), p["s"].clone());
    map.insert("ts".into(), p["ts"].clone());
    let mut out = b"nexus-profile".to_vec();
    out.extend_from_slice(&serde_json::to_vec(&Value::Object(map)).unwrap());
    out
}

pub fn make_profile(ident: &Identity, name: &str, bio: &str, avatar: &str) -> Value {
    let n: String = name.trim().chars().take(40).collect();
    let s: String = bio.trim().chars().take(200).collect();
    let mut p = json!({
        "n": n,
        "s": s,
        "a": avatar,
        "ts": now_ts(),
    });
    let sig = ident.sign(&profile_body(&p));
    p["sig"] = json!(b64e(&sig));
    p
}

pub fn verify_profile(ed_pub_b64: &str, p: &Value) -> Option<Value> {
    let ed = b64d32(ed_pub_b64).ok()?;
    let vk = VerifyingKey::from_bytes(&ed).ok()?;
    let ts = p.get("ts")?.as_i64()?;
    if ts > now_ts() + 60 {
        return None;
    }
    let n = p.get("n")?.as_str()?;
    let s = p.get("s")?.as_str()?;
    let a = p.get("a")?.as_str()?;
    if n.chars().count() > 40 || s.chars().count() > 200 || a.len() > MAX_AVATAR_B64 {
        return None;
    }
    let sig_v = b64d(p.get("sig")?.as_str()?).ok()?;
    if sig_v.len() != 64 {
        return None;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_v);
    let body = json!({ "n": n, "s": s, "a": a, "ts": ts });
    vk.verify(&profile_body(&body), &Signature::from_bytes(&sig_arr))
        .ok()?;
    Some(body)
}

fn card_body(box_b64: &str, ads: &Value) -> Vec<u8> {
    let mut map = Map::new();
    map.insert("ads".into(), ads.clone());
    map.insert("box".into(), json!(box_b64));
    let mut out = b"nexus-card".to_vec();
    out.extend_from_slice(&serde_json::to_vec(&Value::Object(map)).unwrap());
    out
}

pub fn make_card(ident: &Identity, box_b64: &str, ads: &[Value]) -> String {
    let mut card = ident.bundle();
    let ads_val = Value::Array(ads.to_vec());
    card["v"] = json!(1);
    card["box"] = json!(box_b64);
    card["ads"] = ads_val.clone();
    card["csig"] = json!(b64e(&ident.sign(&card_body(box_b64, &ads_val))));
    let raw = serde_json::to_vec(&card).unwrap();
    format!("shade1:{}", B64_URL.encode(raw))
}

pub fn parse_card(s: &str) -> Result<Value, String> {
    let rest = if let Some(r) = s.strip_prefix("shade1:") {
        r
    } else if let Some(r) = s.strip_prefix("nexus1:") {
        r
    } else {
        return Err("invalid contact card".into());
    };
    let raw = B64_URL
        .decode(rest.as_bytes())
        .map_err(|_| "invalid contact card".to_string())?;
    let card: Value =
        serde_json::from_slice(&raw).map_err(|_| "invalid contact card".to_string())?;
    let bundle = json!({
        "ik_ed": card["ik_ed"],
        "ik_dh": card["ik_dh"],
        "spk": card["spk"],
        "sig": card["sig"],
    });
    let uid = verify_bundle(&bundle)?;
    let box_b64 = card["box"].as_str().ok_or("invalid contact card")?;
    if b64d(box_b64)?.len() != 32 {
        return Err("invalid contact card".into());
    }
    if !card["ads"].is_array() {
        return Err("invalid contact card".into());
    }
    let ed = b64d32(bundle["ik_ed"].as_str().unwrap())?;
    let vk = VerifyingKey::from_bytes(&ed).map_err(|_| "invalid contact card".to_string())?;
    let csig = b64d(card["csig"].as_str().ok_or("invalid contact card")?)?;
    if csig.len() != 64 {
        return Err("invalid contact card".into());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&csig);
    vk.verify(
        &card_body(box_b64, &card["ads"]),
        &Signature::from_bytes(&sig_arr),
    )
    .map_err(|_| "invalid contact card".to_string())?;

    Ok(json!({
        "id": uid,
        "bundle": bundle,
        "box": box_b64,
        "ads": card["ads"],
    }))
}

// ---------------------------------------------------------- Channels

pub fn valid_handle(h: &str) -> bool {
    let len = h.len();
    (3..=32).contains(&len)
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn channel_body(meta: &Value, key_b64: Option<&str>) -> Vec<u8> {
    let k = key_b64.unwrap_or_else(|| meta.get("k").and_then(|v| v.as_str()).unwrap_or(""));
    let mut map = Map::new();
    if let Some(a) = meta.get("a").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        map.insert("a".into(), json!(a));
    }
    map.insert("d".into(), meta["d"].clone());
    map.insert("h".into(), meta["h"].clone());
    map.insert("k".into(), json!(k));
    map.insert("n".into(), meta["n"].clone());
    map.insert("p".into(), meta["p"].clone());
    map.insert("ts".into(), meta["ts"].clone());
    let mut out = b"nexus-channel".to_vec();
    out.extend_from_slice(&serde_json::to_vec(&Value::Object(map)).unwrap());
    out
}

pub fn make_channel_meta(
    handle: &str,
    name: &str,
    desc: &str,
    sign_priv: &SigningKey,
    enc_key: Option<&[u8; 32]>,
    avatar: &str,
) -> Value {
    let h = handle.trim().to_lowercase();
    let n: String = name.trim().chars().take(60).collect();
    let d: String = desc.trim().chars().take(280).collect();
    let p = b64e(&sign_priv.verifying_key().to_bytes());
    let mut m = json!({
        "h": h,
        "n": n,
        "d": d,
        "p": p,
        "ts": now_ts(),
    });
    if let Some(ek) = enc_key {
        m["k"] = json!(b64e(ek));
    }
    if !avatar.is_empty() {
        let av: String = avatar.chars().take(MAX_CHAN_AVATAR_B64).collect();
        m["a"] = json!(av);
    }
    let sig = sign_priv.sign(&channel_body(&m, None)).to_bytes();
    m["sig"] = json!(b64e(&sig));
    m
}

pub fn verify_channel_meta(m: &Value) -> Option<Value> {
    let h = m.get("h")?.as_str()?;
    if !valid_handle(h) {
        return None;
    }
    let n = m.get("n")?.as_str()?;
    let d = m.get("d")?.as_str()?;
    let ts = m.get("ts")?.as_i64()?;
    if n.chars().count() > 60 || d.chars().count() > 280 || ts <= 0 || ts >= now_ts() + 60 {
        return None;
    }
    let p_str = m.get("p")?.as_str()?;
    let pub_b = b64d32(p_str).ok()?;
    let vk = VerifyingKey::from_bytes(&pub_b).ok()?;
    let k = m.get("k").and_then(|v| v.as_str()).unwrap_or("");
    if !k.is_empty() && b64d32(k).is_err() {
        return None;
    }
    let a = m.get("a").and_then(|v| v.as_str()).unwrap_or("");
    if !a.is_empty() && (!a.starts_with("data:image/") || a.len() > MAX_CHAN_AVATAR_B64) {
        return None;
    }
    let sig_v = b64d(m.get("sig")?.as_str()?).ok()?;
    if sig_v.len() != 64 {
        return None;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_v);
    vk.verify(&channel_body(m, None), &Signature::from_bytes(&sig_arr))
        .ok()?;
    let mut out = json!({
        "h": h,
        "n": n,
        "d": d,
        "p": p_str,
        "ts": ts,
    });
    if !k.is_empty() {
        out["k"] = json!(k);
    }
    if !a.is_empty() {
        out["a"] = json!(a);
    }
    Some(out)
}

pub fn make_channel_code(
    handle: &str,
    name: &str,
    desc: &str,
    sign_priv: &SigningKey,
    enc_key: &[u8; 32],
) -> String {
    let meta = make_channel_meta(handle, name, desc, sign_priv, None, "");
    let mut code = meta.clone();
    let k_b64 = b64e(enc_key);
    code["k"] = json!(k_b64);
    let csig = sign_priv
        .sign(&channel_body(&meta, Some(&k_b64)))
        .to_bytes();
    code["csig"] = json!(b64e(&csig));
    let raw = serde_json::to_vec(&code).unwrap();
    format!("shade1c:{}", B64_URL.encode(raw))
}

pub fn parse_channel_code(s: &str) -> Result<Value, String> {
    let rest = if let Some(r) = s.strip_prefix("shade1c:") {
        r
    } else if let Some(r) = s.strip_prefix("nexus1c:") {
        r
    } else {
        return Err("invalid channel code".into());
    };
    let raw = B64_URL
        .decode(rest.as_bytes())
        .map_err(|_| "invalid channel code".to_string())?;
    let code: Value =
        serde_json::from_slice(&raw).map_err(|_| "invalid channel code".to_string())?;
    let h = code["h"].as_str().ok_or("invalid channel code")?;
    if !valid_handle(h) {
        return Err("invalid channel code".into());
    }
    let pub_b = b64d32(code["p"].as_str().ok_or("invalid channel code")?)?;
    let _key_b = b64d32(code["k"].as_str().ok_or("invalid channel code")?)?;
    let vk = VerifyingKey::from_bytes(&pub_b).map_err(|_| "invalid channel code".to_string())?;
    let csig = b64d(code["csig"].as_str().ok_or("invalid channel code")?)?;
    if csig.len() != 64 {
        return Err("invalid channel code".into());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&csig);
    let k_str = code["k"].as_str().unwrap();
    vk.verify(
        &channel_body(&code, Some(k_str)),
        &Signature::from_bytes(&sig_arr),
    )
    .map_err(|_| "invalid channel code".to_string())?;

    let n: String = code["n"].as_str().unwrap_or("").chars().take(60).collect();
    let d: String = code["d"].as_str().unwrap_or("").chars().take(280).collect();
    Ok(json!({
        "h": h,
        "n": n,
        "d": d,
        "p": code["p"],
        "k": k_str,
        "ts": code["ts"].as_i64().unwrap_or(0),
    }))
}

fn post_sig_msg(chan_hash: &str, seq: i64, ts: i64, text: &str, fh: &str, q: &str, prev: &str) -> Vec<u8> {
    let mut msg = format!("nexus-chan-post|{chan_hash}|{seq}|{ts}|{text}").into_bytes();
    if !fh.is_empty() {
        msg.extend_from_slice(b"|");
        msg.extend_from_slice(fh.as_bytes());
    }
    if !q.is_empty() {
        msg.extend_from_slice(b"|");
        msg.extend_from_slice(q.as_bytes());
    }
    if !prev.is_empty() {
        msg.extend_from_slice(b"|");
        msg.extend_from_slice(prev.as_bytes());
    }
    msg
}

pub fn channel_post_sig(
    sign_priv: &SigningKey,
    chan_hash: &str,
    seq: i64,
    ts: i64,
    text: &str,
    fh: &str,
    q: &str,
    prev: &str,
) -> String {
    let msg = post_sig_msg(chan_hash, seq, ts, text, fh, q, prev);
    b64e(&sign_priv.sign(&msg).to_bytes())
}

pub fn channel_post_ok(
    sign_pub_b64: &str,
    chan_hash: &str,
    seq: i64,
    ts: i64,
    text: &str,
    sig: &str,
    fh: &str,
    q: &str,
    prev: &str,
) -> bool {
    let Ok(pub_b) = b64d32(sign_pub_b64) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pub_b) else {
        return false;
    };
    let Ok(sig_v) = b64d(sig) else {
        return false;
    };
    if sig_v.len() != 64 {
        return false;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_v);
    let msg = post_sig_msg(chan_hash, seq, ts, text, fh, q, prev);
    vk.verify(&msg, &Signature::from_bytes(&sig_arr)).is_ok()
}

pub fn chan_post_chain_hash(seq: i64, ts: i64, text: &str, fh: &str, q: &str) -> String {
    let mut msg = format!("nexus-chan-chain|{seq}|{ts}|{text}").into_bytes();
    if !fh.is_empty() {
        msg.extend_from_slice(b"|");
        msg.extend_from_slice(fh.as_bytes());
    }
    if !q.is_empty() {
        msg.extend_from_slice(b"|");
        msg.extend_from_slice(q.as_bytes());
    }
    hex::encode(Sha256::digest(&msg))
}

pub fn make_channel_rotation(
    chan_hash: &str,
    old_priv: &SigningKey,
    new_priv: &SigningKey,
) -> Result<Value, String> {
    let o = b64e(&old_priv.verifying_key().to_bytes());
    let n = b64e(&new_priv.verifying_key().to_bytes());
    if o == n {
        return Err("the new channel key must differ from the old one".into());
    }
    let ts = now_ts();
    let body = format!("nexus-chan-rotate|{chan_hash}|{o}|{n}|{ts}").into_bytes();
    Ok(json!({
        "o": o,
        "n": n,
        "ts": ts,
        "sig": b64e(&old_priv.sign(&body).to_bytes()),
        "nsig": b64e(&new_priv.sign(&body).to_bytes()),
    }))
}

pub fn verify_channel_rotation(
    rec: &Value,
    chan_hash: &str,
    expect_old: Option<&str>,
) -> Option<String> {
    let o = rec.get("o")?.as_str()?;
    let n = rec.get("n")?.as_str()?;
    let ts = rec.get("ts")?.as_i64()?;
    if o == n || ts <= 0 || ts >= now_ts() + 600 {
        return None;
    }
    if let Some(eo) = expect_old {
        if o != eo {
            return None;
        }
    }
    let ob = b64d32(o).ok()?;
    let nb = b64d32(n).ok()?;
    let vko = VerifyingKey::from_bytes(&ob).ok()?;
    let vkn = VerifyingKey::from_bytes(&nb).ok()?;
    let s1 = b64d(rec.get("sig")?.as_str()?).ok()?;
    let s2 = b64d(rec.get("nsig")?.as_str()?).ok()?;
    if s1.len() != 64 || s2.len() != 64 {
        return None;
    }
    let mut sa1 = [0u8; 64];
    let mut sa2 = [0u8; 64];
    sa1.copy_from_slice(&s1);
    sa2.copy_from_slice(&s2);
    let body = format!("nexus-chan-rotate|{chan_hash}|{o}|{n}|{ts}").into_bytes();
    vko.verify(&body, &Signature::from_bytes(&sa1)).ok()?;
    vkn.verify(&body, &Signature::from_bytes(&sa2)).ok()?;
    Some(n.to_string())
}
