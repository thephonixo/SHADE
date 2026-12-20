//! Noise_XX_25519_ChaChaPoly_SHA256 — initiator & responder,
//! byte-for-byte compatible with shade/noise.py.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

const NAME: &[u8; 32] = b"Noise_XX_25519_ChaChaPoly_SHA256";

#[derive(Debug)]
pub struct NoiseError(pub String);

impl std::fmt::Display for NoiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for NoiseError {}

pub fn pub_of(k: &StaticSecret) -> [u8; 32] {
    PublicKey::from(k).to_bytes()
}

fn dh(k: &StaticSecret, pub_bytes: &[u8]) -> Result<[u8; 32], NoiseError> {
    if pub_bytes.len() != 32 {
        return Err(NoiseError("bad public key length".into()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(pub_bytes);
    let pk = PublicKey::from(arr);
    Ok(k.diffie_hellman(&pk).to_bytes())
}

fn hmac_sha256(k: &[u8], d: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(k).expect("hmac key");
    mac.update(d);
    mac.finalize().into_bytes().into()
}

fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t = hmac_sha256(ck, ikm);
    let o1 = hmac_sha256(&t, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&o1);
    in2[32] = 0x02;
    let o2 = hmac_sha256(&t, &in2);
    (o1, o2)
}

fn make_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&n.to_le_bytes());
    nonce
}

pub struct CipherState {
    n: u64,
    c: ChaCha20Poly1305,
}

impl CipherState {
    pub fn new(k: &[u8; 32]) -> Self {
        Self {
            n: 0,
            c: ChaCha20Poly1305::new(Key::from_slice(k)),
        }
    }

    pub fn encrypt(&mut self, pt: &[u8], ad: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let nonce = make_nonce(self.n);
        let ct = self
            .c
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: pt, aad: ad })
            .map_err(|_| NoiseError("encrypt failed".into()))?;
        self.n += 1;
        Ok(ct)
    }

    pub fn decrypt(&mut self, ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let nonce = make_nonce(self.n);
        let pt = self
            .c
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: ct, aad: ad })
            .map_err(|_| NoiseError("authentication failed".into()))?;
        self.n += 1;
        Ok(pt)
    }
}

struct SymState {
    h: [u8; 32],
    ck: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl SymState {
    fn new() -> Self {
        Self {
            h: *NAME,
            ck: *NAME,
            k: None,
            n: 0,
        }
    }

    fn mix_hash(&mut self, d: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(d);
        self.h = hasher.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.k = Some(k);
        self.n = 0;
    }

    fn enc(&mut self, pt: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if let Some(k) = self.k {
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let nonce = make_nonce(self.n);
            let ct = cipher
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: pt, aad: &self.h })
                .map_err(|_| NoiseError("handshake encrypt failed".into()))?;
            self.n += 1;
            self.mix_hash(&ct);
            Ok(ct)
        } else {
            self.mix_hash(pt);
            Ok(pt.to_vec())
        }
    }

    fn dec(&mut self, ct: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if let Some(k) = self.k {
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
            let nonce = make_nonce(self.n);
            let pt = cipher
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: ct, aad: &self.h })
                .map_err(|_| NoiseError("handshake authentication failed".into()))?;
            self.n += 1;
            self.mix_hash(ct);
            Ok(pt)
        } else {
            self.mix_hash(ct);
            Ok(ct.to_vec())
        }
    }
}

pub struct XX {
    init: bool,
    s: StaticSecret,
    sp: [u8; 32],
    e: Option<StaticSecret>,
    re: Option<[u8; 32]>,
    pub rs: Option<[u8; 32]>,
    sym: SymState,
}

impl XX {
    pub fn new(initiator: bool, static_key: StaticSecret, prologue: &[u8]) -> Self {
        let sp = pub_of(&static_key);
        let mut sym = SymState::new();
        if !prologue.is_empty() {
            sym.mix_hash(prologue);
        }
        Self {
            init: initiator,
            s: static_key,
            sp,
            e: None,
            re: None,
            rs: None,
            sym,
        }
    }

    // -> e, payload
    pub fn write1(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let e = StaticSecret::random_from_rng(OsRng);
        let ep = pub_of(&e);
        self.e = Some(e);
        self.sym.mix_hash(&ep);
        let mut out = ep.to_vec();
        out.extend_from_slice(&self.sym.enc(payload)?);
        Ok(out)
    }

    // <- e, payload (responder)
    pub fn read1(&mut self, m: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if m.len() < 32 {
            return Err(NoiseError("bad msg1".into()));
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&m[..32]);
        self.re = Some(re);
        self.sym.mix_hash(&re);
        self.sym.dec(&m[32..])
    }

    // <- e, ee, s, es, payload (responder)
    pub fn write2(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let e = StaticSecret::random_from_rng(OsRng);
        let ep = pub_of(&e);
        self.sym.mix_hash(&ep);
        let re = self.re.ok_or_else(|| NoiseError("missing re".into()))?;
        let dh1 = dh(&e, &re)?;
        self.sym.mix_key(&dh1);
        self.e = Some(e);
        let mut out = ep.to_vec();
        out.extend_from_slice(&self.sym.enc(&self.sp)?);
        let dh2 = dh(&self.s, &re)?;
        self.sym.mix_key(&dh2);
        out.extend_from_slice(&self.sym.enc(payload)?);
        Ok(out)
    }

    // <- e, ee, s, es, payload (initiator)
    pub fn read2(&mut self, m: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if m.len() < 96 {
            return Err(NoiseError("bad msg2".into()));
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&m[..32]);
        self.re = Some(re);
        self.sym.mix_hash(&re);
        let e = self.e.as_ref().ok_or_else(|| NoiseError("missing e".into()))?;
        let dh1 = dh(e, &re)?;
        self.sym.mix_key(&dh1);
        let rs_vec = self.sym.dec(&m[32..80])?;
        if rs_vec.len() != 32 {
            return Err(NoiseError("bad rs len".into()));
        }
        let mut rs = [0u8; 32];
        rs.copy_from_slice(&rs_vec);
        self.rs = Some(rs);
        let dh2 = dh(e, &rs)?;
        self.sym.mix_key(&dh2);
        self.sym.dec(&m[80..])
    }

    // -> s, se, payload (initiator)
    pub fn write3(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut out = self.sym.enc(&self.sp)?;
        let re = self.re.ok_or_else(|| NoiseError("missing re".into()))?;
        let dh3 = dh(&self.s, &re)?;
        self.sym.mix_key(&dh3);
        out.extend_from_slice(&self.sym.enc(payload)?);
        Ok(out)
    }

    // -> s, se, payload (responder)
    pub fn read3(&mut self, m: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if m.len() < 64 {
            return Err(NoiseError("bad msg3".into()));
        }
        let rs_vec = self.sym.dec(&m[..48])?;
        if rs_vec.len() != 32 {
            return Err(NoiseError("bad rs len".into()));
        }
        let mut rs = [0u8; 32];
        rs.copy_from_slice(&rs_vec);
        self.rs = Some(rs);
        let e = self.e.as_ref().ok_or_else(|| NoiseError("missing e".into()))?;
        let dh3 = dh(e, &rs)?;
        self.sym.mix_key(&dh3);
        self.sym.dec(&m[48..])
    }

    pub fn split(self) -> (CipherState, CipherState) {
        let (a, b) = hkdf2(&self.sym.ck, &[]);
        let ca = CipherState::new(&a);
        let cb = CipherState::new(&b);
        if self.init {
            (ca, cb)
        } else {
            (cb, ca)
        }
    }
}
