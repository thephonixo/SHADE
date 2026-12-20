//! v30 onion layer — byte-for-byte compatible with shade/onion.py

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const PAD: usize = 256;

fn derive_keys(shared: &[u8; 32], epub: &[u8; 32], spub: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(epub);
    salt[32..].copy_from_slice(spub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut rk = [0u8; 32];
    let mut sk = [0u8; 32];
    hk.expand(b"shade-onion-v1/req", &mut rk).expect("hkdf req");
    hk.expand(b"shade-onion-v1/resp", &mut sk).expect("hkdf resp");
    (rk, sk)
}

fn pad_json(raw: &[u8]) -> Vec<u8> {
    let rem = raw.len() % PAD;
    let pad_len = if rem == 0 { 0 } else { PAD - rem };
    let mut out = Vec::with_capacity(raw.len() + pad_len);
    out.extend_from_slice(raw);
    out.resize(raw.len() + pad_len, b' ');
    out
}

pub fn seal(spub_hex: &str, obj: &Value) -> Result<(Value, [u8; 32]), String> {
    let sp_bytes = hex::decode(spub_hex).map_err(|e| e.to_string())?;
    if sp_bytes.len() != 32 {
        return Err("bad server public key length".into());
    }
    let mut sp = [0u8; 32];
    sp.copy_from_slice(&sp_bytes);

    let eph = StaticSecret::random_from_rng(OsRng);
    let ep = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(sp)).to_bytes();
    let (rk, sk) = derive_keys(&shared, &ep, &sp);

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let raw = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
    let padded = pad_json(&raw);

    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&ep);
    aad[32..].copy_from_slice(&sp);

    let ct = ChaCha20Poly1305::new(Key::from_slice(&rk))
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| "onion encrypt failed".to_string())?;

    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);

    Ok((
        json!({
            "op": "onion",
            "e": B64.encode(ep),
            "c": B64.encode(blob),
        }),
        sk,
    ))
}

pub fn open_response(sk: &[u8; 32], s: &str) -> Result<Value, String> {
    let blob = B64.decode(s).map_err(|e| e.to_string())?;
    if blob.len() < 28 {
        return Err("short onion response".into());
    }
    let pt = ChaCha20Poly1305::new(Key::from_slice(sk))
        .decrypt(
            Nonce::from_slice(&blob[..12]),
            Payload {
                msg: &blob[12..],
                aad: b"resp",
            },
        )
        .map_err(|_| "onion response auth failed".to_string())?;
    serde_json::from_slice(&pt).map_err(|e| e.to_string())
}
