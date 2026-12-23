//! v30 onion layer (server side) — byte-for-byte compatible with shade/onion.py.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const PAD: usize = 256;
const MAX_ONION: usize = 1 << 20;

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

/// Server side: unseal an incoming onion request sealed to our static X25519 key.
pub fn unseal(
    static_priv: &StaticSecret,
    spub_hex: &str,
    msg: &Value,
) -> Result<(Value, [u8; 32]), String> {
    let e_b64 = msg.get("e").and_then(|v| v.as_str()).ok_or("bad onion")?;
    let c_b64 = msg.get("c").and_then(|v| v.as_str()).ok_or("bad onion")?;
    let ep_vec = B64.decode(e_b64).map_err(|_| "bad onion")?;
    let blob = B64.decode(c_b64).map_err(|_| "bad onion")?;
    if ep_vec.len() != 32 || blob.len() < 28 || blob.len() > MAX_ONION {
        return Err("bad onion".into());
    }
    let sp_vec = hex::decode(spub_hex).map_err(|_| "bad onion")?;
    if sp_vec.len() != 32 {
        return Err("bad onion".into());
    }
    let mut ep = [0u8; 32];
    ep.copy_from_slice(&ep_vec);
    let mut sp = [0u8; 32];
    sp.copy_from_slice(&sp_vec);

    let shared = static_priv.diffie_hellman(&PublicKey::from(ep)).to_bytes();
    let (rk, sk) = derive_keys(&shared, &ep, &sp);

    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&ep);
    aad[32..].copy_from_slice(&sp);

    let pt = ChaCha20Poly1305::new(Key::from_slice(&rk))
        .decrypt(
            Nonce::from_slice(&blob[..12]),
            Payload {
                msg: &blob[12..],
                aad: &aad,
            },
        )
        .map_err(|_| "bad onion".to_string())?;
    let inner: Value = serde_json::from_slice(&pt).map_err(|_| "bad onion".to_string())?;
    Ok((inner, sk))
}

/// Server side: seal a response under the onion response key.
pub fn seal_response(sk: &[u8; 32], obj: &Value) -> Result<String, String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let raw = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
    let padded = pad_json(&raw);
    let ct = ChaCha20Poly1305::new(Key::from_slice(sk))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &padded,
                aad: b"resp",
            },
        )
        .map_err(|_| "onion seal failed".to_string())?;
    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(B64.encode(blob))
}
