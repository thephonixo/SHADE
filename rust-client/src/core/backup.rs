//! Encrypted `.shdbak` vault backup/restore + Decoy (Duress) password helper.
//! Uses only existing Cargo.toml crates: scrypt, chacha20poly1305, sha2, rand, base64, serde_json.

use crate::core::media_vault::{secure_delete_file, zeroize_bytes, SHDM_EXT};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use scrypt::{scrypt, Params};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const BAK_MAGIC: &[u8; 4] = b"SHDB";
const BAK_LOGN: u8 = 15;
const DECOY_MAGIC: &[u8; 4] = b"SHDC";
const DECOY_FILE: &str = "decoy.cfg";

fn derive_pw_key(password: &str, salt: &[u8], logn: u8) -> Result<[u8; 32], String> {
    let params = Params::new(logn, 8, 1, 32).map_err(|e| format!("خطا در پارامتر scrypt: {e}"))?;
    let mut key = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut key)
        .map_err(|e| format!("خطا در مشتق‌سازی کلید: {e}"))?;
    Ok(key)
}

/// Export `shade.state` + all `.shdm` vault files into a single AEAD-encrypted `.shdbak` file.
pub fn export_backup(
    data_dir: &Path,
    downloads_dir: &Path,
    password: &str,
    out_path: &Path,
) -> Result<(usize, u64), String> {
    if password.len() < 4 {
        return Err("رمز بکاپ باید حداقل ۴ کاراکتر باشد".into());
    }
    let state_path = data_dir.join("shade.state");
    let state_b64 = if state_path.exists() {
        let raw = fs::read(&state_path).map_err(|e| format!("خطا در خواندن فایل وضعیت: {e}"))?;
        B64.encode(raw)
    } else {
        return Err("فایل وضعیت (shade.state) یافت نشد".into());
    };

    let mut media_entries = Vec::new();
    if let Ok(rd) = fs::read_dir(downloads_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case(SHDM_EXT))
                    .unwrap_or(false)
            {
                if let (Some(name), Ok(raw)) = (p.file_name().and_then(|n| n.to_str()), fs::read(&p))
                {
                    media_entries.push(json!({
                        "name": name,
                        "data": B64.encode(raw),
                    }));
                }
            }
        }
    }
    let media_count = media_entries.len();
    let payload_val = json!({
        "v": 1,
        "state": state_b64,
        "media": media_entries,
    });
    let mut plaintext = serde_json::to_vec(&payload_val)
        .map_err(|e| format!("خطا در بسته‌بندی بکاپ: {e}"))?;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut key = derive_pw_key(password, &salt, BAK_LOGN)?;
    let mut header = Vec::with_capacity(21);
    header.extend_from_slice(BAK_MAGIC);
    header.push(BAK_LOGN);
    header.extend_from_slice(&salt);

    let ct = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .map_err(|_| "خطا در رمزنگاری فایل بکاپ".to_string())?;
    zeroize_bytes(&mut key);
    zeroize_bytes(&mut plaintext);

    let mut out = Vec::with_capacity(header.len() + 12 + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);

    let out_len = out.len() as u64;
    fs::write(out_path, &out).map_err(|e| format!("خطا در ذخیره فایل بکاپ: {e}"))?;
    Ok((media_count, out_len))
}

/// Verify AEAD tag BEFORE touching disk, then restore `shade.state` + `.shdm` vault files.
pub fn restore_backup(
    data_dir: &Path,
    downloads_dir: &Path,
    password: &str,
    in_path: &Path,
) -> Result<usize, String> {
    let raw = fs::read(in_path).map_err(|e| format!("خطا در خواندن فایل بکاپ: {e}"))?;
    if raw.len() < 21 + 12 + 16 || &raw[0..4] != BAK_MAGIC {
        return Err("فرمت فایل بکاپ (.shdbak) نامعتبر است".into());
    }
    let logn = raw[4];
    let salt = &raw[5..21];
    let header = &raw[0..21];
    let nonce = &raw[21..33];
    let ct = &raw[33..];

    let mut key = derive_pw_key(password, salt, logn)?;
    let mut pt = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: header,
            },
        )
        .map_err(|_| "رمز بکاپ اشتباه است یا فایل آسیب دیده (تغییری اعمال نشد)".to_string())?;
    zeroize_bytes(&mut key);

    let parsed: Value = serde_json::from_slice(&pt)
        .map_err(|_| "ساختار داخلی فایل بکاپ نامعتبر است".to_string())?;
    zeroize_bytes(&mut pt);

    let state_b64 = parsed["state"]
        .as_str()
        .ok_or("داده وضعیت در فایل بکاپ یافت نشد")?;
    let state_raw = B64
        .decode(state_b64)
        .map_err(|_| "داده وضعیت بکاپ مخدوش است".to_string())?;

    fs::create_dir_all(data_dir).map_err(|e| format!("خطا در ایجاد پوشه داده: {e}"))?;
    fs::create_dir_all(downloads_dir).map_err(|e| format!("خطا در ایجاد پوشه مدیا: {e}"))?;

    let state_tmp = data_dir.join("shade.state.restore.tmp");
    let state_dst = data_dir.join("shade.state");
    fs::write(&state_tmp, &state_raw).map_err(|e| format!("خطا در نوشتن وضعیت بازیابی: {e}"))?;
    if fs::rename(&state_tmp, &state_dst).is_err() {
        fs::write(&state_dst, &state_raw)
            .map_err(|e| format!("خطا در جایگزینی وضعیت: {e}"))?;
        let _ = fs::remove_file(&state_tmp);
    }

    let mut restored_media = 0usize;
    if let Some(arr) = parsed["media"].as_array() {
        for item in arr {
            if let (Some(name), Some(data_b64)) = (item["name"].as_str(), item["data"].as_str()) {
                let safe: String = name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
                    .take(80)
                    .collect();
                if safe.ends_with(".shdm") {
                    if let Ok(bytes) = B64.decode(data_b64) {
                        if fs::write(downloads_dir.join(&safe), &bytes).is_ok() {
                            restored_media += 1;
                        }
                    }
                }
            }
        }
    }
    Ok(restored_media)
}

/// Set or update the optional Decoy / Duress password verifier (`decoy.cfg`).
pub fn set_decoy_password(data_dir: &Path, password: &str) -> Result<(), String> {
    if password.len() < 4 {
        return Err("رمز طعمه باید حداقل ۴ کاراکتر باشد".into());
    }
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut hash = derive_pw_key(password, &salt, BAK_LOGN)?;
    let mut out = Vec::with_capacity(4 + 1 + 16 + 32);
    out.extend_from_slice(DECOY_MAGIC);
    out.push(BAK_LOGN);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&hash);
    zeroize_bytes(&mut hash);
    fs::create_dir_all(data_dir).map_err(|e| format!("خطا در ایجاد پوشه داده: {e}"))?;
    fs::write(data_dir.join(DECOY_FILE), &out)
        .map_err(|e| format!("خطا در ذخیره رمز طعمه: {e}"))?;
    Ok(())
}

pub fn clear_decoy_password(data_dir: &Path) {
    let p = data_dir.join(DECOY_FILE);
    secure_delete_file(&p);
}

pub fn has_decoy_password(data_dir: &Path) -> bool {
    data_dir.join(DECOY_FILE).exists()
}

pub fn verify_decoy_password(data_dir: &Path, password: &str) -> bool {
    let p = data_dir.join(DECOY_FILE);
    let Ok(raw) = fs::read(p) else {
        return false;
    };
    if raw.len() != 4 + 1 + 16 + 32 || &raw[0..4] != DECOY_MAGIC {
        return false;
    }
    let logn = raw[4];
    let salt = &raw[5..21];
    let expected = &raw[21..53];
    let Ok(mut actual) = derive_pw_key(password, salt, logn) else {
        return false;
    };
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= actual[i] ^ expected[i];
    }
    zeroize_bytes(&mut actual);
    diff == 0
}
