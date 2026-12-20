//! Encrypted on-disk state (NXS1 / NXD2 / NXD3 two-slot duress container)
//! Reads NXS1, NXD2 (legacy u16 len), and NXD3 (u32 len); writes NXD3.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use scrypt::{scrypt, Params};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 4] = b"NXS1";
const MAGIC2: &[u8; 4] = b"NXD2";
const MAGIC3: &[u8; 4] = b"NXD3";
pub const STATE_LOGN: u8 = 17;

fn derive_key(password: &str, salt: &[u8], logn: u8) -> Result<[u8; 32], String> {
    let params = Params::new(logn, 8, 1, 32).map_err(|e| format!("scrypt params: {e}"))?;
    let mut key = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut key)
        .map_err(|e| format!("scrypt derive: {e}"))?;
    Ok(key)
}

fn seal_slot_with_key(key: &[u8; 32], logn: u8, salt: &[u8; 16], obj: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let mut head = Vec::with_capacity(21);
    head.extend_from_slice(MAGIC);
    head.push(logn);
    head.extend_from_slice(salt);

    let ct = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: obj, aad: &head })
        .map_err(|_| "store encrypt failed".to_string())?;

    let mut out = Vec::with_capacity(head.len() + 12 + ct.len());
    out.extend_from_slice(&head);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn seal_slot(password: &str, logn: u8, salt: &[u8; 16], obj: &[u8]) -> Result<Vec<u8>, String> {
    let key = derive_key(password, salt, logn)?;
    seal_slot_with_key(&key, logn, salt, obj)
}

fn open_slot(blob: &[u8], password: &str) -> Result<(Value, [u8; 32]), String> {
    if blob.len() < 33 || &blob[..4] != MAGIC {
        return Err("not a SHADE state file".into());
    }
    let logn = blob[4];
    let salt = &blob[5..21];
    let nonce = &blob[21..33];
    let key = derive_key(password, salt, logn)?;
    let pt = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &blob[33..],
                aad: &blob[..21],
            },
        )
        .map_err(|_| "wrong password or corrupted state".to_string())?;
    let val = serde_json::from_slice(&pt).map_err(|e| format!("corrupted state json: {e}"))?;
    Ok((val, key))
}

pub struct Store {
    pub path: PathBuf,
    pub ram_only: bool,
    pub duress_blob: Vec<u8>,
    pub real_blob: Option<Vec<u8>>,
    pub active: String,
    pw: String,
    logn: u8,
    salt: [u8; 16],
    cached_real_key: Option<[u8; 32]>,
}

impl Store {
    pub fn open_or_new(path: impl AsRef<Path>, password: &str, ram_only: bool) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let mut duress_blob = Vec::new();
        let mut real_blob = None;
        let logn: u8;
        let mut salt = [0u8; 16];

        if path.exists() {
            let data = fs::read(&path).map_err(|e| format!("read state: {e}"))?;
            if data.len() >= 8 && &data[..4] == MAGIC3 {
                let n = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
                if data.len() < 8 + n {
                    return Err("corrupted NXD3 container".into());
                }
                real_blob = Some(data[8..8 + n].to_vec());
                duress_blob = data[8 + n..].to_vec();
            } else if data.len() >= 6 && &data[..4] == MAGIC2 {
                let n = u16::from_be_bytes([data[4], data[5]]) as usize;
                if data.len() < 6 + n {
                    return Err("corrupted NXD2 container".into());
                }
                real_blob = Some(data[6..6 + n].to_vec());
                duress_blob = data[6 + n..].to_vec();
            } else if data.len() >= 21 && &data[..4] == MAGIC {
                real_blob = Some(data);
            } else {
                return Err("not a SHADE state file".into());
            }
            let rb = real_blob.as_ref().unwrap();
            if rb.len() < 21 {
                return Err("truncated state slot".into());
            }
            logn = rb[4];
            salt.copy_from_slice(&rb[5..21]);
        } else {
            logn = STATE_LOGN;
            OsRng.fill_bytes(&mut salt);
        }

        Ok(Self {
            path,
            ram_only,
            duress_blob,
            real_blob,
            active: "real".into(),
            pw: password.to_string(),
            logn,
            salt,
            cached_real_key: None,
        })
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn has_duress(&self) -> bool {
        !self.duress_blob.is_empty()
    }

    pub fn load(&mut self) -> Result<Value, String> {
        let rb = self
            .real_blob
            .as_ref()
            .ok_or_else(|| "no state file".to_string())?;
        if let Ok((d, key)) = open_slot(rb, &self.pw) {
            self.active = "real".into();
            self.cached_real_key = Some(key);
            return Ok(d);
        }
        if !self.duress_blob.is_empty() {
            if let Ok((d, _)) = open_slot(&self.duress_blob, &self.pw) {
                self.active = "decoy".into();
                self.cached_real_key = None;
                return Ok(d);
            }
        }
        Err("Wrong password.".into())
    }

    fn write_container(&self) -> Result<(), String> {
        let rb = self
            .real_blob
            .as_ref()
            .ok_or_else(|| "no real blob".to_string())?;
        let rb_len = u32::try_from(rb.len())
            .map_err(|_| "state file too large for NXD3 container".to_string())?;
        let mut out = Vec::with_capacity(8 + rb.len() + self.duress_blob.len());
        out.extend_from_slice(MAGIC3);
        out.extend_from_slice(&rb_len.to_be_bytes());
        out.extend_from_slice(rb);
        out.extend_from_slice(&self.duress_blob);

        let mut tmp = self.path.clone();
        let fname = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shade.state");
        tmp.set_file_name(format!("{fname}.tmp"));

        let mut f = fs::File::create(&tmp).map_err(|e| format!("create tmp: {e}"))?;
        f.write_all(&out).map_err(|e| format!("write tmp: {e}"))?;
        f.sync_all().ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path).map_err(|e| format!("rename state: {e}"))?;
        Ok(())
    }

    pub fn save(&mut self, obj: &Value) -> Result<(), String> {
        if self.ram_only {
            return Ok(());
        }
        let plain = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
        if self.active == "decoy" {
            let mut s = [0u8; 16];
            OsRng.fill_bytes(&mut s);
            self.duress_blob = seal_slot(&self.pw, self.logn, &s, &plain)?;
        } else {
            // Reuse the scrypt-derived key in memory for the active unlocked session
            // (fresh random 12-byte ChaCha20-Poly1305 nonce is generated on every save).
            let key = match self.cached_real_key {
                Some(k) => k,
                None => {
                    let k = derive_key(&self.pw, &self.salt, self.logn)?;
                    self.cached_real_key = Some(k);
                    k
                }
            };
            self.real_blob = Some(seal_slot_with_key(&key, self.logn, &self.salt, &plain)?);
        }
        self.write_container()
    }

    pub fn set_duress(&mut self, decoy_password: &str, decoy_state: &Value) -> Result<(), String> {
        if decoy_password.is_empty() {
            return Err("empty decoy password".into());
        }
        if decoy_password == self.pw {
            return Err("the decoy password must differ from the real one".into());
        }
        let mut s = [0u8; 16];
        OsRng.fill_bytes(&mut s);
        let plain = serde_json::to_vec(decoy_state).map_err(|e| e.to_string())?;
        self.duress_blob = seal_slot(decoy_password, self.logn, &s, &plain)?;
        if !self.ram_only && self.real_blob.is_some() {
            self.write_container()?;
        }
        Ok(())
    }

    pub fn remove_duress(&mut self) -> Result<(), String> {
        self.duress_blob.clear();
        if !self.ram_only && self.real_blob.is_some() {
            self.write_container()?;
        }
        Ok(())
    }
}
