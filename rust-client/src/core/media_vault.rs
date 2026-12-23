//! Encrypted media-at-rest vault (SHDM container) + tracked secure temp cleanup.
//! Format: b"SHDM" (4 bytes) || nonce (12 bytes) || ChaCha20-Poly1305 ciphertext+tag (AAD = b"SHDM").

use crate::core::crypto::Identity;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SHDM_MAGIC: &[u8; 4] = b"SHDM";
pub const SHDM_EXT: &str = "shdm";
const VAULT_DOMAIN: &[u8] = b"SHADE_MEDIA_VAULT_V1";

static TEMP_OPENED: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();

const MEDIA_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
const MEDIA_CACHE_MAX_ITEMS: usize = 32;

struct MediaCache {
    items: Vec<(String, Vec<u8>)>,
    total_bytes: usize,
}

impl MediaCache {
    fn new() -> Self {
        Self { items: Vec::new(), total_bytes: 0 }
    }

    fn zeroize_buf(buf: &mut [u8]) {
        for b in buf.iter_mut() {
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }

    fn get(&mut self, key: &str) -> Option<Vec<u8>> {
        if let Some(pos) = self.items.iter().position(|(k, _)| k == key) {
            let item = self.items.remove(pos);
            let out = item.1.clone();
            self.items.push(item);
            return Some(out);
        }
        None
    }

    fn put(&mut self, key: String, val: Vec<u8>) {
        if val.len() > MEDIA_CACHE_MAX_BYTES {
            return;
        }
        if let Some(pos) = self.items.iter().position(|(k, _)| k == &key) {
            let mut old = self.items.remove(pos);
            self.total_bytes = self.total_bytes.saturating_sub(old.1.len());
            Self::zeroize_buf(&mut old.1);
        }
        while !self.items.is_empty()
            && (self.total_bytes + val.len() > MEDIA_CACHE_MAX_BYTES
                || self.items.len() >= MEDIA_CACHE_MAX_ITEMS)
        {
            let mut evicted = self.items.remove(0);
            self.total_bytes = self.total_bytes.saturating_sub(evicted.1.len());
            Self::zeroize_buf(&mut evicted.1);
        }
        self.total_bytes += val.len();
        self.items.push((key, val));
    }

    fn clear_zeroize(&mut self) {
        for (_, mut buf) in self.items.drain(..) {
            Self::zeroize_buf(&mut buf);
        }
        self.total_bytes = 0;
    }
}

static MEDIA_CACHE: OnceLock<Mutex<MediaCache>> = OnceLock::new();

fn media_cache() -> &'static Mutex<MediaCache> {
    MEDIA_CACHE.get_or_init(|| Mutex::new(MediaCache::new()))
}

/// Immediately zeroize and clear the in-memory decrypted media cache (called on Lock / Exit).
pub fn clear_media_cache() {
    if let Ok(mut guard) = media_cache().lock() {
        guard.clear_zeroize();
    }
    if let Ok(mut p) = dl_progress_map().lock() {
        p.clear();
    }
}

static PREFETCH_INFLIGHT: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
static DL_PROGRESS: OnceLock<Mutex<std::collections::HashMap<String, (usize, usize)>>> = OnceLock::new();

fn dl_progress_map() -> &'static Mutex<std::collections::HashMap<String, (usize, usize)>> {
    DL_PROGRESS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn set_dl_progress(sha: &str, done: usize, total: usize) {
    if let Ok(mut m) = dl_progress_map().lock() {
        m.insert(sha.to_string(), (done, total));
    }
}

pub fn clear_dl_progress(sha: &str) {
    if let Ok(mut m) = dl_progress_map().lock() {
        m.remove(sha);
    }
}

pub fn get_dl_progress(sha: &str) -> Option<(usize, usize)> {
    dl_progress_map().lock().ok().and_then(|m| m.get(sha).copied())
}

/// Non-blocking background prefetch of an on-disk `.shdm` file into the bounded
/// zeroized in-memory LRU cache (deduplicated with an in-flight set).
pub fn prefetch_in_background(key: [u8; 32], path: PathBuf) {
    if !path.exists() {
        return;
    }
    let set = PREFETCH_INFLIGHT.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let should_spawn = set
        .lock()
        .map(|mut s| s.insert(path.clone()))
        .unwrap_or(false);
    if !should_spawn {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("shade-prefetch".into())
        .spawn(move || {
            let _ = open_from_file(&key, &path);
            if let Some(set) = PREFETCH_INFLIGHT.get() {
                if let Ok(mut s) = set.lock() {
                    s.remove(&path);
                }
            }
        });
}

/// Derive a dedicated 32-byte media vault key from the unlocked account identity.
pub fn derive_media_key(ident: &Identity) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(&ident.ed.to_bytes());
    ikm[32..64].copy_from_slice(&ident.dh.to_bytes());
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = [0u8; 32];
    let _ = hk.expand(VAULT_DOMAIN, &mut okm);
    // Wipe temporary input keying material
    for b in &mut ikm {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    okm
}

/// Securely zero a 32-byte key in memory (cannot be optimized away).
pub fn zeroize_key(key: &mut [u8; 32]) {
    for b in key.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Encrypt plaintext bytes into an opaque SHDM container.
pub fn seal_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: SHDM_MAGIC,
            },
        )
        .map_err(|_| "خطا در رمزنگاری فایل رسانه".to_string())?;
    let mut out = Vec::with_capacity(4 + 12 + ct.len());
    out.extend_from_slice(SHDM_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an SHDM container back into plaintext bytes in memory.
pub fn open_bytes(key: &[u8; 32], raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 4 + 12 + 16 || &raw[0..4] != SHDM_MAGIC {
        return Err("فرمت کانتینر رمزنگاری‌شده نامعتبر است".into());
    }
    let nonce = &raw[4..16];
    let ct = &raw[16..];
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: SHDM_MAGIC,
            },
        )
        .map_err(|_| "رمزگشایی فایل رسانه ناموفق بود (کلید یا فایل نامعتبر)".to_string())
}

/// Encrypt and write media bytes directly to disk under `path` (e.g. `<sha256>.shdm`).
pub fn seal_to_file(key: &[u8; 32], path: &Path, plaintext: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let sealed = seal_bytes(key, plaintext)?;
    let tmp = path.with_extension("shdm.tmp");
    fs::write(&tmp, &sealed).map_err(|e| format!("خطا در ذخیره فایل رمزنگاری‌شده: {e}"))?;
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, &sealed).map_err(|e| format!("خطا در ذخیره فایل رمزنگاری‌شده: {e}"))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

/// Read and decrypt a file from disk purely in RAM.
/// Falls back to returning legacy plaintext bytes if the file does not have the SHDM header.
pub fn open_from_file(key: &[u8; 32], path: &Path) -> Result<Vec<u8>, String> {
    let cache_key = if let Ok(meta) = fs::metadata(path) {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(format!("{}|{}|{}", path.to_string_lossy(), meta.len(), mtime))
    } else {
        None
    };
    if let Some(ck) = &cache_key {
        if let Ok(mut guard) = media_cache().lock() {
            if let Some(hit) = guard.get(ck) {
                return Ok(hit);
            }
        }
    }
    let raw = fs::read(path).map_err(|e| format!("خطا در خواندن فایل رسانه: {e}"))?;
    let pt = if raw.len() >= 4 && &raw[0..4] == SHDM_MAGIC {
        open_bytes(key, &raw)?
    } else {
        raw
    };
    if let Some(ck) = cache_key {
        if let Ok(mut guard) = media_cache().lock() {
            guard.put(ck, pt.clone());
        }
    }
    Ok(pt)
}

/// Returns true if the given path points to an SHDM encrypted vault container.
pub fn is_shdm_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(SHDM_EXT))
        .unwrap_or(false)
}

/// Overwrite a file with zeros (capped at 8 MB for speed) and delete it.
pub fn secure_delete_file(path: &Path) {
    if !path.exists() {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len().min(32 * 1024 * 1024) as usize;
        if len > 0 {
            if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; 64 * 1024];
                let mut left = len;
                while left > 0 {
                    let chunk = left.min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    left -= chunk;
                }
                let _ = f.flush();
            }
        }
    }
    let _ = fs::remove_file(path);
}

/// Write decrypted bytes to a short-lived temp file strictly when the user explicitly
/// clicks to open in an external OS player. Tracked for secure deletion on Lock / Exit.
pub fn write_temp_for_external(suggested_name: &str, plaintext: &[u8]) -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let clean_name: String = suggested_name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let dir = std::env::temp_dir().join("shade_media_tmp");
    fs::create_dir_all(&dir).map_err(|e| format!("خطا در ایجاد پوشه موقت: {e}"))?;
    let p = dir.join(format!("sh_{ts}_{clean_name}"));
    fs::write(&p, plaintext).map_err(|e| format!("خطا در ایجاد فایل موقت: {e}"))?;

    let list = TEMP_OPENED.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut g) = list.lock() {
        g.push(p.clone());
    }
    Ok(p)
}

/// Securely wipe all tracked temporary files opened in external OS players.
pub fn purge_all_temp_files() {
    clear_media_cache();
    if let Some(list) = TEMP_OPENED.get() {
        if let Ok(mut g) = list.lock() {
            for p in g.drain(..) {
                secure_delete_file(&p);
            }
        }
    }
    let dir = std::env::temp_dir().join("shade_media_tmp");
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                secure_delete_file(&p);
            }
        }
    }
    let _ = fs::remove_dir(&dir);
}

/// Compute opaque SHDM vault path inside `downloads_dir`: `<sha256_hex>.shdm`.
pub fn vault_path(downloads_dir: &Path, sha_hex: &str) -> PathBuf {
    let clean: String = sha_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(64)
        .collect();
    let stem = if clean.is_empty() { "media" } else { clean.as_str() };
    downloads_dir.join(format!("{stem}.{SHDM_EXT}"))
}


/// Securely zero an arbitrary byte slice in memory (cannot be optimized away).
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Return `(file_count, total_bytes)` of all `.shdm` encrypted files in `downloads_dir`.
pub fn vault_stats(downloads_dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(downloads_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && is_shdm_file(&p) {
                count += 1;
                if let Ok(meta) = ent.metadata() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    (count, total)
}

/// Securely zero-overwrite and delete ALL `.shdm` files in `downloads_dir` (keeps text messages).
pub fn shred_all_shdm(downloads_dir: &Path) -> usize {
    let mut removed = 0usize;
    if let Ok(rd) = fs::read_dir(downloads_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && is_shdm_file(&p) {
                secure_delete_file(&p);
                removed += 1;
            }
        }
    }
    removed
}

/// Delete `.shdm` files older than `max_age_days` (0 = disabled).
pub fn cleanup_old_shdm(downloads_dir: &Path, max_age_days: u64) -> usize {
    if max_age_days == 0 {
        return 0;
    }
    let cutoff_secs = max_age_days.saturating_mul(86_400);
    let now = SystemTime::now();
    let mut removed = 0usize;
    if let Ok(rd) = fs::read_dir(downloads_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && is_shdm_file(&p) {
                let expired = ent
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|mt| now.duration_since(mt).ok())
                    .map(|d| d.as_secs() >= cutoff_secs)
                    .unwrap_or(false);
                if expired {
                    secure_delete_file(&p);
                    removed += 1;
                }
            }
        }
    }
    removed
}

/// Securely shred any `.shdm` file whose hex stem is not in `active_shas`.
pub fn shred_unused_shdm(downloads_dir: &Path, active_shas: &std::collections::HashSet<String>) -> usize {
    let mut removed = 0usize;
    if let Ok(rd) = fs::read_dir(downloads_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && is_shdm_file(&p) {
                let stem = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !stem.is_empty() && !active_shas.contains(&stem) {
                    secure_delete_file(&p);
                    removed += 1;
                }
            }
        }
    }
    removed
}

/// Strip EXIF / GPS / camera metadata from outbound static images using pure Rust (`image 0.25`).
/// Falls back safely to the original bytes for unsupported formats (e.g. animated GIF) or decode errors.
pub fn strip_image_metadata(data: &[u8], filename: &str) -> Vec<u8> {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let target_fmt = match ext.as_str() {
        "jpg" | "jpeg" => image::ImageFormat::Jpeg,
        "png" => image::ImageFormat::Png,
        "webp" => image::ImageFormat::WebP,
        "bmp" => image::ImageFormat::Bmp,
        _ => return data.to_vec(),
    };
    let Ok(img) = image::load_from_memory(data) else {
        return data.to_vec();
    };
    let mut out = Vec::with_capacity(data.len());
    let encoded = if target_fmt == image::ImageFormat::Jpeg {
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 92);
        enc.encode_image(&img.to_rgb8()).is_ok()
    } else {
        let mut cursor = std::io::Cursor::new(&mut out);
        img.write_to(&mut cursor, target_fmt).is_ok()
    };
    if encoded && !out.is_empty() {
        out
    } else {
        data.to_vec()
    }
}

/// Resize & compress outbound static images according to `quality` ("original" | "balanced" | "lite")
/// and strip EXIF/GPS/camera metadata using pure Rust (`image 0.25`).
pub fn compress_and_strip_image(data: &[u8], filename: &str, quality: &str) -> Vec<u8> {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let target_fmt = match ext.as_str() {
        "jpg" | "jpeg" => image::ImageFormat::Jpeg,
        "png" => image::ImageFormat::Png,
        "webp" => image::ImageFormat::WebP,
        "bmp" => image::ImageFormat::Bmp,
        _ => return data.to_vec(),
    };
    let (max_edge, jpeg_q) = match quality {
        "lite" => (960u32, 60u8),
        "balanced" => (1600u32, 80u8),
        _ => return strip_image_metadata(data, filename),
    };
    let Ok(mut img) = image::load_from_memory(data) else {
        return data.to_vec();
    };
    let (w, h) = (img.width(), img.height());
    if w > max_edge || h > max_edge {
        img = img.resize(max_edge, max_edge, image::imageops::FilterType::Triangle);
    }
    let mut out = Vec::with_capacity(data.len().min(512 * 1024));
    let encoded = if target_fmt == image::ImageFormat::Jpeg {
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, jpeg_q);
        enc.encode_image(&img.to_rgb8()).is_ok()
    } else {
        let mut cursor = std::io::Cursor::new(&mut out);
        img.write_to(&mut cursor, target_fmt).is_ok()
    };
    if encoded && !out.is_empty() {
        out
    } else {
        strip_image_metadata(data, filename)
    }
}
