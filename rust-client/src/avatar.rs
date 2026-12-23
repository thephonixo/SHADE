//! Telegram-style Photo Avatar Engine:
//! - Base64 encode/decode
//! - Decodes `data:image/...;base64,...` into anti-aliased circular egui TextureHandles (cached)
//! - Native OS photo picker (`rfd`) + interactive circular crop/zoom + auto-compression to fit backend limits

use eframe::egui::{self, TextureHandle};
use image::{imageops::FilterType, DynamicImage, RgbaImage};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Mutex, OnceLock},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PhotoTarget {
    UserProfile,
    NewChannel,
    EditChannel,
}

pub struct PendingPhotoCrop {
    pub target: PhotoTarget,
    pub raw_img: DynamicImage,
    pub zoom: f32,
    pub offset_x: f32,
    pub offset_y: f32,
    pub preview_tex: Option<TextureHandle>,
    pub dirty: bool,
}

impl PendingPhotoCrop {
    pub fn from_image(raw_img: DynamicImage, target: PhotoTarget) -> Self {
        Self {
            target,
            raw_img,
            zoom: 1.0,
            offset_x: 0.0,
            offset_y: 0.0,
            preview_tex: None,
            dirty: true,
        }
    }
}

static AVATAR_TEX_CACHE: OnceLock<Mutex<HashMap<u64, TextureHandle>>> = OnceLock::new();

fn fnv1a64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err("طول داده base64 نامعتبر است".into());
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let pad = (chunk[2] == b'=') as usize + (chunk[3] == b'=') as usize;
        let a = val(chunk[0]).ok_or_else(|| "کاراکتر base64 نامعتبر".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "کاراکتر base64 نامعتبر".to_string())?;
        let c = if chunk[2] == b'=' {
            0
        } else {
            val(chunk[2]).ok_or_else(|| "کاراکتر base64 نامعتبر".to_string())?
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            val(chunk[3]).ok_or_else(|| "کاراکتر base64 نامعتبر".to_string())?
        };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Applies a smooth anti-aliased circular alpha mask to an RGBA image.
fn apply_circle_mask(rgba: &mut RgbaImage) {
    let w = rgba.width() as f32;
    let h = rgba.height() as f32;
    let cx = w * 0.5;
    let cy = h * 0.5;
    let r = w.min(h) * 0.5 - 0.5;

    for (x, y, px) in rgba.enumerate_pixels_mut() {
        let dx = (x as f32 + 0.5) - cx;
        let dy = (y as f32 + 0.5) - cy;
        let dist = (dx * dx + dy * dy).sqrt();
        let alpha_scale = (r - dist + 0.75).clamp(0.0, 1.0);
        px.0[3] = ((px.0[3] as f32) * alpha_scale).round().clamp(0.0, 255.0) as u8;
    }
}

fn crop_square_rgba(img: &DynamicImage, zoom: f32, offset_x: f32, offset_y: f32, dim: u32) -> RgbaImage {
    let w = img.width().max(1);
    let h = img.height().max(1);
    let base_side = w.min(h) as f32;
    let z = zoom.clamp(1.0, 4.0);
    let crop_side = (base_side / z).round().clamp(16.0, base_side) as u32;

    let max_x = w.saturating_sub(crop_side) as f32;
    let max_y = h.saturating_sub(crop_side) as f32;

    let nx = (offset_x.clamp(-1.0, 1.0) + 1.0) * 0.5;
    let ny = (offset_y.clamp(-1.0, 1.0) + 1.0) * 0.5;

    let cx = (max_x * nx).round().clamp(0.0, max_x) as u32;
    let cy = (max_y * ny).round().clamp(0.0, max_y) as u32;

    let cropped = img.crop_imm(cx, cy, crop_side, crop_side);
    let resized = cropped.resize_exact(dim, dim, FilterType::Triangle);
    resized.to_rgba8()
}

/// Decodes a `data:image/...;base64,...` URI into a cached circular egui `TextureHandle`.
pub fn texture_from_data_uri(ctx: &egui::Context, data_uri: &str) -> Option<TextureHandle> {
    let trimmed = data_uri.trim();
    if !trimmed.starts_with("data:image/") {
        return None;
    }
    let (_, b64_part) = trimmed.split_once(";base64,")?;
    if b64_part.is_empty() {
        return None;
    }

    let key = fnv1a64(trimmed);
    let cache = AVATAR_TEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(tex) = guard.get(&key) {
            return Some(tex.clone());
        }
    }

    let raw = base64_decode(b64_part).ok()?;
    let dyn_img = image::load_from_memory(&raw).ok()?;
    let mut rgba = crop_square_rgba(&dyn_img, 1.0, 0.0, 0.0, 160);
    apply_circle_mask(&mut rgba);

    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    let tex = ctx.load_texture(
        format!("shade_av_{key:016x}"),
        color_img,
        egui::TextureOptions::LINEAR,
    );

    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(key, tex.clone());
    }
    Some(tex)
}

/// Opens the native OS file dialog (Telegram-style) to select a profile/channel photo.
pub fn open_image_picker(target: PhotoTarget) -> Result<Option<PendingPhotoCrop>, String> {
    let picked = rfd::FileDialog::new()
        .set_title("انتخاب عکس پروفایل")
        .add_filter("تصاویر", &["png", "jpg", "jpeg", "webp", "bmp"])
        .pick_file();

    match picked {
        Some(path) => load_pending_crop_from_path(&path, target).map(Some),
        None => Ok(None),
    }
}

/// Loads an image file from disk into `PendingPhotoCrop` (supports file dialog & drag-and-drop).
pub fn load_pending_crop_from_path(path: &Path, target: PhotoTarget) -> Result<PendingPhotoCrop, String> {
    let raw = std::fs::read(path).map_err(|e| format!("خطا در خواندن فایل تصویر: {e}"))?;
    if raw.len() < 16 {
        return Err("فایل تصویر معتبر نیست".into());
    }
    if raw.len() > 25 * 1024 * 1024 {
        return Err("حجم فایل تصویر نباید بیشتر از ۲۵ مگابایت باشد".into());
    }
    let dyn_img = image::load_from_memory(&raw)
        .map_err(|_| "فرمت تصویر پشتیبانی نمی‌شود (PNG, JPG, WEBP, BMP مجاز است)".to_string())?;
    Ok(PendingPhotoCrop::from_image(dyn_img, target))
}

/// Loads the full uncropped photo once into GPU memory for the smooth
/// Telegram-style interactive drag/zoom cropper (zero CPU re-cropping while dragging).
pub fn ensure_crop_preview(ctx: &egui::Context, crop: &mut PendingPhotoCrop) {
    if crop.preview_tex.is_some() {
        crop.dirty = false;
        return;
    }
    let w = crop.raw_img.width().max(1);
    let h = crop.raw_img.height().max(1);
    let max_dim = 1024_u32;
    let rgba = if w > max_dim || h > max_dim {
        crop.raw_img.resize(max_dim, max_dim, FilterType::Triangle).to_rgba8()
    } else {
        crop.raw_img.to_rgba8()
    };
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    let tex = ctx.load_texture(
        "shade_crop_preview_full",
        color_img,
        egui::TextureOptions::LINEAR,
    );
    crop.preview_tex = Some(tex);
    crop.dirty = false;
}

/// Crops, resizes, and compresses the selected photo as JPEG `data:image/jpeg;base64,...`
/// guaranteed to fit within `max_raw_bytes` (66 KB for user profile, 24 KB for channels).
pub fn export_cropped_jpeg_data_uri(
    crop: &PendingPhotoCrop,
    max_raw_bytes: usize,
    initial_dim: u32,
) -> Result<String, String> {
    let dims = [initial_dim, (initial_dim * 3 / 4).max(96), 96];
    let qualities = [88_u8, 78, 68, 56, 44];

    for &dim in &dims {
        let rgba = crop_square_rgba(&crop.raw_img, crop.zoom, crop.offset_x, crop.offset_y, dim);
        let rgb = DynamicImage::ImageRgba8(rgba).to_rgb8();
        let dyn_rgb = DynamicImage::ImageRgb8(rgb);

        for &q in &qualities {
            let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
            let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, q);
            if dyn_rgb.write_with_encoder(encoder).is_ok() && buf.len() <= max_raw_bytes {
                return Ok(format!("data:image/jpeg;base64,{}", base64_encode(&buf)));
            }
        }
    }

    Err("امکان فشرده‌سازی تصویر در حد مجاز وجود ندارد".into())
}

static MEDIA_TEX_CACHE: OnceLock<Mutex<HashMap<String, TextureHandle>>> = OnceLock::new();

/// Clears all cached decrypted media textures from memory (called on Lock / Auto-Lock / Exit).
pub fn clear_media_texture_cache() {
    if let Some(cache) = MEDIA_TEX_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

/// Decodes raw image bytes strictly in memory into a cached egui `TextureHandle`.
pub fn texture_from_bytes_res(
    ctx: &egui::Context,
    cache_key: &str,
    raw: &[u8],
) -> Result<TextureHandle, String> {
    if raw.is_empty() {
        return Err("فایل تصویر خالی است".into());
    }
    if raw.len() > 20 * 1024 * 1024 {
        return Err("حجم تصویر بیشتر از ۲۰ مگابایت است".into());
    }
    let cache = MEDIA_TEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(tex) = guard.get(cache_key) {
            return Ok(tex.clone());
        }
    }
    let dyn_img = image::load_from_memory(raw)
        .or_else(|_| {
            image::ImageReader::new(std::io::Cursor::new(raw))
                .with_guessed_format()
                .map_err(|e| e.to_string())?
                .decode()
                .map_err(|e| e.to_string())
        })
        .map_err(|e| format!("فرمت تصویر نامعتبر یا پشتیبانی‌نشده است: {e}"))?;
    let w = dyn_img.width().max(1);
    let h = dyn_img.height().max(1);
    let max_dim = 480_u32;
    let resized = if w > max_dim || h > max_dim {
        dyn_img.resize(max_dim, max_dim, FilterType::Triangle)
    } else {
        dyn_img
    };
    let rgba = resized.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    let tex = ctx.load_texture(format!("media_{cache_key}"), color_img, egui::TextureOptions::LINEAR);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(cache_key.to_string(), tex.clone());
    }
    Ok(tex)
}

/// Loads a local downloaded image file into a cached egui `TextureHandle`, returning a clear error on failure.
pub fn texture_from_file_res(ctx: &egui::Context, path: &Path) -> Result<TextureHandle, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("فایل تصویر یافت نشد: {e}"))?;
    let file_len = meta.len();
    if file_len == 0 {
        return Err("فایل تصویر خالی است".into());
    }
    if file_len > 20 * 1024 * 1024 {
        return Err("حجم تصویر بیشتر از ۲۰ مگابایت است".into());
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = format!("{}|{file_len}|{mtime}", path.to_string_lossy());
    let cache = MEDIA_TEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(tex) = guard.get(&key) {
            return Ok(tex.clone());
        }
    }
    let raw = std::fs::read(path).map_err(|e| format!("خطا در خواندن تصویر: {e}"))?;
    let dyn_img = image::load_from_memory(&raw)
        .or_else(|_| {
            image::ImageReader::new(std::io::Cursor::new(&raw))
                .with_guessed_format()
                .map_err(|e| e.to_string())?
                .decode()
                .map_err(|e| e.to_string())
        })
        .map_err(|e| format!("فرمت تصویر نامعتبر یا پشتیبانی‌نشده است: {e}"))?;
    let w = dyn_img.width().max(1);
    let h = dyn_img.height().max(1);
    let max_dim = 480_u32;
    let resized = if w > max_dim || h > max_dim {
        dyn_img.resize(max_dim, max_dim, FilterType::Triangle)
    } else {
        dyn_img
    };
    let rgba = resized.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    let tex = ctx.load_texture(
        format!("shade_media_{}", fnv1a64(&key)),
        color_img,
        egui::TextureOptions::LINEAR,
    );
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(key, tex.clone());
    }
    Ok(tex)
}

/// Loads a local downloaded image file into a cached egui `TextureHandle` for inline chat previews.
#[allow(dead_code)]
pub fn texture_from_file(ctx: &egui::Context, path: &Path) -> Option<TextureHandle> {
    texture_from_file_res(ctx, path).ok()
}
