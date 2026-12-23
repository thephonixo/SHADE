//! In-app pure-Rust WAV voice note player using cpal 0.15 (zero extra C dependencies).
//! Supports PCM16 / PCM32 / IEEE Float32 RIFF/WAVE, mono & stereo, linear resampling,
//! live pause/resume, seek, and dynamic playback speed (1.0x / 1.5x / 2.0x).

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

enum PlayerCmd {
    Stop,
}

struct PlayerShared {
    paused: AtomicBool,
    finished: AtomicBool,
    speed_bits: AtomicU32,
    /// Current sample cursor in source mono samples (scaled by 1024 for smooth sub-sample stepping)
    pos_x1024: AtomicU64,
    total_samples: u64,
    sample_rate: u32,
}

pub struct VoicePlayer {
    msg_id: Option<String>,
    cmd_tx: Option<mpsc::Sender<PlayerCmd>>,
    shared: Option<Arc<PlayerShared>>,
    join: Option<JoinHandle<()>>,
}

impl Default for VoicePlayer {
    fn default() -> Self {
        Self::new()
    }
}

impl VoicePlayer {
    pub fn new() -> Self {
        Self {
            msg_id: None,
            cmd_tx: None,
            shared: None,
            join: None,
        }
    }

    pub fn playing_msg_id(&self) -> Option<&str> {
        if self.is_active() {
            self.msg_id.as_deref()
        } else {
            None
        }
    }

    pub fn is_active(&self) -> bool {
        self.shared
            .as_ref()
            .map(|s| !s.finished.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    pub fn is_paused(&self) -> bool {
        self.shared
            .as_ref()
            .map(|s| s.paused.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    pub fn progress(&self) -> f32 {
        if let Some(s) = &self.shared {
            if s.total_samples == 0 {
                return 0.0;
            }
            let pos = (s.pos_x1024.load(Ordering::Relaxed) as f64) / 1024.0;
            (pos / s.total_samples as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        }
    }

    pub fn position_secs(&self) -> f32 {
        if let Some(s) = &self.shared {
            if s.sample_rate == 0 {
                return 0.0;
            }
            let pos = (s.pos_x1024.load(Ordering::Relaxed) as f64) / 1024.0;
            (pos / s.sample_rate as f64) as f32
        } else {
            0.0
        }
    }

    pub fn duration_secs(&self) -> f32 {
        if let Some(s) = &self.shared {
            if s.sample_rate == 0 {
                return 0.0;
            }
            (s.total_samples as f64 / s.sample_rate as f64) as f32
        } else {
            0.0
        }
    }

    pub fn toggle_pause(&self) {
        if let Some(s) = &self.shared {
            let cur = s.paused.load(Ordering::Relaxed);
            s.paused.store(!cur, Ordering::Relaxed);
        }
    }

    pub fn set_speed(&self, speed: f32) {
        let clamped = speed.clamp(0.5, 3.0);
        if let Some(s) = &self.shared {
            s.speed_bits.store(clamped.to_bits(), Ordering::Relaxed);
        }
    }

    pub fn seek(&self, fraction: f32) {
        if let Some(s) = &self.shared {
            let f = fraction.clamp(0.0, 1.0) as f64;
            let target = (f * s.total_samples as f64 * 1024.0) as u64;
            s.pos_x1024.store(target, Ordering::Relaxed);
        }
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(PlayerCmd::Stop);
        }
        if let Some(s) = &self.shared {
            s.finished.store(true, Ordering::Relaxed);
        }
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
        self.shared = None;
        self.msg_id = None;
    }

    /// Decode WAV bytes in memory and play on a dedicated audio thread via cpal.
    pub fn play_wav_bytes(&mut self, msg_id: String, wav_bytes: Vec<u8>, speed: f32) -> Result<(), String> {
        self.stop();

        let (samples, src_rate) = parse_wav_mono_f32(&wav_bytes)?;
        if samples.is_empty() {
            return Err("فایل صوتی خالی است".into());
        }

        let shared = Arc::new(PlayerShared {
            paused: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            speed_bits: AtomicU32::new(speed.clamp(0.5, 3.0).to_bits()),
            pos_x1024: AtomicU64::new(0),
            total_samples: samples.len() as u64,
            sample_rate: src_rate,
        });

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let sh_thread = Arc::clone(&shared);
        let samples_arc = Arc::new(samples);

        let jh = thread::spawn(move || {
            let host = cpal::default_host();
            let Some(device) = host.default_output_device() else {
                let _ = ready_tx.send(Err("خروجی صدا (اسپیکر/هدفون) یافت نشد".into()));
                sh_thread.finished.store(true, Ordering::Relaxed);
                return;
            };
            let supported = match device.default_output_config() {
                Ok(c) => c,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("خطا در پیکربندی خروجی صدا: {e}")));
                    sh_thread.finished.store(true, Ordering::Relaxed);
                    return;
                }
            };
            let out_channels = supported.channels() as usize;
            let out_rate = supported.sample_rate().0.max(1) as f64;
            let fmt = supported.sample_format();
            let config: StreamConfig = supported.into();

            let src_rate_f = src_rate.max(1) as f64;
            let samples_cb = Arc::clone(&samples_arc);
            let sh_cb = Arc::clone(&sh_thread);

            let render_frame = move || -> f32 {
                if sh_cb.paused.load(Ordering::Relaxed) || sh_cb.finished.load(Ordering::Relaxed) {
                    return 0.0;
                }
                let spd = f32::from_bits(sh_cb.speed_bits.load(Ordering::Relaxed)).clamp(0.5, 3.0) as f64;
                let step = (src_rate_f / out_rate) * spd;
                let cur_x1024 = sh_cb.pos_x1024.load(Ordering::Relaxed);
                let cur = (cur_x1024 as f64) / 1024.0;
                let idx = cur.floor() as usize;
                if idx >= samples_cb.len() {
                    sh_cb.finished.store(true, Ordering::Relaxed);
                    return 0.0;
                }
                let frac = (cur - idx as f64) as f32;
                let s0 = samples_cb[idx];
                let s1 = samples_cb.get(idx + 1).copied().unwrap_or(s0);
                let out = s0 + (s1 - s0) * frac;
                let next_x1024 = ((cur + step) * 1024.0) as u64;
                sh_cb.pos_x1024.store(next_x1024, Ordering::Relaxed);
                out.clamp(-1.0, 1.0)
            };

            let err_fn = |err| {
                let _ = err;
            };

            let stream_res = match fmt {
                SampleFormat::F32 => device.build_output_stream(
                    &config,
                    move |data: &mut [f32], _| {
                        for frame in data.chunks_mut(out_channels.max(1)) {
                            let s = render_frame();
                            for ch in frame.iter_mut() {
                                *ch = s;
                            }
                        }
                    },
                    err_fn,
                    None,
                ),
                SampleFormat::I16 => device.build_output_stream(
                    &config,
                    move |data: &mut [i16], _| {
                        for frame in data.chunks_mut(out_channels.max(1)) {
                            let s = (render_frame() * 32767.0).clamp(-32768.0, 32767.0) as i16;
                            for ch in frame.iter_mut() {
                                *ch = s;
                            }
                        }
                    },
                    err_fn,
                    None,
                ),
                SampleFormat::U16 => device.build_output_stream(
                    &config,
                    move |data: &mut [u16], _| {
                        for frame in data.chunks_mut(out_channels.max(1)) {
                            let s = (((render_frame() + 1.0) * 0.5) * 65535.0)
                                .clamp(0.0, 65535.0) as u16;
                            for ch in frame.iter_mut() {
                                *ch = s;
                            }
                        }
                    },
                    err_fn,
                    None,
                ),
                _ => {
                    let _ = ready_tx.send(Err("فرمت خروجی صوتی سیستم پشتیبانی نمی‌شود".into()));
                    sh_thread.finished.store(true, Ordering::Relaxed);
                    return;
                }
            };

            let stream = match stream_res {
                Ok(st) => st,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("خطا در ساخت پخش‌کننده صدا: {e}")));
                    sh_thread.finished.store(true, Ordering::Relaxed);
                    return;
                }
            };

            if let Err(e) = stream.play() {
                let _ = ready_tx.send(Err(format!("خطا در شروع پخش صدا: {e}")));
                sh_thread.finished.store(true, Ordering::Relaxed);
                return;
            }

            let _ = ready_tx.send(Ok(()));

            loop {
                if sh_thread.finished.load(Ordering::Relaxed) {
                    break;
                }
                match cmd_rx.recv_timeout(Duration::from_millis(40)) {
                    Ok(PlayerCmd::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            drop(stream);
            sh_thread.finished.store(true, Ordering::Relaxed);
        });

        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(())) => {
                self.msg_id = Some(msg_id);
                self.cmd_tx = Some(cmd_tx);
                self.shared = Some(shared);
                self.join = Some(jh);
                Ok(())
            }
            Ok(Err(e)) => {
                let _ = jh.join();
                Err(e)
            }
            Err(_) => {
                let _ = cmd_tx.send(PlayerCmd::Stop);
                let _ = jh.join();
                Err("زمان راه‌اندازی پخش‌کننده صدا به پایان رسید".into())
            }
        }
    }
}

impl Drop for VoicePlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Pure-Rust RIFF/WAVE parser returning mono `f32` samples (-1.0..=1.0) and sample rate.
pub fn parse_wav_mono_f32(bytes: &[u8]) -> Result<(Vec<f32>, u32), String> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("این فایل صوتی در فرمت استاندارد WAV نیست".into());
    }
    let mut pos = 12_usize;
    let mut audio_format: u16 = 0;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits_per_sample: u16 = 0;
    let mut data_slice: Option<&[u8]> = None;

    while pos + 8 <= bytes.len() {
        let cid = &bytes[pos..pos + 4];
        let csize = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let body_start = pos + 8;
        let body_end = body_start.saturating_add(csize).min(bytes.len());
        if cid == b"fmt " && body_end - body_start >= 16 {
            let b = &bytes[body_start..body_end];
            audio_format = u16::from_le_bytes([b[0], b[1]]);
            channels = u16::from_le_bytes([b[2], b[3]]);
            sample_rate = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            bits_per_sample = u16::from_le_bytes([b[14], b[15]]);
        } else if cid == b"data" {
            data_slice = Some(&bytes[body_start..body_end]);
            break;
        }
        // Chunks are word-aligned (even byte boundary)
        let pad = csize & 1;
        pos = body_start.saturating_add(csize).saturating_add(pad);
    }

    let data = data_slice.ok_or("داده صوتی (data chunk) در فایل WAV یافت نشد")?;
    let ch = channels.max(1) as usize;
    if sample_rate == 0 {
        return Err("نرخ نمونه‌برداری فایل WAV نامعتبر است".into());
    }

    let mut out = Vec::new();
    match (audio_format, bits_per_sample) {
        (1, 16) => {
            let frame_bytes = ch * 2;
            for frame in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0_f32;
                for c in 0..ch {
                    let s = i16::from_le_bytes([frame[c * 2], frame[c * 2 + 1]]);
                    sum += s as f32 / 32768.0;
                }
                out.push((sum / ch as f32).clamp(-1.0, 1.0));
            }
        }
        (1, 32) => {
            let frame_bytes = ch * 4;
            for frame in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0_f32;
                for c in 0..ch {
                    let s = i32::from_le_bytes([
                        frame[c * 4],
                        frame[c * 4 + 1],
                        frame[c * 4 + 2],
                        frame[c * 4 + 3],
                    ]);
                    sum += s as f32 / 2_147_483_648.0;
                }
                out.push((sum / ch as f32).clamp(-1.0, 1.0));
            }
        }
        (3, 32) => {
            let frame_bytes = ch * 4;
            for frame in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0_f32;
                for c in 0..ch {
                    let s = f32::from_le_bytes([
                        frame[c * 4],
                        frame[c * 4 + 1],
                        frame[c * 4 + 2],
                        frame[c * 4 + 3],
                    ]);
                    sum += s;
                }
                out.push((sum / ch as f32).clamp(-1.0, 1.0));
            }
        }
        _ => {
            return Err(format!(
                "فرمت WAV پشتیبانی نمی‌شود (format={audio_format}, bits={bits_per_sample})"
            ));
        }
    }

    Ok((out, sample_rate))
}

pub fn fmt_secs(secs: f32) -> String {
    let total = secs.max(0.0).round() as u32;
    let m = total / 60;
    let s = total % 60;
    format!("{m}:{s:02}")
}
