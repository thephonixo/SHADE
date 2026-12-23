//! Real live microphone recording via cpal 0.15 (WASAPI on Windows, zero C deps).
//! Records mono 16 kHz PCM16 audio on a dedicated thread (safe for !Send cpal::Stream),
//! exposes live RMS amplitude & rolling waveform bars, and writes a valid RIFF/WAVE file.

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig};
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const TARGET_SAMPLE_RATE: u32 = 16_000;
pub const MAX_RECORD_SECS: u64 = 300; // 5 minutes max
const WAVEFORM_BARS: usize = 36;

enum Control {
    StopAndSave,
    Cancel,
}

struct SharedMetrics {
    elapsed_ms: AtomicU64,
    level_bits: AtomicU32,
    auto_stopped: AtomicBool,
    levels: Mutex<VecDeque<f32>>,
}

impl SharedMetrics {
    fn new() -> Self {
        let mut q = VecDeque::with_capacity(WAVEFORM_BARS);
        for _ in 0..WAVEFORM_BARS {
            q.push_back(0.08);
        }
        Self {
            elapsed_ms: AtomicU64::new(0),
            level_bits: AtomicU32::new(0.0_f32.to_bits()),
            auto_stopped: AtomicBool::new(false),
            levels: Mutex::new(q),
        }
    }

    fn push_level(&self, rms: f32) {
        let normalized = (rms * 4.2).clamp(0.06, 1.0);
        self.level_bits
            .store(normalized.to_bits(), Ordering::Relaxed);
        if let Ok(mut q) = self.levels.lock() {
            if q.len() >= WAVEFORM_BARS {
                q.pop_front();
            }
            q.push_back(normalized);
        }
    }
}

pub struct VoiceRecorder {
    ctrl_tx: Option<mpsc::Sender<Control>>,
    result_rx: Option<mpsc::Receiver<Result<(PathBuf, u32), String>>>,
    join: Option<JoinHandle<()>>,
    metrics: Arc<SharedMetrics>,
}

impl VoiceRecorder {
    /// Starts capturing microphone audio on a dedicated thread.
    /// Returns a clear Persian error immediately if no microphone is found or permission is denied.
    pub fn start() -> Result<Self, String> {
        let metrics = Arc::new(SharedMetrics::new());
        let metrics_thread = Arc::clone(&metrics);

        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Control>();
        let (result_tx, result_rx) = mpsc::channel::<Result<(PathBuf, u32), String>>();

        let join = thread::Builder::new()
            .name("shade-voice-rec".into())
            .spawn(move || {
                record_thread(metrics_thread, ready_tx, ctrl_rx, result_tx);
            })
            .map_err(|e| format!("خطا در شروع رشته ضبط صدا: {e}"))?;

        match ready_rx.recv_timeout(Duration::from_secs(4)) {
            Ok(Ok(())) => Ok(Self {
                ctrl_tx: Some(ctrl_tx),
                result_rx: Some(result_rx),
                join: Some(join),
                metrics,
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(_) => {
                let _ = ctrl_tx.send(Control::Cancel);
                let _ = join.join();
                Err("میکروفون پیدا نشد یا دسترسی رد شد: زمان پاسخ به پایان رسید".into())
            }
        }
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.metrics.elapsed_ms.load(Ordering::Relaxed) / 1000
    }

    pub fn is_auto_stopped(&self) -> bool {
        self.metrics.auto_stopped.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn current_level(&self) -> f32 {
        f32::from_bits(self.metrics.level_bits.load(Ordering::Relaxed))
    }

    pub fn recent_levels(&self) -> Vec<f32> {
        self.metrics
            .levels
            .lock()
            .map(|q| q.iter().copied().collect())
            .unwrap_or_else(|_| vec![0.1; WAVEFORM_BARS])
    }

    /// Stops recording, writes a 16 kHz mono PCM16 .wav file in temp dir, and returns (path, duration_secs).
    pub fn stop_and_save(mut self) -> Result<(PathBuf, u32), String> {
        if let Some(tx) = self.ctrl_tx.take() {
            let _ = tx.send(Control::StopAndSave);
        }
        let res = if let Some(rx) = self.result_rx.take() {
            rx.recv_timeout(Duration::from_secs(5))
                .map_err(|_| "خطا در ذخیره فایل صوتی: زمان پایان یافت".to_string())?
        } else {
            Err("ضبط‌کننده در دسترس نیست".into())
        };
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        res
    }

    /// Cancels recording immediately and discards all captured audio.
    pub fn cancel(mut self) {
        if let Some(tx) = self.ctrl_tx.take() {
            let _ = tx.send(Control::Cancel);
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for VoiceRecorder {
    fn drop(&mut self) {
        if let Some(tx) = self.ctrl_tx.take() {
            let _ = tx.send(Control::Cancel);
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct Resampler {
    in_rate: u32,
    channels: usize,
    phase: f64,
    out_samples: Vec<i16>,
    rms_acc: f64,
    rms_count: usize,
    max_samples: usize,
}

impl Resampler {
    fn new(in_rate: u32, channels: usize) -> Self {
        Self {
            in_rate: in_rate.max(1),
            channels: channels.max(1),
            phase: 0.0,
            out_samples: Vec::with_capacity(TARGET_SAMPLE_RATE as usize * 10),
            rms_acc: 0.0,
            rms_count: 0,
            max_samples: (TARGET_SAMPLE_RATE as usize) * (MAX_RECORD_SECS as usize),
        }
    }

    fn push_frame_f32(&mut self, mono: f32, metrics: &SharedMetrics) {
        if self.out_samples.len() >= self.max_samples {
            metrics.auto_stopped.store(true, Ordering::Relaxed);
            return;
        }
        let s = mono.clamp(-1.0, 1.0);
        self.rms_acc += (s as f64) * (s as f64);
        self.rms_count += 1;

        let step = (TARGET_SAMPLE_RATE as f64) / (self.in_rate as f64);
        self.phase += step;
        while self.phase >= 1.0 && self.out_samples.len() < self.max_samples {
            let pcm = (s * i16::MAX as f32).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
            self.out_samples.push(pcm);
            self.phase -= 1.0;
        }

        // Update visual RMS bar roughly ~18 times/sec
        let window = (self.in_rate as usize / 18).max(256);
        if self.rms_count >= window {
            let rms = (self.rms_acc / self.rms_count as f64).sqrt() as f32;
            metrics.push_level(rms);
            self.rms_acc = 0.0;
            self.rms_count = 0;
        }
    }

    fn push_f32(&mut self, data: &[f32], metrics: &SharedMetrics) {
        let ch = self.channels;
        for frame in data.chunks(ch) {
            let sum: f32 = frame.iter().copied().sum();
            self.push_frame_f32(sum / (frame.len().max(1) as f32), metrics);
        }
    }

    fn push_i16(&mut self, data: &[i16], metrics: &SharedMetrics) {
        let ch = self.channels;
        for frame in data.chunks(ch) {
            let sum: f32 = frame.iter().map(|&s| s as f32 / i16::MAX as f32).sum();
            self.push_frame_f32(sum / (frame.len().max(1) as f32), metrics);
        }
    }

    fn push_u16(&mut self, data: &[u16], metrics: &SharedMetrics) {
        let ch = self.channels;
        for frame in data.chunks(ch) {
            let sum: f32 = frame
                .iter()
                .map(|&s| (s as f32 - 32768.0) / 32768.0)
                .sum();
            self.push_frame_f32(sum / (frame.len().max(1) as f32), metrics);
        }
    }
}

fn write_wav_pcm16(path: &PathBuf, samples: &[i16], sample_rate: u32) -> Result<(), String> {
    let mut f = File::create(path).map_err(|e| format!("خطا در ایجاد فایل WAV: {e}"))?;
    let channels: u16 = 1;
    let bits_per_sample: u16 = 16;
    let byte_rate = sample_rate * (channels as u32) * (bits_per_sample as u32 / 8);
    let block_align = channels * (bits_per_sample / 8);
    let data_bytes = (samples.len() * 2) as u32;
    let riff_size = 36u32.saturating_add(data_bytes);

    let mut hdr = [0u8; 44];
    hdr[0..4].copy_from_slice(b"RIFF");
    hdr[4..8].copy_from_slice(&riff_size.to_le_bytes());
    hdr[8..12].copy_from_slice(b"WAVE");
    hdr[12..16].copy_from_slice(b"fmt ");
    hdr[16..20].copy_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    hdr[20..22].copy_from_slice(&1u16.to_le_bytes()); // PCM format
    hdr[22..24].copy_from_slice(&channels.to_le_bytes());
    hdr[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    hdr[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    hdr[32..34].copy_from_slice(&block_align.to_le_bytes());
    hdr[34..36].copy_from_slice(&bits_per_sample.to_le_bytes());
    hdr[36..40].copy_from_slice(b"data");
    hdr[40..44].copy_from_slice(&data_bytes.to_le_bytes());

    f.write_all(&hdr)
        .map_err(|e| format!("خطا در نوشتن هدر WAV: {e}"))?;

    let mut buf = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    f.write_all(&buf)
        .map_err(|e| format!("خطا در نوشتن داده صوتی: {e}"))?;
    f.flush()
        .map_err(|e| format!("خطا در نهایی‌سازی فایل صوتی: {e}"))?;
    Ok(())
}

fn record_thread(
    metrics: Arc<SharedMetrics>,
    ready_tx: mpsc::SyncSender<Result<(), String>>,
    ctrl_rx: mpsc::Receiver<Control>,
    result_tx: mpsc::Sender<Result<(PathBuf, u32), String>>,
) {
    let host = cpal::default_host();
    let Some(device) = host.default_input_device() else {
        let _ = ready_tx.send(Err("میکروفون پیدا نشد یا دسترسی رد شد: دستگاه ورودی صوتی یافت نشد".into()));
        return;
    };
    let supported = match device.default_input_config() {
        Ok(c) => c,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("میکروفون پیدا نشد یا دسترسی رد شد: {e}")));
            return;
        }
    };

    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let in_rate = config.sample_rate.0;
    let channels = config.channels as usize;

    let buf = Arc::new(Mutex::new(Resampler::new(in_rate, channels)));
    let err_fn = |err: cpal::StreamError| {
        let _ = err;
    };

    let stream_res = match sample_format {
        SampleFormat::F32 => {
            let buf_c = Arc::clone(&buf);
            let m_c = Arc::clone(&metrics);
            device.build_input_stream(
                &config,
                move |data: &[f32], _: &cpal::InputCallbackInfo| {
                    if let Ok(mut r) = buf_c.lock() {
                        r.push_f32(data, &m_c);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::I16 => {
            let buf_c = Arc::clone(&buf);
            let m_c = Arc::clone(&metrics);
            device.build_input_stream(
                &config,
                move |data: &[i16], _: &cpal::InputCallbackInfo| {
                    if let Ok(mut r) = buf_c.lock() {
                        r.push_i16(data, &m_c);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::U16 => {
            let buf_c = Arc::clone(&buf);
            let m_c = Arc::clone(&metrics);
            device.build_input_stream(
                &config,
                move |data: &[u16], _: &cpal::InputCallbackInfo| {
                    if let Ok(mut r) = buf_c.lock() {
                        r.push_u16(data, &m_c);
                    }
                },
                err_fn,
                None,
            )
        }
        other => {
            let _ = ready_tx.send(Err(format!(
                "فرمت صوتی میکروفون پشتیبانی نمی‌شود: {other:?}"
            )));
            return;
        }
    };

    let stream = match stream_res {
        Ok(s) => s,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("میکروفون پیدا نشد یا دسترسی رد شد: {e}")));
            return;
        }
    };

    if let Err(e) = stream.play() {
        let _ = ready_tx.send(Err(format!("میکروفون پیدا نشد یا دسترسی رد شد: {e}")));
        return;
    }

    let started = Instant::now();
    let _ = ready_tx.send(Ok(()));

    let save_on_exit = loop {
        let elapsed = started.elapsed();
        metrics
            .elapsed_ms
            .store(elapsed.as_millis() as u64, Ordering::Relaxed);
        if elapsed >= Duration::from_secs(MAX_RECORD_SECS) {
            metrics.auto_stopped.store(true, Ordering::Relaxed);
            break true;
        }
        match ctrl_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Control::StopAndSave) => break true,
            Ok(Control::Cancel) => break false,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break false,
        }
    };

    // Stop and drop the cpal::Stream on this thread before touching final samples
    drop(stream);

    if !save_on_exit {
        return;
    }

    let samples = match buf.lock() {
        Ok(mut r) => std::mem::take(&mut r.out_samples),
        Err(_) => {
            let _ = result_tx.send(Err("خطا در خواندن بافر صدا".into()));
            return;
        }
    };

    if samples.len() < (TARGET_SAMPLE_RATE as usize / 4) {
        let _ = result_tx.send(Err("پیام صوتی خیلی کوتاه است (حداقل ۰.۲۵ ثانیه)".into()));
        return;
    }

    let dur_secs = ((samples.len() as f32) / (TARGET_SAMPLE_RATE as f32)).ceil() as u32;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("shade_voice_{ts}.wav"));

    match write_wav_pcm16(&path, &samples, TARGET_SAMPLE_RATE) {
        Ok(()) => {
            let _ = result_tx.send(Ok((path, dur_secs.max(1))));
        }
        Err(e) => {
            let _ = result_tx.send(Err(e));
        }
    }
}

/// Optional pure-Rust voice scrambler DSP pass on a 16-bit mono PCM WAV buffer.
/// Shifts pitch via fractional resampling (factor ~1.26x) while preserving valid RIFF/WAVE
/// header, sample rate, and original duration. Falls back safely to input bytes if malformed.
pub fn scramble_wav_bytes(wav: &[u8]) -> Vec<u8> {
    if wav.len() < 44 || &wav[0..4] != b"RIFF" || &wav[8..12] != b"WAVE" {
        return wav.to_vec();
    }
    let channels = u16::from_le_bytes([wav[22], wav[23]]);
    let bits = u16::from_le_bytes([wav[34], wav[35]]);
    let audio_fmt = u16::from_le_bytes([wav[20], wav[21]]);
    if audio_fmt != 1 || channels != 1 || bits != 16 {
        return wav.to_vec();
    }
    let pcm_bytes = &wav[44..];
    let n = pcm_bytes.len() / 2;
    if n < 16 {
        return wav.to_vec();
    }
    let mut src = Vec::with_capacity(n);
    for chunk in pcm_bytes.chunks_exact(2) {
        src.push(i16::from_le_bytes([chunk[0], chunk[1]]) as f32);
    }
    let mut dst = Vec::with_capacity(n);
    let factor = 1.26_f32;
    let grain = 640usize.min(n);
    for i in 0..n {
        let g_start = (i / grain) * grain;
        let g_len = (n - g_start).min(grain);
        let pos_in = ((i - g_start) as f32 * factor) % (g_len.max(1) as f32);
        let idx0 = g_start + (pos_in as usize).min(g_len.saturating_sub(1));
        let idx1 = g_start + ((idx0 - g_start + 1).min(g_len.saturating_sub(1)));
        let frac = pos_in - pos_in.floor();
        let s = src[idx0] * (1.0 - frac) + src[idx1] * frac;
        dst.push(s.clamp(i16::MIN as f32, i16::MAX as f32) as i16);
    }
    let mut out = wav[..44].to_vec();
    let data_bytes = (dst.len() * 2) as u32;
    let riff_size = 36u32.saturating_add(data_bytes);
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    out[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    for s in dst {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}
