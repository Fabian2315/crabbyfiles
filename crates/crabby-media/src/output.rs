//! Audio output: PCM sinks + the decode/playback engine thread.
//!
//! Sink ladder on Linux (first that opens wins, label says which):
//! 1. [`AlsaSink`] — direct `/dev/snd/pcmC*D*p` via kernel ioctls,
//!    no libasound, no C library beyond libc syscalls (OS API, per
//!    ADR 0002). S16_LE interleaved. A device that cannot do the
//!    track's rate is retried at standard rates behind
//!    [`ResamplingSink`] (windowed-sinc, see `resample.rs`) and the
//!    label names the conversion; only if every rate fails does
//!    the engine drop to decode-only.
//! 2. [`PipeSink`] — raw PCM piped to `aplay`/`paplay`/`pw-cat`
//!    when installed (they handle Pulse/PipeWire routing).
//! 3. [`NullSink`] — decode-only: samples are really decoded and
//!    position/seek/waveform are real, paced in realtime, but no
//!    sound is produced and the label says so.
//!
//! The engine thread owns decoder + sink; position reported to the
//! UI is frames accepted by the sink minus device delay, i.e. tied
//! to decoded samples, not a wall clock.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::decoder::{open_decoder, waveform_peaks_with_loudness, AudioFormat, Decoder};
use crate::dsp::{
    crossfade_mix, normalize_gain, sleep_fade_gain, varispeed, DspConfig, Equalizer,
    NORMALIZE_TARGET_DBFS, SLEEP_FADE_SECS,
};
use crate::player::AudioOutput;
use crate::resample::Resampler;
use crate::settings::{NormalizeMode, OutputSink};
use crate::track::Track;

/// A PCM destination. `write_frames` may block (device/pipe
/// backpressure is the pacing) and returns frames accepted.
pub trait PcmSink: Send {
    fn label(&self) -> &str;
    fn is_real(&self) -> bool;
    fn open(&mut self, format: AudioFormat) -> Result<(), String>;
    fn write_frames(&mut self, interleaved: &[f32], channels: usize) -> Result<usize, String>;
    fn pause(&mut self) {}
    fn resume(&mut self) {}
    /// Drop buffered-but-unplayed audio (seek/stop).
    fn flush(&mut self) {}
    /// End of stream: emit any held-back tail (resampler latency)
    /// so the last frames are heard, not clipped.
    fn finish(&mut self) {}
    fn close(&mut self) {}
    /// Immediate teardown (track switch/shutdown); default = close.
    fn terminate(&mut self) {
        self.close()
    }
    /// Frames buffered in the device, not yet heard.
    fn delay_frames(&mut self) -> u64 {
        0
    }
    /// True when the engine must pace writes itself (null sink).
    fn paces_realtime(&self) -> bool {
        false
    }
}

fn f32_to_i16(s: f32) -> i16 {
    (s.clamp(-1.0, 1.0) * 32767.0).round() as i16
}

// ---------- null (decode-only) sink ----------

pub struct NullSink {
    label: String,
}

impl Default for NullSink {
    fn default() -> Self {
        // Name the actual missing piece per OS instead of
        // implying a device search happened everywhere: only
        // Linux has a native sink (ALSA direct) today; other
        // platforms fall through the player-pipe detection.
        let label = if cfg!(target_os = "linux") {
            "Decode only - no audio device/pipe found"
        } else if cfg!(target_os = "windows") {
            "Decode only - WASAPI backend not implemented yet"
        } else if cfg!(target_os = "macos") {
            "Decode only - CoreAudio backend not implemented yet"
        } else {
            "Decode only - no audio backend for this platform yet"
        };
        Self {
            label: label.into(),
        }
    }
}

impl PcmSink for NullSink {
    fn label(&self) -> &str {
        &self.label
    }
    fn is_real(&self) -> bool {
        false
    }
    fn open(&mut self, _format: AudioFormat) -> Result<(), String> {
        Ok(())
    }
    fn write_frames(&mut self, interleaved: &[f32], channels: usize) -> Result<usize, String> {
        Ok(interleaved.len() / channels.max(1))
    }
    fn paces_realtime(&self) -> bool {
        true
    }
}

// ---------- recording sink (tests / capture) ----------

#[derive(Default)]
pub struct VecSink {
    pub samples: Vec<f32>,
    pub format: Option<AudioFormat>,
    /// Cap frames accepted per write (0 = unlimited).
    pub max_per_write: usize,
    pub flushes: usize,
}

impl PcmSink for VecSink {
    fn label(&self) -> &str {
        "Recording sink (test)"
    }
    fn is_real(&self) -> bool {
        false
    }
    fn open(&mut self, format: AudioFormat) -> Result<(), String> {
        self.format = Some(format);
        Ok(())
    }
    fn write_frames(&mut self, interleaved: &[f32], channels: usize) -> Result<usize, String> {
        let frames = interleaved.len() / channels.max(1);
        let take = if self.max_per_write > 0 {
            frames.min(self.max_per_write)
        } else {
            frames
        };
        self.samples
            .extend_from_slice(&interleaved[..take * channels.max(1)]);
        Ok(take)
    }
    fn flush(&mut self) {
        self.flushes += 1;
    }
}

// ---------- resampling wrapper ----------

/// Wraps a sink opened at `target_rate` and converts the track's
/// PCM to that rate (windowed-sinc, `resample.rs`). This is what
/// lets a 22050 Hz track play on 48000 Hz-only ALSA hardware
/// instead of failing open and dropping to decode-only.
///
/// `write_frames` reports *input* frames accepted (the engine
/// counts position in decoder frames); converted output that the
/// inner sink has not taken yet is buffered and drained first on
/// the next write / `finish`. Inner sinks here block on
/// backpressure (ALSA/pipe), so the buffer stays chunk-sized.
pub struct ResamplingSink {
    inner: Box<dyn PcmSink>,
    target_rate: u32,
    label: String,
    resampler: Option<Resampler>,
    channels: usize,
    pending: Vec<f32>,
    scratch: Vec<f32>,
}

impl ResamplingSink {
    pub fn new(inner: Box<dyn PcmSink>, target_rate: u32) -> Self {
        let label = format!("{} (resampled to {} Hz)", inner.label(), target_rate);
        Self {
            inner,
            target_rate,
            label,
            resampler: None,
            channels: 1,
            pending: Vec::new(),
            scratch: Vec::new(),
        }
    }

    fn drain_pending(&mut self) -> Result<(), String> {
        while !self.pending.is_empty() {
            let frames = self.pending.len() / self.channels;
            let taken = self.inner.write_frames(&self.pending, self.channels)?;
            if taken == 0 {
                break; // inner would block; retry next write
            }
            self.pending.drain(..taken.min(frames) * self.channels);
        }
        Ok(())
    }
}

impl PcmSink for ResamplingSink {
    fn label(&self) -> &str {
        &self.label
    }
    fn is_real(&self) -> bool {
        self.inner.is_real()
    }
    fn open(&mut self, format: AudioFormat) -> Result<(), String> {
        self.channels = format.channels.max(1) as usize;
        self.inner.open(AudioFormat {
            sample_rate: self.target_rate,
            channels: format.channels,
        })?;
        self.label = format!(
            "{} (resampled {} -> {} Hz)",
            self.inner.label(),
            format.sample_rate,
            self.target_rate
        );
        self.resampler = Some(Resampler::new(
            format.sample_rate,
            self.target_rate,
            self.channels,
        ));
        self.pending.clear();
        Ok(())
    }
    fn write_frames(&mut self, interleaved: &[f32], channels: usize) -> Result<usize, String> {
        if self.resampler.is_none() {
            return Err("resampling sink not open".into());
        }
        // A caller channel count that disagrees with the
        // opened format sliced `frames * self.channels`
        // samples out of a shorter buffer (panic) or silently
        // truncated a longer one. Refuse loudly.
        if channels != self.channels {
            return Err(format!(
                "resampling sink opened for {} channels, write claims {channels}",
                self.channels
            ));
        }
        let frames = interleaved.len() / channels;
        self.drain_pending()?;
        // Bound the undrained backlog: an inner sink that
        // keeps taking nothing must not grow `pending`
        // without limit while writes report success.
        const MAX_PENDING_SAMPLES: usize = 1 << 20;
        if self.pending.len() > MAX_PENDING_SAMPLES {
            return Err("resampling sink backlog full: inner sink not draining".into());
        }
        let resampler = self.resampler.as_mut().expect("checked above");
        self.scratch.clear();
        resampler.process(&interleaved[..frames * self.channels], &mut self.scratch);
        self.pending.extend_from_slice(&self.scratch);
        self.drain_pending()?;
        if self.pending.len() > MAX_PENDING_SAMPLES {
            return Err("resampling sink backlog full: inner sink not draining".into());
        }
        Ok(frames)
    }
    fn pause(&mut self) {
        self.inner.pause();
    }
    fn resume(&mut self) {
        self.inner.resume();
    }
    fn flush(&mut self) {
        if let Some(r) = &mut self.resampler {
            r.reset();
        }
        self.pending.clear();
        self.inner.flush();
    }
    fn finish(&mut self) {
        if let Some(r) = &mut self.resampler {
            self.scratch.clear();
            r.finish(&mut self.scratch);
            self.pending.extend_from_slice(&self.scratch);
        }
        let _ = self.drain_pending();
    }
    fn close(&mut self) {
        self.inner.close();
    }
    fn terminate(&mut self) {
        self.inner.terminate();
    }
    fn delay_frames(&mut self) -> u64 {
        // Report in decoder (input-rate) frames: inner delay
        // converted back, plus resampler hold-back and any
        // undrained pending output.
        let Some(r) = &self.resampler else { return 0 };
        let (in_rate, out_rate) = (r.in_rate() as u64, r.out_rate() as u64);
        let inner = self.inner.delay_frames() * in_rate / out_rate.max(1);
        let held = r
            .total_in()
            .saturating_sub(r.total_out() * in_rate / out_rate.max(1));
        let pending = (self.pending.len() / self.channels) as u64 * in_rate / out_rate.max(1);
        inner + held + pending
    }
    fn paces_realtime(&self) -> bool {
        self.inner.paces_realtime()
    }
}

// ---------- external player pipe ----------

fn find_in_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Raw S16_LE PCM piped to an external player. Real audible output
/// wherever aplay/paplay/pw-cat exists; the label names the program.
pub struct PipeSink {
    program: String,
    args: Vec<String>,
    label: String,
    child: Option<std::process::Child>,
    format: Option<AudioFormat>,
    byte_buf: Vec<u8>,
}

impl PipeSink {
    /// First available of aplay / paplay / pw-cat.
    pub fn detect() -> Option<Self> {
        for program in ["aplay", "paplay", "pw-cat"] {
            if find_in_path(program).is_some() {
                return Some(Self::new(program));
            }
        }
        None
    }

    pub fn new(program: &str) -> Self {
        Self {
            program: program.to_string(),
            args: Vec::new(),
            label: format!("PCM pipe to {program}"),
            child: None,
            format: None,
            byte_buf: Vec::new(),
        }
    }

    /// Arbitrary command (tests pipe to `cat`); args are fixed,
    /// format is not appended.
    pub fn with_command(program: &str, args: Vec<String>) -> Self {
        Self {
            program: program.to_string(),
            args,
            label: format!("PCM pipe to {program}"),
            child: None,
            format: None,
            byte_buf: Vec::new(),
        }
    }

    fn spawn(&mut self, format: AudioFormat) -> Result<(), String> {
        let mut args = self.args.clone();
        if args.is_empty() {
            args = match self.program.as_str() {
                "aplay" => vec![
                    "-q".into(),
                    "-t".into(),
                    "raw".into(),
                    "-f".into(),
                    "S16_LE".into(),
                    "-r".into(),
                    format.sample_rate.to_string(),
                    "-c".into(),
                    format.channels.to_string(),
                    "-".into(),
                ],
                "paplay" => vec![
                    "--raw".into(),
                    "--format=s16le".into(),
                    format!("--rate={}", format.sample_rate),
                    format!("--channels={}", format.channels),
                ],
                "pw-cat" => vec![
                    "--playback".into(),
                    "--format=s16".into(),
                    format!("--rate={}", format.sample_rate),
                    format!("--channels={}", format.channels),
                    "-".into(),
                ],
                _ => Vec::new(),
            };
        }
        let child = std::process::Command::new(&self.program)
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", self.program))?;
        self.child = Some(child);
        self.format = Some(format);
        Ok(())
    }

    fn kill_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl PcmSink for PipeSink {
    fn label(&self) -> &str {
        &self.label
    }
    fn is_real(&self) -> bool {
        true
    }
    fn open(&mut self, format: AudioFormat) -> Result<(), String> {
        self.kill_child();
        self.spawn(format)
    }
    fn write_frames(&mut self, interleaved: &[f32], channels: usize) -> Result<usize, String> {
        use std::io::Write;
        let frames = interleaved.len() / channels.max(1);
        self.byte_buf.clear();
        self.byte_buf.reserve(interleaved.len() * 2);
        for &s in interleaved {
            self.byte_buf
                .extend_from_slice(&f32_to_i16(s).to_le_bytes());
        }
        let stdin = self
            .child
            .as_mut()
            .and_then(|c| c.stdin.as_mut())
            .ok_or_else(|| format!("{} pipe is closed", self.program))?;
        stdin
            .write_all(&self.byte_buf)
            .map_err(|e| format!("{} pipe write failed: {e}", self.program))?;
        Ok(frames)
    }
    fn flush(&mut self) {
        // A pipe buffer cannot be un-played; restart the player so
        // seek/stop take effect immediately.
        if let Some(format) = self.format {
            self.kill_child();
            let _ = self.spawn(format);
        }
    }
    fn close(&mut self) {
        // Graceful: close stdin so the player drains and exits.
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            let _ = child.wait();
        }
    }
    fn terminate(&mut self) {
        self.kill_child();
    }
}

impl Drop for PipeSink {
    fn drop(&mut self) {
        self.kill_child();
    }
}

// ---------- ALSA direct (Linux, kernel ioctls, no libasound) ----------

#[cfg(target_os = "linux")]
pub mod alsa {
    use super::{f32_to_i16, AudioFormat, PcmSink};
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;
    use std::path::PathBuf;
    use std::time::Duration;

    // Layouts from the kernel UAPI header <sound/asound.h>.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SndInterval {
        min: u32,
        max: u32,
        flags: u32, // openmin/openmax/integer/empty bitfields
    }
    #[repr(C)]
    struct HwParams {
        flags: u32,
        masks: [[u32; 8]; 3],
        mres: [[u32; 8]; 5],
        intervals: [SndInterval; 12],
        ires: [SndInterval; 9],
        rmask: u32,
        cmask: u32,
        info: u32,
        msbits: u32,
        rate_num: u32,
        rate_den: u32,
        fifo_size: u64,
        reserved: [u8; 64],
    }
    #[repr(C)]
    struct SwParams {
        tstamp_mode: i32,
        period_step: u32,
        sleep_min: u32,
        _pad: u32,
        avail_min: u64,
        xfer_align: u64,
        start_threshold: u64,
        stop_threshold: u64,
        silence_threshold: u64,
        silence_size: u64,
        boundary: u64,
        proto: u32,
        tstamp_type: u32,
        reserved: [u8; 56],
    }
    #[repr(C)]
    struct Xferi {
        result: i64,
        buf: *const u8,
        frames: u64,
    }

    const IOC_HW_PARAMS: u64 = 0xC260_4111; // _IOWR('A',0x11,608)
    const IOC_SW_PARAMS: u64 = 0xC088_4113; // _IOWR('A',0x13,136)
    const IOC_DELAY: u64 = 0x8008_4121; //    _IOR('A',0x21,8)
    const IOC_PREPARE: u64 = 0x4140; //       _IO('A',0x40)
    const IOC_DROP: u64 = 0x4143; //          _IO('A',0x43)
    const IOC_PAUSE: u64 = 0x4004_4145; //    _IOW('A',0x45,int)
    const IOC_WRITEI: u64 = 0x4018_4150; //   _IOW('A',0x50,24)

    // HW param ids (masks 0..2, intervals 8..19).
    const PARAM_ACCESS: u32 = 0;
    const PARAM_FORMAT: u32 = 1;
    const PARAM_SUBFORMAT: u32 = 2;
    const PARAM_CHANNELS: u32 = 10;
    const PARAM_RATE: u32 = 11;
    const PARAM_PERIOD_SIZE: u32 = 13;
    const PARAM_PERIODS: u32 = 15;
    const PARAM_BUFFER_SIZE: u32 = 17;

    const ACCESS_RW_INTERLEAVED: u32 = 3;
    const FORMAT_S16_LE: u32 = 2;
    const SUBFORMAT_STD: u32 = 0;

    extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }

    fn ioctl_ptr<T>(fd: i32, request: u64, arg: *mut T) -> Result<(), String> {
        let rc = unsafe { ioctl(fd, request, arg) };
        if rc < 0 {
            Err(format!(
                "ALSA ioctl {request:#x} failed: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }
    fn ioctl_int(fd: i32, request: u64, arg: i32) -> Result<(), String> {
        let rc = unsafe { ioctl(fd, request, arg) };
        if rc < 0 {
            Err(format!(
                "ALSA ioctl {request:#x} failed: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }
    fn ioctl_none(fd: i32, request: u64) -> Result<(), String> {
        let rc = unsafe { ioctl(fd, request) };
        if rc < 0 {
            Err(format!(
                "ALSA ioctl {request:#x} failed: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }

    /// Playback PCM devices, lowest card/device first.
    pub fn playback_devices() -> Vec<PathBuf> {
        let mut devices = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/dev/snd") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("pcmC") && name.ends_with('p') {
                    devices.push(entry.path());
                }
            }
        }
        devices.sort();
        devices
    }

    pub struct AlsaSink {
        device: PathBuf,
        label: String,
        file: Option<std::fs::File>,
        format: Option<AudioFormat>,
        period_frames: u64,
        buffer_frames: u64,
        byte_buf: Vec<u8>,
        paused: bool,
    }

    impl AlsaSink {
        pub fn first_device() -> Option<Self> {
            playback_devices().into_iter().next().map(|device| Self {
                label: format!("ALSA direct {}", device.display()),
                device,
                file: None,
                format: None,
                period_frames: 1024,
                buffer_frames: 4096,
                byte_buf: Vec::new(),
                paused: false,
            })
        }

        fn fd(&self) -> Result<i32, String> {
            self.file
                .as_ref()
                .map(|f| f.as_raw_fd())
                .ok_or_else(|| "ALSA device not open".to_string())
        }

        fn set_mask(params: &mut HwParams, param: u32, value: u32) {
            let mask = &mut params.masks[param as usize];
            *mask = [0; 8];
            mask[(value / 32) as usize] = 1 << (value % 32);
            params.rmask |= 1 << param;
        }
        fn set_interval(params: &mut HwParams, param: u32, value: u32) {
            let interval = &mut params.intervals[(param - 8) as usize];
            interval.min = value;
            interval.max = value;
            interval.flags = 0b0100; // integer
            params.rmask |= 1 << param;
        }
    }

    impl PcmSink for AlsaSink {
        fn label(&self) -> &str {
            &self.label
        }
        fn is_real(&self) -> bool {
            true
        }
        fn open(&mut self, format: AudioFormat) -> Result<(), String> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.device)
                .map_err(|e| format!("cannot open {}: {e}", self.device.display()))?;
            let fd = file.as_raw_fd();

            let mut params = HwParams {
                flags: 0,
                masks: [[u32::MAX; 8]; 3],
                mres: [[0; 8]; 5],
                intervals: [SndInterval {
                    min: 0,
                    max: u32::MAX,
                    flags: 0,
                }; 12],
                ires: [SndInterval {
                    min: 0,
                    max: 0,
                    flags: 0b1000,
                }; 9],
                rmask: 0,
                cmask: 0,
                info: 0,
                msbits: 0,
                rate_num: 0,
                rate_den: 0,
                fifo_size: 0,
                reserved: [0; 64],
            };
            Self::set_mask(&mut params, PARAM_ACCESS, ACCESS_RW_INTERLEAVED);
            Self::set_mask(&mut params, PARAM_FORMAT, FORMAT_S16_LE);
            Self::set_mask(&mut params, PARAM_SUBFORMAT, SUBFORMAT_STD);
            Self::set_interval(&mut params, PARAM_CHANNELS, format.channels as u32);
            Self::set_interval(&mut params, PARAM_RATE, format.sample_rate);
            Self::set_interval(&mut params, PARAM_PERIOD_SIZE, self.period_frames as u32);
            Self::set_interval(&mut params, PARAM_PERIODS, 4);
            Self::set_interval(&mut params, PARAM_BUFFER_SIZE, self.buffer_frames as u32);
            ioctl_ptr(fd, IOC_HW_PARAMS, &mut params).map_err(|e| {
                format!(
                    "{e} (device may not support {} Hz / {} ch S16)",
                    format.sample_rate, format.channels
                )
            })?;
            // Kernel may have adjusted period/buffer; take its word.
            self.period_frames = params.intervals[(PARAM_PERIOD_SIZE - 8) as usize].min as u64;
            self.buffer_frames = params.intervals[(PARAM_BUFFER_SIZE - 8) as usize].min as u64;

            let mut sw = SwParams {
                tstamp_mode: 0,
                period_step: 1,
                sleep_min: 0,
                _pad: 0,
                avail_min: self.period_frames,
                xfer_align: 1,
                start_threshold: self.buffer_frames,
                stop_threshold: self.buffer_frames,
                silence_threshold: 0,
                silence_size: 0,
                boundary: self.buffer_frames.saturating_mul(1024),
                proto: 0,
                tstamp_type: 0,
                reserved: [0; 56],
            };
            ioctl_ptr(fd, IOC_SW_PARAMS, &mut sw)?;
            ioctl_none(fd, IOC_PREPARE)?;
            self.file = Some(file);
            self.format = Some(format);
            self.paused = false;
            Ok(())
        }
        fn write_frames(&mut self, interleaved: &[f32], channels: usize) -> Result<usize, String> {
            let fd = self.fd()?;
            let channels = channels.max(1);
            let frames = interleaved.len() / channels;
            self.byte_buf.clear();
            self.byte_buf.reserve(interleaved.len() * 2);
            for &s in interleaved {
                self.byte_buf
                    .extend_from_slice(&f32_to_i16(s).to_le_bytes());
            }
            let frame_bytes = channels * 2;
            let mut written = 0usize;
            while written < frames {
                let mut xfer = Xferi {
                    result: 0,
                    buf: unsafe { self.byte_buf.as_ptr().add(written * frame_bytes) },
                    frames: (frames - written) as u64,
                };
                let rc = unsafe { ioctl(fd, IOC_WRITEI, &mut xfer as *mut Xferi) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc_eagain()) {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    if err.raw_os_error() == Some(libc_epipe()) {
                        // XRUN: re-prepare and retry the remainder.
                        ioctl_none(fd, IOC_PREPARE)?;
                        continue;
                    }
                    return Err(format!("ALSA write failed: {err}"));
                }
                if xfer.result <= 0 {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                written += xfer.result as usize;
            }
            Ok(frames)
        }
        fn pause(&mut self) {
            if let Ok(fd) = self.fd() {
                // Not all hardware supports PAUSE; engine stops
                // feeding either way, buffer drains at most ~buffer.
                if ioctl_int(fd, IOC_PAUSE, 1).is_ok() {
                    self.paused = true;
                }
            }
        }
        fn resume(&mut self) {
            if self.paused {
                if let Ok(fd) = self.fd() {
                    let _ = ioctl_int(fd, IOC_PAUSE, 0);
                }
                self.paused = false;
            }
        }
        fn flush(&mut self) {
            if let Ok(fd) = self.fd() {
                let _ = ioctl_none(fd, IOC_DROP);
                let _ = ioctl_none(fd, IOC_PREPARE);
            }
            self.paused = false;
        }
        fn close(&mut self) {
            if let Ok(fd) = self.fd() {
                let _ = ioctl_none(fd, IOC_DROP);
            }
            self.file = None;
        }
        fn delay_frames(&mut self) -> u64 {
            if let Ok(fd) = self.fd() {
                let mut delay: i64 = 0;
                if ioctl_ptr(fd, IOC_DELAY, &mut delay).is_ok() && delay > 0 {
                    return delay as u64;
                }
            }
            0
        }
    }

    fn libc_eagain() -> i32 {
        11
    }
    fn libc_epipe() -> i32 {
        32
    }

    #[cfg(test)]
    mod layout_tests {
        use super::*;
        #[test]
        fn kernel_struct_layouts() {
            // Sizes from <sound/asound.h> on 64-bit (verified
            // against the header; ioctl numbers encode them).
            assert_eq!(std::mem::size_of::<HwParams>(), 608);
            assert_eq!(std::mem::size_of::<SwParams>(), 136);
            assert_eq!(std::mem::size_of::<Xferi>(), 24);
            assert_eq!(std::mem::size_of::<SndInterval>(), 12);
        }
        #[test]
        fn device_enumeration_never_panics() {
            // VM has no /dev/snd; on real hardware this lists PCMs.
            let _ = playback_devices();
            if playback_devices().is_empty() {
                assert!(AlsaSink::first_device().is_none());
            }
        }
    }
}

// ---------- engine ----------

enum Command {
    Load(PathBuf),
    Play,
    Pause,
    Stop,
    Seek(f64),
    SetVolume(f32),
    SetDsp(DspConfig),
    PreloadNext(Option<PathBuf>),
    Shutdown,
}

/// Pre-opened next track for gapless/crossfade.
struct Preloaded {
    path: PathBuf,
    decoder: Box<dyn Decoder>,
}

/// In-progress crossfade into the preloaded track.
struct Crossfade {
    path: PathBuf,
    decoder: Box<dyn Decoder>,
    total_frames: u64,
    done_frames: u64,
}

#[derive(Default)]
struct Shared {
    position_frames: AtomicU64,
    sample_rate: AtomicU32,
    total_frames: AtomicU64, // 0 = unknown
    is_real: AtomicBool,
    finished: AtomicBool,
    label: Mutex<String>,
    error: Mutex<Option<String>>,
    waveform: Mutex<Option<Vec<(f32, f32)>>>,
    codec: Mutex<String>,
    load_generation: AtomicU64,
    /// Engine auto-advanced into the preloaded track.
    advanced: AtomicBool,
    /// Whole-track peak/RMS (f32 bits; 0 = not measured yet)
    /// from the waveform analysis pass, for normalization.
    loud_peak_bits: AtomicU32,
    loud_rms_bits: AtomicU32,
}

type SinkFactory = Box<dyn FnMut(AudioFormat) -> Box<dyn PcmSink> + Send>;

/// Try ALSA direct, then a player pipe, then decode-only.
/// Sink for the user's output preference. A requested sink
/// that is unavailable falls to decode-only with a label
/// naming the request, never silently to another device.
fn sink_for(pref: OutputSink) -> Box<dyn PcmSink> {
    match pref {
        OutputSink::DecodeOnly => Box::new(NullSink {
            label: "Decode only - selected in settings".into(),
        }),
        OutputSink::Alsa => {
            #[cfg(target_os = "linux")]
            {
                if let Some(alsa) = alsa::AlsaSink::first_device() {
                    return Box::new(alsa);
                }
            }
            Box::new(NullSink {
                label: "Decode only - ALSA requested but no device found".into(),
            })
        }
        OutputSink::Pipe => match PipeSink::detect() {
            Some(pipe) => Box::new(pipe),
            None => Box::new(NullSink {
                label: "Decode only - player pipe requested but none found".into(),
            }),
        },
        OutputSink::Auto => {
            #[cfg(target_os = "linux")]
            {
                if let Some(alsa) = alsa::AlsaSink::first_device() {
                    return Box::new(alsa);
                }
            }
            if let Some(pipe) = PipeSink::detect() {
                return Box::new(pipe);
            }
            Box::new(NullSink::default())
        }
    }
}

fn sink_pref_code(pref: OutputSink) -> u32 {
    match pref {
        OutputSink::Auto => 0,
        OutputSink::Alsa => 1,
        OutputSink::Pipe => 2,
        OutputSink::DecodeOnly => 3,
    }
}

fn sink_pref_from_code(code: u32) -> OutputSink {
    match code {
        1 => OutputSink::Alsa,
        2 => OutputSink::Pipe,
        3 => OutputSink::DecodeOnly,
        _ => OutputSink::Auto,
    }
}

pub struct Engine {
    tx: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<()>>,
    sink_pref: Arc<AtomicU32>,
}

impl Engine {
    pub fn new() -> Self {
        let sink_pref = Arc::new(AtomicU32::new(0));
        let factory_pref = sink_pref.clone();
        let mut engine = Self::with_factory(Box::new(move |_| {
            sink_for(sink_pref_from_code(factory_pref.load(Ordering::Relaxed)))
        }));
        engine.sink_pref = sink_pref;
        engine
    }

    pub fn with_factory(factory: SinkFactory) -> Self {
        let (tx, rx) = mpsc::channel::<Command>();
        let shared = Arc::new(Shared {
            label: Mutex::new("Audio engine idle".into()),
            ..Shared::default()
        });
        let thread_shared = shared.clone();
        let thread = std::thread::Builder::new()
            .name("crabby-media-engine".into())
            .spawn(move || engine_loop(rx, thread_shared, factory))
            .expect("spawn media engine thread");
        Self {
            tx,
            shared,
            thread: Some(thread),
            sink_pref: Arc::new(AtomicU32::new(0)),
        }
    }

    fn send(&self, cmd: Command) {
        let _ = self.tx.send(cmd);
    }
    pub fn load_and_play(&self, path: PathBuf) {
        self.shared.finished.store(false, Ordering::Relaxed);
        *self.shared.error.lock().unwrap() = None;
        self.send(Command::Load(path));
        self.send(Command::Play);
    }
    pub fn play(&self) {
        self.send(Command::Play);
    }
    pub fn pause(&self) {
        self.send(Command::Pause);
    }
    pub fn stop(&self) {
        self.send(Command::Stop);
    }
    pub fn seek(&self, secs: f64) {
        self.shared.finished.store(false, Ordering::Relaxed);
        self.send(Command::Seek(secs));
    }
    pub fn set_volume(&self, volume: f32) {
        self.send(Command::SetVolume(volume));
    }
    pub fn set_dsp(&self, config: &DspConfig) {
        self.send(Command::SetDsp(*config));
    }
    /// Output sink preference; applies from the next track
    /// load (the open sink is not torn down mid-track).
    pub fn set_sink(&self, pref: OutputSink) {
        self.sink_pref
            .store(sink_pref_code(pref), Ordering::Relaxed);
    }
    pub fn preload_next(&self, path: Option<PathBuf>) {
        self.send(Command::PreloadNext(path));
    }
    pub fn take_advanced(&self) -> bool {
        self.shared.advanced.swap(false, Ordering::Relaxed)
    }
    pub fn position_secs(&self) -> Option<f64> {
        let rate = self.shared.sample_rate.load(Ordering::Relaxed);
        if rate == 0 {
            None
        } else {
            Some(self.shared.position_frames.load(Ordering::Relaxed) as f64 / rate as f64)
        }
    }
    pub fn duration_secs(&self) -> Option<f64> {
        let rate = self.shared.sample_rate.load(Ordering::Relaxed);
        let total = self.shared.total_frames.load(Ordering::Relaxed);
        if rate == 0 || total == 0 {
            None
        } else {
            Some(total as f64 / rate as f64)
        }
    }
    pub fn finished(&self) -> bool {
        self.shared.finished.load(Ordering::Relaxed)
    }
    pub fn is_real(&self) -> bool {
        self.shared.is_real.load(Ordering::Relaxed)
    }
    pub fn label(&self) -> String {
        self.shared.label.lock().unwrap().clone()
    }
    pub fn error(&self) -> Option<String> {
        self.shared.error.lock().unwrap().clone()
    }
    pub fn waveform(&self) -> Option<Vec<(f32, f32)>> {
        self.shared.waveform.lock().unwrap().clone()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.send(Command::Shutdown);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn set_error(shared: &Shared, message: String) {
    *shared.label.lock().unwrap() = message.clone();
    *shared.error.lock().unwrap() = Some(message);
    shared.is_real.store(false, Ordering::Relaxed);
    shared.finished.store(true, Ordering::Relaxed);
}

/// Open a sink at the track's native rate; on failure retry
/// standard device rates behind [`ResamplingSink`]. Each attempt
/// asks the factory for a fresh sink (a failed ALSA open may have
/// claimed the device). Returns the last error if all fail.
fn open_sink_ladder(
    factory: &mut SinkFactory,
    format: AudioFormat,
) -> Result<Box<dyn PcmSink>, String> {
    let mut native = factory(format);
    match native.open(format) {
        Ok(()) => return Ok(native),
        Err(e) => {
            // A decode-only sink opening "successfully" is the
            // factory's own fallback; a failure here with a
            // non-real sink means resampling cannot help either.
            if !native.is_real() {
                return Err(e);
            }
            let mut last = e;
            for target in [48000u32, 44100, 96000, 32000, 16000] {
                if target == format.sample_rate {
                    continue;
                }
                let mut wrapped = ResamplingSink::new(factory(format), target);
                match wrapped.open(format) {
                    Ok(()) => return Ok(Box::new(wrapped)),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }
}

/// Waveform + loudness analysis on its own thread; the
/// generation guard drops stale results on track switch.
/// Loudness feeds normalization gain in the engine loop.
fn spawn_analysis(shared: &Arc<Shared>, path: PathBuf) {
    shared.loud_peak_bits.store(0, Ordering::Relaxed);
    shared.loud_rms_bits.store(0, Ordering::Relaxed);
    let generation = shared.load_generation.fetch_add(1, Ordering::Relaxed) + 1;
    let wave_shared = shared.clone();
    std::thread::Builder::new()
        .name("crabby-media-waveform".into())
        .spawn(move || {
            if let Ok((peaks, _, _, peak, rms)) = waveform_peaks_with_loudness(&path, 240) {
                if wave_shared.load_generation.load(Ordering::Relaxed) == generation {
                    *wave_shared.waveform.lock().unwrap() = Some(peaks);
                    wave_shared
                        .loud_peak_bits
                        .store(peak.to_bits(), Ordering::Relaxed);
                    wave_shared
                        .loud_rms_bits
                        .store(rms.to_bits(), Ordering::Relaxed);
                }
            }
        })
        .ok();
}

fn engine_loop(rx: mpsc::Receiver<Command>, shared: Arc<Shared>, mut factory: SinkFactory) {
    let mut decoder: Option<Box<dyn Decoder>> = None;
    let mut sink: Option<Box<dyn PcmSink>> = None;
    let mut playing = false;
    let mut volume: f32 = 0.8;
    let mut base_frames: u64 = 0; // decoder frame at last seek/load
    let mut written_frames: u64 = 0; // source frames played since base
    let mut chunk: Vec<f32> = Vec::new();
    let mut dsp = DspConfig::default();
    let mut eq: Option<Equalizer> = None;
    let mut eq_key: Option<(u32, u16, [u32; 5], bool)> = None;
    let mut next_track: Option<Preloaded> = None;
    let mut crossfade: Option<Crossfade> = None;

    let publish_position =
        |shared: &Shared, sink: &mut Option<Box<dyn PcmSink>>, base: u64, written: u64| {
            let delay = sink.as_mut().map(|s| s.delay_frames()).unwrap_or(0);
            shared
                .position_frames
                .store(base + written.saturating_sub(delay), Ordering::Relaxed);
        };

    loop {
        // Block for a command when idle/paused; poll while playing.
        let cmd = if playing && decoder.is_some() {
            match rx.try_recv() {
                Ok(c) => Some(c),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        } else {
            match rx.recv() {
                Ok(c) => Some(c),
                Err(_) => return,
            }
        };

        if let Some(cmd) = cmd {
            match cmd {
                Command::Shutdown => {
                    if let Some(s) = &mut sink {
                        s.terminate();
                    }
                    return;
                }
                Command::Load(path) => {
                    playing = false;
                    if let Some(s) = &mut sink {
                        s.terminate();
                    }
                    sink = None;
                    decoder = None;
                    next_track = None;
                    crossfade = None;
                    shared.advanced.store(false, Ordering::Relaxed);
                    shared.finished.store(false, Ordering::Relaxed);
                    *shared.error.lock().unwrap() = None;
                    *shared.waveform.lock().unwrap() = None;
                    shared.position_frames.store(0, Ordering::Relaxed);
                    match open_decoder(&path) {
                        Ok(dec) => {
                            let format = dec.format();
                            shared
                                .sample_rate
                                .store(format.sample_rate, Ordering::Relaxed);
                            shared
                                .total_frames
                                .store(dec.total_frames().unwrap_or(0), Ordering::Relaxed);
                            *shared.codec.lock().unwrap() = dec.codec_name().to_string();
                            // Waveform + loudness from real
                            // decoded samples, on its own thread
                            // so playback starts immediately.
                            spawn_analysis(&shared, path.clone());
                            // Sink ladder: native rate first; if
                            // the device rejects it (e.g. ALSA
                            // hardware without 22050 Hz), retry
                            // standard rates behind the resampler
                            // before giving up to decode-only.
                            let opened = open_sink_ladder(&mut factory, format);
                            match opened {
                                Ok(new_sink) => {
                                    *shared.label.lock().unwrap() =
                                        format!("{} via {}", dec.codec_name(), new_sink.label());
                                    shared.is_real.store(new_sink.is_real(), Ordering::Relaxed);
                                    sink = Some(new_sink);
                                    decoder = Some(dec);
                                    base_frames = 0;
                                    written_frames = 0;
                                }
                                Err(e) => {
                                    // Sink failed (e.g. ALSA rate):
                                    // fall back to decode-only rather
                                    // than silence-with-no-explanation.
                                    let mut null = NullSink {
                                        label: format!("Decode only - {e}"),
                                    };
                                    let _ = null.open(format);
                                    *shared.label.lock().unwrap() =
                                        format!("{} via {}", dec.codec_name(), null.label());
                                    shared.is_real.store(false, Ordering::Relaxed);
                                    sink = Some(Box::new(null));
                                    decoder = Some(dec);
                                    base_frames = 0;
                                    written_frames = 0;
                                }
                            }
                        }
                        Err(e) => {
                            shared.sample_rate.store(0, Ordering::Relaxed);
                            set_error(&shared, format!("Cannot play: {e}"));
                        }
                    }
                }
                Command::Play => {
                    if decoder.is_some() {
                        if shared.finished.load(Ordering::Relaxed) {
                            // Replay from the start.
                            if let Some(dec) = &mut decoder {
                                let _ = dec.seek_frame(0);
                            }
                            if let Some(s) = &mut sink {
                                s.flush();
                            }
                            base_frames = 0;
                            written_frames = 0;
                            shared.finished.store(false, Ordering::Relaxed);
                        }
                        playing = true;
                        if let Some(s) = &mut sink {
                            s.resume();
                        }
                    }
                }
                Command::Pause => {
                    playing = false;
                    if let Some(s) = &mut sink {
                        s.pause();
                    }
                    publish_position(&shared, &mut sink, base_frames, written_frames);
                }
                Command::Stop => {
                    playing = false;
                    next_track = None;
                    crossfade = None;
                    if let Some(s) = &mut sink {
                        s.flush();
                    }
                    if let Some(dec) = &mut decoder {
                        let _ = dec.seek_frame(0);
                    }
                    base_frames = 0;
                    written_frames = 0;
                    shared.position_frames.store(0, Ordering::Relaxed);
                    shared.finished.store(false, Ordering::Relaxed);
                }
                Command::Seek(secs) => {
                    crossfade = None;
                    if let Some(dec) = &mut decoder {
                        let format = dec.format();
                        let target = format.secs_to_frames(secs);
                        match dec.seek_frame(target) {
                            Ok(()) => {
                                if let Some(s) = &mut sink {
                                    s.flush();
                                }
                                base_frames = dec.position_frames();
                                written_frames = 0;
                                shared.finished.store(false, Ordering::Relaxed);
                                publish_position(&shared, &mut sink, base_frames, written_frames);
                            }
                            Err(e) => set_error(&shared, format!("Seek failed: {e}")),
                        }
                    }
                }
                Command::SetVolume(v) => {
                    volume = v.clamp(0.0, 1.0);
                }
                Command::SetDsp(config) => {
                    dsp = config;
                }
                Command::PreloadNext(path) => {
                    next_track = path.and_then(|path| {
                        open_decoder(&path)
                            .ok()
                            .map(|decoder| Preloaded { path, decoder })
                    });
                }
            }
            continue;
        }

        // Playing: decode one chunk and push it to the sink.
        let (Some(dec), Some(snk)) = (&mut decoder, &mut sink) else {
            playing = false;
            continue;
        };
        let format = dec.format();
        let channels = format.channels.max(1) as usize;
        chunk.clear();
        let started = Instant::now();
        // Cap the chunk at crossfade boundaries so the fade
        // starts/ends on exact frames instead of swallowing
        // a whole short track in one chunk.
        let mut read_amount = 2048usize;
        if dsp.crossfade_secs > 0.0 && (next_track.is_some() || crossfade.is_some()) {
            let total = shared.total_frames.load(Ordering::Relaxed);
            let fade_frames = (dsp.crossfade_secs * format.sample_rate as f32) as u64;
            if total > 0 && fade_frames > 0 {
                let pos = base_frames + written_frames;
                let boundary = if crossfade.is_some() {
                    total
                } else {
                    total.saturating_sub(fade_frames)
                };
                if pos < boundary {
                    read_amount = read_amount.min((boundary - pos) as usize);
                }
            }
        }
        match dec.read_frames(&mut chunk, read_amount.max(1)) {
            Ok(0) => {
                // End of track: gapless/crossfade switch into
                // the preloaded track when armed, else finish.
                let incoming = if let Some(fade) = crossfade.take() {
                    Some((fade.path, fade.decoder, fade.done_frames))
                } else if dsp.gapless || dsp.crossfade_secs > 0.0 {
                    next_track.take().map(|next| (next.path, next.decoder, 0))
                } else {
                    None
                };
                match incoming {
                    Some((path, new_dec, already)) => {
                        let new_format = new_dec.format();
                        if new_format != format {
                            // Format change: reopen the sink
                            // ladder for the new track.
                            snk.terminate();
                            match open_sink_ladder(&mut factory, new_format) {
                                Ok(new_sink) => {
                                    *snk = new_sink;
                                }
                                Err(e) => {
                                    let mut null = NullSink {
                                        label: format!("Decode only - {e}"),
                                    };
                                    let _ = null.open(new_format);
                                    *snk = Box::new(null);
                                }
                            }
                            shared.is_real.store(snk.is_real(), Ordering::Relaxed);
                        }
                        *shared.label.lock().unwrap() =
                            format!("{} via {}", new_dec.codec_name(), snk.label());
                        shared
                            .sample_rate
                            .store(new_format.sample_rate, Ordering::Relaxed);
                        shared
                            .total_frames
                            .store(new_dec.total_frames().unwrap_or(0), Ordering::Relaxed);
                        *shared.codec.lock().unwrap() = new_dec.codec_name().to_string();
                        *shared.waveform.lock().unwrap() = None;
                        spawn_analysis(&shared, path);
                        *dec = new_dec;
                        base_frames = already;
                        written_frames = 0;
                        shared.position_frames.store(already, Ordering::Relaxed);
                        shared.finished.store(false, Ordering::Relaxed);
                        shared.advanced.store(true, Ordering::Relaxed);
                        // playing stays true: no gap inserted.
                    }
                    None => {
                        playing = false;
                        snk.finish(); // resampler tail, not clipped
                        shared.finished.store(true, Ordering::Relaxed);
                        let delay = snk.delay_frames();
                        shared.position_frames.store(
                            base_frames + written_frames.saturating_sub(delay),
                            Ordering::Relaxed,
                        );
                    }
                }
            }
            Ok(frames) => {
                // Crossfade: start mixing the preloaded track
                // over the tail when formats match exactly.
                if crossfade.is_none() && dsp.crossfade_secs > 0.0 && next_track.is_some() {
                    let total = shared.total_frames.load(Ordering::Relaxed);
                    let fade_frames = (dsp.crossfade_secs * format.sample_rate as f32) as u64;
                    // Chunk start position: the read cap
                    // lands chunks exactly on the fade
                    // boundary, so mixing begins with the
                    // chunk that starts there.
                    let pos = base_frames + written_frames;
                    if total > 0
                        && fade_frames > 0
                        && pos + fade_frames >= total
                        && next_track.as_ref().map(|n| n.decoder.format()) == Some(format)
                    {
                        let next = next_track.take().unwrap();
                        crossfade = Some(Crossfade {
                            path: next.path,
                            decoder: next.decoder,
                            total_frames: fade_frames,
                            done_frames: 0,
                        });
                    }
                }
                if let Some(fade) = &mut crossfade {
                    let mut incoming: Vec<f32> = Vec::new();
                    let got = fade.decoder.read_frames(&mut incoming, frames).unwrap_or(0);
                    incoming.resize(frames * channels, 0.0);
                    let _ = got;
                    crossfade_mix(
                        &mut chunk,
                        &incoming,
                        0.0,
                        (fade.total_frames as usize) * channels,
                        (fade.done_frames as usize) * channels,
                    );
                    fade.done_frames += frames as u64;
                }
                // EQ (rebuilt when format/gains change).
                let key = (
                    format.sample_rate,
                    format.channels,
                    dsp.eq_gains_db.map(f32::to_bits),
                    dsp.eq_enabled,
                );
                if eq_key != Some(key) {
                    eq = Some(Equalizer::new(
                        format.sample_rate,
                        channels,
                        dsp.eq_gains_db,
                        dsp.eq_enabled,
                    ));
                    eq_key = Some(key);
                }
                if let Some(eq) = &mut eq {
                    eq.process_interleaved(&mut chunk);
                }
                // Gain: volume x normalization x sleep fade.
                let mut gain = volume;
                if dsp.normalize != NormalizeMode::Off {
                    let peak = f32::from_bits(shared.loud_peak_bits.load(Ordering::Relaxed));
                    let rms = f32::from_bits(shared.loud_rms_bits.load(Ordering::Relaxed));
                    if rms > 0.0 {
                        gain *= normalize_gain(
                            peak,
                            rms,
                            NORMALIZE_TARGET_DBFS,
                            dsp.normalize_preamp_db,
                        );
                    }
                }
                if let Some(remaining) = dsp.sleep_remaining_secs {
                    gain *= sleep_fade_gain(remaining, SLEEP_FADE_SECS);
                    let played = frames as f64 / format.sample_rate.max(1) as f64;
                    dsp.sleep_remaining_secs = Some((remaining - played).max(0.0));
                }
                if gain != 1.0 {
                    for s in &mut chunk {
                        *s = (*s * gain).clamp(-1.0, 1.0);
                    }
                }
                // Varispeed: resample the chunk; position
                // accounting stays in source frames.
                let speed = if dsp.speed.is_finite() {
                    dsp.speed.clamp(0.25, 3.0)
                } else {
                    1.0
                };
                let out_chunk;
                let out_frames;
                if (speed - 1.0).abs() > 1e-6 {
                    out_chunk = varispeed(&chunk, channels, speed);
                    out_frames = out_chunk.len() / channels;
                } else {
                    out_chunk = std::mem::take(&mut chunk);
                    out_frames = frames;
                }
                let mut offset = 0usize;
                let mut failed: Option<String> = None;
                while offset < out_frames {
                    match snk.write_frames(&out_chunk[offset * channels..], channels) {
                        Ok(0) => std::thread::sleep(Duration::from_millis(1)),
                        Ok(n) => offset += n,
                        Err(e) => {
                            failed = Some(e);
                            break;
                        }
                    }
                }
                written_frames += frames as u64;
                let delay = snk.delay_frames();
                shared.position_frames.store(
                    base_frames + written_frames.saturating_sub(delay),
                    Ordering::Relaxed,
                );
                if let Some(e) = failed {
                    playing = false;
                    set_error(&shared, format!("Output failed: {e}"));
                } else if snk.paces_realtime() {
                    // Decode-only: hold realtime so position/seek
                    // behave like playback (varispeed shortens
                    // or lengthens the chunk's duration).
                    let want = Duration::from_secs_f64(
                        out_frames as f64 / format.sample_rate.max(1) as f64,
                    );
                    let elapsed = started.elapsed();
                    if want > elapsed {
                        std::thread::sleep(want - elapsed);
                    }
                }
            }
            Err(e) => {
                playing = false;
                set_error(&shared, format!("Decode failed: {e}"));
            }
        }
    }
}

// ---------- AudioOutput adapter ----------

/// Real backend for [`crate::player::Player`]: WAV/FLAC decode in
/// the engine thread to ALSA/pipe/null sink. MP3 and other codecs
/// surface their honest unsupported error as the label.
pub struct EngineOutput {
    engine: Engine,
    label: RefCell<String>,
    is_real: Cell<bool>,
    volume: Cell<f32>,
    waveform: RefCell<Option<Vec<(f32, f32)>>>,
}

impl EngineOutput {
    pub fn new() -> Self {
        Self::with_engine(Engine::new())
    }
    pub fn with_engine(engine: Engine) -> Self {
        Self {
            engine,
            label: RefCell::new("Audio engine idle".into()),
            is_real: Cell::new(false),
            volume: Cell::new(0.8),
            waveform: RefCell::new(None),
        }
    }
    fn refresh(&self) {
        *self.label.borrow_mut() = self.engine.label();
        self.is_real.set(self.engine.is_real());
        *self.waveform.borrow_mut() = self.engine.waveform();
    }
}

impl Default for EngineOutput {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioOutput for EngineOutput {
    fn label(&self) -> String {
        self.refresh();
        self.label.borrow().clone()
    }
    fn is_real(&self) -> bool {
        self.refresh();
        self.is_real.get()
    }
    fn start(&mut self, track: &Track) {
        self.engine.set_volume(self.volume.get());
        self.engine.load_and_play(track.path.clone());
        self.refresh();
    }
    fn pause(&mut self) {
        self.engine.pause();
    }
    fn resume(&mut self) {
        self.engine.play();
    }
    fn stop(&mut self) {
        self.engine.stop();
    }
    fn seek(&mut self, position_secs: f64) {
        self.engine.seek(position_secs);
    }
    fn set_volume(&mut self, volume: f32) {
        self.volume.set(volume);
        self.engine.set_volume(volume);
    }
    fn position_secs(&self) -> Option<f64> {
        self.engine.position_secs()
    }
    fn finished(&self) -> bool {
        self.engine.finished()
    }
    fn error(&self) -> Option<String> {
        self.engine.error()
    }
    fn waveform(&self) -> Option<Vec<(f32, f32)>> {
        self.refresh();
        self.waveform.borrow().clone()
    }
    fn volume(&self) -> f32 {
        self.volume.get()
    }
    fn set_dsp(&mut self, config: &DspConfig) {
        self.engine.set_dsp(config);
    }
    fn set_sink(&mut self, pref: OutputSink) {
        self.engine.set_sink(pref);
    }
    fn preload_next(&mut self, track: Option<&Track>) {
        self.engine.preload_next(track.map(|t| t.path.clone()));
    }
    fn take_advanced(&mut self) -> bool {
        self.engine.take_advanced()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::test_fixtures::wav_i16;
    use std::sync::Mutex as StdMutex;

    fn temp_wav(name: &str, samples: &[i16], rate: u32, channels: u16) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-media-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, wav_i16(rate, channels, samples)).unwrap();
        path
    }

    #[test]
    fn engine_plays_wav_to_recording_sink_with_seek_and_volume() {
        // 0.1s of stereo at 8000 Hz = 800 frames.
        let samples: Vec<i16> = (0..1600).map(|i| (i as i16) * 10 - 8000).collect();
        let path = temp_wav("engine.wav", &samples, 8000, 2);

        let recorded = Arc::new(StdMutex::new(VecSink::default()));
        let recorded2 = recorded.clone();
        // Factory hands the engine a sink that forwards into the
        // shared recorder so the test can inspect exact samples.
        struct Forward(Arc<StdMutex<VecSink>>);
        impl PcmSink for Forward {
            fn label(&self) -> &str {
                "Recording sink (test)"
            }
            fn is_real(&self) -> bool {
                false
            }
            fn open(&mut self, format: AudioFormat) -> Result<(), String> {
                self.0.lock().unwrap().open(format)
            }
            fn write_frames(
                &mut self,
                interleaved: &[f32],
                channels: usize,
            ) -> Result<usize, String> {
                self.0.lock().unwrap().write_frames(interleaved, channels)
            }
            fn flush(&mut self) {
                self.0.lock().unwrap().flush()
            }
        }
        let engine = Engine::with_factory(Box::new(move |_| {
            Box::new(Forward(recorded2.clone())) as Box<dyn PcmSink>
        }));
        engine.set_volume(0.5);
        engine.load_and_play(path);
        // Wait for finish (VecSink does not pace realtime).
        let deadline = Instant::now() + Duration::from_secs(5);
        while !engine.finished() {
            assert!(Instant::now() < deadline, "engine never finished");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(engine.error().is_none(), "{:?}", engine.error());
        assert!((engine.position_secs().unwrap() - 0.1).abs() < 0.01);
        // Waveform peaks are computed on a background thread;
        // playback can finish first (seen on Windows CI).
        let deadline = Instant::now() + Duration::from_secs(5);
        while engine.waveform().is_none() {
            assert!(Instant::now() < deadline, "waveform never computed");
            std::thread::sleep(Duration::from_millis(2));
        }
        {
            let rec = recorded.lock().unwrap();
            assert_eq!(rec.samples.len(), 1600);
            for i in 0..1600 {
                let expected = samples[i] as f32 / 32768.0 * 0.5;
                assert!(
                    (rec.samples[i] - expected).abs() < 1e-6,
                    "sample {i}: {} vs {expected}",
                    rec.samples[i]
                );
            }
        }
        // Seek to 0.05s (frame 400) and replay: first sample heard
        // must be frame 400's, position tied to decoded frames.
        recorded.lock().unwrap().samples.clear();
        engine.seek(0.05);
        engine.play();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let n = recorded.lock().unwrap().samples.len();
            if n >= 800 && engine.finished() {
                break;
            }
            assert!(Instant::now() < deadline, "replay stalled at {n} samples");
            std::thread::sleep(Duration::from_millis(2));
        }
        let first = {
            let rec = recorded.lock().unwrap();
            assert_eq!(rec.samples.len(), 800); // frames 400..800 stereo
            rec.samples[0]
        };
        let expected = samples[800] as f32 / 32768.0 * 0.5;
        assert!((first - expected).abs() < 1e-6);
    }

    fn recording_engine() -> (Engine, Arc<StdMutex<VecSink>>) {
        let recorded = Arc::new(StdMutex::new(VecSink::default()));
        let recorded2 = recorded.clone();
        struct Forward(Arc<StdMutex<VecSink>>);
        impl PcmSink for Forward {
            fn label(&self) -> &str {
                "Recording sink (test)"
            }
            fn is_real(&self) -> bool {
                false
            }
            fn open(&mut self, format: AudioFormat) -> Result<(), String> {
                self.0.lock().unwrap().open(format)
            }
            fn write_frames(
                &mut self,
                interleaved: &[f32],
                channels: usize,
            ) -> Result<usize, String> {
                self.0.lock().unwrap().write_frames(interleaved, channels)
            }
            fn flush(&mut self) {
                self.0.lock().unwrap().flush()
            }
        }
        let engine = Engine::with_factory(Box::new(move |_| {
            Box::new(Forward(recorded2.clone())) as Box<dyn PcmSink>
        }));
        (engine, recorded)
    }

    fn wait_finished(engine: &Engine) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !engine.finished() {
            assert!(Instant::now() < deadline, "engine never finished");
            assert!(engine.error().is_none(), "{:?}", engine.error());
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn engine_gapless_advances_into_preloaded_track() {
        let a = temp_wav("gap-a.wav", &vec![10000i16; 800], 8000, 1);
        let b = temp_wav("gap-b.wav", &vec![-10000i16; 800], 8000, 1);
        let (engine, recorded) = recording_engine();
        engine.set_volume(1.0);
        engine.set_dsp(&DspConfig {
            gapless: true,
            ..DspConfig::default()
        });
        engine.load_and_play(a);
        engine.preload_next(Some(b));
        wait_finished(&engine);
        assert!(engine.take_advanced(), "gapless advance not reported");
        let rec = recorded.lock().unwrap();
        assert_eq!(rec.samples.len(), 1600);
        assert!(rec.samples[..800].iter().all(|s| *s > 0.3));
        assert!(rec.samples[800..].iter().all(|s| *s < -0.3));
    }

    #[test]
    fn engine_crossfade_mixes_tail_and_advances() {
        // 0.2s each at 8000 Hz mono; 0.1s crossfade.
        let a = temp_wav("xf-a.wav", &vec![16000i16; 1600], 8000, 1);
        let b = temp_wav("xf-b.wav", &vec![-16000i16; 1600], 8000, 1);
        let (engine, recorded) = recording_engine();
        engine.set_volume(1.0);
        engine.set_dsp(&DspConfig {
            gapless: false,
            crossfade_secs: 0.1,
            ..DspConfig::default()
        });
        engine.load_and_play(a);
        engine.preload_next(Some(b));
        wait_finished(&engine);
        assert!(engine.take_advanced());
        let rec = recorded.lock().unwrap();
        // 1600 + (1600 - 800 faded) = 2400 frames, give or
        // take one chunk of fade-start granularity.
        assert!(
            (2300..=2500).contains(&rec.samples.len()),
            "crossfade length {}",
            rec.samples.len()
        );
        // Head is pure A, tail is pure B, middle is mixed
        // (between the two levels).
        assert!(rec.samples[0] > 0.4);
        assert!(*rec.samples.last().unwrap() < -0.4);
        assert!(rec.samples.iter().any(|s| s.abs() < 0.2));
    }

    #[test]
    fn engine_varispeed_and_sleep_fade_apply() {
        let a = temp_wav("vs.wav", &vec![16000i16; 1600], 8000, 1);
        let (engine, recorded) = recording_engine();
        engine.set_volume(1.0);
        engine.set_dsp(&DspConfig {
            speed: 2.0,
            sleep_remaining_secs: Some(0.05),
            ..DspConfig::default()
        });
        engine.load_and_play(a);
        wait_finished(&engine);
        let rec = recorded.lock().unwrap();
        // 2x varispeed halves the frame count.
        assert!(
            (700..=900).contains(&rec.samples.len()),
            "varispeed frames {}",
            rec.samples.len()
        );
        // Sleep fade (30s window, 0.05s left) crushes gain.
        assert!(rec.samples.iter().all(|s| s.abs() < 0.01));
    }

    #[test]
    fn engine_plays_mp3() {
        // Synthetic MP3 frames (zeroed side info = silent
        // granules): Layer III decodes, so the engine plays
        // them through the sink with no error.
        let mut data = Vec::new();
        for _ in 0..10 {
            let mut frame = vec![0u8; 417];
            frame[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
            data.extend_from_slice(&frame);
        }
        let dir = std::env::temp_dir().join(format!("crabby-media-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engine.mp3");
        std::fs::write(&path, data).unwrap();
        let engine = Engine::with_factory(Box::new(|_| Box::new(NullSink::default())));
        engine.load_and_play(path);
        // Generous deadline: the null sink paces in realtime and
        // loaded CI machines starve the engine thread; this test
        // checks completion, not timing.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !engine.finished() {
            assert!(Instant::now() < deadline, "mp3 playback stalled");
            assert!(engine.error().is_none(), "{:?}", engine.error());
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(engine.error().is_none());
        assert!(engine.position_secs().unwrap_or(0.0) > 0.2);
    }

    // Uses `sh -c 'cat > file'` as the pipe command; Windows has
    // no sh on PATH in CI. PipeSink itself is platform-neutral
    // (command is caller-configured).
    #[cfg(unix)]
    #[test]
    fn pipe_sink_writes_exact_pcm_bytes() {
        let dir = std::env::temp_dir().join(format!("crabby-media-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out_path = dir.join("pipe.raw");
        let _ = std::fs::remove_file(&out_path);
        let mut sink = PipeSink::with_command(
            "sh",
            vec!["-c".into(), format!("cat > {}", out_path.display())],
        );
        sink.open(AudioFormat {
            sample_rate: 8000,
            channels: 1,
        })
        .unwrap();
        assert!(sink.is_real());
        let written = sink.write_frames(&[0.0, 0.5, -0.5, 1.0], 1).unwrap();
        assert_eq!(written, 4);
        sink.close();
        std::thread::sleep(Duration::from_millis(50));
        let bytes = std::fs::read(&out_path).unwrap();
        let values: Vec<i16> = bytes
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(values, vec![0, 16384, -16384, 32767]);
    }

    #[test]
    fn engine_resamples_when_device_rejects_track_rate() {
        // 0.5s of 440 Hz mono at 22050 Hz; the fake device only
        // opens at 48000 Hz (the ALSA-hardware case). The engine
        // must retry behind the resampler, label it, and deliver
        // exactly 24000 frames incl. the flushed tail.
        let samples: Vec<i16> = (0..11025)
            .map(|i| {
                (0.8 * 32767.0 * (2.0 * std::f64::consts::PI * 440.0 * i as f64 / 22050.0).sin())
                    as i16
            })
            .collect();
        let path = temp_wav("resample.wav", &samples, 22050, 1);

        let recorded = Arc::new(StdMutex::new(VecSink::default()));
        let recorded2 = recorded.clone();
        struct RateGated(Arc<StdMutex<VecSink>>);
        impl PcmSink for RateGated {
            fn label(&self) -> &str {
                "Rate-gated device (test)"
            }
            fn is_real(&self) -> bool {
                true
            }
            fn open(&mut self, format: AudioFormat) -> Result<(), String> {
                if format.sample_rate != 48000 {
                    return Err(format!("device does not support {} Hz", format.sample_rate));
                }
                self.0.lock().unwrap().open(format)
            }
            fn write_frames(
                &mut self,
                interleaved: &[f32],
                channels: usize,
            ) -> Result<usize, String> {
                self.0.lock().unwrap().write_frames(interleaved, channels)
            }
            fn flush(&mut self) {
                self.0.lock().unwrap().flush()
            }
        }
        let engine = Engine::with_factory(Box::new(move |_| {
            Box::new(RateGated(recorded2.clone())) as Box<dyn PcmSink>
        }));
        engine.set_volume(1.0);
        engine.load_and_play(path);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !engine.finished() {
            assert!(Instant::now() < deadline, "engine never finished");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(engine.error().is_none(), "{:?}", engine.error());
        assert!(engine.is_real());
        let label = engine.label();
        assert!(
            label.contains("resampled 22050 -> 48000 Hz"),
            "label: {label}"
        );
        // Position is still reported in track time.
        assert!((engine.position_secs().unwrap() - 0.5).abs() < 0.01);
        let rec = recorded.lock().unwrap();
        assert_eq!(rec.format.unwrap().sample_rate, 48000);
        assert_eq!(rec.samples.len(), 24000, "0.5s at 48000 Hz");
        let peak = rec.samples.iter().fold(0.0f32, |m, s| m.max(s.abs()));
        assert!((peak - 0.8).abs() < 0.01, "peak {peak}");
        // 440 Hz for 0.5s = 440 zero crossings (+/- edge effects).
        let crossings = rec
            .samples
            .windows(2)
            .filter(|w| (w[0] < 0.0) != (w[1] < 0.0))
            .count();
        assert!((435..=445).contains(&crossings), "crossings {crossings}");
    }

    // Live-output proof without audio hardware: resampled PCM
    // really leaves the process through the pipe sink (the same
    // path aplay/paplay/pw-cat use), captured to a file.
    #[cfg(unix)]
    #[test]
    fn resampling_pipe_sink_writes_converted_pcm() {
        let dir = std::env::temp_dir().join(format!("crabby-media-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out_path = dir.join("pipe-resampled.raw");
        let _ = std::fs::remove_file(&out_path);
        let pipe = PipeSink::with_command(
            "sh",
            vec!["-c".into(), format!("cat > {}", out_path.display())],
        );
        let mut sink = ResamplingSink::new(Box::new(pipe), 48000);
        sink.open(AudioFormat {
            sample_rate: 22050,
            channels: 1,
        })
        .unwrap();
        assert!(sink.label().contains("resampled 22050 -> 48000 Hz"));
        let input: Vec<f32> = (0..22050)
            .map(|i| (0.5 * (2.0 * std::f64::consts::PI * 440.0 * i as f64 / 22050.0).sin()) as f32)
            .collect();
        // Feed in engine-sized chunks; write reports input frames.
        let mut accepted = 0usize;
        for chunk in input.chunks(2048) {
            accepted += sink.write_frames(chunk, 1).unwrap();
        }
        assert_eq!(accepted, 22050);
        sink.finish();
        sink.close();
        std::thread::sleep(Duration::from_millis(50));
        let bytes = std::fs::read(&out_path).unwrap();
        assert_eq!(bytes.len(), 48000 * 2, "1s of S16 at 48000 Hz");
        let values: Vec<i16> = bytes
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        let peak = values.iter().map(|v| v.unsigned_abs()).max().unwrap();
        assert!(
            (peak as f64 - 0.5 * 32767.0).abs() < 0.02 * 32767.0,
            "peak {peak}"
        );
    }

    #[test]
    fn null_sink_is_honest_and_paces() {
        let sink = NullSink::default();
        assert!(!sink.is_real());
        // The label names the actual missing piece per OS; pin
        // each platform's wording so it can never quietly claim
        // a device search/backend that does not exist there.
        let expected = if cfg!(target_os = "linux") {
            "no audio device"
        } else if cfg!(target_os = "windows") {
            "WASAPI backend not implemented yet"
        } else if cfg!(target_os = "macos") {
            "CoreAudio backend not implemented yet"
        } else {
            "no audio backend for this platform yet"
        };
        assert!(
            sink.label().starts_with("Decode only - ") && sink.label().contains(expected),
            "label {:?} should contain {expected:?}",
            sink.label()
        );
        assert!(sink.paces_realtime());
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_resampling_channel_mismatch_rejected_not_panic() {
        let mut sink = ResamplingSink::new(Box::new(VecSink::default()), 48000);
        sink.open(AudioFormat {
            sample_rate: 44100,
            channels: 2,
        })
        .unwrap();
        assert!(sink.write_frames(&[0.0; 10], 1).is_err());
        assert!(sink.write_frames(&[0.0; 10], 0).is_err());
    }
    #[test]
    fn proof34_resampling_pending_bounded_when_inner_takes_nothing() {
        struct ZeroSink;
        impl PcmSink for ZeroSink {
            fn label(&self) -> &str {
                "zero"
            }
            fn is_real(&self) -> bool {
                false
            }
            fn open(&mut self, _f: AudioFormat) -> Result<(), String> {
                Ok(())
            }
            fn write_frames(&mut self, _i: &[f32], _c: usize) -> Result<usize, String> {
                Ok(0)
            }
            fn flush(&mut self) {}
        }
        let mut sink = ResamplingSink::new(Box::new(ZeroSink), 48000);
        sink.open(AudioFormat {
            sample_rate: 48000,
            channels: 1,
        })
        .unwrap();
        let chunk = vec![0.0f32; 65_536];
        let mut refused = false;
        for _ in 0..64 {
            if sink.write_frames(&chunk, 1).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused, "pending grew without bound / false-ready Ok");
    }
}
