//! Notification sound engine: plays the sound decision the
//! center recorded at post time (`model::SoundDecision`).
//!
//! What actually makes noise, in order:
//!
//! 1. A freedesktop theme sound when the sender named one
//!    (`sound-name` hint) and a matching file exists under a
//!    sound-theme root. The name grammar is strict
//!    (`[a-z0-9][a-z0-9_-]*`, bounded) so a hostile sender
//!    cannot traverse out of the theme roots, the resolved
//!    file must canonicalise back inside its root, and
//!    oversized files are refused. A name that does not
//!    resolve falls back to the built-in chime, never to an
//!    arbitrary path.
//! 2. A built-in chime synthesised in pure Rust (sine +
//!    harmonic, exponential decay, amplitude-capped so it
//!    cannot clip or startle): one soft tone for low, two
//!    tones for normal, three for critical.
//!
//! Playback spawns one allowlisted OS player with fixed argv
//! and no shell: Linux pipes raw PCM to `paplay` / `pw-cat` /
//! `aplay` (the crabby-media `PipeSink` precedent) or hands a
//! theme file to `paplay` / `pw-play` / `aplay` (wav only);
//! macOS uses `afplay` on a private temp wav; Windows uses a
//! fixed PowerShell `SoundPlayer` script with the file path
//! passed through an environment variable, never interpolated
//! into the script. No player on the host is an honest
//! `NoPlayer` outcome, not a fabricated success.
//!
//! Bursts coalesce: at most one sound per
//! [`MIN_INTERVAL_MS`] (critical posts get the shorter
//! [`CRITICAL_MIN_INTERVAL_MS`] window), so a flooding sender
//! cannot stack players. `Silent` decisions never reach a
//! player. The kill switch is `--no-sound` or
//! `CRABBY_NOTIFICATIONS_SOUND=off` (also `0` / `false` /
//! `no`); demo/render modes never play.

use std::path::{Path, PathBuf};

use crate::model::{SoundDecision, Urgency};

/// Chime sample rate (mono, signed 16-bit little-endian).
pub const SAMPLE_RATE: u32 = 22_050;
/// Minimum gap between two played sounds.
pub const MIN_INTERVAL_MS: u64 = 900;
/// Minimum gap when the new post is critical.
pub const CRITICAL_MIN_INTERVAL_MS: u64 = 300;
/// Theme sound files larger than this are refused.
pub const MAX_THEME_SOUND_BYTES: u64 = 2 * 1024 * 1024;
/// Longest accepted theme sound name.
pub const MAX_SOUND_NAME_CHARS: usize = 64;
/// A player still running after this is killed (theme files
/// are size-capped, but a wedged audio stack must not pin a
/// process per notification).
pub const PLAYER_TIMEOUT_MS: u64 = 15_000;

/// Host family the playback plan is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoundOs {
    Linux,
    MacOs,
    Windows,
    Other,
}

pub fn host_os() -> SoundOs {
    if cfg!(target_os = "linux") {
        SoundOs::Linux
    } else if cfg!(target_os = "macos") {
        SoundOs::MacOs
    } else if cfg!(target_os = "windows") {
        SoundOs::Windows
    } else {
        SoundOs::Other
    }
}

/// Whether the environment kill switch leaves sound enabled.
/// Pure over the raw value so it is testable; an unset or
/// unrecognised value keeps the default (enabled) — only an
/// explicit off word disables.
pub fn sound_enabled_for_env_value(value: Option<&str>) -> bool {
    match value {
        None => true,
        Some(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "0" | "false" | "no"
        ),
    }
}

pub fn sound_enabled_from_env() -> bool {
    sound_enabled_for_env_value(std::env::var("CRABBY_NOTIFICATIONS_SOUND").ok().as_deref())
}

/// Note schedule for one urgency: (frequency Hz, start secs,
/// length secs) plus peak amplitude (fraction of full scale).
fn chime_notes(urgency: Urgency) -> (&'static [(f64, f64, f64)], f64) {
    match urgency {
        Urgency::Low => (&[(659.25, 0.0, 0.18)], 0.32),
        Urgency::Normal => (&[(880.0, 0.0, 0.16), (1318.51, 0.11, 0.24)], 0.42),
        Urgency::Critical => (
            &[
                (880.0, 0.0, 0.14),
                (1174.66, 0.10, 0.14),
                (1567.98, 0.20, 0.28),
            ],
            0.55,
        ),
    }
}

/// Synthesised chime as raw s16le mono PCM at [`SAMPLE_RATE`].
/// Deterministic, amplitude-capped, click-free (short attack,
/// exponential decay to near silence at each note's end).
pub fn chime_pcm(urgency: Urgency) -> Vec<u8> {
    let (notes, peak) = chime_notes(urgency);
    let total_secs = notes
        .iter()
        .map(|(_, start, len)| start + len)
        .fold(0.0f64, f64::max);
    let frames = (total_secs * SAMPLE_RATE as f64).ceil() as usize;
    let mut mix = vec![0.0f64; frames];
    for &(freq, start, len) in notes {
        let start_frame = (start * SAMPLE_RATE as f64) as usize;
        let note_frames = (len * SAMPLE_RATE as f64) as usize;
        for i in 0..note_frames {
            let frame = start_frame + i;
            if frame >= frames {
                break;
            }
            let t = i as f64 / SAMPLE_RATE as f64;
            let attack = (t / 0.005).min(1.0);
            let decay = (-3.5 * t / len).exp();
            let phase = 2.0 * std::f64::consts::PI * freq * t;
            mix[frame] += attack * decay * (phase.sin() + 0.25 * (2.0 * phase).sin());
        }
    }
    // Normalise by the theoretical worst-case sum (fundamental
    // + harmonic, overlapping notes) so the peak cap holds.
    let scale = peak / (1.25 * notes.len() as f64).max(1.25);
    let mut pcm = Vec::with_capacity(frames * 2);
    for sample in mix {
        let v = (sample * scale).clamp(-1.0, 1.0);
        pcm.extend_from_slice(&((v * i16::MAX as f64) as i16).to_le_bytes());
    }
    pcm
}

/// The chime wrapped as a canonical 44-byte-header WAV, for
/// players that take a file (`afplay`, Windows `SoundPlayer`).
pub fn chime_wav(urgency: Urgency) -> Vec<u8> {
    let pcm = chime_pcm(urgency);
    let mut wav = Vec::with_capacity(44 + pcm.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + pcm.len() as u32).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // fmt chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
    wav.extend_from_slice(&(SAMPLE_RATE * 2).to_le_bytes()); // byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    wav.extend_from_slice(&pcm);
    wav
}

/// Strict freedesktop sound-name grammar: lowercase slug, no
/// dots, slashes or shell/hostile characters, bounded length.
pub fn valid_sound_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    name.len() <= MAX_SOUND_NAME_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Sound-theme roots from the environment (absolute paths
/// only, bounded count): XDG data home/dirs, then the usual
/// system locations.
pub fn theme_sound_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if p.is_absolute() && roots.len() < 16 && !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Some(home) = std::env::var_os("XDG_DATA_HOME") {
        push(PathBuf::from(home).join("sounds"));
    }
    if let Some(dirs) = std::env::var_os("XDG_DATA_DIRS") {
        for dir in std::env::split_paths(&dirs) {
            push(dir.join("sounds"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        push(PathBuf::from(home).join(".local/share/sounds"));
    }
    push(PathBuf::from("/usr/local/share/sounds"));
    push(PathBuf::from("/usr/share/sounds"));
    roots
}

fn theme_file_ok(root: &Path, candidate: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(candidate) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_THEME_SOUND_BYTES {
        return false;
    }
    // A theme symlink may point inside the theme tree; one
    // escaping the root (e.g. at an arbitrary user file) is
    // refused even if the name itself was well-formed.
    let (Ok(root_real), Ok(file_real)) = (root.canonicalize(), candidate.canonicalize()) else {
        return false;
    };
    file_real.starts_with(&root_real)
}

/// Resolve a theme sound name under `roots`: `<root>/<name>.ext`
/// and `<root>/<theme>/[stereo/]<name>.ext` for a bounded,
/// sorted set of theme directories. Extensions in preference
/// order oga, ogg, wav. `None` for an invalid name or no
/// acceptable file — the caller falls back to the chime.
pub fn find_theme_sound(name: &str, roots: &[PathBuf]) -> Option<PathBuf> {
    if !valid_sound_name(name) {
        return None;
    }
    const EXTS: [&str; 3] = ["oga", "ogg", "wav"];
    for root in roots.iter().take(16) {
        for ext in EXTS {
            let candidate = root.join(format!("{name}.{ext}"));
            if theme_file_ok(root, &candidate) {
                return Some(candidate);
            }
        }
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut themes: Vec<PathBuf> = entries
            .take(256)
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        themes.sort();
        themes.truncate(64);
        for theme in themes {
            for sub in ["stereo", ""] {
                for ext in EXTS {
                    let candidate = theme.join(sub).join(format!("{name}.{ext}"));
                    if theme_file_ok(root, &candidate) {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    None
}

/// One concrete playback: fixed program + argv, optional PCM
/// on stdin, optional extra environment, optional private
/// temp file the runner must create from `temp_bytes` first
/// and delete afterwards. `via` is the honest human label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlayPlan {
    pub program: String,
    pub args: Vec<String>,
    pub stdin_pcm: Option<Vec<u8>>,
    pub env: Vec<(String, String)>,
    pub temp_file: Option<(PathBuf, Vec<u8>)>,
    pub via: String,
}

fn is_wav(path: &Path) -> bool {
    path.extension()
        .map(|e| e.eq_ignore_ascii_case("wav"))
        .unwrap_or(false)
}

/// Fixed Windows script: the file path arrives via the
/// environment, never string-interpolated, so no path content
/// can become code.
pub const WINDOWS_PLAY_SCRIPT: &str =
    "$p=$env:CRABBY_NOTIFICATION_SOUND_FILE; (New-Object Media.SoundPlayer $p).PlaySync()";

/// Build the playback plan for a host. `available` probes a
/// program name on PATH; `temp_wav` is the private temp path
/// to use when the player needs a file. `None` means no
/// allowlisted player exists on this host.
pub fn plan_playback(
    os: SoundOs,
    available: &dyn Fn(&str) -> bool,
    urgency: Urgency,
    theme: Option<&Path>,
    temp_wav: &Path,
) -> Option<PlayPlan> {
    match os {
        SoundOs::Linux => {
            if let Some(file) = theme {
                let file_arg = file.to_string_lossy().into_owned();
                for program in ["paplay", "pw-play"] {
                    if available(program) {
                        return Some(PlayPlan {
                            program: program.into(),
                            args: vec![file_arg],
                            stdin_pcm: None,
                            env: Vec::new(),
                            temp_file: None,
                            via: format!("theme sound via {program}"),
                        });
                    }
                }
                if is_wav(file) && available("aplay") {
                    return Some(PlayPlan {
                        program: "aplay".into(),
                        args: vec!["-q".into(), file_arg],
                        stdin_pcm: None,
                        env: Vec::new(),
                        temp_file: None,
                        via: "theme sound via aplay".into(),
                    });
                }
                // Theme file exists but no player can take it:
                // fall through to the chime rather than silence.
            }
            let pcm = chime_pcm(urgency);
            let rate = SAMPLE_RATE.to_string();
            for (program, args) in [
                (
                    "paplay",
                    vec![
                        "--raw".into(),
                        "--format=s16le".into(),
                        format!("--rate={rate}"),
                        "--channels=1".into(),
                    ],
                ),
                (
                    "pw-cat",
                    vec![
                        "--playback".into(),
                        "--format=s16".into(),
                        format!("--rate={rate}"),
                        "--channels=1".into(),
                        "-".into(),
                    ],
                ),
                (
                    "aplay",
                    vec![
                        "-q".into(),
                        "-t".into(),
                        "raw".into(),
                        "-f".into(),
                        "S16_LE".into(),
                        "-r".into(),
                        rate,
                        "-c".into(),
                        "1".into(),
                        "-".into(),
                    ],
                ),
            ] {
                if available(program) {
                    return Some(PlayPlan {
                        program: program.into(),
                        args,
                        stdin_pcm: Some(pcm),
                        env: Vec::new(),
                        temp_file: None,
                        via: format!("chime via {program}"),
                    });
                }
            }
            None
        }
        SoundOs::MacOs => {
            if !available("afplay") {
                return None;
            }
            if let Some(file) = theme.filter(|f| is_wav(f)) {
                return Some(PlayPlan {
                    program: "afplay".into(),
                    args: vec![file.to_string_lossy().into_owned()],
                    stdin_pcm: None,
                    env: Vec::new(),
                    temp_file: None,
                    via: "theme sound via afplay".into(),
                });
            }
            Some(PlayPlan {
                program: "afplay".into(),
                args: vec![temp_wav.to_string_lossy().into_owned()],
                stdin_pcm: None,
                env: Vec::new(),
                temp_file: Some((temp_wav.to_path_buf(), chime_wav(urgency))),
                via: "chime via afplay".into(),
            })
        }
        SoundOs::Windows => {
            if !available("powershell.exe") {
                return None;
            }
            let (file, temp_file, via) = match theme.filter(|f| is_wav(f)) {
                Some(file) => (file.to_path_buf(), None, "theme sound via SoundPlayer"),
                None => (
                    temp_wav.to_path_buf(),
                    Some((temp_wav.to_path_buf(), chime_wav(urgency))),
                    "chime via SoundPlayer",
                ),
            };
            Some(PlayPlan {
                program: "powershell.exe".into(),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    WINDOWS_PLAY_SCRIPT.into(),
                ],
                stdin_pcm: None,
                env: vec![(
                    "CRABBY_NOTIFICATION_SOUND_FILE".into(),
                    file.to_string_lossy().into_owned(),
                )],
                temp_file,
                via: via.into(),
            })
        }
        SoundOs::Other => None,
    }
}

/// PATH probe: absolute PATH entries only (an empty entry
/// meaning "current directory" is never trusted for a player).
pub fn find_in_path(program: &str) -> Option<PathBuf> {
    if program.is_empty() || program.contains('/') || program.contains('\\') {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path)
            .map(|m| m.is_file())
            .unwrap_or(false)
    }
}

/// Executes a [`PlayPlan`]. The OS runner spawns the player;
/// tests substitute a recording mock.
pub trait SoundRunner: Send {
    /// Start playback and return the `via` label. Must not
    /// block for the sound's duration.
    fn start(&mut self, plan: PlayPlan) -> Result<String, String>;
    /// Play to completion (CLI audition / `--post`), bounded
    /// by [`PLAYER_TIMEOUT_MS`].
    fn run_blocking(&mut self, plan: PlayPlan) -> Result<String, String> {
        self.start(plan)
    }
}

/// Real runner: fixed argv, no shell, stdin/stdout/stderr
/// contained, player reaped (and killed past the timeout) on
/// a helper thread so the GUI/D-Bus loop never blocks.
pub struct OsRunner;

fn write_temp_wav(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("create temp sound file: {e}"))?;
    file.write_all(bytes)
        .map_err(|e| format!("write temp sound file: {e}"))
}

fn spawn_plan(plan: &PlayPlan) -> Result<std::process::Child, String> {
    if let Some((path, bytes)) = &plan.temp_file {
        write_temp_wav(path, bytes)?;
    }
    let mut cmd = std::process::Command::new(&plan.program);
    cmd.args(&plan.args)
        .stdin(if plan.stdin_pcm.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (key, value) in &plan.env {
        cmd.env(key, value);
    }
    match cmd.spawn() {
        Ok(child) => Ok(child),
        Err(e) => {
            if let Some((path, _)) = &plan.temp_file {
                let _ = std::fs::remove_file(path);
            }
            Err(format!("spawn {}: {e}", plan.program))
        }
    }
}

/// Feed stdin, wait with timeout, clean the temp file.
/// Returns the exit description.
fn finish_plan(mut child: std::process::Child, plan: PlayPlan) -> Result<(), String> {
    use std::io::Write;
    if let (Some(pcm), Some(mut stdin)) = (&plan.stdin_pcm, child.stdin.take()) {
        // A player that exits early (no audio device) turns
        // this into a broken pipe; that is its failure to
        // report via exit status, not a panic here.
        let _ = stdin.write_all(pcm);
        drop(stdin);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(PLAYER_TIMEOUT_MS);
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break if status.success() {
                    Ok(())
                } else {
                    Err(format!("{} exited with {status}", plan.program))
                };
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "{} did not finish within {}s and was stopped",
                        plan.program,
                        PLAYER_TIMEOUT_MS / 1000
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => break Err(format!("wait for {}: {e}", plan.program)),
        }
    };
    if let Some((path, _)) = &plan.temp_file {
        let _ = std::fs::remove_file(path);
    }
    result
}

impl SoundRunner for OsRunner {
    fn start(&mut self, plan: PlayPlan) -> Result<String, String> {
        let via = plan.via.clone();
        let child = spawn_plan(&plan)?;
        std::thread::spawn(move || {
            let _ = finish_plan(child, plan);
        });
        Ok(via)
    }

    fn run_blocking(&mut self, plan: PlayPlan) -> Result<String, String> {
        let via = plan.via.clone();
        let child = spawn_plan(&plan)?;
        finish_plan(child, plan)?;
        Ok(via)
    }
}

/// What the engine did with one decision. Labels are honest:
/// `Played` names the player that was started, everything
/// else says why nothing was heard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoundOutcome {
    Played { via: String },
    Coalesced,
    Silent(String),
    Disabled,
    NoPlayer,
    Failed(String),
}

impl SoundOutcome {
    pub fn label(&self) -> String {
        match self {
            SoundOutcome::Played { via } => format!("sound played ({via})"),
            SoundOutcome::Coalesced => "sound coalesced with the previous notification".into(),
            SoundOutcome::Silent(why) => format!("no sound ({why})"),
            SoundOutcome::Disabled => "sound disabled (--no-sound or environment)".into(),
            SoundOutcome::NoPlayer => "sound allowed but no allowlisted player on this host".into(),
            SoundOutcome::Failed(e) => format!("sound failed: {e}"),
        }
    }
}

fn temp_wav_path() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "crabby-notification-sound-{}-{n}.wav",
        std::process::id()
    ))
}

/// The engine: honours recorded decisions, coalesces bursts,
/// and owns the runner. Clock is injected (`now_ms`) so
/// coalescing is deterministically testable.
pub struct SoundEngine {
    enabled: bool,
    os: SoundOs,
    theme_roots: Vec<PathBuf>,
    available: Box<dyn Fn(&str) -> bool + Send>,
    runner: Box<dyn SoundRunner>,
    last_attempt_ms: Option<u64>,
}

impl SoundEngine {
    /// Engine for this host. `no_sound` is the CLI kill
    /// switch; the environment kill switch applies on top.
    pub fn new(no_sound: bool) -> Self {
        SoundEngine {
            enabled: !no_sound && sound_enabled_from_env(),
            os: host_os(),
            theme_roots: theme_sound_roots(),
            available: Box::new(|program| find_in_path(program).is_some()),
            runner: Box::new(OsRunner),
            last_attempt_ms: None,
        }
    }

    /// Fully injected engine for tests.
    pub fn with_parts(
        enabled: bool,
        os: SoundOs,
        theme_roots: Vec<PathBuf>,
        available: Box<dyn Fn(&str) -> bool + Send>,
        runner: Box<dyn SoundRunner>,
    ) -> Self {
        SoundEngine {
            enabled,
            os,
            theme_roots,
            available,
            runner,
            last_attempt_ms: None,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether a `sound` D-Bus capability claim is honest:
    /// engine enabled and at least one allowlisted player
    /// present for this host.
    pub fn capability_honest(&self) -> bool {
        self.enabled
            && plan_playback(
                self.os,
                &*self.available,
                Urgency::Normal,
                None,
                &temp_wav_path(),
            )
            .is_some()
    }

    fn play_named(
        &mut self,
        name: Option<&str>,
        urgency: Urgency,
        now_ms: u64,
        blocking: bool,
        coalesce: bool,
    ) -> SoundOutcome {
        if !self.enabled {
            return SoundOutcome::Disabled;
        }
        if coalesce {
            if let Some(last) = self.last_attempt_ms {
                let window = if urgency == Urgency::Critical {
                    CRITICAL_MIN_INTERVAL_MS
                } else {
                    MIN_INTERVAL_MS
                };
                if now_ms.saturating_sub(last) < window {
                    return SoundOutcome::Coalesced;
                }
            }
        }
        let theme = name.and_then(|n| find_theme_sound(n, &self.theme_roots));
        let Some(plan) = plan_playback(
            self.os,
            &*self.available,
            urgency,
            theme.as_deref(),
            &temp_wav_path(),
        ) else {
            return SoundOutcome::NoPlayer;
        };
        // Record the attempt even on failure so a broken audio
        // stack cannot be spawn-stormed by a flooding sender.
        self.last_attempt_ms = Some(now_ms);
        let result = if blocking {
            self.runner.run_blocking(plan)
        } else {
            self.runner.start(plan)
        };
        match result {
            Ok(via) => SoundOutcome::Played { via },
            Err(e) => SoundOutcome::Failed(e),
        }
    }

    /// Play (or honestly not play) one recorded decision.
    pub fn play_decision(
        &mut self,
        decision: &SoundDecision,
        urgency: Urgency,
        now_ms: u64,
    ) -> SoundOutcome {
        match decision {
            SoundDecision::Silent(why) => SoundOutcome::Silent(why.clone()),
            SoundDecision::Play(name) => {
                self.play_named(name.as_deref(), urgency, now_ms, false, true)
            }
        }
    }

    /// Explicit audition (`--sound-test`, `--post`): no
    /// coalescing, optionally blocking until the sound ends.
    pub fn play_test(
        &mut self,
        name: Option<&str>,
        urgency: Urgency,
        now_ms: u64,
        blocking: bool,
    ) -> SoundOutcome {
        self.play_named(name, urgency, now_ms, blocking, false)
    }
}

/// Wall-clock milliseconds for engine calls from hosts.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MockRunner {
        plans: Arc<Mutex<Vec<PlayPlan>>>,
        fail: bool,
    }

    impl SoundRunner for MockRunner {
        fn start(&mut self, plan: PlayPlan) -> Result<String, String> {
            let via = plan.via.clone();
            self.plans.lock().unwrap().push(plan);
            if self.fail {
                Err("mock player exploded".into())
            } else {
                Ok(via)
            }
        }
    }

    fn engine(
        enabled: bool,
        os: SoundOs,
        players: &'static [&'static str],
        runner: MockRunner,
    ) -> SoundEngine {
        SoundEngine::with_parts(
            enabled,
            os,
            Vec::new(),
            Box::new(move |p| players.contains(&p)),
            Box::new(runner),
        )
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("crabby-sound-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn chime_is_deterministic_bounded_and_never_clips() {
        for urgency in [Urgency::Low, Urgency::Normal, Urgency::Critical] {
            let a = chime_pcm(urgency);
            assert_eq!(a, chime_pcm(urgency), "deterministic");
            assert_eq!(a.len() % 2, 0);
            let secs = a.len() as f64 / 2.0 / SAMPLE_RATE as f64;
            assert!((0.1..0.6).contains(&secs), "{urgency:?} length {secs}s");
            let peak = a
                .chunks_exact(2)
                .map(|c| i16::from_le_bytes([c[0], c[1]]).unsigned_abs())
                .max()
                .unwrap();
            assert!(peak > 1000, "{urgency:?} audible, peak {peak}");
            assert!(
                (peak as u32) < (i16::MAX as u32) * 3 / 5,
                "{urgency:?} amplitude-capped, peak {peak}"
            );
            // Starts and ends near silence: no clicks.
            let first = i16::from_le_bytes([a[0], a[1]]).unsigned_abs();
            let last = i16::from_le_bytes([a[a.len() - 2], a[a.len() - 1]]).unsigned_abs();
            assert!(first < 500 && last < 2000, "{urgency:?} {first} {last}");
        }
        assert!(chime_pcm(Urgency::Critical).len() > chime_pcm(Urgency::Low).len());
    }

    #[test]
    fn wav_wrapper_is_canonical() {
        let wav = chime_wav(Urgency::Normal);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(
            u32::from_le_bytes(wav[24..28].try_into().unwrap()),
            SAMPLE_RATE
        );
        assert_eq!(
            u32::from_le_bytes(wav[40..44].try_into().unwrap()) as usize,
            wav.len() - 44
        );
    }

    #[test]
    fn sound_name_grammar_refuses_hostile_names() {
        for ok in ["bell", "message-new-instant", "alarm_clock", "a1"] {
            assert!(valid_sound_name(ok), "{ok}");
        }
        for bad in [
            "",
            "../etc/passwd",
            "/usr/share/sounds/bell",
            "bell.oga",
            "Bell",
            "-bell",
            "_bell",
            "bell;rm -rf",
            "bell name",
            "bell\0x",
            "bëll",
        ] {
            assert!(!valid_sound_name(bad), "{bad:?}");
        }
        assert!(!valid_sound_name(&"a".repeat(MAX_SOUND_NAME_CHARS + 1)));
    }

    #[test]
    fn theme_lookup_finds_files_and_refuses_escapes() {
        let root = temp_root("theme");
        std::fs::write(root.join("bell.oga"), b"oga").unwrap();
        let stereo = root.join("freedesktop/stereo");
        std::fs::create_dir_all(&stereo).unwrap();
        std::fs::write(stereo.join("message-new-instant.oga"), b"oga").unwrap();
        std::fs::write(
            root.join("huge.wav"),
            vec![0u8; (MAX_THEME_SOUND_BYTES + 1) as usize],
        )
        .unwrap();
        std::fs::write(root.join("empty.wav"), b"").unwrap();
        let roots = vec![root.clone()];
        assert_eq!(
            find_theme_sound("bell", &roots),
            Some(root.join("bell.oga"))
        );
        assert_eq!(
            find_theme_sound("message-new-instant", &roots),
            Some(stereo.join("message-new-instant.oga"))
        );
        assert_eq!(find_theme_sound("huge", &roots), None, "oversized refused");
        assert_eq!(find_theme_sound("empty", &roots), None);
        assert_eq!(find_theme_sound("missing", &roots), None);
        assert_eq!(find_theme_sound("../bell", &roots), None);
        #[cfg(unix)]
        {
            // A symlink escaping the root is refused even with
            // a well-formed name; one staying inside is fine.
            let outside = temp_root("outside");
            std::fs::write(outside.join("secret.wav"), b"wav").unwrap();
            std::os::unix::fs::symlink(outside.join("secret.wav"), root.join("escape.wav"))
                .unwrap();
            assert_eq!(find_theme_sound("escape", &roots), None);
            std::os::unix::fs::symlink(root.join("bell.oga"), root.join("alias.oga")).unwrap();
            assert_eq!(
                find_theme_sound("alias", &roots),
                Some(root.join("alias.oga"))
            );
            let _ = std::fs::remove_dir_all(&outside);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn linux_plan_prefers_paplay_then_pw_cat_then_aplay() {
        let temp = Path::new("/tmp/x.wav");
        let plan = plan_playback(
            SoundOs::Linux,
            &|p| matches!(p, "paplay" | "pw-cat" | "aplay"),
            Urgency::Normal,
            None,
            temp,
        )
        .unwrap();
        assert_eq!(plan.program, "paplay");
        assert!(plan.args.contains(&"--raw".to_string()));
        assert_eq!(plan.stdin_pcm, Some(chime_pcm(Urgency::Normal)));

        let plan =
            plan_playback(SoundOs::Linux, &|p| p == "pw-cat", Urgency::Low, None, temp).unwrap();
        assert_eq!(plan.program, "pw-cat");

        let plan =
            plan_playback(SoundOs::Linux, &|p| p == "aplay", Urgency::Low, None, temp).unwrap();
        assert_eq!(plan.program, "aplay");
        assert!(plan.args.contains(&"S16_LE".to_string()));

        assert!(plan_playback(SoundOs::Linux, &|_| false, Urgency::Low, None, temp).is_none());
        assert!(plan_playback(SoundOs::Other, &|_| true, Urgency::Low, None, temp).is_none());
    }

    #[test]
    fn linux_theme_file_plan_and_chime_fallback() {
        let temp = Path::new("/tmp/x.wav");
        let oga = Path::new("/usr/share/sounds/freedesktop/stereo/bell.oga");
        let plan = plan_playback(
            SoundOs::Linux,
            &|p| p == "paplay",
            Urgency::Normal,
            Some(oga),
            temp,
        )
        .unwrap();
        assert_eq!(plan.args, vec![oga.to_string_lossy().into_owned()]);
        assert!(plan.stdin_pcm.is_none());
        // aplay cannot take oga: chime fallback, not silence.
        let plan = plan_playback(
            SoundOs::Linux,
            &|p| p == "aplay",
            Urgency::Normal,
            Some(oga),
            temp,
        )
        .unwrap();
        assert!(plan.stdin_pcm.is_some());
        // wav theme goes to aplay as a file.
        let wav = Path::new("/usr/share/sounds/bell.wav");
        let plan = plan_playback(
            SoundOs::Linux,
            &|p| p == "aplay",
            Urgency::Normal,
            Some(wav),
            temp,
        )
        .unwrap();
        assert_eq!(
            plan.args.last().unwrap(),
            &wav.to_string_lossy().into_owned()
        );
    }

    #[test]
    fn macos_and_windows_plans_never_interpolate_paths() {
        let temp = Path::new("/tmp/crabby test'; rm -rf #.wav");
        let plan = plan_playback(
            SoundOs::MacOs,
            &|p| p == "afplay",
            Urgency::Critical,
            None,
            temp,
        )
        .unwrap();
        assert_eq!(plan.program, "afplay");
        assert_eq!(
            plan.temp_file.as_ref().unwrap().1,
            chime_wav(Urgency::Critical)
        );
        assert!(plan_playback(SoundOs::MacOs, &|_| false, Urgency::Low, None, temp).is_none());

        let plan = plan_playback(
            SoundOs::Windows,
            &|p| p == "powershell.exe",
            Urgency::Normal,
            None,
            temp,
        )
        .unwrap();
        assert_eq!(plan.program, "powershell.exe");
        // The script is a fixed constant; the hostile-looking
        // path travels only in the environment.
        assert_eq!(plan.args.last().unwrap(), WINDOWS_PLAY_SCRIPT);
        assert!(!WINDOWS_PLAY_SCRIPT.contains("rm -rf"));
        assert_eq!(
            plan.env,
            vec![(
                "CRABBY_NOTIFICATION_SOUND_FILE".to_string(),
                temp.to_string_lossy().into_owned()
            )]
        );
    }

    #[test]
    fn silent_and_disabled_never_reach_a_player() {
        let mock = MockRunner::default();
        let mut e = engine(true, SoundOs::Linux, &["paplay"], mock.clone());
        let out = e.play_decision(
            &SoundDecision::Silent("per-app sound off".into()),
            Urgency::Critical,
            10_000,
        );
        assert_eq!(out, SoundOutcome::Silent("per-app sound off".into()));
        assert!(mock.plans.lock().unwrap().is_empty());

        let mock = MockRunner::default();
        let mut e = engine(false, SoundOs::Linux, &["paplay"], mock.clone());
        let out = e.play_decision(&SoundDecision::Play(None), Urgency::Normal, 10_000);
        assert_eq!(out, SoundOutcome::Disabled);
        assert!(mock.plans.lock().unwrap().is_empty());
        assert!(!e.capability_honest());
    }

    #[test]
    fn bursts_coalesce_and_critical_gets_the_short_window() {
        let mock = MockRunner::default();
        let mut e = engine(true, SoundOs::Linux, &["paplay"], mock.clone());
        let play = SoundDecision::Play(None);
        assert!(matches!(
            e.play_decision(&play, Urgency::Normal, 10_000),
            SoundOutcome::Played { .. }
        ));
        assert_eq!(
            e.play_decision(&play, Urgency::Normal, 10_100),
            SoundOutcome::Coalesced
        );
        // Critical bypasses the normal window but not its own.
        assert!(matches!(
            e.play_decision(&play, Urgency::Critical, 10_350),
            SoundOutcome::Played { .. }
        ));
        assert_eq!(
            e.play_decision(&play, Urgency::Critical, 10_400),
            SoundOutcome::Coalesced
        );
        assert!(matches!(
            e.play_decision(&play, Urgency::Normal, 11_300),
            SoundOutcome::Played { .. }
        ));
        assert_eq!(mock.plans.lock().unwrap().len(), 3);
        // Clock going backwards coalesces rather than storms.
        assert_eq!(
            e.play_decision(&play, Urgency::Normal, 5_000),
            SoundOutcome::Coalesced
        );
    }

    #[test]
    fn no_player_and_failure_are_honest_outcomes() {
        let mock = MockRunner::default();
        let mut e = engine(true, SoundOs::Linux, &[], mock);
        assert_eq!(
            e.play_decision(&SoundDecision::Play(None), Urgency::Normal, 0),
            SoundOutcome::NoPlayer
        );
        assert!(!e.capability_honest());

        let mock = MockRunner {
            fail: true,
            ..Default::default()
        };
        let mut e = engine(true, SoundOs::Linux, &["paplay"], mock);
        assert!(matches!(
            e.play_decision(&SoundDecision::Play(None), Urgency::Normal, 0),
            SoundOutcome::Failed(_)
        ));
        // A failed attempt still starts the coalesce window.
        assert_eq!(
            e.play_decision(&SoundDecision::Play(None), Urgency::Normal, 100),
            SoundOutcome::Coalesced
        );
    }

    #[test]
    fn env_kill_switch_parsing() {
        assert!(sound_enabled_for_env_value(None));
        assert!(sound_enabled_for_env_value(Some("on")));
        assert!(sound_enabled_for_env_value(Some("")));
        for off in ["off", "OFF", " off ", "0", "false", "no"] {
            assert!(!sound_enabled_for_env_value(Some(off)), "{off}");
        }
    }

    #[test]
    fn path_probe_refuses_slashes_and_relative_entries() {
        assert!(find_in_path("a/b").is_none());
        assert!(find_in_path("").is_none());
        assert!(find_in_path("crabby-definitely-not-a-player-xyz").is_none());
    }
}
