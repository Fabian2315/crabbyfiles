//! Playback state machine, queue, shuffle/repeat, and the audio
//! output seam.
//!
//! Two backends implement [`AudioOutput`]:
//! - [`crate::output::EngineOutput`]: real decoding (WAV/FLAC) to
//!   ALSA-direct / player-pipe / decode-only sinks; position comes
//!   from decoded samples accepted by the sink.
//! - [`StubOutput`]: demo catalog only; records commands, produces
//!   no sound, and labels itself a stub in the UI.
//!
//! When the backend reports a sample-tied position, `tick` uses it
//! instead of accumulating wall-clock dt; the stub path keeps the
//! dt clock so demo behavior is unchanged.

use crate::dsp::DspConfig;
use crate::library::Library;
use crate::playlist::RecentlyPlayed;
use crate::settings::{MediaSettings, OutputSink};
use crate::subtitles::SubtitleSelection;
use crate::track::Track;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PlaybackState {
    #[default]
    Stopped,
    Playing,
    Paused,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RepeatMode {
    #[default]
    Off,
    All,
    One,
}

impl RepeatMode {
    pub fn cycle(self) -> Self {
        match self {
            RepeatMode::Off => RepeatMode::All,
            RepeatMode::All => RepeatMode::One,
            RepeatMode::One => RepeatMode::Off,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RepeatMode::Off => "Repeat off",
            RepeatMode::All => "Repeat all",
            RepeatMode::One => "Repeat one",
        }
    }
}

/// Commands a decoder/output backend implements.
pub trait AudioOutput {
    /// Human label shown in the UI; a stub must say it is a stub,
    /// a real backend names its codec + sink.
    fn label(&self) -> String;
    fn is_real(&self) -> bool;
    fn start(&mut self, track: &Track);
    fn pause(&mut self);
    fn resume(&mut self);
    fn stop(&mut self);
    fn seek(&mut self, position_secs: f64);
    fn set_volume(&mut self, volume: f32);
    /// Sample-tied position when the backend decodes real audio.
    /// `None` = transport falls back to the dt clock (stub/demo).
    fn position_secs(&self) -> Option<f64> {
        None
    }
    /// Backend reached end of stream.
    fn finished(&self) -> bool {
        false
    }
    /// Backend error (unsupported codec, device failure, ...).
    fn error(&self) -> Option<String> {
        None
    }
    /// Min/max waveform peaks of the loaded track, when decoded.
    fn waveform(&self) -> Option<Vec<(f32, f32)>> {
        None
    }
    fn volume(&self) -> f32 {
        0.0
    }
    /// Push live DSP settings (EQ/normalize/speed/crossfade/
    /// gapless/sleep fade) to the output chain.
    fn set_dsp(&mut self, _config: &DspConfig) {}
    /// Output sink preference (applies from next load).
    fn set_sink(&mut self, _pref: OutputSink) {}
    /// Arm (or clear) the next track for gapless/crossfade
    /// transition. The backend pre-opens it; on transition
    /// [`Self::take_advanced`] reports true once.
    fn preload_next(&mut self, _track: Option<&Track>) {}
    /// True once after the backend auto-advanced into the
    /// preloaded track (gapless/crossfade), so the player
    /// can move its cursor without restarting output.
    fn take_advanced(&mut self) -> bool {
        false
    }
}

/// The two output backends the player can hold.
pub enum OutputBackend {
    Stub(StubOutput),
    Engine(Box<crate::output::EngineOutput>),
}

impl AudioOutput for OutputBackend {
    fn label(&self) -> String {
        match self {
            OutputBackend::Stub(o) => o.label(),
            OutputBackend::Engine(o) => o.label(),
        }
    }
    fn is_real(&self) -> bool {
        match self {
            OutputBackend::Stub(o) => o.is_real(),
            OutputBackend::Engine(o) => o.is_real(),
        }
    }
    fn start(&mut self, track: &Track) {
        match self {
            OutputBackend::Stub(o) => o.start(track),
            OutputBackend::Engine(o) => o.start(track),
        }
    }
    fn pause(&mut self) {
        match self {
            OutputBackend::Stub(o) => o.pause(),
            OutputBackend::Engine(o) => o.pause(),
        }
    }
    fn resume(&mut self) {
        match self {
            OutputBackend::Stub(o) => o.resume(),
            OutputBackend::Engine(o) => o.resume(),
        }
    }
    fn stop(&mut self) {
        match self {
            OutputBackend::Stub(o) => o.stop(),
            OutputBackend::Engine(o) => o.stop(),
        }
    }
    fn seek(&mut self, position_secs: f64) {
        match self {
            OutputBackend::Stub(o) => o.seek(position_secs),
            OutputBackend::Engine(o) => o.seek(position_secs),
        }
    }
    fn set_volume(&mut self, volume: f32) {
        match self {
            OutputBackend::Stub(o) => o.set_volume(volume),
            OutputBackend::Engine(o) => o.set_volume(volume),
        }
    }
    fn position_secs(&self) -> Option<f64> {
        match self {
            OutputBackend::Stub(o) => o.position_secs(),
            OutputBackend::Engine(o) => o.position_secs(),
        }
    }
    fn finished(&self) -> bool {
        match self {
            OutputBackend::Stub(o) => o.finished(),
            OutputBackend::Engine(o) => o.finished(),
        }
    }
    fn error(&self) -> Option<String> {
        match self {
            OutputBackend::Stub(o) => o.error(),
            OutputBackend::Engine(o) => o.error(),
        }
    }
    fn waveform(&self) -> Option<Vec<(f32, f32)>> {
        match self {
            OutputBackend::Stub(o) => o.waveform(),
            OutputBackend::Engine(o) => o.waveform(),
        }
    }
    fn volume(&self) -> f32 {
        match self {
            OutputBackend::Stub(o) => o.volume(),
            OutputBackend::Engine(o) => o.volume(),
        }
    }
    fn set_dsp(&mut self, config: &DspConfig) {
        match self {
            OutputBackend::Stub(o) => o.set_dsp(config),
            OutputBackend::Engine(o) => o.set_dsp(config),
        }
    }
    fn set_sink(&mut self, pref: OutputSink) {
        match self {
            OutputBackend::Stub(o) => o.set_sink(pref),
            OutputBackend::Engine(o) => o.set_sink(pref),
        }
    }
    fn preload_next(&mut self, track: Option<&Track>) {
        match self {
            OutputBackend::Stub(o) => o.preload_next(track),
            OutputBackend::Engine(o) => o.preload_next(track),
        }
    }
    fn take_advanced(&mut self) -> bool {
        match self {
            OutputBackend::Stub(o) => o.take_advanced(),
            OutputBackend::Engine(o) => o.take_advanced(),
        }
    }
}

/// P1 output: records commands, produces no sound. Never presented
/// as real playback anywhere in the UI.
#[derive(Clone, Debug, Default)]
pub struct StubOutput {
    pub started: Vec<u64>,
    pub seeks: Vec<f64>,
    pub volume: f32,
    pub playing: bool,
    pub dsp: DspConfig,
    pub sink: OutputSink,
    pub preloaded_next: Option<u64>,
}

impl AudioOutput for StubOutput {
    fn label(&self) -> String {
        "Stub output - demo data, no audio".to_string()
    }
    fn is_real(&self) -> bool {
        false
    }
    fn start(&mut self, track: &Track) {
        self.started.push(track.id);
        self.playing = true;
    }
    fn pause(&mut self) {
        self.playing = false;
    }
    fn resume(&mut self) {
        self.playing = true;
    }
    fn stop(&mut self) {
        self.playing = false;
    }
    fn seek(&mut self, position_secs: f64) {
        self.seeks.push(position_secs);
    }
    fn set_volume(&mut self, volume: f32) {
        self.volume = volume;
    }
    fn volume(&self) -> f32 {
        self.volume
    }
    fn set_dsp(&mut self, config: &DspConfig) {
        self.dsp = *config;
    }
    fn set_sink(&mut self, pref: OutputSink) {
        self.sink = pref;
    }
    fn preload_next(&mut self, track: Option<&Track>) {
        self.preloaded_next = track.map(|t| t.id);
    }
}

/// Deterministic xorshift64* — shuffle must be reproducible in tests
/// and must not need a rand dependency (ADR 0002). Seed it from the
/// clock in the app, fixed in tests.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

/// Queue + transport. The queue holds track ids in *play order*;
/// `order` maps play position -> queue index so toggling shuffle
/// never loses the original queue or the current track.
pub struct Player {
    pub state: PlaybackState,
    pub queue: Vec<u64>,
    order: Vec<usize>,
    /// Index into `order` (play position), if anything is loaded.
    cursor: Option<usize>,
    pub position_secs: f64,
    pub shuffle: bool,
    pub repeat: RepeatMode,
    pub volume: f32,
    pub muted: bool,
    /// Played track ids, oldest first; powers shuffle-aware previous.
    history: Vec<u64>,
    pub subtitles: SubtitleSelection,
    /// Leap-3 settings (speed/crossfade/EQ/normalize/sleep/
    /// subtitle prefs) — one validated object shared with the
    /// Settings view, persistence and agent verbs.
    pub settings: MediaSettings,
    /// A-B loop points (secs) for the current track.
    pub ab_loop: Option<(f64, f64)>,
    /// Sleep timer remaining (secs of playing time); `None`
    /// = off. Counts down only while Playing.
    pub sleep_remaining_secs: Option<f64>,
    pub output: OutputBackend,
    rng: Rng,
}

/// Queue bound, matching the persistence cap: a queue past
/// it would silently lose its tail on save, so play/restore
/// window around the start/current track (as the agent
/// already did) and enqueue refuses past it.
pub const MAX_QUEUE_ENTRIES: usize = crate::persist::MAX_QUEUE_ENTRIES;

/// Window `ids` to the queue cap around `focus` (clamped),
/// returning the window and the adjusted focus index.
fn window_queue(ids: Vec<u64>, focus: usize) -> (Vec<u64>, usize) {
    if ids.len() <= MAX_QUEUE_ENTRIES {
        return (ids, focus);
    }
    let focus = focus.min(ids.len() - 1);
    let begin = focus
        .saturating_sub(MAX_QUEUE_ENTRIES / 2)
        .min(ids.len() - MAX_QUEUE_ENTRIES);
    (
        ids[begin..begin + MAX_QUEUE_ENTRIES].to_vec(),
        focus - begin,
    )
}

/// Play-history bound: previous-track walking needs recent
/// entries, not an ever-growing Vec over a long session
/// (repeat-all overnight pushed one entry per track forever).
pub const MAX_PLAY_HISTORY: usize = 1024;

impl Default for Player {
    fn default() -> Self {
        Self::new(0xC0FF_EE15_600D_F00D)
    }
}

impl Player {
    pub fn new(shuffle_seed: u64) -> Self {
        Self {
            state: PlaybackState::Stopped,
            queue: Vec::new(),
            order: Vec::new(),
            cursor: None,
            position_secs: 0.0,
            shuffle: false,
            repeat: RepeatMode::Off,
            volume: 0.8,
            muted: false,
            history: Vec::new(),
            subtitles: SubtitleSelection::off(),
            settings: MediaSettings::default(),
            ab_loop: None,
            sleep_remaining_secs: None,
            output: OutputBackend::Stub(StubOutput::default()),
            rng: Rng::new(shuffle_seed),
        }
    }

    /// Player wired to the real decode engine (WAV/FLAC -> ALSA /
    /// pipe / decode-only). Demo catalogs keep the stub.
    pub fn with_engine(shuffle_seed: u64) -> Self {
        let mut player = Self::new(shuffle_seed);
        player.output = OutputBackend::Engine(Box::new(crate::output::EngineOutput::new()));
        player
    }

    pub fn current_id(&self) -> Option<u64> {
        self.cursor
            .and_then(|c| self.order.get(c))
            .and_then(|qi| self.queue.get(*qi))
            .copied()
    }

    fn push_history(&mut self, id: u64) {
        if self.history.last() == Some(&id) {
            return;
        }
        self.history.push(id);
        if self.history.len() > MAX_PLAY_HISTORY {
            let excess = self.history.len() - MAX_PLAY_HISTORY;
            self.history.drain(..excess);
        }
    }

    pub fn current<'a>(&self, library: &'a Library) -> Option<&'a Track> {
        self.current_id().and_then(|id| library.get(id))
    }

    /// Whole queue in play order (current first when restored),
    /// for session persistence.
    pub fn queue_in_play_order(&self) -> Vec<u64> {
        self.order
            .iter()
            .filter_map(|qi| self.queue.get(*qi).copied())
            .collect()
    }

    /// Upcoming ids in play order (after the cursor), for "Up next".
    /// Number of tracks after the cursor (no allocation).
    pub fn up_next_len(&self) -> usize {
        match self.cursor {
            Some(cursor) => self.order.len().saturating_sub(cursor.saturating_add(1)),
            None => 0,
        }
    }

    pub fn up_next(&self, limit: usize) -> Vec<u64> {
        let Some(cursor) = self.cursor else {
            return Vec::new();
        };
        self.order
            .iter()
            .skip(cursor.saturating_add(1))
            .take(limit)
            .filter_map(|qi| self.queue.get(*qi).copied())
            .collect()
    }

    /// Replace the queue and start at `start_index` (queue index).
    /// Unknown ids are kept in the queue but skipped when reached.
    pub fn play_queue(
        &mut self,
        library: &Library,
        ids: Vec<u64>,
        start_index: usize,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
    ) {
        let (ids, start_index) = window_queue(ids, start_index);
        self.queue = ids;
        self.rebuild_order(start_index);
        self.cursor = if self.order.is_empty() { None } else { Some(0) };
        self.history.clear();
        self.start_current(library, recent, now_secs);
    }

    /// Append to the queue ("Play next" inserts after
    /// current). Returns false at the queue cap instead of
    /// growing state a save would silently drop.
    pub fn enqueue(&mut self, id: u64, play_next: bool) -> bool {
        if self.queue.len() >= MAX_QUEUE_ENTRIES {
            return false;
        }
        self.queue.push(id);
        let qi = self.queue.len() - 1;
        if play_next {
            if let Some(cursor) = self.cursor {
                self.order
                    .insert(cursor.saturating_add(1).min(self.order.len()), qi);
                return true;
            }
        }
        self.order.push(qi);
        true
    }

    /// Restore a previously snapshotted queue (agent undo):
    /// play order is the queue order starting at `current_id`
    /// when present, playback paused so undo never surprises
    /// the user with sound. Position resets to the track start.
    pub fn restore_queue(&mut self, library: &Library, ids: Vec<u64>, current_id: Option<u64>) {
        self.stop();
        let focus = current_id
            .and_then(|id| ids.iter().position(|q| *q == id))
            .unwrap_or(0);
        let (ids, start) = window_queue(ids, focus);
        self.queue = ids;
        self.order = (0..self.queue.len()).collect();
        if start > 0 && start < self.queue.len() {
            self.order.rotate_left(start);
        }
        self.cursor = if self.order.is_empty() { None } else { Some(0) };
        self.history.clear();
        self.position_secs = 0.0;
        if self.cursor.is_some() {
            self.state = PlaybackState::Paused;
        }
        // Same default subtitle pick as starting playback, so a
        // restored/paused track shows its CC selection (and cue
        // at the restored position) without pressing play.
        self.subtitles = match self.current(library) {
            Some(track) => self.pick_subtitles(track),
            None => SubtitleSelection::off(),
        };
    }

    pub fn clear_queue(&mut self) {
        self.stop();
        self.queue.clear();
        self.order.clear();
        self.cursor = None;
        self.history.clear();
    }

    fn rebuild_order(&mut self, start_queue_index: usize) {
        self.order = (0..self.queue.len()).collect();
        if self.queue.is_empty() {
            return;
        }
        // Past-the-end start clamps to the last track in both
        // modes (shuffle already did; plain order silently
        // restarted at the first track).
        let start = start_queue_index.min(self.queue.len() - 1);
        if self.shuffle && self.order.len() > 1 {
            // Current track stays first; the rest shuffles behind it.
            self.order.retain(|qi| *qi != start);
            self.rng.shuffle(&mut self.order);
            self.order.insert(0, start);
        } else if start > 0 {
            self.order.rotate_left(start);
        }
    }

    pub fn set_shuffle(&mut self, on: bool) {
        if self.shuffle == on {
            return;
        }
        self.shuffle = on;
        let current_qi = self
            .cursor
            .and_then(|c| self.order.get(c).copied())
            .unwrap_or(0);
        // Rebuild around the current track, keeping it at the cursor.
        let cursor = self.cursor.unwrap_or(0);
        let played: Vec<usize> = self.order.iter().take(cursor).copied().collect();
        // Hash set, not Vec::contains per queue entry:
        // toggling shuffle mid-queue was O(queue^2).
        let played_set: std::collections::HashSet<usize> = played.iter().copied().collect();
        let mut rest: Vec<usize> = (0..self.queue.len())
            .filter(|qi| *qi != current_qi && !played_set.contains(qi))
            .collect();
        if on {
            self.rng.shuffle(&mut rest);
        }
        self.order = played;
        if !self.queue.is_empty() {
            self.order.push(current_qi);
        }
        self.order.extend(rest);
        self.cursor = if self.queue.is_empty() {
            None
        } else {
            Some(cursor.min(self.order.len() - 1))
        };
    }

    fn start_current(
        &mut self,
        library: &Library,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
    ) -> bool {
        // Skip ids that no longer resolve in the library.
        while let Some(id) = self.current_id() {
            if let Some(track) = library.get(id) {
                self.position_secs = 0.0;
                self.ab_loop = None;
                self.state = PlaybackState::Playing;
                self.output.start(track);
                self.push_dsp();
                self.subtitles = self.pick_subtitles(track);
                self.push_history(id);
                recent.record(id, now_secs);
                self.arm_next(library);
                return true;
            }
            // Unresolvable: advance or stop.
            match self.cursor {
                Some(c) if c + 1 < self.order.len() => self.cursor = Some(c + 1),
                _ => break,
            }
        }
        self.state = PlaybackState::Stopped;
        self.position_secs = 0.0;
        self.output.stop();
        false
    }

    fn dsp_config(&self) -> DspConfig {
        DspConfig {
            eq_enabled: self.settings.eq_enabled,
            eq_gains_db: if self.settings.eq_preset == crate::settings::EqPreset::Custom {
                self.settings.eq_gains_db
            } else {
                self.settings.eq_preset.gains_db()
            },
            normalize: self.settings.normalize,
            normalize_preamp_db: self.settings.normalize_preamp_db,
            speed: self.settings.playback_speed,
            crossfade_secs: self.settings.crossfade_secs,
            gapless: self.settings.gapless,
            sleep_remaining_secs: self.sleep_remaining_secs,
        }
    }

    fn push_dsp(&mut self) {
        let config = self.dsp_config();
        self.output.set_dsp(&config);
        self.output.set_sink(self.settings.output_sink);
    }

    /// Id the transport will move to at end-of-track.
    fn next_id(&self) -> Option<u64> {
        if self.repeat == RepeatMode::One {
            return self.current_id();
        }
        let cursor = self.cursor?;
        if cursor + 1 < self.order.len() {
            return self
                .order
                .get(cursor + 1)
                .and_then(|qi| self.queue.get(*qi))
                .copied();
        }
        if self.repeat == RepeatMode::All && !self.order.is_empty() {
            return self
                .order
                .first()
                .and_then(|qi| self.queue.get(*qi))
                .copied();
        }
        None
    }

    /// Arm the backend's gapless/crossfade preload with the
    /// next track (or clear it when neither is enabled).
    fn arm_next(&mut self, library: &Library) {
        let armed = if self.settings.gapless || self.settings.crossfade_secs > 0.0 {
            self.next_id().and_then(|id| library.get(id))
        } else {
            None
        };
        self.output.preload_next(armed);
    }

    /// Backend auto-advanced into the preloaded track:
    /// move the cursor to match without restarting output.
    fn handle_backend_advanced(
        &mut self,
        library: &Library,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
    ) -> bool {
        if self.repeat != RepeatMode::One {
            match self.cursor {
                Some(c) if c + 1 < self.order.len() => self.cursor = Some(c + 1),
                _ if self.repeat == RepeatMode::All && !self.order.is_empty() => {
                    self.cursor = Some(0)
                }
                _ => return false,
            }
        }
        self.ab_loop = None;
        self.state = PlaybackState::Playing;
        if let Some(track) = self.current(library).cloned() {
            self.subtitles = self.pick_subtitles(&track);
            self.push_history(track.id);
            recent.record(track.id, now_secs);
        }
        // A forged backend position must not poison the
        // transport (progress/seek would lie or stall).
        self.position_secs = self
            .output
            .position_secs()
            .filter(|p| p.is_finite() && *p >= 0.0)
            .unwrap_or(0.0);
        self.arm_next(library);
        true
    }

    fn pick_subtitles(&self, track: &Track) -> SubtitleSelection {
        SubtitleSelection::auto_with_prefs(
            &track.subtitles,
            &self.settings.subtitle_lang,
            self.settings.subtitles_forced_only,
            self.settings.subtitles_prefer_hi,
        )
    }

    /// Start the restored (paused) current track at its
    /// restored position. Used for autoplay-on-launch;
    /// returns false when there is no current track.
    pub fn start_restored(
        &mut self,
        library: &Library,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
    ) -> bool {
        let Some(track) = self.current(library).cloned() else {
            return false;
        };
        self.output.start(&track);
        self.output.seek(self.position_secs);
        self.state = PlaybackState::Playing;
        self.push_history(track.id);
        recent.record(track.id, now_secs);
        self.push_dsp();
        self.arm_next(library);
        true
    }

    pub fn pause(&mut self) {
        if self.state == PlaybackState::Playing {
            self.state = PlaybackState::Paused;
            self.output.pause();
        }
    }

    pub fn resume(&mut self) {
        if self.state == PlaybackState::Paused {
            self.state = PlaybackState::Playing;
            self.output.resume();
        }
    }

    pub fn toggle(&mut self, library: &Library, recent: &mut RecentlyPlayed, now_secs: u64) {
        match self.state {
            PlaybackState::Playing => self.pause(),
            PlaybackState::Paused => self.resume(),
            PlaybackState::Stopped => {
                if self.cursor.is_some() {
                    self.start_current(library, recent, now_secs);
                }
            }
        }
    }

    pub fn stop(&mut self) {
        self.state = PlaybackState::Stopped;
        self.position_secs = 0.0;
        self.output.stop();
    }

    /// Seek within the current track, clamped to [0, duration].
    /// Unknown duration: clamp at 0 only. Seeking to the exact end
    /// while playing triggers end-of-track on the next tick.
    /// A non-finite position (NaN/inf from a corrupt saved
    /// state or a bad caller) seeks to 0 instead of poisoning
    /// the transport; a non-finite duration is treated as
    /// unknown (clamp would panic on a NaN bound).
    pub fn seek(&mut self, library: &Library, position_secs: f64) {
        let duration = self
            .current(library)
            .and_then(|t| t.duration_secs)
            .filter(|d| d.is_finite() && *d >= 0.0)
            .unwrap_or(f64::INFINITY);
        self.position_secs = if position_secs.is_finite() {
            position_secs.clamp(0.0, duration)
        } else {
            0.0
        };
        self.output.seek(self.position_secs);
        // Seek cancels any in-progress crossfade in the
        // backend; re-arm the gapless/crossfade preload.
        self.arm_next(library);
    }

    pub fn seek_by(&mut self, library: &Library, delta_secs: f64) {
        self.seek(library, self.position_secs + delta_secs);
    }

    pub fn next(&mut self, library: &Library, recent: &mut RecentlyPlayed, now_secs: u64) -> bool {
        let Some(cursor) = self.cursor else {
            return false;
        };
        if cursor + 1 < self.order.len() {
            self.cursor = Some(cursor + 1);
            return self.start_current(library, recent, now_secs);
        }
        if self.repeat == RepeatMode::All && !self.order.is_empty() {
            self.cursor = Some(0);
            return self.start_current(library, recent, now_secs);
        }
        self.stop();
        false
    }

    /// Previous: restart the track if >3s in (standard player
    /// behavior), else step back through actual play history.
    pub fn previous(
        &mut self,
        library: &Library,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
    ) -> bool {
        // Nothing loaded (or the current id no longer
        // resolves): there is no previous/restart to claim.
        // The fallthrough seek(0) used to report success
        // for an empty player.
        if self.current(library).is_none() {
            return false;
        }
        if self.position_secs > 3.0 {
            self.seek(library, 0.0);
            if self.state == PlaybackState::Stopped {
                self.state = PlaybackState::Paused;
            }
            return true;
        }
        // History's last entry is the current track; step to the one
        // before it and reposition the cursor to match.
        if self.history.len() >= 2 {
            // Peek first: popping the current entry before
            // knowing the target is still queued destroyed
            // history on a miss.
            let target = self.history[self.history.len() - 2];
            if let Some(pos) = self
                .order
                .iter()
                .position(|qi| self.queue.get(*qi) == Some(&target))
            {
                self.cursor = Some(pos);
                // start_current re-pushes history only if different;
                // pop both so it records cleanly.
                self.history.pop();
                self.history.pop();
                return self.start_current(library, recent, now_secs);
            }
        }
        self.seek(library, 0.0);
        true
    }

    /// Advance the clock. With a real backend, position comes from
    /// decoded samples and end-of-track from the engine; with the
    /// stub, dt accumulates as before. Returns true when the
    /// current track changed or playback ended/stopped on error.
    pub fn tick(
        &mut self,
        library: &Library,
        dt_secs: f64,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
    ) -> bool {
        if self.state != PlaybackState::Playing {
            return false;
        }
        // Sleep timer counts playing time; expiry pauses (the
        // fade gain for the sink chain is dsp::sleep_fade_gain).
        if let Some(remaining) = self.sleep_remaining_secs {
            if !remaining.is_finite() {
                // Forged NaN timer: clear it instead of sticking
                // at zero effective volume and never pausing.
                self.sleep_remaining_secs = None;
            } else if dt_secs.is_finite() && dt_secs > 0.0 {
                let left = remaining - dt_secs;
                if left <= 0.0 {
                    self.sleep_remaining_secs = None;
                    self.pause();
                    return true;
                }
                self.sleep_remaining_secs = Some(left);
            }
        }
        // Gapless/crossfade: the backend already switched
        // into the preloaded track; sync the cursor.
        if self.output.take_advanced() {
            return self.handle_backend_advanced(library, recent, now_secs);
        }
        // Backend error (e.g. Opus not synthesized, device failure):
        // stop rather than churn through the queue.
        if self.output.error().is_some() {
            self.state = PlaybackState::Stopped;
            return true;
        }
        if let Some(pos) = self.output.position_secs() {
            if !pos.is_finite() || pos < 0.0 {
                return false;
            }
            self.position_secs = pos;
            let duration = self
                .current(library)
                .and_then(|t| t.duration_secs)
                .filter(|d| d.is_finite() && *d >= 0.0);
            let ended = self.output.finished() || duration.map(|d| pos >= d).unwrap_or(false);
            if !ended {
                return false;
            }
            return self.handle_end_of_track(library, recent, now_secs, 0.0);
        }
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return false;
        }
        // Settings are a public field: a forged NaN/negative
        // speed bypassing validated() turned position NaN
        // (instant end-of-track skip) or rewound it. Tick
        // with the validated speed and a sanitised position.
        if !self.position_secs.is_finite() || self.position_secs < 0.0 {
            self.position_secs = 0.0;
        }
        let speed = self.settings.clone().validated().playback_speed;
        self.position_secs += dt_secs * f64::from(speed);
        if let Some((a, b)) = self.ab_loop {
            if self.position_secs >= b {
                self.seek(library, a);
                return false;
            }
        }
        // NaN/negative/inf duration is unknown, not
        // already-ended: position < NaN is false, so an
        // unfiltered duration ended the track on first tick.
        let Some(duration) = self
            .current(library)
            .and_then(|t| t.duration_secs)
            .filter(|d| d.is_finite() && *d >= 0.0)
        else {
            return false; // unknown duration: plays until user acts
        };
        if self.position_secs < duration {
            return false;
        }
        let overflow = self.position_secs - duration;
        self.handle_end_of_track(library, recent, now_secs, overflow)
    }

    fn handle_end_of_track(
        &mut self,
        library: &Library,
        recent: &mut RecentlyPlayed,
        now_secs: u64,
        overflow: f64,
    ) -> bool {
        match self.repeat {
            RepeatMode::One => {
                self.position_secs = 0.0;
                if let Some(track) = self.current(library) {
                    let track = track.clone();
                    self.output.start(&track);
                    recent.record(track.id, now_secs);
                }
                true
            }
            _ => {
                let advanced = self.next(library, recent, now_secs);
                if advanced && self.state == PlaybackState::Playing && overflow > 0.0 {
                    // Carry the overshoot into the next track (stub
                    // clock only; the engine starts at sample 0).
                    self.position_secs = overflow.min(
                        self.current(library)
                            .and_then(|t| t.duration_secs)
                            .filter(|d| d.is_finite() && *d >= 0.0)
                            .unwrap_or(overflow),
                    );
                }
                true
            }
        }
    }

    pub fn set_volume(&mut self, volume: f32) {
        // NaN/inf (corrupt saved state, bad caller) fall back
        // to the default volume; clamp(NaN) would stay NaN.
        self.volume = if volume.is_finite() {
            volume.clamp(0.0, 1.0)
        } else {
            crate::persist::DEFAULT_VOLUME
        };
        if self.volume > 0.0 {
            self.muted = false;
        }
        self.output
            .set_volume(if self.muted { 0.0 } else { self.volume });
    }

    pub fn toggle_mute(&mut self) {
        self.muted = !self.muted;
        self.output
            .set_volume(if self.muted { 0.0 } else { self.volume });
    }

    /// Apply validated settings; arms/clears the sleep timer
    /// from `sleep_timer_mins` and re-picks subtitles for the
    /// current track under the new language preference.
    pub fn apply_settings(&mut self, library: &Library, settings: MediaSettings) {
        self.settings = settings.validated();
        self.sleep_remaining_secs = if self.settings.sleep_timer_mins > 0 {
            Some(f64::from(self.settings.sleep_timer_mins) * 60.0)
        } else {
            None
        };
        if let Some(track) = self.current(library).cloned() {
            self.subtitles = self.pick_subtitles(&track);
        }
        self.push_dsp();
        self.arm_next(library);
    }

    pub fn set_speed(&mut self, speed: f32) {
        self.settings.playback_speed = speed;
        self.settings = self.settings.clone().validated();
        self.push_dsp();
    }

    /// Set/clear the A-B loop. Invalid ranges (non-finite,
    /// b <= a) clear it and return false.
    pub fn set_ab_loop(&mut self, a: Option<f64>, b: Option<f64>) -> bool {
        match (a, b) {
            (Some(a), Some(b)) if a.is_finite() && b.is_finite() && a >= 0.0 && b > a => {
                self.ab_loop = Some((a, b));
                true
            }
            _ => {
                self.ab_loop = None;
                false
            }
        }
    }

    /// Effective sink volume: user volume x sleep fade.
    pub fn effective_volume(&self) -> f32 {
        if self.muted {
            return 0.0;
        }
        let fade = self
            .sleep_remaining_secs
            .filter(|r| r.is_finite())
            .map(|r| crate::dsp::sleep_fade_gain(r, 10.0))
            .unwrap_or(1.0);
        let volume = if self.volume.is_finite() {
            self.volume.clamp(0.0, 1.0)
        } else {
            crate::persist::DEFAULT_VOLUME
        };
        volume * fade
    }

    /// 0.0..=1.0 progress, `None` when duration is unknown.
    pub fn progress(&self, library: &Library) -> Option<f32> {
        let duration = self.current(library)?.duration_secs?;
        if !duration.is_finite() || duration <= 0.0 || !self.position_secs.is_finite() {
            return None;
        }
        Some((self.position_secs / duration).clamp(0.0, 1.0) as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn library_with(durations: &[f64]) -> (Library, Vec<u64>) {
        let mut lib = Library::new();
        let mut ids = Vec::new();
        for (i, d) in durations.iter().enumerate() {
            let mut t = Track::from_path(0, PathBuf::from(format!("/m/track{i}.mp3")), 1).unwrap();
            t.duration_secs = Some(*d);
            ids.push(lib.insert(t));
        }
        (lib, ids)
    }

    #[test]
    fn non_finite_seek_and_volume_fall_back_to_defaults() {
        let (lib, ids) = library_with(&[10.0]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1);
        p.play_queue(&lib, ids, 0, &mut recent, 1000);
        p.seek(&lib, 5.0);
        assert_eq!(p.position_secs, 5.0);
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            p.seek(&lib, bad);
            assert_eq!(p.position_secs, 0.0, "seek {bad}");
            p.seek(&lib, 5.0);
            p.seek_by(&lib, bad);
            assert_eq!(p.position_secs, 0.0, "seek_by {bad}");
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            p.set_volume(bad);
            assert_eq!(p.volume, crate::persist::DEFAULT_VOLUME, "volume {bad}");
        }
        p.set_volume(2.0);
        assert_eq!(p.volume, 1.0);
        p.set_volume(-1.0);
        assert_eq!(p.volume, 0.0);
    }

    #[test]
    fn play_pause_seek_tick_and_end_of_queue() {
        let (lib, ids) = library_with(&[10.0, 20.0]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(42);
        p.play_queue(&lib, ids.clone(), 0, &mut recent, 1000);
        assert_eq!(p.state, PlaybackState::Playing);
        assert_eq!(p.current_id(), Some(ids[0]));
        assert!(!p.output.is_real()); // stub must stay honest

        p.tick(&lib, 4.0, &mut recent, 1004);
        assert_eq!(p.position_secs, 4.0);
        p.pause();
        p.tick(&lib, 4.0, &mut recent, 1008);
        assert_eq!(p.position_secs, 4.0); // paused: no advance
        p.resume();
        p.seek(&lib, 999.0);
        assert_eq!(p.position_secs, 10.0); // clamped to duration
        p.seek_by(&lib, -30.0);
        assert_eq!(p.position_secs, 0.0);

        // Run past the end: advances to track 2 with overshoot.
        p.seek(&lib, 9.0);
        assert!(p.tick(&lib, 2.5, &mut recent, 1010));
        assert_eq!(p.current_id(), Some(ids[1]));
        assert_eq!(p.position_secs, 1.5);

        // End of queue with repeat off: stops.
        p.seek(&lib, 19.0);
        assert!(p.tick(&lib, 2.0, &mut recent, 1012));
        assert_eq!(p.state, PlaybackState::Stopped);
        assert_eq!(recent.play_count(ids[0]), 1);
    }

    #[test]
    fn repeat_one_and_all() {
        let (lib, ids) = library_with(&[5.0, 5.0]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(7);
        p.repeat = RepeatMode::One;
        p.play_queue(&lib, ids.clone(), 0, &mut recent, 0);
        p.tick(&lib, 6.0, &mut recent, 6);
        assert_eq!(p.current_id(), Some(ids[0]));
        assert_eq!(p.position_secs, 0.0);

        p.repeat = RepeatMode::All;
        p.next(&lib, &mut recent, 10);
        assert_eq!(p.current_id(), Some(ids[1]));
        p.next(&lib, &mut recent, 11); // wraps
        assert_eq!(p.current_id(), Some(ids[0]));
    }

    #[test]
    fn shuffle_keeps_current_first_and_covers_queue() {
        let (lib, ids) = library_with(&[60.0; 8]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1234);
        p.shuffle = true;
        p.play_queue(&lib, ids.clone(), 3, &mut recent, 0);
        assert_eq!(p.current_id(), Some(ids[3]));
        let mut seen = vec![ids[3]];
        seen.extend(p.up_next(20));
        seen.sort_unstable();
        let mut all = ids.clone();
        all.sort_unstable();
        assert_eq!(seen, all); // permutation, no loss/dupe

        // Deterministic for a fixed seed.
        let mut p2 = Player::new(1234);
        p2.shuffle = true;
        p2.play_queue(&lib, ids.clone(), 3, &mut recent, 0);
        assert_eq!(p.up_next(20), p2.up_next(20));
    }

    #[test]
    fn previous_restarts_then_walks_history() {
        let (lib, ids) = library_with(&[60.0, 60.0, 60.0]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(9);
        p.play_queue(&lib, ids.clone(), 0, &mut recent, 0);
        p.next(&lib, &mut recent, 1);
        p.next(&lib, &mut recent, 2);
        assert_eq!(p.current_id(), Some(ids[2]));
        p.seek(&lib, 30.0);
        p.previous(&lib, &mut recent, 3); // >3s: restart
        assert_eq!(p.current_id(), Some(ids[2]));
        assert_eq!(p.position_secs, 0.0);
        p.previous(&lib, &mut recent, 4); // history back
        assert_eq!(p.current_id(), Some(ids[1]));
    }

    #[test]
    fn volume_mute_and_unknown_duration() {
        let mut lib = Library::new();
        let t = Track::from_path(0, PathBuf::from("/m/live.mp3"), 1).unwrap();
        let id = lib.insert(t);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1);
        p.play_queue(&lib, vec![id], 0, &mut recent, 0);
        p.tick(&lib, 3600.0, &mut recent, 3600);
        assert_eq!(p.state, PlaybackState::Playing); // never auto-ends
        assert_eq!(p.progress(&lib), None);
        p.set_volume(2.0);
        assert_eq!(p.volume, 1.0);
        p.toggle_mute();
        assert_eq!(p.output.volume(), 0.0);
        p.toggle_mute();
        assert_eq!(p.output.volume(), 1.0);
    }

    #[test]
    fn speed_ab_loop_and_sleep_timer() {
        let (lib, ids) = library_with(&[100.0]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(3);
        p.play_queue(&lib, ids, 0, &mut recent, 0);
        p.set_speed(2.0);
        p.tick(&lib, 5.0, &mut recent, 5);
        assert_eq!(p.position_secs, 10.0);
        p.set_speed(f32::NAN);
        assert_eq!(p.settings.playback_speed, 1.0);
        assert!(p.set_ab_loop(Some(10.0), Some(12.0)));
        p.seek(&lib, 11.5);
        p.tick(&lib, 1.0, &mut recent, 6);
        assert_eq!(p.position_secs, 10.0);
        assert!(!p.set_ab_loop(Some(12.0), Some(10.0)));
        assert_eq!(p.ab_loop, None);
        let mut s = MediaSettings::default();
        s.sleep_timer_mins = 1;
        p.apply_settings(&lib, s);
        assert_eq!(p.sleep_remaining_secs, Some(60.0));
        p.tick(&lib, 61.0, &mut recent, 67);
        assert_eq!(p.state, PlaybackState::Paused);
        assert_eq!(p.sleep_remaining_secs, None);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    use std::path::PathBuf;
    fn lib_with(durations: &[Option<f64>]) -> (Library, Vec<u64>) {
        let mut lib = Library::new();
        let mut ids = Vec::new();
        for (i, d) in durations.iter().enumerate() {
            let mut t = Track::from_path(0, PathBuf::from(format!("/m/p{i}.mp3")), 1).unwrap();
            t.duration_secs = *d;
            ids.push(lib.insert(t));
        }
        (lib, ids)
    }
    #[test]
    fn proof15_start_index_clamps_and_invalid_duration_never_ends_track() {
        let (lib, ids) = lib_with(&[Some(10.0), Some(10.0), Some(10.0)]);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1);
        p.play_queue(&lib, ids.clone(), 99, &mut recent, 0);
        assert_eq!(
            p.current_id(),
            Some(ids[2]),
            "start_index past end must clamp to last"
        );
        // NaN/negative duration is unknown, not already-ended.
        for bad in [f64::NAN, -5.0, f64::INFINITY] {
            let (lib, ids) = lib_with(&[Some(bad), Some(10.0)]);
            let mut p = Player::new(1);
            p.play_queue(&lib, ids.clone(), 0, &mut recent, 0);
            p.tick(&lib, 1.0, &mut recent, 1);
            assert_eq!(
                p.current_id(),
                Some(ids[0]),
                "duration {bad} ended the track"
            );
            assert_eq!(p.state, PlaybackState::Playing);
        }
        // A forged NaN sleep timer clears instead of sticking
        // at zero effective volume forever.
        let (lib, ids) = lib_with(&[Some(100.0)]);
        let mut p = Player::new(1);
        p.play_queue(&lib, ids, 0, &mut recent, 0);
        p.sleep_remaining_secs = Some(f64::NAN);
        p.tick(&lib, 1.0, &mut recent, 1);
        assert_eq!(p.sleep_remaining_secs, None);
        assert!(p.effective_volume() > 0.0);
    }
    #[test]
    fn proof15_history_is_bounded_and_previous_keeps_it_on_miss() {
        let durations = vec![Some(60.0); 4];
        let (lib, ids) = lib_with(&durations);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1);
        p.repeat = RepeatMode::All;
        p.play_queue(&lib, ids.clone(), 0, &mut recent, 0);
        for i in 0..3000 {
            p.next(&lib, &mut recent, i);
        }
        assert!(
            p.history.len() <= 1024,
            "history grew to {}",
            p.history.len()
        );
        // Previous still walks back after the cap.
        let cur = p.current_id();
        assert!(p.previous(&lib, &mut recent, 9999));
        assert_ne!(p.current_id(), cur);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    use std::path::PathBuf;
    fn lib_n(n: usize) -> (Library, Vec<u64>) {
        let mut lib = Library::new();
        let mut ids = Vec::new();
        for i in 0..n {
            let mut t = Track::from_path(0, PathBuf::from(format!("/m/{i}.mp3")), 1).unwrap();
            t.duration_secs = Some(60.0);
            ids.push(lib.insert(t));
        }
        (lib, ids)
    }
    #[test]
    fn proof24_queue_is_capped_windowed_and_enqueue_refuses() {
        let (lib, ids) = lib_n(3);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1);
        // A queue far past the persistence cap windows around
        // the start track instead of retaining (then silently
        // losing on save) the whole list.
        let big: Vec<u64> = (0..50_000u64).collect();
        p.play_queue(&lib, big, 49_999, &mut recent, 0);
        assert!(p.queue.len() <= 10_000, "queue {}", p.queue.len());
        assert!(p.queue.contains(&49_999), "start track windowed out");
        // Restore likewise, keeping the current track.
        let big: Vec<u64> = (0..50_000u64).collect();
        p.restore_queue(&lib, big, Some(49_999));
        assert!(p.queue.len() <= 10_000, "restored {}", p.queue.len());
        assert_eq!(p.current_id(), Some(49_999));
        // Enqueue at the cap refuses instead of growing past it.
        p.queue = vec![ids[0]; 10_000];
        p.order = (0..10_000).collect();
        p.cursor = Some(0);
        assert!(!p.enqueue(ids[1], false), "enqueue past cap claimed ok");
        assert_eq!(p.queue.len(), 10_000);
    }
    #[test]
    fn proof24_tick_forged_speed_and_position_do_not_poison() {
        let (lib, ids) = lib_n(2);
        let mut recent = RecentlyPlayed::default();
        let mut p = Player::new(1);
        p.play_queue(&lib, ids, 0, &mut recent, 0);
        // Public settings field bypasses validated(): a NaN
        // speed must not turn position NaN and stall forever.
        p.settings.playback_speed = f32::NAN;
        p.tick(&lib, 1.0, &mut recent, 1);
        assert!(p.position_secs.is_finite(), "position {}", p.position_secs);
        assert!(p.position_secs > 0.0);
        p.settings.playback_speed = -5.0;
        let before = p.position_secs;
        p.tick(&lib, 1.0, &mut recent, 2);
        assert!(p.position_secs >= before, "negative speed rewound");
        p.position_secs = f64::NAN;
        p.tick(&lib, 1.0, &mut recent, 3);
        assert!(p.position_secs.is_finite());
    }
}
