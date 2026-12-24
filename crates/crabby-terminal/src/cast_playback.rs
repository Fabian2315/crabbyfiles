//! Asciinema cast v2 playback planning (Leap-14).
//!
//! `recording.rs` writes and parses asciicast v2 and can compress
//! idle time. Playing one back is a different problem: a player
//! needs a seekable timeline (jump to 01:23 without replaying
//! ten minutes of output at 1×), a speed/idle policy mapping
//! recording time to playback time, frame coalescing (a build
//! log emits thousands of tiny output events per second; the
//! renderer wants ≤60 frames), marker chapters, and a safety
//! pass — a cast is untrusted input that may contain input
//! events (keystrokes, possibly passwords), OSC 52 clipboard
//! writes, and resize events with absurd geometry, none of which
//! a player may blindly replay into a live terminal.
//!
//! This module is the pure planner over `recording::CastEvent`:
//! - [`PlaybackPlan::build`] validates/sorts/clamps the timeline,
//!   builds a seek index (keyframes at resizes and at a bounded
//!   interval), and precomputes the time mapping.
//! - [`PlaybackPlan::seek`] returns what to replay to reach a
//!   target time: start from the nearest keyframe at or before
//!   it, then apply events up to it — as event index ranges, so
//!   the player owns the actual terminal. Keyframes here are
//!   *event indices*, not terminal-state snapshots: a seek
//!   starting at one is only a clean start if the player
//!   snapshots terminal state at keyframes itself, or replays
//!   from event 0. `from_keyframe: true` alone does not mean
//!   the screen state at `from_event` is reconstructible from
//!   the range that follows it.
//! - [`PlaybackPlan::frames`] coalesces output into frames at a
//!   target fps under speed + idle-cap policy.
//! - Safety audit counts input events, OSC 52 payloads, and
//!   out-of-range resizes without exposing their content.
//!
//! All arithmetic is checked/saturating; caps bound events,
//! duration, and frames. Summaries are counts only.

use crate::recording::{CastEvent, EventKind};

/// Max events planned.
pub const MAX_EVENTS: usize = 200_000;
/// Max recording duration modelled (24h in ms).
pub const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1000;
/// Max frames a plan will emit.
pub const MAX_FRAMES: usize = 200_000;
/// Max chapters (markers) retained.
pub const MAX_CHAPTERS: usize = 1024;
/// Largest single event payload planned; larger events
/// are dropped and reported via `truncated` (proof 13).
pub const MAX_EVENT_DATA_BYTES: usize = 1024 * 1024;
/// Aggregate retained event bytes (proof 17: 200k events
/// x 1 MiB each were all cloned and VT-scanned, ~195 GiB
/// of retained payload with `truncated` still false).
pub const MAX_TOTAL_EVENT_BYTES: usize = 32 * 1024 * 1024;
/// Geometry bounds for resize events.
pub const MAX_COLS: u32 = 1024;
pub const MAX_ROWS: u32 = 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlaybackPolicy {
    /// Speed multiplier ×100 (100 = 1.0×, 200 = 2×). Clamped 10..=1600.
    pub speed_x100: u32,
    /// Idle gaps longer than this are compressed to this (ms of
    /// recording time). 0 = no compression.
    pub idle_cap_ms: u64,
    /// Target frame rate for coalescing. Clamped 1..=240.
    pub fps: u32,
    /// Keyframe (event index, not a state snapshot — see
    /// [`SeekPlan::from_keyframe`]) at least every this many
    /// ms of recording time.
    pub keyframe_interval_ms: u64,
    /// Input events are never replayed unless the host opts in
    /// (they may contain passwords).
    pub replay_input: bool,
}

impl Default for PlaybackPolicy {
    fn default() -> Self {
        Self {
            speed_x100: 100,
            idle_cap_ms: 2_000,
            fps: 60,
            keyframe_interval_ms: 10_000,
            replay_input: false,
        }
    }
}

impl PlaybackPolicy {
    pub fn clamped(self) -> Self {
        Self {
            speed_x100: self.speed_x100.clamp(10, 1600),
            idle_cap_ms: self.idle_cap_ms.min(MAX_DURATION_MS),
            fps: self.fps.clamp(1, 240),
            keyframe_interval_ms: self.keyframe_interval_ms.clamp(100, MAX_DURATION_MS),
            replay_input: self.replay_input,
        }
    }
    /// Idle-capped delta, before speed scaling. Scaling
    /// accumulates remainders in `build`: dividing each
    /// delta independently collapsed 10s of 1ms events at
    /// 2x to a 0ms playback (proof 18).
    fn capped_delta(&self, delta_ms: u64) -> u64 {
        if self.idle_cap_ms > 0 {
            delta_ms.min(self.idle_cap_ms)
        } else {
            delta_ms
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Chapter {
    pub event_index: usize,
    pub time_ms: u64,
    /// Marker label, sanitised + capped (labels are shown in UI;
    /// controls stripped so a cast cannot spoof the player).
    pub label: String,
}

// Debug carries lengths only: marker labels are cast
// content (proof 17).
impl std::fmt::Debug for Chapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chapter")
            .field("event_index", &self.event_index)
            .field("time_ms", &self.time_ms)
            .field("label_len", &self.label.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SafetyAudit {
    pub input_events: usize,
    pub input_bytes: usize,
    pub osc52_payloads: usize,
    /// Output events whose OSC 52 audit scan was skipped
    /// past the aggregate audit-scan budget (proof 20):
    /// osc52_payloads is a lower bound when this is nonzero.
    pub osc52_unaudited_events: usize,
    pub bad_resizes: usize,
    pub out_of_order: usize,
    pub over_duration: usize,
    /// Events dropped by the per-event/aggregate caps
    /// (still audited above where countable) (proof 17).
    pub dropped_events: usize,
    /// Markers past the chapter cap (proof 17).
    pub chapters_dropped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeekPlan {
    /// Replay events `[from_event, to_event)` to reach the target.
    pub from_event: usize,
    pub to_event: usize,
    /// Geometry in effect at the target, if any resize seen.
    pub cols: Option<u32>,
    pub rows: Option<u32>,
    /// Playback-time position of the target.
    pub playback_ms: u64,
    /// Events inside `[from_event, to_event)` that must
    /// NOT be replayed (input, sensitive output, bad
    /// resizes): the range is an index span, not a licence
    /// to apply every event in it. Filter with
    /// [`PlaybackPlan::replayable`].
    pub skipped_events: usize,
    /// True when `from_event` is a keyframe index vs 0.
    /// Keyframes are event indices, not state snapshots:
    /// this is a clean start only if the player snapshotted
    /// terminal state at that index (or replays from 0);
    /// otherwise earlier output is missing from the range.
    pub from_keyframe: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub playback_ms: u64,
    /// Events `[from_event, to_event)` to apply for this frame.
    pub from_event: usize,
    pub to_event: usize,
    pub output_bytes: usize,
}

pub struct PlaybackPlan {
    events: Vec<CastEvent>,
    /// Per-event replayable verdict cached at build:
    /// seek/frames rescanned every event's bytes through
    /// the VT classifier on every call (proof 17).
    replayable: Vec<bool>,
    /// Playback time per event (parallel to events).
    playback_times: Vec<u64>,
    keyframes: Vec<usize>,
    /// Geometry in effect after each event (prefix table
    /// for O(log n) seek, proof 18).
    geometry_prefix: Vec<(Option<u32>, Option<u32>)>,
    /// `skipped_prefix[i]` = non-replayable events in
    /// `[0, i)`.
    skipped_prefix: Vec<usize>,
    chapters: Vec<Chapter>,
    policy: PlaybackPolicy,
    pub audit: SafetyAudit,
    pub duration_ms: u64,
    pub playback_duration_ms: u64,
    pub truncated: bool,
}

fn parse_resize(data: &str) -> Option<(u32, u32)> {
    // Canonical `COLSxROWS` only: `+80x24`, `080x24` and
    // spaced spellings are not asciicast resize data
    // (proof 13).
    let (c, r) = data.split_once('x')?;
    let canonical = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && !(s.len() > 1 && s.starts_with('0'))
    };
    if !canonical(c) || !canonical(r) {
        return None;
    }
    let cols: u32 = c.parse().ok()?;
    let rows: u32 = r.parse().ok()?;
    if (1..=MAX_COLS).contains(&cols) && (1..=MAX_ROWS).contains(&rows) {
        Some((cols, rows))
    } else {
        None
    }
}

fn count_osc52(data: &str) -> usize {
    // Count clipboard sequences by the shared VT
    // classification, not a byte pattern: the pattern
    // missed leading-zero spellings, C1 introducers,
    // kitty OSC 5522 and iTerm2 copy capture (proof
    // round 4). Payload content is never read out.
    // Limits raised to the event size: the default scan
    // caps would silently stop counting past 1 MiB /
    // 65536 sequences, under-reporting the audit.
    crate::vt::scan_with_limits(
        data.as_bytes(),
        crate::vt::ScanLimits {
            max_input_bytes: data.len(),
            max_string_bytes: data.len(),
            max_csi_param_bytes: data.len(),
            max_sequences: data.len().saturating_add(1),
        },
    )
    .sequences
    .iter()
    .filter(|seq| seq.kind == crate::vt::SequenceKind::Clipboard)
    .count()
}

fn replayable_event(e: &CastEvent, replay_input: bool) -> bool {
    match e.kind {
        EventKind::Input => replay_input,
        EventKind::Resize => parse_resize(&e.data).is_some(),
        EventKind::Output => {
            let report = crate::vt::scan(e.data.as_bytes());
            // A truncated scan has not seen the tail:
            // refuse rather than guess it is clean.
            !report.truncated_input && report.max_risk() < crate::vt::Risk::Sensitive
        }
        EventKind::Marker => true,
    }
}

impl PlaybackPlan {
    pub fn build(events: &[CastEvent], policy: PlaybackPolicy) -> Self {
        let policy = policy.clamped();
        let mut audit = SafetyAudit::default();
        let mut truncated = events.len() > MAX_EVENTS;
        let mut kept: Vec<CastEvent> = Vec::with_capacity(events.len().min(MAX_EVENTS));
        let mut last_time = 0u64;
        let mut retained_bytes = 0usize;
        // Aggregate audit-scan budget (proof 20): per-event
        // caps alone let dropped payload be VT-scanned
        // without bound (200k events x 1 MiB).
        let mut audit_scan_bytes = 0usize;
        for event in events.iter().take(MAX_EVENTS) {
            if event.time_ms < last_time {
                audit.out_of_order += 1;
            }
            // Audit before any drop (proof 17): oversized
            // and over-duration events are exactly the
            // hostile ones, and they were undercounted.
            // OSC52 counting is capped at the per-event
            // bound so a huge payload is not scanned whole.
            match event.kind {
                EventKind::Input => {
                    audit.input_events += 1;
                    audit.input_bytes = audit.input_bytes.saturating_add(event.data.len());
                }
                EventKind::Output => {
                    let scan_len = event.data.len().min(MAX_EVENT_DATA_BYTES);
                    if audit_scan_bytes.saturating_add(scan_len) > MAX_TOTAL_EVENT_BYTES {
                        audit.osc52_unaudited_events += 1;
                        truncated = true;
                    } else {
                        audit_scan_bytes += scan_len;
                        let mut end = scan_len;
                        while end > 0 && !event.data.is_char_boundary(end) {
                            end -= 1;
                        }
                        audit.osc52_payloads = audit
                            .osc52_payloads
                            .saturating_add(count_osc52(&event.data[..end]));
                    }
                }
                EventKind::Resize => {
                    if parse_resize(&event.data).is_none() {
                        audit.bad_resizes += 1;
                    }
                }
                EventKind::Marker => {}
            }
            if event.data.len() > MAX_EVENT_DATA_BYTES {
                // Never clone an unbounded payload into the
                // plan; the drop is reported (proof 13).
                truncated = true;
                audit.dropped_events += 1;
                continue;
            }
            if event.time_ms > MAX_DURATION_MS {
                // A dropped event is truncation, like every
                // other drop path (proof25).
                truncated = true;
                audit.over_duration += 1;
                audit.dropped_events += 1;
                continue;
            }
            if retained_bytes.saturating_add(event.data.len()) > MAX_TOTAL_EVENT_BYTES {
                truncated = true;
                audit.dropped_events += 1;
                continue;
            }
            retained_bytes += event.data.len();
            last_time = last_time.max(event.time_ms);
            kept.push(event.clone());
        }
        if events.len() > MAX_EVENTS {
            audit.dropped_events += events.len() - MAX_EVENTS;
            audit.osc52_unaudited_events += events.len() - MAX_EVENTS;
        }
        // Stable sort by time: players require monotonic time;
        // out-of-order input is counted above, not trusted.
        kept.sort_by_key(|e| e.time_ms);

        // Playback times via idle-cap + speed on deltas,
        // remainders accumulated (proof 18).
        let mut playback_times = Vec::with_capacity(kept.len());
        let mut scaled_total: u128 = 0;
        let mut prev = kept.first().map(|e| e.time_ms).unwrap_or(0);
        for (i, e) in kept.iter().enumerate() {
            if i > 0 {
                scaled_total +=
                    u128::from(policy.capped_delta(e.time_ms.saturating_sub(prev))) * 100;
            }
            prev = e.time_ms;
            let playback = (scaled_total / u128::from(policy.speed_x100.max(1)))
                .min(u128::from(u64::MAX)) as u64;
            playback_times.push(playback);
        }

        // Keyframes: first event, every resize, and at interval.
        let mut keyframes: Vec<usize> = Vec::new();
        let mut last_key_time = 0u64;
        for (i, e) in kept.iter().enumerate() {
            let due = e.time_ms.saturating_sub(last_key_time) >= policy.keyframe_interval_ms;
            if i == 0 || e.kind == EventKind::Resize || due {
                if keyframes.last() != Some(&i) {
                    keyframes.push(i);
                }
                last_key_time = e.time_ms;
            }
        }

        let mut chapters = Vec::new();
        for (i, e) in kept.iter().enumerate() {
            if e.kind == EventKind::Marker && chapters.len() >= MAX_CHAPTERS {
                // Chapter cap was silent (proof 17).
                audit.chapters_dropped += 1;
                truncated = true;
            }
            if e.kind == EventKind::Marker && chapters.len() < MAX_CHAPTERS {
                chapters.push(Chapter {
                    event_index: i,
                    time_ms: e.time_ms,
                    label: e
                        .data
                        .chars()
                        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
                        .take(128)
                        .collect(),
                });
            }
        }

        let duration_ms = kept.last().map(|e| e.time_ms).unwrap_or(0);
        let playback_duration_ms = playback_times.last().copied().unwrap_or(0);
        let replayable: Vec<bool> = kept
            .iter()
            .map(|e| replayable_event(e, policy.replay_input))
            .collect();
        let mut geometry_prefix = Vec::with_capacity(kept.len());
        let mut geometry = (None, None);
        for e in &kept {
            if e.kind == EventKind::Resize {
                if let Some((c, r)) = parse_resize(&e.data) {
                    geometry = (Some(c), Some(r));
                }
            }
            geometry_prefix.push(geometry);
        }
        let mut skipped_prefix = Vec::with_capacity(kept.len() + 1);
        skipped_prefix.push(0usize);
        for ok in &replayable {
            let next = skipped_prefix.last().copied().unwrap_or(0) + usize::from(!ok);
            skipped_prefix.push(next);
        }
        Self {
            events: kept,
            replayable,
            playback_times,
            keyframes,
            geometry_prefix,
            skipped_prefix,
            chapters,
            policy,
            audit,
            duration_ms,
            playback_duration_ms,
            truncated,
        }
    }

    pub fn events(&self) -> &[CastEvent] {
        &self.events
    }
    pub fn chapters(&self) -> &[Chapter] {
        &self.chapters
    }
    pub fn keyframe_count(&self) -> usize {
        self.keyframes.len()
    }
    pub fn policy(&self) -> PlaybackPolicy {
        self.policy
    }

    /// Whether an event may be replayed under policy + safety:
    /// input only on opt-in; bad resizes never; output
    /// carrying a sensitive sequence (clipboard, query,
    /// host command, window op, notification, unknown OSC,
    /// DCS/APC — the shared VT classification) never, as a
    /// whole event: replaying the text around it would
    /// require scrubbing, which is the player's explicit
    /// choice via `vt::sanitize_for_replay`, not a silent
    /// default here (proof round 4).
    pub fn replayable(&self, index: usize) -> bool {
        self.replayable.get(index).copied().unwrap_or(false)
    }

    /// Recording time -> playback time (interpolated by event).
    pub fn to_playback_ms(&self, recording_ms: u64) -> u64 {
        let idx = self.events.partition_point(|e| e.time_ms <= recording_ms);
        if idx == 0 {
            return 0;
        }
        self.playback_times[idx - 1]
    }
    /// Playback time -> recording time of the last event due.
    pub fn to_recording_ms(&self, playback_ms: u64) -> u64 {
        let idx = self.playback_times.partition_point(|t| *t <= playback_ms);
        if idx == 0 {
            return self.events.first().map(|e| e.time_ms).unwrap_or(0);
        }
        self.events[idx - 1].time_ms
    }

    /// Plan a seek to recording time `target_ms`. The returned
    /// range starts at the nearest keyframe index; see
    /// [`SeekPlan::from_keyframe`] for why that is not by
    /// itself a clean-state start.
    pub fn seek(&self, target_ms: u64) -> SeekPlan {
        // Binary searches + build-time prefix tables: seek
        // was O(events) per call, so scrubbing was quadratic
        // (proof 18).
        let to_event = self.events.partition_point(|e| e.time_ms <= target_ms);
        let kf = self.keyframes.partition_point(|&k| k < to_event);
        let from_event = if kf > 0 { self.keyframes[kf - 1] } else { 0 }.min(to_event);
        let (cols, rows) = if to_event > 0 {
            self.geometry_prefix[to_event - 1]
        } else {
            (None, None)
        };
        let skipped_events = self.skipped_prefix[to_event] - self.skipped_prefix[from_event];
        SeekPlan {
            from_event,
            to_event,
            skipped_events,
            cols,
            rows,
            playback_ms: self.to_playback_ms(target_ms),
            from_keyframe: to_event > 0 && self.keyframes.binary_search(&from_event).is_ok(),
        }
    }

    /// Coalesce into frames at the policy fps (playback time).
    pub fn frames(&self) -> Vec<Frame> {
        let frame_ms = (1000 / self.policy.fps.max(1) as u64).max(1);
        let mut frames: Vec<Frame> = Vec::new();
        let mut start: Option<usize> = None;
        let mut bucket = 0u64;
        let mut bytes = 0usize;
        for (i, e) in self.events.iter().enumerate() {
            if !self.replayable(i) {
                // Split the frame here: a [from,to) range
                // must never span a skipped event, or a
                // player applying the range replays it.
                if let Some(s) = start.take() {
                    frames.push(Frame {
                        playback_ms: bucket.saturating_mul(frame_ms),
                        from_event: s,
                        to_event: i,
                        output_bytes: bytes,
                    });
                    if frames.len() >= MAX_FRAMES {
                        return frames;
                    }
                }
                continue;
            }
            let b = self.playback_times[i] / frame_ms;
            match start {
                None => {
                    start = Some(i);
                    bucket = b;
                    bytes = 0;
                }
                Some(s) if b != bucket => {
                    frames.push(Frame {
                        playback_ms: bucket.saturating_mul(frame_ms),
                        from_event: s,
                        to_event: i,
                        output_bytes: bytes,
                    });
                    if frames.len() >= MAX_FRAMES {
                        return frames;
                    }
                    start = Some(i);
                    bucket = b;
                    bytes = 0;
                }
                _ => {}
            }
            if e.kind == EventKind::Output {
                bytes = bytes.saturating_add(e.data.len());
            }
        }
        if let Some(s) = start {
            frames.push(Frame {
                playback_ms: bucket.saturating_mul(frame_ms),
                from_event: s,
                to_event: self.events.len(),
                output_bytes: bytes,
            });
        }
        frames
    }

    /// Next/previous chapter relative to a recording time.
    pub fn chapter_at(&self, recording_ms: u64) -> Option<&Chapter> {
        let idx = self.chapters.partition_point(|c| c.time_ms <= recording_ms);
        idx.checked_sub(1).map(|i| &self.chapters[i])
    }
    pub fn next_chapter(&self, recording_ms: u64) -> Option<&Chapter> {
        let idx = self.chapters.partition_point(|c| c.time_ms <= recording_ms);
        self.chapters.get(idx)
    }
}

/// Counts-only summary. No event data, labels, or input
/// content. Durations and the input/OSC52/bad-resize
/// counts are recomputed from the retained events: the
/// pub audit/duration fields are forgeable and were
/// trusted here (proof 17). Dropped-event counts cannot
/// be recomputed from what was retained, so those come
/// from the audit, capped at the event cap.
pub fn summary(plan: &PlaybackPlan) -> String {
    let mut input_events = 0usize;
    let mut osc52 = 0usize;
    let mut bad_resizes = 0usize;
    for e in plan.events() {
        match e.kind {
            EventKind::Input => input_events += 1,
            EventKind::Output => osc52 = osc52.saturating_add(count_osc52(&e.data)),
            EventKind::Resize => {
                if parse_resize(&e.data).is_none() {
                    bad_resizes += 1;
                }
            }
            EventKind::Marker => {}
        }
    }
    // Retained-event counts only: audit totals include
    // dropped events and cannot be distinguished from a
    // forged audit, so they are not echoed here; the
    // dropped count itself is capped at the event cap.
    format!(
        "cast playback: {} event(s), duration={}ms playback={}ms, {} keyframe(s), {} chapter(s), input_events={} osc52={} osc52_unaudited={} chapters_dropped={} bad_resizes={} out_of_order={} over_duration={} dropped={} truncated={}",
        plan.events().len(),
        plan.events().last().map(|e| e.time_ms).unwrap_or(0),
        plan.playback_times.last().copied().unwrap_or(0),
        plan.keyframe_count(),
        plan.chapters().len(),
        input_events,
        osc52,
        // proof21: osc52 is a lower bound past the audit
        // budget; echo the unaudited count (capped like the
        // other audit echoes) so it cannot read as a total.
        plan.audit.osc52_unaudited_events.min(MAX_EVENTS),
        plan.audit.chapters_dropped.min(MAX_EVENTS),
        bad_resizes,
        plan.audit.out_of_order.min(MAX_EVENTS),
        plan.audit.over_duration.min(MAX_EVENTS),
        plan.audit.dropped_events.min(MAX_EVENTS),
        plan.truncated
            || plan.audit.dropped_events > 0
            || plan.audit.osc52_unaudited_events > 0
            || plan.audit.chapters_dropped > 0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(time_ms: u64, kind: EventKind, data: &str) -> CastEvent {
        CastEvent {
            time_ms,
            kind,
            data: data.to_string(),
        }
    }

    #[test]
    fn idle_compression_and_speed_map_time() {
        let events = vec![
            ev(0, EventKind::Output, "a"),
            ev(100, EventKind::Output, "b"),
            ev(60_100, EventKind::Output, "c"), // 60s idle
            ev(60_200, EventKind::Output, "d"),
        ];
        let policy = PlaybackPolicy {
            idle_cap_ms: 2_000,
            ..Default::default()
        };
        let plan = PlaybackPlan::build(&events, policy);
        assert_eq!(plan.duration_ms, 60_200);
        assert_eq!(plan.playback_duration_ms, 100 + 2_000 + 100);
        let fast = PlaybackPlan::build(
            &events,
            PlaybackPolicy {
                speed_x100: 200,
                idle_cap_ms: 0,
                ..Default::default()
            },
        );
        assert_eq!(fast.playback_duration_ms, 30_100);
        assert_eq!(plan.to_recording_ms(2_100), 60_100);
    }

    #[test]
    fn seek_starts_at_keyframe_with_geometry() {
        let mut events = vec![ev(0, EventKind::Resize, "80x24")];
        for i in 1..100u64 {
            events.push(ev(i * 1000, EventKind::Output, "x"));
        }
        events.push(ev(50_000, EventKind::Resize, "120x40"));
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        let seek = plan.seek(60_000);
        assert!(seek.from_keyframe);
        assert!(seek.from_event < seek.to_event);
        assert_eq!((seek.cols, seek.rows), (Some(120), Some(40)));
        // Seeking before everything replays nothing.
        let seek0 = plan.seek(0);
        assert_eq!(seek0.to_event, 1); // the resize at t=0
    }

    #[test]
    fn frames_coalesce_bursts() {
        let mut events = Vec::new();
        for i in 0..600u64 {
            events.push(ev(i, EventKind::Output, "hello"));
        }
        let plan = PlaybackPlan::build(
            &events,
            PlaybackPolicy {
                fps: 60,
                idle_cap_ms: 0,
                ..Default::default()
            },
        );
        let frames = plan.frames();
        assert!(frames.len() < 60, "600 events -> {} frames", frames.len());
        let total_bytes: usize = frames.iter().map(|f| f.output_bytes).sum();
        assert_eq!(total_bytes, 600 * 5);
    }

    #[test]
    fn safety_audit_counts_without_leaking() {
        let events = vec![
            ev(0, EventKind::Input, "hunter2-password\r"),
            ev(10, EventKind::Output, "\u{1b}]52;c;c2VjcmV0\u{7}hi"),
            ev(20, EventKind::Resize, "99999x99999"),
            ev(5, EventKind::Output, "out of order"),
            ev(MAX_DURATION_MS + 1, EventKind::Output, "too late"),
        ];
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert_eq!(plan.audit.input_events, 1);
        assert_eq!(plan.audit.osc52_payloads, 1);
        assert_eq!(plan.audit.bad_resizes, 1);
        assert_eq!(plan.audit.out_of_order, 1);
        assert_eq!(plan.audit.over_duration, 1);
        assert!(!plan.replayable(0), "input not replayed by default");
        let s = summary(&plan);
        assert!(!s.contains("hunter2") && !s.contains("c2VjcmV0"));
    }

    #[test]
    fn chapters_sanitised_and_navigable() {
        let events = vec![
            ev(0, EventKind::Marker, "build\u{1b}[31m"),
            ev(1000, EventKind::Output, "x"),
            ev(2000, EventKind::Marker, "test"),
        ];
        let plan = PlaybackPlan::build(&events, PlaybackPolicy::default());
        assert_eq!(plan.chapters().len(), 2);
        assert!(!plan.chapters()[0].label.contains('\u{1b}'));
        assert_eq!(
            plan.chapter_at(1500).map(|c| c.label.as_str()),
            Some("build[31m")
        );
        assert_eq!(
            plan.next_chapter(1500).map(|c| c.label.as_str()),
            Some("test")
        );
        assert_eq!(plan.next_chapter(9999), None);
    }

    #[test]
    fn empty_and_hostile_policy() {
        let plan = PlaybackPlan::build(
            &[],
            PlaybackPolicy {
                speed_x100: 0,
                fps: 0,
                keyframe_interval_ms: 0,
                idle_cap_ms: u64::MAX,
                replay_input: false,
            },
        );
        assert_eq!(plan.duration_ms, 0);
        assert!(plan.frames().is_empty());
        assert_eq!(plan.seek(1000).to_event, 0);
        assert_eq!(plan.policy().speed_x100, 10);
        assert_eq!(plan.policy().fps, 1);
    }

    #[test]
    fn replay_input_opt_in() {
        let events = vec![ev(0, EventKind::Input, "ls\r")];
        let plan = PlaybackPlan::build(
            &events,
            PlaybackPolicy {
                replay_input: true,
                ..Default::default()
            },
        );
        assert!(plan.replayable(0));
    }
}
