//! PTY output flow control: pacing, coalescing, backpressure
//! (Leap-13).
//!
//! A `yes` loop or a build log can produce output orders of
//! magnitude faster than any renderer should paint it, while a
//! keystroke echo must paint *now* or the terminal feels
//! broken. Between those extremes sits the scheduling problem
//! every terminal solves ad hoc: how long to coalesce output
//! before a frame, when to stop reading from the PTY so the
//! child blocks instead of the UI drowning (backpressure), and
//! how big a read chunk to ask for. `damage.rs` plans what a
//! frame repaints; this module plans *when frames happen* and
//! how the reader is throttled, as pure deterministic models
//! the host drives with injected timestamps (no clocks, no
//! threads, no I/O here):
//!
//! - [`TokenBucket`] paces byte throughput with burst credit,
//!   in integer milli-tokens so long runs do not drift.
//! - [`RateEstimator`] is an EWMA over observed output with a
//!   burst detector (ring of time buckets) for "this pane is
//!   flooding" decisions.
//! - [`plan_frames`] simulates a coalescing scheduler over an
//!   event trace: small echo-like output after an idle gap
//!   emits immediately, bulk output batches to the frame tick
//!   or a byte cap, synchronized-output spans (DECSET 2026)
//!   hold until their end marker or a latency deadline, and
//!   bell/prompt markers force a flush. The plan reports frame
//!   count, worst latency, and coalescing ratio so a policy
//!   change can be judged on a recorded trace before shipping.
//! - [`Backpressure`] is the reader-side controller: pause /
//!   resume hysteresis over queue depth (no flapping at one
//!   threshold) plus AIMD read-chunk sizing — halve on
//!   congestion, grow additively while draining cleanly.
//!
//! All arithmetic is checked/saturating and every input is
//! capped; a hostile trace (gigabyte events, time going
//! backwards) degrades to clamped numbers, never a panic.

/// Max events in one [`plan_frames`] trace.
pub const MAX_EVENTS: usize = 200_000;
/// Max bytes credited to one event.
pub const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;
/// Frame interval bounds (ms): ~240fps to 1fps.
pub const MIN_FRAME_INTERVAL_MS: u64 = 4;
pub const MAX_FRAME_INTERVAL_MS: u64 = 1000;

/// Token bucket in milli-tokens (1 token = 1 byte) so refill
/// math is exact integer arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenBucket {
    rate_per_sec: u64,
    burst_bytes: u64,
    milli_tokens: u64,
    last_ms: Option<u64>,
}

impl TokenBucket {
    /// Full bucket at `rate_per_sec` sustained, `burst_bytes`
    /// of credit. Both clamp to sane ranges.
    pub fn new(rate_per_sec: u64, burst_bytes: u64) -> TokenBucket {
        let rate_per_sec = rate_per_sec.clamp(1, 1 << 30);
        let burst_bytes = burst_bytes.clamp(1, 1 << 30);
        TokenBucket {
            rate_per_sec,
            burst_bytes,
            milli_tokens: burst_bytes.saturating_mul(1000),
            last_ms: None,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        if let Some(last) = self.last_ms {
            // Time going backwards earns nothing.
            let elapsed = now_ms.saturating_sub(last);
            // rate/sec * elapsed ms = milli-tokens directly.
            let earned = self.rate_per_sec.saturating_mul(elapsed);
            let cap = self.burst_bytes.saturating_mul(1000);
            self.milli_tokens = self.milli_tokens.saturating_add(earned).min(cap);
        }
        self.last_ms = Some(now_ms.max(self.last_ms.unwrap_or(now_ms)));
    }

    pub fn available(&mut self, now_ms: u64) -> u64 {
        self.refill(now_ms);
        self.milli_tokens / 1000
    }

    /// Take `bytes` if the bucket allows; all-or-nothing.
    pub fn try_take(&mut self, bytes: u64, now_ms: u64) -> bool {
        self.refill(now_ms);
        let cost = bytes.saturating_mul(1000);
        if self.milli_tokens >= cost {
            self.milli_tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Take up to `bytes`, returning how many were granted
    /// (partial reads are the normal PTY case).
    pub fn take_up_to(&mut self, bytes: u64, now_ms: u64) -> u64 {
        let granted = self.available(now_ms).min(bytes);
        self.milli_tokens -= granted.saturating_mul(1000);
        granted
    }

    /// Milliseconds until `bytes` will be available (0 if
    /// now, `u64::MAX` when `bytes` exceeds the burst cap
    /// and can never accumulate — a finite promise there
    /// would send the caller to sleep and retry forever).
    pub fn wait_ms(&mut self, bytes: u64, now_ms: u64) -> u64 {
        self.refill(now_ms);
        if bytes > self.burst_bytes {
            return u64::MAX;
        }
        let cost = bytes.saturating_mul(1000);
        if self.milli_tokens >= cost {
            return 0;
        }
        let deficit = cost - self.milli_tokens;
        // milli-tokens accrue at rate_per_sec per ms.
        deficit.div_ceil(self.rate_per_sec)
    }
}

/// EWMA output-rate estimator plus a sliding-window burst
/// detector over fixed time buckets.
#[derive(Clone, Debug)]
pub struct RateEstimator {
    ewma_bytes_per_sec: f64,
    last_ms: Option<u64>,
    pending_bytes: u64,
    /// Ring of (bucket_start_ms, bytes); bucket width below.
    buckets: Vec<(u64, u64)>,
    total_bytes: u64,
    peak_bytes_per_sec: f64,
}

pub const BURST_BUCKET_MS: u64 = 100;
pub const BURST_BUCKETS: usize = 20; // 2 s window

impl Default for RateEstimator {
    fn default() -> Self {
        RateEstimator::new()
    }
}

impl RateEstimator {
    pub fn new() -> RateEstimator {
        RateEstimator {
            ewma_bytes_per_sec: 0.0,
            last_ms: None,
            pending_bytes: 0,
            buckets: Vec::new(),
            total_bytes: 0,
            peak_bytes_per_sec: 0.0,
        }
    }

    /// Observe `bytes` arriving at `now_ms`. The EWMA updates
    /// on a time-weighted alpha (half-life ~250 ms) so a burst
    /// after idle does not instantly read as the new normal.
    pub fn observe(&mut self, bytes: usize, now_ms: u64) {
        let bytes = (bytes.min(MAX_EVENT_BYTES)) as u64;
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        // Clock regression (proof22): bytes observed while
        // the clock ran backwards used to accumulate in
        // pending/buckets, then divide by the next tiny
        // forward interval into a fabricated peak. They
        // count toward the total only; rate/burst state
        // keeps the last forward timestamp. Chief-call.
        if self.last_ms.is_some_and(|last| now_ms < last) {
            return;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        // Burst buckets.
        let bucket_start = now_ms - (now_ms % BURST_BUCKET_MS);
        match self.buckets.last_mut() {
            Some((start, count)) if *start == bucket_start => {
                *count = count.saturating_add(bytes);
            }
            _ => {
                self.buckets.push((bucket_start, bytes));
                let cutoff = now_ms.saturating_sub(BURST_BUCKET_MS * BURST_BUCKETS as u64);
                self.buckets.retain(|(start, _)| *start >= cutoff);
                if self.buckets.len() > BURST_BUCKETS + 1 {
                    let excess = self.buckets.len() - (BURST_BUCKETS + 1);
                    self.buckets.drain(..excess);
                }
            }
        }
        if let Some(last) = self.last_ms {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed >= 10 {
                let instant = self.pending_bytes as f64 * 1000.0 / elapsed as f64;
                let alpha = 1.0 - 0.5f64.powf(elapsed as f64 / 250.0);
                self.ewma_bytes_per_sec += alpha * (instant - self.ewma_bytes_per_sec);
                self.peak_bytes_per_sec = self.peak_bytes_per_sec.max(instant);
                self.pending_bytes = 0;
                self.last_ms = Some(now_ms);
            }
        } else {
            self.last_ms = Some(now_ms);
        }
    }

    pub fn bytes_per_sec(&self) -> f64 {
        self.ewma_bytes_per_sec
    }
    pub fn peak_bytes_per_sec(&self) -> f64 {
        self.peak_bytes_per_sec
    }
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Bytes in the trailing `window_ms` (bucket granularity).
    pub fn window_bytes(&self, now_ms: u64, window_ms: u64) -> u64 {
        let cutoff = now_ms.saturating_sub(window_ms);
        self.buckets
            .iter()
            // Future buckets (clock regression / forged
            // timestamps) are not in a trailing window
            // ending now (proof 19).
            .filter(|(start, _)| *start >= cutoff && *start <= now_ms)
            .map(|(_, count)| *count)
            .sum()
    }

    /// Flooding = sustained rate above `threshold` over the
    /// burst window (not one instantaneous spike).
    pub fn is_flooding(&self, now_ms: u64, threshold_per_sec: u64) -> bool {
        let window = BURST_BUCKET_MS * BURST_BUCKETS as u64;
        let bytes = self.window_bytes(now_ms, window);
        bytes.saturating_mul(1000) / window.max(1) > threshold_per_sec
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// Ordinary program output.
    Output,
    /// Echo of user input (latency-critical, usually tiny).
    Echo,
    /// Synchronized output begins (DECSET 2026 set).
    SyncBegin,
    /// Synchronized output ends (DECSET 2026 reset).
    SyncEnd,
    /// Bell: user-visible, flush now.
    Bell,
    /// Shell prompt mark (OSC 133): command finished, flush.
    Prompt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputEvent {
    pub at_ms: u64,
    pub bytes: usize,
    pub kind: EventKind,
}

impl OutputEvent {
    pub fn output(at_ms: u64, bytes: usize) -> OutputEvent {
        OutputEvent {
            at_ms,
            bytes,
            kind: EventKind::Output,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingConfig {
    /// Nominal frame tick (16 ms ≈ 60 fps).
    pub frame_interval_ms: u64,
    /// Flush early when this many bytes are pending.
    pub max_frame_bytes: usize,
    /// Hard latency ceiling for pending output, sync spans
    /// included: a program that opens sync and never closes it
    /// must not freeze the pane.
    pub max_latency_ms: u64,
    /// Echo at or below this size after an idle gap emits
    /// immediately instead of waiting for the tick.
    pub immediate_echo_bytes: usize,
    /// Idle gap that makes echo "interactive" again.
    pub idle_gap_ms: u64,
}

impl Default for PacingConfig {
    fn default() -> Self {
        PacingConfig {
            frame_interval_ms: 16,
            max_frame_bytes: 256 * 1024,
            max_latency_ms: 100,
            immediate_echo_bytes: 1024,
            idle_gap_ms: 50,
        }
    }
}

impl PacingConfig {
    fn sanitized(self) -> PacingConfig {
        PacingConfig {
            frame_interval_ms: self
                .frame_interval_ms
                .clamp(MIN_FRAME_INTERVAL_MS, MAX_FRAME_INTERVAL_MS),
            max_frame_bytes: self.max_frame_bytes.clamp(1024, MAX_EVENT_BYTES),
            max_latency_ms: self.max_latency_ms.clamp(1, 10_000),
            immediate_echo_bytes: self.immediate_echo_bytes.min(64 * 1024),
            idle_gap_ms: self.idle_gap_ms.min(10_000),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushReason {
    ImmediateEcho,
    FrameTick,
    ByteCap,
    LatencyDeadline,
    SyncEnd,
    Marker,
    EndOfTrace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub at_ms: u64,
    pub bytes: usize,
    pub events: usize,
    pub reason: FlushReason,
    /// Age of the oldest byte in this frame.
    pub max_latency_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacingPlan {
    pub frames: Vec<Frame>,
    pub total_bytes: usize,
    pub total_events: usize,
    pub worst_latency_ms: u64,
    pub immediate_frames: usize,
    pub truncated: bool,
}

impl PacingPlan {
    /// Events merged per frame, permille (1000 = 1:1).
    pub fn coalescing_permille(&self) -> usize {
        if self.frames.is_empty() {
            return 0;
        }
        self.total_events.saturating_mul(1000) / self.frames.len()
    }
}

/// Simulate the coalescing scheduler over a trace. Events are
/// consumed in given order; out-of-order timestamps are clamped
/// to monotonic (a trace with time travel is a broken recorder,
/// not a reason to emit frames in the past).
pub fn plan_frames(events: &[OutputEvent], config: PacingConfig) -> PacingPlan {
    let config = config.sanitized();
    let mut plan = PacingPlan {
        truncated: events.len() > MAX_EVENTS,
        ..Default::default()
    };
    let mut pending_bytes = 0usize;
    let mut pending_events = 0usize;
    let mut pending_since: Option<u64> = None;
    let mut in_sync = false;
    let mut sync_since: Option<u64> = None;
    let mut last_frame_ms: Option<u64> = None;
    let mut last_event_ms: Option<u64> = None;
    let mut now = 0u64;

    // Flush closure as a macro-free helper via a small struct
    // would fight the borrow checker; inline with a function.
    fn flush(
        plan: &mut PacingPlan,
        at_ms: u64,
        bytes: usize,
        events: usize,
        since: Option<u64>,
        reason: FlushReason,
    ) {
        if events == 0 {
            return;
        }
        // A frame can never predate its oldest byte: an overdue
        // tick deadline (last frame long before this output
        // arrived) floors at pending_since.
        let at_ms = since.map(|s| at_ms.max(s)).unwrap_or(at_ms);
        let latency = since.map(|s| at_ms.saturating_sub(s)).unwrap_or(0);
        plan.worst_latency_ms = plan.worst_latency_ms.max(latency);
        if reason == FlushReason::ImmediateEcho {
            plan.immediate_frames += 1;
        }
        plan.frames.push(Frame {
            at_ms,
            bytes,
            events,
            reason,
            max_latency_ms: latency,
        });
    }

    for event in events.iter().take(MAX_EVENTS) {
        now = now.max(event.at_ms);
        if event.bytes > MAX_EVENT_BYTES {
            // A clamped byte total is not exact.
            plan.truncated = true;
        }
        let bytes = event.bytes.min(MAX_EVENT_BYTES);
        plan.total_events += 1;
        plan.total_bytes = plan.total_bytes.saturating_add(bytes);

        // Deadlines that expired before this event flush first,
        // at their deadline time, not at the event's time.
        if pending_events > 0 {
            let since = pending_since.unwrap_or(now);
            let latency_deadline = since.saturating_add(config.max_latency_ms);
            let tick_deadline = last_frame_ms
                .map(|t| t.saturating_add(config.frame_interval_ms))
                .unwrap_or(since.saturating_add(config.frame_interval_ms));
            if !in_sync && tick_deadline <= now && tick_deadline <= latency_deadline {
                // Floor at pending_since: if the last frame was
                // long before this output arrived, the nominal
                // tick is already past when the bytes land, and
                // the frame must not predate them.
                let tick_deadline = tick_deadline.max(since);
                flush(
                    &mut plan,
                    tick_deadline,
                    pending_bytes,
                    pending_events,
                    pending_since,
                    FlushReason::FrameTick,
                );
                last_frame_ms = Some(tick_deadline);
                pending_bytes = 0;
                pending_events = 0;
                pending_since = None;
            } else if latency_deadline <= now {
                flush(
                    &mut plan,
                    latency_deadline,
                    pending_bytes,
                    pending_events,
                    pending_since,
                    FlushReason::LatencyDeadline,
                );
                last_frame_ms = Some(latency_deadline);
                pending_bytes = 0;
                pending_events = 0;
                pending_since = None;
                // A sync span that outlived the deadline is
                // broken open; later output paces normally.
                in_sync = false;
                sync_since = None;
            }
        }

        match event.kind {
            EventKind::SyncBegin => {
                in_sync = true;
                sync_since = Some(now);
            }
            EventKind::SyncEnd => {
                in_sync = false;
                sync_since = None;
            }
            _ => {}
        }
        if pending_events == 0 {
            pending_since = Some(now);
        }
        pending_bytes = pending_bytes.saturating_add(bytes);
        pending_events += 1;

        let idle_before = last_event_ms
            .map(|t| now.saturating_sub(t) >= config.idle_gap_ms)
            .unwrap_or(true);
        let reason = if event.kind == EventKind::Echo
            && !in_sync
            && bytes <= config.immediate_echo_bytes
            && idle_before
            && pending_events == 1
        {
            Some(FlushReason::ImmediateEcho)
        } else if event.kind == EventKind::SyncEnd {
            Some(FlushReason::SyncEnd)
        } else if matches!(event.kind, EventKind::Bell | EventKind::Prompt) && !in_sync {
            Some(FlushReason::Marker)
        } else if pending_bytes >= config.max_frame_bytes {
            Some(FlushReason::ByteCap)
        } else {
            None
        };
        if let Some(reason) = reason {
            flush(
                &mut plan,
                now,
                pending_bytes,
                pending_events,
                pending_since,
                reason,
            );
            last_frame_ms = Some(now);
            pending_bytes = 0;
            pending_events = 0;
            pending_since = None;
        }
        let _ = sync_since;
        last_event_ms = Some(now);
    }
    if pending_events > 0 {
        flush(
            &mut plan,
            now,
            pending_bytes,
            pending_events,
            pending_since,
            FlushReason::EndOfTrace,
        );
    }
    plan
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReaderAction {
    /// Keep reading at the current chunk size.
    Read,
    /// Stop reading: queue is above the high-water mark; the
    /// child will block on its PTY write, which is the point.
    Pause,
    /// Resume after a pause (queue drained below low-water).
    Resume,
}

/// Reader-side backpressure with hysteresis + AIMD chunk size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backpressure {
    pub high_water_bytes: usize,
    pub low_water_bytes: usize,
    pub chunk_bytes: usize,
    pub min_chunk_bytes: usize,
    pub max_chunk_bytes: usize,
    paused: bool,
    congestion_events: usize,
}

impl Default for Backpressure {
    fn default() -> Self {
        Backpressure::new(1024 * 1024, 256 * 1024)
    }
}

impl Backpressure {
    pub fn new(high_water_bytes: usize, low_water_bytes: usize) -> Backpressure {
        let high = high_water_bytes.clamp(16 * 1024, MAX_EVENT_BYTES);
        let low = low_water_bytes.min(high / 2).max(1024);
        Backpressure {
            high_water_bytes: high,
            low_water_bytes: low,
            chunk_bytes: 64 * 1024,
            min_chunk_bytes: 4 * 1024,
            max_chunk_bytes: 1024 * 1024,
            paused: false,
            congestion_events: 0,
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }
    pub fn congestion_events(&self) -> usize {
        self.congestion_events
    }

    /// Decide from the current queued (read but unrendered)
    /// byte depth. Hysteresis: pause at high-water, resume
    /// only at low-water, so the reader does not flap.
    /// Re-impose constructor invariants: fields are public,
    /// so a forged value must not turn the chunk size into
    /// an unbounded read (proof 12).
    fn sanitise(&mut self) {
        self.high_water_bytes = self.high_water_bytes.clamp(16 * 1024, MAX_EVENT_BYTES);
        self.low_water_bytes = self
            .low_water_bytes
            .min(self.high_water_bytes / 2)
            .max(1024);
        self.min_chunk_bytes = self.min_chunk_bytes.clamp(1024, 1024 * 1024);
        self.max_chunk_bytes = self
            .max_chunk_bytes
            .clamp(self.min_chunk_bytes, 1024 * 1024);
        self.chunk_bytes = self
            .chunk_bytes
            .clamp(self.min_chunk_bytes, self.max_chunk_bytes);
    }

    pub fn on_queue_depth(&mut self, queued_bytes: usize) -> ReaderAction {
        self.sanitise();
        if !self.paused && queued_bytes >= self.high_water_bytes {
            self.paused = true;
            self.congestion_events += 1;
            // AIMD multiplicative decrease.
            self.chunk_bytes = (self.chunk_bytes / 2).max(self.min_chunk_bytes);
            ReaderAction::Pause
        } else if self.paused && queued_bytes <= self.low_water_bytes {
            self.paused = false;
            ReaderAction::Resume
        } else if self.paused {
            ReaderAction::Pause
        } else {
            ReaderAction::Read
        }
    }

    /// A read+drain cycle completed without congestion: AIMD
    /// additive increase (one min-chunk per clean cycle).
    pub fn on_clean_drain(&mut self) {
        self.sanitise();
        if !self.paused {
            self.chunk_bytes = self
                .chunk_bytes
                .saturating_add(self.min_chunk_bytes)
                .min(self.max_chunk_bytes);
        }
    }
}

/// Planner estimate: at a sustained input rate and frame rate,
/// how big is a frame and is coalescing even needed?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacingEstimate {
    pub bytes_per_frame: usize,
    pub frames_per_sec: usize,
    pub needs_coalescing: bool,
    pub needs_backpressure: bool,
}

pub fn estimate_pacing(bytes_per_sec: usize, frame_interval_ms: u64) -> PacingEstimate {
    let interval = frame_interval_ms.clamp(MIN_FRAME_INTERVAL_MS, MAX_FRAME_INTERVAL_MS);
    let bytes_per_frame = bytes_per_sec.saturating_mul(interval as usize) / 1000;
    PacingEstimate {
        bytes_per_frame,
        frames_per_sec: (1000 / interval) as usize,
        // Above ~64 KiB/frame the renderer, not the PTY, is
        // the bottleneck and batching policy matters.
        needs_coalescing: bytes_per_frame > 64 * 1024,
        // Above ~16 MiB/s sustained, queue depth management
        // matters more than frame timing.
        needs_backpressure: bytes_per_sec > 16 * 1024 * 1024,
    }
}

/// Counts-only summary for agent/audit surfaces.
pub fn summary(plan: &PacingPlan) -> String {
    format!(
        "pacing plan: {} event(s), {} byte(s) -> {} frame(s) ({} immediate), worst latency {} ms, coalescing {} permille{}",
        plan.total_events,
        plan.total_bytes,
        plan.frames.len(),
        plan.immediate_frames,
        plan.worst_latency_ms,
        plan.coalescing_permille(),
        if plan.truncated { ", trace truncated" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_burst_then_pace() {
        let mut bucket = TokenBucket::new(1000, 100); // 1 B/ms, burst 100
        assert!(bucket.try_take(100, 0));
        assert!(!bucket.try_take(1, 0));
        assert_eq!(bucket.wait_ms(50, 0), 50);
        assert!(bucket.try_take(50, 50));
        // Burst credit caps: idle time does not bank beyond burst.
        assert_eq!(bucket.available(100_000), 100);
        // Partial grants.
        assert_eq!(bucket.take_up_to(500, 100_000), 100);
        // Time backwards earns nothing.
        assert_eq!(bucket.available(0), 0);
    }

    #[test]
    fn rate_estimator_tracks_and_detects_flood() {
        let mut est = RateEstimator::new();
        for t in (0..2000).step_by(100) {
            est.observe(100_000, t); // 1 MB/s
        }
        assert!(est.bytes_per_sec() > 500_000.0);
        assert!(est.is_flooding(1900, 500_000));
        assert!(!est.is_flooding(1900, 5_000_000));
        assert_eq!(est.total_bytes(), 2_000_000);
        let mut quiet = RateEstimator::new();
        quiet.observe(10, 0);
        assert!(!quiet.is_flooding(0, 1000));
    }

    #[test]
    fn echo_after_idle_is_immediate() {
        let events = [OutputEvent {
            at_ms: 1000,
            bytes: 1,
            kind: EventKind::Echo,
        }];
        let plan = plan_frames(&events, PacingConfig::default());
        assert_eq!(plan.frames.len(), 1);
        assert_eq!(plan.frames[0].reason, FlushReason::ImmediateEcho);
        assert_eq!(plan.worst_latency_ms, 0);
    }

    #[test]
    fn bulk_output_coalesces_to_ticks() {
        // 100 events, 1 ms apart, 1 KiB each: ~16 ms ticks.
        let events: Vec<OutputEvent> = (0..100).map(|t| OutputEvent::output(t, 1024)).collect();
        let plan = plan_frames(&events, PacingConfig::default());
        assert!(plan.frames.len() < 10, "{} frames", plan.frames.len());
        assert_eq!(plan.total_bytes, 100 * 1024);
        assert_eq!(
            plan.frames.iter().map(|f| f.bytes).sum::<usize>(),
            plan.total_bytes
        );
        assert!(plan.worst_latency_ms <= 16);
        assert!(plan.coalescing_permille() > 1000);
    }

    #[test]
    fn byte_cap_flushes_early() {
        let config = PacingConfig {
            max_frame_bytes: 4096,
            ..Default::default()
        };
        let events: Vec<OutputEvent> = (0..10).map(|t| OutputEvent::output(t, 1024)).collect();
        let plan = plan_frames(&events, config);
        assert!(plan.frames.iter().any(|f| f.reason == FlushReason::ByteCap));
    }

    #[test]
    fn sync_span_holds_until_end_or_deadline() {
        let events = [
            OutputEvent {
                at_ms: 0,
                bytes: 10,
                kind: EventKind::SyncBegin,
            },
            OutputEvent::output(5, 100),
            OutputEvent::output(10, 100),
            OutputEvent {
                at_ms: 20,
                bytes: 0,
                kind: EventKind::SyncEnd,
            },
        ];
        let plan = plan_frames(&events, PacingConfig::default());
        assert_eq!(plan.frames.len(), 1);
        assert_eq!(plan.frames[0].reason, FlushReason::SyncEnd);
        assert_eq!(plan.frames[0].at_ms, 20);

        // Sync never ends: latency deadline breaks it open.
        let events = [
            OutputEvent {
                at_ms: 0,
                bytes: 10,
                kind: EventKind::SyncBegin,
            },
            OutputEvent::output(500, 100),
        ];
        let plan = plan_frames(&events, PacingConfig::default());
        assert_eq!(plan.frames[0].reason, FlushReason::LatencyDeadline);
        assert_eq!(plan.frames[0].at_ms, 100);
    }

    #[test]
    fn markers_flush() {
        let events = [
            OutputEvent::output(0, 100),
            OutputEvent {
                at_ms: 3,
                bytes: 1,
                kind: EventKind::Bell,
            },
        ];
        let plan = plan_frames(&events, PacingConfig::default());
        assert_eq!(plan.frames.len(), 1);
        assert_eq!(plan.frames[0].reason, FlushReason::Marker);
    }

    #[test]
    fn hostile_trace_is_clamped() {
        let events = [
            OutputEvent::output(100, usize::MAX),
            OutputEvent::output(0, 10), // time travel
        ];
        let plan = plan_frames(&events, PacingConfig::default());
        assert_eq!(plan.total_bytes, MAX_EVENT_BYTES + 10);
        assert!(plan.frames.iter().all(|f| f.at_ms >= 100 || f.bytes > 0));
    }

    #[test]
    fn backpressure_hysteresis_and_aimd() {
        let mut bp = Backpressure::new(1024 * 1024, 256 * 1024);
        let start_chunk = bp.chunk_bytes;
        assert_eq!(bp.on_queue_depth(100), ReaderAction::Read);
        assert_eq!(bp.on_queue_depth(2 * 1024 * 1024), ReaderAction::Pause);
        assert!(bp.chunk_bytes < start_chunk);
        // Between watermarks: stays paused, no flapping.
        assert_eq!(bp.on_queue_depth(512 * 1024), ReaderAction::Pause);
        assert_eq!(bp.on_queue_depth(100 * 1024), ReaderAction::Resume);
        assert_eq!(bp.congestion_events(), 1);
        let chunk = bp.chunk_bytes;
        bp.on_clean_drain();
        assert!(bp.chunk_bytes > chunk);
    }

    #[test]
    fn frame_never_predates_its_bytes() {
        // Regression (Glint #687.8): after an idle gap the tick
        // deadline (last frame + interval) lies before the new
        // output arrived; flushing there emitted a frame dated
        // before its own bytes.
        let events = [
            OutputEvent {
                at_ms: 0,
                bytes: 1,
                kind: EventKind::Bell,
            },
            OutputEvent::output(1000, 100),
            OutputEvent::output(1001, 100),
        ];
        let plan = plan_frames(&events, PacingConfig::default());
        assert_eq!(plan.frames[0].at_ms, 0);
        assert!(
            plan.frames[1..].iter().all(|f| f.at_ms >= 1000),
            "frames: {:?}",
            plan.frames
        );
        assert_eq!(plan.frames[1].at_ms, 1000);
        assert_eq!(plan.frames[1].max_latency_ms, 0);
        // Frame times are monotonic and cover all bytes.
        assert!(plan.frames.windows(2).all(|w| w[0].at_ms <= w[1].at_ms));
        assert_eq!(
            plan.frames.iter().map(|f| f.bytes).sum::<usize>(),
            plan.total_bytes
        );
    }

    #[test]
    fn estimate_and_summary() {
        let est = estimate_pacing(10 * 1024 * 1024, 16);
        assert!(est.needs_coalescing);
        assert!(!est.needs_backpressure);
        assert!(estimate_pacing(100 * 1024 * 1024, 16).needs_backpressure);
        assert!(!estimate_pacing(1000, 16).needs_coalescing);
        let plan = plan_frames(&[OutputEvent::output(0, 10)], PacingConfig::default());
        assert!(summary(&plan).contains("1 frame(s)"));
    }
}
