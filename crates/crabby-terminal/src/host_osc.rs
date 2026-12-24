//! Host-facing OSC protocols: desktop notifications,
//! progress, and dynamic colours (Leap-6).
//!
//! `vt.rs` classifies OSC 9/99/777 as notifications and
//! OSC 4/10/11/12 as colours, and `shell_integration.rs`
//! consumes OSC 7/9;9/133 — but the payloads themselves had
//! no parser, no policy and no reply path. A program asking
//! "what is your background colour?" (`OSC 11 ; ?`) — the
//! standard light/dark detection every modern TUI does — got
//! silence, and a notification request had nowhere to go.
//!
//! This module is the bounded, hostile-input-safe data layer:
//!
//! - [`parse_notification`]: OSC 9 (iTerm2), OSC 777
//!   (rxvt/urxvt `notify`), OSC 99 (kitty, with metadata and
//!   chunked title/body assembly via
//!   [`NotificationAssembler`]). Titles/bodies are sanitised
//!   (controls, bidi overrides and zero-width marks stripped,
//!   length-capped) at parse time so no consumer can forget.
//! - [`NotificationGate`]: policy + rate limiting + duplicate
//!   coalescing. Program output must not be able to spam the
//!   desktop or impersonate the terminal itself.
//! - [`parse_progress`]: ConEmu/Windows-Terminal OSC 9;4
//!   taskbar progress (normal/error/indeterminate/paused).
//! - [`parse_color_osc`] / [`HostColors`]: OSC 4 palette and
//!   OSC 10/11/12/17/19 dynamic colours, X11 colour specs
//!   (`rgb:r/g/b`, `rgbi:…`, `#rgb`…`#rrrrggggbbbb`, named),
//!   query responses, and the OSC 104/110/111/112 resets.
//!
//! Nothing here touches the desktop or the renderer; the
//! session layer queues parsed notifications for the window
//! and answers colour queries from [`HostColors`].

use crate::color_scheme::Rgb;
use std::collections::{HashSet, VecDeque};

/// Title cap (chars) after sanitising.
pub const MAX_TITLE_CHARS: usize = 128;
/// Body cap (chars) after sanitising.
pub const MAX_BODY_CHARS: usize = 512;
/// Chunked OSC 99 assemblies retained at once.
pub const MAX_ASSEMBLIES: usize = 8;
/// Bytes retained per chunked assembly field.
pub const MAX_ASSEMBLY_CHARS: usize = 4096;
/// Notifications the gate lets through per window by default.
pub const DEFAULT_MAX_PER_WINDOW: usize = 5;
/// Rate-limit window for [`NotificationGate`].
pub const RATE_WINDOW_MS: u64 = 60_000;
/// Identical notifications inside this window coalesce.
pub const COALESCE_WINDOW_MS: u64 = 10_000;
/// Hard ceiling on the gate's per-window allowance, however
/// `max_per_window` is configured: the sent-timestamp deque
/// is only as bounded as the allowance, and a hostile config
/// value must not turn it into unbounded growth.
pub const MAX_PER_WINDOW: usize = 1024;
/// Accepted identities remembered for duplicate coalescing.
pub const MAX_RECENT_IDENTITIES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotificationSource {
    /// OSC 9 ; text
    Osc9,
    /// OSC 777 ; notify ; title ; body
    Osc777,
    /// OSC 99 ; metadata ; payload (kitty)
    Osc99,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Urgency {
    Low,
    #[default]
    Normal,
    Critical,
}

/// One desktop-notification request, already sanitised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub body: String,
    pub source: NotificationSource,
    pub urgency: Urgency,
    /// Program-supplied id (OSC 99 `i=`), sanitised; lets a
    /// program replace/close its own notification.
    pub id: Option<String>,
}

impl Notification {
    /// One-line status-bar form: `title — body` (either part
    /// may be empty, never both: parse refuses empty).
    pub fn summary(&self) -> String {
        // Pub fields can be forged past parse-time sanitising;
        // the summary is a display surface and re-sanitises.
        let title = sanitize_host_text(&self.title, MAX_TITLE_CHARS);
        let body = sanitize_host_text(&self.body, MAX_BODY_CHARS);
        match (title.is_empty(), body.is_empty()) {
            (false, false) => format!("{title} \u{2014} {body}"),
            (false, true) => title,
            (true, false) => body,
            (true, true) => String::new(),
        }
    }
}

/// Format characters that render as nothing (or reorder what
/// surrounds them): bidi overrides/isolates/marks, zero-width
/// marks, soft hyphen, Hangul/Khmer fillers, variation
/// selectors, tag characters, interlinear annotation anchors.
/// Text carrying these does not read the way it renders, so
/// they never survive sanitising.
pub fn is_hidden_format(ch: char) -> bool {
    crate::proof2::is_hidden_format(ch)
}

/// Strip controls, bidi overrides/isolates and zero-width
/// marks, collapse whitespace, cap length. Notification text
/// is program output rendered by the *desktop*; it must not
/// carry spoofing characters into a system surface.
/// Most input chars [`sanitize_host_text`] examines, and
/// the largest output it will mint however large
/// `max_chars` claims to be (proof15). Matches the
/// bounded-examined-input discipline of the proof14
/// sanitizers: a hidden-char flood past the bound fails
/// closed to whatever preceded it instead of being
/// scanned whole to find trailing text. This reverses
/// the earlier flood-does-not-hide-text contract.
pub const MAX_SANITIZE_EXAMINED_CHARS: usize = 4096;

pub fn sanitize_host_text(text: &str, max_chars: usize) -> String {
    let max_chars = max_chars.min(MAX_SANITIZE_EXAMINED_CHARS);
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut last_space = true; // also trims leading space
    for ch in text.chars().take(MAX_SANITIZE_EXAMINED_CHARS) {
        if out_chars >= max_chars {
            break;
        }
        if ch.is_control() || is_hidden_format(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                out_chars += 1;
                last_space = true;
            }
            continue;
        }
        out.push(ch);
        out_chars += 1;
        last_space = false;
    }
    out.trim_end().to_string()
}

/// Parse an OSC payload (the part after `ESC ]`) as a
/// notification. `None` for non-notification OSCs — including
/// OSC 9;9 (cwd) and OSC 9;4 (progress), which are *not*
/// notifications despite sharing the OSC 9 prefix — and for
/// requests that sanitise to nothing.
pub fn parse_notification(payload: &str) -> Option<Notification> {
    if payload.len() > 16 * 1024 {
        return None;
    }
    // One command grammar with the classifier (proof2):
    // leading zeros are the same command, so `09;hi` is a
    // notification here exactly as vt_stream classifies it.
    let (command, rest) = crate::proof2::split_osc_command(payload)?;
    if command == 777 {
        let rest = rest.strip_prefix("notify;")?;
        let (title, body) = match rest.split_once(';') {
            Some((title, body)) => (title, body),
            None => (rest, ""),
        };
        return make_notification(
            title,
            body,
            NotificationSource::Osc777,
            Urgency::Normal,
            None,
        );
    }
    if command == 99 {
        // Single-shot form; chunked assembly is the
        // assembler's job, but a complete one-shot parses here.
        let mut assembler = NotificationAssembler::new();
        return assembler.feed_osc99(rest);
    }
    if command == 9 {
        // Only the exact ConEmu sub-commands are not
        // notifications: `9;9[;cwd]` and `9;4[;state;%]`.
        // `9;99;…` is notification text that starts "99;",
        // as the classifier already had it.
        let sub = rest.split(';').next().unwrap_or("");
        let sub_value = crate::proof2::parse_small_decimal(sub, 99);
        if matches!(sub_value, Some(9) | Some(4))
            && (rest.len() == sub.len() || rest.as_bytes().get(sub.len()) == Some(&b';'))
        {
            return None; // cwd / progress, not a notification
        }
        if rest.is_empty() {
            return None;
        }
        return make_notification("", rest, NotificationSource::Osc9, Urgency::Normal, None);
    }
    None
}

fn make_notification(
    title: &str,
    body: &str,
    source: NotificationSource,
    urgency: Urgency,
    id: Option<String>,
) -> Option<Notification> {
    let title = sanitize_host_text(title, MAX_TITLE_CHARS);
    let body = sanitize_host_text(body, MAX_BODY_CHARS);
    if title.is_empty() && body.is_empty() {
        return None;
    }
    Some(Notification {
        title,
        body,
        source,
        urgency,
        id,
    })
}

/// Kitty OSC 99 chunked-notification assembly.
///
/// Wire form: `OSC 99 ; metadata ; payload`, metadata is
/// colon-separated `key=value`: `i` id, `d` done (0 = more
/// chunks follow), `p` payload kind (`title` default, `body`,
/// `icon`, `buttons`, `close`, `alive`, `?` query), `u`
/// urgency 0..=2, `e` base64-encoded payload flag. Title and
/// body may each arrive in several chunks under one id; the
/// notification completes when a chunk with `d=1` (or no `d`)
/// arrives. Assemblies are capped in count and size; an
/// abandoned assembly is evicted oldest-first.
#[derive(Clone, Debug, Default)]
pub struct NotificationAssembler {
    pending: VecDeque<PartialNotification>,
}

#[derive(Clone, Debug)]
struct PartialNotification {
    id: String,
    title: String,
    body: String,
    /// Char counts of title/body, maintained incrementally:
    /// recounting `field.chars()` per chunk made a sender
    /// feeding one char at a time pay O(cap) per char even
    /// after the field was full.
    title_chars: usize,
    body_chars: usize,
    urgency: Urgency,
}

impl NotificationAssembler {
    pub fn new() -> NotificationAssembler {
        NotificationAssembler {
            pending: VecDeque::new(),
        }
    }
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Feed the part after `99;`. Returns the completed
    /// notification, or `None` while chunks are still coming
    /// (or the request was a query/close/empty/malformed).
    ///
    /// Metadata is strict: a malformed `d`/`e`/`u` value or a
    /// duplicated known key refuses the chunk without touching
    /// pending state (guessing would let `d=banana` complete
    /// an assembly early). Ids must be well-formed as sent —
    /// 1..=64 chars, no whitespace/control/format characters —
    /// because an id that only differs from another in
    /// characters sanitising strips would otherwise merge two
    /// programs' chunks into one notification.
    pub fn feed_osc99(&mut self, rest: &str) -> Option<Notification> {
        if rest.len() > 16 * 1024 {
            return None;
        }
        let (metadata, payload) = rest.split_once(';').unwrap_or((rest, ""));
        let mut id = String::new();
        let mut done = true;
        let mut kind = "title";
        let mut urgency: Option<Urgency> = None;
        let mut encoded = false;
        let mut seen: Vec<&str> = Vec::new();
        for pair in metadata.split(':') {
            // Empty pairs and spaced keys are malformed, not
            // unknown metadata to ignore: ` d=0` must not
            // complete an assembly early (proof 14). A bare
            // metadata string (no pairs at all) stays the
            // one-shot form.
            if pair.is_empty() {
                if metadata.is_empty() {
                    continue;
                }
                return None;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return None;
            }
            if matches!(key, "i" | "d" | "p" | "u" | "e") {
                if seen.contains(&key) {
                    return None;
                }
                seen.push(key);
            }
            match key {
                "i" => {
                    if !value.is_empty()
                        && (value.chars().count() > 64
                            || value.chars().any(|c| {
                                c.is_control() || c.is_whitespace() || is_hidden_format(c)
                            }))
                    {
                        return None;
                    }
                    id = value.to_string();
                }
                "d" => {
                    done = match value {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    }
                }
                "p" => kind = value,
                "u" => {
                    urgency = Some(match value {
                        "0" => Urgency::Low,
                        "1" => Urgency::Normal,
                        "2" => Urgency::Critical,
                        _ => return None,
                    })
                }
                "e" => {
                    encoded = match value {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    }
                }
                _ => {} // unknown metadata is ignored, per spec
            }
        }
        match kind {
            "close" => {
                self.pending.retain(|p| p.id != id);
                return None;
            }
            "title" | "body" => {}
            // icon/buttons/alive/query payloads are not text
            // notifications; consuming them silently is the
            // honest behaviour (we claim no icon support).
            _ => return None,
        }
        let text = if encoded {
            match crate::osc52::decode_base64(payload)
                .and_then(|decoded| String::from_utf8(decoded).ok())
            {
                Some(text) => text,
                None => {
                    // A chunk that cannot decode ends its
                    // assembly; keeping the slot would leak it
                    // to a sender that already failed.
                    if !id.is_empty() {
                        self.pending.retain(|p| p.id != id);
                    }
                    return None;
                }
            }
        } else {
            payload.to_string()
        };
        if id.is_empty() {
            if !done {
                // `d=0` promises more chunks; without an id
                // they can never join, so completing now
                // would notify twice (proof 13).
                return None;
            }
            // No id: cannot chunk; treat as one-shot.
            let urgency = urgency.unwrap_or_default();
            return if kind == "body" {
                make_notification("", &text, NotificationSource::Osc99, urgency, None)
            } else {
                make_notification(&text, "", NotificationSource::Osc99, urgency, None)
            };
        }
        let idx = match self.pending.iter().position(|p| p.id == id) {
            Some(idx) => idx,
            None => {
                if self.pending.len() >= MAX_ASSEMBLIES {
                    self.pending.pop_front();
                }
                self.pending.push_back(PartialNotification {
                    id: id.clone(),
                    title: String::new(),
                    body: String::new(),
                    title_chars: 0,
                    body_chars: 0,
                    urgency: urgency.unwrap_or_default(),
                });
                self.pending.len() - 1
            }
        };
        {
            let partial = &mut self.pending[idx];
            // Only an explicit `u=` changes urgency: a final
            // chunk that omits it must not downgrade a critical
            // alert announced on an earlier chunk.
            if let Some(urgency) = urgency {
                partial.urgency = urgency;
            }
            let (field, count) = if kind == "body" {
                (&mut partial.body, &mut partial.body_chars)
            } else {
                (&mut partial.title, &mut partial.title_chars)
            };
            let room = MAX_ASSEMBLY_CHARS.saturating_sub(*count);
            let taken: String = text.chars().take(room).collect();
            *count += taken.chars().count();
            field.push_str(&taken);
        }
        if !done {
            return None;
        }
        let partial = self.pending.remove(idx)?;
        make_notification(
            &partial.title,
            &partial.body,
            NotificationSource::Osc99,
            partial.urgency,
            Some(partial.id),
        )
    }
}

/// Why the gate refused a notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationRefusal {
    /// Notifications disabled by policy.
    Disabled,
    /// Pane is focused and policy is unfocused-only (the user
    /// is already looking at the output).
    Focused,
    /// Rate limit for the current window reached.
    RateLimited,
    /// Identical notification inside the coalesce window.
    Duplicate,
    /// Forged/unsanitised notification (control or spoof
    /// text, oversized fields, empty title+body, bad id).
    Invalid,
}

/// A notification as `parse_notification` would have made it:
/// sanitised, capped, non-empty, id well-formed. Forged pub
/// fields bypass parse, so the gate re-checks before the
/// text reaches the desktop (or is cloned into `recent`).
fn notification_is_valid(notification: &Notification) -> bool {
    // Source/urgency/id consistency (proof23): the parser
    // mints OSC 9/777 as Normal with no id; only OSC 99
    // carries urgency/id. A forged Critical OSC 9 must
    // not claim the critical rate-limit bypass.
    if notification.source != NotificationSource::Osc99
        && (notification.urgency != Urgency::Normal || notification.id.is_some())
    {
        return false;
    }
    if notification.title.is_empty() && notification.body.is_empty() {
        return false;
    }
    if notification.title != sanitize_host_text(&notification.title, MAX_TITLE_CHARS)
        || notification.body != sanitize_host_text(&notification.body, MAX_BODY_CHARS)
    {
        return false;
    }
    match &notification.id {
        None => true,
        Some(id) => {
            // Byte-length guard first: a forged mega-id was
            // counted whole before the <=64 check rejected it
            // (proof 21). 64 chars are at most 256 bytes.
            !id.is_empty()
                && id.len() <= 256
                && id.chars().take(65).count() <= 64
                && !id
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_hidden_format(c))
        }
    }
}

fn notification_identity(notification: &Notification) -> (u64, u64) {
    use std::hash::{Hash, Hasher};
    let mut a = std::collections::hash_map::DefaultHasher::new();
    notification.title.hash(&mut a);
    notification.body.hash(&mut a);
    notification.source.hash(&mut a);
    notification.urgency.hash(&mut a);
    notification.id.hash(&mut a);
    // Second hash with fields in reverse order and a domain
    // separator, so a single-hash collision cannot coalesce
    // two different notifications.
    let mut b = std::collections::hash_map::DefaultHasher::new();
    0x9e37_79b9_7f4a_7c15u64.hash(&mut b);
    notification.id.hash(&mut b);
    notification.urgency.hash(&mut b);
    notification.source.hash(&mut b);
    notification.body.hash(&mut b);
    notification.title.hash(&mut b);
    (a.finish(), b.finish())
}

/// Notification policy + rate limiting + coalescing.
///
/// Defaults are conservative in the OSC 52 style: allowed,
/// but only while unfocused, at most
/// [`DEFAULT_MAX_PER_WINDOW`] per minute, identical repeats
/// coalesced. Critical urgency bypasses the rate limit (a
/// program that can already print to the pane gains little
/// by lying about urgency, and a real critical alert must
/// not be eaten by an earlier chatty one) but not the
/// disabled/focused policy.
#[derive(Clone, Debug)]
pub struct NotificationGate {
    pub enabled: bool,
    pub unfocused_only: bool,
    pub max_per_window: usize,
    sent_ms: VecDeque<u64>,
    /// Identity of the last accepted notification (title,
    /// body, source, urgency, id) and when — not its summary
    /// string, which different notifications can share.
    /// Identities of recently accepted notifications, newest
    /// last, capped. Remembering only the *last* one let an
    /// alternating A/B/A/B critical flood bypass coalescing
    /// entirely (critical bypasses the rate limit by design).
    /// Identity hashes (two independent 64-bit hashes of
    /// title/body/source/urgency/id), not cloned strings: a
    /// distinct-notification flood cannot grow memory by
    /// string size, and the store is large enough that
    /// rotation cannot evict an unexpired identity.
    recent: VecDeque<((u64, u64), u64)>,
    /// Membership mirror of `recent` (proof 21): duplicate
    /// lookup and expiry were O(store) per evaluate, so a
    /// distinct-critical fill was quadratic. Timestamps in
    /// `recent` are non-decreasing (high-water clock), so
    /// expiry pops from the front.
    recent_ids: HashSet<(u64, u64)>,
    /// Highest clock reading seen; a clock stepping backwards
    /// must not freeze the rate/coalesce windows.
    high_water_ms: u64,
    refused: u64,
}

impl Default for NotificationGate {
    fn default() -> Self {
        NotificationGate {
            enabled: true,
            unfocused_only: true,
            max_per_window: DEFAULT_MAX_PER_WINDOW,
            sent_ms: VecDeque::new(),
            recent: VecDeque::new(),
            recent_ids: HashSet::new(),
            high_water_ms: 0,
            refused: 0,
        }
    }
}

impl NotificationGate {
    pub fn new() -> NotificationGate {
        NotificationGate::default()
    }
    pub fn refused_count(&self) -> u64 {
        self.refused
    }

    /// Decide whether `notification` may reach the desktop at
    /// `now_ms`. Allowed normal notifications are recorded
    /// for rate limiting; critical ones bypass the limit and
    /// are *not* recorded, so a critical flood cannot grow
    /// the window without bound (or eat the normal allowance).
    /// Refused ones only bump the counter.
    pub fn evaluate(
        &mut self,
        notification: &Notification,
        focused: bool,
        now_ms: u64,
    ) -> Result<(), NotificationRefusal> {
        let now_ms = now_ms.max(self.high_water_ms);
        self.high_water_ms = now_ms;
        // Identities expire with the coalesce window; the
        // store is bounded by refusing new identities when
        // full of unexpired ones, never by evicting — eviction
        // let a 17-identity rotation defeat coalescing.
        while let Some((identity, at)) = self.recent.front() {
            if now_ms.saturating_sub(*at) < COALESCE_WINDOW_MS {
                break;
            }
            let identity = *identity;
            self.recent.pop_front();
            self.recent_ids.remove(&identity);
        }
        let refusal = if !notification_is_valid(notification) {
            Some(NotificationRefusal::Invalid)
        } else if !self.enabled {
            Some(NotificationRefusal::Disabled)
        } else if self.unfocused_only && focused {
            Some(NotificationRefusal::Focused)
        } else if self.is_duplicate(notification, now_ms) {
            Some(NotificationRefusal::Duplicate)
        } else if self.recent.len() >= MAX_RECENT_IDENTITIES {
            Some(NotificationRefusal::RateLimited)
        } else if notification.urgency != Urgency::Critical
            && self.sent_in_window(now_ms) >= self.max_per_window.min(MAX_PER_WINDOW)
        {
            Some(NotificationRefusal::RateLimited)
        } else {
            None
        };
        match refusal {
            Some(reason) => {
                self.refused = self.refused.saturating_add(1);
                Err(reason)
            }
            None => {
                if notification.urgency != Urgency::Critical {
                    self.sent_ms.push_back(now_ms);
                }
                let identity = notification_identity(notification);
                self.recent_ids.insert(identity);
                self.recent.push_back((identity, now_ms));
                Ok(())
            }
        }
    }

    fn is_duplicate(&self, notification: &Notification, _now_ms: u64) -> bool {
        // Expiry already ran at the top of evaluate(), so
        // membership alone decides.
        self.recent_ids
            .contains(&notification_identity(notification))
    }

    fn sent_in_window(&mut self, now_ms: u64) -> usize {
        while let Some(front) = self.sent_ms.front() {
            if now_ms.saturating_sub(*front) >= RATE_WINDOW_MS {
                self.sent_ms.pop_front();
            } else {
                break;
            }
        }
        self.sent_ms.len()
    }
}

/// OSC 9;4 progress state (ConEmu / Windows Terminal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressState {
    /// 0: remove the progress indicator.
    Remove,
    /// 1: normal progress, percent meaningful.
    Normal,
    /// 2: error state.
    Error,
    /// 3: indeterminate (working, no percent).
    Indeterminate,
    /// 4: paused / warning.
    Paused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub state: ProgressState,
    /// 0..=100, clamped; meaningless for Remove/Indeterminate.
    pub percent: u8,
}

impl Progress {
    pub fn is_active(self) -> bool {
        self.state != ProgressState::Remove
    }
    pub fn label(self) -> String {
        match self.state {
            ProgressState::Remove => "progress cleared".to_string(),
            ProgressState::Normal => format!("{}%", self.percent.min(100)),
            ProgressState::Error => format!("error at {}%", self.percent.min(100)),
            ProgressState::Indeterminate => "working\u{2026}".to_string(),
            ProgressState::Paused => format!("paused at {}%", self.percent.min(100)),
        }
    }
}

/// Parse `9;4;<state>[;<percent>]`. Unknown states and
/// non-numeric fields are refused; percent clamps to 100
/// (programs routinely report 101 during rounding).
pub fn parse_progress(payload: &str) -> Option<Progress> {
    // Same 16 KiB examined bound as the neighbouring
    // host-OSC parsers: a digit flood is not scanned whole
    // to learn it clamps to 100 (proof25).
    if payload.len() > 16 * 1024 {
        return None;
    }
    // Command number follows the shared grammar (leading
    // zeros); the sub-command and state spellings are exact,
    // as pinned: `9;4;01;42` is not progress.
    let (command, rest) = crate::proof2::split_osc_command(payload)?;
    if command != 9 {
        return None;
    }
    let mut parts = rest.split(';');
    if parts.next()? != "4" {
        return None;
    }
    let state = match parts.next()? {
        "0" => ProgressState::Remove,
        "1" => ProgressState::Normal,
        "2" => ProgressState::Error,
        "3" => ProgressState::Indeterminate,
        "4" => ProgressState::Paused,
        _ => return None,
    };
    let percent = match parts.next() {
        None => 0,
        Some(raw) => {
            // Digits only; value clamps to 100 however many
            // digits (programs report 101+ while rounding),
            // computed without overflow on a huge field.
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let significant = raw.trim_start_matches('0');
            if significant.len() > 3 {
                100
            } else {
                significant.parse::<u32>().unwrap_or(0).min(100) as u8
            }
        }
    };
    if parts.next().is_some() {
        return None;
    }
    Some(Progress { state, percent })
}

/// Which dynamic colour an OSC addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ColorSlot {
    /// OSC 4 ; index
    Palette(u8),
    /// OSC 10
    Foreground,
    /// OSC 11
    Background,
    /// OSC 12
    Cursor,
    /// OSC 17 (selection background)
    SelectionBackground,
    /// OSC 19 (selection foreground)
    SelectionForeground,
}

impl ColorSlot {
    pub fn osc_number(self) -> u32 {
        match self {
            ColorSlot::Palette(_) => 4,
            ColorSlot::Foreground => 10,
            ColorSlot::Background => 11,
            ColorSlot::Cursor => 12,
            ColorSlot::SelectionBackground => 17,
            ColorSlot::SelectionForeground => 19,
        }
    }
}

/// One parsed colour OSC: set, query, or reset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColorOsc {
    Set {
        slot: ColorSlot,
        color: Rgb,
    },
    Query {
        slot: ColorSlot,
    },
    /// OSC 104 (palette; `None` index = all), 110/111/112/117/119.
    Reset {
        slot: Option<ColorSlot>,
    },
}

/// Parse a colour OSC payload (`4;…`, `10;…`, `104…`, …).
/// OSC 4 may carry several `index;spec` pairs; this returns
/// the first and [`parse_color_osc_all`] returns them all.
pub fn parse_color_osc(payload: &str) -> Option<ColorOsc> {
    parse_color_osc_all(payload).into_iter().next()
}

pub fn parse_color_osc_all(payload: &str) -> Vec<ColorOsc> {
    if payload.len() > 16 * 1024 {
        return Vec::new();
    }
    let Some((number, rest)) = crate::proof2::split_osc_command(payload) else {
        return Vec::new();
    };
    let rest = if payload.contains(';') {
        Some(rest)
    } else {
        None
    };
    // All-or-nothing: any malformed pair/spec/index, a
    // duplicate slot, or an over-cap tail refuses the whole
    // payload (empty result, nothing applied) instead of
    // silently applying the well-formed prefix. Callers
    // cannot distinguish partial application from success
    // through this API, so partial must not happen.
    let mut out = Vec::new();
    match number {
        4 => {
            let Some(rest) = rest else { return out };
            let fields: Vec<&str> = rest.split(';').collect();
            if fields.len() % 2 != 0 || fields.len() / 2 > 256 {
                return Vec::new();
            }
            let mut seen = [false; 256];
            for pair in fields.chunks(2) {
                let Some(index) = parse_palette_index(pair[0]) else {
                    return Vec::new();
                };
                if seen[index as usize] {
                    return Vec::new();
                }
                seen[index as usize] = true;
                let slot = ColorSlot::Palette(index);
                if pair[1] == "?" {
                    out.push(ColorOsc::Query { slot });
                } else if let Some(color) = parse_x_color(pair[1]) {
                    out.push(ColorOsc::Set { slot, color });
                } else {
                    return Vec::new();
                }
            }
        }
        10 | 11 | 12 | 17 | 19 => {
            // Several specs address successive dynamic colours
            // (OSC 10;fg;bg;cursor;…), xterm-style; specs for
            // slots we do not model are validated, then skipped
            // in place — a malformed spec still refuses whole,
            // so `10;garbage;red` cannot set the background.
            let first: u32 = number;
            let Some(rest) = rest else { return out };
            let specs: Vec<&str> = rest.split(';').collect();
            if specs.len() > 16 {
                return Vec::new();
            }
            for (offset, spec) in specs.iter().enumerate() {
                let parsed = if *spec == "?" {
                    None
                } else {
                    match parse_x_color(spec) {
                        Some(color) => Some(color),
                        None => return Vec::new(),
                    }
                };
                let slot = match first + offset as u32 {
                    10 => ColorSlot::Foreground,
                    11 => ColorSlot::Background,
                    12 => ColorSlot::Cursor,
                    17 => ColorSlot::SelectionBackground,
                    19 => ColorSlot::SelectionForeground,
                    _ => continue,
                };
                match parsed {
                    None => out.push(ColorOsc::Query { slot }),
                    Some(color) => out.push(ColorOsc::Set { slot, color }),
                }
            }
        }
        104 => match rest {
            None | Some("") => out.push(ColorOsc::Reset { slot: None }),
            Some(indices) => {
                let fields: Vec<&str> = indices.split(';').collect();
                if fields.len() > 256 {
                    return Vec::new();
                }
                let mut seen = [false; 256];
                for raw in fields {
                    let Some(index) = parse_palette_index(raw) else {
                        return Vec::new();
                    };
                    if seen[index as usize] {
                        return Vec::new();
                    }
                    seen[index as usize] = true;
                    out.push(ColorOsc::Reset {
                        slot: Some(ColorSlot::Palette(index)),
                    });
                }
            }
        },
        // Single-slot resets take no argument; a garbage
        // suffix is not a reset.
        110 | 111 | 112 | 117 | 119 if matches!(rest, None | Some("")) => {
            let slot = match number {
                110 => ColorSlot::Foreground,
                111 => ColorSlot::Background,
                112 => ColorSlot::Cursor,
                117 => ColorSlot::SelectionBackground,
                _ => ColorSlot::SelectionForeground,
            };
            out.push(ColorOsc::Reset { slot: Some(slot) });
        }
        _ => {}
    }
    out
}

/// A palette index as sent on the wire: decimal digits only
/// (no `+3`, no spaces), value at most 255.
fn parse_palette_index(raw: &str) -> Option<u8> {
    crate::proof2::parse_small_decimal(raw, 255).map(|v| v as u8)
}

/// Parse an X11 colour specification:
/// `rgb:r/g/b` (1–4 hex digits per component, scaled),
/// `rgbi:r/g/b` (floats 0..=1), `#rgb` / `#rrggbb` /
/// `#rrrgggbbb` / `#rrrrggggbbbb`, or a basic colour name.
/// Anything else (including out-of-range floats and NaN
/// spellings) is `None`.
pub fn parse_x_color(spec: &str) -> Option<Rgb> {
    if spec != spec.trim() {
        return None;
    }
    if spec.len() > 64 || spec.is_empty() {
        return None;
    }
    let lower_prefix = |n: usize| {
        spec.get(..n)
            .map(|head| head.to_ascii_lowercase())
            .unwrap_or_default()
    };
    if lower_prefix(4) == "rgb:" {
        let rest = &spec[4..];
        let mut parts = rest.split('/');
        let r = parse_hex_component(parts.next()?)?;
        let g = parse_hex_component(parts.next()?)?;
        let b = parse_hex_component(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        return Some(Rgb::new(r, g, b));
    }
    if lower_prefix(5) == "rgbi:" {
        let rest = &spec[5..];
        let mut parts = rest.split('/');
        let mut component = || {
            let value: f32 = parts.next()?.parse().ok()?;
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return None;
            }
            Some((value * 255.0).round() as u8)
        };
        let color = Rgb::new(component()?, component()?, component()?);
        if parts.next().is_some() {
            return None;
        }
        return Some(color);
    }
    if let Some(hex) = spec.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let per = match hex.len() {
            3 => 1,
            6 => 2,
            9 => 3,
            12 => 4,
            _ => return None,
        };
        let component = |idx: usize| parse_hex_component(&hex[idx * per..(idx + 1) * per]);
        return Some(Rgb::new(component(0)?, component(1)?, component(2)?));
    }
    named_color(&spec.to_ascii_lowercase())
}

/// One hex component of 1–4 digits, scaled to 0..=255 the
/// X11 way (value repeated to fill 16 bits, then high byte):
/// `f` → 255, `8` → 0x88, `8080` → 0x80.
fn parse_hex_component(raw: &str) -> Option<u8> {
    if raw.is_empty() || raw.len() > 4 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u32::from_str_radix(raw, 16).ok()?;
    let max = (1u32 << (4 * raw.len())) - 1;
    Some(((value * 255 + max / 2) / max) as u8)
}

fn named_color(name: &str) -> Option<Rgb> {
    Some(match name {
        "black" => Rgb::new(0, 0, 0),
        "red" => Rgb::new(255, 0, 0),
        "green" => Rgb::new(0, 128, 0),
        "lime" => Rgb::new(0, 255, 0),
        "blue" => Rgb::new(0, 0, 255),
        "yellow" => Rgb::new(255, 255, 0),
        "cyan" | "aqua" => Rgb::new(0, 255, 255),
        "magenta" | "fuchsia" => Rgb::new(255, 0, 255),
        "white" => Rgb::new(255, 255, 255),
        "gray" | "grey" => Rgb::new(128, 128, 128),
        "silver" => Rgb::new(192, 192, 192),
        "maroon" => Rgb::new(128, 0, 0),
        "olive" => Rgb::new(128, 128, 0),
        "purple" => Rgb::new(128, 0, 128),
        "teal" => Rgb::new(0, 128, 128),
        "navy" => Rgb::new(0, 0, 128),
        "orange" => Rgb::new(255, 165, 0),
        _ => return None,
    })
}

/// The pane's dynamic colours: defaults from the theme,
/// overrides set by program output, resets back to defaults.
/// Query responses are built from the *effective* colour, so
/// a program that set the background then queries it reads
/// back what it set (the behaviour TUIs test for).
#[derive(Clone, Debug)]
pub struct HostColors {
    defaults: [Rgb; 5],
    overrides: [Option<Rgb>; 5],
    palette: Vec<Option<Rgb>>,
}

impl HostColors {
    /// Defaults in slot order: foreground, background, cursor,
    /// selection background, selection foreground.
    pub fn new(foreground: Rgb, background: Rgb) -> HostColors {
        HostColors {
            defaults: [foreground, background, foreground, background, foreground],
            overrides: [None; 5],
            palette: vec![None; 256],
        }
    }

    /// Correct the default foreground/background (window
    /// scheme) without dropping program-set dynamic colours
    /// or palette overrides.
    pub fn set_defaults(&mut self, foreground: Rgb, background: Rgb) {
        self.defaults[0] = foreground;
        self.defaults[1] = background;
        self.defaults[2] = foreground;
        self.defaults[3] = background;
        self.defaults[4] = foreground;
    }

    fn slot_index(slot: ColorSlot) -> Option<usize> {
        Some(match slot {
            ColorSlot::Foreground => 0,
            ColorSlot::Background => 1,
            ColorSlot::Cursor => 2,
            ColorSlot::SelectionBackground => 3,
            ColorSlot::SelectionForeground => 4,
            ColorSlot::Palette(_) => return None,
        })
    }

    pub fn effective(&self, slot: ColorSlot) -> Option<Rgb> {
        match slot {
            ColorSlot::Palette(index) => self.palette[index as usize],
            slot => {
                let idx = HostColors::slot_index(slot)?;
                Some(self.overrides[idx].unwrap_or(self.defaults[idx]))
            }
        }
    }

    pub fn is_overridden(&self, slot: ColorSlot) -> bool {
        match slot {
            ColorSlot::Palette(index) => self.palette[index as usize].is_some(),
            slot => HostColors::slot_index(slot)
                .map(|idx| self.overrides[idx].is_some())
                .unwrap_or(false),
        }
    }

    /// Apply one parsed colour OSC. Returns the response
    /// bytes for a query (when the colour is known), else
    /// `None`. Palette queries for unset indices stay silent
    /// rather than inventing a colour the theme never chose.
    pub fn apply(&mut self, osc: &ColorOsc) -> Option<Vec<u8>> {
        match *osc {
            ColorOsc::Set { slot, color } => {
                match slot {
                    ColorSlot::Palette(index) => self.palette[index as usize] = Some(color),
                    slot => {
                        if let Some(idx) = HostColors::slot_index(slot) {
                            self.overrides[idx] = Some(color);
                        }
                    }
                }
                None
            }
            ColorOsc::Query { slot } => {
                let color = self.effective(slot)?;
                Some(color_response(slot, color))
            }
            ColorOsc::Reset { slot } => {
                match slot {
                    None => {
                        self.palette.iter_mut().for_each(|c| *c = None);
                    }
                    Some(ColorSlot::Palette(index)) => self.palette[index as usize] = None,
                    Some(slot) => {
                        if let Some(idx) = HostColors::slot_index(slot) {
                            self.overrides[idx] = None;
                        }
                    }
                }
                None
            }
        }
    }

    /// Convenience: parse + apply a whole payload, collecting
    /// any query responses in order.
    pub fn apply_payload(&mut self, payload: &str) -> Vec<u8> {
        let mut responses = Vec::new();
        for osc in parse_color_osc_all(payload) {
            if let Some(response) = self.apply(&osc) {
                responses.extend_from_slice(&response);
            }
        }
        responses
    }

    pub fn reset_all(&mut self) {
        self.overrides = [None; 5];
        self.palette.iter_mut().for_each(|c| *c = None);
    }
}

/// `OSC <n> ; rgb:rrrr/gggg/bbbb BEL` (palette form carries
/// the index: `OSC 4 ; index ; rgb:…`). Components are the
/// 8-bit value repeated to 16 bits, as xterm reports.
pub fn color_response(slot: ColorSlot, color: Rgb) -> Vec<u8> {
    let component = |v: u8| format!("{:02x}{:02x}", v, v);
    let spec = format!(
        "rgb:{}/{}/{}",
        component(color.r),
        component(color.g),
        component(color.b)
    );
    match slot {
        ColorSlot::Palette(index) => format!("\x1b]4;{index};{spec}\x07").into_bytes(),
        slot => format!("\x1b]{};{spec}\x07", slot.osc_number()).into_bytes(),
    }
}

/// OSC 22 pointer-shape request: a shape name (`text`,
/// `pointer`, `wait`, …) or `?` query. Names are sanitised
/// to a conservative alphabet; anything else is refused.
pub fn parse_pointer_shape(payload: &str) -> Option<String> {
    let (command, rest) = crate::proof2::split_osc_command(payload)?;
    if command != 22 || !payload.contains(';') {
        return None;
    }
    if rest == "?" {
        return Some("?".to_string());
    }
    if rest.is_empty()
        || rest.len() > 32
        || !rest.as_bytes()[0].is_ascii_alphabetic()
        || !rest.as_bytes()[rest.len() - 1].is_ascii_alphanumeric()
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(rest.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc9_and_777_notifications_sanitised() {
        let n = parse_notification("9;Build finished").unwrap();
        assert_eq!(n.body, "Build finished");
        assert_eq!(n.source, NotificationSource::Osc9);
        let n = parse_notification("777;notify;Tests;42 passed").unwrap();
        assert_eq!(n.title, "Tests");
        assert_eq!(n.body, "42 passed");
        assert_eq!(n.summary(), "Tests \u{2014} 42 passed");
        // Body may contain semicolons.
        let n = parse_notification("777;notify;T;a;b;c").unwrap();
        assert_eq!(n.body, "a;b;c");
        // Not notifications: cwd, progress, title, empty.
        for payload in ["9;9;/home/user", "9;4;1;50", "0;title", "9;", "9;   "] {
            assert_eq!(parse_notification(payload), None, "{payload}");
        }
        // Spoofing characters never survive.
        let n = parse_notification("9;pay\u{202e}load\u{200b}\x1b[31m now").unwrap();
        assert!(!n.body.contains('\u{202e}'));
        assert!(!n.body.contains('\x1b'));
        // Caps hold.
        let long = format!("9;{}", "x".repeat(5000));
        let n = parse_notification(&long).unwrap();
        assert_eq!(n.body.chars().count(), MAX_BODY_CHARS);
    }

    #[test]
    fn osc99_chunked_assembly() {
        let mut assembler = NotificationAssembler::new();
        assert_eq!(assembler.feed_osc99("i=build:d=0:p=title;Build "), None);
        assert_eq!(assembler.feed_osc99("i=build:d=0:p=title;finished"), None);
        assert_eq!(assembler.feed_osc99("i=build:d=0:p=body;in "), None);
        let n = assembler.feed_osc99("i=build:d=1:u=2:p=body;12s").unwrap();
        assert_eq!(n.title, "Build finished");
        assert_eq!(n.body, "in 12s");
        assert_eq!(n.urgency, Urgency::Critical);
        assert_eq!(n.id.as_deref(), Some("build"));
        assert_eq!(assembler.pending_count(), 0);
        // One-shot via parse_notification, base64 payload.
        let encoded = crate::osc52::encode_base64(b"Hello");
        let n = parse_notification(&format!("99;e=1;{encoded}")).unwrap();
        assert_eq!(n.title, "Hello");
        // Close drops a pending assembly.
        assert_eq!(assembler.feed_osc99("i=x:d=0;partial"), None);
        assert_eq!(assembler.feed_osc99("i=x:p=close;"), None);
        assert_eq!(assembler.pending_count(), 0);
        // Assembly flood is bounded.
        for i in 0..100 {
            let _ = assembler.feed_osc99(&format!("i=id{i}:d=0;chunk"));
        }
        assert!(assembler.pending_count() <= MAX_ASSEMBLIES);
        // Icon/query payloads are consumed, not surfaced.
        assert_eq!(assembler.feed_osc99("p=icon;AAAA"), None);
        assert_eq!(assembler.feed_osc99("p=?;"), None);
    }

    #[test]
    fn notification_gate_policy_rate_coalesce() {
        let note = |body: &str, urgency: Urgency| Notification {
            title: String::new(),
            body: body.to_string(),
            source: NotificationSource::Osc99,
            urgency,
            id: None,
        };
        let mut gate = NotificationGate::new();
        // Focused: refused by default policy.
        assert_eq!(
            gate.evaluate(&note("hi", Urgency::Normal), true, 0),
            Err(NotificationRefusal::Focused)
        );
        assert!(gate
            .evaluate(&note("hi", Urgency::Normal), false, 0)
            .is_ok());
        // Identical repeat coalesces.
        assert_eq!(
            gate.evaluate(&note("hi", Urgency::Normal), false, 1000),
            Err(NotificationRefusal::Duplicate)
        );
        // Rate limit after the window allowance.
        for i in 0..DEFAULT_MAX_PER_WINDOW {
            let _ = gate.evaluate(
                &note(&format!("n{i}"), Urgency::Normal),
                false,
                20_000 + i as u64,
            );
        }
        assert_eq!(
            gate.evaluate(&note("overflow", Urgency::Normal), false, 21_000),
            Err(NotificationRefusal::RateLimited)
        );
        // Critical bypasses rate limit, not the disabled switch.
        assert!(gate
            .evaluate(&note("fire", Urgency::Critical), false, 21_001)
            .is_ok());
        gate.enabled = false;
        assert_eq!(
            gate.evaluate(&note("fire2", Urgency::Critical), false, 21_002),
            Err(NotificationRefusal::Disabled)
        );
        assert!(gate.refused_count() >= 3);
        // Window slides: a minute later normal notes pass.
        gate.enabled = true;
        assert!(gate
            .evaluate(&note("later", Urgency::Normal), false, 200_000)
            .is_ok());
    }

    #[test]
    fn progress_parsing() {
        assert_eq!(
            parse_progress("9;4;1;42"),
            Some(Progress {
                state: ProgressState::Normal,
                percent: 42
            })
        );
        assert_eq!(parse_progress("9;4;1;101").unwrap().percent, 100);
        assert_eq!(
            parse_progress("9;4;3").unwrap().state,
            ProgressState::Indeterminate
        );
        assert!(!parse_progress("9;4;0;0").unwrap().is_active());
        assert_eq!(parse_progress("9;4;2;77").unwrap().label(), "error at 77%");
        for bad in ["9;4;9;10", "9;4;1;abc", "9;4;1;10;extra", "9;5;1;10"] {
            assert_eq!(parse_progress(bad), None, "{bad}");
        }
    }

    #[test]
    fn x_color_specs() {
        assert_eq!(parse_x_color("rgb:ff/00/80"), Some(Rgb::new(255, 0, 128)));
        assert_eq!(parse_x_color("rgb:f/0/8"), Some(Rgb::new(255, 0, 136)));
        assert_eq!(
            parse_x_color("rgb:ffff/0000/8080"),
            Some(Rgb::new(255, 0, 128))
        );
        assert_eq!(parse_x_color("rgbi:1/0/0.5"), Some(Rgb::new(255, 0, 128)));
        assert_eq!(parse_x_color("#f08"), Some(Rgb::new(255, 0, 136)));
        assert_eq!(parse_x_color("#ff0080"), Some(Rgb::new(255, 0, 128)));
        assert_eq!(parse_x_color("#ffff00008080"), Some(Rgb::new(255, 0, 128)));
        assert_eq!(parse_x_color("red"), Some(Rgb::new(255, 0, 0)));
        assert_eq!(parse_x_color("GREY"), Some(Rgb::new(128, 128, 128)));
        for bad in [
            "rgb:ff/00",
            "rgb:gg/00/00",
            "rgbi:2/0/0",
            "rgbi:NaN/0/0",
            "#ff00",
            "chartreuse-ish",
            "",
        ] {
            assert_eq!(parse_x_color(bad), None, "{bad}");
        }
    }

    #[test]
    fn host_colors_set_query_reset() {
        let mut colors = HostColors::new(Rgb::new(220, 220, 220), Rgb::new(16, 16, 20));
        // Query answers with the default, xterm 16-bit form.
        let response = colors.apply_payload("11;?");
        assert_eq!(response, b"\x1b]11;rgb:1010/1010/1414\x07");
        // Set then query reads back the set value.
        assert!(colors.apply_payload("11;rgb:ff/ff/ff").is_empty());
        assert_eq!(colors.effective(ColorSlot::Background), Some(Rgb::WHITE));
        assert!(colors.is_overridden(ColorSlot::Background));
        assert_eq!(
            colors.apply_payload("11;?"),
            b"\x1b]11;rgb:ffff/ffff/ffff\x07"
        );
        // Reset restores the default.
        colors.apply_payload("111");
        assert_eq!(
            colors.effective(ColorSlot::Background),
            Some(Rgb::new(16, 16, 20))
        );
        // Palette pairs, query of unset index stays silent.
        assert!(colors.apply_payload("4;1;?").is_empty());
        colors.apply_payload("4;1;rgb:ff/00/00;2;rgb:00/ff/00");
        assert_eq!(
            colors.apply_payload("4;1;?"),
            b"\x1b]4;1;rgb:ffff/0000/0000\x07"
        );
        colors.apply_payload("104;1");
        assert_eq!(colors.effective(ColorSlot::Palette(1)), None);
        assert!(colors.effective(ColorSlot::Palette(2)).is_some());
        colors.apply_payload("104");
        assert_eq!(colors.effective(ColorSlot::Palette(2)), None);
        // Hostile payloads do nothing.
        assert!(colors.apply_payload("11;rgb:zz/zz/zz").is_empty());
        assert!(colors.apply_payload("999;?").is_empty());
        assert_eq!(
            colors.effective(ColorSlot::Background),
            Some(Rgb::new(16, 16, 20))
        );
    }

    #[test]
    fn pointer_shape_names() {
        assert_eq!(parse_pointer_shape("22;text").as_deref(), Some("text"));
        assert_eq!(parse_pointer_shape("22;?").as_deref(), Some("?"));
        assert_eq!(parse_pointer_shape("22;../etc"), None);
        assert_eq!(parse_pointer_shape("22;"), None);
        assert_eq!(parse_pointer_shape("0;title"), None);
    }

    // ---- proof round: seeded/hostile depth ----

    fn assert_clean(text: &str, max_chars: usize) {
        assert!(text.chars().count() <= max_chars, "{text:?}");
        for c in text.chars() {
            assert!(!c.is_control(), "{text:?}");
            assert!(
                !matches!(c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
                    | '\u{17b4}' | '\u{17b5}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                    | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                    | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
                    | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
                    | '\u{e0100}'..='\u{e01ef}'),
                "hidden {c:?} in {text:?}"
            );
        }
    }

    #[test]
    fn sanitize_strips_the_full_hidden_format_family() {
        let hostile = "a\u{61c}b\u{180e}c\u{ad}d\u{34f}e\u{115f}f\u{1160}g\
                       \u{17b4}h\u{3164}i\u{ffa0}j\u{fe0f}k\u{e0100}l\
                       \u{e0001}m\u{e0061}n\u{fff9}o\u{2065}p";
        let cleaned = sanitize_host_text(hostile, 128);
        assert_eq!(cleaned, "abcdefghijklmnop");
        assert_clean(&cleaned, 128);
        // Idempotent and capped; a flood of hidden chars
        // past the examined bound fails closed instead of
        // being scanned whole (proof15, reversing the
        // flood-does-not-hide-text contract).
        let flood = format!("{}ok", "\u{200b}".repeat(100_000));
        assert_eq!(sanitize_host_text(&flood, 128), "");
        let once = sanitize_host_text(hostile, 4);
        assert_eq!(sanitize_host_text(&once, 4), once);
        // Notification titles/bodies inherit the discipline.
        let n = parse_notification("9;pay\u{61c}load\u{e0061} now").unwrap();
        assert_eq!(n.body, "payload now");
    }

    #[test]
    fn osc99_ids_cannot_collide_through_sanitising() {
        // Ids that only differ in characters sanitising would
        // strip/collapse must not merge two assemblies into
        // one (chunk hijack), and over-long ids must not merge
        // through truncation either.
        let mut a = NotificationAssembler::new();
        assert_eq!(a.feed_osc99("i=a b:d=0;first "), None);
        assert_eq!(a.feed_osc99("i=a  b:d=0;second "), None);
        assert_eq!(a.pending_count(), 0);
        assert_eq!(a.feed_osc99("i=x\u{202e}y:d=0;chunk"), None);
        assert_eq!(a.pending_count(), 0);
        let long = "i".repeat(65);
        assert_eq!(a.feed_osc99(&format!("i={long}:d=0;chunk")), None);
        assert_eq!(a.pending_count(), 0);
        // Distinct well-formed ids interleave cleanly.
        assert_eq!(a.feed_osc99("i=one:d=0;One "), None);
        assert_eq!(a.feed_osc99("i=two:d=0;Two "), None);
        let n = a.feed_osc99("i=two:d=1;done").unwrap();
        assert_eq!(n.title, "Two done");
        assert_eq!(n.id.as_deref(), Some("two"));
        let n = a.feed_osc99("i=one:d=1;done").unwrap();
        assert_eq!(n.title, "One done");
    }

    #[test]
    fn osc99_metadata_is_strict_and_urgency_sticks() {
        let mut a = NotificationAssembler::new();
        // Urgency set on an early chunk is not downgraded by a
        // final chunk that simply omits `u=`.
        assert_eq!(a.feed_osc99("i=u:d=0:u=2;Fire "), None);
        let n = a.feed_osc99("i=u:d=1;now").unwrap();
        assert_eq!(n.urgency, Urgency::Critical);
        // Malformed metadata values are refused, not guessed:
        // d=banana must not complete an assembly early.
        assert_eq!(a.feed_osc99("i=m:d=0;part "), None);
        assert_eq!(a.feed_osc99("i=m:d=banana;rest"), None);
        assert_eq!(a.pending_count(), 1);
        let n = a.feed_osc99("i=m:d=1;rest").unwrap();
        assert_eq!(n.title, "part rest");
        for bad in [
            "i=x:e=2;AAAA",
            "i=x:u=9;hi",
            "i=x:i=y;hi",
            "d=0:d=1;hi",
            "p=title:p=body;hi",
        ] {
            assert_eq!(a.feed_osc99(bad), None, "{bad}");
            assert_eq!(a.pending_count(), 0, "{bad}");
        }
        // A final chunk that fails to decode frees its slot
        // instead of leaking a pending assembly forever.
        assert_eq!(a.feed_osc99("i=z:d=0;part"), None);
        assert_eq!(a.pending_count(), 1);
        assert_eq!(a.feed_osc99("i=z:d=1:e=1;!!!not-base64!!!"), None);
        assert_eq!(a.pending_count(), 0);
    }

    #[test]
    fn gate_critical_flood_is_bounded_and_identity_is_exact() {
        let note = |title: &str, body: &str, urgency: Urgency| Notification {
            title: title.to_string(),
            body: body.to_string(),
            source: NotificationSource::Osc99,
            urgency,
            id: None,
        };
        let mut gate = NotificationGate::new();
        // Critical bypasses the rate limit; it must not grow
        // the rate window without bound while doing so.
        for i in 0..10_000 {
            assert!(gate
                .evaluate(
                    &note("", &format!("fire{i}"), Urgency::Critical),
                    false,
                    1_000
                )
                .is_ok());
        }
        assert!(gate.sent_ms.len() <= DEFAULT_MAX_PER_WINDOW);
        // …and a normal note afterwards is judged on normal
        // traffic, not on the critical flood.
        assert!(gate
            .evaluate(&note("", "normal", Urgency::Normal), false, 1_000)
            .is_ok());
        // Duplicate identity is the notification, not its
        // one-line summary: "a — b" as a title is not title
        // "a" + body "b", and urgency/source distinguish too.
        let mut gate = NotificationGate::new();
        assert!(gate
            .evaluate(&note("a \u{2014} b", "", Urgency::Normal), false, 0)
            .is_ok());
        assert!(gate
            .evaluate(&note("a", "b", Urgency::Normal), false, 1)
            .is_ok());
        assert!(gate
            .evaluate(&note("a", "b", Urgency::Critical), false, 2)
            .is_ok());
        assert_eq!(
            gate.evaluate(&note("a", "b", Urgency::Critical), false, 3),
            Err(NotificationRefusal::Duplicate)
        );
        // A clock stepping backwards does not freeze the
        // window open or shut forever.
        let mut gate = NotificationGate::new();
        for i in 0..DEFAULT_MAX_PER_WINDOW {
            assert!(gate
                .evaluate(&note("", &format!("n{i}"), Urgency::Normal), false, 100_000)
                .is_ok());
        }
        assert_eq!(
            gate.evaluate(&note("", "backwards", Urgency::Normal), false, 0),
            Err(NotificationRefusal::RateLimited)
        );
        assert!(gate
            .evaluate(&note("", "later", Urgency::Normal), false, 200_000)
            .is_ok());
        // Zero allowance: normal refused, critical still heard.
        let mut gate = NotificationGate::new();
        gate.max_per_window = 0;
        assert_eq!(
            gate.evaluate(&note("", "n", Urgency::Normal), false, 0),
            Err(NotificationRefusal::RateLimited)
        );
        assert!(gate
            .evaluate(&note("", "c", Urgency::Critical), false, 0)
            .is_ok());
    }

    #[test]
    fn color_osc_full_palette_multi_reset_and_dynamic_lists() {
        // A program setting the whole 256 palette in one OSC
        // gets all of it, not the first 32 pairs.
        let mut payload = String::from("4");
        for i in 0..256 {
            payload.push_str(&format!(";{i};rgb:ff/00/{:02x}", i % 256));
        }
        let parsed = parse_color_osc_all(&payload);
        assert_eq!(parsed.len(), 256);
        let mut colors = HostColors::new(Rgb::WHITE, Rgb::BLACK);
        colors.apply_payload(&payload);
        assert!(colors.effective(ColorSlot::Palette(255)).is_some());
        assert!(colors.effective(ColorSlot::Palette(200)).is_some());
        // OSC 104 resets every listed index. A junk entry
        // refuses the whole payload (proof round 11,
        // chief-call: junk was previously skipped, applying
        // the rest with no signal of partial application).
        colors.apply_payload("104;1;2;300;+3;4");
        assert!(colors.effective(ColorSlot::Palette(1)).is_some());
        assert!(colors.effective(ColorSlot::Palette(2)).is_some());
        assert!(colors.effective(ColorSlot::Palette(4)).is_some());
        colors.apply_payload("104;1;2;4");
        assert_eq!(colors.effective(ColorSlot::Palette(1)), None);
        assert_eq!(colors.effective(ColorSlot::Palette(2)), None);
        assert!(colors.effective(ColorSlot::Palette(3)).is_some());
        assert_eq!(colors.effective(ColorSlot::Palette(4)), None);
        // Reset OSCs with garbage suffixes do nothing.
        colors.apply_payload("11;rgb:ff/ff/ff");
        colors.apply_payload("111;garbage");
        assert_eq!(colors.effective(ColorSlot::Background), Some(Rgb::WHITE));
        colors.apply_payload("111");
        assert_eq!(colors.effective(ColorSlot::Background), Some(Rgb::BLACK));
        // OSC 10 with several specs addresses 10, 11, 12, …
        // in order (xterm), queries included.
        let parsed = parse_color_osc_all("10;rgb:ff/00/00;rgb:00/ff/00;?");
        assert_eq!(
            parsed,
            vec![
                ColorOsc::Set {
                    slot: ColorSlot::Foreground,
                    color: Rgb::new(255, 0, 0)
                },
                ColorOsc::Set {
                    slot: ColorSlot::Background,
                    color: Rgb::new(0, 255, 0)
                },
                ColorOsc::Query {
                    slot: ColorSlot::Cursor
                },
            ]
        );
        // Colour spec prefixes are case-insensitive.
        assert_eq!(parse_x_color("RGB:FF/00/80"), Some(Rgb::new(255, 0, 128)));
        assert_eq!(parse_x_color("RGBI:1/0/0.5"), Some(Rgb::new(255, 0, 128)));
    }

    #[test]
    fn progress_and_notification_prefixes_are_exact() {
        assert_eq!(parse_notification("9;9"), None);
        assert_eq!(parse_notification("9;4"), None);
        let n = parse_notification("9;40;hello").unwrap();
        assert_eq!(n.body, "40;hello");
        let n = parse_notification("9;99;hello").unwrap();
        assert_eq!(n.body, "99;hello");
        // Percent: leading zeros and big values clamp, signs
        // and junk refuse, state spelling is exact.
        assert_eq!(parse_progress("9;4;1;00042").unwrap().percent, 42);
        assert_eq!(parse_progress("9;4;1;9999999999").unwrap().percent, 100);
        assert_eq!(parse_progress("9;4;1;+42"), None);
        assert_eq!(parse_progress("9;4;01;42"), None);
        assert_eq!(parse_progress("9;4;1;42 "), None);
        // Pointer shapes are names, not punctuation/digits.
        assert_eq!(parse_pointer_shape("22;123"), None);
        assert_eq!(parse_pointer_shape("22;-x"), None);
        assert_eq!(parse_pointer_shape("22;x1").as_deref(), Some("x1"));
    }

    #[test]
    fn seeded_hostile_payloads_stay_sanitised_and_bounded() {
        let alphabet: &[char] = &[
            'a',
            'Z',
            '0',
            ';',
            '=',
            ':',
            ' ',
            '\u{1b}',
            '\u{7}',
            '\u{202e}',
            '\u{200b}',
            '\u{61c}',
            '\u{e0061}',
            'é',
            '\n',
            '\u{fe0f}',
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut assembler = NotificationAssembler::new();
        let mut gate = NotificationGate::new();
        for round in 0..600u64 {
            let text: String = (0..(next() % 200))
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            for payload in [
                format!("9;{text}"),
                format!("777;notify;{text};{text}"),
                format!("99;i=id{}:d={};{text}", round % 20, round % 2),
            ] {
                if let Some(n) = parse_notification(&payload) {
                    assert_clean(&n.title, MAX_TITLE_CHARS);
                    assert_clean(&n.body, MAX_BODY_CHARS);
                    let _ = gate.evaluate(&n, false, round * 1_000);
                }
            }
            let _ = assembler.feed_osc99(&format!("i=id{}:d=0;{text}", round % 20));
            assert!(assembler.pending_count() <= MAX_ASSEMBLIES);
            assert!(gate.sent_ms.len() <= DEFAULT_MAX_PER_WINDOW + 1);
            let _ = parse_color_osc_all(&format!("4;{text}"));
            let _ = parse_progress(&format!("9;4;{text}"));
        }
    }
    #[test]
    fn gate_coalesces_alternating_critical_flood() {
        // Alternating two critical bodies used to bypass
        // coalescing (only the last identity was remembered)
        // and critical bypasses the rate limit: unbounded
        // desktop spam from two strings.
        let note = |body: &str| Notification {
            title: String::new(),
            body: body.to_string(),
            source: NotificationSource::Osc99,
            urgency: Urgency::Critical,
            id: None,
        };
        let mut gate = NotificationGate::new();
        assert!(gate.evaluate(&note("a"), false, 0).is_ok());
        assert!(gate.evaluate(&note("b"), false, 1).is_ok());
        for t in 2..100u64 {
            let body = if t % 2 == 0 { "a" } else { "b" };
            assert_eq!(
                gate.evaluate(&note(body), false, t),
                Err(NotificationRefusal::Duplicate),
                "t={t}"
            );
        }
        // After the coalesce window the same body is news again.
        assert!(gate
            .evaluate(&note("a"), false, COALESCE_WINDOW_MS + 1)
            .is_ok());
        // A hostile allowance cannot unbound the sent deque.
        let mut gate = NotificationGate::new();
        gate.max_per_window = usize::MAX;
        let normal = |i: usize| Notification {
            title: String::new(),
            body: format!("n{i}"),
            source: NotificationSource::Osc9,
            urgency: Urgency::Normal,
            id: None,
        };
        for i in 0..MAX_PER_WINDOW {
            assert!(gate.evaluate(&normal(i), false, 0).is_ok());
        }
        assert_eq!(
            gate.evaluate(&normal(MAX_PER_WINDOW), false, 0),
            Err(NotificationRefusal::RateLimited)
        );
        assert!(gate.sent_ms.len() <= MAX_PER_WINDOW);
    }

    #[test]
    fn assembler_many_small_chunks_stay_capped() {
        // One char per chunk past the cap: field stays capped
        // and completion still works (the per-chunk cost no
        // longer rescans the field; see title_chars).
        let mut a = NotificationAssembler::new();
        for _ in 0..(MAX_ASSEMBLY_CHARS + 500) {
            assert_eq!(a.feed_osc99("i=x:d=0;\u{e9}"), None);
        }
        let done = a.feed_osc99("i=x:d=1;tail").expect("completes");
        assert!(done.title.chars().count() <= MAX_TITLE_CHARS);
        assert_eq!(a.pending_count(), 0);
    }

    #[test]
    fn osc9_subcommand_precision() {
        // 9;99;… is text, 9;9;… is cwd, 9;4;… is progress,
        // with or without leading zeros on the sub-command.
        assert!(parse_notification("9;99;hello").is_some());
        assert!(parse_notification("9;9;/tmp").is_none());
        assert!(parse_notification("9;09;/tmp").is_none());
        assert!(parse_notification("9;4;1;50").is_none());
        assert!(parse_notification("9;40;hello").is_some());
        assert!(parse_notification("9;").is_none());
        assert!(parse_notification("9").is_none());
    }
}
