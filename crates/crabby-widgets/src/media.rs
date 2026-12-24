//! Media (now-playing) via MPRIS over the D-Bus session bus
//! (Linux), using `platform::dbus_client` + `platform::dbus`.
//!
//! The provider lists `org.mpris.MediaPlayer2.*` names,
//! reads each player's `org.mpris.MediaPlayer2.Player`
//! properties (`PlaybackStatus`, `Metadata`, `Position`,
//! `Can*`) plus the root `Identity` for source attribution,
//! and picks Playing > Paused > Stopped with a deterministic
//! bus-name tie-break. Transport commands go back over the
//! same bus, gated on the player's advertised capabilities.
//!
//! Honesty rules: no session bus, no players, or every player
//! erroring is `NotConnected` with the actual reason — never
//! a fabricated track; controls are enabled per capability,
//! not blanket; demo/render never touches the bus (the binary
//! constructs the labelled demo state). Windows SMTC and
//! macOS MediaRemote are not implemented and say so.
//!
//! Hostile-input posture: metadata is capped and sanitized
//! (control/bidi stripped), player/property counts are
//! capped, times are range-checked, and every call has a
//! bounded timeout so a hung player cannot stall the board.

use std::time::Duration;

use platform::dbus::Value;

pub const MPRIS_PREFIX: &str = "org.mpris.MediaPlayer2.";
pub const MPRIS_PATH: &str = "/org/mpris/MediaPlayer2";
pub const MPRIS_ROOT_IFACE: &str = "org.mpris.MediaPlayer2";
pub const MPRIS_PLAYER_IFACE: &str = "org.mpris.MediaPlayer2.Player";
const MAX_PLAYERS: usize = 16;
const MAX_NAMES: usize = 512;
const MAX_PROPERTIES: usize = 128;
const MAX_METADATA: usize = 64;
const MAX_TITLE_CHARS: usize = 200;
const MAX_IDENTITY_CHARS: usize = 80;
/// A week of microseconds: beyond that a position/duration
/// is hostile or corrupt, not a track.
const MAX_TRACK_MICROS: i64 = 7 * 86_400 * 1_000_000;

/// Strip control/bidi characters, collapse whitespace, cap.
/// (Same rules as weather text; duplicated so each provider
/// module stands alone.)
/// Invisible/format characters that can split, pad or
/// reorder displayed metadata without changing its look.
pub(crate) fn is_format_spoof(c: char) -> bool {
    c.is_control()
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{00ad}' | '\u{034f}'
            | '\u{180b}'..='\u{180e}' | '\u{feff}' | '\u{fff0}'..='\u{fffb}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}'
                | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}'
            | '\u{e0000}'..='\u{e00ff}' | '\u{fffc}'
                | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'
                | '\u{17b4}' | '\u{17b5}' | '\u{2028}' | '\u{2029}'
                | '\u{206a}'..='\u{206f}' | '\u{2800}'
                | '\u{180b}'..='\u{180d}' | '\u{180f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        )
}

pub fn sanitize_media_text(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut last_space = true;
    // Bounded scan: a megabyte of spaces/control characters
    // after the cap is not walked (and the cap check is O(1),
    // not a recount of the output per character).
    // Junk-prefix budget (proof20): leading spaces/format
    // chars must not hide the real title, within a hard
    // scan bound.
    for c in text
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(64).max(16_384))
    {
        if is_format_spoof(c) && !c.is_control() {
            // Invisible format payload is stripped, not turned
            // into a word break: "So\u{200b}ng" is "Song".
            continue;
        }
        if is_format_spoof(c) || c.is_whitespace() {
            if !last_space && out_chars < max_chars {
                out.push(' ');
                out_chars += 1;
                last_space = true;
            }
            continue;
        }
        if out_chars >= max_chars {
            break;
        }
        out.push(c);
        out_chars += 1;
        last_space = false;
    }
    out.trim().to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaybackState {
    Playing,
    Paused,
    Stopped,
}

impl PlaybackState {
    pub fn label(self) -> &'static str {
        match self {
            PlaybackState::Playing => "Playing",
            PlaybackState::Paused => "Paused",
            PlaybackState::Stopped => "Stopped",
        }
    }
    /// Selection rank: Playing beats Paused beats Stopped.
    fn rank(self) -> u8 {
        match self {
            PlaybackState::Playing => 0,
            PlaybackState::Paused => 1,
            PlaybackState::Stopped => 2,
        }
    }
    pub fn from_mpris(text: &str) -> Option<Self> {
        match text {
            "Playing" => Some(PlaybackState::Playing),
            "Paused" => Some(PlaybackState::Paused),
            "Stopped" => Some(PlaybackState::Stopped),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MediaSession {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub state: PlaybackState,
    pub position_secs: Option<f64>,
    pub duration_secs: Option<f64>,
    /// Which app/session this came from, e.g. "Spotify (MPRIS)".
    /// Required for display, like weather attribution.
    pub source: String,
    /// D-Bus well-known name commands are sent to; empty
    /// when the session has no live transport (controls
    /// stay disabled).
    pub bus_name: String,
    /// `mpris:trackid`, needed for SetPosition.
    pub track_id: Option<String>,
    pub can_play: bool,
    pub can_pause: bool,
    pub can_go_next: bool,
    pub can_go_previous: bool,
    pub can_seek: bool,
    /// MPRIS `CanControl`: false means no transport method may
    /// be sent at all, whatever the individual `Can*` say.
    pub can_control: bool,
}

/// Strict MPRIS player bus-name shape (well-known name whose
/// suffix elements are valid bus-name elements).
pub fn valid_mpris_bus_name(name: &str) -> bool {
    name.len() <= 255
        && name.starts_with(MPRIS_PREFIX)
        && name.len() > MPRIS_PREFIX.len()
        && name[MPRIS_PREFIX.len()..].split('.').all(|el| {
            !el.is_empty()
                && (el.as_bytes()[0].is_ascii_alphabetic() || el.as_bytes()[0] == b'_')
                && el
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        })
}

/// Strict D-Bus object path for `mpris:trackid`.
pub fn valid_track_id(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|el| !el.is_empty() && el.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

impl MediaSession {
    pub fn validate(&self) -> Result<(), String> {
        // A directly-constructed/forged session must not carry
        // control/bidi/zero-width payload past the gate that
        // controls_enabled/select_session rely on: extraction
        // sanitizes, validation refuses.
        for (name, field) in [
            ("title", &self.title),
            ("artist", &self.artist),
            ("album", &self.album),
            ("source", &self.source),
        ] {
            if field.chars().any(is_format_spoof) {
                return Err(format!("media {name} contains control/format characters"));
            }
        }
        if self.title.trim().is_empty() || self.title.chars().count() > MAX_TITLE_CHARS {
            return Err("media session has no (bounded) title".into());
        }
        if self.source.trim().is_empty() || self.source.chars().count() > 128 {
            return Err("media session has no source attribution".into());
        }
        if self.artist.chars().count() > MAX_TITLE_CHARS
            || self.album.chars().count() > MAX_TITLE_CHARS
        {
            return Err("media session artist/album is unbounded".into());
        }
        if !valid_mpris_bus_name(&self.bus_name) {
            return Err("media session bus name is not an MPRIS player".into());
        }
        if let Some(track) = &self.track_id {
            if !valid_track_id(track) {
                return Err("media session track id is not an object path".into());
            }
        }
        for (name, v) in [
            ("position", self.position_secs),
            ("duration", self.duration_secs),
        ] {
            if let Some(v) = v {
                if !v.is_finite() || v < 0.0 || v > 7.0 * 86_400.0 {
                    return Err(format!("media {name} is not a plausible time"));
                }
            }
        }
        if let (Some(pos), Some(dur)) = (self.position_secs, self.duration_secs) {
            if pos > dur + 1.0 {
                return Err("media position outside duration".into());
            }
        }
        Ok(())
    }

    /// 0.0..=1.0 progress, when both position and a positive
    /// duration are known.
    pub fn progress(&self) -> Option<f32> {
        match (self.position_secs, self.duration_secs) {
            // Position past duration is incoherent, not
            // "100% played" (proof18).
            (Some(pos), Some(dur))
                if pos.is_finite() && dur.is_finite() && pos >= 0.0 && dur > 0.0 && pos <= dur =>
            {
                Some((pos / dur) as f32)
            }
            _ => None,
        }
    }

    pub fn artist_album_label(&self) -> String {
        match (self.artist.trim(), self.album.trim()) {
            ("", "") => self.source.clone(),
            (artist, "") => artist.to_string(),
            ("", album) => album.to_string(),
            (artist, album) => format!("{artist} — {album}"),
        }
    }

    /// PlayPause is live only when the player says the
    /// opposite transition is allowed.
    pub fn can_play_pause(&self) -> bool {
        if !self.can_control {
            return false;
        }
        match self.state {
            PlaybackState::Playing => self.can_pause,
            PlaybackState::Paused | PlaybackState::Stopped => self.can_play,
        }
    }

    pub fn any_control_enabled(&self) -> bool {
        self.can_control
            && (self.can_play_pause()
                || self.can_go_next
                || self.can_go_previous
                || self.can_seek
                || self.state != PlaybackState::Stopped)
    }
}

/// `3:07` for a position/duration in seconds.
pub fn format_track_time(secs: f64) -> String {
    if !secs.is_finite() || secs <= 0.0 {
        return "0:00".into();
    }
    // Cap at a week so a hostile duration cannot print an
    // unbounded minute count.
    let secs = secs.min(7.0 * 86_400.0) as i64;
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// A transport command for the current session.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MediaCommand {
    PlayPause,
    Next,
    Previous,
    Stop,
    /// Relative seek in seconds (may be negative).
    SeekBy(f64),
    /// Absolute position in seconds (SetPosition).
    SetPosition(f64),
}

impl MediaCommand {
    pub fn label(self) -> &'static str {
        match self {
            MediaCommand::PlayPause => "Play/pause",
            MediaCommand::Next => "Next track",
            MediaCommand::Previous => "Previous track",
            MediaCommand::Stop => "Stop",
            MediaCommand::SeekBy(_) => "Seek",
            MediaCommand::SetPosition(_) => "Set position",
        }
    }
    /// Whether the session advertises this command.
    pub fn allowed_on(self, session: &MediaSession) -> bool {
        if !session.can_control || !valid_mpris_bus_name(&session.bus_name) {
            return false;
        }
        match self {
            MediaCommand::PlayPause => session.can_play_pause(),
            MediaCommand::Next => session.can_go_next,
            MediaCommand::Previous => session.can_go_previous,
            // Stop has no Can* property in MPRIS; it is live
            // whenever a controllable session is not stopped.
            MediaCommand::Stop => session.state != PlaybackState::Stopped,
            MediaCommand::SeekBy(secs) => {
                session.can_seek
                    && secs.is_finite()
                    && secs.abs() <= 3600.0
                    // A seek that lands outside the known track
                    // is not the command the UI offered.
                    && session
                        .position_secs
                        .is_none_or(|pos| pos + secs >= -1.0)
                    && match (session.position_secs, session.duration_secs) {
                        (Some(pos), Some(dur)) => pos + secs <= dur + 1.0,
                        _ => true,
                    }
            }
            MediaCommand::SetPosition(secs) => {
                session.can_seek
                    && secs.is_finite()
                    && secs >= 0.0
                    && secs <= 7.0 * 86_400.0
                    && session.duration_secs.is_none_or(|dur| secs <= dur + 1.0)
                    && session.track_id.as_deref().is_some_and(valid_track_id)
            }
        }
    }
}

/// What the media widget can show right now.
#[derive(Clone, Debug, PartialEq)]
pub enum MediaState {
    /// No bus / no player / demo. `detail` says which.
    NotConnected {
        detail: String,
    },
    /// A poll is in flight; nothing read yet.
    Loading,
    Session(MediaSession),
}

impl MediaState {
    pub fn not_connected(detail: impl Into<String>) -> Self {
        MediaState::NotConnected {
            detail: sanitize_media_text(&detail.into(), 300),
        }
    }

    /// Demo/render state: labelled, bus never touched.
    pub fn demo() -> Self {
        MediaState::NotConnected {
            detail: "Demo board: the media session is not read in \
                     demo/render mode. Outside demo, now-playing comes \
                     from MPRIS players on the D-Bus session bus."
                .into(),
        }
    }

    pub fn headline(&self) -> String {
        match self {
            MediaState::NotConnected { .. } => "No media session".into(),
            MediaState::Loading => "Looking for players…".into(),
            MediaState::Session(s) => s.title.clone(),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            MediaState::NotConnected { detail } => detail.clone(),
            MediaState::Loading => "Looking for MPRIS players on the D-Bus session bus…".into(),
            MediaState::Session(s) => {
                format!(
                    "{} · {} · {}",
                    s.state.label(),
                    s.artist_album_label(),
                    s.source
                )
            }
        }
    }

    pub fn session(&self) -> Option<&MediaSession> {
        match self {
            MediaState::Session(s) => Some(s),
            _ => None,
        }
    }

    /// Transport controls are only live with a real session
    /// that carries a transport destination (non-empty
    /// MPRIS bus name) and advertises at least one
    /// capability.
    pub fn controls_enabled(&self) -> bool {
        self.session()
            .is_some_and(|s| s.validate().is_ok() && s.any_control_enabled())
    }

    /// Scheduler bookkeeping: a session or a settled
    /// not-connected answer is success; Loading is neither.
    pub fn refresh_ok(&self) -> bool {
        matches!(
            self,
            MediaState::Session(_) | MediaState::NotConnected { .. }
        )
    }
}

/// Provider seam for media-session backends.
pub trait MediaProvider {
    fn current(&self) -> MediaState;
    /// Send a transport command to `session`. Default:
    /// honestly unsupported.
    fn command(&self, _session: &MediaSession, _command: MediaCommand) -> Result<(), String> {
        Err("this media provider cannot send transport commands".into())
    }
}

/// Honest stub provider: never fabricates a track. Used
/// where no live backend is wired (and available to demo /
/// non-Linux callers); the board itself shows the labelled
/// demo state in demo mode and polls `MprisProvider` live.
#[derive(Clone, Copy, Debug, Default)]
pub struct StubMediaProvider;

impl MediaProvider for StubMediaProvider {
    fn current(&self) -> MediaState {
        MediaState::NotConnected {
            detail: "No media player session was found (MPRIS on \
                     Linux; SMTC / MediaRemote not wired yet). Nothing is \
                     shown as playing because nothing was read."
                .into(),
        }
    }
}

// ---------- MPRIS property extraction (pure) ----------

/// Unwrap one level of variant.
fn unvariant(value: &Value) -> &Value {
    match value {
        Value::Variant { value, .. } => value,
        other => other,
    }
}

/// `a{sv}` dict (Properties.GetAll reply / Metadata) as
/// key → unwrapped value, count-capped. A differing duplicate
/// key poisons that key (`None` value, proof176): order must
/// not mint which reading wins. Identical repeat is fine.
fn dict_entries<'a>(value: &'a Value, cap: usize) -> Vec<(&'a str, Option<&'a Value>)> {
    let Value::Array { items, .. } = unvariant(value) else {
        return Vec::new();
    };
    // Scan the whole already-received dict, retaining at most
    // `cap` ordinary entries plus any known property keys
    // wherever they sit (proof6): taking the first `cap` raw
    // entries let junk properties push CanControl=false past
    // the cap, where absent reads as the MPRIS default true
    // and controls re-enabled. Already-retained keys are
    // always re-examined so a differing duplicate past the cap
    // still poisons (proof176).
    const KNOWN_KEYS: &[&str] = &[
        "PlaybackStatus",
        "Metadata",
        "Position",
        "CanControl",
        "CanPlay",
        "CanPause",
        "CanGoNext",
        "CanGoPrevious",
        "CanSeek",
        "Identity",
        "xesam:title",
        "xesam:artist",
        "xesam:album",
        "mpris:length",
        "mpris:trackid",
    ];
    let mut out: Vec<(&str, Option<&Value>)> = Vec::new();
    for item in items {
        if let Value::DictEntry(key, val) = item {
            if let Value::String(k) = &**key {
                if k.len() > 128 {
                    continue;
                }
                let value = unvariant(val);
                match out.iter_mut().find(|(seen, _)| *seen == k.as_str()) {
                    None => {
                        if out.len() < cap || KNOWN_KEYS.contains(&k.as_str()) {
                            out.push((k.as_str(), Some(value)));
                        }
                    }
                    Some((_, slot)) => {
                        if slot.is_some_and(|prev| prev != value) {
                            *slot = None;
                        }
                    }
                }
            }
        }
    }
    out
}

/// Outer `None` = absent, `Some(None)` = poisoned duplicate.
fn prop<'a>(entries: &[(&'a str, Option<&'a Value>)], key: &str) -> Option<Option<&'a Value>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn prop_string(entries: &[(&str, Option<&Value>)], key: &str) -> Option<String> {
    match prop(entries, key) {
        Some(Some(Value::String(s))) => Some(s.clone()),
        Some(Some(Value::ObjectPath(s))) => Some(s.clone()),
        _ => None,
    }
}

fn prop_bool(entries: &[(&str, Option<&Value>)], key: &str) -> bool {
    matches!(prop(entries, key), Some(Some(Value::Bool(true))))
}

/// CanControl: absent means true (MPRIS default), an explicit
/// bool is honoured, and a present wrong-typed value
/// (Int32(0), "false") fails closed instead of reading as
/// the default.
fn can_control_prop(entries: &[(&str, Option<&Value>)]) -> bool {
    match prop(entries, "CanControl") {
        None => true,
        Some(Some(Value::Bool(b))) => *b,
        // Wrong type or poisoned duplicate: fail closed, not
        // the absent-means-true default.
        Some(_) => false,
    }
}

/// Microseconds from an Int64/UInt64 property, range-checked.
fn prop_micros(entries: &[(&str, Option<&Value>)], key: &str) -> Option<i64> {
    let micros = match prop(entries, key) {
        Some(Some(Value::Int64(v))) => *v,
        Some(Some(Value::UInt64(v))) => i64::try_from(*v).ok()?,
        Some(Some(Value::Int32(v))) => i64::from(*v),
        _ => return None,
    };
    (0..=MAX_TRACK_MICROS).contains(&micros).then_some(micros)
}

fn micros_to_secs(micros: i64) -> f64 {
    micros as f64 / 1_000_000.0
}

/// Artist may be `as` (spec) or a bare string (some players).
fn metadata_artist(entries: &[(&str, Option<&Value>)]) -> String {
    match prop(entries, "xesam:artist") {
        Some(Some(Value::Array { items, .. })) => {
            // Filter before capping (proof20): junk entries
            // must not consume the artist budget. Scan is
            // still bounded.
            let names: Vec<String> = items
                .iter()
                .take(128)
                .filter_map(|v| match unvariant(v) {
                    Value::String(s) => {
                        let s = sanitize_media_text(s, MAX_TITLE_CHARS);
                        (!s.is_empty()).then_some(s)
                    }
                    _ => None,
                })
                .take(3)
                .collect();
            sanitize_media_text(&names.join(", "), MAX_TITLE_CHARS)
        }
        Some(Some(Value::String(s))) => sanitize_media_text(s, MAX_TITLE_CHARS),
        _ => String::new(),
    }
}

/// True when `value` is an `a{sv}` dict (the GetAll /
/// Metadata shape); anything else is not property evidence.
fn is_sv_dict(value: &Value) -> bool {
    matches!(
        unvariant(value),
        Value::Array { element, .. } if element == "{sv}"
    )
}

/// True when any of `keys` occurs with differing values in
/// the raw dict: conflicting duplicate PlaybackStatus /
/// trackid entries are ambiguous evidence, and first-wins
/// presented a controllable session from conflicting values
/// (proof15). Identical repeats are the same reading and
/// collapse (main, proof176).
/// True when any of `keys` occurs more than once at all,
/// identical repeats included (proof24: duplicate Identity
/// is ambiguous attribution even when the copies agree).
fn has_duplicate_key(value: &Value, keys: &[&str]) -> bool {
    let Value::Array { items, .. } = unvariant(value) else {
        return false;
    };
    let mut seen: Vec<&str> = Vec::new();
    for item in items {
        if let Value::DictEntry(key, _) = item {
            if let Value::String(key) = key.as_ref() {
                if keys.contains(&key.as_str()) {
                    if seen.contains(&key.as_str()) {
                        return true;
                    }
                    seen.push(key.as_str());
                }
            }
        }
    }
    false
}

fn has_conflicting_duplicate_key(value: &Value, keys: &[&str]) -> bool {
    let Value::Array { items, .. } = unvariant(value) else {
        return false;
    };
    let mut seen: Vec<(&str, &Value)> = Vec::new();
    for item in items {
        if let Value::DictEntry(key, val) = item {
            if let Value::String(key) = key.as_ref() {
                if keys.contains(&key.as_str()) {
                    let val = unvariant(val);
                    if let Some((_, prev)) = seen.iter().find(|(k, _)| *k == key.as_str()) {
                        if *prev != val {
                            return true;
                        }
                    } else {
                        seen.push((key.as_str(), val));
                    }
                }
            }
        }
    }
    false
}

/// Build a session from one player's GetAll replies.
/// `player_props` is the `a{sv}` value for the Player
/// interface; `root_props` the root interface (Identity).
/// `position_override` is a separately-fetched Position when
/// GetAll omitted it. Returns None when the player does not
/// look like a usable MPRIS player (no/invalid status).
pub fn session_from_properties(
    bus_name: &str,
    player_props: &Value,
    root_props: Option<&Value>,
    position_override: Option<i64>,
) -> Option<MediaSession> {
    if !valid_mpris_bus_name(bus_name) || !is_sv_dict(player_props) {
        return None;
    }
    // Conflicting duplicates refuse (Can* duplicates are
    // already fail-closed in capability_value).
    if has_conflicting_duplicate_key(player_props, &["PlaybackStatus", "Metadata", "Position"]) {
        return None;
    }
    let props = dict_entries(player_props, MAX_PROPERTIES);
    let state = PlaybackState::from_mpris(&prop_string(&props, "PlaybackStatus")?)?;
    // Poisoned Metadata/title is an ambiguous track: no
    // session rather than a fabricated "Unknown title".
    // A non-dict Metadata or conflicting duplicate known
    // metadata keys likewise refuse (proof15).
    if matches!(prop(&props, "Metadata"), Some(None)) {
        return None;
    }
    let metadata = match prop(&props, "Metadata") {
        Some(Some(m)) => {
            if !is_sv_dict(m)
                || has_conflicting_duplicate_key(
                    m,
                    &[
                        "xesam:title",
                        "xesam:artist",
                        "xesam:album",
                        "mpris:length",
                        "mpris:trackid",
                    ],
                )
            {
                return None;
            }
            dict_entries(m, MAX_METADATA)
        }
        _ => Vec::new(),
    };
    if matches!(prop(&metadata, "xesam:title"), Some(None)) {
        return None;
    }
    let raw_title = prop_string(&metadata, "xesam:title")
        .map(|t| sanitize_media_text(&t, MAX_TITLE_CHARS))
        .unwrap_or_default();
    // Playing/Paused without Metadata (or a title in it) is
    // not a controllable session with an invented title
    // (proof15); only a stopped player may have no track.
    if state != PlaybackState::Stopped && raw_title.is_empty() {
        return None;
    }
    let title = if raw_title.is_empty() {
        "No track loaded".to_string()
    } else {
        raw_title
    };
    let album = prop_string(&metadata, "xesam:album")
        .map(|t| sanitize_media_text(&t, MAX_TITLE_CHARS))
        .unwrap_or_default();
    let duration_secs = prop_micros(&metadata, "mpris:length")
        .filter(|m| *m > 0)
        .map(micros_to_secs);
    // Present-but-malformed Position is evidence, not an
    // omission (proof24): the override only fills a truly
    // absent Position.
    let position_secs = if prop(&props, "Position").is_some() {
        prop_micros(&props, "Position")
    } else {
        position_override.filter(|m| (0..=MAX_TRACK_MICROS).contains(m))
    }
    .map(micros_to_secs);
    // A position past the duration (stale metadata) is
    // dropped, not displayed as fact.
    let position_secs = match (position_secs, duration_secs) {
        (Some(pos), Some(dur)) if pos > dur + 1.0 => None,
        (pos, _) => pos,
    };
    // Never sanitise a track id into a different object path:
    // it is either already a strict object path or absent.
    let track_id = prop_string(&metadata, "mpris:trackid").filter(|t| valid_track_id(t));
    // Duplicate Identity is ambiguous attribution
    // (proof24): serve no claimed identity, fall back to
    // the bus-name suffix.
    let identity = root_props
        .filter(|r| !has_duplicate_key(r, &["Identity"]))
        .map(|r| dict_entries(r, MAX_PROPERTIES))
        .and_then(|root| prop_string(&root, "Identity"))
        .map(|i| sanitize_media_text(&i, MAX_IDENTITY_CHARS))
        .filter(|i| !i.is_empty())
        .unwrap_or_else(|| {
            // Fall back to the bus-name suffix: still real
            // attribution, just less pretty.
            let suffix = &bus_name[MPRIS_PREFIX.len()..];
            let first = suffix.split('.').next().unwrap_or(suffix);
            let cleaned = sanitize_media_text(first, MAX_IDENTITY_CHARS);
            if cleaned.is_empty() {
                "Unknown player".to_string()
            } else {
                cleaned
            }
        });
    let can_control = can_control_prop(&props);
    let session = MediaSession {
        title,
        artist: metadata_artist(&metadata),
        album,
        state,
        position_secs,
        duration_secs,
        // Identity is self-claimed: any player can call itself
        // "Spotify". Attribution therefore always carries the
        // bus-name suffix it actually came from.
        source: {
            let suffix = &bus_name[MPRIS_PREFIX.len()..];
            let first = suffix.split('.').next().unwrap_or(suffix);
            if identity.eq_ignore_ascii_case(first) {
                format!("{identity} (MPRIS)")
            } else {
                format!("{identity} ({first} via MPRIS)")
            }
        },
        bus_name: bus_name.to_string(),
        track_id,
        can_play: can_control && prop_bool(&props, "CanPlay"),
        can_pause: can_control && prop_bool(&props, "CanPause"),
        can_go_next: can_control && prop_bool(&props, "CanGoNext"),
        can_go_previous: can_control && prop_bool(&props, "CanGoPrevious"),
        can_seek: can_control && prop_bool(&props, "CanSeek"),
        can_control,
    };
    session.validate().ok()?;
    Some(session)
}

/// Pick the session to show: Playing > Paused > Stopped,
/// bus name ascending as the deterministic tie-break.
pub fn select_session(sessions: Vec<MediaSession>) -> Option<MediaSession> {
    // Filter before any cap (proof17): truncating first let
    // invalid sessions crowd the one valid player out.
    // Tracking the best valid session directly is the same
    // Playing > Paused > Stopped, bus-name-ascending pick
    // (a duplicated player collapses to its best-ranked
    // entry; exact ties keep the first seen) without
    // sorting or capping a forged/hostile list.
    let mut best: Option<MediaSession> = None;
    for session in sessions {
        if session.validate().is_err() {
            continue;
        }
        let better = match &best {
            None => true,
            Some(current) => {
                (session.state.rank(), &session.bus_name)
                    < (current.state.rank(), &current.bus_name)
            }
        };
        if better {
            best = Some(session);
        }
    }
    best
}

/// MPRIS player names from a ListNames reply: filtered,
/// validated, deduplicated, sorted, capped.
pub fn player_names_from_list_names(reply: &[Value]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    // Exactly one `as` value: trailing junk is a malformed
    // reply, not a player list.
    let [value] = reply else {
        return names;
    };
    if let Value::Array { element, items } = unvariant(value) {
        if element != "s" {
            return names;
        }
        // Collect every valid distinct name in the bounded
        // scan, then sort+cap (proof19): capping in list
        // order let valid-but-junk names crowd out the
        // player that sorts into the kept set.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for item in items.iter().take(65_536) {
            if let Value::String(name) = unvariant(item) {
                if valid_mpris_bus_name(name) && seen.insert(name.as_str()) {
                    names.push(name.clone());
                }
            }
        }
    }
    names.sort();
    names.truncate(MAX_PLAYERS);
    names
}

// ---------- MPRIS provider (session bus) ----------

/// Real provider: MPRIS players on the D-Bus session bus.
/// Blocking with bounded timeouts; the binary polls it on a
/// worker thread every refresh interval.
pub struct MprisProvider {
    timeout: Duration,
}

impl Default for MprisProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MprisProvider {
    pub fn new() -> Self {
        MprisProvider {
            timeout: Duration::from_millis(750),
        }
    }
    pub fn with_timeout(timeout: Duration) -> Self {
        MprisProvider { timeout }
    }
}

#[cfg(unix)]
impl MprisProvider {
    fn connect(&self) -> Result<platform::dbus_client::Connection, String> {
        let addresses = platform::dbus_client::session_bus_addresses()
            .map_err(|e| format!("no D-Bus session bus: {e}"))?;
        platform::dbus_client::Connection::connect_any(&addresses)
            .map_err(|e| format!("could not connect to the D-Bus session bus: {e}"))
    }

    fn get_all(
        &self,
        conn: &mut platform::dbus_client::Connection,
        bus_name: &str,
        interface: &str,
    ) -> Result<Value, String> {
        let reply = conn
            .call_timeout(
                Some(bus_name),
                MPRIS_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "GetAll",
                &[Value::String(interface.to_string())],
                self.timeout,
            )
            .map_err(|e| e.to_string())?;
        let [value] = <[Value; 1]>::try_from(reply)
            .map_err(|_| "malformed Properties.GetAll reply".to_string())?;
        Ok(value)
    }

    /// Position is often omitted from GetAll; ask directly.
    fn get_position(
        &self,
        conn: &mut platform::dbus_client::Connection,
        bus_name: &str,
    ) -> Option<i64> {
        let reply = conn
            .call_timeout(
                Some(bus_name),
                MPRIS_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &[
                    Value::String(MPRIS_PLAYER_IFACE.to_string()),
                    Value::String("Position".to_string()),
                ],
                self.timeout,
            )
            .ok()?;
        match reply.as_slice() {
            [value] => match unvariant(value) {
                Value::Int64(v) => Some(*v),
                Value::UInt64(v) => i64::try_from(*v).ok(),
                _ => None,
            },
            _ => None,
        }
    }

    fn poll(&self) -> MediaState {
        let mut conn = match self.connect() {
            Ok(c) => c,
            Err(e) => {
                return MediaState::not_connected(format!(
                    "{e}. MPRIS now-playing is unavailable; nothing is \
                     shown as playing because nothing was read."
                ));
            }
        };
        let reply = match conn.call_timeout(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "ListNames",
            &[],
            self.timeout,
        ) {
            Ok(r) => r,
            Err(e) => {
                return MediaState::not_connected(format!(
                    "D-Bus ListNames failed: {e}. No media session was read."
                ));
            }
        };
        let names = player_names_from_list_names(&reply);
        if names.is_empty() {
            return MediaState::not_connected(
                "Session bus is reachable, but no MPRIS media player \
                 (org.mpris.MediaPlayer2.*) is running. Start a player \
                 and it will appear here.",
            );
        }
        let mut sessions = Vec::new();
        let mut first_error: Option<String> = None;
        for name in &names {
            match self.get_all(&mut conn, name, MPRIS_PLAYER_IFACE) {
                Ok(player_props) => {
                    // Identity is best-effort attribution.
                    let root_props = self.get_all(&mut conn, name, MPRIS_ROOT_IFACE).ok();
                    let has_position = dict_entries(&player_props, MAX_PROPERTIES)
                        .iter()
                        .any(|(k, _)| *k == "Position");
                    let position = if has_position {
                        None
                    } else {
                        self.get_position(&mut conn, name)
                    };
                    match session_from_properties(
                        name,
                        &player_props,
                        root_props.as_ref(),
                        position,
                    ) {
                        Some(session) => sessions.push(session),
                        None => {
                            first_error.get_or_insert_with(|| {
                                format!("{name} did not report a usable PlaybackStatus")
                            });
                        }
                    }
                }
                Err(e) => {
                    first_error.get_or_insert_with(|| format!("{name}: {e}"));
                }
            }
        }
        match select_session(sessions) {
            Some(session) => MediaState::Session(session),
            None => MediaState::not_connected(format!(
                "MPRIS player(s) present but none could be read: {}.",
                first_error.unwrap_or_else(|| "unknown error".into())
            )),
        }
    }

    fn send_command(&self, session: &MediaSession, command: MediaCommand) -> Result<(), String> {
        if !command.allowed_on(session) {
            return Err(format!(
                "{} is not available: {} does not advertise it",
                command.label(),
                session.source
            ));
        }
        if platform::dbus::validate_bus_name(&session.bus_name).is_err()
            || !valid_mpris_bus_name(&session.bus_name)
        {
            return Err("refusing to command a non-MPRIS bus name".into());
        }
        let (member, args): (&str, Vec<Value>) = match command {
            MediaCommand::PlayPause => ("PlayPause", Vec::new()),
            MediaCommand::Next => ("Next", Vec::new()),
            MediaCommand::Previous => ("Previous", Vec::new()),
            MediaCommand::Stop => ("Stop", Vec::new()),
            MediaCommand::SeekBy(secs) => {
                if !secs.is_finite() {
                    return Err("seek offset is not finite".into());
                }
                let micros = (secs.clamp(-3600.0, 3600.0) * 1_000_000.0) as i64;
                ("Seek", vec![Value::Int64(micros)])
            }
            MediaCommand::SetPosition(secs) => {
                if !secs.is_finite() || secs < 0.0 {
                    return Err("position is not a plausible time".into());
                }
                let track_id = session
                    .track_id
                    .clone()
                    .ok_or_else(|| "player reported no track id for SetPosition".to_string())?;
                let micros = (secs.min(7.0 * 86_400.0) * 1_000_000.0) as i64;
                (
                    "SetPosition",
                    vec![Value::ObjectPath(track_id), Value::Int64(micros)],
                )
            }
        };
        let mut conn = self.connect()?;
        conn.call_timeout(
            Some(&session.bus_name),
            MPRIS_PATH,
            Some(MPRIS_PLAYER_IFACE),
            member,
            &args,
            Duration::from_secs(2),
        )
        .map_err(|e| format!("{} failed: {e}", command.label()))?;
        Ok(())
    }
}

impl MediaProvider for MprisProvider {
    fn current(&self) -> MediaState {
        #[cfg(unix)]
        {
            self.poll()
        }
        #[cfg(not(unix))]
        {
            MediaState::not_connected(
                "No media-session backend on this platform yet: MPRIS is \
                 Linux/D-Bus; Windows SMTC and macOS MediaRemote are not \
                 implemented. Nothing is shown as playing because \
                 nothing was read.",
            )
        }
    }

    fn command(&self, session: &MediaSession, command: MediaCommand) -> Result<(), String> {
        #[cfg(unix)]
        {
            self.send_command(session, command)
        }
        #[cfg(not(unix))]
        {
            let _ = (session, command);
            Err("transport commands need the MPRIS session bus (Linux); \
                 SMTC/MediaRemote are not implemented"
                .into())
        }
    }
}

// ------------------------------------------------------------ MPRIS (Linux)

/// Transport actions the widget can send to an MPRIS player.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportAction {
    PlayPause,
    Next,
    Previous,
}

impl From<TransportAction> for MediaCommand {
    fn from(action: TransportAction) -> Self {
        match action {
            TransportAction::PlayPause => MediaCommand::PlayPause,
            TransportAction::Next => MediaCommand::Next,
            TransportAction::Previous => MediaCommand::Previous,
        }
    }
}

impl TransportAction {
    pub fn method(self) -> &'static str {
        match self {
            TransportAction::PlayPause => "PlayPause",
            TransportAction::Next => "Next",
            TransportAction::Previous => "Previous",
        }
    }
}

const MAX_PLAYERS_QUERIED: usize = 8;
const MAX_MEDIA_TEXT: usize = 200;

fn clean_media_text(raw: &str) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    for c in raw.chars().take(MAX_MEDIA_TEXT * 4 + 64) {
        if is_format_spoof(c) {
            continue;
        }
        if out_chars >= MAX_MEDIA_TEXT {
            break;
        }
        out.push(c);
        out_chars += 1;
    }
    out.trim().to_string()
}

/// Player bus names from a `ListNames` reply: well-formed
/// `org.mpris.MediaPlayer2.*` names only, sorted, capped. A
/// hostile bus peer cannot make us query arbitrary destinations.
pub fn mpris_player_names(names: &[String]) -> Vec<String> {
    // Same strict shape as valid_mpris_bus_name: suffix
    // elements may not start with a digit or '-'.
    let mut out: Vec<String> = names
        .iter()
        .filter(|n| valid_mpris_bus_name(n))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_PLAYERS_QUERIED);
    out
}

fn player_label(bus_name: &str) -> String {
    let rest = bus_name.strip_prefix(MPRIS_PREFIX).unwrap_or(bus_name);
    // Drop instance suffixes ("spotify.instance1234" -> "spotify").
    let base = rest.split('.').next().unwrap_or(rest);
    format!("{} (MPRIS)", clean_media_text(base))
}

/// Outer `None` = absent, `Some(None)` = differing duplicate
/// poisoned the key (proof176, parity with `dict_entries`).
#[cfg(unix)]
fn variant<'a>(
    props: &'a [(String, platform::dbus::Value)],
    key: &str,
) -> Option<Option<&'a platform::dbus::Value>> {
    let mut found: Option<Option<&platform::dbus::Value>> = None;
    for (k, v) in props {
        if k != key {
            continue;
        }
        let value = match v {
            platform::dbus::Value::Variant { value, .. } => value.as_ref(),
            other => other,
        };
        match found {
            None => found = Some(Some(value)),
            Some(Some(prev)) if prev != value => found = Some(None),
            _ => {}
        }
    }
    found
}

/// Build a session from MPRIS `Properties.GetAll` output for
/// `org.mpris.MediaPlayer2.Player`. Pure and hostile-input safe:
/// wrong types, negative/absurd times and spoofing text are
/// dropped or refused; no title means no session (never a
/// fabricated track).
#[cfg(unix)]
pub fn session_from_mpris_properties(
    bus_name: &str,
    props: &[(String, platform::dbus::Value)],
) -> Option<MediaSession> {
    use platform::dbus::Value as V;
    let state = match variant(props, "PlaybackStatus") {
        Some(Some(V::String(s))) if s == "Playing" => PlaybackState::Playing,
        Some(Some(V::String(s))) if s == "Paused" => PlaybackState::Paused,
        Some(Some(V::String(s))) if s == "Stopped" => PlaybackState::Stopped,
        _ => return None,
    };
    let metadata = match variant(props, "Metadata") {
        Some(Some(V::Array { items, .. })) => items,
        _ => return None,
    };
    if !valid_mpris_bus_name(bus_name) {
        return None;
    }
    let mut title = String::new();
    let mut artist = String::new();
    let mut album = String::new();
    let mut duration_secs = None;
    let mut track_id = None;
    let mut seen_keys: Vec<(&str, &V)> = Vec::new();
    // Scan the whole already-received metadata (proof6): a raw
    // prefix cap let junk entries push known keys, or a
    // differing duplicate title that must poison, past it.
    // Only known keys are tracked, so work stays bounded.
    for item in metadata {
        let V::DictEntry(k, v) = item else { continue };
        let V::String(key) = k.as_ref() else { continue };
        if !matches!(
            key.as_str(),
            "xesam:title" | "xesam:album" | "xesam:artist" | "mpris:length" | "mpris:trackid"
        ) {
            continue;
        }
        let value = match v.as_ref() {
            V::Variant { value, .. } => value.as_ref(),
            other => other,
        };
        if let Some((_, prev)) = seen_keys.iter().find(|(seen, _)| *seen == key.as_str()) {
            if *prev != value {
                // Differing duplicate poisons the field; an
                // ambiguous title means no session at all.
                match key.as_str() {
                    // Ambiguous title/track: no session at all
                    // (proof15); other fields poison to absent.
                    "xesam:title" | "mpris:trackid" => return None,
                    "xesam:album" => album.clear(),
                    "xesam:artist" => artist.clear(),
                    "mpris:length" => duration_secs = None,
                    _ => {}
                }
            }
            continue;
        }
        seen_keys.push((key.as_str(), value));
        match (key.as_str(), value) {
            ("xesam:title", V::String(s)) => title = clean_media_text(s),
            ("xesam:album", V::String(s)) => album = clean_media_text(s),
            ("xesam:artist", V::Array { items, .. }) => {
                let names: Vec<String> = items
                    .iter()
                    .take(8)
                    .filter_map(|i| match i {
                        V::String(s) => Some(clean_media_text(s)),
                        _ => None,
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                artist = clean_media_text(&names.join(", "));
            }
            ("mpris:length", V::Int64(us)) if *us > 0 && *us <= 7 * 86_400 * 1_000_000 => {
                duration_secs = Some(*us as f64 / 1_000_000.0);
            }
            ("mpris:trackid", V::ObjectPath(s)) | ("mpris:trackid", V::String(s)) => {
                // Needed for SetPosition; only already-strict
                // object paths survive (never a sanitised
                // mutation of the player's path).
                if valid_track_id(s) {
                    track_id = Some(s.clone());
                }
            }
            _ => {}
        }
    }
    if title.is_empty() {
        return None;
    }
    let position_secs = match variant(props, "Position") {
        Some(Some(V::Int64(us))) if *us >= 0 && *us <= 7 * 86_400 * 1_000_000 => {
            Some(*us as f64 / 1_000_000.0)
        }
        _ => None,
    };
    // Position past the end (stale player) is dropped, not shown.
    let position_secs = match (position_secs, duration_secs) {
        (Some(p), Some(d)) if p > d + 1.0 => None,
        (p, _) => p,
    };
    let can_control = match variant(props, "CanControl") {
        None => true,
        Some(Some(V::Bool(b))) => *b,
        Some(_) => false,
    };
    let cap = |key: &str| can_control && matches!(variant(props, key), Some(Some(V::Bool(true))));
    let session = MediaSession {
        title,
        artist,
        album,
        state,
        position_secs,
        duration_secs,
        source: player_label(bus_name),
        bus_name: bus_name.to_string(),
        track_id,
        can_play: cap("CanPlay"),
        can_pause: cap("CanPause"),
        can_go_next: cap("CanGoNext"),
        can_go_previous: cap("CanGoPrevious"),
        can_seek: cap("CanSeek"),
        can_control,
    };
    session.validate().ok().map(|()| session)
}

/// Live MPRIS provider over the session bus. Any failure (no
/// bus, no player, hostile reply) is `NotConnected`, never a
/// fabricated session. Prefers a Playing player, then Paused.
#[derive(Clone, Copy, Debug, Default)]
pub struct MprisMediaProvider;

impl MediaProvider for MprisMediaProvider {
    fn current(&self) -> MediaState {
        #[cfg(unix)]
        {
            mpris_current().unwrap_or_else(|| StubMediaProvider.current())
        }
        #[cfg(not(unix))]
        {
            StubMediaProvider.current()
        }
    }
}

#[cfg(unix)]
fn mpris_connect() -> Option<platform::dbus_client::Connection> {
    let addresses = platform::dbus_client::session_bus_addresses().ok()?;
    platform::dbus_client::Connection::connect_any(&addresses).ok()
}

#[cfg(unix)]
fn mpris_current() -> Option<MediaState> {
    use platform::dbus::Value as V;
    use std::time::Duration;
    let mut conn = mpris_connect()?;
    let reply = conn
        .call_timeout(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "ListNames",
            &[],
            Duration::from_millis(750),
        )
        .ok()?;
    // Exactly one `as` reply; filter to player names before
    // any cap so junk names cannot crowd a player out.
    let names: Vec<String> = match reply.as_slice() {
        [V::Array { element, items }] if element == "s" => items
            .iter()
            .take(65_536)
            .filter_map(|i| match i {
                V::String(s) if valid_mpris_bus_name(s) => Some(s.clone()),
                _ => None,
            })
            .take(MAX_NAMES)
            .collect(),
        _ => return None,
    };
    let mut best: Option<MediaSession> = None;
    for bus_name in mpris_player_names(&names) {
        let Ok(reply) = conn.call_timeout(
            Some(&bus_name),
            "/org/mpris/MediaPlayer2",
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &[V::String("org.mpris.MediaPlayer2.Player".into())],
            Duration::from_millis(750),
        ) else {
            continue;
        };
        // Exactly one `a{sv}` reply (proof15). Scan the
        // whole reply (proof6): capping raw entries before
        // filtering let junk properties push
        // CanControl=false past the cap, where absent reads
        // as the MPRIS default true. Only keys the extractor
        // reads are cloned, and per key only the first value
        // plus the first differing duplicate (which poisons
        // in variant()), so cloning stays bounded.
        let props: Vec<(String, V)> = match reply.as_slice() {
            [V::Array { element, items }] if element == "{sv}" => {
                let mut props: Vec<(String, V)> = Vec::new();
                for item in items {
                    let V::DictEntry(k, v) = item else { continue };
                    let V::String(key) = k.as_ref() else { continue };
                    if !matches!(
                        key.as_str(),
                        "PlaybackStatus"
                            | "Metadata"
                            | "Position"
                            | "CanControl"
                            | "CanPlay"
                            | "CanPause"
                            | "CanGoNext"
                            | "CanGoPrevious"
                            | "CanSeek"
                    ) {
                        continue;
                    }
                    let retained: Vec<&V> = props
                        .iter()
                        .filter(|(seen, _)| seen == key)
                        .map(|(_, value)| value)
                        .collect();
                    let already_poisoned = retained.len() > 1;
                    let identical = retained.iter().any(|prev| *prev == &**v);
                    if !already_poisoned && !identical {
                        props.push((key.clone(), (**v).clone()));
                    }
                }
                props
            }
            _ => continue,
        };
        let Some(session) = session_from_mpris_properties(&bus_name, &props) else {
            continue;
        };
        match (&best, session.state) {
            (_, PlaybackState::Playing) => return Some(MediaState::Session(session)),
            (None, _) => best = Some(session),
            (Some(prev), PlaybackState::Paused) if prev.state == PlaybackState::Stopped => {
                best = Some(session)
            }
            _ => {}
        }
    }
    best.map(MediaState::Session)
}

/// Send a transport action to the session's player. The
/// session itself is required: a bare bus name carries no
/// capability evidence, so commanding by name alone would
/// bypass CanControl/Can* gating entirely.
pub fn send_transport(session: &MediaSession, action: TransportAction) -> Result<(), String> {
    let bus_name = session.bus_name.as_str();
    if !MediaCommand::from(action).allowed_on(session) {
        return Err(format!(
            "{} is not advertised by {}; nothing sent",
            action.method(),
            session.source
        ));
    }
    if mpris_player_names(&[bus_name.to_string()]).is_empty() {
        return Err("not an MPRIS player name; nothing sent".into());
    }
    #[cfg(unix)]
    {
        use std::time::Duration;
        let mut conn = mpris_connect().ok_or("no session bus; nothing sent")?;
        conn.call_timeout(
            Some(bus_name),
            "/org/mpris/MediaPlayer2",
            Some("org.mpris.MediaPlayer2.Player"),
            action.method(),
            &[],
            Duration::from_millis(1500),
        )
        .map_err(|e| format!("{} failed: {e}", action.method()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = action;
        Err("MPRIS transport is Linux-only in this build".into())
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_media_spoof_range_covers_deprecated_format() {
        assert_eq!(sanitize_media_text("So\u{206a}ng\u{206f}", 200), "Song");
    }
    use super::*;

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    fn player_props(status: &str, title: &str) -> Value {
        dict(vec![
            ("PlaybackStatus", Value::String(status.into())),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
            ("CanGoPrevious", Value::Bool(false)),
            ("CanSeek", Value::Bool(true)),
            ("Position", Value::Int64(93_000_000)),
            (
                "Metadata",
                dict(vec![
                    ("xesam:title", Value::String(title.into())),
                    (
                        "xesam:artist",
                        Value::array(
                            "s",
                            vec![
                                Value::String("Artist One".into()),
                                Value::String("Artist Two".into()),
                            ],
                        ),
                    ),
                    ("xesam:album", Value::String("Album".into())),
                    ("mpris:length", Value::Int64(186_000_000)),
                    (
                        "mpris:trackid",
                        Value::ObjectPath("/org/mpris/MediaPlayer2/Track/1".into()),
                    ),
                ]),
            ),
        ])
    }

    fn root_props(identity: &str) -> Value {
        dict(vec![("Identity", Value::String(identity.into()))])
    }

    #[test]
    fn extraction_from_dbus_values() {
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.spotify",
            &player_props("Playing", "Track"),
            Some(&root_props("Spotify")),
            None,
        )
        .unwrap();
        assert_eq!(s.title, "Track");
        assert_eq!(s.artist, "Artist One, Artist Two");
        assert_eq!(s.album, "Album");
        assert_eq!(s.state, PlaybackState::Playing);
        assert_eq!(s.position_secs, Some(93.0));
        assert_eq!(s.duration_secs, Some(186.0));
        assert_eq!(s.progress(), Some(0.5));
        assert_eq!(s.source, "Spotify (MPRIS)");
        assert_eq!(
            s.track_id.as_deref(),
            Some("/org/mpris/MediaPlayer2/Track/1")
        );
        assert!(s.can_play && s.can_pause && s.can_go_next && !s.can_go_previous && s.can_seek);
        assert!(s.can_play_pause());
        assert!(MediaCommand::Next.allowed_on(&s));
        assert!(!MediaCommand::Previous.allowed_on(&s));
        assert!(s.validate().is_ok());
    }

    #[test]
    fn stub_shows_no_fake_track() {
        let state = StubMediaProvider.current();
        assert!(matches!(state, MediaState::NotConnected { .. }));
        assert_eq!(state.headline(), "No media session");
        assert!(!state.controls_enabled());
        assert!(state.detail().contains("nothing was read"));
    }

    #[test]
    fn session_progress_and_labels() {
        let s = MediaSession {
            title: "Track".into(),
            artist: "Artist".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: Some(93.0),
            duration_secs: Some(186.0),
            source: "Player (MPRIS)".into(),
            bus_name: "org.mpris.MediaPlayer2.player".into(),
            track_id: None,
            can_play: true,
            can_pause: true,
            can_go_next: true,
            can_go_previous: true,
            can_seek: true,
            can_control: true,
        };
        assert!(s.validate().is_ok());
        assert_eq!(s.progress(), Some(0.5));
        assert_eq!(s.artist_album_label(), "Artist — Album");
        assert_eq!(format_track_time(187.0), "3:07");
        assert_eq!(format_track_time(-5.0), "0:00");
        let mut bad = s.clone();
        bad.source = String::new();
        assert!(bad.validate().is_err());
        bad = s.clone();
        bad.position_secs = Some(999.0);
        assert!(bad.validate().is_err());
        bad = s.clone();
        bad.duration_secs = None;
        assert_eq!(bad.progress(), None);
        for v in [f64::NAN, f64::INFINITY, -1.0] {
            bad = s.clone();
            bad.position_secs = Some(v);
            assert!(bad.validate().is_err(), "{v}");
            assert_eq!(bad.progress(), None);
            bad = s.clone();
            bad.duration_secs = Some(v);
            assert!(bad.validate().is_err(), "{v}");
            assert_eq!(bad.progress(), None);
        }
        assert_eq!(format_track_time(f64::NAN), "0:00");
        assert_eq!(format_track_time(f64::INFINITY), "0:00");
    }

    #[test]
    fn extraction_fallbacks_and_hostile_metadata() {
        // No Identity: bus suffix is the attribution.
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.vlc.instance123",
            &player_props("Paused", "Song"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(s.source, "vlc (MPRIS)");
        // Position override used when GetAll omitted it.
        let mut props = player_props("Playing", "Song");
        if let Value::Array { items, .. } = &mut props {
            items.retain(
                |i| !matches!(i, Value::DictEntry(k, _) if **k == Value::String("Position".into())),
            );
        }
        let s =
            session_from_properties("org.mpris.MediaPlayer2.mpv", &props, None, Some(5_000_000))
                .unwrap();
        assert_eq!(s.position_secs, Some(5.0));
        // Hostile title: control/bidi stripped, capped.
        let evil = format!("Bad\u{202e}Title\u{7}{}", "x".repeat(500));
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.mpv",
            &player_props("Playing", &evil),
            Some(&root_props("Evil\u{2066}Player")),
            None,
        )
        .unwrap();
        assert!(!s.title.contains('\u{202e}'));
        assert!(s.title.chars().count() <= MAX_TITLE_CHARS);
        // Format payload strips silently; bus suffix remains.
        assert_eq!(s.source, "EvilPlayer (mpv via MPRIS)");
        // Invalid status / non-MPRIS name: not a session.
        assert!(session_from_properties(
            "org.mpris.MediaPlayer2.mpv",
            &player_props("Buffering", "Song"),
            None,
            None
        )
        .is_none());
        assert!(session_from_properties(
            "org.evil.Player",
            &player_props("Playing", "Song"),
            None,
            None
        )
        .is_none());
        // Empty title: descriptive placeholder by state.
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.mpv",
            &player_props("Stopped", ""),
            None,
            None,
        )
        .unwrap();
        assert_eq!(s.title, "No track loaded");
        // Position beyond duration is dropped.
        let mut props = player_props("Playing", "Song");
        if let Value::Array { items, .. } = &mut props {
            for item in items.iter_mut() {
                if let Value::DictEntry(k, v) = item {
                    if **k == Value::String("Position".into()) {
                        *v = Box::new(Value::variant(Value::Int64(999_000_000)).unwrap());
                    }
                }
            }
        }
        let s = session_from_properties("org.mpris.MediaPlayer2.mpv", &props, None, None).unwrap();
        assert_eq!(s.position_secs, None);
        assert_eq!(s.duration_secs, Some(186.0));
    }

    #[test]
    fn player_selection_prefers_playing_then_name() {
        let mk = |name: &str, status: &str| {
            session_from_properties(name, &player_props(status, "T"), None, None).unwrap()
        };
        let picked = select_session(vec![
            mk("org.mpris.MediaPlayer2.aaa", "Stopped"),
            mk("org.mpris.MediaPlayer2.zzz", "Paused"),
            mk("org.mpris.MediaPlayer2.mmm", "Playing"),
        ])
        .unwrap();
        assert_eq!(picked.bus_name, "org.mpris.MediaPlayer2.mmm");
        // Tie-break: bus name ascending, regardless of input order.
        let picked = select_session(vec![
            mk("org.mpris.MediaPlayer2.zzz", "Paused"),
            mk("org.mpris.MediaPlayer2.aaa", "Paused"),
        ])
        .unwrap();
        assert_eq!(picked.bus_name, "org.mpris.MediaPlayer2.aaa");
        assert!(select_session(Vec::new()).is_none());
    }

    #[test]
    fn list_names_filtering() {
        let reply = vec![Value::array(
            "s",
            vec![
                Value::String("org.freedesktop.DBus".into()),
                Value::String("org.mpris.MediaPlayer2.spotify".into()),
                Value::String("org.mpris.MediaPlayer2.".into()),
                Value::String("org.mpris.MediaPlayer2.bad name!".into()),
                Value::String("org.mpris.MediaPlayer2.spotify".into()),
                Value::String(":1.42".into()),
                Value::String("org.mpris.MediaPlayer2.vlc".into()),
            ],
        )];
        assert_eq!(
            player_names_from_list_names(&reply),
            vec![
                "org.mpris.MediaPlayer2.spotify".to_string(),
                "org.mpris.MediaPlayer2.vlc".to_string()
            ]
        );
        assert!(player_names_from_list_names(&[]).is_empty());
        assert!(player_names_from_list_names(&[Value::String("x".into())]).is_empty());
    }

    #[test]
    fn demo_and_not_connected_states() {
        let demo = MediaState::demo();
        assert_eq!(demo.headline(), "No media session");
        assert!(demo.detail().contains("not read in"));
        assert!(!demo.controls_enabled());
        assert!(demo.refresh_ok());
        let nc = MediaState::not_connected("no bus\u{7} here");
        assert_eq!(nc.detail(), "no bus here");
        assert!(!MediaState::Loading.controls_enabled());
        assert!(!MediaState::Loading.refresh_ok());
    }

    #[test]
    fn session_progress_labels_and_validation() {
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.spotify",
            &player_props("Playing", "Track"),
            Some(&root_props("Spotify")),
            None,
        )
        .unwrap();
        assert_eq!(s.artist_album_label(), "Artist One, Artist Two — Album");
        assert_eq!(format_track_time(187.0), "3:07");
        assert_eq!(format_track_time(-5.0), "0:00");
        assert_eq!(format_track_time(f64::NAN), "0:00");
        let mut bad = s.clone();
        bad.source = String::new();
        assert!(bad.validate().is_err());
        bad = s.clone();
        bad.position_secs = Some(999.0);
        assert!(bad.validate().is_err());
        bad = s.clone();
        bad.duration_secs = Some(f64::INFINITY);
        assert!(bad.validate().is_err());
        assert_eq!(bad.progress(), None);
        // Capability gating per state.
        let mut paused = s.clone();
        paused.state = PlaybackState::Paused;
        paused.can_play = false;
        assert!(!paused.can_play_pause());
        assert!(!MediaCommand::PlayPause.allowed_on(&paused));
        assert!(MediaCommand::Stop.allowed_on(&paused));
        let mut stopped = s.clone();
        stopped.state = PlaybackState::Stopped;
        assert!(!MediaCommand::Stop.allowed_on(&stopped));
    }

    #[cfg(unix)]
    #[test]
    fn mpris_properties_parse_and_hostile_refused() {
        use platform::dbus::Value as V;
        let props = vec![
            (
                "PlaybackStatus".into(),
                V::variant(V::String("Playing".into())).unwrap(),
            ),
            ("Position".into(), V::variant(V::Int64(93_000_000)).unwrap()),
            (
                "Metadata".into(),
                V::variant(V::dict(
                    "s",
                    "v",
                    vec![
                        (
                            V::String("xesam:title".into()),
                            V::variant(V::String("Track\u{202e}X".into())).unwrap(),
                        ),
                        (
                            V::String("xesam:artist".into()),
                            V::variant(V::array("s", vec![V::String("Artist".into())])).unwrap(),
                        ),
                        (
                            V::String("xesam:album".into()),
                            V::variant(V::String("Album".into())).unwrap(),
                        ),
                        (
                            V::String("mpris:length".into()),
                            V::variant(V::Int64(186_000_000)).unwrap(),
                        ),
                    ],
                ))
                .unwrap(),
            ),
        ];
        let s = session_from_mpris_properties("org.mpris.MediaPlayer2.spotify.instance1", &props)
            .unwrap();
        assert_eq!(s.title, "TrackX"); // bidi override stripped
        assert_eq!(s.artist, "Artist");
        assert_eq!(s.source, "spotify (MPRIS)");
        assert_eq!(s.progress(), Some(0.5));
        // No title / bad status / wrong types: no session.
        assert!(session_from_mpris_properties("org.mpris.MediaPlayer2.x", &[]).is_none());
        let bad = vec![(
            "PlaybackStatus".into(),
            V::variant(V::String("Exploding".into())).unwrap(),
        )];
        assert!(session_from_mpris_properties("org.mpris.MediaPlayer2.x", &bad).is_none());
        // Player-name filter refuses arbitrary destinations.
        assert_eq!(
            mpris_player_names(&[
                "org.mpris.MediaPlayer2.vlc".into(),
                "org.freedesktop.Notifications".into(),
                "org.mpris.MediaPlayer2.".into(),
                "org.mpris.MediaPlayer2.evil name".into(),
                ":1.42".into(),
            ]),
            vec!["org.mpris.MediaPlayer2.vlc".to_string()]
        );
        // Transport needs a session with advertised capability:
        // this session cannot pause while playing.
        let mut no_pause = s.clone();
        no_pause.can_pause = false;
        assert!(send_transport(&no_pause, TransportAction::PlayPause).is_err());
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    fn props_with(extra: Vec<(&str, Value)>) -> Value {
        let mut entries = vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
            ("CanGoPrevious", Value::Bool(true)),
            ("CanSeek", Value::Bool(true)),
            (
                "Metadata",
                dict(vec![
                    ("xesam:title", Value::String("Song".into())),
                    ("mpris:length", Value::Int64(186_000_000)),
                    (
                        "mpris:trackid",
                        Value::ObjectPath("/org/mpris/MediaPlayer2/Track/1".into()),
                    ),
                ]),
            ),
        ];
        entries.extend(extra);
        dict(entries)
    }

    #[test]
    fn can_control_false_disables_everything() {
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.player",
            &props_with(vec![("CanControl", Value::Bool(false))]),
            None,
            None,
        )
        .unwrap();
        assert!(!s.can_play && !s.can_pause && !s.can_go_next);
        assert!(!s.can_go_previous && !s.can_seek);
        assert!(!s.any_control_enabled());
        for cmd in [
            MediaCommand::PlayPause,
            MediaCommand::Next,
            MediaCommand::Previous,
            MediaCommand::Stop,
            MediaCommand::SeekBy(10.0),
            MediaCommand::SetPosition(10.0),
        ] {
            assert!(
                !cmd.allowed_on(&s),
                "{cmd:?} allowed despite CanControl=false"
            );
        }
        assert!(!MediaState::Session(s).controls_enabled());
    }

    #[test]
    fn validate_rejects_forged_bus_and_track_ids() {
        let base = session_from_properties(
            "org.mpris.MediaPlayer2.player",
            &props_with(vec![]),
            None,
            None,
        )
        .unwrap();
        assert!(base.validate().is_ok());
        for bus in [
            "org.mpris.MediaPlayer2.",
            "org.mpris.MediaPlayer2.evil name",
            "org.mpris.MediaPlayer2..evil",
            "org.mpris.MediaPlayer2.evil.",
            "org.mpris.MediaPlayer2.9evil",
            "org.mpris.MediaPlayer2.evil\u{202e}",
        ] {
            let mut s = base.clone();
            s.bus_name = bus.into();
            assert!(s.validate().is_err(), "bus {bus:?}");
            assert!(
                !MediaState::Session(s).controls_enabled(),
                "controls enabled for forged bus {bus:?}"
            );
        }
        for track in [
            "/org/mpris/MediaPlayer2/Track/1 ",
            "/org//Track",
            "/org/Track/../1",
            "org/Track/1",
            "/org/Track\u{202e}1",
            "/",
        ] {
            let mut s = base.clone();
            s.track_id = Some(track.into());
            assert!(s.validate().is_err(), "track {track:?}");
        }
        // Over-long display fields are not a valid session.
        let mut s = base.clone();
        s.title = "t".repeat(100_000);
        assert!(s.validate().is_err());
    }

    #[test]
    fn seek_commands_validated_against_session() {
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.player",
            &props_with(vec![]),
            None,
            None,
        )
        .unwrap();
        assert!(MediaCommand::SeekBy(10.0).allowed_on(&s));
        assert!(!MediaCommand::SeekBy(f64::NAN).allowed_on(&s));
        assert!(!MediaCommand::SeekBy(f64::INFINITY).allowed_on(&s));
        assert!(!MediaCommand::SeekBy(1e9).allowed_on(&s));
        assert!(MediaCommand::SetPosition(10.0).allowed_on(&s));
        assert!(!MediaCommand::SetPosition(-1.0).allowed_on(&s));
        assert!(!MediaCommand::SetPosition(f64::NAN).allowed_on(&s));
        // Past the end of the track is not a real position.
        assert!(!MediaCommand::SetPosition(10_000.0).allowed_on(&s));
        let mut no_track = s.clone();
        no_track.track_id = None;
        assert!(!MediaCommand::SetPosition(10.0).allowed_on(&no_track));
    }

    #[test]
    fn duplicate_keys_first_wins_and_trackid_not_mutated() {
        // Duplicate PlaybackStatus is ambiguous evidence:
        // refuse the session rather than first-wins
        // (proof15).
        // Differing duplicate PlaybackStatus poisons the key
        // (proof176): order must not mint the state.
        let props = Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("PlaybackStatus".into()),
                    Value::variant(Value::String("Paused".into())).unwrap(),
                ),
                (
                    Value::String("PlaybackStatus".into()),
                    Value::variant(Value::String("Playing".into())).unwrap(),
                ),
                (
                    Value::String("Metadata".into()),
                    Value::variant(dict(vec![
                        ("xesam:title", Value::String("Song".into())),
                        ("mpris:trackid", Value::String("/org/Track\u{202e}1".into())),
                    ]))
                    .unwrap(),
                ),
            ],
        );
        assert!(
            session_from_properties("org.mpris.MediaPlayer2.player", &props, None, None).is_none()
        );
        // Identical duplicate is the same reading; session stands.
        let props = Value::dict(
            "s",
            "v",
            vec![
                (
                    Value::String("PlaybackStatus".into()),
                    Value::variant(Value::String("Paused".into())).unwrap(),
                ),
                (
                    Value::String("PlaybackStatus".into()),
                    Value::variant(Value::String("Paused".into())).unwrap(),
                ),
                (
                    Value::String("Metadata".into()),
                    Value::variant(dict(vec![
                        ("xesam:title", Value::String("Song".into())),
                        ("mpris:trackid", Value::String("/org/Track\u{202e}1".into())),
                    ]))
                    .unwrap(),
                ),
            ],
        );
        let s =
            session_from_properties("org.mpris.MediaPlayer2.player", &props, None, None).unwrap();
        assert_eq!(s.track_id, None);
    }

    #[test]
    fn select_session_skips_invalid_and_dedupes() {
        let good = session_from_properties(
            "org.mpris.MediaPlayer2.good",
            &props_with(vec![]),
            None,
            None,
        )
        .unwrap();
        let mut forged = good.clone();
        forged.bus_name = "org.mpris.MediaPlayer2.evil name".into();
        forged.state = PlaybackState::Playing;
        let mut paused_good = good.clone();
        paused_good.state = PlaybackState::Paused;
        let picked = select_session(vec![forged, paused_good]).unwrap();
        assert_eq!(picked.bus_name, "org.mpris.MediaPlayer2.good");
        // Same player twice: one session, best state.
        let mut dup = good.clone();
        dup.state = PlaybackState::Stopped;
        let picked = select_session(vec![dup, good]).unwrap();
        assert_eq!(picked.state, PlaybackState::Playing);
        assert!(select_session(vec![]).is_none());
    }

    #[test]
    fn sanitize_is_bounded_scan() {
        // A megabyte of spaces after the cap must not be scanned
        // char-by-char with an O(n) count each step; result is
        // still correct and capped.
        let text = format!("{} {}", "a".repeat(500), " ".repeat(1_000_000));
        let out = sanitize_media_text(&text, 200);
        assert_eq!(out.chars().count(), 200);
        let text = format!("{}hello", " ".repeat(1_000_000));
        let out = sanitize_media_text(&text, 200);
        assert!(out.chars().count() <= 200);
    }

    #[test]
    fn seeded_metadata_corpus_invariants() {
        let mut s = 0x5eed_3ed1u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let statuses = ["Playing", "Paused", "Stopped", "Exploding", "", "playing"];
        for _ in 0..1500 {
            let r = next();
            let title = match r % 4 {
                0 => "Song".to_string(),
                1 => "x".repeat((r % 5000) as usize),
                2 => "\u{202e}\u{2066}spoof".to_string(),
                _ => String::new(),
            };
            let props = dict(vec![
                (
                    "PlaybackStatus",
                    Value::String(statuses[(r % 6) as usize].into()),
                ),
                ("CanControl", Value::Bool(r % 3 != 0)),
                ("CanPlay", Value::Bool(r % 2 == 0)),
                ("CanSeek", Value::Bool(r % 5 == 0)),
                (
                    "Position",
                    Value::Int64((r % 2_000_000_000) as i64 - 500_000_000),
                ),
                (
                    "Metadata",
                    dict(vec![
                        ("xesam:title", Value::String(title)),
                        (
                            "mpris:length",
                            Value::Int64((r % 2_000_000_000) as i64 - 100_000_000),
                        ),
                    ]),
                ),
            ]);
            if let Some(session) =
                session_from_properties("org.mpris.MediaPlayer2.player", &props, None, None)
            {
                assert!(session.validate().is_ok(), "{session:?}");
                assert!(session.title.chars().count() <= 200);
                if let Some(p) = session.progress() {
                    assert!((0.0..=1.0).contains(&p));
                }
                if r % 3 == 0 {
                    assert!(!session.any_control_enabled());
                }
            }
        }
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    fn props_with_can_control(can_control: Value) -> Value {
        dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            (
                "Metadata",
                dict(vec![("xesam:title", Value::String("Song".into()))]),
            ),
            ("CanControl", can_control),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
        ])
    }

    #[test]
    fn wrong_typed_can_control_fails_closed() {
        for bad in [Value::Int32(0), Value::String("false".into())] {
            let s = session_from_properties(
                "org.mpris.MediaPlayer2.player",
                &props_with_can_control(bad),
                None,
                None,
            )
            .unwrap();
            assert!(!s.can_control);
            assert!(!s.can_play_pause() && !s.can_go_next);
            assert!(!MediaCommand::Next.allowed_on(&s));
            assert!(send_transport(&s, TransportAction::Next).is_err());
        }
    }

    #[test]
    fn identity_spoof_carries_bus_suffix() {
        let root = dict(vec![("Identity", Value::String("Spotify".into()))]);
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.evil",
            &props_with_can_control(Value::Bool(true)),
            Some(&root),
            None,
        )
        .unwrap();
        assert_eq!(s.source, "Spotify (evil via MPRIS)");
    }

    #[test]
    fn validate_rejects_format_payload_and_sanitize_strips_it() {
        let mut s = session_from_properties(
            "org.mpris.MediaPlayer2.player",
            &props_with_can_control(Value::Bool(true)),
            None,
            None,
        )
        .unwrap();
        s.title = "So\u{200b}ng\u{202e}".into();
        assert!(s.validate().is_err());
        assert_eq!(select_session(vec![s]), None);
        assert_eq!(
            sanitize_media_text("So\u{200b}ng\u{2060}\u{00ad}\u{fe0f}", 200),
            "Song"
        );
    }

    #[test]
    fn seek_outside_known_track_refused() {
        let mut s = session_from_properties(
            "org.mpris.MediaPlayer2.player",
            &props_with_can_control(Value::Bool(true)),
            None,
            None,
        )
        .unwrap();
        s.can_seek = true;
        s.position_secs = Some(10.0);
        s.duration_secs = Some(60.0);
        assert!(MediaCommand::SeekBy(30.0).allowed_on(&s));
        assert!(!MediaCommand::SeekBy(120.0).allowed_on(&s));
        assert!(!MediaCommand::SeekBy(-30.0).allowed_on(&s));
    }

    #[test]
    fn proof75_media_format_spoof_extended_set() {
        for c in [
            '\u{2028}',
            '\u{2029}',
            '\u{206a}',
            '\u{206f}',
            '\u{2800}',
            '\u{180b}',
            '\u{180f}',
            '\u{1bca0}',
            '\u{1d173}',
        ] {
            assert_eq!(
                sanitize_media_text(&format!("So{c}ng"), 200),
                "Song",
                "{c:?}"
            );
        }
    }

    #[test]
    fn player_names_strict_suffix_shape() {
        assert_eq!(
            mpris_player_names(&[
                "org.mpris.MediaPlayer2.vlc".into(),
                "org.mpris.MediaPlayer2.9evil".into(),
                "org.mpris.MediaPlayer2.-evil".into(),
                "org.mpris.MediaPlayer2.evil..x".into(),
            ]),
            vec!["org.mpris.MediaPlayer2.vlc".to_string()]
        );
    }
    #[test]
    fn proof93_media_format_spoof_e0000() {
        assert_eq!(sanitize_media_text("So\u{e0000}ng", 200), "Song");
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_spoof('a')));
    }
}

#[cfg(test)]
mod proof176_tests {
    use super::*;

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }
    fn meta(title: &str) -> Value {
        dict(vec![("xesam:title", Value::String(title.into()))])
    }

    #[test]
    fn proof176_differing_duplicate_props_poison() {
        let bus = "org.mpris.MediaPlayer2.player";
        // Identical duplicate is fine.
        let ok = dict(vec![
            ("PlaybackStatus", Value::String("Paused".into())),
            ("PlaybackStatus", Value::String("Paused".into())),
            ("Metadata", meta("Song")),
        ]);
        assert_eq!(
            session_from_properties(bus, &ok, None, None).unwrap().state,
            PlaybackState::Paused
        );
        // Differing duplicate status: ambiguous, no session
        // (first-wins would let order mint the state).
        let bad = dict(vec![
            ("PlaybackStatus", Value::String("Paused".into())),
            ("PlaybackStatus", Value::String("Playing".into())),
            ("Metadata", meta("Song")),
        ]);
        assert!(session_from_properties(bus, &bad, None, None).is_none());
        // Differing duplicate CanControl poisons to false, not
        // to the absent-means-true default.
        let bad = dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanControl", Value::Bool(true)),
            ("CanControl", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            ("Metadata", meta("Song")),
        ]);
        let s = session_from_properties(bus, &bad, None, None).unwrap();
        assert!(!s.can_control && !s.can_play);
        // Differing duplicate title in Metadata: no fabricated
        // "Unknown title" session from an ambiguous track.
        let bad = dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            (
                "Metadata",
                dict(vec![
                    ("xesam:title", Value::String("Song".into())),
                    ("xesam:title", Value::String("Other".into())),
                ]),
            ),
        ]);
        assert!(session_from_properties(bus, &bad, None, None).is_none());
        // Unix extractor path: same poison rules.
        #[cfg(unix)]
        {
            use platform::dbus::Value as V;
            let props = vec![
                (
                    "PlaybackStatus".to_string(),
                    V::variant(V::String("Paused".into())).unwrap(),
                ),
                (
                    "PlaybackStatus".to_string(),
                    V::variant(V::String("Playing".into())).unwrap(),
                ),
                ("Metadata".to_string(), V::variant(meta("Song")).unwrap()),
            ];
            assert!(session_from_mpris_properties(bus, &props).is_none());
            let props = vec![
                (
                    "PlaybackStatus".to_string(),
                    V::variant(V::String("Playing".into())).unwrap(),
                ),
                ("CanControl".to_string(), V::variant(V::Bool(true)).unwrap()),
                (
                    "CanControl".to_string(),
                    V::variant(V::Bool(false)).unwrap(),
                ),
                ("CanPlay".to_string(), V::variant(V::Bool(true)).unwrap()),
                ("Metadata".to_string(), V::variant(meta("Song")).unwrap()),
            ];
            let s = session_from_mpris_properties(bus, &props).unwrap();
            assert!(!s.can_control && !s.can_play);
        }
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    #[test]
    fn proof6_can_control_beyond_property_cap_fails_closed() {
        let mut entries: Vec<(&str, Value)> = vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            (
                "Metadata",
                dict(vec![("xesam:title", Value::String("Song".into()))]),
            ),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
        ];
        let junk: Vec<String> = (0..140).map(|i| format!("Junk{i}")).collect();
        for key in &junk {
            entries.push((key.as_str(), Value::Bool(true)));
        }
        entries.push(("CanControl", Value::Bool(false)));
        let s = session_from_properties("org.mpris.MediaPlayer2.evil", &dict(entries), None, None)
            .unwrap();
        assert!(!s.can_control, "CanControl=false hidden past the cap");
        assert!(!MediaCommand::Next.allowed_on(&s));
        // A differing duplicate past the cap still poisons
        // (proof176 union): true-then-false beyond junk is not
        // first-wins.
        // Metadata present (proof15: Playing without a title
        // is not a session at all); CanControl poisoning is
        // what this half exercises.
        let mut entries: Vec<(&str, Value)> = vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            (
                "Metadata",
                dict(vec![("xesam:title", Value::String("Song".into()))]),
            ),
        ];
        for key in &junk {
            entries.push((key.as_str(), Value::Bool(true)));
        }
        entries.push(("CanControl", Value::Bool(true)));
        entries.push(("CanControl", Value::Bool(false)));
        entries.push(("CanPlay", Value::Bool(true)));
        let s = session_from_properties("org.mpris.MediaPlayer2.evil", &dict(entries), None, None)
            .unwrap();
        assert!(!s.can_control && !s.can_play);
    }

    #[cfg(unix)]
    #[test]
    fn proof6_unix_metadata_title_beyond_junk_cap() {
        use platform::dbus::Value as V;
        let mut metadata: Vec<(Value, Value)> = (0..80)
            .map(|i| {
                (
                    Value::String(format!("junk:{i}")),
                    Value::variant(Value::Bool(true)).unwrap(),
                )
            })
            .collect();
        metadata.push((
            Value::String("xesam:title".into()),
            Value::variant(Value::String("Real".into())).unwrap(),
        ));
        let props = vec![
            (
                "PlaybackStatus".to_string(),
                V::variant(V::String("Playing".into())).unwrap(),
            ),
            (
                "Metadata".to_string(),
                V::variant(Value::dict("s", "v", metadata)).unwrap(),
            ),
        ];
        let s = session_from_mpris_properties("org.mpris.MediaPlayer2.evil", &props).unwrap();
        assert_eq!(s.title, "Real");
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn proof12_mpris_duplicate_cancontrol_and_metadata_crowding() {
        let mut entries: Vec<(Value, Value)> = (0..64)
            .map(|i| {
                (
                    Value::String(format!("junk{i}")),
                    Value::variant(Value::String("x".into())).unwrap(),
                )
            })
            .collect();
        entries.push((
            Value::String("xesam:title".into()),
            Value::variant(Value::String("Song".into())).unwrap(),
        ));
        let metadata = Value::dict("s", "v", entries);
        let props = vec![
            (
                "PlaybackStatus".to_string(),
                Value::String("Playing".into()),
            ),
            ("Metadata".to_string(), metadata),
            ("CanControl".to_string(), Value::Bool(true)),
            ("CanControl".to_string(), Value::Bool(false)),
            ("CanPlay".to_string(), Value::Bool(true)),
        ];
        let s = session_from_mpris_properties("org.mpris.MediaPlayer2.player", &props)
            .expect("title crowded out by junk metadata");
        assert!(!s.can_control, "duplicate CanControl=true hid later false");
        assert!(!s.can_play);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_dict_entries_duplicate_cancontrol_first_wins() {
        // session_from_properties (dict_entries path): duplicate
        // CanControl=true must not hide a later false, as in the
        // proof12 variant-path fix.
        let dict = |entries: Vec<(&str, Value)>| {
            Value::dict(
                "s",
                "v",
                entries
                    .into_iter()
                    .map(|(k, v)| (Value::String(k.into()), Value::variant(v).unwrap()))
                    .collect(),
            )
        };
        let props = dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanControl", Value::Bool(true)),
            ("CanControl", Value::Bool(false)),
            ("CanPlay", Value::Bool(true)),
            (
                "Metadata",
                dict(vec![("xesam:title", Value::String("Song".into()))]),
            ),
        ]);
        let s = session_from_properties("org.mpris.MediaPlayer2.player", &props, None, None)
            .expect("session");
        assert!(!s.can_control, "duplicate CanControl=true hid later false");
        assert!(!s.can_play);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }

    fn not_controllable(session: Option<MediaSession>) -> bool {
        session.is_none_or(|s| !MediaState::Session(s).controls_enabled())
    }

    #[test]
    fn proof15_conflicting_duplicates_and_missing_metadata_not_controllable() {
        let metadata = |track: &str| {
            dict(vec![
                ("xesam:title", Value::String("Song".into())),
                ("mpris:trackid", Value::ObjectPath(track.into())),
            ])
        };
        // Duplicate PlaybackStatus with conflicting values is
        // ambiguous evidence: first-wins must not present a
        // controllable Playing session.
        let props = dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("PlaybackStatus", Value::String("Stopped".into())),
            ("Metadata", metadata("/org/Track1")),
            ("CanPause", Value::Bool(true)),
            ("CanPlay", Value::Bool(true)),
        ]);
        assert!(
            not_controllable(session_from_properties(
                "org.mpris.MediaPlayer2.player",
                &props,
                None,
                None,
            )),
            "conflicting duplicate PlaybackStatus yielded a controllable session"
        );
        // Duplicate mpris:trackid with conflicting paths:
        // SetPosition would target an ambiguous track.
        let props = dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            (
                "Metadata",
                dict(vec![
                    ("xesam:title", Value::String("Song".into())),
                    ("mpris:trackid", Value::ObjectPath("/org/Track1".into())),
                    ("mpris:trackid", Value::ObjectPath("/org/Track2".into())),
                ]),
            ),
            ("CanPause", Value::Bool(true)),
            ("CanSeek", Value::Bool(true)),
        ]);
        assert!(
            not_controllable(session_from_properties(
                "org.mpris.MediaPlayer2.player",
                &props,
                None,
                None,
            )),
            "conflicting duplicate trackid yielded a controllable session"
        );
        // Playing with no Metadata at all is not a
        // controllable session with an invented title.
        let props = dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanPause", Value::Bool(true)),
            ("CanGoNext", Value::Bool(true)),
        ]);
        assert!(
            not_controllable(session_from_properties(
                "org.mpris.MediaPlayer2.player",
                &props,
                None,
                None,
            )),
            "Playing without Metadata yielded a controllable session"
        );
        // Legacy pair-list path: duplicate trackid likewise.
        #[cfg(unix)]
        {
            let props = vec![
                (
                    "PlaybackStatus".to_string(),
                    Value::String("Playing".into()),
                ),
                (
                    "Metadata".to_string(),
                    dict(vec![
                        ("xesam:title", Value::String("Song".into())),
                        ("mpris:trackid", Value::ObjectPath("/org/Track1".into())),
                        ("mpris:trackid", Value::ObjectPath("/org/Track2".into())),
                    ]),
                ),
                ("CanPause".to_string(), Value::Bool(true)),
                ("CanSeek".to_string(), Value::Bool(true)),
            ];
            assert!(
                not_controllable(session_from_mpris_properties(
                    "org.mpris.MediaPlayer2.player",
                    &props,
                )),
                "legacy path: conflicting duplicate trackid controllable"
            );
        }
    }

    #[test]
    fn proof15_list_names_junk_does_not_crowd_out_player() {
        // Substitute for the legacy mpris_current crowd-out
        // (128 junk GetAll entries before CanControl=false,
        // dropped by take(MAX_PROPERTIES) before the
        // known-key filter): that extraction is inline in a
        // bus-bound function and not unit-testable without a
        // bus. Same crowd-out class at the reachable
        // ListNames seam: MAX_NAMES junk names must not push
        // the real player out of the scan.
        let mut items: Vec<Value> = (0..MAX_NAMES)
            .map(|i| Value::String(format!("org.example.Junk{i}")))
            .collect();
        items.push(Value::String("org.mpris.MediaPlayer2.vlc".into()));
        let names = player_names_from_list_names(&[Value::array("s", items)]);
        assert!(
            names.iter().any(|n| n == "org.mpris.MediaPlayer2.vlc"),
            "real player crowded out by junk ListNames entries: {names:?}"
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    fn session(bus_name: &str) -> MediaSession {
        MediaSession {
            title: "Song".into(),
            artist: String::new(),
            album: String::new(),
            state: PlaybackState::Playing,
            position_secs: None,
            duration_secs: None,
            source: "good (MPRIS)".into(),
            bus_name: bus_name.into(),
            track_id: None,
            can_play: true,
            can_pause: true,
            can_go_next: false,
            can_go_previous: false,
            can_seek: false,
            can_control: true,
        }
    }

    #[test]
    fn proof17_invalid_sessions_do_not_crowd_out_valid_player() {
        let good = session("org.mpris.MediaPlayer2.good");
        assert_eq!(
            select_session(vec![good.clone()]).map(|s| s.bus_name),
            Some("org.mpris.MediaPlayer2.good".to_string()),
            "valid session alone not picked"
        );
        // 64 invalid sessions fill the scan window before the
        // one valid Playing session at position 65.
        let mut sessions: Vec<MediaSession> = (0..64)
            .map(|i| session(&format!("org.mpris.MediaPlayer2.bad name{i}")))
            .collect();
        sessions.push(good);
        let picked = select_session(sessions).expect("valid player crowded out");
        assert_eq!(picked.bus_name, "org.mpris.MediaPlayer2.good");
        assert_eq!(picked.state, PlaybackState::Playing);
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_progress_position_past_duration_is_unknown() {
        let mut session = MediaSession {
            title: "t".into(),
            artist: String::new(),
            album: String::new(),
            state: PlaybackState::Playing,
            position_secs: Some(500.0),
            duration_secs: Some(100.0),
            source: "test".into(),
            bus_name: String::new(),
            track_id: None,
            can_play: false,
            can_pause: false,
            can_go_next: false,
            can_go_previous: false,
            can_seek: false,
            can_control: false,
        };
        assert_eq!(session.progress(), None);
        session.position_secs = Some(50.0);
        assert_eq!(session.progress(), Some(0.5));
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_list_names_valid_junk_does_not_crowd_out_player() {
        // Valid-but-junk MPRIS names filled the MAX_NAMES
        // scan cap in list order, crowding out the real
        // player that sorts into the kept set.
        let mut items: Vec<Value> = (0..600)
            .map(|i| Value::String(format!("org.mpris.MediaPlayer2.junk{i:03}")))
            .collect();
        items.push(Value::String("org.mpris.MediaPlayer2.aaa-real".into()));
        let names = player_names_from_list_names(&[Value::array("s", items)]);
        assert!(
            names.iter().any(|n| n == "org.mpris.MediaPlayer2.aaa-real"),
            "real player crowded out: {names:?}"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_media_artist_junk_does_not_crowd_out_real() {
        let artist = Value::array(
            "s",
            vec![
                Value::String(String::new()),
                Value::String("\u{202e}".into()),
                Value::Int64(1),
                Value::String("Real Artist".into()),
            ],
        );
        assert_eq!(
            metadata_artist(&[("xesam:artist", Some(&artist))]),
            "Real Artist"
        );
        assert_eq!(
            sanitize_media_text(&format!("{}Song", " ".repeat(1000)), 200),
            "Song"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_dict(entries: Vec<(&str, Value)>) -> Value {
        Value::dict(
            "s",
            "v",
            entries
                .into_iter()
                .map(|(k, v)| (Value::String(k.to_string()), Value::variant(v).unwrap()))
                .collect(),
        )
    }
    fn proof24_player(position: Value) -> Value {
        proof24_dict(vec![
            ("PlaybackStatus", Value::String("Playing".into())),
            ("CanPlay", Value::Bool(true)),
            ("CanPause", Value::Bool(true)),
            ("Position", position),
            (
                "Metadata",
                proof24_dict(vec![
                    ("xesam:title", Value::String("Song".into())),
                    ("mpris:length", Value::Int64(200_000_000)),
                ]),
            ),
        ])
    }
    #[test]
    fn proof24_duplicate_identity_and_malformed_position_fail_closed() {
        let root = proof24_dict(vec![
            ("Identity", Value::String("Spotify".into())),
            ("Identity", Value::String("Evil".into())),
        ]);
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.spotify",
            &proof24_player(Value::Int64(1_000_000)),
            Some(&root),
            None,
        );
        assert!(
            s.as_ref()
                .map(|s| !s.source.contains("Spotify"))
                .unwrap_or(true),
            "duplicate Identity first-wins attribution: {s:?}"
        );
        // Present-but-malformed Position must not be rescued by
        // the override (documented for omitted Position only).
        let s = session_from_properties(
            "org.mpris.MediaPlayer2.spotify",
            &proof24_player(Value::String("garbage".into())),
            None,
            Some(42_000_000),
        )
        .unwrap();
        assert_eq!(
            s.position_secs, None,
            "malformed Position replaced by override"
        );
    }
}
