//! Media settings backend (Leap 3: Settings wired to real
//! backends). One validated value object every surface shares:
//! the in-app Settings view, session persistence, the agent
//! verbs and the player/DSP chain all read/write this struct,
//! so a setting changed anywhere applies everywhere and no
//! surface invents its own clamp rules.
//!
//! Honest scope: settings that need a backend Crabby does not
//! have yet (WASAPI/CoreAudio device choice, hardware decode)
//! are absent rather than decorative. `output_sink` names the
//! Linux sinks that exist (auto/ALSA/pipe/decode-only).

/// Loudness normalization mode (ReplayGain-style; gains are
/// computed from decoded peak/RMS, see `crate::dsp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NormalizeMode {
    #[default]
    Off,
    Track,
    Album,
}
impl NormalizeMode {
    pub fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Track => "track",
            Self::Album => "album",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "track" => Some(Self::Track),
            "album" => Some(Self::Album),
            _ => None,
        }
    }
    pub fn cycle(self) -> Self {
        match self {
            Self::Off => Self::Track,
            Self::Track => Self::Album,
            Self::Album => Self::Off,
        }
    }
}

/// Preferred PCM sink. `Auto` is the engine default order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutputSink {
    #[default]
    Auto,
    Alsa,
    Pipe,
    DecodeOnly,
}
impl OutputSink {
    pub fn id(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Alsa => "alsa",
            Self::Pipe => "pipe",
            Self::DecodeOnly => "decode_only",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "alsa" => Some(Self::Alsa),
            "pipe" => Some(Self::Pipe),
            "decode_only" => Some(Self::DecodeOnly),
            _ => None,
        }
    }
    pub fn cycle(self) -> Self {
        match self {
            Self::Auto => Self::Alsa,
            Self::Alsa => Self::Pipe,
            Self::Pipe => Self::DecodeOnly,
            Self::DecodeOnly => Self::Auto,
        }
    }
}

/// EQ presets: 5-band gains in dB at 60/230/910/3600/14000 Hz
/// (band centres in `crate::dsp::EQ_BANDS_HZ`). Preset curves
/// are plain authored numbers, not copied tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EqPreset {
    #[default]
    Flat,
    Bass,
    Treble,
    Vocal,
    Rock,
    Jazz,
    Custom,
}
impl EqPreset {
    pub const ALL: [EqPreset; 7] = [
        Self::Flat,
        Self::Bass,
        Self::Treble,
        Self::Vocal,
        Self::Rock,
        Self::Jazz,
        Self::Custom,
    ];
    pub fn id(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Bass => "bass",
            Self::Treble => "treble",
            Self::Vocal => "vocal",
            Self::Rock => "rock",
            Self::Jazz => "jazz",
            Self::Custom => "custom",
        }
    }
    pub fn from_id(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.id() == s)
    }
    pub fn cycle(self) -> Self {
        let i = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
    pub fn gains_db(self) -> [f32; 5] {
        match self {
            Self::Flat | Self::Custom => [0.0; 5],
            Self::Bass => [6.0, 4.0, 0.0, -1.0, -2.0],
            Self::Treble => [-2.0, -1.0, 0.0, 4.0, 6.0],
            Self::Vocal => [-3.0, -1.0, 4.0, 3.0, 0.0],
            Self::Rock => [5.0, 2.0, -1.0, 2.0, 5.0],
            Self::Jazz => [3.0, 1.0, 1.0, 2.0, 3.0],
        }
    }
}

pub const SPEED_MIN: f32 = 0.25;
pub const SPEED_MAX: f32 = 3.0;
pub const CROSSFADE_MAX_SECS: f32 = 12.0;
pub const EQ_GAIN_LIMIT_DB: f32 = 12.0;
pub const SLEEP_TIMER_MAX_MINS: u32 = 24 * 60;

#[derive(Clone, Debug, PartialEq)]
pub struct MediaSettings {
    /// Varispeed factor (pitch follows speed; no time-stretch
    /// claim). 1.0 = normal.
    pub playback_speed: f32,
    /// 0 = off. Equal-power crossfade length between tracks.
    pub crossfade_secs: f32,
    pub gapless: bool,
    pub normalize: NormalizeMode,
    /// Preamp applied with normalization, dB.
    pub normalize_preamp_db: f32,
    pub eq_preset: EqPreset,
    pub eq_gains_db: [f32; 5],
    pub eq_enabled: bool,
    /// 0 = off. Pauses playback (with fade) after N minutes.
    pub sleep_timer_mins: u32,
    /// Preferred subtitle language code ("en", "fr", ...; ""
    /// = no preference beyond forced tracks).
    pub subtitle_lang: String,
    pub subtitles_forced_only: bool,
    pub subtitles_prefer_hi: bool,
    /// Subtitle/lyric text scale percent, 50..=200.
    pub subtitle_scale_pct: u16,
    /// Restore queue paused at saved position (never autoplay
    /// unless `autoplay_on_launch` is also on).
    pub resume_on_launch: bool,
    pub autoplay_on_launch: bool,
    pub output_sink: OutputSink,
    /// Arrow-key / skip-button seek step.
    pub seek_step_secs: f32,
    pub scan_hidden: bool,
    pub scan_follow_symlinks: bool,
    /// Keep screen awake while video plays (honoured where the
    /// platform seam exists; recorded honestly otherwise).
    pub keep_awake_video: bool,
}

impl Default for MediaSettings {
    fn default() -> Self {
        Self {
            playback_speed: 1.0,
            crossfade_secs: 0.0,
            gapless: true,
            normalize: NormalizeMode::Off,
            normalize_preamp_db: 0.0,
            eq_preset: EqPreset::Flat,
            eq_gains_db: [0.0; 5],
            eq_enabled: false,
            sleep_timer_mins: 0,
            subtitle_lang: "en".into(),
            subtitles_forced_only: false,
            subtitles_prefer_hi: false,
            subtitle_scale_pct: 100,
            resume_on_launch: true,
            autoplay_on_launch: false,
            output_sink: OutputSink::Auto,
            seek_step_secs: 10.0,
            scan_hidden: false,
            scan_follow_symlinks: false,
            keep_awake_video: true,
        }
    }
}

/// Canonical subtitle language tag: empty (no preference) or
/// `en`, `eng`, `pt-br`, `zh-hans` shape — lowercase primary
/// subtag of 2-3 letters, then 2-8 char alphanumeric subtags.
fn is_canonical_lang_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 16 {
        return tag.is_empty();
    }
    let mut parts = tag.split('-');
    let primary = parts.next().unwrap_or("");
    (2..=3).contains(&primary.len())
        && primary.bytes().all(|b| b.is_ascii_lowercase())
        && parts.all(|p| {
            (2..=8).contains(&p.len())
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn finite_clamp(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

impl MediaSettings {
    /// Clamp every field into its valid range; non-finite
    /// numbers fall back to defaults. Idempotent.
    pub fn validated(mut self) -> Self {
        let d = MediaSettings::default();
        self.playback_speed =
            finite_clamp(self.playback_speed, SPEED_MIN, SPEED_MAX, d.playback_speed);
        self.crossfade_secs = finite_clamp(self.crossfade_secs, 0.0, CROSSFADE_MAX_SECS, 0.0);
        self.normalize_preamp_db = finite_clamp(self.normalize_preamp_db, -12.0, 12.0, 0.0);
        for g in &mut self.eq_gains_db {
            *g = finite_clamp(*g, -EQ_GAIN_LIMIT_DB, EQ_GAIN_LIMIT_DB, 0.0);
        }
        self.sleep_timer_mins = self.sleep_timer_mins.min(SLEEP_TIMER_MAX_MINS);
        // Canonicalise to a tag apply_pair accepts, so a
        // validated struct always round-trips through
        // persistence: "EN_us" is en-us, and a tag that cannot
        // be canonicalised ("xxxx...", "en--us") becomes no
        // preference instead of a stored lie that can never
        // match a subtitle track.
        let lang: String = self
            .subtitle_lang
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c == '_' { '-' } else { c })
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(16)
            .collect();
        self.subtitle_lang = if lang.is_empty() || is_canonical_lang_tag(&lang) {
            lang
        } else {
            String::new()
        };
        // A named preset owns its gains: preset+gains that
        // disagree would resurrect as Custom after a
        // save/load round-trip (apply eq_preset, then the
        // mismatched eq_gains_db flips it to Custom).
        if self.eq_preset != EqPreset::Custom {
            self.eq_gains_db = self.eq_preset.gains_db();
        }
        self.subtitle_scale_pct = self.subtitle_scale_pct.clamp(50, 200);
        self.seek_step_secs = finite_clamp(self.seek_step_secs, 1.0, 120.0, d.seek_step_secs);
        self
    }

    pub fn set_eq_preset(&mut self, preset: EqPreset) {
        self.eq_preset = preset;
        // Flat included: choosing a preset replaces the gains,
        // so Flat after custom gains really flattens.
        if preset != EqPreset::Custom {
            self.eq_gains_db = preset.gains_db();
        }
        self.eq_enabled = preset != EqPreset::Flat || self.eq_gains_db.iter().any(|g| *g != 0.0);
    }

    pub fn set_eq_band(&mut self, band: usize, gain_db: f32) {
        if band < 5 {
            self.eq_gains_db[band] =
                finite_clamp(gain_db, -EQ_GAIN_LIMIT_DB, EQ_GAIN_LIMIT_DB, 0.0);
            self.eq_preset = EqPreset::Custom;
            self.eq_enabled = true;
        }
    }

    /// Whether `key` is a setting this build knows. Lets
    /// persistence distinguish a future build's setting line
    /// (preserve verbatim) from a corrupt value for a known
    /// key (refuse the file).
    pub fn is_known_key(key: &str) -> bool {
        matches!(
            key,
            "playback_speed"
                | "crossfade_secs"
                | "gapless"
                | "normalize"
                | "normalize_preamp_db"
                | "eq_preset"
                | "eq_enabled"
                | "eq_gains_db"
                | "sleep_timer_mins"
                | "subtitle_lang"
                | "subtitles_forced_only"
                | "subtitles_prefer_hi"
                | "subtitle_scale_pct"
                | "resume_on_launch"
                | "autoplay_on_launch"
                | "output_sink"
                | "seek_step_secs"
                | "scan_hidden"
                | "scan_follow_symlinks"
                | "keep_awake_video"
        )
    }

    /// Apply one `key=value` pair (agent verbs + persistence
    /// share this). Unknown keys and unparsable values are
    /// errors, never silently ignored, so an agent cannot
    /// believe a setting stuck when it did not.
    pub fn apply_pair(&mut self, key: &str, value: &str) -> Result<(), String> {
        // Bounded echo: a flood key/value must not be reflected
        // unbounded into agent logs/errors.
        let bad = || {
            format!(
                "invalid value for {}: {}",
                key.chars().take(48).collect::<String>(),
                value.chars().take(48).collect::<String>()
            )
        };
        if value.len() > 256 {
            return Err(bad());
        }
        // Out-of-range is an error here, not a silent clamp:
        // validated() clamps a forged struct, but an agent told
        // "playback_speed=99 stuck" when 3.0 was stored is a
        // false-ready. Persistence only ever writes in-range
        // values (serialize validates first), so strictness
        // here cannot refuse a file this build wrote.
        let parse_ranged = |v: &str, lo: f32, hi: f32| {
            v.parse::<f32>()
                .ok()
                .filter(|x| x.is_finite() && (lo..=hi).contains(x))
                .ok_or_else(bad)
        };
        let parse_bool = |v: &str| match v {
            "1" | "true" | "on" => Ok(true),
            "0" | "false" | "off" => Ok(false),
            _ => Err(bad()),
        };
        // Candidate first: a rejected pair mutates nothing.
        let mut next = self.clone();
        match key {
            "playback_speed" => next.playback_speed = parse_ranged(value, SPEED_MIN, SPEED_MAX)?,
            "crossfade_secs" => next.crossfade_secs = parse_ranged(value, 0.0, CROSSFADE_MAX_SECS)?,
            "gapless" => next.gapless = parse_bool(value)?,
            "normalize" => next.normalize = NormalizeMode::from_id(value).ok_or_else(bad)?,
            "normalize_preamp_db" => next.normalize_preamp_db = parse_ranged(value, -12.0, 12.0)?,
            "eq_preset" => next.set_eq_preset(EqPreset::from_id(value).ok_or_else(bad)?),
            "eq_enabled" => next.eq_enabled = parse_bool(value)?,
            "eq_gains_db" => {
                // No collect(): a comma flood must not allocate
                // a Vec per field before the count check.
                let mut gains = [0.0f32; 5];
                let mut parts = value.split(',');
                for gain in &mut gains {
                    *gain = parse_ranged(
                        parts.next().ok_or_else(bad)?,
                        -EQ_GAIN_LIMIT_DB,
                        EQ_GAIN_LIMIT_DB,
                    )?;
                }
                if parts.next().is_some() {
                    return Err(bad());
                }
                next.eq_gains_db = gains;
                if gains != next.eq_preset.gains_db() {
                    next.eq_preset = EqPreset::Custom;
                }
            }
            "sleep_timer_mins" => {
                next.sleep_timer_mins = value
                    .parse::<u32>()
                    .ok()
                    .filter(|v| *v <= SLEEP_TIMER_MAX_MINS)
                    .ok_or_else(bad)?
            }
            "subtitle_lang" => {
                if !is_canonical_lang_tag(value) {
                    return Err(bad());
                }
                next.subtitle_lang = value.to_string();
            }
            "subtitles_forced_only" => next.subtitles_forced_only = parse_bool(value)?,
            "subtitles_prefer_hi" => next.subtitles_prefer_hi = parse_bool(value)?,
            "subtitle_scale_pct" => {
                next.subtitle_scale_pct = value
                    .parse::<u16>()
                    .ok()
                    .filter(|v| (50..=200).contains(v))
                    .ok_or_else(bad)?
            }
            "resume_on_launch" => next.resume_on_launch = parse_bool(value)?,
            "autoplay_on_launch" => next.autoplay_on_launch = parse_bool(value)?,
            "output_sink" => next.output_sink = OutputSink::from_id(value).ok_or_else(bad)?,
            "seek_step_secs" => next.seek_step_secs = parse_ranged(value, 1.0, 120.0)?,
            "scan_hidden" => next.scan_hidden = parse_bool(value)?,
            "scan_follow_symlinks" => next.scan_follow_symlinks = parse_bool(value)?,
            "keep_awake_video" => next.keep_awake_video = parse_bool(value)?,
            _ => {
                return Err(format!(
                    "unknown media setting: {}",
                    key.chars().take(48).collect::<String>()
                ))
            }
        }
        *self = next.validated();
        Ok(())
    }

    /// Stable `key=value` lines for persistence/agent reads.
    pub fn to_pairs(&self) -> Vec<(&'static str, String)> {
        let b = |v: bool| if v { "1".into() } else { "0".into() };
        // Full-precision Display (shortest round-trip):
        // fixed-decimal formatting silently rounded stored
        // values on every save/load cycle.
        vec![
            ("playback_speed", format!("{}", self.playback_speed)),
            ("crossfade_secs", format!("{}", self.crossfade_secs)),
            ("gapless", b(self.gapless)),
            ("normalize", self.normalize.id().into()),
            (
                "normalize_preamp_db",
                format!("{}", self.normalize_preamp_db),
            ),
            ("eq_preset", self.eq_preset.id().into()),
            ("eq_enabled", b(self.eq_enabled)),
            (
                "eq_gains_db",
                self.eq_gains_db
                    .iter()
                    .map(|g| format!("{g}"))
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            ("sleep_timer_mins", self.sleep_timer_mins.to_string()),
            ("subtitle_lang", self.subtitle_lang.clone()),
            ("subtitles_forced_only", b(self.subtitles_forced_only)),
            ("subtitles_prefer_hi", b(self.subtitles_prefer_hi)),
            ("subtitle_scale_pct", self.subtitle_scale_pct.to_string()),
            ("resume_on_launch", b(self.resume_on_launch)),
            ("autoplay_on_launch", b(self.autoplay_on_launch)),
            ("output_sink", self.output_sink.id().into()),
            ("seek_step_secs", format!("{}", self.seek_step_secs)),
            ("scan_hidden", b(self.scan_hidden)),
            ("scan_follow_symlinks", b(self.scan_follow_symlinks)),
            ("keep_awake_video", b(self.keep_awake_video)),
        ]
    }

    pub fn from_pairs<'a>(pairs: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        let mut s = MediaSettings::default();
        for (k, v) in pairs {
            // Persistence is lenient (forward compat): unknown
            // or corrupt lines keep defaults, unlike the agent
            // path which reports errors via apply_pair.
            let _ = s.apply_pair(k, v);
        }
        s.validated()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_clamps_and_repairs_non_finite() {
        let s = MediaSettings {
            playback_speed: f32::NAN,
            crossfade_secs: 99.0,
            subtitle_scale_pct: 999,
            subtitle_lang: " EN_us!! ".into(),
            ..Default::default()
        }
        .validated();
        assert_eq!(s.playback_speed, 1.0);
        assert_eq!(s.crossfade_secs, CROSSFADE_MAX_SECS);
        assert_eq!(s.subtitle_scale_pct, 200);
        assert_eq!(s.subtitle_lang, "en-us");
        assert_eq!(s.clone().validated(), s);
    }
    #[test]
    fn pairs_round_trip_and_unknown_key_errors() {
        let mut s = MediaSettings::default();
        s.apply_pair("playback_speed", "1.5").unwrap();
        s.apply_pair("eq_preset", "bass").unwrap();
        s.apply_pair("normalize", "album").unwrap();
        let pairs = s.to_pairs();
        let back = MediaSettings::from_pairs(pairs.iter().map(|(k, v)| (*k, v.as_str())));
        assert_eq!(back.playback_speed, 1.5);
        assert_eq!(back.eq_gains_db, EqPreset::Bass.gains_db());
        assert_eq!(back.normalize, NormalizeMode::Album);
        assert!(s.apply_pair("nope", "1").is_err());
        assert!(s.apply_pair("playback_speed", "fast").is_err());
        assert!(s.apply_pair("playback_speed", "NaN").is_err());
    }
    #[test]
    fn eq_band_edit_becomes_custom() {
        let mut s = MediaSettings::default();
        s.set_eq_preset(EqPreset::Rock);
        assert!(s.eq_enabled);
        s.set_eq_band(2, 3.0);
        assert_eq!(s.eq_preset, EqPreset::Custom);
        assert_eq!(s.eq_gains_db[2], 3.0);
        s.set_eq_band(9, 3.0); // out of range: inert
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_apply_pair_rejects_silent_clamps_and_transforms() {
        let mut s = MediaSettings::default();
        for (k, v) in [
            ("playback_speed", "99"),
            ("playback_speed", "0.1"),
            ("crossfade_secs", "99"),
            ("normalize_preamp_db", "-99"),
            ("seek_step_secs", "0"),
            ("sleep_timer_mins", "99999"),
            ("subtitle_scale_pct", "999"),
            ("eq_gains_db", "99,0,0,0,0"),
            ("eq_gains_db", "1,2,3,4,5,6"),
            ("subtitle_lang", "EN_us!!"),
            ("subtitle_lang", "english-language-tag-too-long"),
            ("subtitle_lang", "-en"),
            ("subtitle_lang", "en--us"),
        ] {
            assert!(
                s.apply_pair(k, v).is_err(),
                "{k}={v} silently clamped/transformed"
            );
        }
        assert_eq!(s, MediaSettings::default(), "rejected pairs mutated state");
        // In-range values still apply exactly.
        s.apply_pair("playback_speed", "3").unwrap();
        s.apply_pair("subtitle_lang", "pt-br").unwrap();
        assert_eq!(s.playback_speed, 3.0);
        assert_eq!(s.subtitle_lang, "pt-br");
        // Error echo is bounded even for a flood value.
        let err = s
            .apply_pair("playback_speed", &"9".repeat(100_000))
            .unwrap_err();
        assert!(err.len() < 256, "error echoed {} bytes", err.len());
    }
    #[test]
    fn proof15_eq_preset_gains_round_trip() {
        // Preset + mismatched stored gains must not resurrect
        // as Custom gains after a save/load round-trip.
        let mut s = MediaSettings::default();
        s.eq_preset = EqPreset::Bass;
        s.eq_gains_db = [0.0; 5];
        let s = s.validated();
        assert_eq!(s.eq_gains_db, EqPreset::Bass.gains_db());
        let pairs = s.to_pairs();
        let back = MediaSettings::from_pairs(pairs.iter().map(|(k, v)| (*k, v.as_str())));
        assert_eq!(back.eq_preset, EqPreset::Bass);
        assert_eq!(back.eq_gains_db, EqPreset::Bass.gains_db());
        // Choosing Flat after custom gains really flattens.
        let mut s = MediaSettings::default();
        s.set_eq_band(0, 6.0);
        s.set_eq_preset(EqPreset::Flat);
        assert_eq!(s.eq_gains_db, [0.0; 5]);
        assert!(!s.eq_enabled);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_pairs_round_trip_exactly() {
        // Fixed-decimal formatting silently rounded stored
        // values on every save/load cycle.
        let mut s = MediaSettings::default();
        s.playback_speed = 1.234567;
        s.crossfade_secs = 1.234;
        s.normalize_preamp_db = -1.234;
        s.seek_step_secs = 10.04;
        s.eq_preset = EqPreset::Custom;
        s.eq_gains_db = [1.234, -2.345, 0.001, 3.0, -0.5];
        s.eq_enabled = true;
        let s = s.validated();
        let pairs = s.to_pairs();
        let back = MediaSettings::from_pairs(pairs.iter().map(|(k, v)| (*k, v.as_str())));
        assert_eq!(back.playback_speed, s.playback_speed);
        assert_eq!(back.crossfade_secs, s.crossfade_secs);
        assert_eq!(back.normalize_preamp_db, s.normalize_preamp_db);
        assert_eq!(back.seek_step_secs, s.seek_step_secs);
        assert_eq!(back.eq_gains_db, s.eq_gains_db);
    }
}
