//! Terminal capability model: what a terminal can do, how we know,
//! and what a program should do when a feature is missing.
//!
//! Three sources of truth meet in a terminal, and this crate
//! previously had none of them modelled:
//!
//! 1. **The environment** a child process inherits (`TERM`,
//!    `COLORTERM`, `TERM_PROGRAM`, …) — what *we* advertise to the
//!    shells we spawn, and what an imported profile from another
//!    terminal implies.
//! 2. **Query responses** the terminal itself sends back: primary /
//!    secondary device attributes (`CSI ? … c`, `CSI > … c`),
//!    DECRQM mode reports (`CSI ? mode ; status $ y`), XTWINOPS
//!    size reports, XTVERSION (`DCS > | name ST`). A multiplexer or
//!    an SSH hop can strip features the environment promised; the
//!    responses are ground truth.
//! 3. **Requirements** a feature needs, with a named fallback, so
//!    "undercurl unsupported" degrades to "plain underline" in one
//!    place instead of every caller open-coding it.
//!
//! Everything here is pure: environment is an injected slice of
//! pairs (never `std::env` directly, so tests do not depend on the
//! host), response parsing is byte-slice in / struct out with the
//! same hostile-input rules as `crate::vt`, and negotiation is a
//! function of two values.

/// A single terminal feature. The list is the set this crate's
/// other modules already gate on (OSC 8 links, OSC 52, bracketed
/// paste, shell integration, recording…) plus the standard
/// modern-terminal set a profile importer or agent needs to name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Feature {
    /// 24-bit colour (`38;2;R;G;B`).
    TrueColor,
    /// 256-colour palette (`38;5;N`).
    Palette256,
    /// Italic SGR (3).
    Italic,
    /// Strikethrough SGR (9).
    Strikethrough,
    /// Undercurl / coloured underline (`4:3`, `58;…`).
    Undercurl,
    /// Dim SGR (2).
    Dim,
    /// OSC 8 explicit hyperlinks.
    Hyperlinks,
    /// OSC 52 clipboard access.
    ClipboardOsc52,
    /// Bracketed paste (DECSET 2004).
    BracketedPaste,
    /// Focus in/out reporting (DECSET 1004).
    FocusReporting,
    /// SGR mouse encoding (DECSET 1006).
    MouseSgr,
    /// Alternate screen (DECSET 1049).
    AlternateScreen,
    /// Synchronized output (DECSET 2026) — flicker-free redraws.
    SynchronizedOutput,
    /// Kitty keyboard protocol (progressive enhancement flags).
    KittyKeyboard,
    /// modifyOtherKeys (xterm) key reporting.
    ModifyOtherKeys,
    /// Kitty graphics protocol (APC `_G`).
    KittyGraphics,
    /// Sixel graphics (DCS).
    Sixel,
    /// iTerm2 inline images (OSC 1337 File=).
    InlineImages,
    /// OSC 133/633 shell-integration marks.
    ShellIntegration,
    /// Desktop notifications (OSC 9/99/777).
    Notifications,
    /// Cursor-shape control (DECSCUSR `CSI SP q`).
    CursorShape,
    /// Grapheme clustering (DECSET 2027) — ZWJ emoji as one cell
    /// pair; see `crate::width`.
    GraphemeClustering,
    /// In-band resize reports (DECSET 2048).
    InBandResize,
    /// Colour-scheme change reporting (DECSET 2031).
    ColorSchemeReporting,
}

impl Feature {
    /// Stable machine name, for agent/API surfaces and profile
    /// files. Never rename these; add new ones instead.
    pub fn name(self) -> &'static str {
        match self {
            Feature::TrueColor => "truecolor",
            Feature::Palette256 => "palette-256",
            Feature::Italic => "italic",
            Feature::Strikethrough => "strikethrough",
            Feature::Undercurl => "undercurl",
            Feature::Dim => "dim",
            Feature::Hyperlinks => "hyperlinks",
            Feature::ClipboardOsc52 => "clipboard-osc52",
            Feature::BracketedPaste => "bracketed-paste",
            Feature::FocusReporting => "focus-reporting",
            Feature::MouseSgr => "mouse-sgr",
            Feature::AlternateScreen => "alternate-screen",
            Feature::SynchronizedOutput => "synchronized-output",
            Feature::KittyKeyboard => "kitty-keyboard",
            Feature::ModifyOtherKeys => "modify-other-keys",
            Feature::KittyGraphics => "kitty-graphics",
            Feature::Sixel => "sixel",
            Feature::InlineImages => "inline-images",
            Feature::ShellIntegration => "shell-integration",
            Feature::Notifications => "notifications",
            Feature::CursorShape => "cursor-shape",
            Feature::GraphemeClustering => "grapheme-clustering",
            Feature::InBandResize => "in-band-resize",
            Feature::ColorSchemeReporting => "color-scheme-reporting",
        }
    }

    pub fn from_name(name: &str) -> Option<Feature> {
        ALL_FEATURES.iter().copied().find(|f| f.name() == name)
    }

    /// The DEC private mode that enables/reports this feature, when
    /// one exists. Used to turn a DECRQM report into a capability
    /// update and to generate the mode-set sequence for a feature.
    pub fn dec_mode(self) -> Option<u32> {
        Some(match self {
            Feature::BracketedPaste => 2004,
            Feature::FocusReporting => 1004,
            Feature::MouseSgr => 1006,
            Feature::AlternateScreen => 1049,
            Feature::SynchronizedOutput => 2026,
            Feature::GraphemeClustering => 2027,
            Feature::InBandResize => 2048,
            Feature::ColorSchemeReporting => 2031,
            _ => return None,
        })
    }

    pub fn from_dec_mode(mode: u32) -> Option<Feature> {
        ALL_FEATURES
            .iter()
            .copied()
            .find(|f| f.dec_mode() == Some(mode))
    }
}

/// Every feature, in declaration order. Kept as a constant so
/// exhaustive iteration (capability tables, agent health) does not
/// need a derive macro.
pub const ALL_FEATURES: &[Feature] = &[
    Feature::TrueColor,
    Feature::Palette256,
    Feature::Italic,
    Feature::Strikethrough,
    Feature::Undercurl,
    Feature::Dim,
    Feature::Hyperlinks,
    Feature::ClipboardOsc52,
    Feature::BracketedPaste,
    Feature::FocusReporting,
    Feature::MouseSgr,
    Feature::AlternateScreen,
    Feature::SynchronizedOutput,
    Feature::KittyKeyboard,
    Feature::ModifyOtherKeys,
    Feature::KittyGraphics,
    Feature::Sixel,
    Feature::InlineImages,
    Feature::ShellIntegration,
    Feature::Notifications,
    Feature::CursorShape,
    Feature::GraphemeClustering,
    Feature::InBandResize,
    Feature::ColorSchemeReporting,
];

/// How sure we are a feature is present. `Unknown` is distinct
/// from `No`: an unrecognised `TERM` should not disable truecolor
/// in a UI that could simply try it, while a DECRQM "not
/// recognised" answer should.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Support {
    /// Proven absent (query answered "not recognised", or the
    /// terminal is known not to implement it).
    No,
    /// No evidence either way.
    #[default]
    Unknown,
    /// Advertised by environment/name, not yet query-confirmed.
    Advertised,
    /// Confirmed by a query response from the terminal itself.
    Confirmed,
}

impl Support {
    /// May a caller use the feature? Advertised counts: most
    /// terminals never answer queries for most features, and
    /// refusing everything unconfirmed would disable the modern
    /// set everywhere. Callers that must not guess (clipboard)
    /// check for `Confirmed` themselves.
    pub fn usable(self) -> bool {
        matches!(self, Support::Advertised | Support::Confirmed)
    }

    /// Merge two observations, keeping the stronger evidence. A
    /// proven `No` from a query beats an environment advertisement
    /// (the multiplexer stripped it); a `Confirmed` beats both.
    pub fn merge(self, other: Support) -> Support {
        match (self, other) {
            (Support::Confirmed, _) | (_, Support::Confirmed) => Support::Confirmed,
            // A proven `No` beats advertisement *and* absence of
            // evidence: merging in `Unknown` (e.g. an
            // unrecognised DECRQM status) must not resurrect a
            // feature the terminal disowned (proof round 10).
            (Support::No, _) | (_, Support::No) => Support::No,
            (a, b) => a.max(b),
        }
    }
}

/// A capability set: one [`Support`] per [`Feature`], plus the
/// identity facts that explain it (terminal name/version, colour
/// depth) for display and diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    support: Vec<(Feature, Support)>,
    /// Terminal program name (`TERM_PROGRAM` / XTVERSION),
    /// when known. Bounded and control-free.
    pub terminal_name: Option<String>,
    /// The `TERM` value itself, kept separate from
    /// `terminal_name`: conflating them exported
    /// `TERM=WezTerm` to children (proof round 4).
    pub term: Option<String>,
    /// Version string from XTVERSION / `TERM_PROGRAM_VERSION`.
    pub terminal_version: Option<String>,
    /// Colour depth implied by the strongest colour feature:
    /// 24, 8 (256 palette), 4 (16 colours), 1 (mono), 0 unknown.
    pub color_depth_bits: u8,
}

impl Default for Capabilities {
    fn default() -> Self {
        Capabilities {
            support: ALL_FEATURES
                .iter()
                .map(|&f| (f, Support::Unknown))
                .collect(),
            terminal_name: None,
            term: None,
            terminal_version: None,
            color_depth_bits: 0,
        }
    }
}

impl Capabilities {
    pub fn get(&self, feature: Feature) -> Support {
        self.support
            .iter()
            .find(|(f, _)| *f == feature)
            .map(|(_, s)| *s)
            .unwrap_or(Support::Unknown)
    }

    pub fn usable(&self, feature: Feature) -> bool {
        self.get(feature).usable()
    }

    /// Record an observation, merged with existing evidence.
    pub fn observe(&mut self, feature: Feature, support: Support) {
        for entry in &mut self.support {
            if entry.0 == feature {
                entry.1 = entry.1.merge(support);
                break;
            }
        }
        self.refresh_color_depth();
    }

    /// Force a value, replacing evidence (host policy override:
    /// "never use OSC 52 here" regardless of advertisement).
    pub fn set(&mut self, feature: Feature, support: Support) {
        for entry in &mut self.support {
            if entry.0 == feature {
                entry.1 = support;
                break;
            }
        }
        self.refresh_color_depth();
    }

    fn refresh_color_depth(&mut self) {
        self.color_depth_bits = if self.usable(Feature::TrueColor) {
            24
        } else if self.usable(Feature::Palette256) {
            8
        } else if self.color_depth_bits == 24 || self.color_depth_bits == 8 {
            0
        } else {
            self.color_depth_bits
        };
    }

    /// Features at or above `min`, in declaration order — the
    /// capability table an agent health report wants.
    pub fn features_at_least(&self, min: Support) -> Vec<Feature> {
        ALL_FEATURES
            .iter()
            .copied()
            .filter(|&f| self.get(f) >= min)
            .collect()
    }

    /// Environment pairs to advertise to a child process so shells
    /// and TUIs see the truth: `TERM` (kept if already sane, else
    /// derived from colour depth), `COLORTERM=truecolor` only when
    /// truecolor is usable, `TERM_PROGRAM` when a name is known.
    /// Values are bounded and control-free by construction.
    pub fn child_env(&self) -> Vec<(String, String)> {
        let mut env = Vec::new();
        let term = match &self.term {
            Some(name) if is_sane_term(name) => name.clone(),
            _ if self.usable(Feature::Palette256) || self.usable(Feature::TrueColor) => {
                "xterm-256color".to_string()
            }
            _ => "xterm".to_string(),
        };
        env.push(("TERM".to_string(), term));
        if self.usable(Feature::TrueColor) {
            env.push(("COLORTERM".to_string(), "truecolor".to_string()));
        }
        if let Some(name) = &self.terminal_name {
            if is_sane_term(name) {
                env.push(("TERM_PROGRAM".to_string(), name.clone()));
            }
        }
        env
    }
}

/// A `TERM`-shaped value: short, printable ASCII, no spaces or
/// shell metacharacters. Anything else is hostile or broken and
/// must not be propagated to children or logs.
pub fn is_sane_term(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Sanitise a terminal-reported name/version for display: strip
/// controls and escape bytes, cap length, trim. XTVERSION replies
/// are program-controlled text; they reach window titles and logs.
pub fn sanitize_terminal_text(value: &str) -> String {
    // Examined input is bounded too (proof22): filtering
    // before taking scanned an unbounded hidden prefix to
    // find 128 visible chars.
    let mut out: String = value
        .chars()
        .take(512)
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(128)
        .collect();
    out = out.trim().to_string();
    out
}

/// Infer capabilities from an environment (injected pairs, e.g.
/// from a profile import or the host process). Recognises the
/// common `TERM` families and the `COLORTERM` / `TERM_PROGRAM`
/// conventions. Unknown terminals yield `Unknown`, not `No` —
/// absence of evidence is not evidence of absence.
pub fn from_env(env: &[(String, String)]) -> Capabilities {
    // Duplicate keys with different values are ambiguous
    // evidence (TERM=xterm-kitty + TERM=dumb): the key is
    // treated as absent rather than first-wins.
    let get = |key: &str| {
        let mut values = env
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str());
        let first = values.next()?;
        if values.any(|v| v != first) {
            None
        } else {
            Some(first)
        }
    };
    let mut caps = Capabilities::default();
    let term = get("TERM").unwrap_or("");
    if is_sane_term(term) {
        caps.term = Some(term.to_string());
    }
    if let Some(program) = get("TERM_PROGRAM") {
        let clean = sanitize_terminal_text(program);
        if !clean.is_empty() {
            caps.terminal_name = Some(clean);
        }
    }
    if let Some(version) = get("TERM_PROGRAM_VERSION") {
        let clean = sanitize_terminal_text(version);
        if !clean.is_empty() {
            caps.terminal_version = Some(clean);
        }
    }

    // Family inference only from a sane TERM: an insane value
    // (controls/metachars) with a kitty-shaped component must
    // not advertise kitty graphics/OSC 52.
    let term_lower = if is_sane_term(term) {
        term.to_ascii_lowercase()
    } else {
        String::new()
    };
    // Family detection is component-wise, never substring:
    // `notkitty` / `xterm-kittyevil` must not advertise kitty
    // graphics or OSC 52 clipboard (proof round 10).
    let family = |needle: &str| {
        term_lower
            .split('-')
            .any(|component| component == needle || (needle == "iterm" && component == "iterm2"))
    };

    if family("256color")
        || family("kitty")
        || family("wezterm")
        || family("alacritty")
        || family("ghostty")
        || family("foot")
        || family("contour")
        || family("rio")
    {
        caps.observe(Feature::Palette256, Support::Advertised);
    }
    match get("COLORTERM") {
        Some("truecolor") | Some("24bit") => {
            caps.observe(Feature::TrueColor, Support::Advertised);
            caps.observe(Feature::Palette256, Support::Advertised);
        }
        _ => {}
    }
    // Families with a well-known modern feature set. Only
    // *advertised*: a tmux/screen hop may have stripped any of it,
    // which query responses (below) can then correct.
    let modern = family("kitty")
        || family("wezterm")
        || family("alacritty")
        || family("ghostty")
        || family("foot")
        || family("contour")
        || family("iterm")
        || family("vscode")
        || get("TERM_PROGRAM").is_some_and(|p| {
            matches!(
                p,
                "iTerm.app" | "WezTerm" | "vscode" | "ghostty" | "Apple_Terminal"
            )
        });
    if modern {
        for feature in [
            Feature::Italic,
            Feature::Strikethrough,
            Feature::Dim,
            Feature::Hyperlinks,
            Feature::BracketedPaste,
            Feature::FocusReporting,
            Feature::MouseSgr,
            Feature::AlternateScreen,
            Feature::CursorShape,
            Feature::ShellIntegration,
        ] {
            caps.observe(feature, Support::Advertised);
        }
    }
    if family("kitty") || family("ghostty") || family("wezterm") || family("contour") {
        for feature in [
            Feature::Undercurl,
            Feature::SynchronizedOutput,
            Feature::KittyKeyboard,
            Feature::Notifications,
        ] {
            caps.observe(feature, Support::Advertised);
        }
    }
    if family("kitty") || family("ghostty") || family("wezterm") {
        caps.observe(Feature::KittyGraphics, Support::Advertised);
        caps.observe(Feature::ClipboardOsc52, Support::Advertised);
    }
    if family("foot") || family("wezterm") || family("contour") || family("mlterm") {
        caps.observe(Feature::Sixel, Support::Advertised);
    }
    if family("iterm") || get("TERM_PROGRAM") == Some("iTerm.app") {
        caps.observe(Feature::InlineImages, Support::Advertised);
        caps.observe(Feature::ClipboardOsc52, Support::Advertised);
        caps.observe(Feature::Notifications, Support::Advertised);
    }
    if family("xterm") {
        for feature in [
            Feature::Italic,
            Feature::BracketedPaste,
            Feature::FocusReporting,
            Feature::MouseSgr,
            Feature::AlternateScreen,
            Feature::CursorShape,
            Feature::ModifyOtherKeys,
        ] {
            caps.observe(feature, Support::Advertised);
        }
        if family("256color") {
            caps.observe(Feature::Strikethrough, Support::Advertised);
            caps.observe(Feature::Dim, Support::Advertised);
        }
    }
    if family("dumb") {
        // A dumb terminal is a positive statement: no colour, no
        // modes. Record No so negotiation picks fallbacks instead
        // of trying and garbling. A merely missing TERM is
        // not that statement: it must not erase COLORTERM /
        // TERM_PROGRAM evidence into proven-No (proof 20).
        for &feature in ALL_FEATURES {
            caps.set(feature, Support::No);
        }
        caps.color_depth_bits = 1;
    }
    if family("linux") && !family("256color") {
        // The Linux console: 16 colours, no OSC 8/52, no mouse SGR.
        caps.color_depth_bits = 4;
        caps.set(Feature::Hyperlinks, Support::No);
        caps.set(Feature::ClipboardOsc52, Support::No);
        caps.set(Feature::TrueColor, Support::No);
    }
    caps
}

/// Primary device attributes response: `CSI ? Pp ; … c`. The first
/// parameter is the conformance level (62 = VT220 … 65 = VT525);
/// the rest are feature codes (4 = sixel, 22 = ANSI colour, …).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAttributes {
    pub conformance: Option<u32>,
    pub features: Vec<u32>,
}

/// Parse a DA1 response from raw bytes (with or without the
/// leading `ESC [`; a bare parameter list also parses, for tests
/// and log replay). Returns `None` when the shape is not a DA
/// response at all. Bounded: at most 64 feature codes.
pub fn parse_da1(input: &[u8]) -> Option<DeviceAttributes> {
    let params = csi_response_params(input, b'c', b'?')?;
    if params.len() > 65 {
        // Over-cap feature lists refuse whole; truncating to
        // 64 silently dropped the tail of the response.
        return None;
    }
    let mut iter = params.into_iter();
    let conformance = iter.next()?;
    let features: Vec<u32> = iter.collect();
    let mut seen: Vec<u32> = Vec::new();
    for feature in &features {
        if seen.contains(feature) {
            return None;
        }
        seen.push(*feature);
    }
    Some(DeviceAttributes {
        conformance: Some(conformance),
        features,
    })
}

/// Secondary DA response: `CSI > Pp ; Pv ; Pc c` — terminal type,
/// firmware version, ROM/cartridge. xterm reports type 0/1/…,
/// kitty/wezterm report their own ids; we surface the numbers
/// without pretending a registry exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondaryDa {
    pub terminal_type: Option<u32>,
    pub version: Option<u32>,
    pub extra: Option<u32>,
}

pub fn parse_da2(input: &[u8]) -> Option<SecondaryDa> {
    let params = csi_response_params(input, b'c', b'>')?;
    if params.len() > 3 {
        // DA2 is exactly type;version;extra — extra fields are
        // a different (or hostile) response, not padding.
        return None;
    }
    Some(SecondaryDa {
        terminal_type: params.first().copied(),
        version: params.get(1).copied(),
        extra: params.get(2).copied(),
    })
}

/// Fold a DA1 response into capabilities: sixel (4), ANSI colour
/// (22 → 256 palette in practice on modern terminals; recorded as
/// advertised, not confirmed, because VT525 colour ≠ 256 palette),
/// and conformance ≥ 62 implies alternate screen / cursor shape
/// era behaviour. Deliberately conservative.
pub fn apply_da1(caps: &mut Capabilities, da: &DeviceAttributes) {
    // Conformance outside the modelled domain (61..=65,
    // as vt_geometry::Conformance accepts) is not a
    // response any terminal in the domain sent; it
    // confirms nothing, features included (proof25).
    if da
        .conformance
        .is_some_and(|level| !(61..=65).contains(&level))
    {
        return;
    }
    if da.features.contains(&4) {
        caps.observe(Feature::Sixel, Support::Confirmed);
    }
    if da.features.contains(&22) {
        caps.observe(Feature::Palette256, Support::Advertised);
    }
    if da.conformance.is_some_and(|level| level >= 62) {
        caps.observe(Feature::AlternateScreen, Support::Advertised);
        caps.observe(Feature::CursorShape, Support::Advertised);
    }
}

/// DECRQM response status (`CSI ? mode ; status $ y`):
/// 0 = not recognised, 1 = set, 2 = reset, 3 = permanently set,
/// 4 = permanently reset. 1–4 all prove the mode exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeStatus {
    NotRecognised,
    Set,
    Reset,
    PermanentlySet,
    PermanentlyReset,
    Other(u32),
}

impl ModeStatus {
    pub fn support(self) -> Support {
        match self {
            // Permanently reset can never be set: it is a
            // proven No, not a confirmation (proof 14).
            ModeStatus::NotRecognised | ModeStatus::PermanentlyReset => Support::No,
            ModeStatus::Other(_) => Support::Unknown,
            _ => Support::Confirmed,
        }
    }
}

/// Parse a DECRQM response, returning `(mode, status)`.
/// DEC private form only (`CSI ? … $ y`): the returned bare
/// number is folded through the DEC feature map by
/// [`apply_decrqm`], so accepting the ANSI form (whose mode
/// numbers live in a different space) would confirm DEC
/// features nobody reported (proof24). Prefix-less text is
/// not a reply either.
pub fn parse_decrqm(input: &[u8]) -> Option<(u32, ModeStatus)> {
    let text = std::str::from_utf8(input).ok()?;
    let body = text
        .strip_prefix("\x1b[")
        .or_else(|| text.strip_prefix("\u{9b}"))?;
    let body = body.strip_suffix("$y")?;
    let body = body.strip_prefix('?')?;
    let mut parts = body.split(';');
    // Canonical decimal only, mode in the registry domain:
    // `+2026`, `02026` and mode 100000 are not DECRQM replies
    // any terminal sends (proof round 10).
    let canonical = |raw: &str| -> Option<u32> {
        if raw.is_empty()
            || raw.len() > 5
            || !raw.bytes().all(|b| b.is_ascii_digit())
            || (raw.len() > 1 && raw.starts_with('0'))
        {
            return None;
        }
        raw.parse().ok()
    };
    let mode: u32 = canonical(parts.next()?)?;
    if mode == 0 || mode > crate::mode_report::MAX_MODE_NUMBER {
        return None;
    }
    let status: u32 = canonical(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((
        mode,
        match status {
            0 => ModeStatus::NotRecognised,
            1 => ModeStatus::Set,
            2 => ModeStatus::Reset,
            3 => ModeStatus::PermanentlySet,
            4 => ModeStatus::PermanentlyReset,
            other => ModeStatus::Other(other),
        },
    ))
}

/// Fold a DECRQM response into capabilities via the mode→feature
/// map. Unknown modes are ignored (not an error).
pub fn apply_decrqm(caps: &mut Capabilities, mode: u32, status: ModeStatus) {
    if let Some(feature) = Feature::from_dec_mode(mode) {
        // A query answer of not-recognised / permanently
        // reset is authoritative: merging let a stale
        // Confirmed beat it (proof 14).
        if status.support() == Support::No {
            caps.set(feature, Support::No);
        } else {
            caps.observe(feature, status.support());
        }
    }
}

/// Parse an XTVERSION response: `DCS > | name(version) ST`, also
/// seen as `DCS > | name version ST`. Returns sanitised
/// `(name, version)`; either may be empty-string-free `None`.
pub fn parse_xtversion(input: &[u8]) -> Option<(String, Option<String>)> {
    let text = String::from_utf8_lossy(input);
    // The DCS introducer and ST terminator are part of the
    // response: bare text is not an XTVERSION reply, however
    // name-shaped it looks (proof round 10).
    let body = text
        .strip_prefix("\x1bP>|")
        .or_else(|| text.strip_prefix("\x1bP> |"))?;
    let body = body
        .strip_suffix("\x1b\\")
        .or_else(|| body.strip_suffix('\u{9c}'))?;
    let body = sanitize_terminal_text(body);
    if body.is_empty() {
        return None;
    }
    if let Some(open) = body.rfind('(') {
        if body.ends_with(')') && open > 0 {
            let name = sanitize_terminal_text(&body[..open]);
            let version = sanitize_terminal_text(&body[open + 1..body.len() - 1]);
            if !name.is_empty() {
                return Some((name, (!version.is_empty()).then_some(version)));
            }
        }
    }
    // "name version" — split at the last space when the tail
    // looks like a version (starts with a digit).
    if let Some(space) = body.rfind(' ') {
        let (name, version) = body.split_at(space);
        let version = version.trim();
        if version.chars().next().is_some_and(|c| c.is_ascii_digit()) && !name.trim().is_empty() {
            return Some((
                sanitize_terminal_text(name),
                Some(sanitize_terminal_text(version)),
            ));
        }
    }
    Some((body, None))
}

/// Extract CSI parameters from a response of the given final
/// byte and private marker. The input must be exactly one
/// response — full `ESC [ … c`, C1 `0x9B … c`, or the bare
/// marker+parameters log form — with canonical decimal fields
/// in range. Embedded/trailing junk, empty or colon fields,
/// leading zeros and saturating values refuse: scanning for
/// a DA-shaped sequence inside arbitrary text let surrounding
/// output forge a capability response.
fn csi_response_params(input: &[u8], final_byte: u8, marker: u8) -> Option<Vec<u32>> {
    let params: &[u8] = if let Some(rest) = input.strip_prefix(&[0x1b, b'[']) {
        let rest = rest.strip_suffix(&[final_byte])?;
        rest.strip_prefix(&[marker])?
    } else if let Some(rest) = input.strip_prefix(&[0x9b]) {
        let rest = rest.strip_suffix(&[final_byte])?;
        rest.strip_prefix(&[marker])?
    } else {
        // Bare parameter list, e.g. "?62;4;22" from a log.
        input.strip_prefix(&[marker])?
    };
    if params.is_empty() || params.len() > 512 {
        return None;
    }
    let mut out = Vec::new();
    for field in params.split(|b| *b == b';') {
        if field.is_empty()
            || field.len() > 5
            || !field.iter().all(|b| b.is_ascii_digit())
            || (field.len() > 1 && field[0] == b'0')
        {
            return None;
        }
        let value: u32 = std::str::from_utf8(field).ok()?.parse().ok()?;
        if value > crate::vt::MAX_PARAM_VALUE {
            return None;
        }
        out.push(value);
        if out.len() > 65 {
            return None;
        }
    }
    Some(out)
}

/// What a caller wants, and what to do without it. Negotiation is
/// deliberately explicit: every requirement names its fallback, so
/// a degraded session is a decision on record, not a surprise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirement {
    pub feature: Feature,
    /// Human-readable fallback ("plain underline", "16-colour
    /// approximation", "copy via selection"). Empty means the
    /// feature is hard-required and its absence is a failure.
    pub fallback: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Negotiation {
    /// Every requirement is usable.
    Full,
    /// Usable with named degradations: `(feature, fallback)`.
    Degraded(Vec<(Feature, &'static str)>),
    /// A hard requirement is missing; lists the missing features.
    Unsupported(Vec<Feature>),
}

pub fn negotiate(caps: &Capabilities, requirements: &[Requirement]) -> Negotiation {
    let mut degraded = Vec::new();
    let mut unsupported = Vec::new();
    for requirement in requirements {
        if caps.usable(requirement.feature) {
            continue;
        }
        // A whitespace-only fallback is no fallback, and a
        // feature listed twice is still one missing feature.
        if requirement.fallback.trim().is_empty() {
            degraded.retain(|(f, _)| *f != requirement.feature);
            if !unsupported.contains(&requirement.feature) {
                unsupported.push(requirement.feature);
            }
        } else if !unsupported.contains(&requirement.feature)
            && !degraded.iter().any(|(f, _)| *f == requirement.feature)
        {
            degraded.push((requirement.feature, requirement.fallback));
        }
    }
    if !unsupported.is_empty() {
        Negotiation::Unsupported(unsupported)
    } else if !degraded.is_empty() {
        Negotiation::Degraded(degraded)
    } else {
        Negotiation::Full
    }
}

/// The DECSET/DECRST sequence that toggles a feature's mode, for
/// features that have one. `None` for features with no mode
/// (colour, hyperlinks…) — callers must not invent a sequence.
pub fn mode_sequence(feature: Feature, enable: bool) -> Option<String> {
    feature
        .dec_mode()
        .map(|mode| format!("\x1b[?{}{}", mode, if enable { 'h' } else { 'l' }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn env_families() {
        let caps = from_env(&env(&[
            ("TERM", "xterm-256color"),
            ("COLORTERM", "truecolor"),
        ]));
        assert!(caps.usable(Feature::TrueColor));
        assert!(caps.usable(Feature::Palette256));
        assert!(caps.usable(Feature::BracketedPaste));
        assert_eq!(caps.color_depth_bits, 24);
        assert_eq!(caps.get(Feature::KittyGraphics), Support::Unknown);

        let caps = from_env(&env(&[("TERM", "xterm-kitty")]));
        assert!(caps.usable(Feature::KittyKeyboard));
        assert!(caps.usable(Feature::KittyGraphics));
        assert!(caps.usable(Feature::Undercurl));
        assert!(caps.usable(Feature::Hyperlinks));

        let caps = from_env(&env(&[("TERM", "dumb")]));
        assert_eq!(caps.get(Feature::TrueColor), Support::No);
        assert!(!caps.usable(Feature::BracketedPaste));

        let caps = from_env(&env(&[("TERM", "linux")]));
        assert_eq!(caps.color_depth_bits, 4);
        assert_eq!(caps.get(Feature::Hyperlinks), Support::No);

        let caps = from_env(&env(&[("TERM", "totally-unknown-thing")]));
        assert_eq!(caps.get(Feature::TrueColor), Support::Unknown);
    }

    #[test]
    fn hostile_env_is_sanitised() {
        let caps = from_env(&env(&[
            ("TERM", "xterm; rm -rf /"),
            ("TERM_PROGRAM", "evil\x1b]52;c;AAAA\x07name"),
            ("TERM_PROGRAM_VERSION", "1.0\x07\x1b[31m"),
        ]));
        // Unsane TERM is not propagated; program name is cleaned.
        let child = caps.child_env();
        assert!(child
            .iter()
            .all(|(_, v)| !v.contains('\x1b') && !v.contains(';')));
        assert!(caps
            .terminal_name
            .as_deref()
            .is_some_and(|n| !n.contains('\x1b')));
        assert!(!is_sane_term(""));
        assert!(!is_sane_term("a b"));
        assert!(is_sane_term("xterm-256color"));
    }

    #[test]
    fn support_merge_rules() {
        assert_eq!(Support::Advertised.merge(Support::No), Support::No);
        assert_eq!(Support::No.merge(Support::Advertised), Support::No);
        assert_eq!(Support::No.merge(Support::Confirmed), Support::Confirmed);
        assert_eq!(
            Support::Unknown.merge(Support::Advertised),
            Support::Advertised
        );
        assert!(Support::Advertised.usable());
        assert!(!Support::Unknown.usable());
    }

    #[test]
    fn da_and_decrqm_parsing() {
        let da = parse_da1(b"\x1b[?62;4;22c").unwrap();
        assert_eq!(da.conformance, Some(62));
        assert_eq!(da.features, vec![4, 22]);
        let mut caps = Capabilities::default();
        apply_da1(&mut caps, &da);
        assert_eq!(caps.get(Feature::Sixel), Support::Confirmed);
        assert!(caps.usable(Feature::Palette256));

        let da2 = parse_da2(b"\x1b[>1;277;0c").unwrap();
        assert_eq!(da2.terminal_type, Some(1));
        assert_eq!(da2.version, Some(277));

        assert!(parse_da1(b"not a response").is_none());
        assert!(parse_da1(b"\x1b[31m").is_none());

        let (mode, status) = parse_decrqm(b"\x1b[?2026;2$y").unwrap();
        assert_eq!(mode, 2026);
        assert_eq!(status, ModeStatus::Reset);
        let mut caps = from_env(&env(&[("TERM", "xterm-kitty")]));
        assert!(caps.usable(Feature::SynchronizedOutput));
        // Query says "not recognised": advertisement is overridden.
        apply_decrqm(&mut caps, 2026, ModeStatus::NotRecognised);
        assert_eq!(caps.get(Feature::SynchronizedOutput), Support::No);
        apply_decrqm(&mut caps, 2004, ModeStatus::Set);
        assert_eq!(caps.get(Feature::BracketedPaste), Support::Confirmed);
        assert!(parse_decrqm(b"\x1b[?2026$y").is_none());
        assert!(parse_decrqm(b"\xff\xfe").is_none());
    }

    #[test]
    fn xtversion_parsing() {
        assert_eq!(
            parse_xtversion(b"\x1bP>|kitty(0.32.2)\x1b\\"),
            Some(("kitty".to_string(), Some("0.32.2".to_string())))
        );
        assert_eq!(
            parse_xtversion(b"\x1bP>|WezTerm 20240203-110809\x1b\\"),
            Some(("WezTerm".to_string(), Some("20240203-110809".to_string())))
        );
        assert_eq!(
            parse_xtversion(b"\x1bP>|xterm\x1b\\"),
            Some(("xterm".to_string(), None))
        );
        assert!(parse_xtversion(b"\x1bP>|\x1b\\").is_none());
    }

    #[test]
    fn negotiation_and_fallbacks() {
        let caps = from_env(&env(&[("TERM", "xterm-256color")]));
        let requirements = [
            Requirement {
                feature: Feature::Palette256,
                fallback: "",
            },
            Requirement {
                feature: Feature::Undercurl,
                fallback: "plain underline",
            },
            Requirement {
                feature: Feature::KittyGraphics,
                fallback: "",
            },
        ];
        assert_eq!(
            negotiate(&caps, &requirements),
            Negotiation::Unsupported(vec![Feature::KittyGraphics])
        );
        assert_eq!(
            negotiate(&caps, &requirements[..2]),
            Negotiation::Degraded(vec![(Feature::Undercurl, "plain underline")])
        );
        assert_eq!(negotiate(&caps, &requirements[..1]), Negotiation::Full);
    }

    #[test]
    fn child_env_and_mode_sequences() {
        let caps = from_env(&env(&[
            ("TERM", "xterm-256color"),
            ("COLORTERM", "truecolor"),
        ]));
        let child = caps.child_env();
        assert!(child.contains(&("TERM".to_string(), "xterm-256color".to_string())));
        assert!(child.contains(&("COLORTERM".to_string(), "truecolor".to_string())));

        let caps = Capabilities::default();
        let child = caps.child_env();
        assert_eq!(child, vec![("TERM".to_string(), "xterm".to_string())]);

        assert_eq!(
            mode_sequence(Feature::BracketedPaste, true).as_deref(),
            Some("\x1b[?2004h")
        );
        assert_eq!(
            mode_sequence(Feature::SynchronizedOutput, false).as_deref(),
            Some("\x1b[?2026l")
        );
        assert_eq!(mode_sequence(Feature::TrueColor, true), None);
        assert_eq!(
            Feature::from_dec_mode(2026),
            Some(Feature::SynchronizedOutput)
        );
        assert_eq!(Feature::from_name("undercurl"), Some(Feature::Undercurl));
        assert_eq!(Feature::from_name("nope"), None);
        for &feature in ALL_FEATURES {
            assert_eq!(Feature::from_name(feature.name()), Some(feature));
        }
    }
}
