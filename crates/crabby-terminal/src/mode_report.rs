//! DECRQM / DECRPM mode reporting and mode-state planning
//! (Leap-8).
//!
//! `capabilities.rs` (Leap-5) parses a DECRQM *response* a
//! program received from some other terminal, and `vt.rs`
//! classifies `CSI ? Pm h/l` sequences, but nothing in the
//! crate could answer the question from the terminal's side:
//! a program sends `CSI ? 2026 $ p` (DECRQM) and expects
//! `CSI ? 2026 ; Ps $ y` (DECRPM) where `Ps` is 0 = not
//! recognised, 1 = set, 2 = reset, 3 = permanently set,
//! 4 = permanently reset. Answering wrong is worse than not
//! answering: a program told "set" for synchronized output it
//! does not have will batch frames that never flush, and a
//! program told "not recognised" for bracketed paste falls
//! back to unsafe raw paste.
//!
//! This module is the pure data layer for that contract:
//!
//! - A registry of the DEC private and ANSI modes this crate
//!   actually implements or deliberately refuses, each with a
//!   name, a power-on default, and a permanence class. Modes
//!   that are recognised but locked (e.g. 2027 grapheme
//!   clustering is permanently reset until the grid supports
//!   it) report 3/4, never a mutable 1/2 a program could
//!   flip with DECSET and then trust.
//! - [`ModeState`]: current + saved (DECSET `CSI ? Pm s` /
//!   DECRESET-restore `CSI ? Pm r`) state, set/reset with
//!   per-mode outcomes, soft reset (DECSTR) and hard reset
//!   (RIS) semantics, and a diff against power-on defaults
//!   for diagnostics.
//! - Strict, bounded parsers for the wire forms a program
//!   sends: DECRQM query, DECSET/DECRST, SM/RM, save/restore.
//!   Oversized parameters, empty parameter lists where the
//!   grammar needs one, and unknown final bytes are refused
//!   (`None`), never clamped into a different request.
//! - Reply encoding, including the ANSI (non-private) form
//!   `CSI Pm ; Ps $ y`.
//!
//! Nothing here touches the grid or the PTY; the session
//! layer owns applying a mode, this module owns knowing what
//! the truthful answer is. Honest limits: the registry is
//! the set this crate names elsewhere (plus the classic DEC
//! set); a mode absent from it reports 0, which is the
//! correct DECRPM answer for "we do not implement that".

use std::collections::BTreeMap;

/// Most mode numbers accepted in one sequence. Real programs
/// batch a handful; a thousand-parameter DECSET is hostile.
pub const MAX_MODES_PER_SEQUENCE: usize = 32;
/// Largest mode number accepted on the wire. DEC private
/// modes in the wild stay under 10000; anything larger is
/// corrupt and refused rather than truncated.
pub const MAX_MODE_NUMBER: u32 = 99_999;
/// Longest byte string [`parse_query`] / [`parse_change`]
/// will examine.
pub const MAX_SEQUENCE_BYTES: usize = 512;

/// One mode: DEC private (`CSI ? Pm …`) or ANSI (`CSI Pm …`).
/// The same number means different things in each space
/// (private 12 = cursor blinking, ANSI 12 = send/receive),
/// so the space is part of the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModeId {
    pub private: bool,
    pub number: u32,
}

impl ModeId {
    pub const fn dec(number: u32) -> Self {
        Self {
            private: true,
            number,
        }
    }
    pub const fn ansi(number: u32) -> Self {
        Self {
            private: false,
            number,
        }
    }
    /// Short label for diagnostics: `?2026` or `4`.
    pub fn label(self) -> String {
        if self.private {
            format!("?{}", self.number)
        } else {
            format!("{}", self.number)
        }
    }
}

/// Whether a recognised mode can change at runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permanence {
    /// DECSET/DECRST flip it; DECRPM reports 1 or 2.
    Mutable,
    /// Always on; DECRPM reports 3 and DECSET/DECRST are
    /// accepted-but-ignored (programs must not error).
    PermanentlySet,
    /// Always off; DECRPM reports 4. Used for modes we
    /// recognise by name but do not implement yet, so a
    /// program gets a definitive "no" instead of guessing.
    PermanentlyReset,
}

/// Registry entry for one recognised mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeInfo {
    pub id: ModeId,
    pub name: &'static str,
    /// Power-on / hard-reset state (for mutable modes).
    pub default_set: bool,
    pub permanence: Permanence,
}

const fn dec(
    number: u32,
    name: &'static str,
    default_set: bool,
    permanence: Permanence,
) -> ModeInfo {
    ModeInfo {
        id: ModeId::dec(number),
        name,
        default_set,
        permanence,
    }
}
const fn ansi(
    number: u32,
    name: &'static str,
    default_set: bool,
    permanence: Permanence,
) -> ModeInfo {
    ModeInfo {
        id: ModeId::ansi(number),
        name,
        default_set,
        permanence,
    }
}

use Permanence::{Mutable, PermanentlyReset, PermanentlySet};

/// Every mode this terminal recognises. Keep sorted by
/// (private, number) so [`mode_info`] can binary-search and
/// reviewers can diff additions at a glance.
pub const REGISTRY: &[ModeInfo] = &[
    // ANSI modes (SM/RM, CSI Pm h/l).
    ansi(2, "keyboard lock", false, PermanentlyReset),
    ansi(4, "insert mode", false, Mutable),
    ansi(12, "send/receive (local echo)", false, PermanentlyReset),
    ansi(20, "linefeed/newline mode", false, Mutable),
    // DEC private modes (DECSET/DECRST, CSI ? Pm h/l).
    dec(1, "application cursor keys", false, Mutable),
    dec(3, "132-column mode", false, PermanentlyReset),
    dec(5, "reverse video", false, Mutable),
    dec(6, "origin mode", false, Mutable),
    dec(7, "autowrap", true, Mutable),
    dec(12, "cursor blinking", true, Mutable),
    dec(25, "cursor visible", true, Mutable),
    dec(40, "allow 80/132 column switching", false, PermanentlyReset),
    dec(45, "reverse wraparound", false, Mutable),
    dec(47, "alternate screen", false, Mutable),
    dec(66, "application keypad", false, Mutable),
    dec(67, "backspace sends delete", false, Mutable),
    // Mutable: VtGeometry honours DECSET 69 at VT420+
    // conformance; reporting permanently reset while
    // another layer enables it is a false DECRPM answer
    // (proof25).
    dec(69, "left/right margin mode", false, Mutable),
    dec(80, "sixel scrolling", true, Mutable),
    dec(95, "no clear on column change", false, PermanentlyReset),
    dec(1000, "mouse reporting (normal)", false, Mutable),
    dec(1002, "mouse reporting (button-event)", false, Mutable),
    dec(1003, "mouse reporting (any-event)", false, Mutable),
    dec(1004, "focus reporting", false, Mutable),
    dec(1005, "UTF-8 mouse encoding", false, PermanentlyReset),
    dec(1006, "SGR mouse encoding", false, Mutable),
    dec(1015, "URXVT mouse encoding", false, PermanentlyReset),
    dec(1016, "SGR-pixel mouse encoding", false, Mutable),
    dec(
        1046,
        "allow alternate screen switching",
        true,
        PermanentlySet,
    ),
    dec(1047, "alternate screen (clear on exit)", false, Mutable),
    dec(1048, "save/restore cursor", false, Mutable),
    dec(1049, "alternate screen with cursor save", false, Mutable),
    dec(2004, "bracketed paste", false, Mutable),
    dec(2026, "synchronized output", false, Mutable),
    dec(2027, "grapheme clustering", false, PermanentlyReset),
    dec(2028, "text reflow on resize", true, Mutable),
    dec(2031, "colour-scheme reporting", false, Mutable),
    dec(2048, "in-band resize reports", false, Mutable),
    dec(
        5522,
        "kitty clipboard notifications",
        false,
        PermanentlyReset,
    ),
];

/// Look up a mode in the registry; `None` = not recognised
/// (DECRPM status 0).
pub fn mode_info(id: ModeId) -> Option<&'static ModeInfo> {
    REGISTRY.iter().find(|info| info.id == id)
}

/// DECRPM status code for a mode in a given state:
/// 0 not recognised, 1 set, 2 reset, 3 permanently set,
/// 4 permanently reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportStatus {
    NotRecognised,
    Set,
    Reset,
    PermanentlySet,
    PermanentlyReset,
}

impl ReportStatus {
    pub fn code(self) -> u32 {
        match self {
            Self::NotRecognised => 0,
            Self::Set => 1,
            Self::Reset => 2,
            Self::PermanentlySet => 3,
            Self::PermanentlyReset => 4,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::NotRecognised => "not recognised",
            Self::Set => "set",
            Self::Reset => "reset",
            Self::PermanentlySet => "permanently set",
            Self::PermanentlyReset => "permanently reset",
        }
    }
    /// True when the feature is actually in effect.
    pub fn is_effective_set(self) -> bool {
        matches!(self, Self::Set | Self::PermanentlySet)
    }
}

/// What happened when a program asked to change a mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeOutcome {
    /// Mutable mode flipped (or was already in that state;
    /// `changed` says whether anything moved).
    Applied { changed: bool },
    /// Recognised but locked; request ignored by design.
    IgnoredPermanent,
    /// Not in the registry; request ignored.
    Unknown,
}

/// Current + saved mode state for one pane.
#[derive(Clone, Debug, Default)]
pub struct ModeState {
    current: BTreeMap<ModeId, bool>,
    saved: BTreeMap<ModeId, bool>,
}

impl ModeState {
    /// Power-on state: every mutable mode at its default.
    pub fn new() -> Self {
        let mut state = Self::default();
        state.hard_reset();
        state
    }

    /// RIS: every mutable mode back to its default, saved
    /// state cleared. Permanent modes are unaffected (they
    /// were never anything else).
    pub fn hard_reset(&mut self) {
        self.current.clear();
        self.saved.clear();
        for info in REGISTRY {
            if info.permanence == Mutable {
                self.current.insert(info.id, info.default_set);
            }
        }
    }

    /// DECSTR soft reset: insert mode and origin mode off,
    /// cursor visible, autowrap on — the VT510 soft-reset
    /// set — while program-negotiated modes (mouse, bracketed
    /// paste, synchronized output…) survive, which is the
    /// whole point of soft vs hard reset.
    pub fn soft_reset(&mut self) {
        for (id, value) in [
            (ModeId::ansi(4), false),
            (ModeId::ansi(20), false),
            (ModeId::dec(6), false),
            (ModeId::dec(7), true),
            (ModeId::dec(25), true),
            (ModeId::dec(1), false),
            (ModeId::dec(66), false),
        ] {
            self.set(id, value);
        }
    }

    /// Effective on/off for a mode. Unknown modes are off;
    /// permanent modes report their locked value.
    pub fn is_set(&self, id: ModeId) -> bool {
        match mode_info(id) {
            None => false,
            Some(info) => match info.permanence {
                PermanentlySet => true,
                PermanentlyReset => false,
                Mutable => self.current.get(&id).copied().unwrap_or(info.default_set),
            },
        }
    }

    /// The DECRPM status a query for `id` must be answered
    /// with right now.
    pub fn status(&self, id: ModeId) -> ReportStatus {
        match mode_info(id) {
            None => ReportStatus::NotRecognised,
            Some(info) => match info.permanence {
                PermanentlySet => ReportStatus::PermanentlySet,
                PermanentlyReset => ReportStatus::PermanentlyReset,
                Mutable => {
                    if self.is_set(id) {
                        ReportStatus::Set
                    } else {
                        ReportStatus::Reset
                    }
                }
            },
        }
    }

    /// Apply one set/reset request.
    pub fn set(&mut self, id: ModeId, value: bool) -> ChangeOutcome {
        match mode_info(id) {
            None => ChangeOutcome::Unknown,
            Some(info) if info.permanence != Mutable => ChangeOutcome::IgnoredPermanent,
            Some(_) => {
                let before = self.is_set(id);
                self.current.insert(id, value);
                if value && id.private {
                    // Mutually exclusive groups (proof 20):
                    // mouse tracking, mouse encoding, and
                    // alternate-screen variants cannot all be
                    // set at once; setting one clears siblings
                    // so DECRPM never reports a state no
                    // terminal could honour.
                    const GROUPS: &[&[u32]] =
                        &[&[1000, 1002, 1003], &[1006, 1016], &[47, 1047, 1049]];
                    for group in GROUPS {
                        if group.contains(&id.number) {
                            for &sibling in *group {
                                if sibling != id.number {
                                    self.current.insert(ModeId::dec(sibling), false);
                                }
                            }
                        }
                    }
                }
                ChangeOutcome::Applied {
                    changed: before != value,
                }
            }
        }
    }

    /// `CSI ? Pm s`: remember current values for later
    /// restore. Unknown/permanent modes save nothing (there
    /// is nothing a restore could change).
    pub fn save(&mut self, ids: &[ModeId]) -> usize {
        let mut seen = std::collections::BTreeSet::new();
        for &id in ids.iter().take(MAX_MODES_PER_SEQUENCE) {
            if let Some(info) = mode_info(id) {
                if info.permanence == Mutable {
                    self.saved.insert(id, self.is_set(id));
                    seen.insert(id);
                }
            }
        }
        seen.len()
    }

    /// `CSI ? Pm r`: restore saved values. A mode never
    /// saved restores to its power-on default (xterm
    /// behaviour), reported in the returned count of modes
    /// whose value actually moved.
    pub fn restore(&mut self, ids: &[ModeId]) -> usize {
        // Net movement (proof22): restoring saved exclusive
        // siblings in sequence flips each on and clears
        // the previous; counting per-step changes claimed
        // moved=2 for a final state where one mode moved.
        // Duplicates count once.
        let mut unique: Vec<ModeId> = Vec::new();
        for &id in ids.iter().take(MAX_MODES_PER_SEQUENCE) {
            if !unique.contains(&id) {
                unique.push(id);
            }
        }
        let before: Vec<bool> = unique.iter().map(|&id| self.is_set(id)).collect();
        for &id in &unique {
            if let Some(info) = mode_info(id) {
                if info.permanence == Mutable {
                    let target = self.saved.get(&id).copied().unwrap_or(info.default_set);
                    self.set(id, target);
                }
            }
        }
        unique
            .iter()
            .zip(before)
            .filter(|(&id, was)| self.is_set(id) != *was)
            .count()
    }

    /// Modes currently away from their power-on default, in
    /// registry order — the one-line "what has this program
    /// changed" diagnostic.
    pub fn diff_from_default(&self) -> Vec<(ModeId, bool)> {
        REGISTRY
            .iter()
            .filter(|info| info.permanence == Mutable)
            .filter(|info| self.is_set(info.id) != info.default_set)
            .map(|info| (info.id, self.is_set(info.id)))
            .collect()
    }

    /// Counts for health/diagnostic surfaces: (recognised,
    /// currently set, saved).
    pub fn summary(&self) -> (usize, usize, usize) {
        let set = REGISTRY.iter().filter(|i| self.is_set(i.id)).count();
        (REGISTRY.len(), set, self.saved.len())
    }

    /// Encode the DECRPM reply for one query:
    /// `CSI ? Pm ; Ps $ y` or `CSI Pm ; Ps $ y`.
    pub fn reply(&self, id: ModeId) -> Vec<u8> {
        // Out-of-domain mode numbers mint no reply
        // (proof22): the module's own parser refuses 0
        // and >MAX_MODE_NUMBER, so answering for them
        // fabricates a wire form. In-domain unknown modes
        // still answer status 0. Chief-call: empty reply.
        if id.number == 0 || id.number > MAX_MODE_NUMBER {
            return Vec::new();
        }
        let prefix = if id.private { "\x1b[?" } else { "\x1b[" };
        format!("{prefix}{};{}$y", id.number, self.status(id).code()).into_bytes()
    }

    /// Replies for a whole query batch, concatenated in
    /// query order (programs match replies by mode number).
    pub fn replies(&self, ids: &[ModeId]) -> Vec<u8> {
        let mut out = Vec::new();
        for &id in ids.iter().take(MAX_MODES_PER_SEQUENCE) {
            out.extend_from_slice(&self.reply(id));
        }
        out
    }
}

/// A parsed mode-change sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeChange {
    /// DECSET / SM (`… h`).
    Set(Vec<ModeId>),
    /// DECRST / RM (`… l`).
    Reset(Vec<ModeId>),
    /// Save (`CSI ? Pm s`).
    Save(Vec<ModeId>),
    /// Restore (`CSI ? Pm r`).
    Restore(Vec<ModeId>),
}

impl ModeChange {
    pub fn ids(&self) -> &[ModeId] {
        match self {
            Self::Set(ids) | Self::Reset(ids) | Self::Save(ids) | Self::Restore(ids) => ids,
        }
    }
}

/// Shared CSI body parser: optional `?`, `;`-separated
/// decimal parameters, then an exact final suffix. Returns
/// the private flag and parameter values. Empty parameters
/// are refused (for mode sequences an empty slot is a bug,
/// not a default), as are values past [`MAX_MODE_NUMBER`].
fn parse_csi_params(input: &[u8], suffix: &[u8]) -> Option<(bool, Vec<u32>)> {
    if input.len() > MAX_SEQUENCE_BYTES || input.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(input).ok()?;
    let body = text
        .strip_prefix("\x1b[")
        .or_else(|| text.strip_prefix('\u{9b}'))
        .unwrap_or(text);
    let suffix = std::str::from_utf8(suffix).ok()?;
    let body = body.strip_suffix(suffix)?;
    let (private, body) = match body.strip_prefix('?') {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    if body.is_empty() {
        return None;
    }
    let mut values = Vec::new();
    for part in body.split(';') {
        if part.is_empty()
            || part.len() > 5
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value == 0 || value > MAX_MODE_NUMBER || values.contains(&value) {
            return None;
        }
        values.push(value);
        if values.len() > MAX_MODES_PER_SEQUENCE {
            return None;
        }
    }
    Some((private, values))
}

fn to_ids(private: bool, values: Vec<u32>) -> Vec<ModeId> {
    values
        .into_iter()
        .map(|number| ModeId { private, number })
        .collect()
}

/// Parse a DECRQM query: `CSI ? Pm $ p` or `CSI Pm $ p`.
/// The grammar names one mode; a `;`-separated batch is
/// accepted (some programs pipeline queries) up to
/// [`MAX_MODES_PER_SEQUENCE`].
pub fn parse_query(input: &[u8]) -> Option<Vec<ModeId>> {
    let (private, values) = parse_csi_params(input, b"$p")?;
    Some(to_ids(private, values))
}

/// Parse DECSET/DECRST (`CSI ? Pm h/l`), SM/RM
/// (`CSI Pm h/l`), and save/restore (`CSI ? Pm s/r`; the
/// ANSI save form does not exist and is refused).
pub fn parse_change(input: &[u8]) -> Option<ModeChange> {
    for (suffix, make) in [
        (&b"h"[..], ModeChange::Set as fn(Vec<ModeId>) -> ModeChange),
        (&b"l"[..], ModeChange::Reset),
        (&b"s"[..], ModeChange::Save),
        (&b"r"[..], ModeChange::Restore),
    ] {
        if let Some((private, values)) = parse_csi_params(input, suffix) {
            // Save/restore are DEC-private only; `CSI Pm s`
            // is SCOSC (save cursor) and `CSI Pm r` is
            // DECSTBM (scroll region) — never mode ops.
            if matches!(suffix, b"s" | b"r") && !private {
                return None;
            }
            return Some(make(to_ids(private, values)));
        }
    }
    None
}

/// Apply a parsed change, returning one outcome per mode in
/// request order (save/restore report `Applied` for mutable
/// modes so callers can count uniformly).
pub fn apply_change(state: &mut ModeState, change: &ModeChange) -> Vec<ChangeOutcome> {
    match change {
        // Same per-sequence cap as save/restore/replies: a
        // forged ModeChange must not mint unbounded outcomes.
        ModeChange::Set(ids) => ids
            .iter()
            .take(MAX_MODES_PER_SEQUENCE)
            .map(|&id| state.set(id, true))
            .collect(),
        ModeChange::Reset(ids) => ids
            .iter()
            .take(MAX_MODES_PER_SEQUENCE)
            .map(|&id| state.set(id, false))
            .collect(),
        ModeChange::Save(ids) => {
            state.save(ids);
            ids.iter()
                .take(MAX_MODES_PER_SEQUENCE)
                .map(|&id| outcome_for(state, id))
                .collect()
        }
        ModeChange::Restore(ids) => {
            // Net movement per unique mode, reported on its
            // first occurrence only (proof22): duplicate
            // outcomes double-counted change, and exclusive
            // siblings flipping in sequence claimed more
            // movement than the final state shows. Outcome
            // count stays capped per occurrence (pinned).
            let capped: Vec<ModeId> = ids.iter().take(MAX_MODES_PER_SEQUENCE).copied().collect();
            let mut unique: Vec<ModeId> = Vec::new();
            for &id in &capped {
                if !unique.contains(&id) {
                    unique.push(id);
                }
            }
            let before: Vec<bool> = unique
                .iter()
                .map(|&id| state.status(id).is_effective_set())
                .collect();
            state.restore(&capped);
            let mut reported: Vec<ModeId> = Vec::new();
            capped
                .iter()
                .map(|&id| match outcome_for(state, id) {
                    ChangeOutcome::Applied { .. } => {
                        let first = !reported.contains(&id);
                        reported.push(id);
                        let was = unique
                            .iter()
                            .position(|u| *u == id)
                            .map(|i| before[i])
                            .unwrap_or(false);
                        ChangeOutcome::Applied {
                            changed: first && state.status(id).is_effective_set() != was,
                        }
                    }
                    other => other,
                })
                .collect()
        }
    }
}

fn outcome_for(_state: &ModeState, id: ModeId) -> ChangeOutcome {
    match mode_info(id) {
        None => ChangeOutcome::Unknown,
        Some(info) if info.permanence != Mutable => ChangeOutcome::IgnoredPermanent,
        Some(_) => ChangeOutcome::Applied { changed: false },
    }
}

/// Human-readable one-liner for a query batch, for agent /
/// diagnostic surfaces: names and statuses, no raw bytes.
pub fn describe_query(state: &ModeState, ids: &[ModeId]) -> String {
    let parts: Vec<String> = ids
        .iter()
        .take(MAX_MODES_PER_SEQUENCE)
        .map(|&id| {
            let name = mode_info(id).map(|i| i.name).unwrap_or("unknown mode");
            format!("{} {}: {}", id.label(), name, state.status(id).label())
        })
        .collect();
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_sorted_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for info in REGISTRY {
            assert!(seen.insert(info.id), "duplicate {:?}", info.id);
            assert!(!info.name.is_empty());
        }
        // ANSI block first, then DEC block, numbers ascending
        // within each (review-diff friendliness).
        let ansi: Vec<u32> = REGISTRY
            .iter()
            .filter(|i| !i.id.private)
            .map(|i| i.id.number)
            .collect();
        let dec: Vec<u32> = REGISTRY
            .iter()
            .filter(|i| i.id.private)
            .map(|i| i.id.number)
            .collect();
        assert!(ansi.windows(2).all(|w| w[0] < w[1]));
        assert!(dec.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn defaults_match_power_on_expectations() {
        let state = ModeState::new();
        assert!(state.is_set(ModeId::dec(7)), "autowrap on");
        assert!(state.is_set(ModeId::dec(25)), "cursor visible");
        assert!(!state.is_set(ModeId::dec(2004)), "bracketed paste off");
        assert!(!state.is_set(ModeId::dec(1049)), "main screen");
        assert!(!state.is_set(ModeId::ansi(4)), "replace mode");
        assert!(state.diff_from_default().is_empty());
    }

    #[test]
    fn permanent_modes_report_locked_status() {
        let mut state = ModeState::new();
        assert_eq!(
            state.status(ModeId::dec(1046)),
            ReportStatus::PermanentlySet
        );
        assert_eq!(
            state.status(ModeId::dec(2027)),
            ReportStatus::PermanentlyReset
        );
        // DECSET on a permanently-reset mode must not flip it:
        // a program must never believe grapheme clustering
        // turned on.
        assert_eq!(
            state.set(ModeId::dec(2027), true),
            ChangeOutcome::IgnoredPermanent
        );
        assert!(!state.is_set(ModeId::dec(2027)));
        assert_eq!(
            state.set(ModeId::dec(1046), false),
            ChangeOutcome::IgnoredPermanent
        );
        assert!(state.is_set(ModeId::dec(1046)));
    }

    #[test]
    fn unknown_modes_report_zero_and_ignore_changes() {
        let mut state = ModeState::new();
        let id = ModeId::dec(9999);
        assert_eq!(state.status(id), ReportStatus::NotRecognised);
        assert_eq!(state.set(id, true), ChangeOutcome::Unknown);
        assert_eq!(state.reply(id), b"\x1b[?9999;0$y");
    }

    #[test]
    fn set_reset_round_trip_and_reply_bytes() {
        let mut state = ModeState::new();
        assert_eq!(state.reply(ModeId::dec(2026)), b"\x1b[?2026;2$y");
        assert_eq!(
            state.set(ModeId::dec(2026), true),
            ChangeOutcome::Applied { changed: true }
        );
        assert_eq!(state.reply(ModeId::dec(2026)), b"\x1b[?2026;1$y");
        // Idempotent re-set reports no change.
        assert_eq!(
            state.set(ModeId::dec(2026), true),
            ChangeOutcome::Applied { changed: false }
        );
        state.set(ModeId::dec(2026), false);
        assert_eq!(state.status(ModeId::dec(2026)), ReportStatus::Reset);
    }

    #[test]
    fn ansi_and_private_spaces_are_distinct() {
        let mut state = ModeState::new();
        // Private 12 = blinking (default on); ANSI 12 =
        // send/receive (permanently reset). Confusing them
        // would report echo state from blink state.
        assert_eq!(state.status(ModeId::dec(12)), ReportStatus::Set);
        assert_eq!(
            state.status(ModeId::ansi(12)),
            ReportStatus::PermanentlyReset
        );
        assert_eq!(state.reply(ModeId::ansi(4)), b"\x1b[4;2$y");
        state.set(ModeId::ansi(4), true);
        assert_eq!(state.reply(ModeId::ansi(4)), b"\x1b[4;1$y");
    }

    #[test]
    fn save_and_restore_modes() {
        let mut state = ModeState::new();
        state.set(ModeId::dec(2004), true);
        assert_eq!(state.save(&[ModeId::dec(2004), ModeId::dec(9999)]), 1);
        state.set(ModeId::dec(2004), false);
        assert_eq!(state.restore(&[ModeId::dec(2004)]), 1);
        assert!(state.is_set(ModeId::dec(2004)));
        // Never-saved mode restores to its default.
        state.set(ModeId::dec(1004), true);
        assert_eq!(state.restore(&[ModeId::dec(1004)]), 1);
        assert!(!state.is_set(ModeId::dec(1004)));
    }

    #[test]
    fn soft_reset_keeps_negotiated_modes_hard_reset_clears() {
        let mut state = ModeState::new();
        state.set(ModeId::dec(2004), true);
        state.set(ModeId::dec(1006), true);
        state.set(ModeId::dec(25), false);
        state.set(ModeId::ansi(4), true);
        state.soft_reset();
        assert!(state.is_set(ModeId::dec(25)), "cursor back");
        assert!(!state.is_set(ModeId::ansi(4)), "insert off");
        assert!(state.is_set(ModeId::dec(2004)), "paste survives DECSTR");
        assert!(state.is_set(ModeId::dec(1006)), "mouse survives DECSTR");
        state.hard_reset();
        assert!(!state.is_set(ModeId::dec(2004)));
        assert!(state.diff_from_default().is_empty());
    }

    #[test]
    fn diff_reports_only_moved_modes() {
        let mut state = ModeState::new();
        state.set(ModeId::dec(1049), true);
        state.set(ModeId::dec(7), false);
        state.set(ModeId::dec(2027), true); // permanent: no diff
        let diff = state.diff_from_default();
        assert_eq!(diff.len(), 2);
        assert!(diff.contains(&(ModeId::dec(1049), true)));
        assert!(diff.contains(&(ModeId::dec(7), false)));
    }

    #[test]
    fn parse_query_forms() {
        assert_eq!(parse_query(b"\x1b[?2026$p"), Some(vec![ModeId::dec(2026)]));
        assert_eq!(parse_query(b"\x1b[4$p"), Some(vec![ModeId::ansi(4)]));
        assert_eq!(
            parse_query(b"\x1b[?1006;2004$p"),
            Some(vec![ModeId::dec(1006), ModeId::dec(2004)])
        );
        // Bare body (already stripped by the scanner) works.
        assert_eq!(parse_query(b"?25$p"), Some(vec![ModeId::dec(25)]));
    }

    #[test]
    fn parse_query_refuses_malformed() {
        for bad in [
            &b""[..],
            b"\x1b[?$p",       // no mode
            b"\x1b[?;2026$p",  // empty slot
            b"\x1b[?2026;$p",  // trailing empty slot
            b"\x1b[?2026$pX",  // trailing junk
            b"\x1b[?2026y",    // that's a reply, not a query
            b"\x1b[?999999$p", // past MAX_MODE_NUMBER
            b"\x1b[?-1$p",     // sign
            b"\x1b[?20 26$p",  // space
            b"\x1b[??2026$p",  // double private marker
        ] {
            assert_eq!(parse_query(bad), None, "{bad:?}");
        }
        // Batch cap.
        let many = format!(
            "\x1b[?{}$p",
            vec!["7"; MAX_MODES_PER_SEQUENCE + 1].join(";")
        );
        assert_eq!(parse_query(many.as_bytes()), None);
    }

    #[test]
    fn parse_change_forms() {
        assert_eq!(
            parse_change(b"\x1b[?1049;2004h"),
            Some(ModeChange::Set(vec![ModeId::dec(1049), ModeId::dec(2004)]))
        );
        assert_eq!(
            parse_change(b"\x1b[?1049l"),
            Some(ModeChange::Reset(vec![ModeId::dec(1049)]))
        );
        assert_eq!(
            parse_change(b"\x1b[4h"),
            Some(ModeChange::Set(vec![ModeId::ansi(4)]))
        );
        assert_eq!(
            parse_change(b"\x1b[?2004s"),
            Some(ModeChange::Save(vec![ModeId::dec(2004)]))
        );
        assert_eq!(
            parse_change(b"\x1b[?2004r"),
            Some(ModeChange::Restore(vec![ModeId::dec(2004)]))
        );
        // CSI Pm s / r are SCOSC / DECSTBM, not mode ops.
        assert_eq!(parse_change(b"\x1b[s"), None);
        assert_eq!(parse_change(b"\x1b[1;24r"), None);
        assert_eq!(parse_change(b"\x1b[?2026$p"), None);
        assert_eq!(parse_change(b"\x1b[?h"), None);
    }

    #[test]
    fn apply_change_reports_each_outcome() {
        let mut state = ModeState::new();
        let change = parse_change(b"\x1b[?2004;2027;9999h").unwrap();
        let outcomes = apply_change(&mut state, &change);
        assert_eq!(
            outcomes,
            vec![
                ChangeOutcome::Applied { changed: true },
                ChangeOutcome::IgnoredPermanent,
                ChangeOutcome::Unknown,
            ]
        );
        assert!(state.is_set(ModeId::dec(2004)));
    }

    #[test]
    fn replies_concatenate_in_query_order() {
        let state = ModeState::new();
        let bytes = state.replies(&[ModeId::dec(7), ModeId::dec(9999), ModeId::ansi(4)]);
        assert_eq!(bytes, b"\x1b[?7;1$y\x1b[?9999;0$y\x1b[4;2$y");
    }

    #[test]
    fn describe_query_names_modes() {
        let state = ModeState::new();
        let text = describe_query(&state, &[ModeId::dec(2026), ModeId::dec(9999)]);
        assert!(text.contains("synchronized output: reset"), "{text}");
        assert!(text.contains("unknown mode: not recognised"), "{text}");
    }

    #[test]
    fn summary_counts() {
        let mut state = ModeState::new();
        let (recognised, set, saved) = state.summary();
        assert_eq!(recognised, REGISTRY.len());
        assert!(set >= 3, "defaults + permanently-set");
        assert_eq!(saved, 0);
        state.save(&[ModeId::dec(7)]);
        assert_eq!(state.summary().2, 1);
    }

    #[test]
    fn status_codes_and_labels() {
        for (status, code) in [
            (ReportStatus::NotRecognised, 0),
            (ReportStatus::Set, 1),
            (ReportStatus::Reset, 2),
            (ReportStatus::PermanentlySet, 3),
            (ReportStatus::PermanentlyReset, 4),
        ] {
            assert_eq!(status.code(), code);
            assert!(!status.label().is_empty());
        }
        assert!(ReportStatus::Set.is_effective_set());
        assert!(ReportStatus::PermanentlySet.is_effective_set());
        assert!(!ReportStatus::Reset.is_effective_set());
    }
}
