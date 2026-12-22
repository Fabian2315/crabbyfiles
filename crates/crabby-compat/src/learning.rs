//! Failure learning: classify why a compat launch failed, remember
//! outcomes per (program, runtime), and recommend the next attempt
//! with the evidence attached.
//!
//! Local, bounded, and opt-in by design: a fresh store records
//! nothing until the user grants [`LearningConsent::On`] (per-program
//! exclusions apply on top), at most [`MAX_RECORDS`] records are
//! kept, stderr is reduced to a normalized signature (paths, hex
//! addresses, and numbers stripped) before storage, history can be
//! erased per program or pruned by age, and nothing is sent
//! anywhere. Reading/recommending from existing records needs no
//! consent — only recording new ones does. Recommendations are explainable counts, not a
//! model: "Proton 9.0 failed 3x with MissingDll; Wine Staging has
//! 2 successes" is the whole reasoning, shown to the user.

use crate::detection::{RuntimeInstall, RuntimeKind};
use crate::textfmt::{esc, open_store_file, refuse_symlinked_store_parent, unesc_strict};

pub const MAX_RECORDS: usize = 512;
/// Caps on the other store collections, mirroring
/// [`MAX_RECORDS`]: a hostile or corrupted store file must
/// not materialize unbounded exclusions/success entries
/// (exclusion checks are linear scans on every record).
pub const MAX_EXCLUDED_PROGRAMS: usize = 512;
pub const MAX_SUCCESS_ENTRIES: usize = 512;
/// Field bounds for stored program keys / runtime ids:
/// program keys are file names, runtime ids are identifiers.
const MAX_PROGRAM_KEY_LEN: usize = 256;
const MAX_RUNTIME_ID_LEN: usize = 128;

fn program_key_ok(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_PROGRAM_KEY_LEN
}

fn runtime_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RUNTIME_ID_LEN
        && !id
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
}

/// Cap on a store file read from disk: 512 records with bounded
/// signatures fit far below this; anything larger is not a store
/// this code wrote and is refused rather than parsed.
pub const MAX_STORE_BYTES: u64 = 1024 * 1024;
/// Same-kind failures on one runtime before it is avoided.
pub const AVOID_AFTER: u32 = 2;

/// Cap on a normalized stderr signature's length in bytes, as
/// enforced by [`normalize_signature`]. A longer stored signature
/// was not written by this code (hand-edited or merged store).
pub const MAX_SIGNATURE_LEN: usize = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    MissingDll,
    GraphicsInit,
    AntiCheatOrKernelDriver,
    PrefixCorrupt,
    RuntimeMissing,
    Timeout,
    PermissionDenied,
    DiskFull,
    Crash,
    Unknown,
}

impl FailureKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MissingDll => "missing DLL / library",
            Self::GraphicsInit => "graphics initialization",
            Self::AntiCheatOrKernelDriver => "anti-cheat / kernel driver",
            Self::PrefixCorrupt => "corrupt Wine prefix",
            Self::RuntimeMissing => "runtime not installed",
            Self::Timeout => "timeout / hang",
            Self::PermissionDenied => "permission denied",
            Self::DiskFull => "disk full",
            Self::Crash => "crash",
            Self::Unknown => "unknown failure",
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::MissingDll => "missing-dll",
            Self::GraphicsInit => "graphics",
            Self::AntiCheatOrKernelDriver => "anticheat",
            Self::PrefixCorrupt => "prefix",
            Self::RuntimeMissing => "runtime-missing",
            Self::Timeout => "timeout",
            Self::PermissionDenied => "permission",
            Self::DiskFull => "disk-full",
            Self::Crash => "crash",
            Self::Unknown => "unknown",
        }
    }
    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "missing-dll" => Self::MissingDll,
            "graphics" => Self::GraphicsInit,
            "anticheat" => Self::AntiCheatOrKernelDriver,
            "prefix" => Self::PrefixCorrupt,
            "runtime-missing" => Self::RuntimeMissing,
            "timeout" => Self::Timeout,
            "permission" => Self::PermissionDenied,
            "disk-full" => Self::DiskFull,
            "crash" => Self::Crash,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// Classify a failed launch from its exit code and stderr tail.
/// Signature checks run most-specific first; a clean exit is not a
/// failure and classifies as `Unknown` only if the caller insists
/// on recording it as one.
pub fn classify_failure(exit_code: Option<i32>, stderr_tail: &str) -> FailureKind {
    let s = stderr_tail.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| s.contains(n));
    if has(&[
        "easyanticheat",
        "battleye",
        "vanguard",
        "kernel driver",
        "driver failed to load",
        "anti-cheat",
        "anticheat",
    ]) {
        return FailureKind::AntiCheatOrKernelDriver;
    }
    if has(&[
        "prefix is not owned",
        "wineprefix",
        "invalid prefix",
        "registry file",
        "corrupt",
    ]) && has(&["prefix", "registry", "wineprefix"])
    {
        return FailureKind::PrefixCorrupt;
    }
    if has(&[
        "cannot find",
        "failed to load",
        "module not found",
        "dll not found",
        "error loading",
        "no such file or directory",
    ]) && has(&[".dll", "library", "module", "shared object"])
    {
        return FailureKind::MissingDll;
    }
    if has(&[
        "vulkan",
        "d3d11",
        "dxvk",
        "failed to create device",
        "no suitable gpu",
        "opengl",
    ]) && has(&["fail", "error", "not supported", "could not"])
    {
        return FailureKind::GraphicsInit;
    }
    if has(&["command not found", "no such file"]) && has(&["proton", "wine"]) {
        return FailureKind::RuntimeMissing;
    }
    if has(&["no space left", "disk full", "not enough space", "enospc"]) {
        return FailureKind::DiskFull;
    }
    if has(&[
        "permission denied",
        "access denied",
        "operation not permitted",
        "eacces",
    ]) && !has(&["access violation"])
    {
        return FailureKind::PermissionDenied;
    }
    if exit_code == Some(124) || has(&["timed out", "timeout expired"]) {
        return FailureKind::Timeout;
    }
    if matches!(exit_code, Some(c) if c < 0 || c >= 128)
        || has(&[
            "segmentation fault",
            "unhandled exception",
            "access violation",
        ])
    {
        return FailureKind::Crash;
    }
    FailureKind::Unknown
}

/// Reduce stderr to a stable signature: first meaningful line,
/// lowercased, with paths, hex, and digit runs collapsed so the
/// same failure groups together across runs and machines.
pub fn normalize_signature(stderr_tail: &str) -> String {
    let line = stderr_tail
        .lines()
        .map(str::trim)
        .find(|l| l.len() >= 8)
        .unwrap_or("");
    let mut out = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' || ch == '\\' {
            // Collapse a path run to a single placeholder.
            while matches!(chars.peek(), Some(c) if !c.is_whitespace()) {
                chars.next();
            }
            out.push_str("<path>");
        } else if ch.is_ascii_digit() {
            while matches!(chars.peek(), Some(c) if c.is_ascii_alphanumeric()) {
                chars.next();
            }
            out.push('#');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
        if out.len() >= MAX_SIGNATURE_LEN {
            break;
        }
    }
    // The last push (a multi-byte char or "<path>") can cross
    // the cap; the stored signature must never exceed it.
    while out.len() > MAX_SIGNATURE_LEN {
        out.pop();
    }
    out.trim().to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureRecord {
    /// Program key: lowercase file name, e.g. `game.exe`.
    pub program: String,
    pub runtime_id: String,
    pub kind: FailureKind,
    pub signature: String,
    /// Unix seconds when recorded (caller-supplied; testable).
    pub at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub text: String,
    /// True when the suggestion is "use the seamless VM instead" —
    /// the honest answer for kernel anti-cheat, which Wine/Proton
    /// cannot satisfy by design.
    pub vm_fallback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recommendation {
    /// Runtime id to try next, if any installed runtime qualifies.
    pub runtime_id: Option<String>,
    pub reasons: Vec<String>,
    pub suggestions: Vec<Suggestion>,
}

/// Whether failure learning may record new outcomes. Off is the
/// default for a fresh store and for pre-consent (v1) files:
/// recording a user's program history is opt-in, never assumed
/// from the store merely existing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LearningConsent {
    #[default]
    Off,
    On,
}

impl LearningConsent {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "off (not recording)",
            Self::On => "on (recording locally)",
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "on" => Some(Self::On),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FailureStore {
    consent: LearningConsent,
    /// Program keys the user excluded even with consent on.
    excluded: Vec<String>,
    records: Vec<FailureRecord>,
    /// (program, runtime_id) success counts.
    successes: Vec<(String, String, u32)>,
}

pub fn program_key(program: &std::path::Path) -> String {
    program
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

impl FailureStore {
    /// A fresh store with consent **off**: it records nothing
    /// until [`Self::set_consent`] grants it.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_consent(consent: LearningConsent) -> Self {
        Self {
            consent,
            ..Self::default()
        }
    }

    pub fn consent(&self) -> LearningConsent {
        self.consent
    }

    /// Grant or revoke recording consent. Revoking stops new
    /// records immediately; existing history stays until erased
    /// with [`Self::forget_program`] / [`Self::forget_all`], so
    /// the user chooses retention separately from recording.
    pub fn set_consent(&mut self, consent: LearningConsent) {
        self.consent = consent;
    }

    /// Exclude one program from recording even with consent on
    /// (e.g. a work tool among games). Returns false if already
    /// excluded.
    pub fn exclude_program(&mut self, program: &std::path::Path) -> bool {
        let key = program_key(program);
        if !program_key_ok(&key)
            || self.excluded.contains(&key)
            || self.excluded.len() >= MAX_EXCLUDED_PROGRAMS
        {
            false
        } else {
            self.excluded.push(key);
            true
        }
    }

    pub fn include_program(&mut self, program: &std::path::Path) -> bool {
        let key = program_key(program);
        match self.excluded.iter().position(|k| *k == key) {
            Some(pos) => {
                self.excluded.remove(pos);
                true
            }
            None => false,
        }
    }

    pub fn is_excluded(&self, program: &std::path::Path) -> bool {
        self.excluded.contains(&program_key(program))
    }

    pub fn excluded_programs(&self) -> &[String] {
        &self.excluded
    }

    /// True when an outcome for this program would be recorded.
    pub fn recording_allowed(&self, program: &std::path::Path) -> bool {
        self.consent == LearningConsent::On && !self.is_excluded(program)
    }

    /// Erase all history (failures and successes) for one program.
    /// Returns `(failure records removed, success entries removed)`.
    /// Consent and exclusion settings are untouched.
    pub fn forget_program(&mut self, program: &std::path::Path) -> (usize, usize) {
        let key = program_key(program);
        let before = self.records.len();
        self.records.retain(|r| r.program != key);
        let failures = before - self.records.len();
        let before = self.successes.len();
        self.successes.retain(|(p, _, _)| *p != key);
        (failures, before - self.successes.len())
    }

    /// Erase all recorded history. Consent/exclusions remain, so
    /// "start fresh" does not silently re-enable or disable
    /// recording.
    pub fn forget_all(&mut self) -> (usize, usize) {
        let out = (self.records.len(), self.successes.len());
        self.records.clear();
        self.successes.clear();
        out
    }

    /// Drop failure records older than `cutoff_unix` (retention).
    /// Success counts carry no timestamps and are kept; use
    /// [`Self::forget_program`] to erase those. Returns records
    /// removed.
    pub fn prune_older_than(&mut self, cutoff_unix: i64) -> usize {
        let before = self.records.len();
        self.records.retain(|r| r.at_unix >= cutoff_unix);
        before - self.records.len()
    }

    /// Record a failure if consent allows. Returns the classified
    /// kind when recorded, `None` when consent is off or the
    /// program is excluded — callers must not claim learning
    /// happened when it did not.
    pub fn record_failure(
        &mut self,
        program: &std::path::Path,
        runtime_id: &str,
        exit_code: Option<i32>,
        stderr_tail: &str,
        at_unix: i64,
    ) -> Option<FailureKind> {
        // A runtime id is an identifier, never free text: control
        // characters (newline/tab above all) in it could forge
        // store lines downstream, so refuse to record it at all.
        // Persistence escaping below is the second line of defence
        // for program names, which legitimately may contain them.
        if !runtime_id_ok(runtime_id) || !program_key_ok(&program_key(program)) {
            return None;
        }
        if !self.recording_allowed(program) {
            return None;
        }
        let kind = classify_failure(exit_code, stderr_tail);
        self.records.push(FailureRecord {
            program: program_key(program),
            runtime_id: runtime_id.to_string(),
            kind,
            signature: normalize_signature(stderr_tail),
            at_unix,
        });
        if self.records.len() > MAX_RECORDS {
            let excess = self.records.len() - MAX_RECORDS;
            self.records.drain(..excess);
        }
        Some(kind)
    }

    /// Record a success if consent allows; false when not recorded.
    pub fn record_success(&mut self, program: &std::path::Path, runtime_id: &str) -> bool {
        if !runtime_id_ok(runtime_id) || !program_key_ok(&program_key(program)) {
            return false;
        }
        if !self.recording_allowed(program) {
            return false;
        }
        let key = program_key(program);
        if let Some(entry) = self
            .successes
            .iter_mut()
            .find(|(p, r, _)| *p == key && r == runtime_id)
        {
            entry.2 = entry.2.saturating_add(1);
        } else if self.successes.len() >= MAX_SUCCESS_ENTRIES {
            return false;
        } else {
            self.successes.push((key, runtime_id.to_string(), 1));
        }
        true
    }

    pub fn failures_for(&self, program: &std::path::Path, runtime_id: &str) -> u32 {
        let key = program_key(program);
        self.records
            .iter()
            .filter(|r| r.program == key && r.runtime_id == runtime_id)
            .count() as u32
    }

    pub fn successes_for(&self, program: &std::path::Path, runtime_id: &str) -> u32 {
        let key = program_key(program);
        self.successes
            .iter()
            .find(|(p, r, _)| *p == key && r == runtime_id)
            .map(|e| e.2)
            .unwrap_or(0)
    }

    fn dominant_kind(&self, program: &std::path::Path, runtime_id: &str) -> Option<FailureKind> {
        let key = program_key(program);
        let mut counts: Vec<(FailureKind, u32)> = Vec::new();
        for r in self
            .records
            .iter()
            .filter(|r| r.program == key && r.runtime_id == runtime_id)
        {
            if let Some(e) = counts.iter_mut().find(|(k, _)| *k == r.kind) {
                e.1 += 1;
            } else {
                counts.push((r.kind, 1));
            }
        }
        counts.into_iter().max_by_key(|e| e.1).map(|e| e.0)
    }

    /// Most common normalized stderr signature for this pair, with
    /// its count, so reasons can cite the actual recurring error.
    pub fn dominant_signature(
        &self,
        program: &std::path::Path,
        runtime_id: &str,
    ) -> Option<(String, u32)> {
        let key = program_key(program);
        let mut counts: Vec<(String, u32)> = Vec::new();
        for r in self
            .records
            .iter()
            .filter(|r| r.program == key && r.runtime_id == runtime_id && !r.signature.is_empty())
        {
            if let Some(e) = counts.iter_mut().find(|(sig, _)| *sig == r.signature) {
                e.1 += 1;
            } else {
                counts.push((r.signature.clone(), 1));
            }
        }
        counts.into_iter().max_by_key(|e| e.1)
    }

    /// Score = 3*successes - 2*failures. A runtime with
    /// [`AVOID_AFTER`] same-kind failures and no success is avoided
    /// outright while any alternative exists.
    pub fn score(&self, program: &std::path::Path, runtime_id: &str) -> i64 {
        3 * i64::from(self.successes_for(program, runtime_id))
            - 2 * i64::from(self.failures_for(program, runtime_id))
    }

    fn avoided(&self, program: &std::path::Path, runtime_id: &str) -> bool {
        if self.successes_for(program, runtime_id) > 0 {
            return false;
        }
        let key = program_key(program);
        let mut counts: Vec<(FailureKind, u32)> = Vec::new();
        for r in self
            .records
            .iter()
            .filter(|r| r.program == key && r.runtime_id == runtime_id)
        {
            if let Some(e) = counts.iter_mut().find(|(k, _)| *k == r.kind) {
                e.1 += 1;
            } else {
                counts.push((r.kind, 1));
            }
        }
        counts.iter().any(|e| e.1 >= AVOID_AFTER)
    }

    pub fn recommend(
        &self,
        program: &std::path::Path,
        installs: &[RuntimeInstall],
    ) -> Recommendation {
        let mut reasons = Vec::new();
        let mut suggestions = Vec::new();
        if installs.is_empty() {
            reasons.push("no Proton/Wine runtime is installed".into());
            suggestions.push(Suggestion {
                text: "Install Steam (for Proton) or Wine, then re-run detection.".into(),
                vm_fallback: false,
            });
            return Recommendation {
                runtime_id: None,
                reasons,
                suggestions,
            };
        }
        // Anti-cheat anywhere in this program's history: Wine/Proton
        // cannot load a Windows kernel driver, so say so plainly.
        let key = program_key(program);
        if self
            .records
            .iter()
            .any(|r| r.program == key && r.kind == FailureKind::AntiCheatOrKernelDriver)
        {
            suggestions.push(Suggestion {
                text: "This program needs a Windows kernel driver (anti-cheat). \
                       Proton/Wine cannot provide one; use the seamless VM or native Windows."
                    .into(),
                vm_fallback: true,
            });
        }
        let mut ranked: Vec<&RuntimeInstall> = installs.iter().collect();
        ranked.sort_by(|a, b| {
            self.avoided(program, &a.id)
                .cmp(&self.avoided(program, &b.id))
                .then_with(|| self.score(program, &b.id).cmp(&self.score(program, &a.id)))
        });
        let best = ranked[0];
        for install in installs {
            let f = self.failures_for(program, &install.id);
            let s = self.successes_for(program, &install.id);
            if f > 0 || s > 0 {
                let kind = self
                    .dominant_kind(program, &install.id)
                    .map(|k| format!(", mostly {}", k.label()))
                    .unwrap_or_default();
                reasons.push(format!(
                    "{}: {s} success(es), {f} failure(s){kind}{}",
                    install.name,
                    if self.avoided(program, &install.id) {
                        " — avoided"
                    } else {
                        ""
                    }
                ));
            }
        }
        if reasons.is_empty() {
            reasons.push(format!(
                "no recorded history; defaulting to newest detected runtime ({})",
                best.name
            ));
        }
        // Kind-specific next steps for the best runtime's history.
        if let Some(kind) = self.dominant_kind(program, &best.id) {
            let text = match kind {
                FailureKind::MissingDll => Some(
                    "Install the missing runtime libraries into the prefix \
                     (e.g. vcrun / dotnet via winetricks or Protontricks), then retry.",
                ),
                FailureKind::GraphicsInit => Some(
                    "Try toggling DXVK/VKD3D, or PROTON_USE_WINED3D=1 on Proton, \
                     and check the Vulkan driver is installed.",
                ),
                FailureKind::PrefixCorrupt => {
                    Some("Back up saves, delete the prefix, and let the runtime recreate it.")
                }
                FailureKind::PermissionDenied => Some(
                    "Check prefix ownership/permissions; do not run Wine/Proton as root, \
                     which creates root-owned prefix files.",
                ),
                FailureKind::DiskFull => Some(
                    "Free disk space for the prefix/compatdata, then retry; \
                     shader caches and prefixes grow to gigabytes.",
                ),
                FailureKind::RuntimeMissing => {
                    Some("Reinstall or re-detect the runtime; its executable was not found.")
                }
                FailureKind::Crash => Some(
                    "Try the other runtime family (Proton vs Wine) and record whether \
                     the crash signature changes.",
                ),
                FailureKind::Timeout => Some(
                    "First launch can compile shaders for minutes; retry once \
                     before changing runtimes.",
                ),
                _ => None,
            };
            if let Some(text) = text {
                suggestions.push(Suggestion {
                    text: text.into(),
                    vm_fallback: false,
                });
            }
        }
        if best.kind == RuntimeKind::Wine && installs.iter().any(|i| i.kind.is_proton()) {
            reasons.push("a Proton install exists but scored lower for this program".into());
        }
        Recommendation {
            runtime_id: Some(best.id.clone()),
            reasons,
            suggestions,
        }
    }

    // -------------------------------------------------- persistence
    // One record per line, tab-separated, signature last.
    // `S\tprogram\truntime\tcount` for successes.
    //
    // Every free-text field (program, runtime, exclusion,
    // signature) is escaped with `textfmt::esc` on write and
    // `textfmt::unesc_strict` on read, so a newline/tab/backslash in a
    // program name or runtime id can never forge a consent (`C`),
    // exclusion (`X`), or record (`F`/`S`) line. The remaining
    // fields are fixed tokens/numbers from enums and integers and
    // need no escaping.
    //
    // Backward compatibility: pre-escaping files stored these
    // fields raw. `unesc` is tolerant of legacy plain values —
    // a value with no backslash escapes passes through unchanged,
    // which covers every program/runtime/signature the old writer
    // could produce from normal names. The one unavoidable
    // ambiguity: a legacy value containing a literal `\t`, `\n`,
    // `\r`, or `\\` sequence now decodes as the escaped character
    // (and a lone legacy backslash before another character is
    // dropped by `unesc`). Such values could only come from a
    // program name or runtime id containing a backslash, and the
    // decoded form is then re-escaped losslessly on the next save.

    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby-compat failure learning v1\n");
        out.push_str(&format!("C\t{}\n", self.consent.as_str()));
        for key in &self.excluded {
            out.push_str(&format!("X\t{}\n", esc(key)));
        }
        for r in &self.records {
            out.push_str(&format!(
                "F\t{}\t{}\t{}\t{}\t{}\n",
                esc(&r.program),
                esc(&r.runtime_id),
                r.kind.as_str(),
                r.at_unix,
                esc(&r.signature)
            ));
        }
        for (p, r, n) in &self.successes {
            out.push_str(&format!("S\t{}\t{}\t{n}\n", esc(p), esc(r)));
        }
        out
    }

    /// Parse, skipping (and counting) corrupt lines instead of
    /// failing the whole store over one bad line.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut store = Self::new();
        let mut skipped = 0usize;
        let mut seen_consent = false;
        for line in text.lines() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                // Absent in pre-consent v1 files: consent stays Off
                // (the default), records remain readable. A
                // second consent line is corruption, not a flip:
                // the first line wins and the rest are counted.
                ["C", consent] => {
                    if seen_consent {
                        skipped += 1;
                    } else {
                        seen_consent = true;
                        match LearningConsent::from_str(consent) {
                            Some(c) => store.consent = c,
                            None => skipped += 1,
                        }
                    }
                }
                ["X", program] => {
                    let program = unesc_strict(program).unwrap_or_default();
                    if program_key_ok(&program)
                        && !store.excluded.contains(&program)
                        && store.excluded.len() < MAX_EXCLUDED_PROGRAMS
                    {
                        store.excluded.push(program);
                    } else {
                        skipped += 1;
                    }
                }
                ["F", program, runtime, kind, at, signature] => {
                    let (Some(program), Some(runtime), Some(signature)) = (
                        unesc_strict(program),
                        unesc_strict(runtime),
                        unesc_strict(signature),
                    ) else {
                        skipped += 1;
                        continue;
                    };
                    match (FailureKind::from_str(kind), at.parse::<i64>()) {
                        (Some(kind), Ok(at_unix))
                            if program_key_ok(&program)
                                && runtime_id_ok(&runtime)
                                && signature.len() <= MAX_SIGNATURE_LEN =>
                        {
                            store.records.push(FailureRecord {
                                program,
                                runtime_id: runtime,
                                kind,
                                signature,
                                at_unix,
                            });
                            // Keep only the newest MAX_RECORDS
                            // without materializing the whole
                            // file first: drain in batches.
                            if store.records.len() > MAX_RECORDS * 2 {
                                let excess = store.records.len() - MAX_RECORDS;
                                store.records.drain(..excess);
                            }
                        }
                        _ => skipped += 1,
                    }
                }
                ["S", program, runtime, count] => {
                    let (Some(program), Some(runtime)) =
                        (unesc_strict(program), unesc_strict(runtime))
                    else {
                        skipped += 1;
                        continue;
                    };
                    match count.parse::<u32>() {
                        // Duplicate pairs: the first entry is
                        // the one successes_for/record_success
                        // see, so later duplicates are corrupt
                        // lines, counted — never silently
                        // shadowed counts.
                        Ok(n)
                            if n > 0
                                && program_key_ok(&program)
                                && runtime_id_ok(&runtime)
                                && store.successes.len() < MAX_SUCCESS_ENTRIES
                                && !store
                                    .successes
                                    .iter()
                                    .any(|(p, r, _)| *p == program && *r == runtime) =>
                        {
                            store.successes.push((program, runtime, n));
                        }
                        _ => skipped += 1,
                    }
                }
                _ => skipped += 1,
            }
        }
        if store.records.len() > MAX_RECORDS {
            let excess = store.records.len() - MAX_RECORDS;
            store.records.drain(..excess);
        }
        (store, skipped)
    }
    pub fn records(&self) -> &[FailureRecord] {
        &self.records
    }

    /// Number of (program, runtime) success-count entries.
    pub fn success_entries(&self) -> usize {
        self.successes.len()
    }

    /// The (program, runtime_id, count) success entries, in
    /// stored order. Recording merges repeat successes into one
    /// entry, so duplicate pairs here mean a hand-edited or
    /// merged store (see `learn_status`).
    pub fn successes(&self) -> &[(String, String, u32)] {
        &self.successes
    }
}

/// Load a store file. A missing file is a fresh store (consent
/// off) with `existed == false`, so callers can say so honestly;
/// an oversized or non-UTF-8 file is an error, never a partial
/// parse. Returns the store, corrupt lines skipped, and whether
/// the file existed.
pub fn load_store_file(path: &std::path::Path) -> std::io::Result<(FailureStore, usize, bool)> {
    use std::io::Read;
    let file = match open_store_file(path, "failure-learning store") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((FailureStore::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_STORE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "failure-learning store exceeds size cap; refusing to parse",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "failure-learning store is not UTF-8",
        )
    })?;
    let (store, skipped) = FailureStore::parse(&text);
    Ok((store, skipped, true))
}

/// Save a store file atomically: write a temp file in the same
/// directory, then rename over the target, so a crash mid-write
/// cannot truncate the only copy of the history. A symlinked
/// target is refused (writing through it could clobber an
/// unrelated file), and the result is owner-only (0600) on Unix
/// because it records which programs the user runs.
/// Re-validate a store about to be saved, mirroring the
/// other text stores: collection caps, field bounds,
/// duplicate success pairs, and a serialized form over the
/// load cap are refused rather than written.
fn validate_store_for_save(store: &FailureStore) -> std::io::Result<String> {
    let invalid = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
    if store.records.len() > MAX_RECORDS
        || store.excluded.len() > MAX_EXCLUDED_PROGRAMS
        || store.successes.len() > MAX_SUCCESS_ENTRIES
    {
        return Err(invalid(
            "failure-learning store exceeds its collection caps; refusing to save".into(),
        ));
    }
    if store.excluded.iter().any(|k| !program_key_ok(k))
        || store.records.iter().any(|r| {
            !program_key_ok(&r.program)
                || !runtime_id_ok(&r.runtime_id)
                || r.signature.len() > MAX_SIGNATURE_LEN
        })
        || store.successes.iter().enumerate().any(|(i, (p, r, n))| {
            *n == 0
                || !program_key_ok(p)
                || !runtime_id_ok(r)
                || store.successes[..i]
                    .iter()
                    .any(|(op, or, _)| op == p && or == r)
        })
    {
        return Err(invalid(
            "failure-learning store holds out-of-bounds or duplicate entries; refusing to save"
                .into(),
        ));
    }
    let text = store.to_text();
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(invalid(format!(
            "serialized failure-learning store is {} bytes, over the {MAX_STORE_BYTES}-byte \
             load cap; refusing to save",
            text.len()
        )));
    }
    Ok(text)
}

pub fn save_store_file(path: &std::path::Path, store: &FailureStore) -> std::io::Result<()> {
    let text = validate_store_for_save(store)?;
    refuse_symlinked_store_parent(path, "failure-learning store")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write failure-learning store through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "failure-learning store path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Only remove the temp file if we created it: if create_new
    // failed because something already sat at the predictable
    // temp path, that pre-existing file is not ours to delete
    // (same rule as the other text-store saves).
    let mut created = false;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        created = true;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() && created {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{RuntimeInstall, RuntimeSource};
    use std::path::{Path, PathBuf};

    fn install(id: &str, name: &str, kind: RuntimeKind) -> RuntimeInstall {
        RuntimeInstall {
            id: id.into(),
            kind,
            name: name.into(),
            version: String::new(),
            executable: PathBuf::from("/x"),
            source: RuntimeSource::Steam,
            steam_root: None,
        }
    }

    #[test]
    fn classification_covers_the_common_failures() {
        assert_eq!(
            classify_failure(
                Some(1),
                "err:module:import_dll Library VCRUNTIME140.dll not found"
            ),
            FailureKind::MissingDll
        );
        assert_eq!(
            classify_failure(Some(1), "DXVK: Failed to create device, Vulkan error"),
            FailureKind::GraphicsInit
        );
        assert_eq!(
            classify_failure(Some(1), "EasyAntiCheat driver failed to load"),
            FailureKind::AntiCheatOrKernelDriver
        );
        assert_eq!(
            classify_failure(
                Some(1),
                "wine: invalid prefix /home/u/.wine, registry corrupt"
            ),
            FailureKind::PrefixCorrupt
        );
        assert_eq!(classify_failure(Some(124), ""), FailureKind::Timeout);
        assert_eq!(
            classify_failure(Some(139), "Segmentation fault"),
            FailureKind::Crash
        );
        assert_eq!(
            classify_failure(Some(1), "something odd"),
            FailureKind::Unknown
        );
    }

    #[test]
    fn signatures_group_the_same_failure() {
        let a = normalize_signature("err at /home/alice/.wine/drive_c/game.exe code 0x7f3a failed");
        let b = normalize_signature("err at /home/bob/prefix/game.exe code 0x1234 failed");
        assert_eq!(a, b);
        assert!(!a.contains("alice"));
    }

    #[test]
    fn learning_avoids_repeated_failure_and_explains() {
        let prog = Path::new("/games/Game.exe");
        let proton = install("proton:Proton 9.0", "Proton 9.0", RuntimeKind::Proton);
        let wine = install("wine:wine", "wine", RuntimeKind::Wine);
        let installs = vec![proton, wine];
        let mut store = FailureStore::with_consent(LearningConsent::On);
        // No history: newest/first detected wins.
        assert_eq!(
            store.recommend(prog, &installs).runtime_id.as_deref(),
            Some("proton:Proton 9.0")
        );
        for i in 0..2 {
            store.record_failure(
                prog,
                "proton:Proton 9.0",
                Some(1),
                "Library XINPUT1_3.dll not found",
                100 + i,
            );
        }
        store.record_success(prog, "wine:wine");
        let rec = store.recommend(prog, &installs);
        assert_eq!(rec.runtime_id.as_deref(), Some("wine:wine"));
        assert!(rec.reasons.iter().any(|r| r.contains("avoided")), "{rec:?}");
        assert!(rec.reasons.iter().any(|r| r.contains("missing DLL")));
    }

    #[test]
    fn anticheat_recommends_vm_fallback() {
        let prog = Path::new("shooter.exe");
        let installs = vec![install("proton:P", "Proton 9.0", RuntimeKind::Proton)];
        let mut store = FailureStore::with_consent(LearningConsent::On);
        store.record_failure(
            prog,
            "proton:P",
            Some(1),
            "BattlEye kernel driver blocked",
            1,
        );
        let rec = store.recommend(prog, &installs);
        assert!(rec.suggestions.iter().any(|s| s.vm_fallback), "{rec:?}");
    }

    #[test]
    fn persistence_roundtrips_and_skips_corrupt_lines() {
        let prog = Path::new("Game.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        store.record_failure(prog, "proton:P", Some(1), "Library A.dll not found", 42);
        store.record_success(prog, "wine:wine");
        store.record_success(prog, "wine:wine");
        let text = format!("{}garbage line\nF\tbroken\n", store.to_text());
        let (back, skipped) = FailureStore::parse(&text);
        assert_eq!(skipped, 2);
        assert_eq!(back.records(), store.records());
        assert_eq!(back.successes_for(prog, "wine:wine"), 2);
        assert_eq!(back.failures_for(prog, "proton:P"), 1);
    }

    #[test]
    fn store_is_bounded() {
        let prog = Path::new("g.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        for i in 0..(MAX_RECORDS + 10) {
            store.record_failure(prog, "wine:wine", Some(1), "odd", i as i64);
        }
        assert_eq!(store.records().len(), MAX_RECORDS);
    }
    #[test]
    fn permission_and_disk_full_classify_and_persist() {
        assert_eq!(
            classify_failure(Some(1), "wine: Permission denied creating prefix"),
            FailureKind::PermissionDenied
        );
        // Access violation is a crash, not a permission problem.
        assert_eq!(
            classify_failure(Some(1), "unhandled exception: access violation"),
            FailureKind::Crash
        );
        assert_eq!(
            classify_failure(Some(1), "write failed: No space left on device"),
            FailureKind::DiskFull
        );
        let prog = Path::new("Game.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        store.record_failure(prog, "wine:wine", Some(1), "Permission denied", 7);
        let (back, skipped) = FailureStore::parse(&store.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(back.records()[0].kind, FailureKind::PermissionDenied);
    }

    #[test]
    fn dominant_signature_groups_recurring_error() {
        let prog = Path::new("Game.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        for i in 0..3 {
            store.record_failure(prog, "wine:wine", Some(1), "Library A.dll not found", i);
        }
        store.record_failure(prog, "wine:wine", Some(1), "something else entirely", 9);
        let (sig, n) = store.dominant_signature(prog, "wine:wine").unwrap();
        assert_eq!(n, 3);
        assert!(sig.contains("not found"), "{sig}");
        assert!(store.dominant_signature(prog, "proton:P").is_none());
    }

    #[test]
    fn recording_is_opt_in_with_per_program_exclusion() {
        let prog = Path::new("/games/Game.exe");
        let mut store = FailureStore::new();
        assert_eq!(store.consent(), LearningConsent::Off);
        assert_eq!(
            store.record_failure(prog, "wine:wine", Some(1), "Library A.dll not found", 1),
            None
        );
        assert!(!store.record_success(prog, "wine:wine"));
        assert!(store.records().is_empty());
        store.set_consent(LearningConsent::On);
        assert!(store
            .record_failure(prog, "wine:wine", Some(1), "Library A.dll not found", 2)
            .is_some());
        // Exclusion wins over consent, for this program only.
        assert!(store.exclude_program(prog));
        assert!(!store.exclude_program(prog));
        assert_eq!(
            store.record_failure(prog, "wine:wine", Some(1), "Library A.dll not found", 3),
            None
        );
        assert!(store
            .record_failure(
                Path::new("/games/Other.exe"),
                "wine:wine",
                Some(1),
                "Library A.dll not found",
                3
            )
            .is_some());
        assert!(store.include_program(prog));
        assert!(store.recording_allowed(prog));
        // Consent + exclusions persist; revoking stops recording
        // but does not erase history on its own.
        store.exclude_program(Path::new("/games/Other.exe"));
        let (back, skipped) = FailureStore::parse(&store.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(back.consent(), LearningConsent::On);
        assert!(back.is_excluded(Path::new("other.exe")));
        let mut back = back;
        back.set_consent(LearningConsent::Off);
        assert_eq!(back.records().len(), 2);
    }

    #[test]
    fn pre_consent_files_parse_with_recording_off() {
        let text = "# crabby-compat failure learning v1\n\
                    F\tgame.exe\twine:wine\tmissing-dll\t42\tlibrary a.dll not found\n\
                    S\tgame.exe\twine:wine\t2\n";
        let (mut store, skipped) = FailureStore::parse(text);
        assert_eq!(skipped, 0);
        assert_eq!(store.consent(), LearningConsent::Off);
        assert_eq!(store.failures_for(Path::new("Game.exe"), "wine:wine"), 1);
        assert_eq!(
            store.record_failure(Path::new("Game.exe"), "wine:wine", Some(1), "x", 1),
            None
        );
    }

    #[test]
    fn forget_and_prune_erase_history() {
        let game = Path::new("/games/Game.exe");
        let other = Path::new("/games/Other.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        store.record_failure(game, "wine:wine", Some(1), "Library A.dll not found", 100);
        store.record_failure(game, "wine:wine", Some(1), "Library A.dll not found", 200);
        store.record_failure(other, "wine:wine", Some(1), "Library A.dll not found", 300);
        store.record_success(game, "proton:P");
        assert_eq!(store.prune_older_than(200), 1);
        assert_eq!(store.records().len(), 2);
        assert_eq!(store.forget_program(game), (1, 1));
        assert_eq!(store.failures_for(game, "wine:wine"), 0);
        assert_eq!(store.successes_for(game, "proton:P"), 0);
        assert_eq!(store.failures_for(other, "wine:wine"), 1);
        assert_eq!(store.forget_all(), (1, 0));
        assert!(store.records().is_empty());
        // Erasing does not change consent.
        assert_eq!(store.consent(), LearningConsent::On);
    }

    #[test]
    fn store_file_round_trip_and_refusals() {
        let dir = std::env::temp_dir().join(format!("crabby-learn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.txt");
        // Missing file: fresh store, consent off, existed=false.
        let (store, skipped, existed) = load_store_file(&path).unwrap();
        assert!(!existed && skipped == 0);
        assert_eq!(store.consent(), LearningConsent::Off);
        // Save + reload preserves consent, exclusion, history.
        let mut store = FailureStore::with_consent(LearningConsent::On);
        store.exclude_program(Path::new("/games/Work.exe"));
        store.record_failure(
            Path::new("/games/Game.exe"),
            "wine:wine",
            Some(1),
            "Library A.dll not found",
            100,
        );
        store.record_success(Path::new("/games/Game.exe"), "proton:P");
        save_store_file(&path, &store).unwrap();
        let (loaded, skipped, existed) = load_store_file(&path).unwrap();
        assert!(existed && skipped == 0);
        assert_eq!(loaded.consent(), LearningConsent::On);
        assert!(loaded.is_excluded(Path::new("work.exe")));
        assert_eq!(loaded.records().len(), 1);
        assert_eq!(loaded.success_entries(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Oversized file refused, not partially parsed.
        std::fs::write(&path, vec![b'x'; (MAX_STORE_BYTES + 1) as usize]).unwrap();
        assert!(load_store_file(&path).is_err());
        // Symlinked target refused on save; target untouched.
        #[cfg(unix)]
        {
            let real = dir.join("real.txt");
            std::fs::write(&real, "keep me").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(save_store_file(&link, &store).is_err());
            assert_eq!(std::fs::read_to_string(&real).unwrap(), "keep me");
        }
        // Directory target refused.
        assert!(save_store_file(&dir, &store).is_err());
        // A foreign file at the predictable temp path fails
        // create_new and must survive the failed save untouched
        // (cleanup removes only a temp this call created).
        let target = dir.join("other.txt");
        let tmp = dir.join(format!(".other.txt.tmp-{}", std::process::id()));
        std::fs::write(&tmp, "foreign sentinel").unwrap();
        assert!(save_store_file(&target, &store).is_err());
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "foreign sentinel");
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_fields_cannot_forge_consent_or_records() {
        // A program name carrying a forged consent + exclusion
        // payload: escaped on write, exact on read, and the real
        // consent (off) is not overridden by the forgery.
        let hostile = Path::new("/games/evil\nC\ton\nX\tvictim.exe");
        let mut store = FailureStore::new();
        assert!(store.exclude_program(hostile));
        let text = store.to_text();
        assert_eq!(text.lines().filter(|l| l.starts_with("C\t")).count(), 1);
        assert_eq!(text.lines().filter(|l| l.starts_with("X\t")).count(), 1);
        let (back, skipped) = FailureStore::parse(&text);
        assert_eq!(skipped, 0);
        assert_eq!(back.consent(), LearningConsent::Off);
        assert_eq!(back.excluded_programs(), store.excluded_programs());
        assert!(!back.is_excluded(Path::new("victim.exe")));

        // Tab/newline/backslash in program + success/failure
        // fields round-trip exactly instead of splitting fields.
        let prog = Path::new("/games/a\tb\\c.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        store.record_failure(prog, "proton:P\\9", Some(1), "Library A.dll not found", 5);
        store.record_success(prog, "wine:wine");
        let (back, skipped) = FailureStore::parse(&store.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(back.records(), store.records());
        assert_eq!(back.successes(), store.successes());
    }

    #[test]
    fn control_chars_in_runtime_id_are_not_recorded() {
        let prog = Path::new("Game.exe");
        let mut store = FailureStore::with_consent(LearningConsent::On);
        for bad in ["wine\nC\ton", "wine\twine", "wine\rx", "wine\u{7}"] {
            assert_eq!(
                store.record_failure(prog, bad, Some(1), "Library A.dll not found", 1),
                None,
                "{bad:?}"
            );
            assert!(!store.record_success(prog, bad), "{bad:?}");
        }
        assert!(store.records().is_empty());
        assert_eq!(store.success_entries(), 0);
    }
    #[test]
    fn proof31_unknown_escapes_skip_not_rewrite_identity() {
        // `\q` is not an escape esc() can emit: loose decoding
        // rewrote bad\qprog.exe -> badqprog.exe, a different
        // program identity. Every line kind must skip+count.
        let text = "X\tbad\\qprog.exe\n\
                    F\tbad\\qprog.exe\twine:wine\tcrash\t7\tsig\n\
                    S\tbad\\qprog.exe\twine:wine\t3\n\
                    X\ttrail\\\n\
                    X\tgood.exe\n";
        let (store, skipped) = FailureStore::parse(text);
        assert_eq!(skipped, 4, "{store:?}");
        assert_eq!(store.excluded_programs(), &["good.exe".to_string()]);
        assert!(store.records().is_empty());
        assert_eq!(store.success_entries(), 0);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_runtime_id_format_chars_refused() {
        assert!(!runtime_id_ok("proton\u{202e}9"));
        assert!(runtime_id_ok("proton:Proton 9.0"));
        assert!(runtime_id_ok("proton:GE-Proton9-20"));
    }
}
