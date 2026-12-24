//! Per-app compatibility profiles.
//!
//! A profile pins how one Windows program should be launched:
//! runtime choice, prefix, DXVK/VKD3D/esync/fsync, DLL overrides,
//! extra env, extra args, Windows version, and a Wine virtual
//! desktop. Fields are tri-state (`Option<bool>`): unset means
//! "inherit", so a global default, a filename profile, and an
//! exact-path profile layer without an explicit off being confused
//! with "not mentioned".
//!
//! Resolution is explainable: [`ProfileStore::resolve`] returns the
//! effective settings plus a provenance line per decision, in the
//! same spirit as failure learning's recommendation reasons.
//! Profiles persist as local text; applying one only mutates a
//! [`LaunchRequest`] — execution stays a dry-run plan.

use crate::launch::{DesktopSpec, LaunchRequest, RuntimeChoice};
use crate::learning::program_key;
use crate::textfmt::{
    esc, open_store_file, parse_tri, refuse_symlinked_store_parent, tri, unesc_strict,
};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DllMode {
    Native,
    Builtin,
    NativeThenBuiltin,
    BuiltinThenNative,
    Disabled,
}

impl DllMode {
    /// Token used in `WINEDLLOVERRIDES` (`d3d11=n,b` etc.).
    pub fn token(self) -> &'static str {
        match self {
            Self::Native => "n",
            Self::Builtin => "b",
            Self::NativeThenBuiltin => "n,b",
            Self::BuiltinThenNative => "b,n",
            Self::Disabled => "",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Builtin => "builtin",
            Self::NativeThenBuiltin => "native, builtin",
            Self::BuiltinThenNative => "builtin, native",
            Self::Disabled => "disabled",
        }
    }
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "n" => Some(Self::Native),
            "b" => Some(Self::Builtin),
            "n,b" => Some(Self::NativeThenBuiltin),
            "b,n" => Some(Self::BuiltinThenNative),
            "" => Some(Self::Disabled),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DllOverride {
    /// DLL base name without extension, e.g. `d3d11`.
    pub dll: String,
    pub mode: DllMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsVersion {
    Win11,
    Win10,
    Win81,
    Win7,
    WinXp,
}

impl WindowsVersion {
    /// Value Wine stores in `[Software\\Wine] "Version"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Win11 => "win11",
            Self::Win10 => "win10",
            Self::Win81 => "win81",
            Self::Win7 => "win7",
            Self::WinXp => "winxp",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Win11 => "Windows 11",
            Self::Win10 => "Windows 10",
            Self::Win81 => "Windows 8.1",
            Self::Win7 => "Windows 7",
            Self::WinXp => "Windows XP",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "win11" => Some(Self::Win11),
            "win10" => Some(Self::Win10),
            "win81" => Some(Self::Win81),
            "win7" => Some(Self::Win7),
            "winxp" => Some(Self::WinXp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileMatch {
    /// Full program path (compared case-insensitively, Windows-style).
    ExactPath(String),
    /// File name only, e.g. `game.exe` — follows the program
    /// wherever it is installed.
    FileName(String),
    /// Extension without dot, e.g. `msi`.
    Extension(String),
}

impl ProfileMatch {
    fn specificity(&self) -> u8 {
        match self {
            Self::ExactPath(_) => 3,
            Self::FileName(_) => 2,
            Self::Extension(_) => 1,
        }
    }
    fn matches(&self, program: &Path) -> bool {
        match self {
            Self::ExactPath(p) => program.to_string_lossy().eq_ignore_ascii_case(p),
            Self::FileName(name) => program_key(program) == name.to_ascii_lowercase(),
            Self::Extension(ext) => program
                .extension()
                .map(|e| e.to_string_lossy().eq_ignore_ascii_case(ext))
                .unwrap_or(false),
        }
    }
    fn describe(&self) -> String {
        match self {
            Self::ExactPath(p) => format!("exact path {p}"),
            Self::FileName(n) => format!("file name {n}"),
            Self::Extension(e) => format!("extension .{e}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileRuntime {
    Auto,
    ProtonOnly,
    WineOnly,
    ById(String),
}

impl ProfileRuntime {
    fn to_choice(&self) -> RuntimeChoice {
        match self {
            Self::Auto => RuntimeChoice::Auto,
            Self::ProtonOnly => RuntimeChoice::ProtonOnly,
            Self::WineOnly => RuntimeChoice::WineOnly,
            Self::ById(id) => RuntimeChoice::ById(id.clone()),
        }
    }
    fn as_text(&self) -> String {
        match self {
            Self::Auto => "auto".into(),
            Self::ProtonOnly => "proton".into(),
            Self::WineOnly => "wine".into(),
            Self::ById(id) => format!("id:{id}"),
        }
    }
    fn from_text(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "proton" => Some(Self::ProtonOnly),
            "wine" => Some(Self::WineOnly),
            other => other
                .strip_prefix("id:")
                .map(|id| Self::ById(id.to_string())),
        }
    }
}

/// The inheritable settings shared by the global default layer and
/// each per-app profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompatSettings {
    pub runtime: Option<ProfileRuntime>,
    /// Managed prefix id (see `prefix::PrefixRegistry`).
    pub prefix_id: Option<String>,
    pub dxvk: Option<bool>,
    pub vkd3d: Option<bool>,
    pub esync: Option<bool>,
    pub fsync: Option<bool>,
    pub dll_overrides: Vec<DllOverride>,
    pub env: Vec<(String, String)>,
    pub args: Vec<String>,
    pub windows_version: Option<WindowsVersion>,
    /// Wine virtual desktop `(width, height)`.
    pub virtual_desktop: Option<(u32, u32)>,
}

impl CompatSettings {
    /// Overlay `over` on `self`: set fields win, DLL overrides and
    /// env merge by key, args append.
    fn overlay(&mut self, over: &CompatSettings) {
        if over.runtime.is_some() {
            self.runtime = over.runtime.clone();
        }
        if over.prefix_id.is_some() {
            self.prefix_id = over.prefix_id.clone();
        }
        if over.dxvk.is_some() {
            self.dxvk = over.dxvk;
        }
        if over.vkd3d.is_some() {
            self.vkd3d = over.vkd3d;
        }
        if over.esync.is_some() {
            self.esync = over.esync;
        }
        if over.fsync.is_some() {
            self.fsync = over.fsync;
        }
        for o in &over.dll_overrides {
            // DLL names are case-insensitive (apply drops
            // case-variant duplicates): a profile override for
            // GDLL0 must replace the global gdll0, not ride
            // behind it and be dropped as the duplicate.
            match self
                .dll_overrides
                .iter_mut()
                .find(|d| d.dll.eq_ignore_ascii_case(&o.dll))
            {
                Some(existing) => {
                    existing.dll = o.dll.clone();
                    existing.mode = o.mode;
                }
                None => self.dll_overrides.push(o.clone()),
            }
        }
        for (k, v) in &over.env {
            match self.env.iter_mut().find(|(ek, _)| ek == k) {
                Some(existing) => existing.1 = v.clone(),
                None => self.env.push((k.clone(), v.clone())),
            }
        }
        self.args.extend(over.args.iter().cloned());
        // Each layer validates alone, but the resolved union
        // can exceed the caps apply enforces: trim here,
        // dropping earliest global entries, so the specific
        // profile entries survive instead of being truncated
        // behind global ones at apply time.
        while self.env.len() > MAX_PROFILE_ENV {
            let pos = self
                .env
                .iter()
                .position(|(k, _)| !over.env.iter().any(|(ok, _)| ok == k))
                .unwrap_or(0);
            self.env.remove(pos);
        }
        while self.dll_overrides.len() > MAX_PROFILE_DLL_OVERRIDES {
            let pos = self
                .dll_overrides
                .iter()
                .position(|d| {
                    !over
                        .dll_overrides
                        .iter()
                        .any(|o| o.dll.eq_ignore_ascii_case(&d.dll))
                })
                .unwrap_or(0);
            self.dll_overrides.remove(pos);
        }
        if self.args.len() > MAX_PROFILE_ARGS {
            let excess = self.args.len() - MAX_PROFILE_ARGS;
            self.args.drain(..excess);
        }
        if over.windows_version.is_some() {
            self.windows_version = over.windows_version;
        }
        if over.virtual_desktop.is_some() {
            self.virtual_desktop = over.virtual_desktop;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppProfile {
    pub id: String,
    pub name: String,
    pub matcher: ProfileMatch,
    pub settings: CompatSettings,
    pub notes: String,
}

/// Count caps for a settings block, aligned with the launch
/// plan's extra-env cap and argument preflight so a profile that
/// validates here is never silently truncated at plan time.
/// Env reserves one extra-env slot for the rendered
/// `WINEDLLOVERRIDES` entry.
/// Cap on per-app profiles in one store, so a hostile or
/// corrupted store file cannot materialize an unbounded
/// profile list (the file itself is also byte-capped).
pub const MAX_PROFILES: usize = 256;
pub const MAX_PROFILE_ENV: usize = crate::launch::MAX_EXTRA_ENV - 1;
pub const MAX_PROFILE_ARGS: usize = 256;
pub const MAX_PROFILE_DLL_OVERRIDES: usize = 64;

/// A DLL override base name: `d3d11`, never `d3d11.dll`, and never
/// anything that could inject a second `WINEDLLOVERRIDES` entry
/// (`;`, `=`, whitespace, path separators are all excluded by the
/// character set). Shared with the launch builder's
/// `WINEDLLOVERRIDES` grammar check.
pub(crate) fn dll_name_allowed(dll: &str) -> bool {
    !dll.is_empty()
        && dll.len() <= 64
        && dll
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !dll.starts_with(['.', '-'])
        && !dll.ends_with(['.', '-'])
        && !dll.contains("..")
        && !dll.to_ascii_lowercase().ends_with(".dll")
}

fn arg_allowed(arg: &str) -> bool {
    arg.len() <= 8192 && !arg.contains('\0')
}

/// Validation errors for a profile/settings block. Env keys follow
/// the launch plan's allowlist shape (uppercase, no loader or
/// plan-owned keys); the launch builder still re-checks at plan
/// time, and `apply_to_request` re-validates because a parsed
/// store never passed through `ProfileStore::add`.
pub fn validate_settings(settings: &CompatSettings) -> Vec<String> {
    let mut errors = Vec::new();
    if settings.dll_overrides.len() > MAX_PROFILE_DLL_OVERRIDES {
        errors.push(format!(
            "{} DLL overrides, cap is {MAX_PROFILE_DLL_OVERRIDES}",
            settings.dll_overrides.len()
        ));
    }
    // Duplicate DLL/env keys are warning-level (copy/status
    // layers report them; apply drops later duplicates), but
    // an empty/control pinned-prefix or runtime id can never
    // resolve and is a validation error.
    // Ids are identifiers (`pfx-1`, `proton:Proton 9.0`),
    // never paths: separators or format characters can
    // never resolve and only spoof status output.
    let id_bad = |id: &str| {
        id.is_empty()
            || id.len() > 128
            || id.chars().any(|c| {
                c.is_control() || matches!(c, '/' | '\\') || crate::textfmt::is_format_char(c)
            })
    };
    if let Some(id) = &settings.prefix_id {
        if id_bad(id) {
            errors.push(
                "pinned prefix id must be 1..=128 bytes without separators or controls".into(),
            );
        }
    }
    if let Some(ProfileRuntime::ById(id)) = &settings.runtime {
        if id_bad(id) {
            errors.push("runtime id must be 1..=128 bytes without separators or controls".into());
        }
    }
    for o in &settings.dll_overrides {
        if !dll_name_allowed(&o.dll) {
            errors.push(format!(
                "DLL override {:?} must be a base name like d3d11 (no .dll suffix)",
                o.dll
            ));
        }
    }
    if settings.env.len() > MAX_PROFILE_ENV {
        errors.push(format!(
            "{} env entries, cap is {MAX_PROFILE_ENV}",
            settings.env.len()
        ));
    }
    for (k, v) in &settings.env {
        // Same allowlist the launch builder enforces, so a profile
        // cannot validate clean here and be dropped at plan time
        // (or vice versa).
        if !crate::launch::env_key_allowed(k) {
            errors.push(format!("env key {k:?} is not allowed in a profile"));
        } else if !crate::launch::env_value_allowed(v) {
            errors.push(format!(
                "env value for {k} contains NUL/newline or exceeds 4096 bytes"
            ));
        }
    }
    if settings.args.len() > MAX_PROFILE_ARGS {
        errors.push(format!(
            "{} launch args, cap is {MAX_PROFILE_ARGS}",
            settings.args.len()
        ));
    }
    for arg in &settings.args {
        if !arg_allowed(arg) {
            errors.push("launch arg exceeds 8192 bytes or contains NUL".into());
            break;
        }
    }
    if let Some((w, h)) = settings.virtual_desktop {
        if !(320..=7680).contains(&w) || !(200..=4320).contains(&h) {
            errors.push(format!(
                "virtual desktop {w}x{h} is outside 320x200..7680x4320"
            ));
        }
    }
    errors
}

/// Effective settings after layering, with provenance.
#[derive(Clone, Debug)]
pub struct ResolvedProfile {
    /// Winning per-app profile id, when one matched.
    pub profile_id: Option<String>,
    pub settings: CompatSettings,
    pub provenance: Vec<String>,
}

/// Header-field bounds shared by `add`, `parse`, and save
/// re-validation: ids/names/patterns/notes are identifiers
/// and labels, never unbounded free text (a 1 MiB store line
/// must not become a 1 MiB profile name rendered everywhere).
fn profile_header_error(profile: &AppProfile) -> Option<String> {
    let pattern = match &profile.matcher {
        ProfileMatch::ExactPath(s) | ProfileMatch::FileName(s) | ProfileMatch::Extension(s) => s,
    };
    // Matcher shapes that can never match are dead profiles:
    // an extension pattern is the bare extension (no dot, no
    // separator), a file-name pattern is one base name.
    let matcher_bad = match &profile.matcher {
        ProfileMatch::Extension(ext) => {
            ext.is_empty()
                || !ext
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
        }
        // A separator in a file-name pattern is warning-level
        // (status layer); "."/".." can never be a program name.
        ProfileMatch::FileName(name) => name.is_empty() || name == "." || name == "..",
        ProfileMatch::ExactPath(_) => false,
    };
    // Id/name may carry spaces/tabs/newlines by design (the
    // store escapes them, display layers escape them), but
    // bidi/format characters only spoof identity in every
    // rendering, including Debug/provenance lines.
    if profile.id.is_empty()
        || profile.id.len() > 128
        || profile.id.chars().any(crate::textfmt::is_format_char)
    {
        Some("profile id must be 1..=128 bytes without bidi/format characters".into())
    } else if profile.name.len() > 256 || profile.name.chars().any(crate::textfmt::is_format_char) {
        Some(format!(
            "profile {:?} name exceeds 256 bytes or contains bidi/format characters",
            profile.id
        ))
    } else if pattern.is_empty() || pattern.len() > 4096 {
        Some(format!(
            "profile {:?} match pattern must be 1..=4096 bytes",
            profile.id
        ))
    } else if profile.notes.len() > 4096 {
        Some(format!("profile {:?} notes exceed 4096 bytes", profile.id))
    } else if matcher_bad {
        Some(format!(
            "profile {:?} match pattern can never match a program",
            profile.id
        ))
    } else {
        None
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProfileStore {
    pub global: CompatSettings,
    profiles: Vec<AppProfile>,
}

impl ProfileStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn profiles(&self) -> &[AppProfile] {
        &self.profiles
    }

    pub fn add(&mut self, profile: AppProfile) -> Result<(), String> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!(
                "profile store is full ({MAX_PROFILES} profiles); remove one first"
            ));
        }
        if let Some(err) = profile_header_error(&profile) {
            return Err(err);
        }
        if self.profiles.iter().any(|p| p.id == profile.id) {
            return Err(format!("profile id {:?} already exists", profile.id));
        }
        let errors = validate_settings(&profile.settings);
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        self.profiles.push(profile);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Option<AppProfile> {
        let pos = self.profiles.iter().position(|p| p.id == id)?;
        Some(self.profiles.remove(pos))
    }

    /// Layer global defaults under the most specific matching
    /// profile (exact path > file name > extension). Ties keep the
    /// earliest-added profile, and provenance says so.
    pub fn resolve(&self, program: &Path) -> ResolvedProfile {
        let mut settings = self.global.clone();
        let mut provenance = vec!["global defaults".to_string()];
        // Most specific matcher wins; ties keep the earliest-added
        // profile. (`Iterator::max_by_key` returns the *last*
        // maximum, so fold manually with a strict comparison.)
        let mut winner: Option<&AppProfile> = None;
        for p in self.profiles.iter().filter(|p| p.matcher.matches(program)) {
            let better = match winner {
                None => true,
                Some(w) => p.matcher.specificity() > w.matcher.specificity(),
            };
            if better {
                winner = Some(p);
            }
        }
        let profile_id = match winner {
            Some(p) => {
                settings.overlay(&p.settings);
                provenance.push(format!(
                    "profile {:?} ({}) overlaid",
                    p.name,
                    p.matcher.describe()
                ));
                Some(p.id.clone())
            }
            None => {
                provenance.push("no per-app profile matched".into());
                None
            }
        };
        ResolvedProfile {
            profile_id,
            settings,
            provenance,
        }
    }

    // -------------------------------------------------- persistence
    // `G` = global settings, `A` = app profile header, followed by
    // setting lines scoped to the most recent header:
    //   runtime/prefix/dxvk/... as `K\tkey\tvalue`
    //   `D\tdll\tmode-token`, `E\tKEY\tvalue`, `R\targ`
    // Fields are escaped (see textfmt); corrupt lines are counted.

    fn settings_lines(out: &mut String, s: &CompatSettings) {
        if let Some(r) = &s.runtime {
            out.push_str(&format!("K\truntime\t{}\n", esc(&r.as_text())));
        }
        if let Some(p) = &s.prefix_id {
            out.push_str(&format!("K\tprefix\t{}\n", esc(p)));
        }
        for (key, v) in [
            ("dxvk", s.dxvk),
            ("vkd3d", s.vkd3d),
            ("esync", s.esync),
            ("fsync", s.fsync),
        ] {
            if v.is_some() {
                out.push_str(&format!("K\t{key}\t{}\n", tri(v)));
            }
        }
        if let Some(w) = s.windows_version {
            out.push_str(&format!("K\twindows\t{}\n", w.as_str()));
        }
        if let Some((w, h)) = s.virtual_desktop {
            out.push_str(&format!("K\tdesktop\t{w}x{h}\n"));
        }
        for o in &s.dll_overrides {
            out.push_str(&format!("D\t{}\t{}\n", esc(&o.dll), o.mode.token()));
        }
        for (k, v) in &s.env {
            out.push_str(&format!("E\t{}\t{}\n", esc(k), esc(v)));
        }
        for a in &s.args {
            out.push_str(&format!("R\t{}\n", esc(a)));
        }
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby-compat profiles v1\nG\n");
        Self::settings_lines(&mut out, &self.global);
        for p in &self.profiles {
            let (kind, pattern) = match &p.matcher {
                ProfileMatch::ExactPath(s) => ("path", s),
                ProfileMatch::FileName(s) => ("name", s),
                ProfileMatch::Extension(s) => ("ext", s),
            };
            out.push_str(&format!(
                "A\t{}\t{}\t{}\t{}\t{}\n",
                esc(&p.id),
                esc(&p.name),
                kind,
                esc(pattern),
                esc(&p.notes)
            ));
            Self::settings_lines(&mut out, &p.settings);
        }
        out
    }

    pub fn parse(text: &str) -> (Self, usize) {
        #[derive(Clone, Copy, PartialEq)]
        enum Section {
            None,
            Global,
            Profile(usize),
            /// A corrupt/duplicate/over-cap header: its setting
            /// lines are skipped and counted, never leaked into
            /// the previous section (global or another profile).
            Dead,
        }
        let mut store = Self::new();
        let mut skipped = 0usize;
        let mut current = Section::None;
        let mut seen_global = false;
        // Scalar/keyed lines already seen in the current
        // section: a duplicate K/D/E line is corruption counted
        // as skipped (first value wins), never a silent
        // last-wins overwrite of runtime/prefix/DLL/env.
        let mut seen_keys: Vec<String> = Vec::new();
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["G"] => {
                    seen_keys.clear();
                    if seen_global {
                        // A second global section is corruption,
                        // not a silent overwrite/append.
                        skipped += 1;
                        current = Section::Dead;
                    } else {
                        seen_global = true;
                        current = Section::Global;
                    }
                }
                ["A", id, name, kind, pattern, notes] => {
                    seen_keys.clear();
                    let matcher = match (*kind, unesc_strict(pattern)) {
                        ("path", Some(pattern)) => Some(ProfileMatch::ExactPath(pattern)),
                        ("name", Some(pattern)) => Some(ProfileMatch::FileName(pattern)),
                        ("ext", Some(pattern)) => Some(ProfileMatch::Extension(pattern)),
                        _ => None,
                    };
                    let profile = match (
                        matcher,
                        unesc_strict(id),
                        unesc_strict(name),
                        unesc_strict(notes),
                    ) {
                        (Some(matcher), Some(id), Some(name), Some(notes)) => Some(AppProfile {
                            id,
                            name,
                            matcher,
                            settings: CompatSettings::default(),
                            notes,
                        }),
                        _ => None,
                    };
                    match profile {
                        Some(profile)
                            if store.profiles.len() < MAX_PROFILES
                                && profile_header_error(&profile).is_none()
                                && !store.profiles.iter().any(|p| p.id == profile.id) =>
                        {
                            store.profiles.push(profile);
                            current = Section::Profile(store.profiles.len() - 1);
                        }
                        _ => {
                            skipped += 1;
                            current = Section::Dead;
                        }
                    }
                }
                ["K", key, value] | ["D", key, value] | ["E", key, value] => {
                    // DLL and env keys are case-insensitive on
                    // Windows; scalar keys are exact.
                    // A D/E key with a non-canonical escape is
                    // corrupt: skip without consuming the
                    // duplicate slot a later valid line needs.
                    let decoded_key = if f[0] == "K" {
                        Some((*key).to_string())
                    } else {
                        unesc_strict(key)
                    };
                    let Some(decoded_key) = decoded_key else {
                        skipped += 1;
                        continue;
                    };
                    let identity = if f[0] == "K" {
                        format!("K\t{key}")
                    } else {
                        format!("{}\t{}", f[0], decoded_key.to_ascii_lowercase())
                    };
                    if seen_keys.contains(&identity) {
                        skipped += 1;
                        continue;
                    }
                    seen_keys.push(identity);
                    let settings = match current {
                        Section::Global => &mut store.global,
                        Section::Profile(i) => &mut store.profiles[i].settings,
                        Section::None | Section::Dead => {
                            skipped += 1;
                            continue;
                        }
                    };
                    // Per-section count caps at parse time: an
                    // over-cap list is skipped line by line and
                    // counted, never materialized whole for
                    // resolve/apply to clone and scan.
                    let over_cap = match f[0] {
                        "D" => settings.dll_overrides.len() >= MAX_PROFILE_DLL_OVERRIDES,
                        "E" => settings.env.len() >= MAX_PROFILE_ENV,
                        _ => false,
                    };
                    if over_cap {
                        skipped += 1;
                        continue;
                    }
                    let ok = match (f[0], *key) {
                        ("K", "runtime") => unesc_strict(value)
                            .and_then(|v| ProfileRuntime::from_text(&v))
                            .map(|r| settings.runtime = Some(r))
                            .is_some(),
                        ("K", "prefix") => match unesc_strict(value) {
                            Some(prefix_id) => {
                                settings.prefix_id = Some(prefix_id);
                                true
                            }
                            None => false,
                        },
                        ("K", "dxvk") => parse_tri(value).map(|v| settings.dxvk = v).is_some(),
                        ("K", "vkd3d") => parse_tri(value).map(|v| settings.vkd3d = v).is_some(),
                        ("K", "esync") => parse_tri(value).map(|v| settings.esync = v).is_some(),
                        ("K", "fsync") => parse_tri(value).map(|v| settings.fsync = v).is_some(),
                        ("K", "windows") => WindowsVersion::from_str(value)
                            .map(|w| settings.windows_version = Some(w))
                            .is_some(),
                        ("K", "desktop") => match value.split_once('x') {
                            Some((w, h)) => match (w.parse(), h.parse()) {
                                (Ok(w), Ok(h)) => {
                                    settings.virtual_desktop = Some((w, h));
                                    true
                                }
                                _ => false,
                            },
                            None => false,
                        },
                        ("D", _) => DllMode::from_token(value)
                            .map(|mode| {
                                settings.dll_overrides.push(DllOverride {
                                    dll: decoded_key.clone(),
                                    mode,
                                })
                            })
                            .is_some(),
                        ("E", _) => match unesc_strict(value) {
                            Some(env_value) => {
                                settings.env.push((decoded_key.clone(), env_value));
                                true
                            }
                            None => false,
                        },
                        _ => false,
                    };
                    if !ok {
                        skipped += 1;
                    }
                }
                ["R", arg] => {
                    let settings = match current {
                        Section::Global => &mut store.global,
                        Section::Profile(i) => &mut store.profiles[i].settings,
                        Section::None | Section::Dead => {
                            skipped += 1;
                            continue;
                        }
                    };
                    match unesc_strict(arg) {
                        Some(arg) if settings.args.len() < MAX_PROFILE_ARGS => {
                            settings.args.push(arg);
                        }
                        _ => skipped += 1,
                    }
                }
                _ => skipped += 1,
            }
        }
        (store, skipped)
    }
}

/// Apply resolved settings to a launch request. Returns notes for
/// settings that cannot be expressed in the request (the caller
/// surfaces them; nothing is silently dropped).
///
/// Settings are re-validated here, item by item: a parsed or
/// hand-built store never passed `ProfileStore::add`, so an
/// injected DLL name (`d3d11=n;evil`), a loader env key, or an
/// over-cap list must be dropped with a note rather than ride
/// into `WINEDLLOVERRIDES` / extra env / argv. Valid items in the
/// same block still apply.
pub fn apply_to_request(resolved: &ResolvedProfile, req: &mut LaunchRequest) -> Vec<String> {
    let s = &resolved.settings;
    let mut notes = Vec::new();
    if let Some(runtime) = &s.runtime {
        match runtime {
            ProfileRuntime::ById(id)
                if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) =>
            {
                notes.push("dropped profile runtime with invalid id".into());
            }
            _ => req.choice = runtime.to_choice(),
        }
    }
    if let Some(v) = s.dxvk {
        req.dxvk = v;
    }
    if let Some(v) = s.vkd3d {
        req.vkd3d = v;
    }
    if let Some(v) = s.esync {
        req.esync = v;
    }
    if let Some(v) = s.fsync {
        req.fsync = v;
    }
    let mut overrides: Vec<String> = Vec::new();
    let mut dropped_dll = 0usize;
    let mut first_dropped_dll: Option<String> = None;
    for o in &s.dll_overrides {
        if overrides.len() >= MAX_PROFILE_DLL_OVERRIDES {
            notes.push(format!(
                "dropped DLL overrides past the {MAX_PROFILE_DLL_OVERRIDES} cap"
            ));
            break;
        }
        if dll_name_allowed(&o.dll)
            && overrides.iter().any(|r: &String| {
                r.split('=')
                    .next()
                    .is_some_and(|d| d.eq_ignore_ascii_case(&o.dll))
            })
        {
            notes.push(format!("dropped duplicate DLL override {:?}", o.dll));
        } else if dll_name_allowed(&o.dll) {
            overrides.push(format!("{}={}", o.dll, o.mode.token()));
        } else {
            // Counted, not noted per item: a hand-built store
            // with a flood of invalid entries must not expand
            // into a flood of notes. The first offender is
            // named (truncated) so the note stays actionable.
            dropped_dll += 1;
            if first_dropped_dll.is_none() {
                first_dropped_dll = Some(o.dll.chars().take(64).collect());
            }
        }
    }
    if dropped_dll > 0 {
        notes.push(format!(
            "dropped {dropped_dll} invalid DLL override(s) (first: {:?}): \
             must be base names like d3d11",
            first_dropped_dll.unwrap_or_default()
        ));
    }
    if !overrides.is_empty() {
        req.extra_env
            .push(("WINEDLLOVERRIDES".into(), overrides.join(";")));
    }
    let mut env_applied = 0usize;
    let mut dropped_env = 0usize;
    let mut first_dropped_env: Option<String> = None;
    for (k, v) in &s.env {
        if env_applied >= MAX_PROFILE_ENV {
            notes.push(format!(
                "dropped profile env past the {MAX_PROFILE_ENV}-entry cap"
            ));
            break;
        }
        if !crate::launch::env_key_allowed(k) || !crate::launch::env_value_allowed(v) {
            // Values are never echoed in notes (env can carry
            // secrets); drops are counted in one summary note
            // naming only the first key (truncated), rather
            // than one note per entry.
            dropped_env += 1;
            if first_dropped_env.is_none() {
                first_dropped_env = Some(k.chars().take(64).collect());
            }
        } else if req.extra_env.iter().any(|(ek, _)| ek == k) {
            notes.push(format!("dropped duplicate profile env key {k:?}"));
        } else {
            req.extra_env.push((k.clone(), v.clone()));
            env_applied += 1;
        }
    }
    if dropped_env > 0 {
        notes.push(format!(
            "dropped {dropped_env} profile env entr{} (first key: {:?}): key not allowed \
             or value contains NUL/newline or exceeds 4096 bytes",
            if dropped_env == 1 { "y" } else { "ies" },
            first_dropped_env.unwrap_or_default()
        ));
    }
    let mut args: Vec<String> = Vec::new();
    let mut dropped_args = 0usize;
    for arg in &s.args {
        if args.len() >= MAX_PROFILE_ARGS {
            notes.push(format!(
                "dropped profile args past the {MAX_PROFILE_ARGS} cap"
            ));
            break;
        }
        if arg_allowed(arg) {
            args.push(arg.clone());
        } else {
            dropped_args += 1;
        }
    }
    if dropped_args > 0 {
        notes.push(format!(
            "dropped {dropped_args} profile arg(s): exceeds 8192 bytes or contains NUL"
        ));
    }
    if !args.is_empty() {
        args.extend(req.args.iter().cloned());
        req.args = args;
    }
    if let Some((w, h)) = s.virtual_desktop {
        if (320..=7680).contains(&w) && (200..=4320).contains(&h) {
            req.desktop = Some(DesktopSpec {
                name: "crabby".into(),
                width: w,
                height: h,
            });
        } else {
            notes.push(format!(
                "dropped virtual desktop {w}x{h}: outside 320x200..7680x4320"
            ));
        }
    }
    if let Some(w) = s.windows_version {
        // Windows version lives in the prefix registry, not in a
        // launch env var; the plan must say a prefix step is owed.
        notes.push(format!(
            "Windows version {} must be set in the prefix registry \
             ([Software\\\\Wine] \"Version\"=\"{}\") before launch; \
             not applied by this plan",
            w.label(),
            w.as_str()
        ));
    }
    if let Some(prefix_id) = &s.prefix_id {
        if prefix_id.is_empty() || prefix_id.len() > 128 || prefix_id.chars().any(char::is_control)
        {
            notes.push("dropped profile pinned prefix with invalid id".into());
        } else {
            notes.push(format!(
                "profile pins managed prefix {prefix_id:?}; caller must \
                 resolve it to a path via the prefix registry"
            ));
        }
    }
    notes
}

/// Resolve `program` against the store and apply the result to a
/// launch request, returning display lines: which profile won (or
/// that none matched), the resolution provenance, and the notes
/// for settings the request cannot express. This is the wiring
/// `run`/`open --profile-store` use, so a stored profile actually
/// reaches the launch plan instead of only being resolvable.
pub fn apply_store(store: &ProfileStore, program: &Path, req: &mut LaunchRequest) -> Vec<String> {
    let resolved = store.resolve(program);
    let mut lines = vec![format!(
        "profile: {}",
        resolved.profile_id.as_deref().unwrap_or("none matched")
    )];
    for p in &resolved.provenance {
        lines.push(format!("  {p}"));
    }
    for note in apply_to_request(&resolved, req) {
        lines.push(format!("  note: {note}"));
    }
    lines
}

/// Starting-point templates. These are generic shapes (a DX11 game,
/// a legacy 32-bit app, an installer), not per-title claims —
/// Crabby has not verified any specific program against them.
pub fn profile_templates() -> Vec<AppProfile> {
    let base = |id: &str, name: &str, ext: &str| AppProfile {
        id: id.into(),
        name: name.into(),
        matcher: ProfileMatch::Extension(ext.into()),
        settings: CompatSettings::default(),
        notes: "template: unverified starting point, adjust per program".into(),
    };
    let mut game = base("template-dx11-game", "Template: DirectX 11 game", "exe");
    game.settings.runtime = Some(ProfileRuntime::ProtonOnly);
    game.settings.dxvk = Some(true);
    game.settings.fsync = Some(true);
    game.settings.windows_version = Some(WindowsVersion::Win10);

    let mut legacy = base("template-legacy", "Template: legacy app", "exe");
    legacy.settings.runtime = Some(ProfileRuntime::WineOnly);
    legacy.settings.dxvk = Some(false);
    legacy.settings.windows_version = Some(WindowsVersion::Win7);
    legacy.settings.virtual_desktop = Some((1024, 768));

    let mut installer = base("template-installer", "Template: MSI installer", "msi");
    installer.settings.runtime = Some(ProfileRuntime::WineOnly);

    vec![game, legacy, installer]
}

/// Profile stores are small hand-editable text; anything larger
/// is not a store we wrote, so refuse rather than parse it.
pub const MAX_PROFILE_STORE_BYTES: u64 = 1024 * 1024;

/// Load a profile store file. A missing file is an empty store
/// (`existed == false`), not an error, so first-run list/resolve
/// work before anything is saved. Oversize and non-UTF-8 files
/// are refused; corrupt lines are counted, not fatal, matching
/// [`ProfileStore::parse`].
pub fn load_profile_store_file(path: &Path) -> std::io::Result<(ProfileStore, usize, bool)> {
    use std::io::Read;
    // No-follow non-blocking open: a symlinked or fifo
    // store is refused, never followed or blocked on.
    let file = match open_store_file(path, "profile store") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((ProfileStore::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_STORE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PROFILE_STORE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "profile store exceeds size cap; refusing to parse",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "profile store is not UTF-8",
        )
    })?;
    let (store, skipped) = ProfileStore::parse(&text);
    Ok((store, skipped, true))
}

/// Save a profile store file atomically (temp + rename, 0600 on
/// Unix). A symlinked or non-file target is refused, mirroring
/// the prefix/image/VM registries: writing through a symlink
/// could clobber an unrelated file, and profiles can carry
/// local paths and env values.
/// Re-validate a store about to be saved, mirroring the
/// VM/image registries: `global` is a pub field and `parse`
/// deliberately keeps item-level problems for status to
/// surface, so save is the last gate. Profile count,
/// duplicate/empty/over-long headers, invalid settings
/// (global included), and a serialized form over the load
/// cap are refused rather than written as a store the
/// loader or launch plan would then reject piecemeal.
pub(crate) fn validate_profile_store_for_save(store: &ProfileStore) -> std::io::Result<String> {
    let invalid = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
    if store.profiles().len() > MAX_PROFILES {
        return Err(invalid(format!(
            "profile store holds {} profiles (max {MAX_PROFILES}); refusing to save",
            store.profiles().len()
        )));
    }
    let global_errors = validate_settings(&store.global);
    if !global_errors.is_empty() {
        return Err(invalid(format!(
            "global profile settings are invalid ({}); refusing to save",
            global_errors.join("; ")
        )));
    }
    for (i, profile) in store.profiles().iter().enumerate() {
        if let Some(err) = profile_header_error(profile) {
            return Err(invalid(format!("{err}; refusing to save")));
        }
        if store.profiles()[..i].iter().any(|p| p.id == profile.id) {
            return Err(invalid(format!(
                "profile {:?} is registered twice; refusing to save",
                profile.id
            )));
        }
        let errors = validate_settings(&profile.settings);
        if !errors.is_empty() {
            return Err(invalid(format!(
                "profile {:?} settings are invalid ({}); refusing to save",
                profile.id,
                errors.join("; ")
            )));
        }
    }
    let text = store.to_text();
    if text.len() as u64 > MAX_PROFILE_STORE_BYTES {
        return Err(invalid(format!(
            "serialized profile store is {} bytes, over the {MAX_PROFILE_STORE_BYTES}-byte \
             load cap; refusing to save",
            text.len()
        )));
    }
    Ok(text)
}

pub fn save_profile_store_file(path: &Path, store: &ProfileStore) -> std::io::Result<()> {
    let text = validate_profile_store_for_save(store)?;
    refuse_symlinked_store_parent(path, "profile store")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write profile store through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "profile store path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "profiles".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Only remove the temp file if we created it: if create_new
    // failed because something already sat at the predictable
    // temp path, that pre-existing file is not ours to delete
    // (Remy, #394).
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
    use crate::detection::BinaryKind;
    use std::path::PathBuf;

    fn store() -> ProfileStore {
        let mut store = ProfileStore::new();
        store.global.dxvk = Some(true);
        store.global.fsync = Some(true);
        store
            .add(AppProfile {
                id: "starfall".into(),
                name: "Starfall".into(),
                matcher: ProfileMatch::FileName("starfall.exe".into()),
                settings: CompatSettings {
                    runtime: Some(ProfileRuntime::ById("proton:GE-Proton9-20".into())),
                    dxvk: Some(false),
                    dll_overrides: vec![DllOverride {
                        dll: "d3d11".into(),
                        mode: DllMode::NativeThenBuiltin,
                    }],
                    env: vec![("DXVK_HUD".into(), "fps".into())],
                    windows_version: Some(WindowsVersion::Win10),
                    virtual_desktop: Some((1920, 1080)),
                    ..Default::default()
                },
                notes: String::new(),
            })
            .unwrap();
        store
            .add(AppProfile {
                id: "all-exe".into(),
                name: "All executables".into(),
                matcher: ProfileMatch::Extension("exe".into()),
                settings: CompatSettings {
                    esync: Some(true),
                    ..Default::default()
                },
                notes: String::new(),
            })
            .unwrap();
        store
    }

    #[test]
    fn resolution_layers_and_explains() {
        let store = store();
        let resolved = store.resolve(Path::new("/games/Starfall.exe"));
        assert_eq!(resolved.profile_id.as_deref(), Some("starfall"));
        // Profile off beats global on; untouched global survives;
        // the less specific extension profile does not leak in.
        assert_eq!(resolved.settings.dxvk, Some(false));
        assert_eq!(resolved.settings.fsync, Some(true));
        assert_eq!(resolved.settings.esync, None);
        assert!(resolved.provenance.iter().any(|p| p.contains("Starfall")));

        let other = store.resolve(Path::new("/games/Other.exe"));
        assert_eq!(other.profile_id.as_deref(), Some("all-exe"));
        assert_eq!(other.settings.esync, Some(true));

        let none = store.resolve(Path::new("/docs/readme.txt"));
        assert_eq!(none.profile_id, None);
    }

    #[test]
    fn apply_to_request_sets_env_desktop_and_notes_gaps() {
        let store = store();
        let resolved = store.resolve(Path::new("/games/Starfall.exe"));
        let mut req = LaunchRequest::new(
            PathBuf::from("/games/Starfall.exe"),
            BinaryKind::PeExecutable,
            PathBuf::from("/home/u/compat/starfall"),
        );
        let notes = apply_to_request(&resolved, &mut req);
        assert_eq!(
            req.choice,
            RuntimeChoice::ById("proton:GE-Proton9-20".into())
        );
        assert!(!req.dxvk);
        assert!(req
            .extra_env
            .contains(&("WINEDLLOVERRIDES".into(), "d3d11=n,b".into())));
        assert_eq!(req.desktop.as_ref().unwrap().width, 1920);
        assert!(notes.iter().any(|n| n.contains("Windows version")));
    }

    #[test]
    fn apply_store_resolves_applies_and_reports() {
        let store = store();
        let mut req = LaunchRequest::new(
            PathBuf::from("/games/Starfall.exe"),
            BinaryKind::PeExecutable,
            PathBuf::from("/home/u/compat/starfall"),
        );
        let lines = apply_store(&store, Path::new("/games/Starfall.exe"), &mut req);
        assert_eq!(lines[0], "profile: starfall");
        assert!(lines.iter().any(|l| l.contains("Starfall")));
        assert!(lines.iter().any(|l| l.contains("note: Windows version")));
        assert_eq!(
            req.choice,
            RuntimeChoice::ById("proton:GE-Proton9-20".into())
        );
        assert!(!req.dxvk);

        // No match still applies the global layer and says so.
        let mut req = LaunchRequest::new(
            PathBuf::from("/docs/readme.txt"),
            BinaryKind::PeExecutable,
            PathBuf::from("/home/u/compat/default"),
        );
        let lines = apply_store(&store, Path::new("/docs/readme.txt"), &mut req);
        assert_eq!(lines[0], "profile: none matched");
        assert!(req.dxvk);
    }

    #[test]
    fn persistence_round_trips() {
        let store = store();
        let (parsed, skipped) = ProfileStore::parse(&store.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(parsed.global, store.global);
        assert_eq!(parsed.profiles(), store.profiles());
        // Corrupt lines are counted, not fatal.
        let (_, skipped) = ProfileStore::parse("G\nK\tdxvk\tmaybe\nbogus\n");
        assert_eq!(skipped, 2);
    }

    #[test]
    fn validation_rejects_bad_dll_env_and_desktop() {
        let bad = CompatSettings {
            dll_overrides: vec![DllOverride {
                dll: "d3d11.dll".into(),
                mode: DllMode::Native,
            }],
            env: vec![("LD_PRELOAD".into(), "/tmp/x.so".into())],
            virtual_desktop: Some((100, 100)),
            ..Default::default()
        };
        assert_eq!(validate_settings(&bad).len(), 3);
        assert!(profile_templates()
            .iter()
            .all(|t| validate_settings(&t.settings).is_empty()));
    }

    #[test]
    fn store_file_round_trip_and_refusals() {
        let dir =
            std::env::temp_dir().join(format!("crabby-profile-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.txt");

        // Missing file: empty store, existed=false, nothing created.
        let (loaded, skipped, existed) = load_profile_store_file(&path).unwrap();
        assert!(!existed);
        assert_eq!(skipped, 0);
        assert!(loaded.profiles().is_empty());
        assert!(!path.exists());

        // Save + reload round-trips, atomically at 0600 on Unix.
        save_profile_store_file(&path, &store()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (loaded, skipped, existed) = load_profile_store_file(&path).unwrap();
        assert!(existed);
        assert_eq!(skipped, 0);
        assert_eq!(loaded.profiles(), store().profiles());
        assert_eq!(loaded.global, store().global);

        // Non-UTF-8 and oversize files are refused, not parsed.
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(load_profile_store_file(&path).is_err());
        std::fs::write(&path, vec![b'x'; (MAX_PROFILE_STORE_BYTES + 1) as usize]).unwrap();
        assert!(load_profile_store_file(&path).is_err());

        // Symlink target: save refuses and the target is untouched.
        #[cfg(unix)]
        {
            let target = dir.join("elsewhere.txt");
            std::fs::write(&target, "keep me").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(save_profile_store_file(&link, &store()).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
            // Load refuses the symlink too, and a directory.
            assert!(load_profile_store_file(&link).is_err());
            assert!(load_profile_store_file(&dir).is_err());
        }

        // Hostile id/name/notes (newline, tab) are escaped by
        // to_text and round-trip exactly — no line injection.
        let mut hostile = ProfileStore::new();
        hostile
            .add(AppProfile {
                id: "evil\tid".into(),
                name: "Evil\nA\tfake\tprofile".into(),
                matcher: ProfileMatch::FileName("evil.exe".into()),
                settings: CompatSettings::default(),
                notes: "line1\nline2\ttabbed".into(),
            })
            .unwrap();
        let text = hostile.to_text();
        assert_eq!(text.lines().filter(|l| l.starts_with("A\t")).count(), 1);
        let (loaded, skipped) = ProfileStore::parse(&text);
        assert_eq!(skipped, 0);
        assert_eq!(loaded.profiles(), hostile.profiles());

        // A pre-existing file at the predictable temp path is
        // not deleted when create_new refuses.
        let stale = dir.join(format!(".profiles.txt.tmp-{}", std::process::id()));
        std::fs::write(&stale, "not ours").unwrap();
        assert!(save_profile_store_file(&path, &store()).is_err());
        assert_eq!(std::fs::read_to_string(&stale).unwrap(), "not ours");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_tie_keeps_earliest_added_profile() {
        let mut store = ProfileStore::new();
        for (id, dxvk) in [("first", true), ("second", false)] {
            store
                .add(AppProfile {
                    id: id.into(),
                    name: id.into(),
                    matcher: ProfileMatch::FileName("game.exe".into()),
                    settings: CompatSettings {
                        dxvk: Some(dxvk),
                        ..Default::default()
                    },
                    notes: String::new(),
                })
                .unwrap();
        }
        // A later, more specific profile still beats both.
        store
            .add(AppProfile {
                id: "exact".into(),
                name: "exact".into(),
                matcher: ProfileMatch::ExactPath("/games/other.exe".into()),
                settings: CompatSettings::default(),
                notes: String::new(),
            })
            .unwrap();
        let resolved = store.resolve(Path::new("/games/Game.exe"));
        assert_eq!(resolved.profile_id.as_deref(), Some("first"));
        assert_eq!(resolved.settings.dxvk, Some(true));
    }

    #[test]
    fn apply_drops_injected_dll_env_and_overcap_items() {
        // Hand-built/parsed settings that never passed `add`:
        // DLL-name injection, a loader env key, a plan-owned env
        // key, and over-cap lists are dropped with notes; the
        // valid items still apply.
        let mut settings = CompatSettings {
            dll_overrides: vec![
                DllOverride {
                    dll: "d3d11=n;evil".into(),
                    mode: DllMode::Native,
                },
                DllOverride {
                    dll: "d3d12".into(),
                    mode: DllMode::Native,
                },
            ],
            env: vec![
                ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
                ("WINEARCH".into(), "win32".into()),
                ("DXVK_HUD".into(), "fps".into()),
            ],
            virtual_desktop: Some((100, 100)),
            ..Default::default()
        };
        settings.args = (0..MAX_PROFILE_ARGS + 5)
            .map(|i| format!("-a{i}"))
            .collect();
        let resolved = ResolvedProfile {
            profile_id: Some("hostile".into()),
            settings,
            provenance: Vec::new(),
        };
        let mut req = LaunchRequest::new(
            PathBuf::from("/games/Game.exe"),
            BinaryKind::PeExecutable,
            PathBuf::from("/home/u/compat/game"),
        );
        let notes = apply_to_request(&resolved, &mut req);
        assert!(req
            .extra_env
            .contains(&("WINEDLLOVERRIDES".into(), "d3d12=n".into())));
        assert!(req
            .extra_env
            .iter()
            .all(|(k, v)| { k != "LD_PRELOAD" && k != "WINEARCH" && !v.contains("evil") }));
        assert!(req.extra_env.contains(&("DXVK_HUD".into(), "fps".into())));
        assert_eq!(req.args.len(), MAX_PROFILE_ARGS);
        assert!(req.desktop.is_none());
        assert!(
            notes.iter().any(|n| n.contains("invalid DLL override")),
            "{notes:?}"
        );
        assert!(notes.iter().any(|n| n.contains("LD_PRELOAD")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("cap")), "{notes:?}");

        // Same through apply_store with a hostile global layer
        // (the parse path): notes surface, request stays clean.
        let mut store = ProfileStore::new();
        store.global.dll_overrides.push(DllOverride {
            dll: "d3d11=n;evil".into(),
            mode: DllMode::Native,
        });
        let mut req = LaunchRequest::new(
            PathBuf::from("/games/Game.exe"),
            BinaryKind::PeExecutable,
            PathBuf::from("/home/u/compat/game"),
        );
        let lines = apply_store(&store, Path::new("/games/Game.exe"), &mut req);
        assert!(req.extra_env.is_empty(), "{:?}", req.extra_env);
        assert!(
            lines.iter().any(|l| l.contains("invalid DLL override")),
            "{lines:?}"
        );
    }

    #[test]
    fn validate_settings_enforces_count_caps() {
        let settings = CompatSettings {
            dll_overrides: (0..MAX_PROFILE_DLL_OVERRIDES + 1)
                .map(|i| DllOverride {
                    dll: format!("dll{i}"),
                    mode: DllMode::Native,
                })
                .collect(),
            env: (0..MAX_PROFILE_ENV + 1)
                .map(|i| (format!("CUSTOM_{i}"), "1".to_string()))
                .collect(),
            args: (0..MAX_PROFILE_ARGS + 1)
                .map(|i| format!("-a{i}"))
                .collect(),
            ..Default::default()
        };
        let errors = validate_settings(&settings);
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors.iter().all(|e| e.contains("cap")), "{errors:?}");
    }

    #[test]
    fn proof7_matcher_shape_and_settings_duplicates() {
        let profile = |matcher: ProfileMatch| AppProfile {
            id: "p".into(),
            name: "P".into(),
            matcher,
            settings: CompatSettings::default(),
            notes: String::new(),
        };
        // Matchers that can never match (dotted extension, path
        // as file name) and control-char labels are dead/forged
        // profiles, refused at add/parse/save alike.
        for matcher in [
            ProfileMatch::Extension(".exe".into()),
            ProfileMatch::Extension("tar.gz".into()),
            ProfileMatch::Extension("e xe".into()),
            ProfileMatch::FileName("..".into()),
        ] {
            let mut store = ProfileStore::new();
            assert!(store.add(profile(matcher)).is_err());
        }
        // Duplicate DLL/env keys (case-insensitive for DLLs) and
        // empty/control prefix or runtime ids fail validation.
        let settings = CompatSettings {
            dll_overrides: vec![
                DllOverride {
                    dll: "d3d11".into(),
                    mode: DllMode::Native,
                },
                DllOverride {
                    dll: "D3D11".into(),
                    mode: DllMode::Builtin,
                },
            ],
            env: vec![
                ("DXVK_HUD".into(), "fps".into()),
                ("DXVK_HUD".into(), "full".into()),
            ],
            prefix_id: Some(String::new()),
            runtime: Some(ProfileRuntime::ById("bad\u{7}id".into())),
            ..Default::default()
        };
        let errors = validate_settings(&settings);
        assert!(errors.len() >= 2, "{errors:?}");
        // Apply drops the second duplicate instead of rendering
        // an ambiguous WINEDLLOVERRIDES / duplicate env entry.
        let resolved = ResolvedProfile {
            profile_id: None,
            settings,
            provenance: Vec::new(),
        };
        let mut req = LaunchRequest::new(
            PathBuf::from("/games/x.exe"),
            BinaryKind::PeExecutable,
            PathBuf::from("/home/u/compat/x"),
        );
        let notes = apply_to_request(&resolved, &mut req);
        assert_eq!(
            req.extra_env
                .iter()
                .filter(|(k, _)| k == "WINEDLLOVERRIDES")
                .count(),
            1
        );
        assert_eq!(
            req.extra_env
                .iter()
                .filter(|(k, _)| k == "DXVK_HUD")
                .count(),
            1
        );
        assert!(notes.iter().any(|n| n.contains("duplicate")), "{notes:?}");
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_overlay_caps_keep_profile_entries() {
        // Global and profile each validate alone, but the
        // resolved union exceeds every cap: profile entries
        // (the specific ones) must survive, not be truncated
        // behind global entries at apply time.
        let mut store = ProfileStore::new();
        store.global.env = (0..MAX_PROFILE_ENV)
            .map(|i| (format!("GLOBAL_KEY_{i}"), "g".into()))
            .collect();
        store.global.dll_overrides = (0..MAX_PROFILE_DLL_OVERRIDES)
            .map(|i| DllOverride {
                dll: format!("gdll{i}"),
                mode: DllMode::Builtin,
            })
            .collect();
        store.global.args = (0..MAX_PROFILE_ARGS)
            .map(|i| format!("--global-{i}"))
            .collect();
        store
            .add(AppProfile {
                id: "game".into(),
                name: "Game".into(),
                matcher: ProfileMatch::FileName("game.exe".into()),
                settings: CompatSettings {
                    env: vec![("PROFILE_KEY".into(), "p".into())],
                    dll_overrides: vec![
                        DllOverride {
                            dll: "pdll".into(),
                            mode: DllMode::Native,
                        },
                        // Case-variant of a global override: the
                        // profile mode must win, not be dropped
                        // as a duplicate at apply time.
                        DllOverride {
                            dll: "GDLL0".into(),
                            mode: DllMode::Native,
                        },
                    ],
                    args: vec!["--profile-arg".into()],
                    ..Default::default()
                },
                notes: String::new(),
            })
            .unwrap();
        let resolved = store.resolve(Path::new("/games/game.exe"));
        assert!(resolved.settings.env.len() <= MAX_PROFILE_ENV);
        assert!(resolved
            .settings
            .env
            .iter()
            .any(|(k, _)| k == "PROFILE_KEY"));
        assert!(resolved.settings.dll_overrides.len() <= MAX_PROFILE_DLL_OVERRIDES);
        assert!(resolved
            .settings
            .dll_overrides
            .iter()
            .any(|d| d.dll.eq_ignore_ascii_case("pdll")));
        let gdll0: Vec<_> = resolved
            .settings
            .dll_overrides
            .iter()
            .filter(|d| d.dll.eq_ignore_ascii_case("gdll0"))
            .collect();
        assert_eq!(gdll0.len(), 1);
        assert_eq!(gdll0[0].mode, DllMode::Native);
        assert!(resolved.settings.args.len() <= MAX_PROFILE_ARGS);
        assert!(resolved.settings.args.iter().any(|a| a == "--profile-arg"));
    }

    #[test]
    fn proof12_duplicate_scalar_and_keyed_lines_counted() {
        let text = "G\nK\truntime\twine\nK\truntime\tproton\nK\tprefix\tsafe\nK\tprefix\tother\nD\td3d11\tn\nD\tD3D11\tb\nE\tFOO\t1\nE\tfoo\t2\n";
        let (store, skipped) = ProfileStore::parse(text);
        assert_eq!(skipped, 4, "duplicate lines not counted");
        assert_eq!(store.global.prefix_id.as_deref(), Some("safe"));
        assert_eq!(store.global.dll_overrides.len(), 1);
        assert_eq!(store.global.env.len(), 1);
    }
    #[test]
    fn proof31_unknown_escapes_skip_header_and_settings() {
        // Header with \q in notes: whole profile dead, its
        // settings must not leak. Setting lines with \q in
        // prefix/env/arg values skip individually.
        let text = "G\n\
                    K\tprefix\tpfx\\q1\n\
                    E\tGOOD\tva\\ql\n\
                    R\t--bad\\qarg\n\
                    A\tp1\tName\tname\tgame.exe\tnotes\\qhere\n\
                    K\tprefix\tleaked\n\
                    A\tp2\tName\tname\tgame2.exe\tfine\n";
        let (store, skipped) = ProfileStore::parse(text);
        assert_eq!(skipped, 5, "{store:?}");
        assert!(store.global.prefix_id.is_none());
        assert!(store.global.env.is_empty());
        assert!(store.global.args.is_empty());
        assert_eq!(store.profiles.len(), 1);
        assert_eq!(store.profiles[0].id, "p2");
        assert!(store.profiles[0].settings.prefix_id.is_none());
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_settings_ids_and_profile_header_strictness() {
        for id in ["../x", "a/b", "a\\b", "evil\u{202e}id"] {
            let s = CompatSettings {
                prefix_id: Some(id.into()),
                ..Default::default()
            };
            assert!(
                !validate_settings(&s).is_empty(),
                "prefix id {id:?} accepted"
            );
            let s = CompatSettings {
                runtime: Some(ProfileRuntime::ById(id.into())),
                ..Default::default()
            };
            assert!(
                !validate_settings(&s).is_empty(),
                "runtime id {id:?} accepted"
            );
        }
        let ok = CompatSettings {
            prefix_id: Some("pfx-1".into()),
            runtime: Some(ProfileRuntime::ById("proton:GE-Proton9-20".into())),
            ..Default::default()
        };
        assert!(
            validate_settings(&ok).is_empty(),
            "{:?}",
            validate_settings(&ok)
        );
        let mut store = ProfileStore::new();
        let evil = AppProfile {
            id: "p1".into(),
            name: "Evil\u{202e}Name".into(),
            matcher: ProfileMatch::FileName("game.exe".into()),
            settings: CompatSettings::default(),
            notes: String::new(),
        };
        assert!(store.add(evil).is_err());
        let evil2 = AppProfile {
            id: "bad\u{2060}id".into(),
            name: "Name".into(),
            matcher: ProfileMatch::FileName("game.exe".into()),
            settings: CompatSettings::default(),
            notes: String::new(),
        };
        assert!(store.add(evil2).is_err());
    }
}
