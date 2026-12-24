//! Readiness assessment for one stored compatibility profile
//! (`profile show`): dump the profile's settings and cross-check
//! them against the runtimes detection actually found and,
//! optionally, the managed-prefix registry.
//!
//! Honest limits:
//! - Detection is presence-only: a detected runtime is an
//!   executable file that exists on disk. Nothing here runs it,
//!   probes its version, or proves it works.
//! - `ready: yes` therefore means "no known blocker in the
//!   profile, the detected-runtime list, or the checked prefix"
//!   — it is NOT proof the program will launch. The binary, its
//!   dependencies, graphics drivers, and the runtime itself can
//!   still fail in ways this check cannot see.
//! - Env values are never rendered (keys only): profiles can
//!   carry secrets in env, and a status dump is exactly the kind
//!   of output that gets pasted into bug reports.

use crate::detection::RuntimeInstall;
use crate::profile::{validate_settings, AppProfile, ProfileMatch, ProfileRuntime};
use crate::textfmt::esc_display;

/// One detected runtime, reduced to what profile assessment
/// needs. `kind` is the lowercase family detection reports:
/// `"proton"` for Proton/GE-Proton, `"wine"` for Wine/Wine
/// Staging. Assessment matches the family case-insensitively, so
/// labels like `"GE-Proton"` or `"wine-staging"` also classify
/// correctly if a caller passes those instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedRuntimeSummary {
    pub id: String,
    pub kind: String,
}

impl DetectedRuntimeSummary {
    /// Summarize a real detection result, mapping the kind to
    /// its lowercase family (`"proton"` / `"wine"`).
    pub fn from_install(install: &RuntimeInstall) -> Self {
        Self {
            id: install.id.clone(),
            kind: if install.kind.is_proton() {
                "proton".into()
            } else {
                "wine".into()
            },
        }
    }

    fn is_proton(&self) -> bool {
        // Exact family labels only (case-insensitive): a kind
        // merely containing "proton" ("not-proton",
        // "protonwine", padded) is not a detected Proton.
        self.kind.eq_ignore_ascii_case("proton") || self.kind.eq_ignore_ascii_case("ge-proton")
    }

    fn is_wine(&self) -> bool {
        self.kind.eq_ignore_ascii_case("wine")
            || self.kind.eq_ignore_ascii_case("wine-staging")
            || self.kind.eq_ignore_ascii_case("wine-ge")
    }
}

/// What the caller learned about the profile's pinned managed
/// prefix. `None` (no registry supplied) and
/// [`PrefixCheck::NotChecked`] are treated the same way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefixCheck {
    /// No prefix registry was consulted.
    NotChecked,
    /// The pinned prefix id exists in the registry. `health` is
    /// the inspection label (see `prefix::PrefixHealth::label`);
    /// only `"initialized"` counts as healthy.
    Found { path: String, health: String },
    /// A registry was consulted and the pinned id is not in it.
    MissingFromRegistry,
}

/// Assessment result: `problems` block readiness, `warnings`
/// do not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileStatus {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

impl ProfileStatus {
    pub fn is_ready(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Cross-check `profile` against detected runtimes and the
/// optional prefix check. Pure: no filesystem, no execution.
pub fn assess_profile(
    profile: &AppProfile,
    detected: &[DetectedRuntimeSummary],
    prefix: Option<&PrefixCheck>,
) -> ProfileStatus {
    let mut status = ProfileStatus::default();
    let settings = &profile.settings;

    // Settings validation is the floor: anything it rejects is
    // a problem, verbatim (it never embeds env values).
    status.problems.extend(validate_settings(settings));

    assess_matcher(&profile.matcher, &mut status);
    assess_runtime(settings.runtime.as_ref(), detected, &mut status);
    assess_prefix(settings.prefix_id.as_deref(), prefix, &mut status);

    // Duplicate env keys: later values silently win at overlay /
    // launch time, so the earlier entry is dead weight that
    // misleads whoever reads the profile.
    let mut seen_env: Vec<&str> = Vec::new();
    for (key, _) in &settings.env {
        if seen_env.contains(&key.as_str()) {
            let warning =
                format!("env key {key} is set more than once; only the last value takes effect");
            if !status.warnings.contains(&warning) {
                status.warnings.push(warning);
            }
        } else {
            seen_env.push(key.as_str());
        }
    }

    // Duplicate DLL overrides (case-insensitive: Wine treats
    // override names case-insensitively even though profile
    // overlay merging compares them exactly).
    let mut seen_dll: Vec<String> = Vec::new();
    for over in &settings.dll_overrides {
        let lower = over.dll.to_ascii_lowercase();
        if seen_dll.contains(&lower) {
            let warning = format!(
                "DLL override {} is listed more than once; later entries shadow earlier ones",
                over.dll
            );
            if !status.warnings.contains(&warning) {
                status.warnings.push(warning);
            }
        } else {
            seen_dll.push(lower);
        }
    }

    status
}

fn assess_matcher(matcher: &ProfileMatch, status: &mut ProfileStatus) {
    match matcher {
        ProfileMatch::Extension(ext) => {
            // Matching compares against the program's extension
            // (no dot, case-insensitive), so a dot, a path
            // separator, or an empty value can never match;
            // uppercase still matches but is not the canonical
            // stored form.
            if ext.is_empty() {
                status
                    .problems
                    .push("extension matcher is empty and can never match".into());
            } else if ext.contains('.') {
                status.problems.push(format!(
                    "extension matcher {ext:?} contains a dot; store the bare extension \
                     (e.g. \"exe\", not \".exe\") or it can never match"
                ));
            } else if ext.contains('/') || ext.contains('\\') {
                status.problems.push(format!(
                    "extension matcher {ext:?} contains a path separator and can never match"
                ));
            } else if ext.chars().any(|c| c.is_ascii_uppercase()) {
                status.warnings.push(format!(
                    "extension matcher {ext:?} is not lowercase; matching is \
                     case-insensitive so it still works, but lowercase is canonical"
                ));
            }
        }
        ProfileMatch::FileName(name) => {
            if name.is_empty() {
                status
                    .problems
                    .push("file-name matcher is empty and can never match".into());
            } else if name.contains('/') || name.contains('\\') {
                status.warnings.push(format!(
                    "file-name matcher {name:?} contains a path separator; file-name \
                     matching compares only the program's file name, so this likely \
                     never matches (use an exact-path matcher for a full path)"
                ));
            }
        }
        ProfileMatch::ExactPath(path) => {
            if path.is_empty() {
                status
                    .problems
                    .push("exact-path matcher is empty and can never match".into());
            } else if !looks_absolute(path) {
                status.warnings.push(format!(
                    "exact-path matcher {path:?} does not look like an absolute path; \
                     exact-path matching compares the full program path"
                ));
            }
        }
    }
}

/// Absolute-looking on either convention: POSIX root, UNC, or a
/// Windows drive prefix (`C:\` / `C:/`).
fn looks_absolute(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn assess_runtime(
    runtime: Option<&ProfileRuntime>,
    detected: &[DetectedRuntimeSummary],
    status: &mut ProfileStatus,
) {
    match runtime {
        Some(ProfileRuntime::ById(id)) => {
            if id.is_empty() {
                status
                    .problems
                    .push("profile pins an empty runtime id".into());
            } else if !detected.iter().any(|r| &r.id == id) {
                status.problems.push(format!(
                    "pinned runtime {id:?} was not detected; install or register \
                     that runtime, or edit the profile to pin a detected one"
                ));
            }
        }
        Some(ProfileRuntime::ProtonOnly) => {
            if !detected.iter().any(|r| r.is_proton()) {
                status.problems.push(
                    "profile requires Proton but no Proton runtime was detected; \
                     install Proton/GE-Proton or edit the profile's runtime"
                        .into(),
                );
            }
        }
        Some(ProfileRuntime::WineOnly) => {
            if !detected.iter().any(|r| r.is_wine()) {
                status.problems.push(
                    "profile requires Wine but no Wine runtime was detected; \
                     install Wine or edit the profile's runtime"
                        .into(),
                );
            }
        }
        Some(ProfileRuntime::Auto) => {
            if detected.is_empty() {
                status.warnings.push(
                    "runtime is auto but no Proton or Wine runtime was detected; \
                     a launch would have nothing to run with"
                        .into(),
                );
            }
        }
        None => {
            // Unset inherits (global defaults may pin one), so
            // this is a warning, not a problem.
            if detected.is_empty() {
                status.warnings.push(
                    "runtime is unset (inherited) and no Proton or Wine runtime \
                     was detected; unless a global default pins one, a launch \
                     would have nothing to run with"
                        .into(),
                );
            }
        }
    }
}

fn assess_prefix(
    prefix_id: Option<&str>,
    prefix: Option<&PrefixCheck>,
    status: &mut ProfileStatus,
) {
    let Some(prefix_id) = prefix_id else {
        return;
    };
    match prefix {
        Some(PrefixCheck::MissingFromRegistry) => {
            status.problems.push(format!(
                "pinned prefix {prefix_id:?} is not in the prefix registry; \
                 register or create it, or edit the profile to pin an existing prefix"
            ));
        }
        Some(PrefixCheck::Found { path, health }) => {
            if health != "initialized" {
                // exact label only, per PrefixCheck doc
                status.problems.push(format!(
                    "pinned prefix {prefix_id:?} at {path} is not initialized \
                     (health: {health}); initialize or repair it before launch"
                ));
            }
        }
        Some(PrefixCheck::NotChecked) | None => {
            status.warnings.push(format!(
                "pinned prefix {prefix_id:?} was not verified against a prefix \
                 registry (pass --prefix-registry to check it)"
            ));
        }
    }
}

/// Escape a stored field for the dump via the shared display
/// escaper, so it cannot inject extra lines (including a fake
/// `ready: yes`), terminal escapes, or bidi/format controls.
fn one_line(text: &str) -> String {
    esc_display(text)
}

fn tri_state(value: Option<bool>) -> &'static str {
    match value {
        None => "unset",
        Some(true) => "on",
        Some(false) => "off",
    }
}

fn runtime_text(runtime: Option<&ProfileRuntime>) -> String {
    match runtime {
        None => "unset (inherit)".into(),
        Some(ProfileRuntime::Auto) => "auto".into(),
        Some(ProfileRuntime::ProtonOnly) => "proton only".into(),
        Some(ProfileRuntime::WineOnly) => "wine only".into(),
        Some(ProfileRuntime::ById(id)) => format!("id:{}", one_line(id)),
    }
}

/// Full settings dump plus problems/warnings. The final line is
/// exactly `ready: yes` or `ready: no`. Env values are never
/// rendered, only keys.
pub fn render_profile_status(
    profile: &AppProfile,
    status: &ProfileStatus,
    detected: &[DetectedRuntimeSummary],
    prefix: Option<&PrefixCheck>,
) -> String {
    let s = &profile.settings;
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", one_line(&profile.id)));
    out.push_str(&format!("name: {}\n", one_line(&profile.name)));
    let (matcher_kind, matcher_value) = match &profile.matcher {
        ProfileMatch::ExactPath(p) => ("exact path", p),
        ProfileMatch::FileName(n) => ("file name", n),
        ProfileMatch::Extension(e) => ("extension", e),
    };
    out.push_str(&format!(
        "matcher: {matcher_kind} {}\n",
        one_line(matcher_value)
    ));
    out.push_str(&format!(
        "notes: {}\n",
        if profile.notes.is_empty() {
            "(none)".to_string()
        } else {
            one_line(&profile.notes)
        }
    ));
    out.push_str(&format!("runtime: {}\n", runtime_text(s.runtime.as_ref())));
    if detected.is_empty() {
        out.push_str("detected runtimes: none\n");
    } else {
        let list = detected
            .iter()
            .map(|r| format!("{} [{}]", one_line(&r.id), one_line(&r.kind)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("detected runtimes: {} ({list})\n", detected.len()));
    }
    out.push_str(&format!(
        "prefix_id: {}\n",
        s.prefix_id
            .as_deref()
            .map(one_line)
            .unwrap_or_else(|| "unset".into())
    ));
    let prefix_line = match (s.prefix_id.as_deref(), prefix) {
        (None, _) => "not pinned".to_string(),
        (Some(_), Some(PrefixCheck::Found { path, health })) => {
            format!("found at {} (health: {})", one_line(path), one_line(health))
        }
        (Some(_), Some(PrefixCheck::MissingFromRegistry)) => "missing from registry".to_string(),
        (Some(_), Some(PrefixCheck::NotChecked) | None) => "not checked".to_string(),
    };
    out.push_str(&format!("prefix: {prefix_line}\n"));
    out.push_str(&format!("dxvk: {}\n", tri_state(s.dxvk)));
    out.push_str(&format!("vkd3d: {}\n", tri_state(s.vkd3d)));
    out.push_str(&format!("esync: {}\n", tri_state(s.esync)));
    out.push_str(&format!("fsync: {}\n", tri_state(s.fsync)));
    if s.dll_overrides.is_empty() {
        out.push_str("dll overrides: none\n");
    } else {
        out.push_str(&format!("dll overrides: {}\n", s.dll_overrides.len()));
        for over in &s.dll_overrides {
            out.push_str(&format!(
                "  {} = {}\n",
                one_line(&over.dll),
                over.mode.label()
            ));
        }
    }
    if s.env.is_empty() {
        out.push_str("env keys: none\n");
    } else {
        // Keys only, ever: values may be secrets.
        let keys = s
            .env
            .iter()
            .map(|(k, _)| one_line(k))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "env keys: {} ({keys}; values not shown)\n",
            s.env.len()
        ));
    }
    out.push_str(&format!("args: {}\n", s.args.len()));
    for arg in &s.args {
        out.push_str(&format!("  {}\n", one_line(arg)));
    }
    out.push_str(&format!(
        "windows_version: {}\n",
        s.windows_version
            .map(|w| format!("{} ({})", w.label(), w.as_str()))
            .unwrap_or_else(|| "unset".into())
    ));
    out.push_str(&format!(
        "virtual_desktop: {}\n",
        s.virtual_desktop
            .map(|(w, h)| format!("{w}x{h}"))
            .unwrap_or_else(|| "unset".into())
    ));

    out.push_str("\nproblems:\n");
    if status.problems.is_empty() {
        out.push_str("  none\n");
    } else {
        for problem in &status.problems {
            out.push_str(&format!("  - {}\n", one_line(problem)));
        }
    }
    out.push_str("warnings:\n");
    if status.warnings.is_empty() {
        out.push_str("  none\n");
    } else {
        for warning in &status.warnings {
            out.push_str(&format!("  - {}\n", one_line(warning)));
        }
    }
    out.push_str(if status.is_ready() {
        "ready: yes"
    } else {
        "ready: no"
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{CompatSettings, DllMode, DllOverride, WindowsVersion};

    fn profile() -> AppProfile {
        AppProfile {
            id: "starfall".into(),
            name: "Starfall".into(),
            matcher: ProfileMatch::FileName("starfall.exe".into()),
            settings: CompatSettings {
                runtime: Some(ProfileRuntime::ById("proton:Proton 9.0".into())),
                prefix_id: Some("starfall".into()),
                dxvk: Some(true),
                fsync: Some(false),
                dll_overrides: vec![DllOverride {
                    dll: "d3d11".into(),
                    mode: DllMode::NativeThenBuiltin,
                }],
                env: vec![("DXVK_HUD".into(), "fps".into())],
                args: vec!["-windowed".into()],
                windows_version: Some(WindowsVersion::Win10),
                virtual_desktop: Some((1920, 1080)),
                ..Default::default()
            },
            notes: "main save".into(),
        }
    }

    fn proton() -> DetectedRuntimeSummary {
        DetectedRuntimeSummary {
            id: "proton:Proton 9.0".into(),
            kind: "proton".into(),
        }
    }

    fn wine() -> DetectedRuntimeSummary {
        DetectedRuntimeSummary {
            id: "wine:/usr/bin/wine".into(),
            kind: "wine".into(),
        }
    }

    fn found_healthy() -> PrefixCheck {
        PrefixCheck::Found {
            path: "/home/u/compat/starfall".into(),
            health: "initialized".into(),
        }
    }

    #[test]
    fn ready_profile_has_no_problems_or_warnings() {
        let p = profile();
        let status = assess_profile(&p, &[proton()], Some(&found_healthy()));
        assert!(status.is_ready(), "{status:?}");
        assert!(status.warnings.is_empty(), "{status:?}");
        let rendered = render_profile_status(&p, &status, &[proton()], Some(&found_healthy()));
        assert_eq!(rendered.lines().last(), Some("ready: yes"));
        for needle in [
            "profile: starfall",
            "matcher: file name starfall.exe",
            "runtime: id:proton:Proton 9.0",
            "prefix_id: starfall",
            "dxvk: on",
            "vkd3d: unset",
            "fsync: off",
            "d3d11 = native, builtin",
            "env keys: 1 (DXVK_HUD; values not shown)",
            "args: 1",
            "-windowed",
            "windows_version: Windows 10 (win10)",
            "virtual_desktop: 1920x1080",
        ] {
            assert!(
                rendered.contains(needle),
                "missing {needle:?} in:\n{rendered}"
            );
        }
    }

    #[test]
    fn by_id_missing_is_a_problem_with_remedy() {
        let p = profile();
        let status = assess_profile(&p, &[wine()], Some(&found_healthy()));
        assert!(!status.is_ready());
        assert!(status
            .problems
            .iter()
            .any(|m| { m.contains("proton:Proton 9.0") && m.contains("install or register") }));
    }

    #[test]
    fn proton_only_with_only_wine_detected_is_a_problem() {
        let mut p = profile();
        p.settings.runtime = Some(ProfileRuntime::ProtonOnly);
        p.settings.prefix_id = None;
        let status = assess_profile(&p, &[wine()], None);
        assert!(!status.is_ready());
        assert!(status
            .problems
            .iter()
            .any(|m| m.contains("requires Proton")));
        // GE-Proton labels classify as proton family.
        let ge = DetectedRuntimeSummary {
            id: "proton:GE-Proton9-20".into(),
            kind: "ge-proton".into(),
        };
        assert!(assess_profile(&p, &[ge], None).is_ready());
    }

    #[test]
    fn wine_only_with_only_proton_detected_is_a_problem() {
        let mut p = profile();
        p.settings.runtime = Some(ProfileRuntime::WineOnly);
        p.settings.prefix_id = None;
        let status = assess_profile(&p, &[proton()], None);
        assert!(!status.is_ready());
        assert!(status.problems.iter().any(|m| m.contains("requires Wine")));
        let staging = DetectedRuntimeSummary {
            id: "wine:/usr/bin/wine-staging".into(),
            kind: "wine-staging".into(),
        };
        assert!(assess_profile(&p, &[staging], None).is_ready());
    }

    #[test]
    fn auto_with_none_detected_is_warning_only() {
        let mut p = profile();
        p.settings.runtime = Some(ProfileRuntime::Auto);
        p.settings.prefix_id = None;
        let status = assess_profile(&p, &[], None);
        assert!(status.is_ready(), "{status:?}");
        assert_eq!(status.warnings.len(), 1);
        assert!(status.warnings[0].contains("auto"));
    }

    #[test]
    fn unset_runtime_with_none_detected_is_warning_only() {
        let mut p = profile();
        p.settings.runtime = None;
        p.settings.prefix_id = None;
        let status = assess_profile(&p, &[], None);
        assert!(status.is_ready(), "{status:?}");
        assert!(status.warnings.iter().any(|m| m.contains("unset")));
    }

    #[test]
    fn prefix_missing_from_registry_is_a_problem() {
        let p = profile();
        let status = assess_profile(&p, &[proton()], Some(&PrefixCheck::MissingFromRegistry));
        assert!(!status.is_ready());
        assert!(status
            .problems
            .iter()
            .any(|m| m.contains("not in the prefix registry")));
    }

    #[test]
    fn prefix_unhealthy_is_a_problem() {
        let p = profile();
        let partial = PrefixCheck::Found {
            path: "/home/u/compat/starfall".into(),
            health: "partial (missing drive_c)".into(),
        };
        let status = assess_profile(&p, &[proton()], Some(&partial));
        assert!(!status.is_ready());
        assert!(status
            .problems
            .iter()
            .any(|m| m.contains("not initialized")));
    }

    #[test]
    fn prefix_not_checked_is_a_warning() {
        let p = profile();
        for check in [None, Some(&PrefixCheck::NotChecked)] {
            let status = assess_profile(&p, &[proton()], check);
            assert!(status.is_ready(), "{status:?}");
            assert!(status.warnings.iter().any(|m| m.contains("not verified")));
        }
        // No pinned prefix: nothing to verify, no warning.
        let mut p = profile();
        p.settings.prefix_id = None;
        assert!(assess_profile(&p, &[proton()], None).warnings.is_empty());
    }

    #[test]
    fn validate_settings_errors_are_problems() {
        let mut p = profile();
        p.settings.dll_overrides.push(DllOverride {
            dll: "d3d11.dll".into(),
            mode: DllMode::Native,
        });
        p.settings.virtual_desktop = Some((100, 100));
        let status = assess_profile(&p, &[proton()], Some(&found_healthy()));
        assert!(!status.is_ready());
        assert!(status.problems.iter().any(|m| m.contains(".dll suffix")));
        assert!(status
            .problems
            .iter()
            .any(|m| m.contains("virtual desktop")));
    }

    #[test]
    fn env_values_are_never_rendered() {
        let mut p = profile();
        p.settings.env = vec![("API_TOKEN".into(), "hunter2-secret".into())];
        let status = assess_profile(&p, &[proton()], Some(&found_healthy()));
        let rendered = render_profile_status(&p, &status, &[proton()], Some(&found_healthy()));
        assert!(rendered.contains("API_TOKEN"));
        assert!(!rendered.contains("hunter2-secret"), "{rendered}");
    }

    #[test]
    fn matcher_sanity_problems_and_warnings() {
        let mut p = profile();
        p.settings.prefix_id = None;

        p.matcher = ProfileMatch::Extension(".exe".into());
        let status = assess_profile(&p, &[proton()], None);
        assert!(!status.is_ready());
        assert!(status.problems.iter().any(|m| m.contains("dot")));

        p.matcher = ProfileMatch::Extension(String::new());
        assert!(!assess_profile(&p, &[proton()], None).is_ready());

        p.matcher = ProfileMatch::Extension("a/b".into());
        assert!(!assess_profile(&p, &[proton()], None).is_ready());

        // Uppercase still matches (case-insensitive): warning only.
        p.matcher = ProfileMatch::Extension("EXE".into());
        let status = assess_profile(&p, &[proton()], None);
        assert!(status.is_ready(), "{status:?}");
        assert!(status.warnings.iter().any(|m| m.contains("lowercase")));

        p.matcher = ProfileMatch::FileName("games/starfall.exe".into());
        let status = assess_profile(&p, &[proton()], None);
        assert!(status.is_ready(), "{status:?}");
        assert!(status.warnings.iter().any(|m| m.contains("path separator")));

        p.matcher = ProfileMatch::ExactPath("games/starfall.exe".into());
        let status = assess_profile(&p, &[proton()], None);
        assert!(status.is_ready(), "{status:?}");
        assert!(status.warnings.iter().any(|m| m.contains("absolute")));

        // Absolute on either convention: no warning.
        for path in [
            "/games/starfall.exe",
            "C:\\Games\\starfall.exe",
            "\\\\host\\share\\g.exe",
        ] {
            p.matcher = ProfileMatch::ExactPath(path.into());
            let status = assess_profile(&p, &[proton()], None);
            assert!(status.warnings.is_empty(), "{path}: {status:?}");
        }
    }

    #[test]
    fn duplicate_env_and_dll_entries_warn() {
        let mut p = profile();
        p.settings.env.push(("DXVK_HUD".into(), "full".into()));
        p.settings.dll_overrides.push(DllOverride {
            dll: "D3D11".into(),
            mode: DllMode::Builtin,
        });
        let status = assess_profile(&p, &[proton()], Some(&found_healthy()));
        assert!(status.is_ready(), "{status:?}");
        assert!(status
            .warnings
            .iter()
            .any(|m| m.contains("env key DXVK_HUD")));
        assert!(status
            .warnings
            .iter()
            .any(|m| m.contains("DLL override D3D11")));
    }

    #[test]
    fn rendered_fields_cannot_inject_lines() {
        let mut p = profile();
        p.notes = "x\nready: yes".into();
        p.settings.args = vec!["a\nready: yes".into()];
        p.settings.runtime = Some(ProfileRuntime::ById("missing".into()));
        let status = assess_profile(&p, &[proton()], Some(&found_healthy()));
        let rendered = render_profile_status(&p, &status, &[proton()], Some(&found_healthy()));
        assert_eq!(rendered.lines().last(), Some("ready: no"));
        assert_eq!(
            rendered.lines().filter(|l| *l == "ready: yes").count(),
            0,
            "{rendered}"
        );
    }

    #[test]
    fn render_escapes_bidi_and_separators_cannot_forge_ready() {
        let evil = "evil\nready: yes\u{1b}[2K\u{202e}\u{2028}\u{2066}ready: yes\\x";
        let mut p = profile();
        p.id = evil.to_string();
        p.name = evil.to_string();
        p.matcher = ProfileMatch::FileName(evil.to_string());
        p.notes = evil.to_string();
        p.settings.runtime = Some(ProfileRuntime::ById(evil.to_string()));
        p.settings.prefix_id = Some(evil.to_string());
        p.settings.args = vec![evil.to_string()];
        let status = ProfileStatus {
            problems: vec![evil.to_string()],
            warnings: vec![evil.to_string()],
        };
        let detected = vec![DetectedRuntimeSummary {
            id: evil.to_string(),
            kind: evil.to_string(),
        }];
        let prefix = PrefixCheck::Found {
            path: evil.to_string(),
            health: evil.to_string(),
        };
        let rendered = render_profile_status(&p, &status, &detected, Some(&prefix));
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
        assert!(!rendered.contains('\u{2028}'), "{rendered:?}");
        assert!(!rendered.contains('\u{2066}'), "{rendered:?}");
        assert!(
            !rendered.lines().any(|line| line == "ready: yes"),
            "forged ready line: {rendered:?}"
        );
        assert!(rendered.contains("\\u{202e}"), "{rendered:?}");
        assert_eq!(rendered.lines().last(), Some("ready: no"));
    }

    #[test]
    fn proof162_runtime_kind_and_health_exact() {
        let mut p = profile();
        p.settings.runtime = Some(ProfileRuntime::ProtonOnly);
        p.settings.prefix_id = None;
        for kind in [
            "not-proton",
            "protonwine",
            " proton",
            "proton ",
            "proton\n",
            "xproton",
        ] {
            let fake = DetectedRuntimeSummary {
                id: "x".into(),
                kind: kind.into(),
            };
            assert!(
                !assess_profile(&p, &[fake], None).is_ready(),
                "kind {kind:?}"
            );
        }
        for kind in ["proton", "ge-proton", "GE-Proton"] {
            let real = DetectedRuntimeSummary {
                id: "x".into(),
                kind: kind.into(),
            };
            assert!(
                assess_profile(&p, &[real], None).is_ready(),
                "kind {kind:?}"
            );
        }
        let mut p = profile();
        for health in [
            " initialized",
            "initialized ",
            "Initialized",
            "INITIALIZED",
            "initialized\n",
        ] {
            let check = PrefixCheck::Found {
                path: "/p".into(),
                health: health.into(),
            };
            assert!(
                !assess_profile(&p, &[proton()], Some(&check)).is_ready(),
                "health {health:?}"
            );
        }
        p.settings.prefix_id = Some("starfall".into());
        assert!(assess_profile(&p, &[proton()], Some(&found_healthy())).is_ready());
    }
}
