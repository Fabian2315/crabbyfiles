//! Family-gate seam: publish the current family decision for
//! one child as a small tab-separated file that other
//! components (login/lock/auth) can read without linking the
//! shell's family model.
//!
//! The seam lives at `<settings dir>/applets/family-gate.txt`
//! — that is `roots.state_dir.join("family-gate.txt")`, since
//! [`BackendRoots::state_dir`] already ends in `applets`
//! (beside `family-usage.txt`). It is written with the same
//! guarded atomic 0600 write as the other applet state files:
//! same-directory temp file plus rename, symlinked parent or
//! target refused, missing parents created.
//!
//! Format (fixed key order, tab-separated, trailing newline):
//!
//! ```text
//! crabby-family-gate 3
//! child<TAB><name>
//! date<TAB>YYYY-MM-DD
//! hour<TAB><0-23>
//! decision<TAB>allowed|bedtime|screen-time-exhausted|category-blocked|app-not-allowed|corrupt-state|no-profile
//! remaining-mins<TAB><N|none>
//! category<TAB><name|none>
//! app<TAB><name|none>
//! writer-pid<TAB><N>
//! updated-epoch-secs<TAB><N>
//! ```
//!
//! The stamp (writer pid + publish epoch, since v2) lets login/lock
//! judge freshness: the session loop refreshes an unchanged
//! verdict at least every 120s, and readers fail closed on a
//! clock-skewed or >600s-unrefreshed stamp. A one-shot CLI
//! publish is a snapshot whose writer exits at once; it stays
//! usable until it ages out.
//!
//! `remaining-mins` is a number only for `allowed` with a
//! known remainder; every other decision writes `none`.
//! `category` is the literal `none` only when no category was
//! supplied, so a real category named `none` is refused on
//! publish/render to keep the seam unambiguous. Child and
//! category names are non-empty, at most 64 bytes, and carry
//! no control characters (tab/newline included, which keeps
//! the line format safe).
//!
//! The `app` line (v3) records the exact app identity that
//! was checked against the child's allowed-apps list, or
//! `none` when the caller supplied no identity (a
//! session-level verdict; launch readers must then treat the
//! app as unchecked, not allowed). `app-not-allowed` and
//! `corrupt-state` come from
//! `settings_applet_consumers::FamilyLaunchDecision` via the
//! launch-aware publish functions; the legacy
//! [`FamilyDecision`] functions publish `app none` and cannot
//! express either (a legacy `Bedtime` may already be the
//! lossy mapping of corrupt state). App identities are
//! non-empty, at most 96 bytes (the family model's entry
//! cap), control-free, and not the reserved `none`.
//!
//! Honest limits: this publishes a decision snapshot; it does
//! not enforce anything, and the snapshot goes stale as time
//! passes or usage accrues — a reader must check the
//! date/hour it was computed for. The file is owner-only
//! (0600) but not tamper-proof against the account that owns
//! it, same as the usage record.

use std::io;
use std::path::PathBuf;

use crate::family_usage::{family_decision_now, family_launch_decision_now};
use crate::settings_applet_backends::{write_atomic_0600, BackendRoots};
use crate::settings_applet_consumers::{FamilyDecision, FamilyLaunchDecision};

/// Refresh cadence for an unchanged verdict; mirrors
/// `crabby_auth::family_gate::GATE_REFRESH_SECS` (readers
/// fail closed past 600s unrefreshed).
pub const GATE_REFRESH_SECS: u64 = 120;

/// Seam file path: `<settings dir>/applets/family-gate.txt`
/// (`state_dir` already is the `applets` directory).
pub fn family_gate_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("family-gate.txt")
}

fn validate_name(what: &str, name: &str) -> Result<(), String> {
    // Bidi/zero-width identity is refused like the family
    // model refuses it (proof23).
    if name.is_empty()
        || name.len() > 64
        || name
            .chars()
            .any(|c| c.is_control() || crate::settings_bundle::is_bidi_or_zero_width(c))
    {
        return Err(format!(
            "invalid {what}: {name:?} (non-empty, at most 64 bytes, no control characters)"
        ));
    }
    Ok(())
}

fn validate_app(app: Option<&str>) -> Result<(), String> {
    if let Some(app) = app {
        if app.is_empty()
            || app.len() > 96
            || app
                .chars()
                .any(|c| c.is_control() || crate::settings_bundle::is_bidi_or_zero_width(c))
        {
            return Err(format!(
                "invalid app: {app:?} (non-empty, at most 96 bytes, no control characters)"
            ));
        }
        if app == "none" {
            return Err("invalid app: \"none\" is reserved for no identity checked".into());
        }
    }
    Ok(())
}

fn validate_category(category: Option<&str>) -> Result<(), String> {
    if let Some(category) = category {
        validate_name("category", category)?;
        if category == "none" {
            return Err("invalid category: \"none\" is reserved for an absent category".into());
        }
    }
    Ok(())
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Strict `YYYY-MM-DD` real calendar date (leap years
/// included, years 0001..=9999), mirroring `family_usage`.
fn validate_date(date: &str) -> Result<(), String> {
    let b = date.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let mut n: i64 = 0;
        for &c in &b[range] {
            if !c.is_ascii_digit() {
                return None;
            }
            n = n * 10 + i64::from(c - b'0');
        }
        Some(n)
    };
    let parsed = if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
        match (digits(0..4), digits(5..7), digits(8..10)) {
            (Some(year), Some(month), Some(day)) => Some((year, month, day)),
            _ => None,
        }
    } else {
        None
    };
    let valid = match parsed {
        Some((year, month, day)) if year != 0 && (1..=12).contains(&month) => {
            let month_days = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ if is_leap_year(year) => 29,
                _ => 28,
            };
            day >= 1 && day <= month_days
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(format!("invalid date: {date:?} (YYYY-MM-DD)"))
    }
}

fn validate_inputs(
    child: &str,
    date: &str,
    hour: u8,
    category: Option<&str>,
) -> Result<(), String> {
    validate_name("child", child)?;
    validate_date(date)?;
    if hour > 23 {
        return Err(format!("invalid hour: {hour} (0..=23)"));
    }
    validate_category(category)
}

/// Decision token and remaining minutes exactly as they
/// appear in the seam (`remaining-mins` is `Some` only for
/// `allowed` with a known remainder).
pub fn decision_token(decision: &FamilyDecision) -> (&'static str, Option<u32>) {
    match decision {
        FamilyDecision::Allowed { remaining_mins } => ("allowed", *remaining_mins),
        FamilyDecision::Bedtime => ("bedtime", None),
        FamilyDecision::ScreenTimeExhausted => ("screen-time-exhausted", None),
        FamilyDecision::CategoryBlocked(_) => ("category-blocked", None),
        FamilyDecision::NoProfile => ("no-profile", None),
    }
}

/// Decision token and remaining minutes for a launch
/// decision, including `app-not-allowed` and `corrupt-state`.
pub fn launch_decision_token(decision: &FamilyLaunchDecision) -> (&'static str, Option<u32>) {
    match decision {
        FamilyLaunchDecision::Allowed { remaining_mins } => ("allowed", *remaining_mins),
        FamilyLaunchDecision::Bedtime => ("bedtime", None),
        FamilyLaunchDecision::ScreenTimeExhausted => ("screen-time-exhausted", None),
        FamilyLaunchDecision::CategoryBlocked(_) => ("category-blocked", None),
        FamilyLaunchDecision::AppNotAllowed(_) => ("app-not-allowed", None),
        FamilyLaunchDecision::CorruptState(_) => ("corrupt-state", None),
        FamilyLaunchDecision::NoProfile => ("no-profile", None),
    }
}

/// Legacy decision as a launch decision. Lossy in reverse:
/// a legacy `Bedtime` that was the corrupt-state mapping
/// stays `bedtime` here, because the distinction was already
/// discarded upstream.
fn as_launch(decision: &FamilyDecision) -> FamilyLaunchDecision {
    match decision {
        FamilyDecision::NoProfile => FamilyLaunchDecision::NoProfile,
        FamilyDecision::Allowed { remaining_mins } => FamilyLaunchDecision::Allowed {
            remaining_mins: *remaining_mins,
        },
        FamilyDecision::Bedtime => FamilyLaunchDecision::Bedtime,
        FamilyDecision::ScreenTimeExhausted => FamilyLaunchDecision::ScreenTimeExhausted,
        FamilyDecision::CategoryBlocked(cat) => FamilyLaunchDecision::CategoryBlocked(cat.clone()),
    }
}

fn render_body_launch(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
) -> Result<String, String> {
    validate_inputs(child, date, hour, category)?;
    validate_app(app)?;
    let effective_category = match decision {
        FamilyLaunchDecision::CategoryBlocked(blocked) => Some(blocked.as_str()),
        _ => category,
    };
    validate_category(effective_category)?;
    // The refused app carried by the decision is the identity
    // rendered; a caller-supplied identity that disagrees is
    // a programming error, refused rather than rendered
    // ambiguously.
    let effective_app = match decision {
        FamilyLaunchDecision::AppNotAllowed(refused) => {
            if let Some(supplied) = app {
                if supplied != refused {
                    return Err(format!(
                        "app identity mismatch: decision refused {refused:?}, caller supplied {supplied:?}"
                    ));
                }
            }
            Some(refused.as_str())
        }
        _ => app,
    };
    validate_app(effective_app)?;
    let (token, remaining) = launch_decision_token(decision);
    let remaining = remaining.map_or_else(|| "none".to_string(), |n| n.to_string());
    let category = effective_category.unwrap_or("none");
    let app = effective_app.unwrap_or("none");
    Ok(format!(
        "child\t{child}\n\
         date\t{date}\n\
         hour\t{hour}\n\
         decision\t{token}\n\
         remaining-mins\t{remaining}\n\
         category\t{category}\n\
         app\t{app}\n"
    ))
}

fn render_body(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> Result<String, String> {
    render_body_launch(child, date, hour, &as_launch(decision), category, None)
}

/// Dedup key for an unchanged verdict: the seam body without
/// the stamp, so a refresh republishes only the stamp.
pub fn family_gate_dedup_key(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> Result<String, String> {
    render_body(child, date, hour, decision, category)
}

/// [`family_gate_dedup_key`] for a launch decision with its
/// checked app identity (`None` = no identity supplied).
pub fn family_gate_launch_dedup_key(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
) -> Result<String, String> {
    render_body_launch(child, date, hour, decision, category, app)
}

/// Render the v2 seam text with an explicit stamp. Pure:
/// validates every field and writes nothing. For
/// `CategoryBlocked`, the blocked category carried by the
/// decision is the one rendered (it is the category that was
/// checked); otherwise the supplied `category` is rendered,
/// or `none` when absent.
pub fn render_family_gate_stamped(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> Result<String, String> {
    render_family_gate_launch_stamped(
        child,
        date,
        hour,
        &as_launch(decision),
        category,
        None,
        writer_pid,
        updated_epoch_secs,
    )
}

/// [`render_family_gate_stamped`] for a launch decision with
/// its checked app identity. Pure: validates every field and
/// writes nothing.
#[allow(clippy::too_many_arguments)]
pub fn render_family_gate_launch_stamped(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> Result<String, String> {
    if writer_pid == 0 {
        return Err("invalid writer-pid: 0 (must be >= 1)".into());
    }
    let body = render_body_launch(child, date, hour, decision, category, app)?;
    Ok(format!(
        "crabby-family-gate 3\n{body}writer-pid\t{writer_pid}\n\
         updated-epoch-secs\t{updated_epoch_secs}\n"
    ))
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Render stamped with this process and the current epoch.
pub fn render_family_gate(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> Result<String, String> {
    render_family_gate_stamped(
        child,
        date,
        hour,
        decision,
        category,
        std::process::id(),
        now_epoch_secs(),
    )
}

/// Publish an already-computed `decision` for `child` at
/// `date`/`hour` to [`family_gate_file`] with the guarded
/// atomic 0600 write, returning the rendered seam text (so a
/// caller that republishes on change can dedup against it).
/// Invalid input is an [`io::ErrorKind::InvalidInput`] error
/// and nothing is written. This is the publish half of
/// [`publish_family_gate`] for callers that already hold a
/// decision, such as the session-services tick.
pub fn publish_family_gate_decision(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> io::Result<String> {
    publish_family_gate_decision_at(
        roots,
        child,
        date,
        hour,
        decision,
        category,
        std::process::id(),
        now_epoch_secs(),
    )
}

/// [`publish_family_gate_decision`] with an explicit stamp,
/// for the session loop (tick epoch) and tests.
#[allow(clippy::too_many_arguments)]
pub fn publish_family_gate_decision_at(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> io::Result<String> {
    publish_family_gate_launch_decision_at(
        roots,
        child,
        date,
        hour,
        &as_launch(decision),
        category,
        None,
        writer_pid,
        updated_epoch_secs,
    )
}

/// [`publish_family_gate_decision_at`] for a launch decision
/// with its checked app identity (`None` = no identity was
/// supplied; the seam then records `app none` and launch
/// readers treat every app as unchecked).
#[allow(clippy::too_many_arguments)]
pub fn publish_family_gate_launch_decision_at(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> io::Result<String> {
    let text = render_family_gate_launch_stamped(
        child,
        date,
        hour,
        decision,
        category,
        app,
        writer_pid,
        updated_epoch_secs,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    write_atomic_0600(&family_gate_file(roots), &text).map_err(io::Error::other)?;
    Ok(text)
}

/// Compute the current decision for `child` at `date`/`hour`
/// (via `family_usage::family_decision_now`, so tracked usage
/// counts and corrupt usage fails closed) and publish it to
/// [`family_gate_file`] with the guarded atomic 0600 write.
/// Invalid input is an error and nothing is written. Returns
/// the decision that was published.
pub fn publish_family_gate(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
) -> io::Result<FamilyDecision> {
    validate_inputs(child, date, hour, category)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let decision = family_decision_now(roots, child, hour, date, category);
    publish_family_gate_decision(roots, child, date, hour, &decision, category)?;
    Ok(decision)
}

/// Compute the current launch decision for `child` launching
/// exactly `app` at `date`/`hour` (via
/// `family_usage::family_launch_decision_now`, so tracked
/// usage counts, the allowed-apps list is consulted, and
/// corrupt family state publishes as `corrupt-state`) and
/// publish it, with the checked identity, to
/// [`family_gate_file`]. Invalid input is an error and
/// nothing is written. Returns the decision published.
pub fn publish_family_gate_launch(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
    app: &str,
) -> io::Result<FamilyLaunchDecision> {
    validate_inputs(child, date, hour, category)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    validate_app(Some(app)).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let decision = family_launch_decision_now(roots, child, hour, date, category, app);
    publish_family_gate_launch_decision_at(
        roots,
        child,
        date,
        hour,
        &decision,
        category,
        Some(app),
        std::process::id(),
        now_epoch_secs(),
    )?;
    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_family;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familygate-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn seed_family(r: &BackendRoots) {
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }

    #[test]
    fn render_exact_bytes_each_decision() {
        let cases: [(FamilyDecision, Option<&str>, &str, &str, &str); 6] = [
            (
                FamilyDecision::Allowed {
                    remaining_mins: Some(45),
                },
                Some("school"),
                "allowed",
                "45",
                "school",
            ),
            (
                FamilyDecision::Allowed {
                    remaining_mins: None,
                },
                None,
                "allowed",
                "none",
                "none",
            ),
            (FamilyDecision::Bedtime, None, "bedtime", "none", "none"),
            (
                FamilyDecision::ScreenTimeExhausted,
                Some("school"),
                "screen-time-exhausted",
                "none",
                "school",
            ),
            (
                FamilyDecision::CategoryBlocked("games".into()),
                Some("games"),
                "category-blocked",
                "none",
                "games",
            ),
            (
                FamilyDecision::NoProfile,
                None,
                "no-profile",
                "none",
                "none",
            ),
        ];
        for (decision, category, token, remaining, rendered_category) in cases {
            let text = render_family_gate_stamped(
                "Kid",
                "2026-12-18",
                12,
                &decision,
                category,
                4242,
                1_000_000,
            )
            .unwrap();
            assert_eq!(
                text,
                format!(
                    "crabby-family-gate 3\n\
                     child\tKid\n\
                     date\t2026-12-18\n\
                     hour\t12\n\
                     decision\t{token}\n\
                     remaining-mins\t{remaining}\n\
                     category\t{rendered_category}\n\
                     app\tnone\n\
                     writer-pid\t4242\n\
                     updated-epoch-secs\t1000000\n"
                ),
                "{decision:?}"
            );
        }
        // CategoryBlocked renders the blocked category even
        // when the caller passes none.
        let text = render_family_gate(
            "Kid",
            "2026-12-18",
            0,
            &FamilyDecision::CategoryBlocked("games".into()),
            None,
        )
        .unwrap();
        assert!(text.contains("category\tgames\n"), "{text:?}");
        assert!(text.starts_with("crabby-family-gate 3\n"), "{text:?}");
        assert!(text.contains("hour\t0\n"), "{text:?}");
    }

    #[test]
    fn render_rejects_invalid_inputs() {
        let allowed = FamilyDecision::Allowed {
            remaining_mins: Some(1),
        };
        for child in ["", "a\tb", "a\nb", "a\u{7}b"] {
            assert!(
                render_family_gate(child, "2026-12-18", 12, &allowed, None).is_err(),
                "{child:?}"
            );
        }
        assert!(render_family_gate(&"x".repeat(65), "2026-12-18", 12, &allowed, None).is_err());
        assert!(render_family_gate(&"x".repeat(64), "2026-12-18", 12, &allowed, None).is_ok());
        for category in ["", "none", "a\tb", "a\nb"] {
            assert!(
                render_family_gate("Kid", "2026-12-18", 12, &allowed, Some(category)).is_err(),
                "{category:?}"
            );
        }
        assert!(
            render_family_gate("Kid", "2026-12-18", 12, &allowed, Some(&"y".repeat(65))).is_err()
        );
        for date in [
            "",
            "2026-2-18",
            "2026/12/18",
            "2026-13-01",
            "2026-02-29",
            "2026-04-31",
            "0000-01-01",
            "2026-12-18x",
        ] {
            assert!(
                render_family_gate("Kid", date, 12, &allowed, None).is_err(),
                "{date:?}"
            );
        }
        // Leap day in a leap year is real.
        assert!(render_family_gate("Kid", "2028-02-29", 23, &allowed, None).is_ok());
        assert!(render_family_gate("Kid", "2026-12-18", 24, &allowed, None).is_err());
    }

    #[test]
    fn publish_round_trip_exact_content_and_mode() {
        let r = roots("roundtrip");
        seed_family(&r);
        let decision = publish_family_gate(&r, "Kid", 12, "2026-12-18", Some("school")).unwrap();
        assert_eq!(
            decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        let path = family_gate_file(&r);
        assert_eq!(path, r.state_dir.join("family-gate.txt"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with(
                "crabby-family-gate 3\nchild\tKid\ndate\t2026-12-18\nhour\t12\n\
                 decision\tallowed\nremaining-mins\t60\ncategory\tschool\napp\tnone\nwriter-pid\t"
            ),
            "{text:?}"
        );
        assert!(text.contains("\nupdated-epoch-secs\t"), "{text:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Republishing replaces the snapshot atomically.
        let decision = publish_family_gate(&r, "Kid", 21, "2026-12-18", None).unwrap();
        assert_eq!(decision, FamilyDecision::Bedtime);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("decision\tbedtime\n"), "{text:?}");
        assert!(text.contains("remaining-mins\tnone\n"), "{text:?}");
        assert!(
            text.contains("category\tnone\napp\tnone\nwriter-pid\t"),
            "{text:?}"
        );
    }

    #[test]
    fn publish_no_profile() {
        let r = roots("noprofile");
        let decision = publish_family_gate(&r, "Ghost", 12, "2026-12-18", None).unwrap();
        assert_eq!(decision, FamilyDecision::NoProfile);
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(
            text.starts_with(
                "crabby-family-gate 3\nchild\tGhost\ndate\t2026-12-18\nhour\t12\n\
                 decision\tno-profile\nremaining-mins\tnone\ncategory\tnone\napp\tnone\nwriter-pid\t"
            ),
            "{text:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn publish_symlinked_target_refused_victim_intact() {
        let r = roots("symlink-target");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        std::os::unix::fs::symlink(&victim, family_gate_file(&r)).unwrap();
        assert!(publish_family_gate(&r, "Kid", 12, "2026-12-18", None).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        // Symlinked state dir: cannot redirect the write.
        let r = roots("symlink-parent");
        let victim_dir = r.state_dir.parent().unwrap().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &r.state_dir).unwrap();
        assert!(publish_family_gate(&r, "Kid", 12, "2026-12-18", None).is_err());
        assert!(!victim_dir.join("family-gate.txt").exists());
    }

    #[test]
    fn publish_invalid_input_writes_nothing() {
        let r = roots("invalid");
        seed_family(&r);
        for (child, hour, date, category) in [
            ("", 12, "2026-12-18", None),
            ("a\tb", 12, "2026-12-18", None),
            ("Kid", 24, "2026-12-18", None),
            ("Kid", 12, "2026-02-29", None),
            ("Kid", 12, "not-a-date", None),
            ("Kid", 12, "2026-12-18", Some("none")),
            ("Kid", 12, "2026-12-18", Some("")),
            ("Kid", 12, "2026-12-18", Some("a\nb")),
        ] {
            assert!(
                publish_family_gate(&r, child, hour, date, category).is_err(),
                "{child:?} {hour} {date:?} {category:?}"
            );
            assert!(!family_gate_file(&r).exists());
        }
        let long = "x".repeat(65);
        assert!(publish_family_gate(&r, &long, 12, "2026-12-18", None).is_err());
        assert!(!family_gate_file(&r).exists());
    }

    #[test]
    fn publish_decision_returns_rendered_text_and_validates() {
        let r = roots("publish-decision");
        // No profile seeded: the supplied decision is
        // published as-is, not recomputed.
        let decision = FamilyDecision::Allowed {
            remaining_mins: Some(9),
        };
        let text = publish_family_gate_decision_at(
            &r,
            "Kid",
            "2026-12-18",
            12,
            &decision,
            Some("school"),
            4242,
            1_000_000,
        )
        .unwrap();
        assert_eq!(
            text,
            render_family_gate_stamped(
                "Kid",
                "2026-12-18",
                12,
                &decision,
                Some("school"),
                4242,
                1_000_000
            )
            .unwrap()
        );
        // Dedup key ignores the stamp; pid 0 is refused.
        assert_eq!(
            family_gate_dedup_key("Kid", "2026-12-18", 12, &decision, Some("school")).unwrap(),
            "child\tKid\ndate\t2026-12-18\nhour\t12\ndecision\tallowed\n\
             remaining-mins\t9\ncategory\tschool\napp\tnone\n"
        );
        assert!(
            render_family_gate_stamped("Kid", "2026-12-18", 12, &decision, None, 0, 1_000_000)
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(family_gate_file(&r)).unwrap(), text);
        // Invalid input: InvalidInput, existing file untouched.
        let error =
            publish_family_gate_decision(&r, "Kid", "2026-02-29", 12, &decision, None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(family_gate_file(&r)).unwrap(), text);
    }
    #[test]
    fn publish_launch_threads_app_identity_and_corrupt_state() {
        let r = roots("launch");
        // Kid: Paint-only allowlist, no bedtime/cap interference.
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();
        // Allowed app: identity recorded beside the verdict.
        let decision =
            publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, "Paint").unwrap();
        assert_eq!(
            decision,
            FamilyLaunchDecision::Allowed {
                remaining_mins: None
            }
        );
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(text.starts_with("crabby-family-gate 3\n"), "{text:?}");
        assert!(text.contains("decision\tallowed\n"), "{text:?}");
        assert!(text.contains("app\tPaint\n"), "{text:?}");
        // Disallowed app: refusal token plus exact identity.
        let decision =
            publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, "Browser").unwrap();
        assert_eq!(
            decision,
            FamilyLaunchDecision::AppNotAllowed("Browser".into())
        );
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(text.contains("decision\tapp-not-allowed\n"), "{text:?}");
        assert!(text.contains("app\tBrowser\n"), "{text:?}");
        // Corrupt family state publishes corrupt-state, not bedtime.
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        let decision =
            publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, "Paint").unwrap();
        assert!(matches!(decision, FamilyLaunchDecision::CorruptState(_)));
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(text.contains("decision\tcorrupt-state\n"), "{text:?}");
        assert!(text.contains("app\tPaint\n"), "{text:?}");
        // Invalid/reserved/mismatched identities write nothing new.
        for app in ["", "none", "a\tb", &"x".repeat(97)] {
            assert!(
                publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, app).is_err(),
                "{app:?}"
            );
            assert_eq!(std::fs::read_to_string(family_gate_file(&r)).unwrap(), text);
        }
        assert!(render_family_gate_launch_stamped(
            "Kid",
            "2026-12-18",
            12,
            &FamilyLaunchDecision::AppNotAllowed("Browser".into()),
            None,
            Some("Paint"),
            4242,
            1_000_000,
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_bidi_identity_and_sentinel_bypass_refused() {
        let d = FamilyDecision::Allowed {
            remaining_mins: Some(30),
        };
        assert!(
            render_family_gate_stamped("sam\u{202e}max", "2026-12-18", 12, &d, None, 0, 1_000_000)
                .is_err(),
            "bidi child name rendered into gate seam"
        );
        assert!(
            validate_app(Some("none\u{200b}")).is_err(),
            "zero-width sentinel bypass accepted"
        );
        assert!(validate_category(Some("games\u{202e}")).is_err());
    }
}
