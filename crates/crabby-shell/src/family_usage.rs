//! Per-child daily screen-time usage accounting for Family.
//!
//! `settings_applet_consumers::family_decision` takes a
//! backend-supplied `used_mins`; this module is that backend
//! half. `family_launch_decision_now` is the app-identity
//! counterpart: it threads the exact app being launched into
//! `family_launch_decision`, so a non-empty allowed-apps list
//! is actually consulted (and corrupt family state stays
//! distinguishable from bedtime). It persists one total per child per calendar date in
//! `<settings dir>/applets/family-usage.txt` (beside the applet
//! state files, guarded the same way: bounded regular-file
//! read, symlinked parent/target refusal, atomic 0600 write)
//! and offers `record_usage` / `used_minutes` plus
//! `family_decision_now`, which feeds the tracked total into
//! `family_decision`.
//!
//! File format, one entry per line, sorted by child then date:
//!
//! ```text
//! child<TAB>YYYY-MM-DD<TAB>used_mins
//! ```
//!
//! Parsing is strict: a malformed line, an invalid child name
//! or date, a non-decimal or overflowing minute count, a
//! duplicate child/date pair, or an oversize file is corrupt
//! state and every entry point returns `Err` for it. Corrupt
//! state is never read as zero usage (that would silently
//! grant a fresh day) and `record_usage` never overwrites it
//! (that would destroy the evidence and reset the totals);
//! repairing or removing the file is a deliberate human act.
//! A missing file or missing entry honestly reads as zero.
//!
//! Dates are supplied by the caller as strict `YYYY-MM-DD`
//! strings (real calendar dates, leap years included); this
//! module never reads a clock, so "today" is whatever the
//! caller's local date says it is. Recording prunes entries
//! older than the [`RETENTION_DAYS`]-day window ending on the
//! recorded date; future-dated entries are kept.
//!
//! Honest limits: this is accounting only. Nothing here
//! observes a live session, proves the child is the one at
//! the keyboard, or enforces anything at login/lock — a
//! caller must tick `record_usage` while a session is active
//! (minutes between ticks, and minutes before a crash, are
//! simply not counted) and must act on `family_decision_now`;
//! that session watcher and the login/lock enforcement are
//! still owed. The state file is owner-only (0600) but not
//! tamper-proof against the account that owns it: a child
//! running as that account could edit or delete it, which
//! only a privileged helper could prevent. Read-modify-write
//! takes no lock, so concurrent recorders can lose an
//! increment; a single session watcher is assumed.

use std::io;
use std::path::{Path, PathBuf};

use crate::settings_applet_backends::{read_bounded_regular, write_atomic_0600, BackendRoots};
use crate::settings_applet_consumers::{
    family_decision, family_launch_decision, FamilyDecision, FamilyLaunchDecision,
};
use crate::settings_family;

/// Days of history kept, counting the recorded date itself:
/// recording prunes entries 31 or more days older than the
/// date being recorded.
pub const RETENTION_DAYS: i64 = 31;

/// Hard cap on stored entries. Retention bounds the dates and
/// the family model bounds the children, so a valid file is
/// far smaller; anything past this is corrupt or hostile.
const MAX_ENTRIES: usize = 1024;

pub fn usage_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("family-usage.txt")
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// Child identity is case-insensitive, matching the family
/// model's child lookup and duplicate check: "Kid" and "kid"
/// are the same child, never two usage totals.
fn same_child(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Mirror of the family model's child-name rules, so a name
/// recorded here can always match a profile: non-empty, at
/// most `MAX_NAME_LEN` bytes, no control characters (tab and
/// newline included, which also keeps the line format safe),
/// no `=`/`:` (the model serialization's separators), and no
/// leading or trailing space.
fn validate_child(child: &str) -> io::Result<()> {
    let ok = !child.is_empty()
        && child.len() <= settings_family::MAX_NAME_LEN
        && child.chars().all(|c| {
            !c.is_control() && !settings_family::is_format_spoof(c) && c != '=' && c != ':'
        })
        && !child.starts_with(' ')
        && !child.ends_with(' ');
    if ok {
        Ok(())
    } else {
        Err(invalid_input(format!("invalid child name: {child:?}")))
    }
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Strict `YYYY-MM-DD` to a day count (days since 1970-01-01,
/// proleptic Gregorian), or `None` for anything that is not a
/// real calendar date in years 0001..=9999.
fn parse_date(date: &str) -> Option<i64> {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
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
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    if year == 0 || !(1..=12).contains(&month) {
        return None;
    }
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap_year(year) => 29,
        _ => 28,
    };
    if day == 0 || day > month_days {
        return None;
    }
    // Days-from-civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn validate_date(date: &str) -> io::Result<i64> {
    parse_date(date).ok_or_else(|| invalid_input(format!("invalid date: {date:?} (YYYY-MM-DD)")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    child: String,
    date: String,
    days: i64,
    used_mins: u32,
}

/// Refuse when any existing component of `dir` is a symlink,
/// not a directory, or a `..`, mirroring the guarded write in
/// `settings_applet_backends` so reads cannot be redirected
/// through a planted link either. Missing components are fine.
fn refuse_symlinked_parent(dir: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        if comp == std::path::Component::ParentDir {
            return Err(io::Error::other(format!(
                "{} contains a parent-directory component; refusing",
                dir.display()
            )));
        }
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(io::Error::other(format!(
                        "{} is a symlink; refusing",
                        cur.display()
                    )));
                }
                if !md.is_dir() {
                    return Err(io::Error::other(format!(
                        "{} is not a directory; refusing",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io::Error::other(format!(
                    "could not stat {}: {e}",
                    cur.display()
                )))
            }
        }
    }
    Ok(())
}

/// Load and strictly parse the usage state. A missing file is
/// empty state; anything present but malformed, oversize,
/// non-regular, or behind a symlink is an error, never a
/// silent zero.
fn load_entries(roots: &BackendRoots) -> io::Result<Vec<Entry>> {
    refuse_symlinked_parent(&roots.state_dir)?;
    let path = usage_file(roots);
    let Some(text) = read_bounded_regular(&path).map_err(io::Error::other)? else {
        return Ok(Vec::new());
    };
    let mut entries: Vec<Entry> = Vec::new();
    for line in text.lines() {
        let corrupt = |why: &str| {
            invalid_data(format!(
                "{} is corrupt ({why}); refusing to guess usage",
                path.display()
            ))
        };
        let mut fields = line.split('\t');
        let (Some(child), Some(date), Some(mins), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(corrupt("line is not child<TAB>date<TAB>used_mins"));
        };
        validate_child(child).map_err(|_| corrupt("invalid child name"))?;
        let days = parse_date(date).ok_or_else(|| corrupt("invalid date"))?;
        if mins.is_empty() || !mins.bytes().all(|c| c.is_ascii_digit()) {
            return Err(corrupt("used_mins is not a decimal count"));
        }
        let used_mins: u32 = mins.parse().map_err(|_| corrupt("used_mins overflows"))?;
        if entries
            .iter()
            .any(|e: &Entry| same_child(&e.child, child) && e.date == date)
        {
            return Err(corrupt("duplicate child/date entry"));
        }
        entries.push(Entry {
            child: child.to_string(),
            date: date.to_string(),
            days,
            used_mins,
        });
        if entries.len() > MAX_ENTRIES {
            return Err(corrupt("too many entries"));
        }
    }
    Ok(entries)
}

fn store_entries(roots: &BackendRoots, entries: &[Entry]) -> io::Result<()> {
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.child.cmp(&b.child).then_with(|| a.date.cmp(&b.date)));
    let mut out = String::new();
    for e in sorted {
        out.push_str(&format!("{}\t{}\t{}\n", e.child, e.date, e.used_mins));
    }
    write_atomic_0600(&usage_file(roots), &out).map_err(io::Error::other)
}

/// Add `add_mins` to `child`'s total for `date` and return
/// the new total. Addition saturates at `u32::MAX`. Entries
/// older than the retention window ending on `date` are
/// pruned in the same write. Invalid child/date and corrupt
/// existing state are errors; corrupt state is left untouched.
pub fn record_usage(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    add_mins: u32,
) -> io::Result<u32> {
    validate_child(child)?;
    let days = validate_date(date)?;
    let mut entries = load_entries(roots)?;
    entries.retain(|e| days - e.days < RETENTION_DAYS);
    let total = match entries
        .iter_mut()
        .find(|e| same_child(&e.child, child) && e.date == date)
    {
        Some(e) => {
            e.used_mins = e.used_mins.saturating_add(add_mins);
            e.used_mins
        }
        None => {
            if entries.len() >= MAX_ENTRIES {
                return Err(invalid_data(format!(
                    "usage state already holds {MAX_ENTRIES} entries; refusing"
                )));
            }
            entries.push(Entry {
                child: child.to_string(),
                date: date.to_string(),
                days,
                used_mins: add_mins,
            });
            add_mins
        }
    };
    store_entries(roots, &entries)?;
    Ok(total)
}

/// Tracked minutes for `child` on `date`: zero when nothing
/// is recorded, `Err` on invalid input or corrupt state
/// (never a silent zero that would grant extra time).
pub fn used_minutes(roots: &BackendRoots, child: &str, date: &str) -> io::Result<u32> {
    validate_child(child)?;
    validate_date(date)?;
    let entries = load_entries(roots)?;
    Ok(entries
        .iter()
        .find(|e| same_child(&e.child, child) && e.date == date)
        .map(|e| e.used_mins)
        .unwrap_or(0))
}

/// `family_decision` fed with the tracked usage for `date`.
///
/// If the usage state cannot be read (corrupt, hostile, or an
/// invalid date from the caller), this fails closed by
/// deciding as if usage were `u32::MAX`: a child with a daily
/// cap reads `ScreenTimeExhausted`, while bedtime and
/// category checks still apply, an unlimited child is
/// unaffected, and an unknown child still reads `NoProfile`.
/// Corrupt accounting therefore never grants extra time, and
/// never locks out anyone the cap would not have limited.
pub fn family_decision_now(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
) -> FamilyDecision {
    let used = used_minutes(roots, child, date).unwrap_or(u32::MAX);
    family_decision(roots, child, hour, used, category)
}

/// `family_launch_decision` fed with the tracked usage for
/// `date`, threading the exact `app` identity being launched
/// so the profile's allowed-apps list is consulted: a
/// non-empty list refuses any app not on it
/// ([`FamilyLaunchDecision::AppNotAllowed`]), an empty list
/// is documented unrestricted, and corrupt family state
/// fails closed as [`FamilyLaunchDecision::CorruptState`].
/// Corrupt usage accounting fails closed exactly as in
/// [`family_decision_now`] (decided as `u32::MAX` used).
pub fn family_launch_decision_now(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
    app: &str,
) -> FamilyLaunchDecision {
    let used = used_minutes(roots, child, date).unwrap_or(u32::MAX);
    family_launch_decision(roots, child, hour, used, category, app)
}

/// Lossy mapping of a launch decision onto the legacy
/// [`FamilyDecision`] enum, mirroring
/// `settings_applet_consumers::family_decision`: corrupt
/// state reads as `Bedtime` (blocked) and an app refusal as
/// `CategoryBlocked(app)`. For surfaces that still speak the
/// legacy enum only; the launch decision is authoritative
/// wherever it is available.
pub fn legacy_decision(decision: &FamilyLaunchDecision) -> FamilyDecision {
    match decision {
        FamilyLaunchDecision::NoProfile => FamilyDecision::NoProfile,
        FamilyLaunchDecision::Allowed { remaining_mins } => FamilyDecision::Allowed {
            remaining_mins: *remaining_mins,
        },
        FamilyLaunchDecision::Bedtime | FamilyLaunchDecision::CorruptState(_) => {
            FamilyDecision::Bedtime
        }
        FamilyLaunchDecision::ScreenTimeExhausted => FamilyDecision::ScreenTimeExhausted,
        FamilyLaunchDecision::CategoryBlocked(cat) => FamilyDecision::CategoryBlocked(cat.clone()),
        FamilyLaunchDecision::AppNotAllowed(app) => FamilyDecision::CategoryBlocked(app.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familyusage-{tag}-{}-{}",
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

    #[test]
    fn record_and_read_round_trip() {
        let r = roots("roundtrip");
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), 0);
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 15).unwrap(), 15);
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 10).unwrap(), 25);
        assert_eq!(record_usage(&r, "Jo", "2026-12-18", 5).unwrap(), 5);
        assert_eq!(record_usage(&r, "Kid", "2026-12-19", 3).unwrap(), 3);
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), 25);
        assert_eq!(used_minutes(&r, "Jo", "2026-12-18").unwrap(), 5);
        assert_eq!(used_minutes(&r, "Kid", "2026-12-20").unwrap(), 0);
        // Strict line format, sorted by child then date.
        let text = std::fs::read_to_string(usage_file(&r)).unwrap();
        assert_eq!(
            text,
            "Jo\t2026-12-18\t5\nKid\t2026-12-18\t25\nKid\t2026-12-19\t3\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(usage_file(&r))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn accumulation_saturates() {
        let r = roots("saturate");
        assert_eq!(
            record_usage(&r, "Kid", "2026-12-18", u32::MAX).unwrap(),
            u32::MAX
        );
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 1).unwrap(), u32::MAX);
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), u32::MAX);
    }

    #[test]
    fn old_dates_pruned_to_retention_window() {
        let r = roots("prune");
        record_usage(&r, "Kid", "2026-01-01", 10).unwrap();
        // 30 days later is inside the 31-day window: kept.
        record_usage(&r, "Kid", "2026-01-31", 10).unwrap();
        assert_eq!(used_minutes(&r, "Kid", "2026-01-01").unwrap(), 10);
        // 31 days after Jan 1: Jan 1 falls out of the window.
        record_usage(&r, "Kid", "2026-02-01", 10).unwrap();
        assert_eq!(used_minutes(&r, "Kid", "2026-01-01").unwrap(), 0);
        assert_eq!(used_minutes(&r, "Kid", "2026-01-31").unwrap(), 10);
        // A future-dated entry is never pruned by an older record.
        record_usage(&r, "Kid", "2027-06-01", 7).unwrap();
        record_usage(&r, "Kid", "2026-02-02", 1).unwrap();
        assert_eq!(used_minutes(&r, "Kid", "2027-06-01").unwrap(), 7);
    }

    #[test]
    fn invalid_child_and_date_refused() {
        let r = roots("invalid");
        for child in [
            "", "a\tb", "a\nb", "a\rb", "a\u{7}b", " Kid", "Kid ", "a=b", "a:b",
        ] {
            assert!(
                record_usage(&r, child, "2026-12-18", 1).is_err(),
                "{child:?}"
            );
            assert!(used_minutes(&r, child, "2026-12-18").is_err(), "{child:?}");
        }
        let long = "x".repeat(settings_family::MAX_NAME_LEN + 1);
        assert!(record_usage(&r, &long, "2026-12-18", 1).is_err());
        for date in [
            "",
            "2026-2-18",
            "20261218",
            "2026/12/18",
            "0000-01-01",
            "2026-00-10",
            "2026-13-01",
            "2026-01-00",
            "2026-01-32",
            "2026-04-31",
            "2026-02-29", // 2026 is not a leap year
            "1900-02-29", // century not divisible by 400
            "2026-12-18 ",
            " 2026-12-18",
        ] {
            assert!(record_usage(&r, "Kid", date, 1).is_err(), "{date:?}");
            assert!(used_minutes(&r, "Kid", date).is_err(), "{date:?}");
        }
        // Real leap days pass (the 2000 entry is then pruned
        // as far outside the 2024 record's retention window).
        assert_eq!(record_usage(&r, "Kid", "2000-02-29", 1).unwrap(), 1);
        assert_eq!(record_usage(&r, "Kid", "2024-02-29", 1).unwrap(), 1);
        // Invalid records before those created nothing.
        let text = std::fs::read_to_string(usage_file(&r)).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
    }

    #[test]
    fn corrupt_state_errors_and_is_left_untouched() {
        for (tag, body) in [
            ("garbage", "not a usage line\n"),
            ("bad-mins", "Kid\t2026-12-18\tmany\n"),
            ("neg-mins", "Kid\t2026-12-18\t-5\n"),
            ("overflow", "Kid\t2026-12-18\t4294967296\n"),
            ("bad-date", "Kid\t2026-02-29\t5\n"),
            ("bad-child", "a=b\t2026-12-18\t5\n"),
            ("extra-field", "Kid\t2026-12-18\t5\textra\n"),
            ("blank-line", "Kid\t2026-12-18\t5\n\n"),
            ("duplicate", "Kid\t2026-12-18\t5\nKid\t2026-12-18\t7\n"),
        ] {
            let r = roots(tag);
            std::fs::create_dir_all(&r.state_dir).unwrap();
            std::fs::write(usage_file(&r), body).unwrap();
            // Never a silent zero, and recording does not
            // overwrite (reset) the corrupt state.
            assert!(used_minutes(&r, "Kid", "2026-12-18").is_err(), "{tag}");
            assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err(), "{tag}");
            assert_eq!(std::fs::read_to_string(usage_file(&r)).unwrap(), body);
        }
        // Oversize state is refused whole by the bounded read.
        let r = roots("oversize");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(usage_file(&r), "x".repeat(1024 * 1024 + 1)).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
        // A directory at the state path is not a regular file.
        let r = roots("dirtarget");
        std::fs::create_dir_all(usage_file(&r)).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_target_and_parent_refused_victim_intact() {
        // Symlinked state file: neither read nor written through.
        let r = roots("symlink-target");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "Kid\t2026-12-18\t999\n").unwrap();
        std::os::unix::fs::symlink(&victim, usage_file(&r)).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "Kid\t2026-12-18\t999\n"
        );
        // Symlinked state dir: writes (and reads) cannot be
        // redirected into the victim directory.
        let r = roots("symlink-parent");
        let victim_dir = r.state_dir.parent().unwrap().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &r.state_dir).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
        assert!(!victim_dir.join("family-usage.txt").exists());
    }

    fn seed_family(r: &BackendRoots) {
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        s.add_child(kid).unwrap();
        let mut teen =
            settings_family::ChildProfile::new("Teen", settings_family::AgeBand::Teen).unwrap();
        teen.blocked_categories = vec!["games".into()];
        s.add_child(teen).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }

    #[test]
    fn decision_now_tracks_usage_to_exhaustion() {
        let r = roots("decision");
        seed_family(&r);
        assert_eq!(
            family_decision_now(&r, "Ghost", 12, "2026-12-18", None),
            FamilyDecision::NoProfile
        );
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        record_usage(&r, "Kid", "2026-12-18", 45).unwrap();
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", Some("school")),
            FamilyDecision::Allowed {
                remaining_mins: Some(15)
            }
        );
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", Some("games")),
            FamilyDecision::CategoryBlocked("games".into())
        );
        // Bedtime wins over remaining screen time.
        assert_eq!(
            family_decision_now(&r, "Kid", 21, "2026-12-18", None),
            FamilyDecision::Bedtime
        );
        record_usage(&r, "Kid", "2026-12-18", 15).unwrap();
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::ScreenTimeExhausted
        );
        // A new date starts fresh.
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-19", None),
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
    }

    #[test]
    fn launch_decision_now_threads_app_identity_and_fails_closed() {
        let r = roots("launch-decision");
        // Kid with an exact-match allowlist: Paint only.
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();
        // Allowed app passes with tracked remaining time.
        assert_eq!(
            family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, "Paint"),
            FamilyLaunchDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        // Disallowed app refused, exact-match only; the legacy
        // decision (no identity) cannot see the refusal, which
        // is exactly the unwired gap this closes.
        assert_eq!(
            family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, "Browser"),
            FamilyLaunchDecision::AppNotAllowed("Browser".into())
        );
        assert_eq!(
            family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, "paint"),
            FamilyLaunchDecision::AppNotAllowed("paint".into())
        );
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        // Corrupt family state fails closed with its own
        // variant, never NoProfile/unrestricted, for any app.
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        for app in ["Paint", "Browser"] {
            assert!(matches!(
                family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, app),
                FamilyLaunchDecision::CorruptState(_)
            ));
        }
        // Legacy mapping stays blocked for both new variants.
        assert_eq!(
            legacy_decision(&FamilyLaunchDecision::AppNotAllowed("Browser".into())),
            FamilyDecision::CategoryBlocked("Browser".into())
        );
        assert_eq!(
            legacy_decision(&FamilyLaunchDecision::CorruptState("x".into())),
            FamilyDecision::Bedtime
        );
    }

    #[test]
    fn decision_now_fails_closed_on_corrupt_usage() {
        let r = roots("decision-corrupt");
        seed_family(&r);
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        // Capped child: exhausted, never a fresh day.
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::ScreenTimeExhausted
        );
        // Bedtime still wins; unlimited child unaffected except
        // category checks; unknown child still has no profile.
        assert_eq!(
            family_decision_now(&r, "Kid", 21, "2026-12-18", None),
            FamilyDecision::Bedtime
        );
        assert_eq!(
            family_decision_now(&r, "Teen", 12, "2026-12-18", None),
            FamilyDecision::Allowed {
                remaining_mins: None
            }
        );
        assert_eq!(
            family_decision_now(&r, "Teen", 12, "2026-12-18", Some("games")),
            FamilyDecision::CategoryBlocked("games".into())
        );
        assert_eq!(
            family_decision_now(&r, "Ghost", 12, "2026-12-18", None),
            FamilyDecision::NoProfile
        );
        // An invalid caller date fails closed the same way.
        let r2 = roots("decision-baddate");
        seed_family(&r2);
        assert_eq!(
            family_decision_now(&r2, "Kid", 12, "not-a-date", None),
            FamilyDecision::ScreenTimeExhausted
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familyusage-proof15-{tag}-{}-{}",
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

    #[test]
    fn proof15_case_variant_child_identity_not_split() {
        // The family model treats child names case-insensitively
        // (settings_family child lookup / duplicate check), so usage
        // accounting must too: recording as "Kid" and reading as
        // "kid" must not silently report a fresh zero day.
        let r = roots("case-variant");
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 30).unwrap(), 30);
        assert_eq!(
            used_minutes(&r, "kid", "2026-12-18").unwrap(),
            30,
            "case-variant lookup split the child's usage identity"
        );
        // A stored file holding both spellings for one date is a
        // duplicate child/date pair, i.e. corrupt, never two totals.
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(usage_file(&r), "Kid\t2026-12-18\t30\nkid\t2026-12-18\t5\n").unwrap();
        assert!(
            used_minutes(&r, "Kid", "2026-12-18").is_err(),
            "case-variant duplicate entries must be corrupt state"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_bidi_child_name_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-proof22-family-{}", std::process::id()));
        let roots = BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        assert!(record_usage(&roots, "Kid\u{202e}", "2026-12-18", 15).is_err());
    }
}
