//! Template instantiate / backup-set apply materialization
//! (Leap-37/38 execution): turn a recorded job template or
//! backup set into real jobs in the jobs file.
//!
//! Recorded templates/sets carry labels, not typed values,
//! so materialization parses them strictly and refuses by
//! name instead of guessing:
//! - schedule label: the editor/jobs-file grammar
//!   (`manual`, `hourly`, `daily HH:MM`,
//!   `weekly <0-6> HH:MM`, `monthly <1-31> HH:MM`);
//! - retention label: `keep <keep-last>` or
//!   `keep <keep-last>/<keep-days>` (free-form text such as
//!   a GFS shorthand refuses; relabel the template/set);
//! - source/destination labels: absolute paths, or `~/...`
//!   expanded against a stated home. Relative labels and
//!   `~user` forms refuse (a cwd-dependent job would back
//!   up different trees depending on who launches it).
//!
//! Created jobs are always disabled: materializing never
//! silently schedules a backup, and no backup runs. The
//! recorded exclusion count is not carried (templates/sets
//! store a count, not patterns); the report names it so
//! patterns can be added in the editor before enabling.
//! Set application is all-or-nothing: every job is built
//! and validated before the jobs file is touched, and the
//! file is replaced through the existing atomic
//! `save_jobs_file`. A malformed existing jobs file refuses
//! and is never overwritten.

use std::path::{Path, PathBuf};

use crate::backup_set::{BackupSet, ConflictStrategy, SetJob};
use crate::job_templates::{JobTemplate, JobTemplates};
use crate::{BackupJob, Retention};

/// Strict retention-label grammar for materialization.
pub fn parse_retention_label(label: &str) -> Result<Retention, String> {
    let bad = || {
        format!(
            "retention label {label:?} is not materializable (want `keep <keep-last>` or `keep <keep-last>/<keep-days>`); relabel the template/set instead of guessing"
        )
    };
    let rest = label.strip_prefix("keep ").ok_or_else(bad)?;
    let (last, days) = match rest.split_once('/') {
        Some((last, days)) => (last, Some(days)),
        None => (rest, None),
    };
    let keep_last: usize = crate::parse_canonical(last).ok_or_else(bad)?;
    if keep_last == 0 {
        return Err(bad());
    }
    let keep_days = match days {
        Some(days) => Some(crate::parse_canonical_u64(days).ok_or_else(bad)?),
        None => None,
    };
    Ok(Retention {
        keep_last,
        keep_days,
    })
}

/// Expand one recorded path label. Absolute labels pass
/// through; `~` / `~/...` expand against the stated home;
/// anything else refuses by name.
pub fn expand_path_label(label: &str, what: &str, home: Option<&Path>) -> Result<PathBuf, String> {
    if label == "~" || label.starts_with("~/") {
        let home = home.ok_or_else(|| {
            format!("{what} label {label:?} needs a home directory to expand `~`; none stated")
        })?;
        if !home.is_absolute() {
            return Err(format!(
                "stated home {} is not absolute; refusing to expand {what} label {label:?}",
                home.display()
            ));
        }
        let rest = label[1..].trim_start_matches('/');
        // `~/../x` would escape the stated home while
        // looking home-relative; refuse rather than resolve.
        if rest.split('/').any(|part| part == ".." || part == ".") {
            return Err(format!(
                "{what} label {label:?} holds `.`/`..` segments; refusing"
            ));
        }
        return Ok(if rest.is_empty() {
            home.to_path_buf()
        } else {
            home.join(rest)
        });
    }
    if label.starts_with('~') {
        return Err(format!(
            "{what} label {label:?} uses a `~user` form; refusing (use an absolute path or `~/...`)"
        ));
    }
    let path = PathBuf::from(label);
    if !path.is_absolute() {
        return Err(format!(
            "{what} label {label:?} is relative; refusing (materialized jobs need absolute or `~/...` paths)"
        ));
    }
    Ok(path)
}

struct Shape<'a> {
    name: &'a str,
    sources: &'a [String],
    destination: &'a str,
    schedule: &'a str,
    retention: &'a str,
    exclusions: u64,
}

fn build_job(shape: &Shape<'_>, home: Option<&Path>) -> Result<(BackupJob, Vec<String>), String> {
    let schedule = crate::editor::parse_schedule_text(shape.schedule).map_err(|e| {
        format!(
            "job {:?} schedule label {:?} is not materializable: {e}",
            shape.name, shape.schedule
        )
    })?;
    let retention =
        parse_retention_label(shape.retention).map_err(|e| format!("job {:?}: {e}", shape.name))?;
    let mut sources = Vec::new();
    for source in shape.sources {
        sources.push(expand_path_label(source, "source", home)?);
    }
    let destination = expand_path_label(shape.destination, "destination", home)?;
    let mut job = BackupJob::new(shape.name.to_string(), sources, destination);
    job.schedule = schedule;
    job.retention = retention;
    // Never silently schedule a materialized job, and never
    // invent exclude patterns from a recorded count.
    job.enabled = false;
    job.excludes = Vec::new();
    job.validate().map_err(|e| e.to_string())?;
    let mut lines = vec![format!(
        "job {:?} (id {:?}): {} source(s) -> {}, schedule {}, retention keep {}{}, disabled",
        job.name,
        job.id,
        job.sources.len(),
        job.destination.display(),
        crate::editor::schedule_text(job.schedule),
        job.retention.keep_last,
        job.retention
            .keep_days
            .map(|d| format!("/{d}"))
            .unwrap_or_default(),
    )];
    if shape.exclusions > 0 {
        lines.push(format!(
            "job {:?}: {} recorded exclusion(s) not carried (templates/sets store a count, not patterns); add patterns in the editor before enabling",
            job.name, shape.exclusions
        ));
    }
    Ok((job, lines))
}

fn name_or_id_taken(existing: &[BackupJob], name: &str, id: &str) -> Option<String> {
    existing
        .iter()
        .find(|j| j.name.eq_ignore_ascii_case(name) || j.id == id)
        .map(|j| format!("{:?} (id {:?})", j.name, j.id))
}

/// Build the real job a template instantiates to, checked
/// against the existing jobs. Pure: writes nothing.
pub fn materialize_template(
    book: &JobTemplates,
    template_name: &str,
    new_job_name: &str,
    existing: &[BackupJob],
    home: Option<&Path>,
) -> Result<(BackupJob, Vec<String>), String> {
    // Reuse the plan's refusals (unknown template, padded /
    // secret-shaped / template-repeating new name).
    book.instantiate_plan(template_name, new_job_name)?;
    let template: &JobTemplate = book.get(template_name).expect("plan checked presence");
    let (job, mut lines) = build_job(
        &Shape {
            name: new_job_name,
            sources: &template.sources,
            destination: &template.destination,
            schedule: &template.schedule,
            retention: &template.retention,
            exclusions: template.exclusions,
        },
        home,
    )?;
    if let Some(taken) = name_or_id_taken(existing, &job.name, &job.id) {
        return Err(format!(
            "jobs file already holds {taken}; refusing to instantiate {:?} over it",
            job.name
        ));
    }
    lines.insert(
        0,
        format!(
            "Instantiate: create job {:?} from template {:?}",
            job.name, template.name
        ),
    );
    lines.push(
        "Created disabled; no backup runs. Review sources/exclusions in the editor, then enable."
            .into(),
    );
    Ok((job, lines))
}

/// Build every job a backup set applies to, checked against
/// the existing jobs under the conflict strategy.
/// All-or-nothing and pure: any refusal builds nothing the
/// caller may save.
pub fn materialize_set(
    set: &BackupSet,
    existing: &[BackupJob],
    strategy: ConflictStrategy,
    home: Option<&Path>,
) -> Result<(Vec<BackupJob>, Vec<String>), String> {
    set.validate()?;
    let mut lines = vec![format!(
        "Apply backup set {:?} ({} job(s)) under conflict strategy {}",
        set.name,
        set.jobs.len(),
        strategy.token()
    )];
    let mut built: Vec<BackupJob> = Vec::new();
    for set_job in &set.jobs {
        let (mut job, job_lines) = build_set_job(set_job, home)?;
        // Conflicts are judged against existing jobs plus
        // jobs already built from this set (slug collisions
        // inside one set must not slip through).
        let mut pool: Vec<BackupJob> = existing.to_vec();
        pool.extend(built.iter().cloned());
        if let Some(taken) = name_or_id_taken(&pool, &job.name, &job.id) {
            match strategy {
                ConflictStrategy::Refuse => {
                    return Err(format!(
                        "jobs file already holds {taken}; refusing to apply set {:?} (choose skip or rename); nothing was written",
                        set.name
                    ));
                }
                ConflictStrategy::SkipExisting => {
                    lines.push(format!(
                        "job {:?} conflicts with existing {taken}; skipped",
                        job.name
                    ));
                    continue;
                }
                ConflictStrategy::RenameImported => {
                    let original = job.name.clone();
                    let mut renamed = None;
                    for n in 2..=99u32 {
                        let candidate = format!("{original} ({n})");
                        let probe = BackupJob::new(
                            candidate.clone(),
                            job.sources.clone(),
                            job.destination.clone(),
                        );
                        if name_or_id_taken(&pool, &candidate, &probe.id).is_none() {
                            renamed = Some((candidate, probe.id));
                            break;
                        }
                    }
                    let Some((candidate, id)) = renamed else {
                        return Err(format!(
                            "job {original:?} conflicts with existing {taken} and every rename up to (99) is taken; refusing; nothing was written"
                        ));
                    };
                    lines.push(format!(
                        "job {original:?} conflicts with existing {taken}; applied as {candidate:?}"
                    ));
                    job.name = candidate;
                    job.id = id;
                    job.validate().map_err(|e| e.to_string())?;
                }
            }
        }
        lines.extend(job_lines);
        built.push(job);
    }
    lines.push(format!(
        "{} job(s) to create, all disabled; no backup runs.",
        built.len()
    ));
    Ok((built, lines))
}

fn build_set_job(
    set_job: &SetJob,
    home: Option<&Path>,
) -> Result<(BackupJob, Vec<String>), String> {
    build_job(
        &Shape {
            name: &set_job.name,
            sources: &set_job.sources,
            destination: &set_job.destination,
            schedule: &set_job.schedule,
            retention: &set_job.retention,
            exclusions: set_job.exclusions,
        },
        home,
    )
}

fn load_existing(jobs_path: &Path) -> Result<Vec<BackupJob>, String> {
    match std::fs::symlink_metadata(jobs_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "jobs file {} is not a regular non-symlink file; refusing to overwrite it",
                    jobs_path.display()
                ));
            }
            crate::load_jobs_file(jobs_path).map_err(|e| {
                format!(
                    "existing jobs file {} does not parse ({e}); refusing to overwrite it",
                    jobs_path.display()
                )
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("cannot read {}: {e}", jobs_path.display())),
    }
}

/// Instantiate a template into the jobs file (created if
/// absent). Returns report lines; on any refusal the jobs
/// file is untouched.
pub fn instantiate_template_to_jobs_file(
    book: &JobTemplates,
    template_name: &str,
    new_job_name: &str,
    jobs_path: &Path,
    home: Option<&Path>,
) -> Result<Vec<String>, String> {
    let mut jobs = load_existing(jobs_path)?;
    let (job, mut lines) = materialize_template(book, template_name, new_job_name, &jobs, home)?;
    jobs.push(job);
    crate::save_jobs_file(jobs_path, &jobs).map_err(|e| e.to_string())?;
    lines.push(format!("jobs file updated: {}", jobs_path.display()));
    Ok(lines)
}

/// Apply a backup set into the jobs file (created if
/// absent), all-or-nothing. Returns report lines; on any
/// refusal the jobs file is untouched. A set that applies
/// zero jobs (all skipped) writes nothing.
pub fn apply_set_to_jobs_file(
    set: &BackupSet,
    strategy: ConflictStrategy,
    jobs_path: &Path,
    home: Option<&Path>,
) -> Result<Vec<String>, String> {
    let mut jobs = load_existing(jobs_path)?;
    let (built, mut lines) = materialize_set(set, &jobs, strategy, home)?;
    if built.is_empty() {
        lines.push("nothing to create; jobs file untouched".into());
        return Ok(lines);
    }
    jobs.extend(built);
    crate::save_jobs_file(jobs_path, &jobs).map_err(|e| e.to_string())?;
    lines.push(format!("jobs file updated: {}", jobs_path.display()));
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn template_book() -> JobTemplates {
        let mut book = JobTemplates::default();
        book.record(
            JobTemplate::parse_spec(
                "Docs nightly|~/Documents,/srv/data|/media/backup|daily 02:00|keep 7/30|3",
            )
            .unwrap(),
        )
        .unwrap();
        book
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-materialize-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn retention_label_grammar_is_strict() {
        assert_eq!(
            parse_retention_label("keep 7").unwrap(),
            Retention {
                keep_last: 7,
                keep_days: None
            }
        );
        assert_eq!(
            parse_retention_label("keep 7/30").unwrap().keep_days,
            Some(30)
        );
        for bad in [
            "gfs 7d/4w/6m",
            "keep 0",
            "keep 07",
            "keep 7/",
            "keep 7/30/2",
            "7/30",
            "keep -1",
            "keep 7 / 30",
        ] {
            assert!(parse_retention_label(bad).is_err(), "label {bad:?}");
        }
    }

    #[test]
    fn path_labels_expand_or_refuse() {
        let home = Path::new("/home/tester");
        assert_eq!(
            expand_path_label("~/Documents", "source", Some(home)).unwrap(),
            PathBuf::from("/home/tester/Documents")
        );
        assert_eq!(
            expand_path_label("/srv/data", "source", None).unwrap(),
            PathBuf::from("/srv/data")
        );
        for bad in [
            "Documents",
            "./Documents",
            "~other/Documents",
            "~/../etc",
            "~/./x",
        ] {
            assert!(
                expand_path_label(bad, "source", Some(home)).is_err(),
                "label {bad:?}"
            );
        }
        assert!(expand_path_label("~/Documents", "source", None).is_err());
    }

    #[test]
    fn instantiate_creates_disabled_job_in_jobs_file() {
        let dir = temp_dir("instantiate");
        let jobs_path = dir.join("jobs.txt");
        let home = Path::new("/home/tester");
        let lines = instantiate_template_to_jobs_file(
            &template_book(),
            "Docs nightly",
            "Docs copy",
            &jobs_path,
            Some(home),
        )
        .unwrap();
        let text = lines.join("\n");
        assert!(text.contains("disabled"), "{text}");
        assert!(
            text.contains("3 recorded exclusion(s) not carried"),
            "{text}"
        );
        let jobs = crate::load_jobs_file(&jobs_path).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].name, "Docs copy");
        assert!(!jobs[0].enabled);
        assert_eq!(jobs[0].sources[0], PathBuf::from("/home/tester/Documents"));
        assert_eq!(jobs[0].retention.keep_last, 7);
        assert_eq!(jobs[0].retention.keep_days, Some(30));
        // Second instantiate over the same name refuses and
        // leaves the file byte-identical.
        let before = fs::read(&jobs_path).unwrap();
        assert!(instantiate_template_to_jobs_file(
            &template_book(),
            "Docs nightly",
            "Docs copy",
            &jobs_path,
            Some(home),
        )
        .is_err());
        assert_eq!(fs::read(&jobs_path).unwrap(), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unmaterializable_labels_refuse_and_write_nothing() {
        let dir = temp_dir("refuse");
        let jobs_path = dir.join("jobs.txt");
        let mut book = JobTemplates::default();
        book.record(
            JobTemplate::parse_spec("Old|~/Documents|/media/b|daily 02:00|gfs 7d/4w/6m|0").unwrap(),
        )
        .unwrap();
        let err = instantiate_template_to_jobs_file(
            &book,
            "Old",
            "Old copy",
            &jobs_path,
            Some(Path::new("/home/tester")),
        )
        .unwrap_err();
        assert!(err.contains("gfs 7d/4w/6m"), "{err}");
        assert!(!jobs_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_apply_strategies_and_all_or_nothing() {
        let dir = temp_dir("set");
        let jobs_path = dir.join("jobs.txt");
        let home = Some(Path::new("/home/tester"));
        let set = BackupSet::parse_spec(
            "Home;Docs|~/Documents|/media/b|daily 02:00|keep 7/30|0;Photos|~/Pictures|/media/p|weekly 0 03:00|keep 4|0",
        )
        .unwrap();
        let lines =
            apply_set_to_jobs_file(&set, ConflictStrategy::Refuse, &jobs_path, home).unwrap();
        assert!(lines.join("\n").contains("2 job(s) to create"));
        assert_eq!(crate::load_jobs_file(&jobs_path).unwrap().len(), 2);
        // Refuse: re-applying conflicts, file untouched.
        let before = fs::read(&jobs_path).unwrap();
        assert!(apply_set_to_jobs_file(&set, ConflictStrategy::Refuse, &jobs_path, home).is_err());
        assert_eq!(fs::read(&jobs_path).unwrap(), before);
        // Skip: nothing created, nothing written.
        let lines =
            apply_set_to_jobs_file(&set, ConflictStrategy::SkipExisting, &jobs_path, home).unwrap();
        assert!(lines.join("\n").contains("jobs file untouched"));
        assert_eq!(fs::read(&jobs_path).unwrap(), before);
        // Rename: deterministic (2) names appended.
        apply_set_to_jobs_file(&set, ConflictStrategy::RenameImported, &jobs_path, home).unwrap();
        let jobs = crate::load_jobs_file(&jobs_path).unwrap();
        assert_eq!(jobs.len(), 4);
        assert!(jobs.iter().any(|j| j.name == "Docs (2)"));
        assert!(jobs.iter().all(|j| !j.enabled));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_existing_jobs_file_is_never_overwritten() {
        let dir = temp_dir("malformed");
        let jobs_path = dir.join("jobs.txt");
        fs::write(&jobs_path, "not a jobs file\n").unwrap();
        assert!(instantiate_template_to_jobs_file(
            &template_book(),
            "Docs nightly",
            "Docs copy",
            &jobs_path,
            Some(Path::new("/home/tester")),
        )
        .is_err());
        assert_eq!(fs::read_to_string(&jobs_path).unwrap(), "not a jobs file\n");
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn cli_apply_flags_require_jobs_and_do_not_combine() {
        let parse = |args: &[&str]| crate::parse_args(args.iter().map(|a| a.to_string()));
        assert!(parse(&[
            "--job-templates",
            "/tmp/t",
            "--template-instantiate-apply",
            "Docs=Copy",
            "--jobs",
            "/tmp/jobs.txt",
        ])
        .is_ok());
        // Missing --jobs refuses.
        assert!(parse(&[
            "--job-templates",
            "/tmp/t",
            "--template-instantiate-apply",
            "Docs=Copy",
        ])
        .is_err());
        // Plan and apply cannot combine.
        assert!(parse(&[
            "--job-templates",
            "/tmp/t",
            "--template-instantiate",
            "Docs=Copy",
            "--template-instantiate-apply",
            "Docs=Copy",
            "--jobs",
            "/tmp/jobs.txt",
        ])
        .is_err());
        assert!(parse(&[
            "--backup-set",
            "/tmp/s",
            "--set-apply",
            "Home",
            "--jobs",
            "/tmp/jobs.txt",
            "--set-strategy",
            "rename",
        ])
        .is_ok());
        assert!(parse(&["--backup-set", "/tmp/s", "--set-apply", "Home"]).is_err());
        assert!(parse(&["--set-apply", "Home", "--jobs", "/tmp/jobs.txt"]).is_err());
    }
}
