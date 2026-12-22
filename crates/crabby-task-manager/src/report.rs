//! Per-process diagnostic report: one shareable text document
//! combining the sampler row, ancestor chain, subtree totals,
//! the deep inspector view, and any health findings naming
//! the process. This is the "send me details about that
//! process" surface behind the Details panel and the agent
//! `process_report` verb.
//!
//! Privacy is explicit, not accidental:
//!
//! - By default the report is *redacted*: exe/cwd paths, fd
//!   targets, and the command line are omitted (fd kinds are
//!   still counted), because a report is meant to be pasted
//!   into a bug report or handed to an agent. The local GUI
//!   export passes `include_paths: true` only for the
//!   machine's own user, like `lsof`.
//! - Every interpolated name/path is sanitized (control
//!   characters, including newlines, become `?`) and capped,
//!   so a hostile process name cannot forge report sections.
//! - Unavailable fields say so; nothing renders as a fake
//!   zero. Thread/fd listings are capped and truncation is
//!   stated with exact totals.
//! - No telemetry, no file contents, read-only.

use crate::bounded::{redact_cmdline, truncate_chars, MAX_NAME_CHARS};
use crate::insights::{ancestor_chain, subtree_summary, Finding};
use crate::inspector::{format_cpu_list, ProcessInspection};
use crate::{human_bytes, human_kb, ProcRow};

/// Default cap on thread rows in one report.
pub const MAX_REPORT_THREADS: usize = 64;
/// Default cap on fd rows in one report (paths mode only).
pub const MAX_REPORT_FDS: usize = 64;
/// Hard cap on report size in characters.
pub const MAX_REPORT_CHARS: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportOptions {
    /// Include exe/cwd/fd target paths and the command line.
    /// Default false (redacted, shareable).
    pub include_paths: bool,
    pub max_threads: usize,
    pub max_fds: usize,
}

impl Default for ReportOptions {
    fn default() -> Self {
        ReportOptions {
            include_paths: false,
            max_threads: MAX_REPORT_THREADS,
            max_fds: MAX_REPORT_FDS,
        }
    }
}

/// One built report plus the metadata a host needs to label
/// it without re-parsing the text.
#[derive(Clone, Debug, PartialEq)]
pub struct ProcessReport {
    pub pid: u32,
    pub name: String,
    /// True when paths/cmdline were omitted.
    pub redacted: bool,
    /// True when any listing or the whole report was capped.
    pub truncated: bool,
    pub findings: usize,
    pub text: String,
}

/// Sanitize one interpolated value: control characters
/// (newlines included) and Unicode format/bidi controls become
/// `?`, length is capped. `char::is_control` covers only Cc;
/// a hostile process name carrying U+202E (right-to-left
/// override) or zero-width joiners could otherwise visually
/// forge report sections in a pasted bug report even with
/// newlines stripped.
fn clean(value: &str, cap: usize) -> String {
    let sanitized: String = value
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c,
                    '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
            {
                '?'
            } else {
                c
            }
        })
        .collect();
    truncate_chars(&sanitized, cap)
}

fn opt_kb(value: Option<u64>) -> String {
    value.map(human_kb).unwrap_or_else(|| "unavailable".into())
}

fn opt_bytes(value: Option<u64>) -> String {
    value
        .map(human_bytes)
        .unwrap_or_else(|| "unavailable".into())
}

fn opt_num<T: std::fmt::Display>(value: Option<T>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "unavailable".into())
}

/// Build the report for `pid` from one snapshot. `inspection`
/// is the deep view when the caller already has it (GUI
/// cache / agent backend); `None` renders an honest
/// "not inspected" section instead of inventing rows.
/// Returns `None` when the pid is not in the snapshot.
pub fn build_process_report(
    rows: &[ProcRow],
    pid: u32,
    inspection: Option<&ProcessInspection>,
    findings: &[Finding],
    options: ReportOptions,
) -> Option<ProcessReport> {
    let row = rows.iter().find(|r| r.proc.pid == pid)?;
    let proc = &row.proc;
    let name = clean(&proc.name, MAX_NAME_CHARS);
    let mut truncated = false;
    let mut out = String::new();
    out.push_str(&format!(
        "Crabby Task Manager process report: {name} (pid {pid})\n"
    ));
    out.push_str(if options.include_paths {
        "Paths: included (local export)\n"
    } else {
        "Paths: redacted (exe/cwd/fd targets/cmdline omitted)\n"
    });

    out.push_str("\n[process]\n");
    out.push_str(&format!("name: {name}\n"));
    out.push_str(&format!("pid: {pid}\n"));
    out.push_str(&format!("parent pid: {}\n", proc.ppid));
    out.push_str(&format!(
        "user: {} (uid {})\n",
        clean(&proc.user, MAX_NAME_CHARS),
        proc.uid
    ));
    out.push_str(&format!("state: {} ({})\n", proc.state, proc.state_label()));
    let cpu_pct = if row.cpu_pct.is_finite() {
        row.cpu_pct.clamp(0.0, 100_000.0)
    } else {
        0.0
    };
    out.push_str(&format!("cpu: {cpu_pct:.1}% of one core\n"));
    out.push_str(&format!("cpu time: {:.2}s\n", proc.cpu_time_secs()));
    out.push_str(&format!("rss: {}\n", human_kb(proc.rss_kb)));
    out.push_str(&format!("virtual size: {}\n", human_kb(proc.vsize_kb)));
    out.push_str(&format!("swap: {}\n", human_kb(proc.swap_kb)));
    out.push_str(&format!("threads: {}\n", proc.threads));
    out.push_str(&format!("io read: {}\n", opt_bytes(proc.io_read_bytes)));
    out.push_str(&format!("io write: {}\n", opt_bytes(proc.io_write_bytes)));
    out.push_str(&format!("open fds: {}\n", opt_num(proc.fd_count)));
    out.push_str(&format!("open handles: {}\n", opt_num(proc.handle_count)));
    out.push_str(&format!(
        "start ticks: {}\n",
        if proc.start_ticks == 0 {
            "unavailable".to_string()
        } else {
            proc.start_ticks.to_string()
        }
    ));
    if options.include_paths {
        // Even unredacted, credential-shaped argv values are
        // masked, same as the audited cmdline read.
        out.push_str(&format!(
            "command line: {}\n",
            clean(&redact_cmdline(&proc.cmdline), 1024)
        ));
    }

    let ancestors = ancestor_chain(rows, pid, 32);
    out.push_str("\n[ancestors]\n");
    if ancestors.is_empty() {
        out.push_str("none in snapshot\n");
    } else {
        for (ancestor_pid, ancestor_name) in &ancestors {
            out.push_str(&format!(
                "- {} (pid {})\n",
                clean(ancestor_name, MAX_NAME_CHARS),
                ancestor_pid
            ));
        }
    }

    out.push_str("\n[subtree]\n");
    match subtree_summary(rows, pid, 64) {
        Some(subtree) => {
            truncated |= subtree.truncated;
            out.push_str(&format!("descendants: {}\n", subtree.descendant_count));
            out.push_str(&format!(
                "subtree cpu: {:.1}% of one core\n",
                subtree.cpu_pct
            ));
            out.push_str(&format!("subtree rss: {}\n", human_kb(subtree.rss_kb)));
            out.push_str(&format!("subtree threads: {}\n", subtree.threads));
            out.push_str(&format!("subtree swap: {}\n", human_kb(subtree.swap_kb)));
            out.push_str(&format!(
                "subtree io read: {}\n",
                opt_bytes(subtree.io_read_bytes)
            ));
            out.push_str(&format!(
                "subtree io write: {}\n",
                opt_bytes(subtree.io_write_bytes)
            ));
            if subtree.truncated {
                out.push_str("descendant pid list truncated in summary\n");
            }
        }
        None => out.push_str("unavailable\n"),
    }

    out.push_str("\n[inspector]\n");
    match inspection {
        None => out.push_str("not inspected\n"),
        Some(insp) if !insp.available => {
            out.push_str("unavailable on this platform/process\n");
            for note in &insp.notes {
                out.push_str(&format!("note: {}\n", clean(note, 512)));
            }
        }
        Some(insp) => {
            if options.include_paths {
                out.push_str(&format!(
                    "exe: {}\n",
                    insp.exe
                        .as_deref()
                        .map(|p| clean(p, 512))
                        .unwrap_or_else(|| "unavailable".into())
                ));
                out.push_str(&format!(
                    "cwd: {}\n",
                    insp.cwd
                        .as_deref()
                        .map(|p| clean(p, 512))
                        .unwrap_or_else(|| "unavailable".into())
                ));
            }
            out.push_str(&format!(
                "wait channel: {}\n",
                insp.wait_channel
                    .as_deref()
                    .map(|w| clean(w, MAX_NAME_CHARS))
                    .unwrap_or_else(|| "unavailable".into())
            ));
            out.push_str(&format!(
                "cgroup: {}\n",
                insp.cgroup
                    .as_deref()
                    .map(|c| clean(c, 256))
                    .unwrap_or_else(|| "unavailable".into())
            ));
            out.push_str(&format!(
                "affinity: {}\n",
                insp.affinity
                    .as_deref()
                    .map(format_cpu_list)
                    .unwrap_or_else(|| "unavailable".into())
            ));
            out.push_str(&format!(
                "memory nodes: {}\n",
                insp.mems_allowed
                    .as_deref()
                    .map(format_cpu_list)
                    .unwrap_or_else(|| "unavailable".into())
            ));
            out.push_str(&format!(
                "context switches: voluntary {}, nonvoluntary {}\n",
                opt_num(insp.voluntary_ctx_switches),
                opt_num(insp.nonvoluntary_ctx_switches)
            ));
            out.push_str(&format!("peak rss: {}\n", opt_kb(insp.peak_rss_kb)));
            out.push_str(&format!(
                "peak virtual size: {}\n",
                opt_kb(insp.peak_vsize_kb)
            ));
            let mem = &insp.memory;
            out.push_str(&format!("memory rss: {}\n", opt_kb(mem.rss_kb)));
            out.push_str(&format!("memory pss: {}\n", opt_kb(mem.pss_kb)));
            out.push_str(&format!("memory uss: {}\n", opt_kb(mem.uss_kb())));
            out.push_str(&format!("memory shared: {}\n", opt_kb(mem.shared_kb())));
            out.push_str(&format!("memory swap: {}\n", opt_kb(mem.swap_kb)));
            out.push_str(&format!("memory anonymous: {}\n", opt_kb(mem.anonymous_kb)));
            out.push_str(&format!("memory locked: {}\n", opt_kb(mem.locked_kb)));
            let signals = [
                ("pending", &insp.signals.pending),
                ("blocked", &insp.signals.blocked),
                ("ignored", &insp.signals.ignored),
                ("caught", &insp.signals.caught),
            ];
            for (label, mask) in signals {
                out.push_str(&format!(
                    "signals {label}: {}\n",
                    if mask.is_empty() {
                        "none".to_string()
                    } else {
                        mask.join(", ")
                    }
                ));
            }

            out.push_str(&format!("\n[threads] {} total\n", insp.thread_total));
            let thread_cap = options.max_threads.min(MAX_REPORT_THREADS * 4);
            for thread in insp.threads.iter().take(thread_cap) {
                out.push_str(&format!(
                    "- tid {} {} state {} cpu {:.2}s last cpu {}\n",
                    thread.tid,
                    clean(&thread.name, MAX_NAME_CHARS),
                    thread.state,
                    thread.cpu_time_secs(),
                    opt_num(thread.last_cpu)
                ));
            }
            if insp.threads_truncated || insp.threads.len() > thread_cap {
                truncated = true;
                out.push_str(&format!(
                    "thread list truncated ({} of {} shown)\n",
                    insp.threads.len().min(thread_cap),
                    insp.thread_total
                ));
            }

            out.push_str(&format!("\n[open fds] {} total\n", insp.fd_total));
            for (kind, count) in insp.fd_kind_counts() {
                out.push_str(&format!("- {}: {}\n", kind.label(), count));
            }
            if options.include_paths {
                let fd_cap = options.max_fds.min(MAX_REPORT_FDS * 4);
                for fd in insp.fds.iter().take(fd_cap) {
                    out.push_str(&format!(
                        "- fd {} {} {}\n",
                        fd.fd,
                        fd.kind.label(),
                        clean(&fd.target, 512)
                    ));
                }
                if insp.fds_truncated || insp.fds.len() > fd_cap {
                    truncated = true;
                    out.push_str(&format!(
                        "fd list truncated ({} of {} shown)\n",
                        insp.fds.len().min(fd_cap),
                        insp.fd_total
                    ));
                }
            } else if insp.fds_truncated {
                truncated = true;
                out.push_str("fd enumeration truncated; kind counts are a floor\n");
            }

            if !insp.limits.is_empty() {
                out.push_str("\n[limits]\n");
                for limit in &insp.limits {
                    out.push_str(&format!(
                        "- {}: soft {} hard {}{}\n",
                        clean(&limit.name, MAX_NAME_CHARS),
                        clean(&limit.soft, 64),
                        clean(&limit.hard, 64),
                        if limit.units.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", clean(&limit.units, 64))
                        }
                    ));
                }
            }
            for note in &insp.notes {
                out.push_str(&format!("note: {}\n", clean(note, 512)));
            }
        }
    }

    let own: Vec<&Finding> = findings.iter().filter(|f| f.pid == Some(pid)).collect();
    out.push_str(&format!("\n[health findings] {}\n", own.len()));
    for finding in &own {
        out.push_str(&format!(
            "- {} {}: {}\n",
            finding.severity.label(),
            finding.code,
            clean(&finding.message, 512)
        ));
    }

    if out.chars().count() > MAX_REPORT_CHARS {
        truncated = true;
        out = out.chars().take(MAX_REPORT_CHARS).collect();
        out.push_str("\n[report truncated]\n");
    }

    Some(ProcessReport {
        pid,
        name,
        redacted: !options.include_paths,
        truncated,
        findings: own.len(),
        text: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::{FdInfo, FdKind, LimitInfo, MemoryComposition, SignalMasks, ThreadInfo};
    use crate::ProcInfo;

    fn row(pid: u32, ppid: u32, name: &str) -> ProcRow {
        ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.to_string(),
                cmdline: format!("/usr/bin/{name} --secret-token abc"),
                user: "user".into(),
                uid: 1000,
                state: 'S',
                ticks: 250,
                rss_kb: 2048,
                vsize_kb: 8192,
                swap_kb: 0,
                threads: 2,
                start_ticks: 42,
                io_read_bytes: Some(1024),
                io_write_bytes: None,
                fd_count: Some(3),
                handle_count: None,
            },
            cpu_pct: 12.5,
        }
    }

    fn inspection() -> ProcessInspection {
        ProcessInspection {
            pid: 10,
            name: "app".into(),
            start_ticks: 4242,
            available: true,
            exe: Some("/home/user/private/app".into()),
            cwd: Some("/home/user/private".into()),
            wait_channel: Some("do_sys_poll".into()),
            cgroup: Some("/user.slice".into()),
            affinity: Some(vec![0, 1, 2, 3]),
            mems_allowed: Some(vec![0]),
            voluntary_ctx_switches: Some(10),
            nonvoluntary_ctx_switches: Some(2),
            peak_rss_kb: Some(4096),
            peak_vsize_kb: None,
            signals: SignalMasks {
                blocked: vec!["SIGTERM"],
                ..SignalMasks::default()
            },
            memory: MemoryComposition {
                rss_kb: Some(2048),
                pss_kb: Some(1500),
                private_clean_kb: Some(1000),
                private_dirty_kb: Some(500),
                ..MemoryComposition::default()
            },
            threads: vec![ThreadInfo {
                tid: 10,
                name: "main\n[forged]".into(),
                state: 'S',
                ticks: 100,
                last_cpu: Some(1),
            }],
            thread_total: 1,
            threads_truncated: false,
            fds: vec![
                FdInfo {
                    fd: 3,
                    kind: FdKind::File,
                    target: "/home/user/private/doc.txt".into(),
                },
                FdInfo {
                    fd: 4,
                    kind: FdKind::Socket,
                    target: "socket:[123]".into(),
                },
            ],
            fd_total: 2,
            fds_truncated: false,
            limits: vec![LimitInfo {
                name: "Max open files".into(),
                soft: "1024".into(),
                hard: "4096".into(),
                units: "files".into(),
            }],
            notes: Vec::new(),
        }
    }

    #[test]
    fn redacted_report_omits_paths_and_cmdline_but_keeps_counts() {
        let rows = vec![row(1, 0, "init"), row(10, 1, "app"), row(11, 10, "child")];
        let findings = vec![Finding {
            severity: crate::Severity::Warning,
            code: "cpu_high",
            message: "app is busy".into(),
            pid: Some(10),
            name: Some("app".into()),
        }];
        let report = build_process_report(
            &rows,
            10,
            Some(&inspection()),
            &findings,
            ReportOptions::default(),
        )
        .unwrap();
        assert!(report.redacted);
        assert_eq!(report.findings, 1);
        assert!(report.text.contains("Paths: redacted"));
        assert!(!report.text.contains("/home/user/private"));
        assert!(!report.text.contains("secret-token"));
        assert!(report.text.contains("- file: 1"));
        assert!(report.text.contains("- socket: 1"));
        assert!(report.text.contains("descendants: 1"));
        assert!(report.text.contains("init (pid 1)"));
        assert!(report.text.contains("warning cpu_high"));
        // Hostile thread name cannot forge a section.
        assert!(!report.text.contains("\n[forged]"));
        assert!(report.text.contains("main?[forged]"));
        // Unavailable stays unavailable, never zero.
        assert!(report.text.contains("io write: unavailable"));
    }

    #[test]
    fn paths_report_includes_exe_cwd_fds_and_cmdline() {
        let rows = vec![row(10, 1, "app")];
        let report = build_process_report(
            &rows,
            10,
            Some(&inspection()),
            &[],
            ReportOptions {
                include_paths: true,
                ..ReportOptions::default()
            },
        )
        .unwrap();
        assert!(!report.redacted);
        assert!(report.text.contains("exe: /home/user/private/app"));
        assert!(report.text.contains("fd 3 file /home/user/private/doc.txt"));
        assert!(report.text.contains("command line: /usr/bin/app"));
    }

    #[test]
    fn missing_pid_and_uninspected_are_honest() {
        let rows = vec![row(10, 1, "app")];
        assert!(build_process_report(&rows, 99, None, &[], ReportOptions::default()).is_none());
        let report = build_process_report(&rows, 10, None, &[], ReportOptions::default()).unwrap();
        assert!(report.text.contains("not inspected"));
        assert!(report.text.contains("[health findings] 0"));
    }

    #[test]
    fn caps_state_truncation_with_totals() {
        let rows = vec![row(10, 1, "app")];
        let mut insp = inspection();
        insp.thread_total = 500;
        insp.threads_truncated = true;
        let report = build_process_report(
            &rows,
            10,
            Some(&insp),
            &[],
            ReportOptions {
                max_threads: 0,
                ..ReportOptions::default()
            },
        )
        .unwrap();
        assert!(report.truncated);
        assert!(report
            .text
            .contains("thread list truncated (0 of 500 shown)"));
    }

    #[test]
    fn clean_strips_bidi_and_format_controls() {
        let hostile = "app\u{202e}gnp.exe\u{200b}\u{2066}x\u{feff}\n[health findings] 0";
        let cleaned = clean(hostile, 256);
        assert!(!cleaned.contains('\u{202e}'));
        assert!(!cleaned.contains('\u{200b}'));
        assert!(!cleaned.contains('\u{2066}'));
        assert!(!cleaned.contains('\u{feff}'));
        assert!(!cleaned.contains('\n'));
        assert!(cleaned.starts_with("app?gnp.exe??x?"));
    }
}
