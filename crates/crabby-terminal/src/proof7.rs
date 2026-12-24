//! Proof/depth round 7: seams rounds 2–6 left behind.
//!
//! This round audited the *spawn/persistence/agent* seams and
//! the remaining geometry/env planners. Families found:
//! geometry parameters that turn directly into unbounded
//! `repeat` allocations (`pad_to_width`, `expand_tabs`,
//! `layout_prompt`), an env model whose unset list and
//! `PathList` were unbounded/injectable and whose redaction
//! missed common secret shapes, a session file parser that
//! accepted alternate spellings the writer never emits
//! (`+1` version, `NaN` font size, `sh` for bash) and
//! persisted raw control bytes in cwd fields, a PTY spawn
//! that reported success when `execve` had already failed
//! in the child (127 exit, tab claiming a live shell), and
//! an agent `run_argv` denylist checked against a truncated
//! basename (a long `….sh` name slipped past) with whole
//! classes of shell-equivalent programs missing.

#[cfg(test)]
mod tests {
    #[test]
    fn geometry_repeats_are_capped() {
        use crate::width::{expand_tabs, pad_to_width, Ambiguous};
        // A hostile/hostile-adjacent geometry value must not
        // become an unbounded allocation.
        let padded = pad_to_width("x", 10_000_000, false, Ambiguous::Narrow);
        assert!(padded.len() <= 100_001, "pad len {}", padded.len());
        let expanded = expand_tabs("\t", 10_000_000, Ambiguous::Narrow);
        assert!(expanded.len() <= 100_000, "expand len {}", expanded.len());
        // Many tabs at a large stop must not multiply either.
        let expanded = expand_tabs(&"\t".repeat(10_000), 10_000, Ambiguous::Narrow);
        assert!(
            expanded.len() <= 1_000_000,
            "expand-many len {}",
            expanded.len()
        );
        let laid = crate::prompt_theme::layout_prompt("L", "R", 10_000_000, Ambiguous::Narrow);
        assert!(laid.len() <= 100_000, "layout len {}", laid.len());
        // Ordinary geometry is unchanged.
        assert_eq!(pad_to_width("x", 4, false, Ambiguous::Narrow), "x   ");
        assert_eq!(expand_tabs("a\tb", 8, Ambiguous::Narrow), "a       b");
        assert_eq!(
            crate::prompt_theme::layout_prompt("L", "R", 5, Ambiguous::Narrow),
            "L   R"
        );
    }

    #[test]
    fn env_unsets_bounded_and_overlay_propagates() {
        use crate::env_model::{EnvSet, MAX_ENV_VARS};
        // The unset list had no cap: a scripted unset loop
        // grew memory without limit (vars were capped).
        let mut set = EnvSet::new();
        let mut refused = false;
        for i in 0..(MAX_ENV_VARS + 50) {
            if set.unset(&format!("VAR_{i}")).is_err() {
                refused = true;
                break;
            }
        }
        assert!(refused, "unset list grew past the var cap");
        assert!(set.unsets().len() <= MAX_ENV_VARS);

        // Overlay must propagate removals/sets into the
        // target's own unset list, or a later overlay of the
        // result resurrects a removed variable.
        let mut base = EnvSet::from_pairs([("A", "1"), ("B", "2")]).unwrap();
        let mut layer = EnvSet::new();
        layer.unset("A").unwrap();
        base.overlay(&layer, false);
        assert_eq!(base.get("A"), None);
        assert!(
            base.unsets().iter().any(|u| u == "A"),
            "overlay removal not recorded: {:?}",
            base.unsets()
        );
        // And setting a previously-unset name clears the unset.
        let mut layer2 = EnvSet::new();
        layer2.set("A", "9").unwrap();
        base.overlay(&layer2, false);
        assert_eq!(base.get("A"), Some("9"));
        assert!(!base.unsets().iter().any(|u| u == "A"));
    }

    #[test]
    fn env_redaction_covers_common_secret_shapes() {
        use crate::env_model::{name_looks_secret, value_looks_secret, EnvSet};
        for name in ["KEY", "DB_PASS", "PGPASSWORD", "BEARER", "DATABASE_URL"] {
            assert!(name_looks_secret(name), "{name} not secret-looking");
        }
        for value in [
            "Bearer abcdefghijklmnopqrstuvwxyz",
            "postgres://user:hunter2@db.example/app",
            "SK-proj-abcdefghijklmnopqrstuvwxyz",
            "  ghp_abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(value_looks_secret(value), "{value:?} not secret-looking");
        }
        // Redacted dotenv must round-trip through the parser
        // (the mask contains spaces; unquoted it was refused,
        // so a redacted export was not a loadable file).
        let mut set = EnvSet::new();
        set.set("MY_TOKEN", "supersecretvalue").unwrap();
        set.set("PLAIN", "hello").unwrap();
        let text = set.to_dotenv(true);
        let report = crate::env_model::parse_dotenv(&text);
        assert!(report.errors.is_empty(), "{text:?} -> {:?}", report.errors);
        assert_eq!(report.set.get("PLAIN"), Some("hello"));
        assert_ne!(report.set.get("MY_TOKEN"), Some("supersecretvalue"));
    }

    #[test]
    fn env_errors_and_values_refuse_spoof_text() {
        use crate::env_model::EnvSet;
        // Invalid-name errors echoed the hostile name verbatim
        // (ESC/newline into logs and status bars).
        let mut set = EnvSet::new();
        let err = set.set("BAD\x1b[31m\nNAME", "x").unwrap_err().to_string();
        assert!(!err.contains('\x1b'), "error echoes ESC: {err:?}");
        assert!(!err.contains('\n'), "error echoes newline: {err:?}");
        // Spoof-format characters in a value are display
        // injection when the value is shown/exported.
        assert!(set.set("OK", "safe\u{202e}evil").is_err());
        // dotenv: BOM and `export<TAB>` are ordinary editor
        // output; a duplicate whose later value is invalid
        // must not be recorded as a successful duplicate.
        let report = crate::env_model::parse_dotenv("\u{feff}export\tA=1\nA=\"unterminated\n");
        assert_eq!(report.set.get("A"), Some("1"), "{:?}", report.errors);
        assert!(report.duplicates.is_empty(), "{:?}", report.duplicates);
    }

    #[test]
    fn path_list_dedupe_and_injection() {
        use crate::env_model::PathList;
        // "/" and "" both trim to the same dedupe key: the
        // empty entry (cwd!) was kept and the root dropped.
        let mut path = PathList::posix(":/usr/bin:/");
        path.dedupe();
        assert!(
            path.entries().iter().any(|e| e == "/"),
            "root dropped by dedupe: {:?}",
            path.entries()
        );
        // The empty entry is a distinct (cwd) entry, not a
        // duplicate of the root: dedupe keeps both, it just
        // must not drop the root as the empty entry's twin.
        assert_eq!(path.entries(), ["", "/usr/bin", "/"]);
        // An entry containing the separator injects extra
        // entries (including an empty=cwd one) on render.
        let mut path = PathList::posix("/usr/bin");
        let _ = path.prepend("/tmp/evil::/also");
        assert_eq!(path.entries(), ["/usr/bin"]);
        let _ = path.append("");
        let _ = path.append("/x:/y");
        assert_eq!(path.entries(), ["/usr/bin"]);
        let _ = path.prepend("/opt/bin");
        assert_eq!(path.entries()[0], "/opt/bin");
    }

    #[test]
    fn session_file_refuses_alternate_spellings() {
        use crate::persistence::SessionState;
        let tab = "tab\tbash\t/tmp\t\n";
        // Version spellings the writer never emits.
        for header in [
            "crabby-terminal-session +1",
            "crabby-terminal-session 01",
            " crabby-terminal-session 1",
            "crabby-terminal-session 1 ",
        ] {
            let text = format!("{header}\n{tab}");
            assert!(SessionState::parse(&text).is_err(), "{header:?} accepted");
        }
        // `NaN` font size parsed, claimed the singleton slot,
        // and blocked the real record after it.
        let text = format!("crabby-terminal-session 1\nfont-size NaN\nfont-size 16\n{tab}");
        assert_eq!(SessionState::parse(&text).unwrap().font_size, 16.0);
        let text = format!("crabby-terminal-session 1\nfont-size 1e2\nfont-size 16\n{tab}");
        assert_eq!(SessionState::parse(&text).unwrap().font_size, 16.0);
        // A profile alias must not silently respawn a
        // different shell than the record names.
        let text = "crabby-terminal-session 1\ntab\tsh\t/tmp\t\n";
        assert!(SessionState::parse(text).is_err(), "`sh` alias accepted");
        // `+1` active index is not a writer spelling either;
        // the malformed record is skipped, the next one wins.
        let text = format!("crabby-terminal-session 1\nactive +1\nactive 0\n{tab}");
        assert_eq!(SessionState::parse(&text).unwrap().active, 0);
    }

    #[test]
    fn session_cwd_controls_never_persist_raw() {
        use crate::persistence::{SessionState, TabState};
        use crate::profiles::ProfileKind;
        use std::path::PathBuf;
        // A cwd containing ESC (legal on Unix) was written
        // raw into the session file: `cat session.txt` in a
        // terminal would execute the escape. It must
        // byte-escape and round-trip.
        let cwd = PathBuf::from("/tmp/evil\x1b[31m\u{202e}dir");
        let state = SessionState::new(
            vec![TabState {
                profile: ProfileKind::Bash,
                cwd: cwd.clone(),
                title: String::new(),
                custom_title: false,
            }],
            0,
        );
        let text = state.serialize();
        assert!(!text.contains('\x1b'), "raw ESC in session file: {text:?}");
        assert!(!text.contains('\u{202e}'), "raw bidi in session file");
        let back = SessionState::parse(&text).unwrap();
        assert_eq!(back.tabs[0].cwd, cwd);
        // A NUL cwd from a crafted file is not a directory
        // that can ever spawn; it must become the empty
        // (repair-to-fallback) path, not a NUL-bearing one.
        let text = "crabby-terminal-session 1\ntab\tbash\t/tmp/\\x00evil\t\n";
        let back = SessionState::parse(text).unwrap();
        assert_eq!(back.tabs[0].cwd, PathBuf::new());
        // repair_cwds must not claim a repair to a fallback
        // that is not a directory either.
        let mut state = SessionState::parse(
            "crabby-terminal-session 1\ntab\tbash\t/definitely/not/here-xyz\t\n",
        )
        .unwrap();
        let n = state.repair_cwds(std::path::Path::new("/also/not/here-xyz"));
        assert_eq!(n, 0, "claimed repair to a non-directory");
        assert_eq!(state.tabs[0].cwd, PathBuf::from("/definitely/not/here-xyz"));
    }

    #[test]
    fn windows_command_line_quotes_all_whitespace() {
        // CommandLineToArgvW splits on any whitespace, not
        // just space/tab: a newline in an arg was an argument
        // injection on the ConPTY spawn path. A NUL silently
        // truncated the whole command line.
        let wide = crate::profiles::command_line_wide("prog", &["a\nb".into(), "c".into()]);
        let text: String = char::decode_utf16(wide.iter().copied())
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        assert!(text.contains("\"a\nb\""), "newline arg unquoted: {text:?}");
        // Embedded NUL refuses the whole line (proof 20
        // supersedes strip-and-keep): a NUL-only line is
        // rejected by the spawn instead of running a
        // rewritten argv.
        let wide = crate::profiles::command_line_wide("prog", &["a\0b".into(), "c".into()]);
        assert_eq!(wide, vec![0]);
    }

    #[test]
    fn agent_denylist_uses_full_basename_and_covers_shell_equivalents() {
        use crate::agent::{AgentApi, AgentPermissions};
        let perms = AgentPermissions {
            can_read: true,
            can_read_output: false,
            can_control: false,
            can_execute: true,
            require_confirmation: true,
        };
        // None of these exist under /nonexistent: a refusal
        // must come from the denylist, not from resolution.
        let long_script = format!("/nonexistent/{}.sh", "a".repeat(200));
        for program in [
            "/nonexistent/nawk",
            "/nonexistent/sed",
            "/nonexistent/git",
            "/nonexistent/vim",
            "/nonexistent/curl",
            "/nonexistent/npx",
            "/nonexistent/sqlite3",
            "/nonexistent/evil.sh.exe",
            "/nonexistent/bash:evil",
            "/nonexistent/tool.pyw",
            long_script.as_str(),
        ] {
            let mut api = AgentApi::empty(perms);
            let err = api
                .run_argv(program, &[], None, true, 0)
                .expect_err("shell-equivalent must be refused");
            assert!(
                err.contains("refusing"),
                "{program}: expected denylist refusal, got {err:?}"
            );
        }
        // The cwd error must not echo hostile path bytes.
        let mut api = AgentApi::empty(perms);
        let err = api
            .run_argv(
                "/bin/true",
                &[],
                Some(std::path::Path::new("/nonexistent/\x1b[31m")),
                true,
                0,
            )
            .unwrap_err();
        assert!(!err.contains('\x1b'), "cwd error echoes ESC: {err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_failure_is_reported_not_false_ready() {
        use crate::profiles::{ProfileKind, ResolvedProfile};
        use crate::session::TabSession;
        use std::path::Path;
        // A bare program that resolves nowhere: the child
        // used to _exit(127) while the tab claimed a live
        // shell (exited=false, status "program · cwd").
        let tab = TabSession::spawn(
            ProfileKind::Bash,
            Some(ResolvedProfile {
                kind: ProfileKind::Bash,
                program: "definitely-not-a-real-program-xyz7".into(),
                args: vec![],
            }),
            Path::new("/tmp"),
            80,
            24,
        );
        assert!(tab.exited, "unresolvable program reported as started");
        // An executable file that is not a valid program
        // image: execve fails in the child; that failure
        // must reach the parent synchronously.
        let dir = std::env::temp_dir().join(format!("crabby-proof7-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("tool7");
        std::fs::write(&tool, b"not a program image").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tab = TabSession::spawn(
            ProfileKind::Bash,
            Some(ResolvedProfile {
                kind: ProfileKind::Bash,
                program: tool.to_string_lossy().into_owned(),
                args: vec![],
            }),
            Path::new("/tmp"),
            80,
            24,
        );
        assert!(tab.exited, "execve failure reported as started");
        // Status/grid messages must not carry raw escapes
        // from a hostile program name.
        let tab = TabSession::spawn(
            ProfileKind::Bash,
            Some(ResolvedProfile {
                kind: ProfileKind::Bash,
                program: "evil\x1b[31mprog".into(),
                args: vec!["\x1b]0;title\x07".into()],
            }),
            Path::new("/tmp"),
            80,
            24,
        );
        assert!(
            !tab.status.contains('\x1b'),
            "status echoes ESC: {:?}",
            tab.status
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn agent_run_argv_exec_failure_adds_no_tab() {
        use crate::agent::{AgentApi, AgentPermissions};
        let dir = std::env::temp_dir().join(format!("crabby-proof7-agent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("tool7");
        std::fs::write(&tool, b"not a program image").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let perms = AgentPermissions {
            can_read: true,
            can_read_output: false,
            can_control: false,
            can_execute: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::empty(perms);
        let result = api.run_argv(&tool.to_string_lossy(), &[], None, true, 0);
        assert!(result.is_err(), "exec failure reported as ran: {result:?}");
        assert_eq!(api.tabs.len(), 0, "failed run left a tab behind");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
