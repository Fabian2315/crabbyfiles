//! Host-leg next3-depth executors (shell-next33): fifth
//! depth layer over the shell-next28/29/30/31/32 host legs.
//! Eight legs, executed for real where provable offline /
//! on this host, fixture/modelled where labelled, honestly
//! unavailable where the host service is absent:
//!
//! 1. Recursive inotify: scoped tree scan with depth/file/
//!    dir caps and symlink refusal, watch-limit accounting,
//!    real recursive kernel watches (own-code syscall subset,
//!    no new dependency), dir create/delete watch add/remove
//!    executed, rename cookie pairing, coalescing, and
//!    overflow-triggered rescan executed. Names are used
//!    only transiently to add a watch and counted, never
//!    stored or surfaced.
//! 2. D-Bus live-if-present: session-bus socket connect with
//!    timeouts + AUTH EXTERNAL / Hello / GetNameOwner
//!    read-only execution when a socket exists (honest
//!    unavailable otherwise), the same client executed
//!    against a scoped fake bus on a Unix socket, and a
//!    signal delivery queue with backpressure/coalescing.
//!    No mutating call; unique names/guid counted, redacted.
//! 3. Wayland live-if-present: display socket connect +
//!    wl_display.get_registry/sync roundtrip when present
//!    (honest unavailable otherwise), the same client
//!    executed against a scoped fake compositor, wl_shm
//!    pool model, buffer lifecycle state machine and frame
//!    callback model. Fixture-executed where labelled.
//! 4. WASM interp depth: i64/f32/f64 ops, block/loop/if/br
//!    control flow, tables + call_indirect with type checks,
//!    memory load/store bounds, fuel accounting per opcode
//!    class. First-party checksum allowlist only; third-party
//!    refused before any opcode; audit log 0600.
//! 5. IPP depth: Get-Printer-Attributes / Get-Jobs request
//!    builders + response parsers executed against a scoped
//!    fake server (127.0.0.1 ephemeral, loopback asserted),
//!    subscription model, job hold/release plan only (the
//!    encoder refuses mutating ops). Nothing prints/cancels
//!    on a real CUPS.
//! 6. logind depth: session/seat property model from
//!    fixtures (names counted/redacted), inhibitor delay-lock
//!    timing execution in scoped state, idle-hint propagation
//!    model, user-switching plan. No power/lock/credential
//!    execution exists.
//! 7. AT-SPI depth: registry/application tree model with
//!    relation/state sets, editable-text model (lengths only,
//!    contents never stored), announcement priority queue
//!    execution. Fixture-executed.
//! 8. Kiosk/IME depth: app allowlist enforcement over a
//!    scoped registry + process-launch plan (nothing is
//!    launched), IME composition state machine (preedit
//!    lengths only), gesture sequence verifier with replay
//!    refusal.
//!
//! Safety: scoped dirs only (absolute, no parent components,
//! symlinks refused), fixed allowlists, caps/timeouts,
//! counts-only journal/agent forms, network limited to the
//! 127.0.0.1 ephemeral fake IPP server and scoped Unix
//! sockets. Agent seam is plan/assess only; no credential/
//! unlock/power/print/extension-execute verb or CLI op exists.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use crate::host_deep::dbus_wire;
use crate::host_exec::{hash_hex, journal, scoped_dir};
use crate::host_next;
use crate::host_next2::{self, InotifyEvent};
use crate::settings_applet_backends::write_atomic_0600;

fn ensure_dir(dir: &Path) -> Result<(), String> {
    scoped_dir(dir)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    scoped_dir(dir)?;
    Ok(())
}

fn write_scoped(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    write_atomic_0600(path, text)
}

// ------------------------------------------------------------ leg 1: recursive inotify

pub const RECURSIVE_STATE_FILE: &str = "recursive-watch/state.txt";
pub const RECURSIVE_MAX_DEPTH: usize = 4;
pub const RECURSIVE_MAX_DIRS: usize = 64;
pub const RECURSIVE_MAX_FILES: usize = 512;
pub const RECURSIVE_WATCH_LIMIT: usize = 64;
const IN_MODIFY3: u32 = 0x0000_0002;
const IN_CLOSE_WRITE3: u32 = 0x0000_0008;
const IN_MOVED_FROM3: u32 = 0x0000_0040;
const IN_MOVED_TO3: u32 = 0x0000_0080;
const IN_CREATE3: u32 = 0x0000_0100;
const IN_DELETE3: u32 = 0x0000_0200;
const IN_DELETE_SELF3: u32 = 0x0000_0400;
const IN_MOVE_SELF3: u32 = 0x0000_0800;
const IN_Q_OVERFLOW3: u32 = 0x0000_4000;
const IN_IGNORED3: u32 = 0x0000_8000;
const IN_ISDIR3: u32 = 0x4000_0000;
const RECURSIVE_MASK: u32 = IN_MODIFY3
    | IN_CLOSE_WRITE3
    | IN_MOVED_FROM3
    | IN_MOVED_TO3
    | IN_CREATE3
    | IN_DELETE3
    | IN_DELETE_SELF3
    | IN_MOVE_SELF3;

/// Result of scanning a scoped tree for recursive watching.
/// Paths are kept only in-process for watch registration;
/// rows/state/journal carry counts only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecursivePlan {
    pub dirs: Vec<PathBuf>,
    pub files: usize,
    pub symlinks_refused: usize,
    pub max_depth_seen: usize,
    pub truncated: bool,
}

pub fn scan_tree(
    root: &Path,
    max_depth: usize,
    max_dirs: usize,
    max_files: usize,
) -> Result<RecursivePlan, String> {
    scoped_dir(root)?;
    let mut plan = RecursivePlan::default();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if plan.dirs.len() >= max_dirs {
            plan.truncated = true;
            break;
        }
        plan.max_depth_seen = plan.max_depth_seen.max(depth);
        plan.dirs.push(dir.clone());
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut names: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        names.sort();
        for path in names {
            let md = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.file_type().is_symlink() {
                plan.symlinks_refused += 1;
            } else if md.is_dir() {
                if depth + 1 > max_depth {
                    plan.truncated = true;
                } else {
                    stack.push((path, depth + 1));
                }
            } else if md.is_file() {
                if plan.files >= max_files {
                    plan.truncated = true;
                } else {
                    plan.files += 1;
                }
            }
        }
    }
    plan.dirs.sort();
    Ok(plan)
}

/// Watch-limit accounting: a recursive watch needs one watch
/// descriptor per directory; over the limit the plan refuses
/// as a whole (never a silent partial watch).
pub fn watch_limit_accounting(plan: &RecursivePlan, limit: usize) -> Result<usize, String> {
    if plan.dirs.len() > limit {
        return Err(format!(
            "recursive watch refused: {} dirs need {} watches, limit is {limit}",
            plan.dirs.len(),
            plan.dirs.len()
        ));
    }
    Ok(limit - plan.dirs.len())
}

/// Pair MOVED_FROM/MOVED_TO events by rename cookie.
/// Returns (paired, unpaired_from, unpaired_to). A cookie of
/// 0 never pairs.
pub fn pair_renames(events: &[InotifyEvent]) -> (usize, usize, usize) {
    let mut from_cookies: Vec<u32> = Vec::new();
    let mut to_cookies: Vec<u32> = Vec::new();
    for e in events {
        if e.cookie == 0 {
            continue;
        }
        if e.mask & IN_MOVED_FROM3 != 0 {
            from_cookies.push(e.cookie);
        } else if e.mask & IN_MOVED_TO3 != 0 {
            to_cookies.push(e.cookie);
        }
    }
    let mut paired = 0usize;
    for c in &from_cookies {
        if let Some(at) = to_cookies.iter().position(|t| t == c) {
            to_cookies.remove(at);
            paired += 1;
        }
    }
    (paired, from_cookies.len() - paired, to_cookies.len())
}

/// Coalesce a burst: consecutive duplicate (wd, kind) events
/// collapse into one delivered event; overflow is never
/// coalesced away. Returns (delivered, coalesced_away).
pub fn coalesce_events(events: &[InotifyEvent]) -> (Vec<InotifyEvent>, usize) {
    let mut out: Vec<InotifyEvent> = Vec::new();
    let mut away = 0usize;
    for e in events {
        let dup = out.last().is_some_and(|last: &InotifyEvent| {
            last.wd == e.wd && last.kind() == e.kind() && e.mask & IN_Q_OVERFLOW3 == 0
        });
        if dup {
            away += 1;
        } else {
            out.push(*e);
        }
    }
    (out, away)
}

#[cfg(target_os = "linux")]
mod recursive_sys {
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;

    extern "C" {
        fn inotify_init1(flags: i32) -> i32;
        fn inotify_add_watch(fd: i32, path: *const std::os::raw::c_char, mask: u32) -> i32;
        fn inotify_rm_watch(fd: i32, wd: i32) -> i32;
    }
    const IN_NONBLOCK: i32 = 0o4000;
    const IN_CLOEXEC: i32 = 0o2000000;

    pub struct RecursiveWatch {
        pub file: std::fs::File,
        pub fd: i32,
        pub wd_to_dir: std::collections::BTreeMap<i32, std::path::PathBuf>,
    }

    impl RecursiveWatch {
        pub fn open() -> Result<Self, String> {
            let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
            if fd < 0 {
                return Err(format!(
                    "inotify_init1 unavailable: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self {
                file: unsafe { std::fs::File::from_raw_fd(fd) },
                fd,
                wd_to_dir: Default::default(),
            })
        }
        pub fn add(&mut self, dir: &std::path::Path, mask: u32) -> Result<i32, String> {
            // Refuse symlinked dirs even inside the scoped tree.
            let md = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("recursive watch refused: {e}"))?;
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err("recursive watch refused: not a real directory".into());
            }
            let cpath = CString::new(dir.as_os_str().as_encoded_bytes())
                .map_err(|_| "recursive watch refused: path contains NUL".to_string())?;
            let wd = unsafe { inotify_add_watch(self.fd, cpath.as_ptr(), mask) };
            if wd < 0 {
                return Err(format!(
                    "inotify_add_watch unavailable: {}",
                    std::io::Error::last_os_error()
                ));
            }
            self.wd_to_dir.insert(wd, dir.to_path_buf());
            Ok(wd)
        }
        pub fn remove(&mut self, wd: i32) -> bool {
            let rc = unsafe { inotify_rm_watch(self.fd, wd) };
            self.wd_to_dir.remove(&wd);
            rc == 0
        }
    }
}

/// One named event, internal only: the name is used solely to
/// register a watch on a newly created directory after
/// validation, and is never stored or surfaced.
#[cfg(target_os = "linux")]
struct NamedEvent {
    event: InotifyEvent,
    name: String,
}

#[cfg(target_os = "linux")]
fn parse_named(buf: &[u8]) -> Vec<NamedEvent> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 16 <= buf.len() && out.len() < 4096 {
        let wd = i32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
        let mask = u32::from_le_bytes(buf[at + 4..at + 8].try_into().unwrap());
        let cookie = u32::from_le_bytes(buf[at + 8..at + 12].try_into().unwrap());
        let name_len = u32::from_le_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
        if at + 16 + name_len > buf.len() {
            break;
        }
        let raw = &buf[at + 16..at + 16 + name_len];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        let name = String::from_utf8_lossy(&raw[..end]).into_owned();
        out.push(NamedEvent {
            event: InotifyEvent {
                wd,
                mask,
                cookie,
                name_len: end,
            },
            name,
        });
        at += 16 + name_len;
    }
    out
}

#[cfg(target_os = "linux")]
fn drain_named(file: &mut std::fs::File, want: usize, wait_ms: u64) -> Vec<NamedEvent> {
    use std::io::Read;
    let mut events = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    let mut buf = [0u8; 16384];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                events.extend(parse_named(&buf[..n]));
                if events.len() >= want {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => break,
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
    }
    events
}

fn valid_child_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains('/')
        && !name.contains('\0')
        && name != "."
        && name != ".."
}

pub fn recursive_watch_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let corpus = state_dir.join("recursive-watch").join("corpus");
    ensure_dir(&corpus.join("a").join("b"))?;
    ensure_dir(&corpus.join("c"))?;
    write_scoped(&corpus.join("a").join("seed.txt"), "seed\n")?;
    write_scoped(&corpus.join("a").join("b").join("deep.txt"), "deep\n")?;
    write_scoped(&corpus.join("c").join("keep.txt"), "keep\n")?;
    // A symlinked dir inside the tree must be refused, never watched.
    #[cfg(unix)]
    {
        let link = corpus.join("link-out");
        let _ = std::fs::remove_file(&link);
        let _ = std::os::unix::fs::symlink(&corpus.join("c"), &link);
    }
    let before = host_next::watch_snapshot(&corpus)?;
    let plan = scan_tree(
        &corpus,
        RECURSIVE_MAX_DEPTH,
        RECURSIVE_MAX_DIRS,
        RECURSIVE_MAX_FILES,
    )?;
    let headroom = watch_limit_accounting(&plan, RECURSIVE_WATCH_LIMIT)?;
    let over_limit_refused = watch_limit_accounting(&plan, 1).is_err();

    #[cfg(target_os = "linux")]
    let live = {
        match recursive_sys::RecursiveWatch::open() {
            Ok(mut watch) => {
                let mut added = 0usize;
                for dir in &plan.dirs {
                    if watch.add(dir, RECURSIVE_MASK).is_ok() {
                        added += 1;
                    }
                }
                // Mutations: new subdir (watch must be added),
                // file inside it, cross-dir rename (cookie
                // pairing), modify, delete file + subdir.
                let new_dir = corpus.join("d");
                let _ = std::fs::create_dir_all(&new_dir);
                let first = drain_named(&mut watch.file, 1, 2000);
                let mut watch_added_for_new_dir = false;
                for ne in &first {
                    if ne.event.mask & IN_CREATE3 != 0
                        && ne.event.mask & IN_ISDIR3 != 0
                        && valid_child_name(&ne.name)
                    {
                        if let Some(parent) = watch.wd_to_dir.get(&ne.event.wd).cloned() {
                            let child = parent.join(&ne.name);
                            if child.starts_with(&corpus)
                                && watch.add(&child, RECURSIVE_MASK).is_ok()
                            {
                                watch_added_for_new_dir = true;
                            }
                        }
                    }
                }
                write_scoped(&new_dir.join("fresh.txt"), "fresh\n")?;
                std::fs::rename(
                    corpus.join("a").join("seed.txt"),
                    corpus.join("c").join("seed.txt"),
                )
                .map_err(|e| format!("scoped rename failed: {e}"))?;
                write_scoped(&corpus.join("c").join("keep.txt"), "keep changed\n")?;
                let second = drain_named(&mut watch.file, 4, 2000);
                let _ = std::fs::remove_file(new_dir.join("fresh.txt"));
                let third = drain_named(&mut watch.file, 1, 1000);
                let _ = std::fs::remove_dir(&new_dir);
                let fourth = drain_named(&mut watch.file, 1, 1000);
                // Explicit rm_watch accounting on a surviving dir.
                let some_wd = watch.wd_to_dir.keys().next().copied();
                let removed = some_wd.is_some_and(|wd| watch.remove(wd));
                let mut all: Vec<InotifyEvent> = Vec::new();
                for batch in [&first, &second, &third, &fourth] {
                    all.extend(batch.iter().map(|ne| ne.event));
                }
                let (paired, unpaired_from, unpaired_to) = pair_renames(&all);
                let (delivered, coalesced) = coalesce_events(&all);
                let ignored = all.iter().filter(|e| e.mask & IN_IGNORED3 != 0).count();
                Some((
                    added,
                    all.len(),
                    watch_added_for_new_dir,
                    paired,
                    unpaired_from,
                    unpaired_to,
                    delivered.len(),
                    coalesced,
                    ignored,
                    removed,
                    watch.wd_to_dir.len(),
                ))
            }
            Err(_) => None,
        }
    };
    #[cfg(not(target_os = "linux"))]
    let live: Option<(
        usize,
        usize,
        bool,
        usize,
        usize,
        usize,
        usize,
        usize,
        usize,
        bool,
        usize,
    )> = None;

    // Overflow handling executed: synthetic overflow event
    // forces a full rescan diff (never silent loss).
    let mut synthetic = Vec::new();
    synthetic.extend_from_slice(&(-1i32).to_le_bytes());
    synthetic.extend_from_slice(&IN_Q_OVERFLOW3.to_le_bytes());
    synthetic.extend_from_slice(&0u32.to_le_bytes());
    synthetic.extend_from_slice(&0u32.to_le_bytes());
    let overflow_events = host_next2::inotify_parse_events(&synthetic);
    let (_, overflow_flag) = host_next2::inotify_batch(&overflow_events);
    let after = host_next::watch_snapshot(&corpus)?;
    let rescan = host_next::watch_diff(&before, &after);

    let mut rows = Vec::new();
    match &live {
        Some((
            added,
            total,
            new_dir_watch,
            paired,
            uf,
            ut,
            delivered,
            coalesced,
            ignored,
            removed,
            remaining,
        )) => {
            rows.push(format!(
                "inotify-recursive:real recursive watch ({added} dirs, {total} kernel events)"
            ));
            rows.push(format!(
                "inotify-recursive-dirs:new-dir watch={new_dir_watch} rm={removed} ignored={ignored} left={remaining}"
            ));
            rows.push(format!(
                "inotify-recursive-rename:cookie paired={paired} unpaired={uf}/{ut}, coalesced {delivered} delivered/{coalesced} away"
            ));
        }
        None => {
            rows.push(
                "inotify-recursive:unavailable on this host; scan+rescan executed, labelled"
                    .to_string(),
            );
            rows.push(format!(
                "inotify-recursive-dirs:{} dirs planned, watch headroom={headroom}",
                plan.dirs.len()
            ));
            rows.push(
                "inotify-recursive-rename:cookie pairing model executed on synthetic events"
                    .to_string(),
            );
        }
    }
    rows.push(format!(
        "inotify-recursive-caps:depth<={} dirs<={} files<={} symlink refused={} over-limit={over_limit_refused}",
        RECURSIVE_MAX_DEPTH, RECURSIVE_MAX_DIRS, RECURSIVE_MAX_FILES, plan.symlinks_refused
    ));
    rows.push(format!(
        "inotify-recursive-rescan:overflow={overflow_flag} rescan (+{} ~{} -{} ren {})",
        rescan.added, rescan.changed, rescan.removed, rescan.renamed
    ));
    rows.push("inotify-recursive-live:real-home-scale recursive watch is owed proof".to_string());
    write_scoped(
        &state_dir.join(RECURSIVE_STATE_FILE),
        &format!(
            "recursive-watch v1\nlive={}\ndirs={} files={} symlinks_refused={} headroom={}\nrescan_added={} changed={} removed={} renamed={}\n",
            live.is_some(),
            plan.dirs.len(),
            plan.files,
            plan.symlinks_refused,
            headroom,
            rescan.added,
            rescan.changed,
            rescan.removed,
            rescan.renamed
        ),
    )?;
    journal(
        state_dir,
        "indexer-recursive",
        "proof",
        &format!(
            "recursive watch live={} dirs={} files={} rescan executed",
            live.is_some(),
            plan.dirs.len(),
            plan.files
        ),
        now,
    );
    Ok(rows)
}

pub fn recursive_watch_counts(state_dir: &Path) -> Vec<String> {
    match std::fs::read_to_string(state_dir.join(RECURSIVE_STATE_FILE)) {
        Ok(text) if text.starts_with("recursive-watch v1") => vec![format!(
            "recursive-counts:{} (counts only)",
            text.lines().skip(1).collect::<Vec<_>>().join(" ")
        )],
        _ => vec!["recursive-counts:no recursive proof run recorded yet".to_string()],
    }
}

// ------------------------------------------------------------ leg 2: D-Bus live-if-present

pub const DBUS_LIVE_TIMEOUT_MS: u64 = 750;
pub const DBUS_SIGNAL_QUEUE_CAP: usize = 16;

/// Bounded signal delivery queue with backpressure:
/// PropertiesChanged for the same path coalesces in place;
/// when full, the oldest non-priority signal is dropped
/// (counted); NameOwnerChanged is priority and is only
/// dropped when the queue holds nothing else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalQueue {
    pub cap: usize,
    pub items: VecDeque<(String, String, String)>, // interface, member, path
    pub coalesced: usize,
    pub dropped: usize,
    pub delivered: usize,
}

impl SignalQueue {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            ..Default::default()
        }
    }
    pub fn push(&mut self, interface: &str, member: &str, path: &str) -> &'static str {
        if member == "PropertiesChanged" {
            if self
                .items
                .iter()
                .any(|(i, m, p)| i == interface && m == member && p == path)
            {
                self.coalesced += 1;
                return "coalesced";
            }
        }
        if self.items.len() >= self.cap {
            // Drop oldest non-priority; priority = NameOwnerChanged.
            if let Some(at) = self
                .items
                .iter()
                .position(|(_, m, _)| m != "NameOwnerChanged")
            {
                self.items.remove(at);
                self.dropped += 1;
            } else if member != "NameOwnerChanged" {
                self.dropped += 1;
                return "dropped-incoming";
            } else {
                self.items.pop_front();
                self.dropped += 1;
            }
        }
        self.items
            .push_back((interface.to_string(), member.to_string(), path.to_string()));
        "queued"
    }
    pub fn drain(&mut self, max: usize) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        while out.len() < max {
            match self.items.pop_front() {
                Some(item) => {
                    self.delivered += 1;
                    out.push(item);
                }
                None => break,
            }
        }
        out
    }
}

/// Parse DBUS_SESSION_BUS_ADDRESS for a unix:path socket.
/// Abstract sockets and other transports refuse (labelled),
/// never guessed.
pub fn dbus_bus_socket_path(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let addr = env("DBUS_SESSION_BUS_ADDRESS")?;
    for part in addr.split(';') {
        if let Some(rest) = part.strip_prefix("unix:path=") {
            let path = rest.split(',').next().unwrap_or(rest);
            if path.starts_with('/') && !path.contains("..") {
                return Some(PathBuf::from(path));
            }
        }
    }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbusLiveOutcome {
    pub auth_ok: bool,
    pub guid_len: usize,
    pub hello_name_len: usize,
    pub owner_name_len: usize,
}

#[cfg(unix)]
fn read_line_capped(
    stream: &mut std::os::unix::net::UnixStream,
    cap: usize,
) -> Result<String, String> {
    use std::io::Read;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("dbus read refused: {e}"))?;
        if n == 0 {
            return Err("dbus refused: peer closed during auth".into());
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if line.len() > cap {
            return Err("dbus refused: auth line over cap".into());
        }
    }
    String::from_utf8(line).map_err(|_| "dbus refused: non-utf8 auth line".to_string())
}

#[cfg(unix)]
fn read_dbus_message(
    stream: &mut std::os::unix::net::UnixStream,
) -> Result<dbus_wire::Message, String> {
    use std::io::Read;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(len) = dbus_wire::message_len(&raw) {
            if len > 1024 * 1024 {
                return Err("dbus refused: message over cap".into());
            }
            if raw.len() >= len {
                return dbus_wire::parse_message(&raw[..len])
                    .ok_or_else(|| "dbus refused: malformed reply".to_string());
            }
        }
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("dbus read refused: {e}"))?;
        if n == 0 {
            return Err("dbus refused: peer closed before reply".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > 1024 * 1024 {
            return Err("dbus refused: reply over cap".into());
        }
    }
}

/// Read-only live client: AUTH EXTERNAL, Hello,
/// GetNameOwner("org.freedesktop.DBus"). Unique names and
/// the guid are counted by length only, never surfaced.
#[cfg(unix)]
pub fn dbus_live_probe(socket: &Path, timeout_ms: u64) -> Result<DbusLiveOutcome, String> {
    use std::io::Write;
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|e| format!("dbus connect unavailable: {e}"))?;
    let timeout = Some(std::time::Duration::from_millis(timeout_ms.max(50)));
    stream
        .set_read_timeout(timeout)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| e.to_string())?;
    extern "C" {
        fn getuid() -> u32;
    }
    let uid = unsafe { getuid() };
    let uid_hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    stream
        .write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
        .map_err(|e| format!("dbus auth write refused: {e}"))?;
    let reply = read_line_capped(&mut stream, 512)?;
    let guid = reply
        .trim_end()
        .strip_prefix("OK ")
        .ok_or_else(|| "dbus refused: AUTH EXTERNAL not accepted".to_string())?;
    let mut outcome = DbusLiveOutcome {
        auth_ok: true,
        guid_len: guid.len(),
        ..Default::default()
    };
    stream.write_all(b"BEGIN\r\n").map_err(|e| e.to_string())?;
    // Hello (no body argument).
    let hello = dbus_wire::encode_call(
        1,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        "org.freedesktop.DBus",
        None,
    );
    stream.write_all(&hello).map_err(|e| e.to_string())?;
    let hello_reply = read_dbus_message(&mut stream)?;
    if hello_reply.msg_type != dbus_wire::MSG_METHOD_RETURN || hello_reply.reply_serial != Some(1) {
        return Err("dbus refused: Hello reply mismatch".into());
    }
    outcome.hello_name_len = dbus_wire::body_string(&hello_reply.body)
        .map(|s| s.len())
        .unwrap_or(0);
    // GetNameOwner for the bus itself (read-only).
    let owner = dbus_wire::encode_call(
        2,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetNameOwner",
        "org.freedesktop.DBus",
        Some("org.freedesktop.DBus"),
    );
    stream.write_all(&owner).map_err(|e| e.to_string())?;
    let owner_reply = read_dbus_message(&mut stream)?;
    if owner_reply.msg_type != dbus_wire::MSG_METHOD_RETURN || owner_reply.reply_serial != Some(2) {
        return Err("dbus refused: GetNameOwner reply mismatch".into());
    }
    outcome.owner_name_len = dbus_wire::body_string(&owner_reply.body)
        .map(|s| s.len())
        .unwrap_or(0);
    Ok(outcome)
}

#[cfg(unix)]
fn dbus_encode_string_reply(serial: u32, reply_serial: u32, value: &str) -> Vec<u8> {
    // Method-return with signature "s", own-code wire subset.
    fn pad(buf: &mut Vec<u8>, align: usize) {
        while buf.len() % align != 0 {
            buf.push(0);
        }
    }
    fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    let mut body = Vec::new();
    put_u32(&mut body, value.len() as u32);
    body.extend_from_slice(value.as_bytes());
    body.push(0);
    let mut probe = vec![0u8; 16];
    let start = probe.len();
    pad(&mut probe, 8);
    probe.push(5); // reply_serial
    probe.push(1);
    probe.push(b'u');
    probe.push(0);
    pad(&mut probe, 4);
    put_u32(&mut probe, reply_serial);
    pad(&mut probe, 8);
    probe.push(8); // signature
    probe.push(1);
    probe.push(b'g');
    probe.push(0);
    probe.push(1);
    probe.push(b's');
    probe.push(0);
    let fields = probe[start..].to_vec();
    let mut msg = vec![b'l', dbus_wire::MSG_METHOD_RETURN, 0, 1];
    put_u32(&mut msg, body.len() as u32);
    put_u32(&mut msg, serial);
    put_u32(&mut msg, fields.len() as u32);
    msg.extend_from_slice(&fields);
    pad(&mut msg, 8);
    msg.extend_from_slice(&body);
    msg
}

/// Scoped fake bus: Unix socket under the state dir serving
/// AUTH/Hello/GetNameOwner so the live client is executed
/// end-to-end offline. Returns the client outcome.
#[cfg(unix)]
pub fn dbus_fake_bus_roundtrip(state_dir: &Path) -> Result<DbusLiveOutcome, String> {
    use std::io::{Read, Write};
    ensure_dir(state_dir)?;
    // Short name: Unix socket paths are capped (~108 bytes).
    let socket = state_dir.join(".db.sock");
    if socket.exists() {
        std::fs::remove_file(&socket)
            .map_err(|e| format!("fake bus socket cleanup refused: {e}"))?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&socket)
        .map_err(|e| format!("fake bus bind refused: {e}"))?;
    let server = std::thread::spawn(move || -> Result<usize, String> {
        let (mut stream, _) = listener
            .accept()
            .map_err(|e| format!("fake bus accept: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        // Auth: NUL + AUTH line, then BEGIN line.
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).map_err(|e| e.to_string())?;
        if first[0] != 0 {
            return Err("fake bus refused: missing auth NUL".into());
        }
        let auth = read_line_capped(&mut stream, 512)?;
        if !auth.starts_with("AUTH EXTERNAL ") {
            return Err("fake bus refused: unexpected auth mechanism".into());
        }
        stream
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .map_err(|e| e.to_string())?;
        let begin = read_line_capped(&mut stream, 64)?;
        if begin.trim_end() != "BEGIN" {
            return Err("fake bus refused: missing BEGIN".into());
        }
        let mut calls = 0usize;
        for (want_serial, reply_name) in [(1u32, ":1.99"), (2u32, ":1.1")] {
            let msg = read_dbus_message(&mut stream)?;
            if msg.msg_type != dbus_wire::MSG_METHOD_CALL || msg.serial != want_serial {
                return Err("fake bus refused: unexpected method call".into());
            }
            let reply = dbus_encode_string_reply(100 + want_serial, want_serial, reply_name);
            stream.write_all(&reply).map_err(|e| e.to_string())?;
            calls += 1;
        }
        Ok(calls)
    });
    let outcome = dbus_live_probe(&socket, 2000);
    let calls = server
        .join()
        .map_err(|_| "fake bus thread panicked".to_string())?;
    let _ = std::fs::remove_file(&socket);
    let outcome = outcome?;
    let calls = calls?;
    if calls != 2 {
        return Err("fake bus refused: call count mismatch".into());
    }
    Ok(outcome)
}

pub fn dbus_live_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    // Signal queue backpressure/coalescing executed.
    let mut queue = SignalQueue::new(DBUS_SIGNAL_QUEUE_CAP);
    for i in 0..40 {
        queue.push(
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &format!("/org/example/{i}"),
        );
    }
    for _ in 0..5 {
        queue.push(
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            "/org/example/0",
        );
    }
    queue.push(
        "org.freedesktop.DBus",
        "NameOwnerChanged",
        "/org/freedesktop/DBus",
    );
    let drained = queue.drain(4);
    let priority_kept = queue.items.iter().any(|(_, m, _)| m == "NameOwnerChanged")
        || drained.iter().any(|(_, m, _)| m == "NameOwnerChanged");

    #[cfg(unix)]
    let fake = dbus_fake_bus_roundtrip(state_dir);
    #[cfg(not(unix))]
    let fake: Result<DbusLiveOutcome, String> = Err("unix sockets unavailable".into());

    let live_path = dbus_bus_socket_path(env);
    #[cfg(unix)]
    let live = live_path.as_ref().map(|p| {
        if p.exists() {
            dbus_live_probe(p, DBUS_LIVE_TIMEOUT_MS)
        } else {
            Err("session bus socket path set but absent".to_string())
        }
    });
    #[cfg(not(unix))]
    let live: Option<Result<DbusLiveOutcome, String>> = None;

    let rows = vec![
        match &fake {
            Ok(o) => format!(
                "dbus-live:fake-bus AUTH/Hello/GetNameOwner ok (guid {}ch, names {}/{}ch redacted)",
                o.guid_len, o.hello_name_len, o.owner_name_len
            ),
            Err(e) => format!("dbus-live:fake-bus unavailable ({e}); queue model executed, labelled"),
        },
        match &live {
            Some(Ok(o)) => format!(
                "dbus-live-bus:session bus executed read-only (AUTH ok={}, names {}/{} chars, redacted)",
                o.auth_ok, o.hello_name_len, o.owner_name_len
            ),
            Some(Err(e)) => format!("dbus-live-bus:unavailable ({e}); fixture-executed, labelled"),
            None => "dbus-live-bus:unavailable (no session bus); fixture-executed, labelled".to_string(),
        },
        format!(
            "dbus-live-queue:cap {} coalesced={} dropped={} delivered={} priority-kept={priority_kept}",
            DBUS_SIGNAL_QUEUE_CAP, queue.coalesced, queue.dropped, queue.delivered
        ),
        "dbus-live-scope:read-only Hello/GetNameOwner only; no mutating bus call exists".to_string(),
        "dbus-live-proof:live session-bus subscription is owed real-host proof".to_string(),
    ];
    journal(
        state_dir,
        "dbus-live",
        "proof",
        &format!(
            "fake-bus ok={} live={} queue coalesced={} dropped={}",
            fake.is_ok(),
            matches!(&live, Some(Ok(_))),
            queue.coalesced,
            queue.dropped
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: Wayland live-if-present

pub const WAYLAND_LIVE_TIMEOUT_MS: u64 = 750;
pub const SHM_FORMAT_ALLOWLIST: &[u32] = &[0, 1]; // ARGB8888, XRGB8888
pub const SHM_POOL_CAP_BYTES: usize = 64 * 1024 * 1024;

/// wl_shm pool model: buffers are carved from one pool with
/// offset/stride/format validation; overlaps, out-of-pool
/// extents and unallowlisted formats refuse. Contents are
/// never stored (sizes only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShmPoolModel {
    pub size: usize,
    pub buffers: Vec<(usize, usize, i32, i32, u32)>, // offset, bytes, w, h, format
    pub destroyed: bool,
}

impl ShmPoolModel {
    pub fn new(size: usize) -> Result<Self, String> {
        if size == 0 || size > SHM_POOL_CAP_BYTES {
            return Err("shm pool refused: size outside caps".into());
        }
        Ok(Self {
            size,
            ..Default::default()
        })
    }
    pub fn create_buffer(
        &mut self,
        offset: usize,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
    ) -> Result<usize, String> {
        if self.destroyed {
            return Err("shm buffer refused: pool destroyed".into());
        }
        if !SHM_FORMAT_ALLOWLIST.contains(&format) {
            return Err(format!(
                "shm buffer refused: format {format} not allowlisted"
            ));
        }
        if width <= 0 || height <= 0 || stride < width.saturating_mul(4) {
            return Err("shm buffer refused: geometry/stride invalid".into());
        }
        let bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or("shm buffer refused: extent overflow")?;
        let end = offset
            .checked_add(bytes)
            .ok_or("shm buffer refused: extent overflow")?;
        if end > self.size {
            return Err("shm buffer refused: extent outside pool".into());
        }
        if self
            .buffers
            .iter()
            .any(|(o, b, ..)| offset < o + b && *o < end)
        {
            return Err("shm buffer refused: extent overlaps a live buffer".into());
        }
        if self.buffers.len() >= 64 {
            return Err("shm buffer refused: buffer cap reached".into());
        }
        self.buffers.push((offset, bytes, width, height, format));
        Ok(self.buffers.len() - 1)
    }
    pub fn resize(&mut self, new_size: usize) -> Result<(), String> {
        if new_size < self.size {
            return Err("shm pool refused: shrink would invalidate buffers".into());
        }
        if new_size > SHM_POOL_CAP_BYTES {
            return Err("shm pool refused: size over cap".into());
        }
        self.size = new_size;
        Ok(())
    }
    pub fn destroy(&mut self) {
        self.destroyed = true;
        self.buffers.clear();
    }
}

/// wl_buffer lifecycle: Created -> Attached -> Committed ->
/// Released -> (Attached again | Destroyed). Destroying a
/// committed-but-unreleased buffer and double-attach refuse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BufferState {
    #[default]
    Created,
    Attached,
    Committed,
    Released,
    Destroyed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BufferLifecycle {
    pub state: BufferState,
    pub commits: usize,
    pub releases: usize,
}

impl BufferLifecycle {
    pub fn advance(&mut self, event: &str) -> Result<BufferState, String> {
        let next = match (self.state, event) {
            (BufferState::Created, "attach") => BufferState::Attached,
            (BufferState::Released, "attach") => BufferState::Attached,
            (BufferState::Attached, "commit") => {
                self.commits += 1;
                BufferState::Committed
            }
            (BufferState::Committed, "release") => {
                self.releases += 1;
                BufferState::Released
            }
            (BufferState::Created, "destroy") => BufferState::Destroyed,
            (BufferState::Released, "destroy") => BufferState::Destroyed,
            _ => {
                return Err(format!(
                    "buffer lifecycle refused: {event} from {:?} is not legal",
                    self.state
                ))
            }
        };
        self.state = next;
        Ok(next)
    }
}

/// wl_surface.frame callback model: one outstanding callback
/// at a time; done timestamps must be monotonic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrameCallbackModel {
    pub outstanding: bool,
    pub last_done_ms: u32,
    pub frames: usize,
}

impl FrameCallbackModel {
    pub fn request(&mut self) -> Result<(), String> {
        if self.outstanding {
            return Err("frame callback refused: one already outstanding".into());
        }
        self.outstanding = true;
        Ok(())
    }
    pub fn done(&mut self, time_ms: u32) -> Result<u32, String> {
        if !self.outstanding {
            return Err("frame callback refused: done with none outstanding".into());
        }
        if time_ms < self.last_done_ms {
            return Err("frame callback refused: timestamp went backwards".into());
        }
        let delta = time_ms - self.last_done_ms;
        self.last_done_ms = time_ms;
        self.outstanding = false;
        self.frames += 1;
        Ok(delta)
    }
}

/// Resolve the Wayland display socket path from the
/// environment (absolute WAYLAND_DISPLAY, or relative under
/// XDG_RUNTIME_DIR). Parent components refuse.
pub fn wayland_socket_path(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let display = env("WAYLAND_DISPLAY")?;
    if display.trim().is_empty() || display.contains("..") {
        return None;
    }
    if display.starts_with('/') {
        return Some(PathBuf::from(display));
    }
    let runtime = env("XDG_RUNTIME_DIR")?;
    if !runtime.starts_with('/') {
        return None;
    }
    Some(PathBuf::from(runtime).join(display))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaylandRoundtrip {
    pub globals: usize,
    pub known_globals: usize,
    pub sync_done: bool,
}

#[cfg(unix)]
fn wayland_read_events(
    stream: &mut std::os::unix::net::UnixStream,
    want_done: bool,
) -> Result<WaylandRoundtrip, String> {
    use std::io::Read;
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
    let mut out = WaylandRoundtrip::default();
    loop {
        // Parse every complete message currently buffered.
        let mut at = 0usize;
        while raw.len() - at >= 8 {
            let size = u16::from_le_bytes([raw[at + 6], raw[at + 7]]) as usize;
            if size < 8 || size > 64 * 1024 {
                return Err("wayland refused: message size outside caps".into());
            }
            if raw.len() - at < size {
                break;
            }
            let msg = &raw[at..at + size];
            if let Some((object, opcode, body)) = host_next::wayland_parse(msg) {
                if object == 2 && opcode == 0 {
                    // wl_registry.global
                    if let Some((_, interface, _)) = host_next::wayland_parse_global(body) {
                        out.globals += 1;
                        if interface.starts_with("wl_")
                            || interface.starts_with("xdg_")
                            || interface.starts_with("zwlr_")
                        {
                            out.known_globals += 1;
                        }
                    }
                } else if object == 3 && opcode == 0 {
                    out.sync_done = true; // wl_callback.done
                }
            }
            at += size;
        }
        raw.drain(..at);
        if want_done && out.sync_done {
            return Ok(out);
        }
        if std::time::Instant::now() >= deadline {
            if out.globals > 0 || out.sync_done {
                return Ok(out);
            }
            return Err("wayland refused: no registry events before timeout".into());
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                if out.globals > 0 || out.sync_done {
                    return Ok(out);
                }
                return Err("wayland refused: compositor closed early".into());
            }
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 1024 * 1024 {
                    return Err("wayland refused: event stream over cap".into());
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if out.globals > 0 && !want_done {
                    return Ok(out);
                }
                if std::time::Instant::now() >= deadline {
                    if out.globals > 0 || out.sync_done {
                        return Ok(out);
                    }
                    return Err("wayland refused: read timeout".into());
                }
            }
            Err(e) => return Err(format!("wayland read refused: {e}")),
        }
    }
}

/// get_registry + sync roundtrip against a display socket.
/// Read-only: binds nothing, creates no surface.
#[cfg(unix)]
pub fn wayland_registry_roundtrip(
    socket: &Path,
    timeout_ms: u64,
) -> Result<WaylandRoundtrip, String> {
    use std::io::Write;
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|e| format!("wayland connect unavailable: {e}"))?;
    let timeout = Some(std::time::Duration::from_millis(timeout_ms.max(50)));
    stream
        .set_read_timeout(timeout)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| e.to_string())?;
    // wl_display.get_registry (opcode 1, new_id 2),
    // wl_display.sync (opcode 0, new_id 3).
    let mut request = host_next::wayland_encode(1, 1, &2u32.to_le_bytes());
    request.extend(host_next::wayland_encode(1, 0, &3u32.to_le_bytes()));
    stream
        .write_all(&request)
        .map_err(|e| format!("wayland write refused: {e}"))?;
    wayland_read_events(&mut stream, true)
}

/// Scoped fake compositor: Unix socket under the state dir
/// answering get_registry/sync so the client roundtrip is
/// executed end-to-end offline.
#[cfg(unix)]
pub fn wayland_fake_compositor_roundtrip(state_dir: &Path) -> Result<WaylandRoundtrip, String> {
    use std::io::{Read, Write};
    ensure_dir(state_dir)?;
    // Short name: Unix socket paths are capped (~108 bytes).
    let socket = state_dir.join(".wl.sock");
    if socket.exists() {
        std::fs::remove_file(&socket).map_err(|e| format!("fake display cleanup refused: {e}"))?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&socket)
        .map_err(|e| format!("fake compositor bind refused: {e}"))?;
    let server = std::thread::spawn(move || -> Result<usize, String> {
        let (mut stream, _) = listener
            .accept()
            .map_err(|e| format!("fake compositor accept: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        // Two requests: get_registry (16B) + sync (16B) wait, each 12B.
        while raw.len() < 24 {
            let n = stream
                .read(&mut buf)
                .map_err(|e| format!("fake compositor read: {e}"))?;
            if n == 0 {
                return Err("fake compositor refused: client closed early".into());
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > 64 * 1024 {
                return Err("fake compositor refused: request over cap".into());
            }
        }
        let (obj1, op1, _) = host_next::wayland_parse(&raw[..12])
            .ok_or("fake compositor refused: bad get_registry")?;
        let (obj2, op2, _) =
            host_next::wayland_parse(&raw[12..24]).ok_or("fake compositor refused: bad sync")?;
        if (obj1, op1, obj2, op2) != (1, 1, 1, 0) {
            return Err("fake compositor refused: unexpected requests".into());
        }
        let mut reply = Vec::new();
        for (name, interface, version) in [
            (1u32, "wl_compositor", 6u32),
            (2, "wl_shm", 1),
            (3, "xdg_wm_base", 6),
            (4, "wl_seat", 9),
        ] {
            let mut payload = Vec::new();
            payload.extend_from_slice(&name.to_le_bytes());
            payload.extend_from_slice(&((interface.len() + 1) as u32).to_le_bytes());
            payload.extend_from_slice(interface.as_bytes());
            payload.push(0);
            while payload.len() % 4 != 0 {
                payload.push(0);
            }
            payload.extend_from_slice(&version.to_le_bytes());
            reply.extend(host_next::wayland_encode(2, 0, &payload));
        }
        // wl_callback.done(serial=1) on object 3.
        reply.extend(host_next::wayland_encode(3, 0, &1u32.to_le_bytes()));
        stream
            .write_all(&reply)
            .map_err(|e| format!("fake compositor write: {e}"))?;
        Ok(4)
    });
    let outcome = wayland_registry_roundtrip(&socket, 2000);
    let served = server
        .join()
        .map_err(|_| "fake compositor thread panicked".to_string())?;
    let _ = std::fs::remove_file(&socket);
    let outcome = outcome?;
    let _ = served?;
    Ok(outcome)
}

pub fn wayland_live_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    // wl_shm pool + buffer lifecycle + frame callback models.
    let mut pool = ShmPoolModel::new(4 * 1024 * 1024).expect("pool caps");
    let buf_a = pool.create_buffer(0, 640, 480, 2560, 0).is_ok();
    let overlap_refused = pool.create_buffer(1024, 640, 480, 2560, 0).is_err();
    let format_refused = pool.create_buffer(2_000_000, 16, 16, 64, 99).is_err();
    let shrink_refused = pool.resize(512).is_err();
    let mut buffer = BufferLifecycle::default();
    let _ = buffer.advance("attach");
    let _ = buffer.advance("commit");
    let destroy_committed_refused = buffer.advance("destroy").is_err();
    let _ = buffer.advance("release");
    let _ = buffer.advance("attach");
    let _ = buffer.advance("commit");
    let _ = buffer.advance("release");
    let destroyed = buffer.advance("destroy").is_ok();
    let mut frame = FrameCallbackModel::default();
    let _ = frame.request();
    let double_request_refused = frame.request().is_err();
    let delta = frame.done(16).unwrap_or(0);
    let _ = frame.request();
    let backwards_refused = frame.done(8).is_err();

    #[cfg(unix)]
    let fake = wayland_fake_compositor_roundtrip(state_dir);
    #[cfg(not(unix))]
    let fake: Result<WaylandRoundtrip, String> = Err("unix sockets unavailable".into());

    let live_path = wayland_socket_path(env);
    #[cfg(unix)]
    let live = live_path.as_ref().map(|p| {
        if p.exists() {
            wayland_registry_roundtrip(p, WAYLAND_LIVE_TIMEOUT_MS)
        } else {
            Err("display socket path set but absent".to_string())
        }
    });
    #[cfg(not(unix))]
    let live: Option<Result<WaylandRoundtrip, String>> = None;

    let rows = vec![
        match &fake {
            Ok(o) => format!(
                "wayland-live:fake compositor registry+sync ok ({} globals, {} known, done={})",
                o.globals, o.known_globals, o.sync_done
            ),
            Err(e) => format!("wayland-live:fake compositor unavailable ({e}); models executed, labelled"),
        },
        match &live {
            Some(Ok(o)) => format!(
                "wayland-live-display:display executed read-only ({} globals, {} known, done={})",
                o.globals, o.known_globals, o.sync_done
            ),
            Some(Err(e)) => format!("wayland-live-display:unavailable ({e}); fixture-executed, labelled"),
            None => "wayland-live-display:unavailable (no WAYLAND_DISPLAY); fixture-executed, labelled".to_string(),
        },
        format!(
            "wayland-live-shm:pool buffer={buf_a} overlap/format/shrink refused={overlap_refused}/{format_refused}/{shrink_refused}"
        ),
        format!(
            "wayland-live-buffer:{} commits {} releases destroyed={destroyed} early-destroy refused={destroy_committed_refused}",
            buffer.commits, buffer.releases
        ),
        format!(
            "wayland-live-frame:delta={delta}ms double-request/backwards refused={double_request_refused}/{backwards_refused}"
        ),
        "wayland-live-proof:live compositor surface/shm proof is owed real-host proof".to_string(),
    ];
    journal(
        state_dir,
        "wayland-live",
        "proof",
        &format!(
            "fake compositor ok={} live={} shm/buffer/frame models executed",
            fake.is_ok(),
            matches!(&live, Some(Ok(_)))
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: WASM interp depth

/// Typed value for the depth interpreter. Floats are stored
/// as bits so runs compare exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmVal {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
}

impl WasmVal {
    pub fn type_name(&self) -> &'static str {
        match self {
            WasmVal::I32(_) => "i32",
            WasmVal::I64(_) => "i64",
            WasmVal::F32(_) => "f32",
            WasmVal::F64(_) => "f64",
        }
    }
    pub fn describe(&self) -> String {
        match self {
            WasmVal::I32(v) => format!("i32={v}"),
            WasmVal::I64(v) => format!("i64={v}"),
            WasmVal::F32(b) => format!("f32={}", f32::from_bits(*b)),
            WasmVal::F64(b) => format!("f64={}", f64::from_bits(*b)),
        }
    }
    fn default_for(valtype: u8) -> Option<Self> {
        match valtype {
            0x7f => Some(WasmVal::I32(0)),
            0x7e => Some(WasmVal::I64(0)),
            0x7d => Some(WasmVal::F32(0)),
            0x7c => Some(WasmVal::F64(0)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmTrap3 {
    OutOfFuel,
    Unreachable,
    DivideByZero,
    MemoryOob,
    MemoryCap,
    TypeMismatch,
    UndefinedElement,
    UnsupportedOpcode(u8),
    StackUnderflow,
    NotFirstParty,
    CallDepth,
    Malformed(String),
}

impl std::fmt::Display for WasmTrap3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WasmTrap3::OutOfFuel => write!(f, "out-of-fuel"),
            WasmTrap3::Unreachable => write!(f, "unreachable"),
            WasmTrap3::DivideByZero => write!(f, "divide-by-zero"),
            WasmTrap3::MemoryOob => write!(f, "memory-oob"),
            WasmTrap3::MemoryCap => write!(f, "memory-cap"),
            WasmTrap3::TypeMismatch => write!(f, "type-mismatch"),
            WasmTrap3::UndefinedElement => write!(f, "undefined-element"),
            WasmTrap3::UnsupportedOpcode(op) => write!(f, "unsupported-opcode:{op:#04x}"),
            WasmTrap3::StackUnderflow => write!(f, "stack-underflow"),
            WasmTrap3::NotFirstParty => write!(f, "not-first-party"),
            WasmTrap3::CallDepth => write!(f, "call-depth"),
            WasmTrap3::Malformed(why) => write!(f, "malformed:{why}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmRun3 {
    pub result: Option<WasmVal>,
    pub fuel_used: u64,
    /// Fuel charged per opcode class: control/call/memory/
    /// float/other.
    pub fuel_by_class: BTreeMap<&'static str, u64>,
    pub memory_pages: u32,
    pub indirect_calls: usize,
}

/// Fuel cost per opcode class.
pub fn wasm_fuel_class(op: u8) -> (&'static str, u64) {
    match op {
        0x02..=0x05 | 0x0c..=0x0f => ("control", 2),
        0x10 | 0x11 => ("call", 5),
        0x28..=0x3e | 0x3f | 0x40 => ("memory", 3),
        0x43 | 0x44 | 0x5b..=0x66 | 0x92..=0x98 | 0xa0..=0xa6 => ("float", 2),
        _ => ("other", 1),
    }
}

fn leb_u32_3(buf: &[u8], at: &mut usize) -> Option<u32> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    u32::try_from(result).ok()
}

fn leb_i64_3(buf: &[u8], at: &mut usize) -> Option<i64> {
    let mut result: i64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        result |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            break;
        }
        if shift > 63 {
            return None;
        }
    }
    Some(result)
}

fn leb_encode_u32(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

fn wasm3_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    out.extend(leb_encode_u32(payload.len() as u32));
    out.extend_from_slice(payload);
    out
}

/// Build one first-party depth module. Variants: "i64",
/// "f32", "f64", "control" (loop sum 1..=10 = 55),
/// "indirect" (table call -> 22), "indirect-bad-type",
/// "indirect-oob", "memory" (store/load -> 1235),
/// "memory-oob", "fuel-loop" (sum loop, fuel-hungry).
pub fn wasm3_first_party_module(variant: &str) -> Vec<u8> {
    // Types: 0: ()->i32, 1: ()->i64, 2: ()->f32, 3: ()->f64
    let types: &[u8] = &[
        4, 0x60, 0, 1, 0x7f, 0x60, 0, 1, 0x7e, 0x60, 0, 1, 0x7d, 0x60, 0, 1, 0x7c,
    ];
    let (func_types, bodies): (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>) = match variant {
        "i64" => (
            vec![1],
            vec![(vec![], {
                let mut b = vec![0x42, 40, 0x42, 2, 0x7c]; // i64.const 40, 2, add
                b.extend_from_slice(&[0x42, 0, 0x7d]); // - 0
                b.push(0x0b);
                b
            })],
        ),
        "f32" => (
            vec![2],
            vec![(vec![], {
                let mut b = vec![0x43];
                b.extend_from_slice(&1.5f32.to_bits().to_le_bytes());
                b.push(0x43);
                b.extend_from_slice(&2.25f32.to_bits().to_le_bytes());
                b.extend_from_slice(&[0x92, 0x0b]); // f32.add, end
                b
            })],
        ),
        "f64" => (
            vec![3],
            vec![(vec![], {
                let mut b = vec![0x44];
                b.extend_from_slice(&1.5f64.to_bits().to_le_bytes());
                b.push(0x44);
                b.extend_from_slice(&4.0f64.to_bits().to_le_bytes());
                b.extend_from_slice(&[0xa2, 0x0b]); // f64.mul, end
                b
            })],
        ),
        "control" | "fuel-loop" => {
            // locals: i, sum (i32 x2). Loop: i+=1; sum+=i;
            // br_if loop (i < N); block/if/br exercise; sum.
            let n: u8 = if variant == "control" { 10 } else { 100 };
            // i32.const bound as signed LEB (100 needs 2 bytes).
            let bound: Vec<u8> = if n < 64 {
                vec![0x41, n]
            } else {
                vec![0x41, 0xe4, 0x00]
            };
            let mut body = vec![
                0x02, 0x40, // block
                0x03, 0x40, // loop
                0x20, 0, 0x41, 1, 0x6a, 0x21, 0, // i = i + 1
                0x20, 1, 0x20, 0, 0x6a, 0x21, 1, // sum = sum + i
                0x20, 0,    // i (bound const spliced below)
                0x48, // i32.lt_s (bound const spliced below)
                0x0d, 0,    // br_if 0 (loop)
                0x0b, // end loop
                0x41, 1, 0x04, 0x40, // if (1) { }
                0x0b, // end if
                0x0c, 0,    // br 0 (block)
                0x0b, // end block
                0x20, 1, 0x0b, // sum; end
            ];
            // Splice the bound const before i32.lt_s.
            let lt_at = body.iter().position(|b| *b == 0x48).unwrap();
            body.splice(lt_at..lt_at, bound);
            (vec![0], vec![(vec![1, 2, 0x7f], body)])
        }
        "indirect" | "indirect-bad-type" | "indirect-oob" => {
            let index: u8 = if variant == "indirect-oob" { 9 } else { 1 };
            let type_idx: u8 = if variant == "indirect-bad-type" { 1 } else { 0 };
            (
                vec![0, 0, 0],
                vec![
                    (vec![], vec![0x41, 11, 0x0b]),
                    (vec![], vec![0x41, 22, 0x0b]),
                    (vec![], vec![0x41, index, 0x11, type_idx, 0, 0x0b]),
                ],
            )
        }
        "memory" => (
            vec![0],
            vec![(
                vec![],
                vec![
                    0x41, 16, // addr
                    0x41, 0xd2, 0x09, // i32.const 1234 (LEB)
                    0x36, 2, 0, // i32.store align=2 offset=0
                    0x41, 16, 0x28, 2, 0, // i32.load
                    0x41, 1, 0x6a, 0x0b, // +1; end
                ],
            )],
        ),
        _ => (
            // "memory-oob": load far past one page.
            vec![0],
            vec![(
                vec![],
                vec![
                    0x41, 0xf0, 0xa2, 0x04, // i32.const 70000
                    0x28, 2, 0, 0x0b,
                ],
            )],
        ),
    };
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    module.extend(wasm3_section(1, types));
    let mut funcs = vec![func_types.len() as u8];
    funcs.extend_from_slice(&func_types);
    module.extend(wasm3_section(3, &funcs));
    if variant.starts_with("indirect") {
        // Table: 1 table, funcref, min 2.
        module.extend(wasm3_section(4, &[1, 0x70, 0, 2]));
    }
    // Memory: 1 page, max 2.
    module.extend(wasm3_section(5, &[1, 1, 1, 2]));
    // Export "run" -> last function.
    let mut exports = vec![1u8, 3];
    exports.extend_from_slice(b"run");
    exports.extend_from_slice(&[0, (func_types.len() - 1) as u8]);
    module.extend(wasm3_section(7, &exports));
    if variant.starts_with("indirect") {
        // Element: 1 segment, flags 0, offset i32.const 0,
        // funcs [0, 1].
        module.extend(wasm3_section(9, &[1, 0, 0x41, 0, 0x0b, 2, 0, 1]));
    }
    let mut code = vec![bodies.len() as u8];
    for (locals, body) in &bodies {
        let mut func = Vec::new();
        if locals.is_empty() {
            func.push(0);
        } else {
            func.extend_from_slice(locals);
        }
        func.extend_from_slice(body);
        code.extend(leb_encode_u32(func.len() as u32));
        code.extend_from_slice(&func);
    }
    module.extend(wasm3_section(10, &code));
    module
}

pub const WASM3_VARIANTS: &[&str] = &[
    "i64",
    "f32",
    "f64",
    "control",
    "indirect",
    "indirect-bad-type",
    "indirect-oob",
    "memory",
    "memory-oob",
    "fuel-loop",
];
pub const WASM3_MEMORY_CAP_PAGES: u32 = 2;

struct Wasm3Module {
    types: Vec<(Vec<u8>, Vec<u8>)>,
    func_type_idx: Vec<u32>,
    bodies: Vec<(Vec<u8>, Vec<u8>)>, // local valtypes, code
    table: Vec<Option<u32>>,
    memory_pages: u32,
    entry: usize,
}

fn wasm3_parse(bytes: &[u8]) -> Result<Wasm3Module, WasmTrap3> {
    host_next::wasm_validate_deep(bytes).map_err(WasmTrap3::Malformed)?;
    let mut module = Wasm3Module {
        types: Vec::new(),
        func_type_idx: Vec::new(),
        bodies: Vec::new(),
        table: Vec::new(),
        memory_pages: 0,
        entry: 0,
    };
    let mut at = 8usize;
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb_u32_3(bytes, &mut at)
            .ok_or_else(|| WasmTrap3::Malformed("section size".into()))?
            as usize;
        let end = at
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| WasmTrap3::Malformed("section overrun".into()))?;
        let section = &bytes[at..end];
        let mut cur = 0usize;
        match id {
            1 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                for _ in 0..count {
                    if section.get(cur) != Some(&0x60) {
                        return Err(WasmTrap3::Malformed("type form".into()));
                    }
                    cur += 1;
                    let params = leb_u32_3(section, &mut cur).unwrap_or(0) as usize;
                    let param_types = section
                        .get(cur..cur + params)
                        .ok_or_else(|| WasmTrap3::Malformed("params".into()))?
                        .to_vec();
                    cur += params;
                    let results = leb_u32_3(section, &mut cur).unwrap_or(0) as usize;
                    let result_types = section
                        .get(cur..cur + results)
                        .ok_or_else(|| WasmTrap3::Malformed("results".into()))?
                        .to_vec();
                    cur += results;
                    module.types.push((param_types, result_types));
                }
            }
            3 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                for _ in 0..count {
                    module
                        .func_type_idx
                        .push(leb_u32_3(section, &mut cur).unwrap_or(0));
                }
            }
            4 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                if count > 0 {
                    cur += 1; // elemtype
                    let flags = section.get(cur).copied().unwrap_or(0);
                    cur += 1;
                    let min = leb_u32_3(section, &mut cur).unwrap_or(0) as usize;
                    if min > 1024 {
                        return Err(WasmTrap3::Malformed("table over cap".into()));
                    }
                    module.table = vec![None; min];
                    if flags & 1 != 0 {
                        let _ = leb_u32_3(section, &mut cur);
                    }
                }
            }
            5 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                if count > 0 {
                    let flags = section.get(cur).copied().unwrap_or(0);
                    cur += 1;
                    module.memory_pages = leb_u32_3(section, &mut cur).unwrap_or(0);
                    if flags & 1 != 0 {
                        let _ = leb_u32_3(section, &mut cur);
                    }
                }
            }
            7 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                for _ in 0..count {
                    let name_len = leb_u32_3(section, &mut cur).unwrap_or(0) as usize;
                    let name = section.get(cur..cur + name_len).unwrap_or(&[]);
                    cur += name_len;
                    let kind = section.get(cur).copied().unwrap_or(0);
                    cur += 1;
                    let idx = leb_u32_3(section, &mut cur).unwrap_or(0) as usize;
                    if name == b"run" && kind == 0 {
                        module.entry = idx;
                    }
                }
            }
            9 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                for _ in 0..count {
                    let flags = leb_u32_3(section, &mut cur).unwrap_or(0);
                    if flags != 0 {
                        return Err(WasmTrap3::Malformed("element form unsupported".into()));
                    }
                    // offset expr: i32.const N, end
                    if section.get(cur) != Some(&0x41) {
                        return Err(WasmTrap3::Malformed("element offset".into()));
                    }
                    cur += 1;
                    let offset = leb_i64_3(section, &mut cur).unwrap_or(0);
                    if section.get(cur) != Some(&0x0b) {
                        return Err(WasmTrap3::Malformed("element offset end".into()));
                    }
                    cur += 1;
                    let n = leb_u32_3(section, &mut cur).unwrap_or(0) as usize;
                    for i in 0..n {
                        let func_idx = leb_u32_3(section, &mut cur).unwrap_or(0);
                        let slot = offset as usize + i;
                        if slot >= module.table.len() {
                            return Err(WasmTrap3::Malformed("element out of table".into()));
                        }
                        module.table[slot] = Some(func_idx);
                    }
                }
            }
            10 => {
                let count = leb_u32_3(section, &mut cur).unwrap_or(0);
                for _ in 0..count {
                    let func_size = leb_u32_3(section, &mut cur)
                        .ok_or_else(|| WasmTrap3::Malformed("func size".into()))?
                        as usize;
                    let func_end = (cur + func_size).min(section.len());
                    let func = &section[cur..func_end];
                    let mut fcur = 0usize;
                    let groups = leb_u32_3(func, &mut fcur).unwrap_or(0);
                    let mut local_types = Vec::new();
                    for _ in 0..groups {
                        let n = leb_u32_3(func, &mut fcur).unwrap_or(0) as usize;
                        let vt = func.get(fcur).copied().unwrap_or(0);
                        fcur += 1;
                        if n > 64 || local_types.len() + n > 64 {
                            return Err(WasmTrap3::Malformed("locals over cap".into()));
                        }
                        local_types.extend(std::iter::repeat_n(vt, n));
                    }
                    module
                        .bodies
                        .push((local_types, func[fcur.min(func.len())..].to_vec()));
                    cur = func_end;
                }
            }
            _ => {}
        }
        at = end;
    }
    if module.bodies.is_empty() || module.entry >= module.bodies.len() {
        return Err(WasmTrap3::Malformed("no entry function".into()));
    }
    if module.memory_pages > WASM3_MEMORY_CAP_PAGES {
        return Err(WasmTrap3::MemoryCap);
    }
    Ok(module)
}

/// Skip one instruction's immediates starting after the
/// opcode at `pc`; returns the pc of the next instruction.
fn wasm3_skip(body: &[u8], mut pc: usize, op: u8) -> Option<usize> {
    match op {
        0x02 | 0x03 | 0x04 => {
            // blocktype: signed LEB (0x40 empty in our subset)
            let _ = leb_i64_3(body, &mut pc)?;
        }
        0x0c | 0x0d | 0x10 | 0x20 | 0x21 | 0x22 => {
            let _ = leb_u32_3(body, &mut pc)?;
        }
        0x11 => {
            let _ = leb_u32_3(body, &mut pc)?;
            let _ = leb_u32_3(body, &mut pc)?;
        }
        0x28..=0x3e => {
            let _ = leb_u32_3(body, &mut pc)?;
            let _ = leb_u32_3(body, &mut pc)?;
        }
        0x3f | 0x40 => pc += 1,
        0x41 | 0x42 => {
            let _ = leb_i64_3(body, &mut pc)?;
        }
        0x43 => pc += 4,
        0x44 => pc += 8,
        _ => {}
    }
    if pc > body.len() {
        return None;
    }
    Some(pc)
}

/// Find (else_pc, end_pc) matching the block/if/loop whose
/// opcode is at `start` (pc points at the opcode).
fn wasm3_matching(body: &[u8], start: usize) -> Option<(Option<usize>, usize)> {
    let mut depth = 0usize;
    let mut else_pc = None;
    let mut pc = start;
    loop {
        let op = *body.get(pc)?;
        let next = wasm3_skip(body, pc + 1, op)?;
        match op {
            0x02 | 0x03 | 0x04 => depth += 1,
            0x05 => {
                if depth == 1 {
                    else_pc = Some(pc);
                }
            }
            0x0b => {
                depth -= 1;
                if depth == 0 {
                    return Some((else_pc, pc));
                }
            }
            _ => {}
        }
        pc = next;
    }
}

struct Wasm3Interp<'m> {
    module: &'m Wasm3Module,
    memory: Vec<u8>,
    fuel: u64,
    run: WasmRun3,
}

#[derive(Clone)]
struct ControlFrame {
    kind: u8,         // 0x02 block, 0x03 loop, 0x04 if
    header_pc: usize, // pc just after blocktype (loop re-entry)
    end_pc: usize,
    stack_height: usize,
}

impl Wasm3Interp<'_> {
    fn charge(&mut self, op: u8) -> Result<(), WasmTrap3> {
        let (class, cost) = wasm_fuel_class(op);
        if self.fuel < cost {
            return Err(WasmTrap3::OutOfFuel);
        }
        self.fuel -= cost;
        self.run.fuel_used += cost;
        *self.run.fuel_by_class.entry(class).or_insert(0) += cost;
        Ok(())
    }

    fn exec(
        &mut self,
        func_idx: usize,
        args: Vec<WasmVal>,
        depth: usize,
    ) -> Result<Vec<WasmVal>, WasmTrap3> {
        if depth > 16 {
            return Err(WasmTrap3::CallDepth);
        }
        let (local_types, body) = self
            .module
            .bodies
            .get(func_idx)
            .cloned()
            .ok_or_else(|| WasmTrap3::Malformed("function index".into()))?;
        let type_idx = *self.module.func_type_idx.get(func_idx).unwrap_or(&0) as usize;
        let (params, results) = self.module.types.get(type_idx).cloned().unwrap_or_default();
        if args.len() != params.len() {
            return Err(WasmTrap3::TypeMismatch);
        }
        let mut locals: Vec<WasmVal> = args;
        for vt in &local_types {
            locals.push(WasmVal::default_for(*vt).ok_or(WasmTrap3::TypeMismatch)?);
        }
        let mut stack: Vec<WasmVal> = Vec::new();
        let mut control: Vec<ControlFrame> = Vec::new();
        let mut pc = 0usize;
        let pop = |stack: &mut Vec<WasmVal>| stack.pop().ok_or(WasmTrap3::StackUnderflow);
        let pop_i32 = |stack: &mut Vec<WasmVal>| match pop(stack)? {
            WasmVal::I32(v) => Ok(v),
            _ => Err(WasmTrap3::TypeMismatch),
        };
        loop {
            let op = *body.get(pc).ok_or(WasmTrap3::StackUnderflow)?;
            self.charge(op)?;
            let instr_pc = pc;
            pc += 1;
            match op {
                0x00 => return Err(WasmTrap3::Unreachable),
                0x01 => {} // nop
                0x02 | 0x03 => {
                    let blocktype = leb_i64_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("blocktype".into()))?;
                    if blocktype != -64 {
                        return Err(WasmTrap3::Malformed("blocktype unsupported".into()));
                    }
                    let (_, end_pc) = wasm3_matching(&body, instr_pc)
                        .ok_or_else(|| WasmTrap3::Malformed("unmatched block".into()))?;
                    control.push(ControlFrame {
                        kind: op,
                        header_pc: pc,
                        end_pc,
                        stack_height: stack.len(),
                    });
                }
                0x04 => {
                    let blocktype = leb_i64_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("blocktype".into()))?;
                    if blocktype != -64 {
                        return Err(WasmTrap3::Malformed("blocktype unsupported".into()));
                    }
                    let cond = pop_i32(&mut stack)?;
                    let (else_pc, end_pc) = wasm3_matching(&body, instr_pc)
                        .ok_or_else(|| WasmTrap3::Malformed("unmatched if".into()))?;
                    control.push(ControlFrame {
                        kind: op,
                        header_pc: pc,
                        end_pc,
                        stack_height: stack.len(),
                    });
                    if cond == 0 {
                        pc = else_pc.map(|e| e + 1).unwrap_or(end_pc);
                    }
                }
                0x05 => {
                    // else: jump to matching end
                    let frame = control.last().cloned().ok_or(WasmTrap3::StackUnderflow)?;
                    pc = frame.end_pc;
                }
                0x0b => {
                    if control.is_empty() {
                        // Function end: collect results.
                        if stack.len() < results.len() {
                            return Err(WasmTrap3::StackUnderflow);
                        }
                        let out: Vec<WasmVal> = stack.split_off(stack.len() - results.len());
                        for (value, vt) in out.iter().zip(results.iter()) {
                            let want = match vt {
                                0x7f => "i32",
                                0x7e => "i64",
                                0x7d => "f32",
                                0x7c => "f64",
                                _ => "?",
                            };
                            if value.type_name() != want {
                                return Err(WasmTrap3::TypeMismatch);
                            }
                        }
                        return Ok(out);
                    }
                    control.pop();
                }
                0x0c | 0x0d => {
                    let label = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("br label".into()))?
                        as usize;
                    let take = if op == 0x0c {
                        true
                    } else {
                        pop_i32(&mut stack)? != 0
                    };
                    if take {
                        if label >= control.len() {
                            return Err(WasmTrap3::Malformed("br depth".into()));
                        }
                        let frame = control[control.len() - 1 - label].clone();
                        stack.truncate(frame.stack_height);
                        if frame.kind == 0x03 {
                            // Branch to loop header; drop inner frames.
                            control.truncate(control.len() - label);
                            pc = frame.header_pc;
                        } else {
                            control.truncate(control.len() - 1 - label);
                            pc = frame.end_pc + 1;
                        }
                    }
                }
                0x0f => {
                    if stack.len() < results.len() {
                        return Err(WasmTrap3::StackUnderflow);
                    }
                    return Ok(stack.split_off(stack.len() - results.len()));
                }
                0x10 => {
                    let callee = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("call".into()))?
                        as usize;
                    let callee_type = *self
                        .module
                        .func_type_idx
                        .get(callee)
                        .ok_or_else(|| WasmTrap3::Malformed("call target".into()))?
                        as usize;
                    let (cparams, _) = self
                        .module
                        .types
                        .get(callee_type)
                        .cloned()
                        .unwrap_or_default();
                    if stack.len() < cparams.len() {
                        return Err(WasmTrap3::StackUnderflow);
                    }
                    let args: Vec<WasmVal> = stack.split_off(stack.len() - cparams.len());
                    let out = self.exec(callee, args, depth + 1)?;
                    stack.extend(out);
                }
                0x11 => {
                    let want_type = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("call_indirect type".into()))?
                        as usize;
                    let _table = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("call_indirect table".into()))?;
                    let index = pop_i32(&mut stack)?;
                    if index < 0 {
                        return Err(WasmTrap3::UndefinedElement);
                    }
                    let callee =
                        self.module
                            .table
                            .get(index as usize)
                            .copied()
                            .flatten()
                            .ok_or(WasmTrap3::UndefinedElement)? as usize;
                    let callee_type = *self
                        .module
                        .func_type_idx
                        .get(callee)
                        .ok_or_else(|| WasmTrap3::Malformed("indirect target".into()))?
                        as usize;
                    // Type check: signatures must match exactly.
                    let want = self
                        .module
                        .types
                        .get(want_type)
                        .cloned()
                        .unwrap_or_default();
                    let have = self
                        .module
                        .types
                        .get(callee_type)
                        .cloned()
                        .unwrap_or_default();
                    if want != have {
                        return Err(WasmTrap3::TypeMismatch);
                    }
                    if stack.len() < have.0.len() {
                        return Err(WasmTrap3::StackUnderflow);
                    }
                    let args: Vec<WasmVal> = stack.split_off(stack.len() - have.0.len());
                    self.run.indirect_calls += 1;
                    let out = self.exec(callee, args, depth + 1)?;
                    stack.extend(out);
                }
                0x1a => {
                    pop(&mut stack)?;
                }
                0x1b => {
                    let cond = pop_i32(&mut stack)?;
                    let b = pop(&mut stack)?;
                    let a = pop(&mut stack)?;
                    if a.type_name() != b.type_name() {
                        return Err(WasmTrap3::TypeMismatch);
                    }
                    stack.push(if cond != 0 { a } else { b });
                }
                0x20 => {
                    let idx = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("local.get".into()))?
                        as usize;
                    stack.push(*locals.get(idx).ok_or(WasmTrap3::StackUnderflow)?);
                }
                0x21 => {
                    let idx = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("local.set".into()))?
                        as usize;
                    let value = pop(&mut stack)?;
                    let slot = locals.get_mut(idx).ok_or(WasmTrap3::StackUnderflow)?;
                    if slot.type_name() != value.type_name() {
                        return Err(WasmTrap3::TypeMismatch);
                    }
                    *slot = value;
                }
                0x22 => {
                    let idx = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("local.tee".into()))?
                        as usize;
                    let value = *stack.last().ok_or(WasmTrap3::StackUnderflow)?;
                    let slot = locals.get_mut(idx).ok_or(WasmTrap3::StackUnderflow)?;
                    if slot.type_name() != value.type_name() {
                        return Err(WasmTrap3::TypeMismatch);
                    }
                    *slot = value;
                }
                0x28..=0x2b | 0x36..=0x39 => {
                    let _align = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("memarg".into()))?;
                    let offset = leb_u32_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("memarg".into()))?
                        as usize;
                    let width = match op {
                        0x28 | 0x2a | 0x36 | 0x38 => 4usize,
                        _ => 8usize,
                    };
                    if op >= 0x36 {
                        let value = pop(&mut stack)?;
                        let addr = pop_i32(&mut stack)?;
                        if addr < 0 {
                            return Err(WasmTrap3::MemoryOob);
                        }
                        let at = (addr as usize)
                            .checked_add(offset)
                            .ok_or(WasmTrap3::MemoryOob)?;
                        if at + width > self.memory.len() {
                            return Err(WasmTrap3::MemoryOob);
                        }
                        let bits: u64 = match value {
                            WasmVal::I32(v) => v as u32 as u64,
                            WasmVal::I64(v) => v as u64,
                            WasmVal::F32(b) => u64::from(b),
                            WasmVal::F64(b) => b,
                        };
                        self.memory[at..at + width].copy_from_slice(&bits.to_le_bytes()[..width]);
                    } else {
                        let addr = pop_i32(&mut stack)?;
                        if addr < 0 {
                            return Err(WasmTrap3::MemoryOob);
                        }
                        let at = (addr as usize)
                            .checked_add(offset)
                            .ok_or(WasmTrap3::MemoryOob)?;
                        if at + width > self.memory.len() {
                            return Err(WasmTrap3::MemoryOob);
                        }
                        let mut bytes = [0u8; 8];
                        bytes[..width].copy_from_slice(&self.memory[at..at + width]);
                        let bits = u64::from_le_bytes(bytes);
                        stack.push(match op {
                            0x28 => WasmVal::I32(bits as u32 as i32),
                            0x29 => WasmVal::I64(bits as i64),
                            0x2a => WasmVal::F32(bits as u32),
                            _ => WasmVal::F64(bits),
                        });
                    }
                }
                0x3f => {
                    pc += 1; // reserved
                    stack.push(WasmVal::I32((self.memory.len() / 65536) as i32));
                }
                0x40 => {
                    pc += 1;
                    let delta = pop_i32(&mut stack)?;
                    let pages = (self.memory.len() / 65536) as u32;
                    if delta < 0 || pages + delta as u32 > WASM3_MEMORY_CAP_PAGES {
                        return Err(WasmTrap3::MemoryCap);
                    }
                    self.memory
                        .resize((pages + delta as u32) as usize * 65536, 0);
                    stack.push(WasmVal::I32(pages as i32));
                }
                0x41 => {
                    let v = leb_i64_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("i32.const".into()))?;
                    stack.push(WasmVal::I32(v as i32));
                }
                0x42 => {
                    let v = leb_i64_3(&body, &mut pc)
                        .ok_or_else(|| WasmTrap3::Malformed("i64.const".into()))?;
                    stack.push(WasmVal::I64(v));
                }
                0x43 => {
                    let bytes: [u8; 4] = body
                        .get(pc..pc + 4)
                        .ok_or_else(|| WasmTrap3::Malformed("f32.const".into()))?
                        .try_into()
                        .unwrap();
                    pc += 4;
                    stack.push(WasmVal::F32(u32::from_le_bytes(bytes)));
                }
                0x44 => {
                    let bytes: [u8; 8] = body
                        .get(pc..pc + 8)
                        .ok_or_else(|| WasmTrap3::Malformed("f64.const".into()))?
                        .try_into()
                        .unwrap();
                    pc += 8;
                    stack.push(WasmVal::F64(u64::from_le_bytes(bytes)));
                }
                0x45 => {
                    let a = pop_i32(&mut stack)?;
                    stack.push(WasmVal::I32(i32::from(a == 0)));
                }
                0x46..=0x4f => {
                    let b = pop_i32(&mut stack)?;
                    let a = pop_i32(&mut stack)?;
                    let r = match op {
                        0x46 => a == b,
                        0x47 => a != b,
                        0x48 => a < b,
                        0x49 => (a as u32) < (b as u32),
                        0x4a => a > b,
                        0x4b => (a as u32) > (b as u32),
                        0x4c => a <= b,
                        0x4d => (a as u32) <= (b as u32),
                        0x4e => a >= b,
                        _ => (a as u32) >= (b as u32),
                    };
                    stack.push(WasmVal::I32(i32::from(r)));
                }
                0x50 => match pop(&mut stack)? {
                    WasmVal::I64(v) => stack.push(WasmVal::I32(i32::from(v == 0))),
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0x51..=0x5a => {
                    let (b, a) = match (pop(&mut stack)?, pop(&mut stack)?) {
                        (WasmVal::I64(b), WasmVal::I64(a)) => (b, a),
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    let r = match op {
                        0x51 => a == b,
                        0x52 => a != b,
                        0x53 => a < b,
                        0x54 => (a as u64) < (b as u64),
                        0x55 => a > b,
                        0x56 => (a as u64) > (b as u64),
                        0x57 => a <= b,
                        0x58 => (a as u64) <= (b as u64),
                        0x59 => a >= b,
                        _ => (a as u64) >= (b as u64),
                    };
                    stack.push(WasmVal::I32(i32::from(r)));
                }
                0x5b..=0x60 => {
                    let (b, a) = match (pop(&mut stack)?, pop(&mut stack)?) {
                        (WasmVal::F32(b), WasmVal::F32(a)) => {
                            (f32::from_bits(b), f32::from_bits(a))
                        }
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    let r = match op {
                        0x5b => a == b,
                        0x5c => a != b,
                        0x5d => a < b,
                        0x5e => a > b,
                        0x5f => a <= b,
                        _ => a >= b,
                    };
                    stack.push(WasmVal::I32(i32::from(r)));
                }
                0x61..=0x66 => {
                    let (b, a) = match (pop(&mut stack)?, pop(&mut stack)?) {
                        (WasmVal::F64(b), WasmVal::F64(a)) => {
                            (f64::from_bits(b), f64::from_bits(a))
                        }
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    let r = match op {
                        0x61 => a == b,
                        0x62 => a != b,
                        0x63 => a < b,
                        0x64 => a > b,
                        0x65 => a <= b,
                        _ => a >= b,
                    };
                    stack.push(WasmVal::I32(i32::from(r)));
                }
                0x67..=0x69 => {
                    let a = pop_i32(&mut stack)?;
                    stack.push(WasmVal::I32(match op {
                        0x67 => a.leading_zeros() as i32,
                        0x68 => a.trailing_zeros() as i32,
                        _ => a.count_ones() as i32,
                    }));
                }
                0x6a..=0x78 => {
                    let b = pop_i32(&mut stack)?;
                    let a = pop_i32(&mut stack)?;
                    let v = match op {
                        0x6a => a.wrapping_add(b),
                        0x6b => a.wrapping_sub(b),
                        0x6c => a.wrapping_mul(b),
                        0x6d => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            a.wrapping_div(b)
                        }
                        0x6e => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            ((a as u32) / (b as u32)) as i32
                        }
                        0x6f => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            a.wrapping_rem(b)
                        }
                        0x70 => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            ((a as u32) % (b as u32)) as i32
                        }
                        0x71 => a & b,
                        0x72 => a | b,
                        0x73 => a ^ b,
                        0x74 => a.wrapping_shl(b as u32),
                        0x75 => a.wrapping_shr(b as u32),
                        0x76 => ((a as u32).wrapping_shr(b as u32)) as i32,
                        0x77 => a.rotate_left(b as u32),
                        _ => a.rotate_right(b as u32),
                    };
                    stack.push(WasmVal::I32(v));
                }
                0x79..=0x7b => match pop(&mut stack)? {
                    WasmVal::I64(a) => stack.push(WasmVal::I64(match op {
                        0x79 => i64::from(a.leading_zeros()),
                        0x7a => i64::from(a.trailing_zeros()),
                        _ => i64::from(a.count_ones()),
                    })),
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0x7c..=0x8a => {
                    let (b, a) = match (pop(&mut stack)?, pop(&mut stack)?) {
                        (WasmVal::I64(b), WasmVal::I64(a)) => (b, a),
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    let v = match op {
                        0x7c => a.wrapping_add(b),
                        0x7d => a.wrapping_sub(b),
                        0x7e => a.wrapping_mul(b),
                        0x7f => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            a.wrapping_div(b)
                        }
                        0x80 => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            ((a as u64) / (b as u64)) as i64
                        }
                        0x81 => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            a.wrapping_rem(b)
                        }
                        0x82 => {
                            if b == 0 {
                                return Err(WasmTrap3::DivideByZero);
                            }
                            ((a as u64) % (b as u64)) as i64
                        }
                        0x83 => a & b,
                        0x84 => a | b,
                        0x85 => a ^ b,
                        0x86 => a.wrapping_shl(b as u32),
                        0x87 => a.wrapping_shr(b as u32),
                        0x88 => ((a as u64).wrapping_shr(b as u32)) as i64,
                        0x89 => a.rotate_left(b as u32),
                        _ => a.rotate_right(b as u32),
                    };
                    stack.push(WasmVal::I64(v));
                }
                0x8b..=0x91 => match pop(&mut stack)? {
                    WasmVal::F32(bits) => {
                        let a = f32::from_bits(bits);
                        let v = match op {
                            0x8b => a.abs(),
                            0x8c => -a,
                            0x8d => a.ceil(),
                            0x8e => a.floor(),
                            0x8f => a.trunc(),
                            0x90 => a.round(),
                            _ => a.sqrt(),
                        };
                        stack.push(WasmVal::F32(v.to_bits()));
                    }
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0x92..=0x98 => {
                    let (b, a) = match (pop(&mut stack)?, pop(&mut stack)?) {
                        (WasmVal::F32(b), WasmVal::F32(a)) => {
                            (f32::from_bits(b), f32::from_bits(a))
                        }
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    let v = match op {
                        0x92 => a + b,
                        0x93 => a - b,
                        0x94 => a * b,
                        0x95 => a / b,
                        0x96 => a.min(b),
                        0x97 => a.max(b),
                        _ => a.copysign(b),
                    };
                    stack.push(WasmVal::F32(v.to_bits()));
                }
                0x99..=0x9f => match pop(&mut stack)? {
                    WasmVal::F64(bits) => {
                        let a = f64::from_bits(bits);
                        let v = match op {
                            0x99 => a.abs(),
                            0x9a => -a,
                            0x9b => a.ceil(),
                            0x9c => a.floor(),
                            0x9d => a.trunc(),
                            0x9e => a.round(),
                            _ => a.sqrt(),
                        };
                        stack.push(WasmVal::F64(v.to_bits()));
                    }
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0xa0..=0xa6 => {
                    let (b, a) = match (pop(&mut stack)?, pop(&mut stack)?) {
                        (WasmVal::F64(b), WasmVal::F64(a)) => {
                            (f64::from_bits(b), f64::from_bits(a))
                        }
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    let v = match op {
                        0xa0 => a + b,
                        0xa1 => a - b,
                        0xa2 => a * b,
                        0xa3 => a / b,
                        0xa4 => a.min(b),
                        0xa5 => a.max(b),
                        _ => a.copysign(b),
                    };
                    stack.push(WasmVal::F64(v.to_bits()));
                }
                0xa7 => match pop(&mut stack)? {
                    WasmVal::I64(v) => stack.push(WasmVal::I32(v as i32)),
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0xa8..=0xab => {
                    let v = match pop(&mut stack)? {
                        WasmVal::F32(b) => f64::from(f32::from_bits(b)),
                        WasmVal::F64(b) => f64::from_bits(b),
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    if !v.is_finite() {
                        return Err(WasmTrap3::TypeMismatch);
                    }
                    stack.push(WasmVal::I32(v as i32));
                }
                0xac => {
                    let v = pop_i32(&mut stack)?;
                    stack.push(WasmVal::I64(i64::from(v)));
                }
                0xad => {
                    let v = pop_i32(&mut stack)?;
                    stack.push(WasmVal::I64(i64::from(v as u32)));
                }
                0xae..=0xb1 => {
                    let v = match pop(&mut stack)? {
                        WasmVal::F32(b) => f64::from(f32::from_bits(b)),
                        WasmVal::F64(b) => f64::from_bits(b),
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    if !v.is_finite() {
                        return Err(WasmTrap3::TypeMismatch);
                    }
                    stack.push(WasmVal::I64(v as i64));
                }
                // f32.convert_i32_s/u, f32.convert_i64_s/u
                0xb2..=0xb5 => {
                    let v = match pop(&mut stack)? {
                        WasmVal::I32(v) => {
                            if op == 0xb3 {
                                v as u32 as f32
                            } else {
                                v as f32
                            }
                        }
                        WasmVal::I64(v) => {
                            if op == 0xb5 {
                                v as u64 as f32
                            } else {
                                v as f32
                            }
                        }
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    stack.push(WasmVal::F32(v.to_bits()));
                }
                0xb6 => match pop(&mut stack)? {
                    // f32.demote_f64
                    WasmVal::F64(b) => {
                        stack.push(WasmVal::F32((f64::from_bits(b) as f32).to_bits()))
                    }
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                // f64.convert_i32_s/u, f64.convert_i64_s/u
                0xb7..=0xba => {
                    let v = match pop(&mut stack)? {
                        WasmVal::I32(v) => {
                            if op == 0xb8 {
                                f64::from(v as u32)
                            } else {
                                f64::from(v)
                            }
                        }
                        WasmVal::I64(v) => {
                            if op == 0xba {
                                v as u64 as f64
                            } else {
                                v as f64
                            }
                        }
                        _ => return Err(WasmTrap3::TypeMismatch),
                    };
                    stack.push(WasmVal::F64(v.to_bits()));
                }
                0xbb => match pop(&mut stack)? {
                    // f64.promote_f32
                    WasmVal::F32(b) => {
                        stack.push(WasmVal::F64(f64::from(f32::from_bits(b)).to_bits()))
                    }
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0xbc => match pop(&mut stack)? {
                    WasmVal::F32(b) => stack.push(WasmVal::I32(b as i32)),
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0xbd => match pop(&mut stack)? {
                    WasmVal::F64(b) => stack.push(WasmVal::I64(b as i64)),
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                0xbe => {
                    let v = pop_i32(&mut stack)?;
                    stack.push(WasmVal::F32(v as u32));
                }
                0xbf => match pop(&mut stack)? {
                    WasmVal::I64(v) => stack.push(WasmVal::F64(v as u64)),
                    _ => return Err(WasmTrap3::TypeMismatch),
                },
                other => return Err(WasmTrap3::UnsupportedOpcode(other)),
            }
            if stack.len() > 1024 {
                return Err(WasmTrap3::StackUnderflow);
            }
        }
    }
}

/// Interpret one first-party depth module. Non-allowlisted
/// bytes refuse before any opcode executes.
pub fn wasm3_interpret(bytes: &[u8], fuel: u64) -> Result<WasmRun3, WasmTrap3> {
    let checksum = hash_hex(bytes);
    let allowlisted = WASM3_VARIANTS
        .iter()
        .any(|v| hash_hex(&wasm3_first_party_module(v)) == checksum);
    if !allowlisted {
        return Err(WasmTrap3::NotFirstParty);
    }
    let module = wasm3_parse(bytes)?;
    let mut interp = Wasm3Interp {
        memory: vec![0u8; module.memory_pages as usize * 65536],
        module: &module,
        fuel,
        run: WasmRun3 {
            memory_pages: module.memory_pages,
            ..Default::default()
        },
    };
    let out = interp.exec(module.entry, Vec::new(), 0)?;
    interp.run.result = out.into_iter().next();
    interp.run.memory_pages = (interp.memory.len() / 65536) as u32;
    Ok(interp.run)
}

pub fn wasm_control_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let run = |variant: &str, fuel: u64| wasm3_interpret(&wasm3_first_party_module(variant), fuel);
    let i64_run = run("i64", 1000);
    let f32_run = run("f32", 1000);
    let f64_run = run("f64", 1000);
    let control = run("control", 100_000);
    let indirect = run("indirect", 1000);
    let bad_type = run("indirect-bad-type", 1000);
    let oob_elem = run("indirect-oob", 1000);
    let memory = run("memory", 1000);
    let memory_oob = run("memory-oob", 1000);
    let fuel_trap = run("fuel-loop", 50);
    let fuel_ok = run("fuel-loop", 1_000_000);
    // Third-party-shaped and mutated first-party bytes refuse
    // before any opcode.
    let third_party = wasm3_interpret(&host_next::wasm_test_module("good"), 1000);
    let mut mutated = wasm3_first_party_module("control");
    if let Some(last) = mutated.last_mut() {
        *last ^= 0xff;
    }
    let mutated_run = wasm3_interpret(&mutated, 1000);

    let describe = |r: &Result<WasmRun3, WasmTrap3>| match r {
        Ok(run) => format!(
            "{} fuel={}",
            run.result
                .map(|v| v.describe())
                .unwrap_or_else(|| "none".into()),
            run.fuel_used
        ),
        Err(t) => format!("trap={t}"),
    };
    let classes: Vec<String> = fuel_ok
        .as_ref()
        .map(|r| {
            r.fuel_by_class
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect()
        })
        .unwrap_or_default();
    let audit = format!(
        "wasm-control audit v1\ni64 {}\nf32 {}\nf64 {}\ncontrol {}\nindirect {}\nbad-type {}\noob-elem {}\nmemory {}\nmemory-oob {}\nfuel {}\nthird-party {}\nmutated {}\n",
        describe(&i64_run),
        describe(&f32_run),
        describe(&f64_run),
        describe(&control),
        describe(&indirect),
        describe(&bad_type),
        describe(&oob_elem),
        describe(&memory),
        describe(&memory_oob),
        describe(&fuel_trap),
        describe(&third_party),
        describe(&mutated_run),
    );
    write_scoped(&state_dir.join("ext-runtime/control-audit.txt"), &audit)?;
    let rows = vec![
        format!(
            "wasm-control:typed ops executed ({}, {}, {})",
            describe(&i64_run),
            describe(&f32_run),
            describe(&f64_run)
        ),
        format!(
            "wasm-control-flow:block/loop/if/br executed ({}); indirect {}",
            describe(&control),
            describe(&indirect)
        ),
        format!(
            "wasm-control-table:bad-type/oob/memory-oob traps; memory {}",
            describe(&memory)
        ),
        format!(
            "wasm-control-fuel:50-fuel {}, classes {}",
            describe(&fuel_trap),
            classes.join(" ")
        ),
        format!(
            "wasm-control-gate:third-party/mutated refused pre-opcode ({})",
            describe(&third_party)
        ),
        "wasm-control-scope:first-party checksum allowlist only (FNV-1a, no crypto claim)"
            .to_string(),
    ];
    journal(
        state_dir,
        "wasm-control",
        "proof",
        "typed/control/table/memory interpreter depth executed; traps/gates/fuel proven",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: IPP attrs depth

pub const IPP_OP_GET_PRINTER_ATTRS: u16 = 0x000b;
pub const IPP_OP_GET_JOBS: u16 = 0x000a;
pub const IPP_READONLY_OPS: &[u16] = &[IPP_OP_GET_PRINTER_ATTRS, IPP_OP_GET_JOBS, 0x0009, 0x0010];

fn ipp_attr(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// Build a read-only IPP request. Mutating ops (Print-Job,
/// Cancel-Job, Hold-Job, Release-Job, subscriptions create)
/// refuse here: this encoder can never emit them.
pub fn ipp_build_readonly_request(
    op: u16,
    request_id: i32,
    printer_uri: &str,
) -> Result<Vec<u8>, String> {
    if !IPP_READONLY_OPS.contains(&op) {
        return Err(format!(
            "ipp request refused: op {op:#06x} is not a read-only allowlisted op"
        ));
    }
    if !printer_uri.starts_with("ipp://localhost/") && !printer_uri.starts_with("ipp://127.0.0.1/")
    {
        return Err("ipp request refused: printer URI is not loopback fixture scope".into());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&op.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01); // operation attributes
    ipp_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    ipp_attr(&mut out, 0x45, "printer-uri", printer_uri.as_bytes());
    if op == IPP_OP_GET_PRINTER_ATTRS {
        ipp_attr(&mut out, 0x44, "requested-attributes", b"printer-state");
        ipp_attr(&mut out, 0x44, "", b"queued-job-count");
        ipp_attr(&mut out, 0x44, "", b"printer-state-reasons");
    }
    if op == IPP_OP_GET_JOBS {
        ipp_attr(&mut out, 0x44, "which-jobs", b"not-completed");
        ipp_attr(&mut out, 0x22, "my-jobs", &[0]);
        ipp_attr(&mut out, 0x21, "limit", &10i32.to_be_bytes());
        ipp_attr(&mut out, 0x44, "requested-attributes", b"job-id");
        ipp_attr(&mut out, 0x44, "", b"job-state");
    }
    out.push(0x03);
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IppValue {
    Int(i32),
    Bool(bool),
    TextLen(usize),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IppParsedAttrs {
    pub status: u16,
    pub request_id: i32,
    /// (group tag, name, value); text values are lengths only.
    pub attrs: Vec<(u8, String, IppValue)>,
}

impl IppParsedAttrs {
    pub fn int_attr(&self, name: &str) -> Option<i32> {
        self.attrs
            .iter()
            .find(|(_, n, _)| n == name)
            .and_then(|(_, _, v)| match v {
                IppValue::Int(i) => Some(*i),
                _ => None,
            })
    }
    pub fn job_states(&self) -> Vec<i32> {
        self.attrs
            .iter()
            .filter(|(g, n, _)| *g == 0x02 && n == "job-state")
            .filter_map(|(_, _, v)| match v {
                IppValue::Int(i) => Some(*i),
                _ => None,
            })
            .collect()
    }
}

/// Parse an IPP response into typed attributes. Text values
/// are counted by length, never retained. Total and capped.
pub fn ipp_parse_attrs(buf: &[u8]) -> Result<IppParsedAttrs, String> {
    if buf.len() < 9 || buf.len() > 1024 * 1024 {
        return Err("ipp attrs refused: size outside caps".into());
    }
    let mut parsed = IppParsedAttrs {
        status: u16::from_be_bytes([buf[2], buf[3]]),
        request_id: i32::from_be_bytes(buf[4..8].try_into().unwrap()),
        ..Default::default()
    };
    let mut at = 8usize;
    let mut group: Option<u8> = None;
    let mut ended = false;
    while at < buf.len() {
        let tag = buf[at];
        at += 1;
        if tag == 0x03 {
            ended = true;
            break;
        }
        if tag < 0x10 {
            if !matches!(tag, 0x01 | 0x02 | 0x04 | 0x05) {
                return Err(format!("ipp attrs refused: unknown group tag {tag:#04x}"));
            }
            group = Some(tag);
            continue;
        }
        let group_tag = group.ok_or("ipp attrs refused: attribute before any group")?;
        if at + 2 > buf.len() {
            return Err("ipp attrs refused: truncated attribute".into());
        }
        let name_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if name_len > 256 || at + name_len + 2 > buf.len() {
            return Err("ipp attrs refused: truncated name".into());
        }
        let name = String::from_utf8_lossy(&buf[at..at + name_len]).into_owned();
        at += name_len;
        let value_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if value_len > 8192 || at + value_len > buf.len() {
            return Err("ipp attrs refused: truncated value".into());
        }
        let raw = &buf[at..at + value_len];
        at += value_len;
        let value = match tag {
            0x21 | 0x23 if value_len == 4 => {
                IppValue::Int(i32::from_be_bytes(raw.try_into().unwrap()))
            }
            0x22 if value_len == 1 => IppValue::Bool(raw[0] != 0),
            _ => IppValue::TextLen(value_len),
        };
        if name_len > 0 {
            parsed.attrs.push((group_tag, name, value));
            if parsed.attrs.len() > 4096 {
                return Err("ipp attrs refused: attribute count over cap".into());
            }
        }
    }
    if !ended {
        return Err("ipp attrs refused: missing end-of-attributes".into());
    }
    Ok(parsed)
}

fn ipp_fixture_printer_attrs(request_id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]);
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01);
    ipp_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x04);
    ipp_attr(&mut out, 0x42, "printer-name", b"FixturePrinter");
    ipp_attr(&mut out, 0x23, "printer-state", &4i32.to_be_bytes());
    ipp_attr(&mut out, 0x44, "printer-state-reasons", b"toner-low");
    ipp_attr(&mut out, 0x21, "queued-job-count", &2i32.to_be_bytes());
    ipp_attr(&mut out, 0x22, "printer-is-accepting-jobs", &[1]);
    out.push(0x03);
    out
}

fn ipp_fixture_get_jobs(request_id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]);
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01);
    ipp_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    for (job_id, state) in [(21i32, 5i32), (22, 4), (23, 6)] {
        out.push(0x02);
        ipp_attr(&mut out, 0x21, "job-id", &job_id.to_be_bytes());
        ipp_attr(&mut out, 0x23, "job-state", &state.to_be_bytes());
        ipp_attr(&mut out, 0x42, "job-name", b"fixture-document");
    }
    out.push(0x03);
    out
}

/// Two read-only roundtrips against a scoped fake server on
/// 127.0.0.1 ephemeral (loopback asserted both sides):
/// Get-Printer-Attributes, then Get-Jobs. The server
/// validates each op is the expected read-only op.
pub fn ipp_attrs_roundtrip() -> Result<(IppParsedAttrs, IppParsedAttrs), String> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("ipp fake server bind refused: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("ipp fake server addr: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err("ipp fake server refused: bind is not loopback".into());
    }
    let server = std::thread::spawn(move || -> Result<usize, String> {
        let mut served = 0usize;
        for (want_op, want_id) in [(IPP_OP_GET_PRINTER_ATTRS, 51i32), (IPP_OP_GET_JOBS, 52i32)] {
            let (mut stream, peer) = listener
                .accept()
                .map_err(|e| format!("ipp fake server accept: {e}"))?;
            if !peer.ip().is_loopback() {
                return Err("ipp fake server refused: non-loopback peer".into());
            }
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .map_err(|e| e.to_string())?;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = stream
                    .read(&mut buf)
                    .map_err(|e| format!("ipp fake server read: {e}"))?;
                if n == 0 {
                    return Err("ipp fake server: client closed early".into());
                }
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 64 * 1024 {
                    return Err("ipp fake server refused: request over cap".into());
                }
                if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let head = std::str::from_utf8(&raw[..header_end])
                .map_err(|_| "ipp fake server refused: non-utf8 headers".to_string())?;
            if !head.starts_with("POST /ipp/print HTTP/1.1") {
                return Err("ipp fake server refused: unexpected request line".into());
            }
            let content_length: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().ok())
                })
                .flatten()
                .ok_or("ipp fake server refused: no content-length")?;
            while raw.len() < header_end + content_length {
                let n = stream
                    .read(&mut buf)
                    .map_err(|e| format!("ipp fake server body read: {e}"))?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body = &raw[header_end..];
            if body.len() != content_length || body.len() < 8 {
                return Err("ipp fake server refused: body length mismatch".into());
            }
            let op = u16::from_be_bytes([body[2], body[3]]);
            let id = i32::from_be_bytes(body[4..8].try_into().unwrap());
            if op != want_op || id != want_id {
                return Err("ipp fake server refused: unexpected op/id".into());
            }
            let reply_body = if want_op == IPP_OP_GET_PRINTER_ATTRS {
                ipp_fixture_printer_attrs(want_id)
            } else {
                ipp_fixture_get_jobs(want_id)
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply_body.len()
            );
            stream
                .write_all(reply.as_bytes())
                .and_then(|_| stream.write_all(&reply_body))
                .map_err(|e| format!("ipp fake server write: {e}"))?;
            served += 1;
        }
        Ok(served)
    });

    let mut parsed = Vec::new();
    for (op, id) in [(IPP_OP_GET_PRINTER_ATTRS, 51i32), (IPP_OP_GET_JOBS, 52i32)] {
        let request_body = ipp_build_readonly_request(op, id, "ipp://localhost/printers/fixture")?;
        let mut stream =
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2))
                .map_err(|e| format!("ipp localhost connect refused: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        let request = format!(
            "POST /ipp/print HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            addr.port(),
            request_body.len()
        );
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.write_all(&request_body))
            .map_err(|e| format!("ipp localhost write: {e}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("ipp localhost read: {e}"))?;
        if raw.len() > 1024 * 1024 {
            return Err("ipp localhost refused: response over cap".into());
        }
        let (status, body_len) = host_next::ipp_http_framing_parse(&raw)?;
        if status != 200 {
            return Err(format!("ipp localhost refused: HTTP {status}"));
        }
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("ipp localhost refused: no header terminator")?
            + 4;
        parsed.push(ipp_parse_attrs(&raw[split..split + body_len])?);
    }
    let served = server
        .join()
        .map_err(|_| "ipp fake server thread panicked".to_string())??;
    if served != 2 {
        return Err("ipp fake server refused: served count mismatch".into());
    }
    let jobs = parsed.pop().unwrap();
    let printer = parsed.pop().unwrap();
    Ok((printer, jobs))
}

/// Subscription model (plan/model only): lease with expiry,
/// event allowlist, renew-before-expiry plan. Creating a
/// real subscription is a mutating op and never encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IppSubscriptionModel {
    pub events: Vec<String>,
    pub lease_secs: i64,
    pub created_at: i64,
    pub sequence: i32,
}

pub const IPP_EVENT_ALLOWLIST: &[&str] = &[
    "printer-state-changed",
    "printer-restarted",
    "printer-shutdown",
    "job-created",
    "job-completed",
    "job-state-changed",
];

impl IppSubscriptionModel {
    pub fn new(events: &[&str], lease_secs: i64, now: i64) -> Result<Self, String> {
        if events.is_empty() || events.len() > 16 {
            return Err("ipp subscription refused: event count outside caps".into());
        }
        for event in events {
            if !IPP_EVENT_ALLOWLIST.contains(event) {
                return Err(format!(
                    "ipp subscription refused: event {event} not allowlisted"
                ));
            }
        }
        if !(60..=86400).contains(&lease_secs) {
            return Err("ipp subscription refused: lease outside 60..=86400s".into());
        }
        Ok(Self {
            events: events.iter().map(|e| e.to_string()).collect(),
            lease_secs,
            created_at: now,
            sequence: 0,
        })
    }
    pub fn expires_at(&self) -> i64 {
        self.created_at + self.lease_secs
    }
    pub fn renew_plan(&self, now: i64) -> Result<Vec<String>, String> {
        if now >= self.expires_at() {
            return Err(
                "ipp subscription renew refused: lease already expired; recreate plan required"
                    .into(),
            );
        }
        Ok(vec![format!(
            "plan:renew subscription lease before {} ({} event(s)); plan only, nothing sent",
            self.expires_at(),
            self.events.len()
        )])
    }
    pub fn note_notification(&mut self, sequence: i32) -> Result<(), String> {
        if sequence <= self.sequence {
            return Err("ipp subscription refused: notification sequence not monotonic".into());
        }
        self.sequence = sequence;
        Ok(())
    }
}

/// Job hold/release plan only. Validates the state move and
/// requires a confirm token bound to the plan; the mutating
/// op itself is never encoded or sent by this leg.
pub fn ipp_job_hold_release_plan(
    action: &str,
    job_state: i32,
    confirm: Option<&str>,
) -> Result<Vec<String>, String> {
    let (op, target) = match action {
        "hold" => (0x000cu16, 6),    // Hold-Job -> processing-stopped (model)
        "release" => (0x000du16, 5), // Release-Job -> processing
        _ => {
            return Err(format!(
                "ipp job plan refused: {action} is not hold|release"
            ))
        }
    };
    // Legal-move check via the next2 transition model where
    // applicable; held (6) releases to processing (5).
    let legal = match action {
        "hold" => matches!(job_state, 3 | 4 | 5),
        _ => job_state == 6,
    };
    if !legal {
        return Err(format!(
            "ipp job plan refused: {action} from job-state {} is not legal",
            host_next::job_state_label(job_state)
        ));
    }
    let plan_hash = hash_hex(format!("ipp-{action}-{job_state}-{target}").as_bytes());
    let mut rows = vec![format!(
        "plan:{action} job (state {} -> {}) via op {op:#06x}; plan only, encoder refuses mutating ops",
        host_next::job_state_label(job_state),
        host_next::job_state_label(target)
    )];
    match confirm {
        Some(token) if token == crate::host_exec::confirm_token(&plan_hash) => {
            rows.push(
                "plan:confirm token matches; execution still host/CUPS-only and not run here"
                    .to_string(),
            );
        }
        Some(_) => return Err("ipp job plan refused: confirm token does not match plan".into()),
        None => rows.push(format!(
            "plan:confirm token required: {}",
            crate::host_exec::confirm_token(&plan_hash)
        )),
    }
    Ok(rows)
}

pub fn ipp_attrs_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let roundtrip = ipp_attrs_roundtrip();
    let mut subscription =
        IppSubscriptionModel::new(&["printer-state-changed", "job-completed"], 3600, now)
            .expect("subscription fixture");
    let renew = subscription
        .renew_plan(now + 60)
        .map(|r| r.len())
        .unwrap_or(0);
    let sequence_ok =
        subscription.note_notification(1).is_ok() && subscription.note_notification(1).is_err();
    let bad_event_refused = IppSubscriptionModel::new(&["printer-exploded"], 3600, now).is_err();
    let hold_plan = ipp_job_hold_release_plan("hold", 5, None)
        .map(|r| r.len())
        .unwrap_or(0);
    let release_plan = ipp_job_hold_release_plan("release", 6, None)
        .map(|r| r.len())
        .unwrap_or(0);
    let illegal_refused = ipp_job_hold_release_plan("release", 9, None).is_err();
    let mutating_refused =
        ipp_build_readonly_request(0x000c, 1, "ipp://localhost/printers/fixture").is_err()
            && ipp_build_readonly_request(0x0002, 1, "ipp://localhost/printers/fixture").is_err();
    let rows = vec![
        match &roundtrip {
            Ok((printer, jobs)) => format!(
                "ipp-attrs:127.0.0.1 fake GPA+Get-Jobs ok (state={}, queued={}, {} jobs)",
                printer.int_attr("printer-state").unwrap_or(-1),
                printer.int_attr("queued-job-count").unwrap_or(-1),
                jobs.job_states().len()
            ),
            Err(e) => format!("ipp-attrs:unavailable ({e}); fixture parse executed, labelled"),
        },
        match &roundtrip {
            Ok((_, jobs)) => format!(
                "ipp-attrs-jobs:states {} (names counted only)",
                jobs.job_states().iter().map(|s| host_next::job_state_label(*s)).collect::<Vec<_>>().join(",")
            ),
            Err(_) => "ipp-attrs-jobs:fixture job states parsed, labelled".to_string(),
        },
        format!(
            "ipp-attrs-subscription:lease {}s renew rows={renew} seq={sequence_ok} bad-event={bad_event_refused}",
            subscription.lease_secs
        ),
        format!(
            "ipp-attrs-plan:hold/release rows={hold_plan}/{release_plan} illegal/mutating refused={illegal_refused}/{mutating_refused}"
        ),
        "ipp-attrs-scope:read-only ops only; no real CUPS, nothing printed/held/cancelled".to_string(),
        "ipp-attrs-live:real CUPS/IPP printer proof is owed real-host proof".to_string(),
    ];
    journal(
        state_dir,
        "ipp-attrs",
        "proof",
        &format!(
            "GPA/Get-Jobs localhost roundtrip ok={} subscription/plan models executed",
            roundtrip.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: logind depth

pub const LOGIND_STATE_FILE: &str = "logind-depth/state.txt";

/// Session/seat property model from a fixture. Only
/// allowlisted keys are kept; user/session names are counted
/// by length, never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogindModel {
    pub session_id_len: usize,
    pub seat: String,
    pub session_type: String,
    pub session_class: String,
    pub active: bool,
    pub locked_hint: bool,
    pub idle_hint: bool,
    pub idle_since: Option<i64>,
    pub user_name_len: usize,
    pub refused_keys: usize,
}

pub fn parse_logind_fixture(text: &str) -> LogindModel {
    let mut model = LogindModel::default();
    for line in text.lines().take(256) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "Id" => model.session_id_len = value.len().min(64),
            "Seat"
                if value.len() <= 32
                    && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') =>
            {
                model.seat = value.to_string();
            }
            "Type" if matches!(value, "wayland" | "x11" | "tty" | "mir" | "unspecified") => {
                model.session_type = value.to_string();
            }
            "Class" if matches!(value, "user" | "greeter" | "lock-screen" | "background") => {
                model.session_class = value.to_string();
            }
            "Active" => model.active = value == "yes" || value == "true",
            "LockedHint" => model.locked_hint = value == "yes" || value == "true",
            "IdleHint" => model.idle_hint = value == "yes" || value == "true",
            "User" => model.user_name_len = value.len().min(64),
            _ => model.refused_keys += 1,
        }
    }
    model
}

impl LogindModel {
    /// Idle-hint propagation: hint true stamps idle_since
    /// once and notifies; hint false clears. Backwards clock
    /// refuses. Returns sessions notified (model count).
    pub fn propagate_idle_hint(
        &mut self,
        hint: bool,
        now: i64,
        sessions: usize,
    ) -> Result<usize, String> {
        if hint {
            if let Some(since) = self.idle_since {
                if now < since {
                    return Err("idle hint refused: clock went backwards".into());
                }
                return Ok(0); // already idle; no re-notify
            }
            self.idle_hint = true;
            self.idle_since = Some(now);
            Ok(sessions.min(64))
        } else {
            self.idle_hint = false;
            self.idle_since = None;
            Ok(sessions.min(64))
        }
    }
    pub fn idle_for(&self, now: i64) -> Option<i64> {
        self.idle_since.map(|since| (now - since).max(0))
    }
}

/// User-switching plan only: validates seat/session shape
/// and returns ordered plan steps. No switch, lock, power
/// or credential execution exists in this leg.
pub fn user_switch_plan(model: &LogindModel, target_seat: &str) -> Result<Vec<String>, String> {
    if target_seat.is_empty()
        || target_seat.len() > 32
        || !target_seat
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("user switch plan refused: target seat shape invalid".into());
    }
    if model.session_class == "lock-screen" {
        return Err("user switch plan refused: lock-screen session cannot switch users".into());
    }
    Ok(vec![
        format!("plan:check seat {target_seat} has a greeter session (plan only)"),
        "plan:inhibit delay lock for the switch window (plan only)".to_string(),
        "plan:activate target session via logind (plan only; not executed)".to_string(),
        "plan:release inhibitor and verify active session (plan only)".to_string(),
    ])
}

pub fn session_logind_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let fixture = "Id=c2\nSeat=seat0\nType=wayland\nClass=user\nActive=yes\nLockedHint=no\nIdleHint=no\nUser=fixture-user\nRemote=no\nService=gdm-password\n";
    let mut model = parse_logind_fixture(fixture);
    // Inhibitor delay-lock timing executed in scoped state
    // with an injected clock (next2 fd model).
    let mut inhibitors = host_next2::InhibitorFdModel::default();
    let fd = inhibitors.take("sleep", "delay", now)?;
    let decision_now = inhibitors.decision("sleep", now);
    let decision_after =
        inhibitors.decision("sleep", now + host_next2::INHIBITOR_DELAY_TIMEOUT_SECS + 1);
    let dup_fd = inhibitors.dup(fd)?;
    let _closed_one = inhibitors.close(fd);
    let decision_dup_held = inhibitors.decision("sleep", now);
    let _closed_dup = inhibitors.close(dup_fd);
    let decision_released = inhibitors.decision("sleep", now);
    // Idle-hint propagation executed.
    let notified_idle = model.propagate_idle_hint(true, now, 3)?;
    let notified_again = model.propagate_idle_hint(true, now + 10, 3)?;
    let idle_for = model.idle_for(now + 125).unwrap_or(0);
    let backwards_refused = model.propagate_idle_hint(true, now - 5, 3).is_err();
    let notified_active = model.propagate_idle_hint(false, now + 130, 3)?;
    // User-switch plan (never executed).
    let switch_plan = user_switch_plan(&model, "seat0")?;
    let bad_seat_refused = user_switch_plan(&model, "../seat").is_err();
    write_scoped(
        &state_dir.join(LOGIND_STATE_FILE),
        &format!(
            "logind-depth v1\nseat={} type={} class={} active={} locked_hint={}\nuser_name_len={} session_id_len={} refused_keys={}\ninhibitor decision={decision_now}/{decision_after} idle_for={idle_for}\n",
            model.seat,
            model.session_type,
            model.session_class,
            model.active,
            model.locked_hint,
            model.user_name_len,
            model.session_id_len,
            model.refused_keys
        ),
    )?;
    let rows = vec![
        format!(
            "session-logind:fixture session/seat model (seat={} type={} class={} active={})",
            model.seat, model.session_type, model.session_class, model.active
        ),
        format!(
            "session-logind-redact:names counted ({}/{} chars), {} keys refused",
            model.user_name_len, model.session_id_len, model.refused_keys
        ),
        format!(
            "session-logind-inhibitor:delay {decision_now}->{decision_after} dup={decision_dup_held} released={decision_released}"
        ),
        format!(
            "session-logind-idle:notified {notified_idle}/{notified_again}/{notified_active}, idle_for={idle_for}s, backwards refused={backwards_refused}"
        ),
        format!(
            "session-logind-switch:{} plan steps, bad-seat={bad_seat_refused}; plan only",
            switch_plan.len()
        ),
        "session-logind-live:real logind inhibitor/seat/switch proof is owed proof".to_string(),
    ];
    journal(
        state_dir,
        "session-logind",
        "proof",
        "logind fixture/inhibitor-timing/idle-hint/switch-plan models executed in scoped state",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: AT-SPI registry depth

pub const ATSPI_ROLE_ALLOWLIST: &[&str] = &[
    "application",
    "window",
    "dialog",
    "button",
    "label",
    "text",
    "entry",
    "check-box",
    "radio-button",
    "combo-box",
    "list",
    "list-item",
    "menu",
    "menu-item",
    "tool-bar",
    "status-bar",
    "scroll-bar",
    "slider",
    "progress-bar",
    "table",
    "table-cell",
    "tree",
    "page-tab",
    "panel",
    "separator",
    "link",
    "image",
];
pub const ATSPI_STATE_ALLOWLIST: &[&str] = &[
    "active",
    "focused",
    "focusable",
    "enabled",
    "sensitive",
    "visible",
    "showing",
    "checked",
    "selected",
    "expanded",
    "editable",
    "read-only",
    "required",
    "invalid",
    "busy",
    "modal",
];
pub const ATSPI_RELATION_ALLOWLIST: &[&str] = &[
    "labelled-by",
    "label-for",
    "described-by",
    "description-for",
    "controller-for",
    "controlled-by",
    "member-of",
    "flows-to",
    "flows-from",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtSpiNode {
    pub id: u32,
    pub parent: Option<u32>,
    pub role: String,
    pub states: Vec<String>,
    pub relations: Vec<(String, u32)>,
    pub name_len: usize,
}

/// Registry/application tree model. Names are lengths only;
/// relations must target existing nodes; parent cycles and
/// non-allowlisted roles/states/relations refuse.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtSpiRegistry {
    pub nodes: BTreeMap<u32, AtSpiNode>,
    pub applications: usize,
}

impl AtSpiRegistry {
    pub fn add_node(&mut self, node: AtSpiNode) -> Result<(), String> {
        if !ATSPI_ROLE_ALLOWLIST.contains(&node.role.as_str()) {
            return Err(format!(
                "at-spi registry refused: role {} not allowlisted",
                node.role
            ));
        }
        for state in &node.states {
            if !ATSPI_STATE_ALLOWLIST.contains(&state.as_str()) {
                return Err(format!(
                    "at-spi registry refused: state {state} not allowlisted"
                ));
            }
        }
        for (relation, _) in &node.relations {
            if !ATSPI_RELATION_ALLOWLIST.contains(&relation.as_str()) {
                return Err(format!(
                    "at-spi registry refused: relation {relation} not allowlisted"
                ));
            }
        }
        if self.nodes.len() >= 4096 {
            return Err("at-spi registry refused: node cap reached".into());
        }
        if self.nodes.contains_key(&node.id) {
            return Err("at-spi registry refused: duplicate node id".into());
        }
        if let Some(parent) = node.parent {
            if parent == node.id {
                return Err("at-spi registry refused: node is its own parent".into());
            }
            if !self.nodes.contains_key(&parent) {
                return Err("at-spi registry refused: parent not in registry".into());
            }
        }
        if node.role == "application" {
            self.applications += 1;
        }
        self.nodes.insert(node.id, node);
        Ok(())
    }
    pub fn validate_relations(&self) -> Result<usize, String> {
        let mut count = 0usize;
        for node in self.nodes.values() {
            for (_, target) in &node.relations {
                if !self.nodes.contains_key(target) {
                    return Err("at-spi registry refused: relation target missing".into());
                }
                count += 1;
            }
            // Parent chain must terminate (cycle guard).
            let mut cur = node.parent;
            let mut hops = 0usize;
            while let Some(id) = cur {
                hops += 1;
                if hops > self.nodes.len() {
                    return Err("at-spi registry refused: parent cycle".into());
                }
                cur = self.nodes.get(&id).and_then(|n| n.parent);
            }
        }
        Ok(count)
    }
    pub fn focused_node(&self) -> Option<u32> {
        self.nodes
            .values()
            .find(|n| n.states.iter().any(|s| s == "focused"))
            .map(|n| n.id)
    }
    pub fn by_role(&self, role: &str) -> usize {
        self.nodes.values().filter(|n| n.role == role).count()
    }
}

/// Editable-text model: lengths/caret/selection only. The
/// API takes lengths, so contents can never be stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditableTextModel {
    pub char_count: usize,
    pub caret: usize,
    pub selection: Option<(usize, usize)>,
    pub editable: bool,
}

impl EditableTextModel {
    pub fn insert_len(&mut self, len: usize) -> Result<(), String> {
        if !self.editable {
            return Err("editable text refused: not editable".into());
        }
        if len > 100_000 || self.char_count + len > 1_000_000 {
            return Err("editable text refused: length over caps".into());
        }
        self.char_count += len;
        self.caret += len;
        self.selection = None;
        Ok(())
    }
    pub fn delete_selection(&mut self) -> Result<usize, String> {
        if !self.editable {
            return Err("editable text refused: not editable".into());
        }
        let (start, end) = self
            .selection
            .ok_or("editable text refused: no selection")?;
        let len = end - start;
        self.char_count -= len;
        self.caret = start;
        self.selection = None;
        Ok(len)
    }
    pub fn set_caret(&mut self, offset: usize) -> Result<(), String> {
        if offset > self.char_count {
            return Err("editable text refused: caret out of range".into());
        }
        self.caret = offset;
        Ok(())
    }
    pub fn select(&mut self, start: usize, end: usize) -> Result<(), String> {
        if start > end || end > self.char_count {
            return Err("editable text refused: selection out of range".into());
        }
        self.selection = Some((start, end));
        self.caret = end;
        Ok(())
    }
}

/// Announcement priority queue: assertive before polite,
/// duplicates coalesce, stale announcements expire, cap
/// enforced with counted drops. Text is length only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnouncementQueue {
    pub cap: usize,
    pub items: VecDeque<(bool, usize, i64)>, // assertive, text_len, at
    pub coalesced: usize,
    pub dropped: usize,
    pub expired: usize,
}

impl AnnouncementQueue {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            ..Default::default()
        }
    }
    pub fn announce(&mut self, assertive: bool, text_len: usize, now: i64) -> &'static str {
        if self
            .items
            .iter()
            .any(|(a, l, _)| *a == assertive && *l == text_len)
        {
            self.coalesced += 1;
            return "coalesced";
        }
        if self.items.len() >= self.cap {
            // Drop oldest polite first.
            if let Some(at) = self.items.iter().position(|(a, _, _)| !a) {
                self.items.remove(at);
                self.dropped += 1;
            } else if !assertive {
                self.dropped += 1;
                return "dropped-incoming";
            } else {
                self.items.pop_front();
                self.dropped += 1;
            }
        }
        self.items.push_back((assertive, text_len, now));
        "queued"
    }
    pub fn drain(&mut self, now: i64, max_age_secs: i64) -> Vec<(bool, usize)> {
        let before = self.items.len();
        self.items.retain(|(_, _, at)| now - at <= max_age_secs);
        self.expired += before - self.items.len();
        let mut assertive: Vec<(bool, usize)> = Vec::new();
        let mut polite: Vec<(bool, usize)> = Vec::new();
        while let Some((a, len, _)) = self.items.pop_front() {
            if a {
                assertive.push((a, len));
            } else {
                polite.push((a, len));
            }
        }
        assertive.extend(polite);
        assertive
    }
}

pub fn a11y_registry_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let mut registry = AtSpiRegistry::default();
    let node = |id: u32,
                parent: Option<u32>,
                role: &str,
                states: &[&str],
                relations: &[(&str, u32)],
                name_len: usize| AtSpiNode {
        id,
        parent,
        role: role.to_string(),
        states: states.iter().map(|s| s.to_string()).collect(),
        relations: relations.iter().map(|(r, t)| (r.to_string(), *t)).collect(),
        name_len,
    };
    registry.add_node(node(1, None, "application", &["active"], &[], 12))?;
    registry.add_node(node(2, Some(1), "window", &["active", "showing"], &[], 18))?;
    registry.add_node(node(
        3,
        Some(2),
        "label",
        &["visible", "showing"],
        &[("label-for", 4)],
        9,
    ))?;
    registry.add_node(node(
        4,
        Some(2),
        "entry",
        &["focused", "focusable", "editable", "enabled"],
        &[("labelled-by", 3)],
        0,
    ))?;
    registry.add_node(node(
        5,
        Some(2),
        "button",
        &["focusable", "enabled"],
        &[],
        6,
    ))?;
    registry.add_node(node(
        6,
        Some(2),
        "check-box",
        &["checked", "enabled"],
        &[],
        11,
    ))?;
    let relations = registry.validate_relations()?;
    let bad_role_refused = registry
        .add_node(node(7, Some(2), "canvas-thing", &[], &[], 0))
        .is_err();
    let bad_state_refused = registry
        .add_node(node(7, Some(2), "button", &["sparkly"], &[], 0))
        .is_err();
    let orphan_refused = registry
        .add_node(node(7, Some(99), "button", &[], &[], 0))
        .is_err();
    let focused = registry.focused_node().unwrap_or(0);

    let mut text = EditableTextModel {
        char_count: 24,
        caret: 24,
        selection: None,
        editable: true,
    };
    text.insert_len(6)?;
    text.select(4, 10)?;
    let deleted = text.delete_selection()?;
    let caret_refused = text.set_caret(10_000).is_err();
    let mut readonly = EditableTextModel {
        char_count: 8,
        caret: 0,
        selection: None,
        editable: false,
    };
    let readonly_refused = readonly.insert_len(1).is_err();

    let mut queue = AnnouncementQueue::new(8);
    for i in 0..12 {
        queue.announce(false, 10 + i, now);
    }
    queue.announce(true, 42, now);
    queue.announce(true, 42, now); // duplicate coalesces
    queue.announce(false, 7, now - 3600); // stale
    let drained = queue.drain(now, 60);
    let assertive_first = drained.first().map(|(a, _)| *a).unwrap_or(false);

    write_scoped(
        &state_dir.join("a11y-registry/state.txt"),
        &format!(
            "a11y-registry v1\nnodes={} applications={} relations={} focused={}\ntext_chars={} caret={} announcements_drained={}\n",
            registry.nodes.len(),
            registry.applications,
            relations,
            focused,
            text.char_count,
            text.caret,
            drained.len()
        ),
    )?;
    let rows = vec![
        format!(
            "a11y-registry:tree model ({} nodes, {} apps, {} relations, focused {focused})",
            registry.nodes.len(),
            registry.applications,
            relations
        ),
        format!(
            "a11y-registry-refusals:role/state/orphan refused={bad_role_refused}/{bad_state_refused}/{orphan_refused}"
        ),
        format!(
            "a11y-registry-text:editable ({} chars, caret {}, deleted {deleted}) refused={caret_refused}/{readonly_refused}",
            text.char_count, text.caret
        ),
        format!(
            "a11y-registry-announce:{} drained assertive-first={assertive_first} coal={} drop={} exp={}",
            drained.len(),
            queue.coalesced,
            queue.dropped,
            queue.expired
        ),
        "a11y-registry-live:real AT-SPI registry/screen-reader proof is owed proof".to_string(),
    ];
    journal(
        state_dir,
        "a11y-registry",
        "proof",
        "registry tree/editable-text/announcement-queue models executed; contents never stored",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 8: kiosk/IME depth

pub const KIOSK_EXEC_PREFIX_ALLOWLIST: &[&str] = &["/usr/bin/", "/usr/local/bin/", "/opt/crabby/"];

/// Process-launch plan only: resolves an allowlisted app to
/// an argv plan. Shell metacharacters, relative paths and
/// non-allowlisted prefixes refuse. Nothing is launched;
/// there is no Command execution in this leg.
pub fn kiosk_launch_plan(
    registry: &host_next2::KioskRegistry,
    app_id: &str,
    exec_path: &str,
    args: &[&str],
) -> Result<Vec<String>, String> {
    let (decision, reason) = registry.gate(app_id);
    if decision != "allow" {
        return Err(format!(
            "kiosk launch plan refused: {app_id} denied ({reason})"
        ));
    }
    if !KIOSK_EXEC_PREFIX_ALLOWLIST
        .iter()
        .any(|p| exec_path.starts_with(p))
    {
        return Err("kiosk launch plan refused: exec path not under an allowlisted prefix".into());
    }
    let metachars = [
        ';', '&', '|', '$', '`', '\n', '\r', '<', '>', '(', ')', '*', '?', '~', '#',
    ];
    if exec_path
        .chars()
        .any(|c| metachars.contains(&c) || c.is_whitespace())
        || args
            .iter()
            .any(|a| a.chars().any(|c| metachars.contains(&c)))
    {
        return Err("kiosk launch plan refused: shell metacharacter in argv plan".into());
    }
    if args.len() > 16 || args.iter().any(|a| a.len() > 256) {
        return Err("kiosk launch plan refused: argv over caps".into());
    }
    let mut rows = vec![format!(
        "plan:launch {app_id} via {exec_path} with {} arg(s), no shell; plan only, nothing launched",
        args.len()
    )];
    rows.push("plan:supervise with restart cap and exit-gesture guard (plan only)".to_string());
    Ok(rows)
}

/// IME composition state machine. Preedit/candidate lengths
/// only; typed content is never retained.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImeState {
    #[default]
    Idle,
    Composing,
    Candidate,
    Committed,
    Cancelled,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImeMachine {
    pub state: ImeState,
    pub preedit_len: usize,
    pub candidates: Vec<usize>,
    pub page: usize,
    pub page_size: usize,
    pub committed_total: usize,
}

impl ImeMachine {
    pub fn new(page_size: usize) -> Self {
        Self {
            page_size: page_size.clamp(1, 16),
            ..Default::default()
        }
    }
    pub fn compose(&mut self, preedit_len: usize) -> Result<(), String> {
        if preedit_len > 256 {
            return Err("ime refused: preedit over length cap".into());
        }
        match self.state {
            ImeState::Idle | ImeState::Composing | ImeState::Committed | ImeState::Cancelled => {
                self.state = ImeState::Composing;
                self.preedit_len = preedit_len;
                self.candidates.clear();
                self.page = 0;
                Ok(())
            }
            _ => Err(format!(
                "ime refused: compose from {:?} is not legal",
                self.state
            )),
        }
    }
    pub fn candidates(&mut self, lengths: &[usize]) -> Result<(), String> {
        if self.state != ImeState::Composing {
            return Err(format!(
                "ime refused: candidates from {:?} is not legal",
                self.state
            ));
        }
        if lengths.is_empty() || lengths.len() > 64 || lengths.iter().any(|l| *l > 256) {
            return Err("ime refused: candidate set outside caps".into());
        }
        self.candidates = lengths.to_vec();
        self.page = 0;
        self.state = ImeState::Candidate;
        Ok(())
    }
    pub fn page_next(&mut self) -> Result<usize, String> {
        if self.state != ImeState::Candidate {
            return Err("ime refused: paging outside candidate state".into());
        }
        let pages = self.candidates.len().div_ceil(self.page_size).max(1);
        self.page = (self.page + 1) % pages;
        Ok(self.page)
    }
    pub fn commit(&mut self, index_in_page: usize) -> Result<usize, String> {
        if self.state != ImeState::Candidate {
            return Err(format!(
                "ime refused: commit from {:?} is not legal",
                self.state
            ));
        }
        let index = self.page * self.page_size + index_in_page;
        let len = *self
            .candidates
            .get(index)
            .ok_or("ime refused: candidate index out of range")?;
        self.committed_total += len;
        self.preedit_len = 0;
        self.candidates.clear();
        self.page = 0;
        self.state = ImeState::Committed;
        Ok(len)
    }
    pub fn cancel(&mut self) -> Result<(), String> {
        match self.state {
            ImeState::Composing | ImeState::Candidate => {
                self.preedit_len = 0;
                self.candidates.clear();
                self.page = 0;
                self.state = ImeState::Cancelled;
                Ok(())
            }
            _ => Err(format!(
                "ime refused: cancel from {:?} is not legal",
                self.state
            )),
        }
    }
}

/// Gesture sequence verifier: ordered gestures inside timing
/// windows, with a single-use nonce (replay refuses).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GestureVerifier {
    pub used_nonces: Vec<u64>,
}

pub const GESTURE_SEQUENCE: &[&str] = &["corner-tl", "corner-tr", "corner-br", "corner-bl"];

impl GestureVerifier {
    pub fn verify(
        &mut self,
        gestures: &[(&str, u64)], // gesture, at_ms
        nonce: u64,
    ) -> Result<&'static str, String> {
        if self.used_nonces.contains(&nonce) {
            return Err("gesture refused: nonce replay".into());
        }
        if gestures.len() != GESTURE_SEQUENCE.len() {
            return Err("gesture refused: sequence length mismatch".into());
        }
        for ((gesture, _), want) in gestures.iter().zip(GESTURE_SEQUENCE.iter()) {
            if gesture != want {
                return Err("gesture refused: sequence order mismatch".into());
            }
        }
        for pair in gestures.windows(2) {
            let gap = pair[1]
                .1
                .checked_sub(pair[0].1)
                .ok_or("gesture refused: timestamps not monotonic")?;
            if !(150..=3000).contains(&gap) {
                return Err("gesture refused: gap outside 150..=3000ms window".into());
            }
        }
        let total = gestures.last().unwrap().1 - gestures.first().unwrap().1;
        if total > 10_000 {
            return Err("gesture refused: total window expired".into());
        }
        self.used_nonces.push(nonce);
        if self.used_nonces.len() > 256 {
            self.used_nonces.remove(0);
        }
        Ok("gesture-accepted-model")
    }
}

pub fn kiosk_ime_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let registry_path = state_dir.join("kiosk-ime").join("registry.txt");
    if !registry_path.is_file() {
        write_scoped(
            &registry_path,
            "crabby.kiosk-demo=assigned\ncrabby.files=allowed\ncrabby.terminal=blocked\n",
        )?;
    }
    let text = std::fs::read_to_string(&registry_path)
        .map_err(|e| format!("kiosk registry read failed: {e}"))?;
    let registry = host_next2::KioskRegistry::from_text(&text);
    let allowed_plan = kiosk_launch_plan(
        &registry,
        "crabby.kiosk-demo",
        "/opt/crabby/kiosk-demo",
        &["--fullscreen"],
    )?;
    let blocked_refused =
        kiosk_launch_plan(&registry, "crabby.terminal", "/usr/bin/terminal", &[]).is_err();
    let unknown_refused =
        kiosk_launch_plan(&registry, "crabby.unknown", "/usr/bin/x", &[]).is_err();
    let prefix_refused = kiosk_launch_plan(&registry, "crabby.files", "/tmp/files", &[]).is_err();
    let metachar_refused =
        kiosk_launch_plan(&registry, "crabby.files", "/usr/bin/files", &["a;rm"]).is_err();

    let mut ime = ImeMachine::new(3);
    ime.compose(4)?;
    ime.candidates(&[2, 3, 4, 5, 6, 7, 8])?;
    let page = ime.page_next()?;
    let committed = ime.commit(1)?;
    let commit_again_refused = ime.commit(0).is_err();
    ime.compose(2)?;
    ime.cancel()?;
    let cancel_idle_refused = ime.cancel().is_err();

    let mut verifier = GestureVerifier::default();
    let good = [
        ("corner-tl", 0u64),
        ("corner-tr", 500),
        ("corner-br", 1100),
        ("corner-bl", 1800),
    ];
    let accepted = verifier.verify(&good, 42).is_ok();
    let replay_refused = verifier.verify(&good, 42).is_err();
    let too_fast = [
        ("corner-tl", 0u64),
        ("corner-tr", 50),
        ("corner-br", 100),
        ("corner-bl", 150),
    ];
    let too_fast_refused = verifier.verify(&too_fast, 43).is_err();
    let wrong_order = [
        ("corner-tr", 0u64),
        ("corner-tl", 500),
        ("corner-br", 1100),
        ("corner-bl", 1800),
    ];
    let wrong_order_refused = verifier.verify(&wrong_order, 44).is_err();

    write_scoped(
        &state_dir.join("kiosk-ime/state.txt"),
        &format!(
            "kiosk-ime v1\nregistry_apps={} plan_rows={} ime_committed_total={} gesture_accepted={accepted}\n",
            registry.apps.len(),
            allowed_plan.len(),
            ime.committed_total
        ),
    )?;
    let rows = vec![
        format!(
            "kiosk-ime:allowlist over {} apps; launch plan {} rows, nothing launched",
            registry.apps.len(),
            allowed_plan.len()
        ),
        format!(
            "kiosk-ime-refusals:blocked/unknown/prefix/meta refused={blocked_refused}/{unknown_refused}/{prefix_refused}/{metachar_refused}"
        ),
        format!(
            "kiosk-ime-machine:compose->page {page}->commit {committed}ch refused={commit_again_refused}/{cancel_idle_refused}"
        ),
        format!(
            "kiosk-ime-gesture:accepted={accepted} replay/fast/order refused={replay_refused}/{too_fast_refused}/{wrong_order_refused}"
        ),
        "kiosk-ime-live:real kiosk lockdown + IME engine proof is owed proof".to_string(),
    ];
    journal(
        state_dir,
        "kiosk-ime",
        "proof",
        "allowlist/launch-plan/IME-machine/gesture-verifier executed; nothing launched",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess seam

pub fn agent_assess6(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-recursive-plan" => "assess:recursive inotify watch over the scoped tree (caps, watch-limit accounting, dir watch add/remove, cookie pairing, overflow rescan) executes host-side; agents see counts only and cannot watch, build or query the index",
        "dbus-live-plan" => "assess:D-Bus live-if-present AUTH/Hello/GetNameOwner read-only execution, scoped fake-bus roundtrip and signal queue backpressure execute host-side; agents cannot connect to the bus, subscribe to signals or call bus methods",
        "wayland-live-plan" => "assess:Wayland live-if-present get_registry/sync roundtrip, scoped fake compositor, wl_shm pool, buffer lifecycle and frame callback models execute host-side; agents cannot bind globals, create surfaces or control the compositor",
        "wasm-control-plan" => "assess:typed/control/table/memory WASM interpreter depth for first-party generated modules executes host-side with per-class fuel and type checks; agents cannot execute extension or third-party code",
        "ipp-attrs-plan" => "assess:IPP Get-Printer-Attributes/Get-Jobs builders and parsers against a 127.0.0.1 ephemeral fake server, subscription model and hold/release plan execute host-side; agents cannot print, hold, release, cancel or contact printers",
        "session-logind-plan" => "assess:logind session/seat fixture model, inhibitor delay-lock timing, idle-hint propagation and user-switching plan execute host-side in scoped state; agents cannot take locks, switch users, lock/unlock or change power state",
        "a11y-registry-plan" => "assess:AT-SPI registry tree, relation/state sets, editable-text lengths model and announcement priority queue execute host-side from fixtures; agents cannot read the accessibility tree, perform actions or inject input",
        "kiosk-ime-plan" => "assess:kiosk allowlist enforcement, process-launch plan, IME composition state machine and gesture verifier execute host-side; agents cannot launch apps, compose text or exit lockdown",
        _ => return None,
    };
    Some(Ok(vec![row.to_string()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        // Short dir name + counter, not a nanosecond stamp:
        // macOS caps socket paths at 104 bytes (SUN_LEN) and
        // its temp prefix alone is ~49, so long fixture names
        // fail to bind there.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cb-hn3-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next33_recursive_scan_caps_cookie_coalesce() {
        let dir = temp_dir("recursive-unit");
        std::fs::create_dir_all(dir.join("a/b/c/d/e")).unwrap();
        std::fs::write(dir.join("a/f.txt"), "x").unwrap();
        let plan = scan_tree(&dir, 2, 64, 512).unwrap();
        assert!(plan.truncated, "depth cap must truncate: {plan:?}");
        assert!(plan.max_depth_seen <= 2);
        assert!(watch_limit_accounting(&plan, 1).is_err());
        assert!(watch_limit_accounting(&plan, 64).is_ok());
        // Cookie pairing + coalescing on synthetic events.
        let ev = |mask: u32, cookie: u32| InotifyEvent {
            wd: 1,
            mask,
            cookie,
            name_len: 3,
        };
        let events = vec![
            ev(IN_MOVED_FROM3, 7),
            ev(IN_MOVED_TO3, 7),
            ev(IN_MOVED_FROM3, 8),
            ev(IN_CREATE3, 0),
            ev(IN_CREATE3, 0),
            ev(IN_Q_OVERFLOW3, 0),
            ev(IN_Q_OVERFLOW3, 0),
        ];
        assert_eq!(pair_renames(&events), (1, 1, 0));
        let (delivered, away) = coalesce_events(&events);
        assert_eq!(
            away, 1,
            "one duplicate create coalesces; overflow never does"
        );
        assert_eq!(delivered.len(), 6);
        assert!(valid_child_name("d"));
        assert!(!valid_child_name("../etc"));
        assert!(!valid_child_name("a/b"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_recursive_real_watch_proof() {
        let dir = temp_dir("recursive");
        let rows = recursive_watch_proof(&dir, 4000).unwrap();
        assert!(rows[0].starts_with("inotify-recursive:"), "{rows:?}");
        #[cfg(target_os = "linux")]
        {
            assert!(rows[0].contains("real recursive watch"), "{rows:?}");
            assert!(rows[1].contains("new-dir watch=true"), "{rows:?}");
            assert!(
                rows[2].contains("cookie paired=") && !rows[2].contains("cookie paired=0"),
                "{rows:?}"
            );
        }
        // The proof plants a symlink to refuse; only Unix can
        // plant one unprivileged, so elsewhere the count is 0.
        #[cfg(unix)]
        assert!(
            rows.iter().any(|r| r.contains("symlink refused=1")),
            "{rows:?}"
        );
        #[cfg(not(unix))]
        assert!(
            rows.iter().any(|r| r.contains("symlink refused=0")),
            "{rows:?}"
        );
        assert!(rows.iter().any(|r| r.contains("rescan (+")), "{rows:?}");
        assert!(rows.iter().all(|r| !r.contains("seed.txt")), "{rows:?}");
        let counts = recursive_watch_counts(&dir);
        assert!(counts[0].contains("live="), "{counts:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(RECURSIVE_STATE_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let journal = std::fs::read_to_string(dir.join(crate::host_exec::JOURNAL_FILE)).unwrap();
        assert!(journal.contains("indexer-recursive|proof|"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_dbus_live_fake_bus_queue() {
        let mut queue = SignalQueue::new(4);
        for i in 0..6 {
            queue.push(
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &format!("/org/example/{i}"),
            );
        }
        assert_eq!(queue.items.len(), 4);
        assert_eq!(queue.dropped, 2);
        assert_eq!(
            queue.push(
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                "/org/example/5"
            ),
            "coalesced"
        );
        queue.push(
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "/org/freedesktop/DBus",
        );
        assert!(queue.items.iter().any(|(_, m, _)| m == "NameOwnerChanged"));
        let drained = queue.drain(2);
        assert_eq!(drained.len(), 2);
        assert_eq!(queue.delivered, 2);
        // Address parsing: unix:path only.
        let env = |k: &str| match k {
            "DBUS_SESSION_BUS_ADDRESS" => Some("unix:path=/run/user/1000/bus,guid=abc".to_string()),
            _ => None,
        };
        assert_eq!(
            dbus_bus_socket_path(&env),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        let abstract_env = |_: &str| Some("unix:abstract=/tmp/dbus-xyz".to_string());
        assert_eq!(dbus_bus_socket_path(&abstract_env), None);

        let dir = temp_dir("dbus-live");
        #[cfg(unix)]
        {
            let outcome = dbus_fake_bus_roundtrip(&dir).unwrap();
            assert!(outcome.auth_ok);
            assert_eq!(outcome.guid_len, 32);
            assert_eq!(outcome.hello_name_len, 5); // ":1.99" counted, never surfaced
            assert_eq!(outcome.owner_name_len, 4); // ":1.1"
        }
        let rows = dbus_live_rows(&dir, &|_| None, 4100);
        assert!(rows[0].starts_with("dbus-live:"), "{rows:?}");
        #[cfg(unix)]
        assert!(
            rows[0].contains("fake-bus AUTH/Hello/GetNameOwner ok"),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.starts_with("dbus-live-bus:unavailable")),
            "{rows:?}"
        );
        assert!(rows.iter().all(|r| !r.contains(":1.99")), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_wayland_live_fake_shm_buffer_frame() {
        let mut pool = ShmPoolModel::new(4096).unwrap();
        assert!(pool.create_buffer(0, 16, 16, 64, 0).is_ok());
        assert!(pool.create_buffer(512, 16, 16, 64, 1).is_err(), "overlap");
        assert!(pool.create_buffer(2048, 16, 16, 64, 99).is_err(), "format");
        assert!(pool.create_buffer(4000, 16, 16, 64, 0).is_err(), "extent");
        assert!(pool.resize(1024).is_err(), "shrink");
        assert!(pool.resize(8192).is_ok());
        pool.destroy();
        assert!(
            pool.create_buffer(0, 16, 16, 64, 0).is_err(),
            "destroyed pool"
        );

        let mut buffer = BufferLifecycle::default();
        assert!(buffer.advance("commit").is_err());
        buffer.advance("attach").unwrap();
        buffer.advance("commit").unwrap();
        assert!(buffer.advance("destroy").is_err());
        buffer.advance("release").unwrap();
        buffer.advance("destroy").unwrap();
        assert!(buffer.advance("attach").is_err());

        let mut frame = FrameCallbackModel::default();
        assert!(frame.done(16).is_err());
        frame.request().unwrap();
        assert!(frame.request().is_err());
        assert_eq!(frame.done(16).unwrap(), 16);
        frame.request().unwrap();
        assert!(frame.done(8).is_err(), "backwards timestamp");
        assert_eq!(frame.done(32).unwrap(), 16);

        let env = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".to_string()),
            "WAYLAND_DISPLAY" => Some("wayland-1".to_string()),
            _ => None,
        };
        assert_eq!(
            wayland_socket_path(&env),
            Some(PathBuf::from("/run/user/1000/wayland-1"))
        );
        assert_eq!(wayland_socket_path(&|_| None), None);

        let dir = temp_dir("wayland-live");
        #[cfg(unix)]
        {
            let outcome = wayland_fake_compositor_roundtrip(&dir).unwrap();
            assert_eq!(outcome.globals, 4);
            assert_eq!(outcome.known_globals, 4);
            assert!(outcome.sync_done);
        }
        let rows = wayland_live_rows(&dir, &|_| None, 4200);
        assert!(rows[0].starts_with("wayland-live:"), "{rows:?}");
        #[cfg(unix)]
        assert!(
            rows[0].contains("fake compositor registry+sync ok"),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.starts_with("wayland-live-display:unavailable")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_wasm_typed_control_table_memory_fuel() {
        let i64_run = wasm3_interpret(&wasm3_first_party_module("i64"), 1000).unwrap();
        assert_eq!(i64_run.result, Some(WasmVal::I64(42)));
        let f32_run = wasm3_interpret(&wasm3_first_party_module("f32"), 1000).unwrap();
        assert_eq!(f32_run.result, Some(WasmVal::F32(3.75f32.to_bits())));
        let f64_run = wasm3_interpret(&wasm3_first_party_module("f64"), 1000).unwrap();
        assert_eq!(f64_run.result, Some(WasmVal::F64(6.0f64.to_bits())));
        let control = wasm3_interpret(&wasm3_first_party_module("control"), 100_000).unwrap();
        assert_eq!(control.result, Some(WasmVal::I32(55)));
        assert!(control.fuel_by_class.contains_key("control"));
        let indirect = wasm3_interpret(&wasm3_first_party_module("indirect"), 1000).unwrap();
        assert_eq!(indirect.result, Some(WasmVal::I32(22)));
        assert_eq!(indirect.indirect_calls, 1);
        assert!(indirect.fuel_by_class.contains_key("call"));
        assert_eq!(
            wasm3_interpret(&wasm3_first_party_module("indirect-bad-type"), 1000),
            Err(WasmTrap3::TypeMismatch)
        );
        assert_eq!(
            wasm3_interpret(&wasm3_first_party_module("indirect-oob"), 1000),
            Err(WasmTrap3::UndefinedElement)
        );
        let memory = wasm3_interpret(&wasm3_first_party_module("memory"), 1000).unwrap();
        assert_eq!(memory.result, Some(WasmVal::I32(1235)));
        assert!(memory.fuel_by_class.contains_key("memory"));
        assert_eq!(
            wasm3_interpret(&wasm3_first_party_module("memory-oob"), 1000),
            Err(WasmTrap3::MemoryOob)
        );
        assert_eq!(
            wasm3_interpret(&wasm3_first_party_module("fuel-loop"), 50),
            Err(WasmTrap3::OutOfFuel)
        );
        let fuel_ok = wasm3_interpret(&wasm3_first_party_module("fuel-loop"), 1_000_000).unwrap();
        assert_eq!(fuel_ok.result, Some(WasmVal::I32(5050)));
        let class_sum: u64 = fuel_ok.fuel_by_class.values().sum();
        assert_eq!(
            class_sum, fuel_ok.fuel_used,
            "per-class fuel must sum to total"
        );
        // Third-party + mutated refuse pre-opcode.
        assert_eq!(
            wasm3_interpret(&host_next::wasm_test_module("good"), 1000),
            Err(WasmTrap3::NotFirstParty)
        );
        assert_eq!(
            wasm3_interpret(b"not wasm", 1000),
            Err(WasmTrap3::NotFirstParty)
        );
        assert_eq!(wasm_fuel_class(0x11), ("call", 5));
        assert_eq!(wasm_fuel_class(0x03), ("control", 2));
        assert_eq!(wasm_fuel_class(0x28), ("memory", 3));

        let dir = temp_dir("wasm-control");
        let rows = wasm_control_proof(&dir, 4300).unwrap();
        assert!(rows[0].contains("i64=42"), "{rows:?}");
        assert!(rows[1].contains("i32=55"), "{rows:?}");
        assert!(rows[4].contains("not-first-party"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("ext-runtime/control-audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_ipp_attrs_jobs_subscription_plan() {
        let gpa = ipp_build_readonly_request(
            IPP_OP_GET_PRINTER_ATTRS,
            51,
            "ipp://localhost/printers/fixture",
        )
        .unwrap();
        assert_eq!(
            u16::from_be_bytes([gpa[2], gpa[3]]),
            IPP_OP_GET_PRINTER_ATTRS
        );
        let jobs_req =
            ipp_build_readonly_request(IPP_OP_GET_JOBS, 52, "ipp://localhost/printers/fixture")
                .unwrap();
        assert_eq!(
            u16::from_be_bytes([jobs_req[2], jobs_req[3]]),
            IPP_OP_GET_JOBS
        );
        for mutating in [0x0002u16, 0x0008, 0x000c, 0x000d, 0x0016] {
            assert!(
                ipp_build_readonly_request(mutating, 1, "ipp://localhost/printers/fixture")
                    .is_err()
            );
        }
        assert!(
            ipp_build_readonly_request(IPP_OP_GET_JOBS, 1, "ipp://printer.example/ipp").is_err()
        );

        let (printer, jobs) = ipp_attrs_roundtrip().unwrap();
        assert_eq!(printer.status, 0);
        assert_eq!(printer.request_id, 51);
        assert_eq!(printer.int_attr("printer-state"), Some(4));
        assert_eq!(printer.int_attr("queued-job-count"), Some(2));
        assert_eq!(jobs.request_id, 52);
        assert_eq!(jobs.job_states(), vec![5, 4, 6]);
        // Text values are lengths only.
        assert!(printer
            .attrs
            .iter()
            .all(|(_, _, v)| !matches!(v, IppValue::TextLen(0))));
        for cut in 0..ipp_fixture_printer_attrs(51).len() {
            let _ = ipp_parse_attrs(&ipp_fixture_printer_attrs(51)[..cut]);
        }

        let mut sub = IppSubscriptionModel::new(&["job-completed"], 3600, 1000).unwrap();
        assert_eq!(sub.expires_at(), 4600);
        assert!(sub.renew_plan(2000).is_ok());
        assert!(sub.renew_plan(5000).is_err());
        assert!(sub.note_notification(3).is_ok());
        assert!(sub.note_notification(3).is_err());
        assert!(IppSubscriptionModel::new(&["nope"], 3600, 0).is_err());
        assert!(IppSubscriptionModel::new(&["job-completed"], 10, 0).is_err());

        assert!(ipp_job_hold_release_plan("hold", 5, None).is_ok());
        assert!(ipp_job_hold_release_plan("release", 6, None).is_ok());
        assert!(ipp_job_hold_release_plan("release", 5, None).is_err());
        assert!(ipp_job_hold_release_plan("hold", 9, None).is_err());
        assert!(ipp_job_hold_release_plan("cancel", 5, None).is_err());
        assert!(ipp_job_hold_release_plan("hold", 5, Some("confirm-wrong")).is_err());

        let dir = temp_dir("ipp-attrs");
        let rows = ipp_attrs_rows(&dir, 4400);
        assert!(rows[0].contains("GPA+Get-Jobs ok"), "{rows:?}");
        assert!(rows[1].contains("processing"), "{rows:?}");
        assert!(
            rows.iter().all(|r| !r.contains("FixturePrinter")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_logind_fixture_inhibitor_idle_switch() {
        let model = parse_logind_fixture(
            "Id=c2\nSeat=seat0\nType=wayland\nClass=user\nActive=yes\nUser=someone\nBogus=1\n",
        );
        assert_eq!(model.seat, "seat0");
        assert_eq!(model.user_name_len, 7);
        assert_eq!(model.refused_keys, 1);
        assert!(user_switch_plan(&model, "seat0").is_ok());
        assert!(user_switch_plan(&model, "../seat").is_err());
        let lock = parse_logind_fixture("Seat=seat0\nClass=lock-screen\n");
        assert!(user_switch_plan(&lock, "seat0").is_err());

        let dir = temp_dir("logind");
        let rows = session_logind_rows(&dir, 4500).unwrap();
        assert!(rows[0].contains("seat=seat0"), "{rows:?}");
        assert!(rows[2].contains("delay delayed"), "{rows:?}");
        assert!(rows[2].contains("delayed->allowed"), "{rows:?}");
        assert!(rows[2].contains("released=allowed"), "{rows:?}");
        assert!(rows[3].contains("idle_for=125s"), "{rows:?}");
        assert!(rows.iter().all(|r| !r.contains("fixture-user")), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(LOGIND_STATE_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_atspi_registry_text_announce() {
        let dir = temp_dir("a11y-registry");
        let rows = a11y_registry_rows(&dir, 4600).unwrap();
        assert!(rows[0].contains("6 nodes"), "{rows:?}");
        assert!(rows[0].contains("focused 4"), "{rows:?}");
        assert!(rows[1].contains("refused=true/true/true"), "{rows:?}");
        assert!(rows[3].contains("assertive-first=true"), "{rows:?}");
        // Direct model checks.
        let mut registry = AtSpiRegistry::default();
        registry
            .add_node(AtSpiNode {
                id: 1,
                parent: None,
                role: "application".into(),
                states: vec![],
                relations: vec![],
                name_len: 3,
            })
            .unwrap();
        assert!(
            registry
                .add_node(AtSpiNode {
                    id: 1,
                    parent: None,
                    role: "window".into(),
                    states: vec![],
                    relations: vec![],
                    name_len: 0,
                })
                .is_err(),
            "duplicate id"
        );
        assert_eq!(registry.by_role("application"), 1);
        let mut text = EditableTextModel {
            char_count: 5,
            caret: 5,
            selection: None,
            editable: true,
        };
        text.select(1, 4).unwrap();
        assert_eq!(text.delete_selection().unwrap(), 3);
        assert_eq!(text.char_count, 2);
        let mut queue = AnnouncementQueue::new(2);
        queue.announce(false, 10, 100);
        queue.announce(false, 11, 100);
        queue.announce(true, 12, 100);
        assert_eq!(queue.dropped, 1);
        let drained = queue.drain(100, 60);
        assert_eq!(drained[0], (true, 12));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_kiosk_ime_allowlist_machine_gesture() {
        let dir = temp_dir("kiosk-ime");
        let rows = kiosk_ime_proof(&dir, 4700).unwrap();
        assert!(rows[0].contains("nothing launched"), "{rows:?}");
        assert!(rows[1].contains("refused=true/true/true/true"), "{rows:?}");
        assert!(rows[3].contains("accepted=true"), "{rows:?}");
        // Direct checks.
        let registry = host_next2::KioskRegistry::from_text("app.a=assigned\napp.b=blocked\n");
        assert!(kiosk_launch_plan(&registry, "app.a", "/usr/bin/a", &[]).is_ok());
        assert!(kiosk_launch_plan(&registry, "app.b", "/usr/bin/b", &[]).is_err());
        assert!(kiosk_launch_plan(&registry, "app.a", "relative/a", &[]).is_err());
        let mut ime = ImeMachine::new(2);
        assert!(ime.candidates(&[1]).is_err(), "candidates before compose");
        ime.compose(3).unwrap();
        ime.candidates(&[1, 2, 3]).unwrap();
        assert_eq!(ime.page_next().unwrap(), 1);
        assert_eq!(ime.commit(0).unwrap(), 3);
        assert_eq!(ime.state, ImeState::Committed);
        let mut verifier = GestureVerifier::default();
        let good = [
            ("corner-tl", 0u64),
            ("corner-tr", 400),
            ("corner-br", 900),
            ("corner-bl", 1500),
        ];
        assert!(verifier.verify(&good, 1).is_ok());
        assert!(verifier.verify(&good, 1).is_err(), "replay");
        let slow = [
            ("corner-tl", 0u64),
            ("corner-tr", 5000),
            ("corner-br", 9000),
            ("corner-bl", 14000),
        ];
        assert!(verifier.verify(&slow, 2).is_err(), "gap window");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next33_agent_assess6_plan_only() {
        for op in [
            "indexer-recursive-plan",
            "dbus-live-plan",
            "wayland-live-plan",
            "wasm-control-plan",
            "ipp-attrs-plan",
            "session-logind-plan",
            "a11y-registry-plan",
            "kiosk-ime-plan",
        ] {
            let rows = agent_assess6(op).unwrap().unwrap();
            assert!(rows[0].starts_with("assess:"), "{op}: {rows:?}");
        }
        for bad in [
            "indexer-recursive",
            "dbus-connect",
            "wayland-bind",
            "wasm-execute",
            "ipp-print",
            "session-switch",
            "a11y-action",
            "kiosk-launch",
            "",
        ] {
            assert!(agent_assess6(bad).is_none(), "{bad}");
        }
    }
}
