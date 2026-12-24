//! Host-leg next2-depth executors (shell-next32): fourth
//! depth layer over the shell-next28/29/30/31 host legs.
//! Eight legs, executed for real where provable offline /
//! on this host, fixture/modelled where labelled, honestly
//! unavailable where the host service is absent:
//!
//! 1. inotify watch: own-code syscall subset (inotify_init1/
//!    add_watch via the C library the std runtime already
//!    links; no new dependency, pure-Rust audited-dep policy
//!    kept) over a scoped demo corpus: real create/modify/
//!    rename/delete events parsed and batched, queue-overflow
//!    handling modelled from a synthetic event, polling-diff
//!    fallback executed. Event names are counted, never kept.
//! 2. D-Bus signals: match-rule validation (fixed allowlist,
//!    eavesdrop/arg-filter rules refused), subscription model,
//!    PropertiesChanged (sa{sv}as) and NameOwnerChanged (sss)
//!    fixture parse + owner-change model. No mutating call;
//!    a live bus socket is stat-only, never contacted.
//! 3. Wayland xdg depth: wl_output/wl_seat/xdg_wm_base event
//!    sequence model, xdg_surface configure/ack state machine
//!    (stale/duplicate ack refused), fractional-scale model,
//!    clipboard-offer model (mime types only; contents are
//!    never stored). Fixture-executed; sockets stat-only.
//! 4. Extension runtime depth 3: fuel-metered WASM
//!    interpreter subset (i32 arithmetic, locals, gated
//!    capability calls, memory.grow cap) for first-party
//!    generated test modules only, matched by checksum
//!    allowlist; third-party code never executes, traps and
//!    audit log executed in scoped state. The checksum is
//!    FNV-1a (host_exec::hash_hex): no cryptographic claim.
//! 5. IPP/CUPS depth: job/printer state-transition model,
//!    attribute-group parser depth, and real HTTP IPP request
//!    framing executed against a scoped fake server on
//!    127.0.0.1 with an ephemeral port (tests/proof only).
//!    Nothing prints/cancels on a real CUPS; no other network.
//! 6. logind/session depth: inhibitor fd model (close
//!    releases, dup refcounts, delay timeout), idle-action
//!    model, seat-attach fixture model, session lock state
//!    machine. No power/session/lock execution exists.
//! 7. AT-SPI depth: focus/state-change event model with
//!    coalescing, text-interface model (lengths/ranges only,
//!    contents never stored), action-interface plan (plan
//!    only; do-action refuses). Fixture-executed.
//! 8. Kiosk/IME depth: launch-gate execution over a scoped
//!    app registry (allow/deny with reasons), IME candidate
//!    commit model (composition lengths only, no typed
//!    content retained), exit-gesture timing model.
//!
//! Safety: scoped dirs only (absolute, no parent components,
//! symlinks refused), fixed allowlists, caps/timeouts,
//! counts-only journal/agent forms, network limited to the
//! 127.0.0.1 ephemeral fake IPP server. Agent seam is
//! plan/assess only; no credential/unlock/power/print/
//! extension-execute verb or CLI op exists.

use std::collections::BTreeMap;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

use crate::host_deep::dbus_wire;
use crate::host_exec::{hash_hex, journal, scoped_dir};
use crate::host_next;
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

// ------------------------------------------------------------ leg 1: inotify watch

pub const INOTIFY_STATE_FILE: &str = "inotify-watch/state.txt";
const IN_ACCESS: u32 = 0x0000_0001;
const IN_MODIFY: u32 = 0x0000_0002;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const IN_IGNORED: u32 = 0x0000_8000;
const IN_ISDIR: u32 = 0x4000_0000;
const INOTIFY_WATCH_MASK: u32 =
    IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE;
const INOTIFY_MAX_EVENTS: usize = 4096;

/// One parsed inotify event. The file name is counted
/// (length only), never stored or surfaced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name_len: usize,
}

impl InotifyEvent {
    pub fn kind(&self) -> &'static str {
        if self.mask & IN_Q_OVERFLOW != 0 {
            "overflow"
        } else if self.mask & IN_CREATE != 0 {
            "create"
        } else if self.mask & IN_DELETE != 0 {
            "delete"
        } else if self.mask & IN_MOVED_FROM != 0 {
            "moved-from"
        } else if self.mask & IN_MOVED_TO != 0 {
            "moved-to"
        } else if self.mask & (IN_MODIFY | IN_CLOSE_WRITE) != 0 {
            "modify"
        } else if self.mask & IN_IGNORED != 0 {
            "ignored"
        } else if self.mask & IN_ACCESS != 0 {
            "access"
        } else {
            "other"
        }
    }
    pub fn is_dir(&self) -> bool {
        self.mask & IN_ISDIR != 0
    }
}

/// Parse a raw inotify read buffer (16-byte headers + padded
/// names). Total and capped: a truncated tail stops the
/// parse, malformed lengths never panic or over-read.
pub fn inotify_parse_events(buf: &[u8]) -> Vec<InotifyEvent> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 16 <= buf.len() && out.len() < INOTIFY_MAX_EVENTS {
        let wd = i32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
        let mask = u32::from_le_bytes(buf[at + 4..at + 8].try_into().unwrap());
        let cookie = u32::from_le_bytes(buf[at + 8..at + 12].try_into().unwrap());
        let len = u32::from_le_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
        if len > 4096 || at + 16 + len > buf.len() {
            break;
        }
        let name_len = buf[at + 16..at + 16 + len]
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(len);
        out.push(InotifyEvent {
            wd,
            mask,
            cookie,
            name_len,
        });
        at += 16 + len;
    }
    out
}

/// Coalesce an event batch into per-kind counts plus the
/// overflow flag that forces a full polling rescan.
pub fn inotify_batch(events: &[InotifyEvent]) -> (BTreeMap<&'static str, usize>, bool) {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut overflow = false;
    for event in events {
        *counts.entry(event.kind()).or_insert(0) += 1;
        if event.mask & IN_Q_OVERFLOW != 0 {
            overflow = true;
        }
    }
    (counts, overflow)
}

#[cfg(target_os = "linux")]
mod inotify_sys {
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;

    extern "C" {
        fn inotify_init1(flags: i32) -> i32;
        fn inotify_add_watch(fd: i32, path: *const std::os::raw::c_char, mask: u32) -> i32;
    }

    const IN_NONBLOCK: i32 = 0o4000;
    const IN_CLOEXEC: i32 = 0o2000000;

    /// Open a nonblocking inotify instance and watch one
    /// scoped directory. Returns the owning File (close on
    /// drop releases the watch) and the watch descriptor.
    pub fn watch_dir(dir: &std::path::Path, mask: u32) -> Result<(std::fs::File, i32), String> {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return Err(format!(
                "inotify_init1 unavailable: {}",
                std::io::Error::last_os_error()
            ));
        }
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let cpath = CString::new(dir.as_os_str().as_encoded_bytes())
            .map_err(|_| "inotify refused: path contains NUL".to_string())?;
        let wd = unsafe { inotify_add_watch(fd, cpath.as_ptr(), mask) };
        if wd < 0 {
            return Err(format!(
                "inotify_add_watch unavailable: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok((file, wd))
    }
}

/// Drain available inotify events for up to `wait_ms`,
/// stopping early once `want` events have arrived.
#[cfg(target_os = "linux")]
fn inotify_drain(file: &mut std::fs::File, want: usize, wait_ms: u64) -> Vec<InotifyEvent> {
    use std::io::Read;
    let mut events = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    let mut buf = [0u8; 8192];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                events.extend(inotify_parse_events(&buf[..n]));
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

/// Execute the inotify leg in the scoped demo corpus: seed,
/// watch, mutate (create/modify/rename/delete), parse and
/// batch real kernel events; model queue overflow; execute
/// the polling-diff fallback. Honest unavailable + fallback
/// where inotify itself is absent (non-Linux / restricted).
pub fn inotify_watch_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let corpus = state_dir.join("inotify-watch").join("corpus");
    ensure_dir(&corpus)?;
    // Scoped seed corpus (own files only, overwritten).
    write_scoped(&corpus.join("alpha.txt"), "alpha\n")?;
    write_scoped(&corpus.join("beta.txt"), "beta\n")?;
    let before = host_next::watch_snapshot(&corpus)?;

    #[cfg(target_os = "linux")]
    let live = {
        match inotify_sys::watch_dir(&corpus, INOTIFY_WATCH_MASK) {
            Ok((mut file, wd)) => {
                // Real mutations inside the scoped corpus.
                write_scoped(&corpus.join("gamma.txt"), "gamma\n")?;
                write_scoped(&corpus.join("alpha.txt"), "alpha changed\n")?;
                std::fs::rename(corpus.join("beta.txt"), corpus.join("beta-renamed.txt"))
                    .map_err(|e| format!("scoped rename failed: {e}"))?;
                let _ = std::fs::remove_file(corpus.join("gamma.txt"));
                let events = inotify_drain(&mut file, 4, 2000);
                let (counts, overflow) = inotify_batch(&events);
                let kinds: Vec<String> = counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
                Some((wd, events.len(), kinds.join(" "), overflow))
            }
            Err(e) => {
                let _ = e;
                None
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let live: Option<(i32, usize, String, bool)> = None;

    // Polling fallback always executes (it is the overflow
    // and unavailable recovery path).
    let after = host_next::watch_snapshot(&corpus)?;
    let diff = host_next::watch_diff(&before, &after);

    // Queue-overflow handling model: a synthetic overflow
    // event must flag a full rescan, never silent loss.
    let mut synthetic = Vec::new();
    synthetic.extend_from_slice(&(-1i32).to_le_bytes());
    synthetic.extend_from_slice(&IN_Q_OVERFLOW.to_le_bytes());
    synthetic.extend_from_slice(&0u32.to_le_bytes());
    synthetic.extend_from_slice(&0u32.to_le_bytes());
    let overflow_events = inotify_parse_events(&synthetic);
    let (_, overflow_flag) = inotify_batch(&overflow_events);

    let mut rows = Vec::new();
    match &live {
        Some((wd, total, _kinds, _overflow)) => rows.push(format!(
            "inotify-watch:real inotify executed (wd={wd}, {total} kernel events)"
        )),
        None => rows.push(
            "inotify-watch:unavailable on this host; polling fallback executed, labelled"
                .to_string(),
        ),
    }
    rows.push(format!(
        "inotify-batch:coalesced by kind; overflow rescan-required={overflow_flag}"
    ));
    rows.push(format!(
        "inotify-fallback:polling diff ({} added, {} changed, {} removed, {} renamed, {} same)",
        diff.added, diff.changed, diff.removed, diff.renamed, diff.same
    ));
    rows.push("inotify-scope:one scoped dir, 2s drain cap, names counted never stored".to_string());
    rows.push("inotify-live:real-home-scale watch is owed real-host proof".to_string());
    write_scoped(
        &state_dir.join(INOTIFY_STATE_FILE),
        &format!(
            "inotify-watch v1\nlive={}\nevents={}\nfallback_added={} changed={} removed={} renamed={}\n",
            live.is_some(),
            live.as_ref().map(|l| l.1).unwrap_or(0),
            diff.added,
            diff.changed,
            diff.removed,
            diff.renamed
        ),
    )?;
    journal(
        state_dir,
        "indexer-inotify",
        "proof",
        &format!(
            "inotify live={} events={} fallback diff executed",
            live.is_some(),
            live.as_ref().map(|l| l.1).unwrap_or(0)
        ),
        now,
    );
    Ok(rows)
}

pub fn inotify_watch_counts(state_dir: &Path) -> Vec<String> {
    match std::fs::read_to_string(state_dir.join(INOTIFY_STATE_FILE)) {
        Ok(text) if text.starts_with("inotify-watch v1") => vec![format!(
            "inotify-counts:{} (counts only)",
            text.lines().skip(1).collect::<Vec<_>>().join(" ")
        )],
        _ => vec!["inotify-counts:no inotify proof run recorded yet".to_string()],
    }
}

// ------------------------------------------------------------ leg 2: D-Bus signals

/// Allowlisted signal subscriptions (interface, member).
/// Everything else refuses; there is no arbitrary match.
pub const DBUS_SIGNAL_ALLOWLIST: &[(&str, &str)] = &[
    ("org.freedesktop.DBus.Properties", "PropertiesChanged"),
    ("org.freedesktop.DBus", "NameOwnerChanged"),
    ("org.freedesktop.login1.Manager", "PrepareForSleep"),
    ("org.freedesktop.login1.Manager", "PrepareForShutdown"),
    ("org.freedesktop.login1.Manager", "SessionNew"),
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MatchRule {
    pub interface: String,
    pub member: String,
    pub path: Option<String>,
    pub sender: Option<String>,
}

/// Validate one AddMatch rule string against the allowlist.
/// Only type='signal' with an allowlisted interface/member
/// and optional path/sender from fixed sets passes;
/// eavesdrop, arg filters and namespace rules refuse.
pub fn dbus_validate_match_rule(rule: &str) -> Result<MatchRule, String> {
    if rule.len() > 512 {
        return Err("match rule refused: over length cap".into());
    }
    let mut parsed = MatchRule::default();
    let mut seen_type = false;
    for part in rule.split(',') {
        let (key, raw) = part
            .split_once('=')
            .ok_or_else(|| format!("match rule refused: malformed component {part:?}"))?;
        let value = raw
            .strip_prefix('\'')
            .and_then(|v| v.strip_suffix('\''))
            .ok_or_else(|| "match rule refused: values must be single-quoted".to_string())?;
        match key {
            "type" => {
                if value != "signal" {
                    return Err("match rule refused: only type='signal' is allowed".into());
                }
                seen_type = true;
            }
            "interface" => parsed.interface = value.to_string(),
            "member" => parsed.member = value.to_string(),
            "path" => {
                if !matches!(
                    value,
                    "/org/freedesktop/DBus"
                        | "/org/freedesktop/login1"
                        | "/org/freedesktop/a11y/bus"
                ) {
                    return Err("match rule refused: path is not allowlisted".into());
                }
                parsed.path = Some(value.to_string());
            }
            "sender" => {
                if !matches!(value, "org.freedesktop.DBus" | "org.freedesktop.login1") {
                    return Err("match rule refused: sender is not allowlisted".into());
                }
                parsed.sender = Some(value.to_string());
            }
            other => {
                return Err(format!(
                    "match rule refused: key {other:?} is not allowed (no eavesdrop/arg/namespace rules)"
                ));
            }
        }
    }
    if !seen_type {
        return Err("match rule refused: type='signal' is required".into());
    }
    if !DBUS_SIGNAL_ALLOWLIST
        .iter()
        .any(|(i, m)| *i == parsed.interface && *m == parsed.member)
    {
        return Err(format!(
            "match rule refused: {}.{} is not allowlisted",
            parsed.interface, parsed.member
        ));
    }
    Ok(parsed)
}

/// Subscription set model: bounded, duplicates refused,
/// removal of an unknown rule refused.
#[derive(Clone, Debug, Default)]
pub struct SubscriptionModel {
    pub rules: Vec<MatchRule>,
}

impl SubscriptionModel {
    pub fn subscribe(&mut self, rule: &str) -> Result<(), String> {
        let parsed = dbus_validate_match_rule(rule)?;
        if self.rules.contains(&parsed) {
            return Err("subscription refused: duplicate rule".into());
        }
        if self.rules.len() >= 16 {
            return Err("subscription refused: subscription cap reached".into());
        }
        self.rules.push(parsed);
        Ok(())
    }
    pub fn unsubscribe(&mut self, rule: &str) -> Result<(), String> {
        let parsed = dbus_validate_match_rule(rule)?;
        let at = self
            .rules
            .iter()
            .position(|r| *r == parsed)
            .ok_or("unsubscribe refused: no such subscription")?;
        self.rules.remove(at);
        Ok(())
    }
    /// Would this signal be delivered to the model?
    pub fn delivers(&self, interface: &str, member: &str, path: &str) -> bool {
        self.rules.iter().any(|r| {
            r.interface == interface
                && r.member == member
                && r.path.as_deref().is_none_or(|p| p == path)
        })
    }
}

fn dbus_pad(buf: &mut Vec<u8>, align: usize) {
    while buf.len() % align != 0 {
        buf.push(0);
    }
}
fn dbus_put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn dbus_put_string(buf: &mut Vec<u8>, s: &str) {
    dbus_pad(buf, 4);
    dbus_put_u32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}
fn dbus_get_string(body: &[u8], body_offset: usize, at: usize) -> Option<(String, usize)> {
    let at = (body_offset + at).div_ceil(4) * 4 - body_offset;
    let len = u32::from_le_bytes(body.get(at..at + 4)?.try_into().ok()?) as usize;
    if len > 4096 {
        return None;
    }
    let start = at + 4;
    let text = std::str::from_utf8(body.get(start..start + len)?)
        .ok()?
        .to_string();
    Some((text, start + len + 1))
}

/// Encode one signal message (own-code wire subset) for
/// fixtures. Header fields path/interface/member/signature.
pub fn dbus_encode_signal(
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    signature: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut probe = vec![0u8; 16];
    let start = probe.len();
    for (code, sig, value) in [(1u8, "o", path), (2, "s", interface), (3, "s", member)] {
        dbus_pad(&mut probe, 8);
        probe.push(code);
        probe.push(sig.len() as u8);
        probe.extend_from_slice(sig.as_bytes());
        probe.push(0);
        dbus_put_string(&mut probe, value);
    }
    dbus_pad(&mut probe, 8);
    probe.push(8);
    probe.push(1);
    probe.push(b'g');
    probe.push(0);
    probe.push(signature.len() as u8);
    probe.extend_from_slice(signature.as_bytes());
    probe.push(0);
    let fields = probe[start..].to_vec();
    let mut msg = Vec::new();
    msg.push(b'l');
    msg.push(4); // D-Bus signal message type
    msg.push(0);
    msg.push(1);
    dbus_put_u32(&mut msg, body.len() as u32);
    dbus_put_u32(&mut msg, serial);
    dbus_put_u32(&mut msg, fields.len() as u32);
    msg.extend_from_slice(&fields);
    dbus_pad(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

/// PropertiesChanged fixture body: sa{sv}as for
/// org.freedesktop.login1.Manager (IdleHint + inhibitor
/// count changed, IdleSinceHint invalidated).
pub fn dbus_fixture_properties_changed(serial: u32) -> Vec<u8> {
    let mut body = Vec::new();
    dbus_put_string(&mut body, "org.freedesktop.login1.Manager");
    // a{sv}: array length, pad to 8, dict entries.
    let mut entries = Vec::new();
    let entries_base = 8usize;
    for (name, sig, value) in [("IdleHint", "b", 1u32), ("NCurrentInhibitors", "u", 3u32)] {
        while (entries_base + entries.len()) % 8 != 0 {
            entries.push(0);
        }
        dbus_put_string(&mut entries, name);
        entries.push(sig.len() as u8);
        entries.extend_from_slice(sig.as_bytes());
        entries.push(0);
        while (entries_base + entries.len()) % 4 != 0 {
            entries.push(0);
        }
        dbus_put_u32(&mut entries, value);
    }
    dbus_pad(&mut body, 4);
    dbus_put_u32(&mut body, entries.len() as u32);
    dbus_pad(&mut body, 8);
    body.extend_from_slice(&entries);
    // as: invalidated property names.
    dbus_pad(&mut body, 4);
    let mut names = Vec::new();
    dbus_put_string(&mut names, "IdleSinceHint");
    dbus_put_u32(&mut body, names.len() as u32);
    body.extend_from_slice(&names);
    dbus_encode_signal(
        serial,
        "/org/freedesktop/login1",
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        "sa{sv}as",
        &body,
    )
}

/// Parse a PropertiesChanged body into (interface, changed
/// property names+variants, invalidated count). String
/// values stay length-only via the host_next variant parser.
pub fn dbus_parse_properties_changed(
    body: &[u8],
    body_offset: usize,
) -> Option<(String, Vec<(String, host_next::DbusVariant)>, usize)> {
    let (interface, next) = dbus_get_string(body, body_offset, 0)?;
    let array_at = (body_offset + next).div_ceil(4) * 4 - body_offset;
    let array_len = u32::from_le_bytes(body.get(array_at..array_at + 4)?.try_into().ok()?) as usize;
    if array_len > 512 * 1024 {
        return None;
    }
    let changed = host_next::dbus_parse_getall(&body[array_at..], body_offset + array_at)?;
    let entries_at = (body_offset + array_at + 4).div_ceil(8) * 8 - body_offset;
    let invalidated_at = (body_offset + entries_at + array_len).div_ceil(4) * 4 - body_offset;
    let names_len = u32::from_le_bytes(
        body.get(invalidated_at..invalidated_at + 4)?
            .try_into()
            .ok()?,
    ) as usize;
    if names_len > 64 * 1024 {
        return None;
    }
    let mut at = invalidated_at + 4;
    let end = (at + names_len).min(body.len());
    let mut invalidated = 0usize;
    while at < end {
        let (_, next) = dbus_get_string(body, body_offset, at)?;
        invalidated += 1;
        if invalidated > 256 {
            return None;
        }
        at = next;
    }
    Some((interface, changed, invalidated))
}

/// NameOwnerChanged fixture (sss): name, old owner, new
/// owner. Unique names (:1.x) are counted, never surfaced.
pub fn dbus_fixture_name_owner_changed(
    serial: u32,
    name: &str,
    old_owner: &str,
    new_owner: &str,
) -> Vec<u8> {
    let mut body = Vec::new();
    dbus_put_string(&mut body, name);
    dbus_put_string(&mut body, old_owner);
    dbus_put_string(&mut body, new_owner);
    dbus_encode_signal(
        serial,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameOwnerChanged",
        "sss",
        &body,
    )
}

pub fn dbus_parse_name_owner_changed(
    body: &[u8],
    body_offset: usize,
) -> Option<(String, bool, bool)> {
    let (name, next) = dbus_get_string(body, body_offset, 0)?;
    let (old_owner, next) = dbus_get_string(body, body_offset, next)?;
    let (new_owner, _) = dbus_get_string(body, body_offset, next)?;
    Some((name, !old_owner.is_empty(), !new_owner.is_empty()))
}

/// Owner-change classification for the model.
pub fn owner_change_kind(had_old: bool, has_new: bool) -> &'static str {
    match (had_old, has_new) {
        (false, true) => "appeared",
        (true, false) => "vanished",
        (true, true) => "changed-owner",
        (false, false) => "no-op",
    }
}

fn dbus_socket_present(env: &dyn Fn(&str) -> Option<String>) -> bool {
    if let Some(addr) = env("DBUS_SESSION_BUS_ADDRESS") {
        for part in addr.split(';') {
            if let Some(rest) = part.strip_prefix("unix:path=") {
                let path = rest.split(',').next().unwrap_or(rest);
                if path.starts_with('/') && Path::new(path).exists() {
                    return true;
                }
            }
        }
    }
    false
}

pub fn dbus_signals_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    let mut model = SubscriptionModel::default();
    let mut subscribed = 0usize;
    for (interface, member) in DBUS_SIGNAL_ALLOWLIST {
        if model
            .subscribe(&format!(
                "type='signal',interface='{interface}',member='{member}'"
            ))
            .is_ok()
        {
            subscribed += 1;
        }
    }
    let mut refused = 0usize;
    for bad in [
        "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',eavesdrop='true'",
        "type='method_call',interface='org.freedesktop.login1.Manager',member='Reboot'",
        "type='signal',interface='org.example.Other',member='Changed'",
        "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.example'",
        "interface='org.freedesktop.DBus',member='NameOwnerChanged'",
    ] {
        if dbus_validate_match_rule(bad).is_err() {
            refused += 1;
        }
    }
    let duplicate_refused = model
        .subscribe("type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged'")
        .is_err();
    let delivered = model.delivers(
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        "/org/freedesktop/login1",
    );

    let fixture = dbus_fixture_properties_changed(40);
    let parsed = dbus_wire::parse_message(&fixture)
        .and_then(|msg| dbus_parse_properties_changed(&msg.body, msg.body_offset));
    let (changed, invalidated) = parsed
        .as_ref()
        .map(|(_, c, i)| (c.len(), *i))
        .unwrap_or((0, 0));

    let mut kinds = Vec::new();
    for (name, old, new) in [
        ("org.freedesktop.login1", "", ":1.42"),
        ("org.freedesktop.login1", ":1.42", ":1.77"),
        ("org.a11y.Bus", ":1.9", ""),
    ] {
        let msg = dbus_fixture_name_owner_changed(41, name, old, new);
        if let Some(parsed) = dbus_wire::parse_message(&msg) {
            if let Some((_, had_old, has_new)) =
                dbus_parse_name_owner_changed(&parsed.body, parsed.body_offset)
            {
                kinds.push(owner_change_kind(had_old, has_new));
            }
        }
    }

    // Truncation hardening: every prefix parses or refuses,
    // never panics.
    let mut prefixes = 0usize;
    for cut in 0..fixture.len() {
        if let Some(msg) = dbus_wire::parse_message(&fixture[..cut]) {
            let _ = dbus_parse_properties_changed(&msg.body, msg.body_offset);
        }
        prefixes += 1;
    }

    let live = dbus_socket_present(env);
    let rows = vec![
        format!(
            "dbus-signals:{subscribed} allowlisted, {refused} of 5 hostile refused, dup={duplicate_refused}"
        ),
        format!(
            "dbus-signals-fixture:PropertiesChanged ({changed} changed, {invalidated} invalidated, match={delivered})"
        ),
        format!(
            "dbus-signals-owner:NameOwnerChanged ({})",
            kinds.join(", ")
        ),
        format!(
            "dbus-signals-hardening:{prefixes} truncation prefixes, no panic"
        ),
        if live {
            "dbus-live:bus socket present (stat only); live subscription owed proof".to_string()
        } else {
            "dbus-live:unavailable (no session bus); fixture-executed, labelled".to_string()
        },
    ];
    journal(
        state_dir,
        "dbus-signals",
        "proof",
        &format!("{subscribed} subscriptions modelled, {refused} rules refused, live={live}"),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: Wayland xdg depth

/// xdg_surface configure/ack state machine. A configure
/// carries a strictly increasing serial; ack must name the
/// newest pending serial exactly once. Stale, duplicate or
/// unknown acks refuse and leave the state untouched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XdgSurfaceModel {
    pub pending_serial: Option<u32>,
    pub acked_serial: u32,
    pub width: i32,
    pub height: i32,
    pub configures: usize,
    pub acks: usize,
}

impl XdgSurfaceModel {
    pub fn configure(&mut self, serial: u32, width: i32, height: i32) -> Result<(), String> {
        if serial == 0 || serial <= self.acked_serial {
            return Err(format!(
                "xdg configure refused: serial {serial} is not newer than acked {}",
                self.acked_serial
            ));
        }
        if !(0..=16384).contains(&width) || !(0..=16384).contains(&height) {
            return Err("xdg configure refused: size outside caps".into());
        }
        self.pending_serial = Some(serial);
        self.width = width;
        self.height = height;
        self.configures += 1;
        Ok(())
    }
    pub fn ack(&mut self, serial: u32) -> Result<(), String> {
        match self.pending_serial {
            Some(pending) if pending == serial => {
                self.pending_serial = None;
                self.acked_serial = serial;
                self.acks += 1;
                Ok(())
            }
            Some(pending) => Err(format!(
                "xdg ack refused: serial {serial} is stale (pending {pending})"
            )),
            None => Err(format!(
                "xdg ack refused: serial {serial} has no pending configure (duplicate or unknown)"
            )),
        }
    }
    pub fn mapped(&self) -> bool {
        self.acked_serial > 0 && self.pending_serial.is_none()
    }
}

/// Fractional scale model (wp_fractional_scale_v1): the
/// compositor sends numerator/120; logical size is the
/// physical size divided by the scale, rounded up.
pub fn fractional_scale_logical(
    numerator: u32,
    width_px: i32,
    height_px: i32,
) -> Result<(i32, i32), String> {
    if !(30..=480).contains(&numerator) {
        return Err(format!(
            "fractional scale refused: numerator {numerator} outside 30..=480 (0.25x..=4x)"
        ));
    }
    if width_px < 0 || height_px < 0 {
        return Err("fractional scale refused: negative size".into());
    }
    let logical =
        |px: i32| ((i64::from(px) * 120) + i64::from(numerator) - 1) / i64::from(numerator);
    Ok((logical(width_px) as i32, logical(height_px) as i32))
}

/// Clipboard offer model (wl_data_offer): mime types only.
/// Accepting a mime plans a transfer with a byte cap;
/// contents are never read, stored or surfaced.
#[derive(Clone, Debug, Default)]
pub struct ClipboardOfferModel {
    pub mimes: Vec<String>,
    pub accepted: Option<String>,
}

pub const CLIPBOARD_MIME_ALLOWLIST: &[&str] = &[
    "text/plain;charset=utf-8",
    "text/plain",
    "text/uri-list",
    "image/png",
];
pub const CLIPBOARD_MAX_BYTES: usize = 16 * 1024 * 1024;

impl ClipboardOfferModel {
    pub fn offer(&mut self, mime: &str) -> Result<(), String> {
        if mime.len() > 128 || !mime.contains('/') {
            return Err("clipboard offer refused: malformed mime type".into());
        }
        if self.mimes.len() >= 32 {
            return Err("clipboard offer refused: mime count over cap".into());
        }
        if !self.mimes.iter().any(|m| m == mime) {
            self.mimes.push(mime.to_string());
        }
        Ok(())
    }
    pub fn accept(&mut self, mime: &str, announced_bytes: usize) -> Result<usize, String> {
        if !CLIPBOARD_MIME_ALLOWLIST.contains(&mime) {
            return Err(format!(
                "clipboard accept refused: {mime} is not allowlisted"
            ));
        }
        if !self.mimes.iter().any(|m| m == mime) {
            return Err(format!("clipboard accept refused: {mime} was not offered"));
        }
        if announced_bytes > CLIPBOARD_MAX_BYTES {
            return Err("clipboard accept refused: announced size over cap".into());
        }
        self.accepted = Some(mime.to_string());
        Ok(announced_bytes)
    }
}

fn wl_words(words: &[i32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}
fn wl_string_payload(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((s.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

pub fn wayland_xdg_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    // Event sequence model: wl_output geometry/mode/scale/
    // done, wl_seat capabilities/name, xdg_wm_base ping ->
    // pong, all as encoded fixture messages round-tripped
    // through the host_next wire subset.
    let mut output = host_next::OutputModel::default();
    let mut sequence = 0usize;
    for (opcode, payload) in [
        (0u16, wl_words(&[0, 0, 600, 340, 0])),
        (1, wl_words(&[1, 2560, 1440, 144000])),
        (3, wl_words(&[2])),
        (2, Vec::new()),
    ] {
        let msg = host_next::wayland_encode(5, opcode, &payload);
        if let Some((object, op, body)) = host_next::wayland_parse(&msg) {
            if object == 5 && host_next::output_apply(&mut output, op, body).is_ok() {
                sequence += 1;
            }
        }
    }
    let seat_msg = host_next::wayland_encode(6, 0, &wl_words(&[0x3]));
    let seat_caps = host_next::wayland_parse(&seat_msg)
        .map(|(_, _, body)| {
            let bits = u32::from_le_bytes(body[0..4].try_into().unwrap());
            host_next::seat_capabilities(bits)
        })
        .unwrap_or_default();
    let seat_name_msg = host_next::wayland_encode(6, 1, &wl_string_payload("seat0"));
    let seat_named = host_next::wayland_parse(&seat_name_msg).is_some();
    debug_assert!(seat_named);
    // xdg_wm_base ping (event opcode 0, serial) -> pong
    // (request opcode 3, same serial) encode/parse round-trip.
    let ping = host_next::wayland_encode(4, 0, &wl_words(&[77]));
    let pong_ok = host_next::wayland_parse(&ping)
        .map(|(_, _, body)| {
            let serial = i32::from_le_bytes(body[0..4].try_into().unwrap());
            let pong = host_next::wayland_encode(4, 3, &wl_words(&[serial]));
            host_next::wayland_parse(&pong)
                .map(|(object, opcode, body)| {
                    object == 4
                        && opcode == 3
                        && i32::from_le_bytes(body[0..4].try_into().unwrap()) == 77
                })
                .unwrap_or(false)
        })
        .unwrap_or(false);

    // Configure/ack machine incl. refusals.
    let mut surface = XdgSurfaceModel::default();
    let _ = surface.configure(10, 1280, 720);
    let stale_refused = surface.ack(9).is_err();
    let acked = surface.ack(10).is_ok();
    let duplicate_refused = surface.ack(10).is_err();
    let _ = surface.configure(11, 0, 0); // compositor defers size
    let _ = surface.ack(11);
    let mapped = surface.mapped();

    let fractional = fractional_scale_logical(180, 2560, 1440).unwrap_or((0, 0));
    let fractional_refused = fractional_scale_logical(9999, 2560, 1440).is_err();

    let mut offer = ClipboardOfferModel::default();
    for mime in [
        "text/plain;charset=utf-8",
        "image/png",
        "application/x-custom",
    ] {
        let _ = offer.offer(mime);
    }
    let accepted = offer.accept("text/plain;charset=utf-8", 4096).unwrap_or(0);
    let custom_refused = offer.accept("application/x-custom", 10).is_err();
    let oversize_refused = offer.accept("image/png", CLIPBOARD_MAX_BYTES + 1).is_err();

    let live = env("WAYLAND_DISPLAY").is_some_and(|v| !v.trim().is_empty());
    let rows = vec![
        format!(
            "wayland-xdg:{sequence} output events ({}x{} scale={} done={}), seat={} pong={pong_ok}",
            output.width_px,
            output.height_px,
            output.scale,
            output.done,
            seat_caps.join("+")
        ),
        format!(
            "wayland-xdg-configure:{} configures, {} acks, mapped={mapped}, refused={stale_refused}/{duplicate_refused}/{acked}",
            surface.configures, surface.acks
        ),
        format!(
            "wayland-xdg-scale:180/120: 2560x1440 -> {}x{} logical, bad refused={fractional_refused}",
            fractional.0, fractional.1
        ),
        format!(
            "wayland-xdg-clipboard:{} mimes, {accepted}B plan, refused={custom_refused}/{oversize_refused}",
            offer.mimes.len()
        ),
        if live {
            "wayland-live:display set (stat only); live compositor proof owed".to_string()
        } else {
            "wayland-live:unavailable (no WAYLAND_DISPLAY); fixture-executed, labelled".to_string()
        },
    ];
    journal(
        state_dir,
        "wayland-xdg",
        "proof",
        &format!("xdg sequence/configure/scale/clipboard models executed, live={live}"),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: WASM interpreter subset

/// Fuel-metered interpreter subset for first-party test
/// modules. Supported: i32.const, local.get/set/tee,
/// i32.add/sub/mul/div_s (trap on zero), i32.eqz, drop,
/// call (capability imports only, gated), memory.grow
/// (capped), unreachable (trap), end. Anything else traps
/// as unsupported. Modules run only when their checksum is
/// on the first-party allowlist built from generated test
/// modules in this process; third-party code never runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WasmTrap {
    OutOfFuel,
    Unreachable,
    DivideByZero,
    CapabilityDenied(String),
    MemoryCap,
    UnsupportedOpcode(u8),
    StackUnderflow,
    NotFirstParty,
    Malformed(String),
}

impl std::fmt::Display for WasmTrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WasmTrap::OutOfFuel => write!(f, "out-of-fuel"),
            WasmTrap::Unreachable => write!(f, "unreachable"),
            WasmTrap::DivideByZero => write!(f, "divide-by-zero"),
            WasmTrap::CapabilityDenied(cap) => write!(f, "capability-denied:{cap}"),
            WasmTrap::MemoryCap => write!(f, "memory-cap"),
            WasmTrap::UnsupportedOpcode(op) => write!(f, "unsupported-opcode:{op:#04x}"),
            WasmTrap::StackUnderflow => write!(f, "stack-underflow"),
            WasmTrap::NotFirstParty => write!(f, "not-first-party"),
            WasmTrap::Malformed(why) => write!(f, "malformed:{why}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmRun {
    pub result: Option<i32>,
    pub fuel_used: u64,
    pub capability_calls: Vec<String>,
    pub memory_pages: u32,
}

fn leb_u32_at(buf: &[u8], at: &mut usize) -> Option<u32> {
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

fn leb_i32_at(buf: &[u8], at: &mut usize) -> Option<i32> {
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
        if shift > 35 {
            return None;
        }
    }
    i32::try_from(result).ok()
}

fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

/// Build one first-party test module. Variants: "add"
/// (40+2 via locals), "capability" (calls the granted
/// panel_log import then returns 7), "denied" (calls the
/// ungranted announce import), "loop-fuel" (unreachable-free
/// arithmetic chain that exhausts small fuel), "grow"
/// (memory.grow past the cap), "trap" (unreachable).
pub fn wasm_first_party_module(variant: &str) -> Vec<u8> {
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    // Type section: () -> i32, (i32) -> ()
    module.extend(wasm_section(1, &[2, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 0]));
    // Import section: crabby.panel_log (type 1),
    // crabby.announce (type 1).
    let mut imports = vec![2u8];
    for name in ["panel_log", "announce"] {
        imports.push(6);
        imports.extend_from_slice(b"crabby");
        imports.push(name.len() as u8);
        imports.extend_from_slice(name.as_bytes());
        imports.extend_from_slice(&[0, 1]); // func, type 1
    }
    module.extend(wasm_section(2, &imports));
    // Function section: one defined function, type 0.
    module.extend(wasm_section(3, &[1, 0]));
    // Memory section: 1 initial page, max 2.
    module.extend(wasm_section(5, &[1, 1, 1, 2]));
    // Export section: "run" -> func 2.
    let mut exports = vec![1u8, 3];
    exports.extend_from_slice(b"run");
    exports.extend_from_slice(&[0, 2]);
    module.extend(wasm_section(7, &exports));
    // Code section.
    let body: Vec<u8> = match variant {
        "add" => vec![
            0x41, 40, // i32.const 40
            0x21, 0, // local.set 0
            0x20, 0, // local.get 0
            0x41, 2,    // i32.const 2
            0x6a, // i32.add
            0x0b, // end
        ],
        "capability" => vec![
            0x41, 3, // i32.const 3
            0x10, 0, // call 0 (panel_log)
            0x41, 7, // i32.const 7
            0x0b,
        ],
        "denied" => vec![0x41, 1, 0x10, 1, 0x41, 0, 0x0b], // call 1 (announce)
        "loop-fuel" => {
            let mut code = vec![0x41, 0];
            for _ in 0..200 {
                code.extend_from_slice(&[0x41, 1, 0x6a]); // const 1; add
            }
            code.push(0x0b);
            code
        }
        "grow" => vec![
            0x41, 5, // i32.const 5 pages
            0x40, 0, // memory.grow 0
            0x0b,
        ],
        _ => vec![0x00, 0x0b], // unreachable; end ("trap")
    };
    let mut func = Vec::new();
    // locals: one group of 1 x i32 for "add", else none.
    if variant == "add" {
        func.extend_from_slice(&[1, 1, 0x7f]);
    } else {
        func.push(0);
    }
    func.extend_from_slice(&body);
    let mut code = vec![1u8];
    // Function body size as LEB128 (loop-fuel exceeds 127).
    let mut func_len = func.len();
    loop {
        let mut byte = (func_len & 0x7f) as u8;
        func_len >>= 7;
        if func_len > 0 {
            byte |= 0x80;
        }
        code.push(byte);
        if func_len == 0 {
            break;
        }
    }
    code.extend_from_slice(&func);
    // loop-fuel body exceeds one-byte section sizes; use
    // LEB lengths when needed.
    if code.len() > 120 {
        let mut section = vec![10u8];
        let mut len = code.len();
        loop {
            let mut byte = (len & 0x7f) as u8;
            len >>= 7;
            if len > 0 {
                byte |= 0x80;
            }
            section.push(byte);
            if len == 0 {
                break;
            }
        }
        section.extend_from_slice(&code);
        module.extend(section);
    } else {
        module.extend(wasm_section(10, &code));
    }
    module
}

pub const WASM_FIRST_PARTY_VARIANTS: &[&str] =
    &["add", "capability", "denied", "loop-fuel", "grow", "trap"];
pub const WASM_GRANTED_CAPABILITIES: &[&str] = &["panel_log"];
pub const WASM_MEMORY_CAP_PAGES: u32 = 2;

/// Extract (imports, memory initial/max, first code body)
/// with the host_next deep validator as the gate.
fn wasm_parts(
    bytes: &[u8],
) -> Result<(Vec<(String, String, u8)>, u32, Option<u32>, Vec<u8>), WasmTrap> {
    let info = host_next::wasm_validate_deep(bytes).map_err(|e| WasmTrap::Malformed(e))?;
    // Re-walk sections to find the code section body.
    let mut at = 8usize;
    let mut body = Vec::new();
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb_u32_at(bytes, &mut at)
            .ok_or_else(|| WasmTrap::Malformed("section size".into()))? as usize;
        let end = at
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| WasmTrap::Malformed("section overrun".into()))?;
        if id == 10 {
            let section = &bytes[at..end];
            let mut cur = 0usize;
            let count = leb_u32_at(section, &mut cur).unwrap_or(0);
            if count != 1 {
                return Err(WasmTrap::Malformed("code count".into()));
            }
            let func_size = leb_u32_at(section, &mut cur)
                .ok_or_else(|| WasmTrap::Malformed("func size".into()))?
                as usize;
            let func_end = (cur + func_size).min(section.len());
            let func = &section[cur..func_end];
            // Skip local declarations.
            let mut fcur = 0usize;
            let groups = leb_u32_at(func, &mut fcur).unwrap_or(0);
            for _ in 0..groups {
                let _ = leb_u32_at(func, &mut fcur);
                fcur += 1; // valtype
            }
            body = func[fcur.min(func.len())..].to_vec();
        }
        at = end;
    }
    if body.is_empty() {
        return Err(WasmTrap::Malformed("no code body".into()));
    }
    Ok((
        info.imports,
        info.memory_initial_pages,
        info.memory_max_pages,
        body,
    ))
}

/// Interpret one first-party module with fuel + capability
/// gating. Non-allowlisted bytes refuse before any opcode.
pub fn wasm_interpret(bytes: &[u8], fuel: u64) -> Result<WasmRun, WasmTrap> {
    let checksum = hash_hex(bytes);
    let allowlisted = WASM_FIRST_PARTY_VARIANTS
        .iter()
        .any(|v| hash_hex(&wasm_first_party_module(v)) == checksum);
    if !allowlisted {
        return Err(WasmTrap::NotFirstParty);
    }
    let (imports, initial_pages, max_pages, body) = wasm_parts(bytes)?;
    if initial_pages > WASM_MEMORY_CAP_PAGES {
        return Err(WasmTrap::MemoryCap);
    }
    let cap = max_pages
        .unwrap_or(WASM_MEMORY_CAP_PAGES)
        .min(WASM_MEMORY_CAP_PAGES);
    let mut run = WasmRun {
        memory_pages: initial_pages,
        ..Default::default()
    };
    let mut stack: Vec<i32> = Vec::new();
    let mut locals = [0i32; 8];
    let mut pc = 0usize;
    let mut remaining = fuel;
    let pop = |stack: &mut Vec<i32>| stack.pop().ok_or(WasmTrap::StackUnderflow);
    loop {
        if remaining == 0 {
            return Err(WasmTrap::OutOfFuel);
        }
        remaining -= 1;
        run.fuel_used += 1;
        let op = *body.get(pc).ok_or(WasmTrap::StackUnderflow)?;
        pc += 1;
        match op {
            0x0b => {
                // end: result is top of stack if present
                run.result = stack.pop();
                return Ok(run);
            }
            0x00 => return Err(WasmTrap::Unreachable),
            0x41 => {
                let value = leb_i32_at(&body, &mut pc)
                    .ok_or_else(|| WasmTrap::Malformed("i32.const".into()))?;
                stack.push(value);
            }
            0x20 => {
                let idx = leb_u32_at(&body, &mut pc)
                    .ok_or_else(|| WasmTrap::Malformed("local.get".into()))?
                    as usize;
                stack.push(*locals.get(idx).ok_or(WasmTrap::StackUnderflow)?);
            }
            0x21 => {
                let idx = leb_u32_at(&body, &mut pc)
                    .ok_or_else(|| WasmTrap::Malformed("local.set".into()))?
                    as usize;
                let value = pop(&mut stack)?;
                *locals.get_mut(idx).ok_or(WasmTrap::StackUnderflow)? = value;
            }
            0x22 => {
                let idx = leb_u32_at(&body, &mut pc)
                    .ok_or_else(|| WasmTrap::Malformed("local.tee".into()))?
                    as usize;
                let value = *stack.last().ok_or(WasmTrap::StackUnderflow)?;
                *locals.get_mut(idx).ok_or(WasmTrap::StackUnderflow)? = value;
            }
            0x6a | 0x6b | 0x6c | 0x6d => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                let value = match op {
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    0x6c => a.wrapping_mul(b),
                    _ => {
                        if b == 0 {
                            return Err(WasmTrap::DivideByZero);
                        }
                        a.wrapping_div(b)
                    }
                };
                stack.push(value);
            }
            0x45 => {
                let a = pop(&mut stack)?;
                stack.push(i32::from(a == 0));
            }
            0x1a => {
                pop(&mut stack)?;
            }
            0x10 => {
                let idx = leb_u32_at(&body, &mut pc)
                    .ok_or_else(|| WasmTrap::Malformed("call".into()))?
                    as usize;
                let (_, name, kind) = imports
                    .get(idx)
                    .ok_or_else(|| WasmTrap::Malformed("call target".into()))?;
                if *kind != 0 {
                    return Err(WasmTrap::Malformed("call kind".into()));
                }
                // Capability argument is consumed (count only).
                pop(&mut stack)?;
                if !WASM_GRANTED_CAPABILITIES.contains(&name.as_str()) {
                    return Err(WasmTrap::CapabilityDenied(name.clone()));
                }
                run.capability_calls.push(name.clone());
            }
            0x40 => {
                let _reserved = body.get(pc).copied().unwrap_or(0);
                pc += 1;
                let delta = pop(&mut stack)?;
                if delta < 0 || run.memory_pages + delta as u32 > cap {
                    return Err(WasmTrap::MemoryCap);
                }
                let old = run.memory_pages;
                run.memory_pages += delta as u32;
                stack.push(old as i32);
            }
            other => return Err(WasmTrap::UnsupportedOpcode(other)),
        }
        if stack.len() > 1024 {
            return Err(WasmTrap::StackUnderflow);
        }
    }
}

pub fn wasm_interp_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let add = wasm_interpret(&wasm_first_party_module("add"), 1000);
    let capability = wasm_interpret(&wasm_first_party_module("capability"), 1000);
    let denied = wasm_interpret(&wasm_first_party_module("denied"), 1000);
    let fuel_trap = wasm_interpret(&wasm_first_party_module("loop-fuel"), 50);
    let fuel_ok = wasm_interpret(&wasm_first_party_module("loop-fuel"), 100_000);
    let grow = wasm_interpret(&wasm_first_party_module("grow"), 1000);
    let trap = wasm_interpret(&wasm_first_party_module("trap"), 1000);
    // Third-party-shaped bytes (a valid deep module that is
    // not a generated first-party module) never execute.
    let third_party = wasm_interpret(&host_next::wasm_test_module("good"), 1000);

    let describe = |r: &Result<WasmRun, WasmTrap>| match r {
        Ok(run) => format!(
            "result={} fuel={}",
            run.result
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".into()),
            run.fuel_used
        ),
        Err(t) => format!("trap={t}"),
    };
    let audit = format!(
        "wasm-interp audit v1\nadd {}\ncapability {} calls={}\ndenied {}\nfuel {}\ngrow {}\ntrap {}\nthird-party {}\n",
        describe(&add),
        describe(&capability),
        capability
            .as_ref()
            .map(|r| r.capability_calls.join(","))
            .unwrap_or_default(),
        describe(&denied),
        describe(&fuel_trap),
        describe(&grow),
        describe(&trap),
        describe(&third_party),
    );
    write_scoped(&state_dir.join("ext-runtime/interp-audit.txt"), &audit)?;
    let rows = vec![
        format!(
            "wasm-interp:first-party subset executed (add {}, capability {})",
            describe(&add),
            describe(&capability)
        ),
        format!(
            "wasm-interp-gate:announce {}; third-party {}",
            describe(&denied),
            describe(&third_party)
        ),
        format!(
            "wasm-interp-fuel:50-fuel {}, 100000-fuel {}",
            describe(&fuel_trap),
            describe(&fuel_ok)
        ),
        format!(
            "wasm-interp-traps:grow past {WASM_MEMORY_CAP_PAGES}-page cap {}, unreachable {}",
            describe(&grow),
            describe(&trap)
        ),
        "wasm-interp-scope:first-party checksum allowlist only (FNV-1a, no crypto claim)"
            .to_string(),
    ];
    journal(
        state_dir,
        "wasm-interp",
        "proof",
        "interpreter subset executed for first-party modules; traps/gates/fuel proven",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: IPP localhost depth

/// Printer state-transition model (RFC 8011 printer-state
/// 3 idle / 4 processing / 5 stopped). Legal moves only;
/// stopped must pass through idle before processing again.
pub fn printer_transition(from: i32, to: i32) -> Result<&'static str, String> {
    match (from, to) {
        (3, 4) => Ok("idle->processing"),
        (4, 3) => Ok("processing->idle"),
        (3, 5) | (4, 5) => Ok("->stopped"),
        (5, 3) => Ok("stopped->idle"),
        (a, b) if a == b && matches!(a, 3..=5) => Ok("unchanged"),
        _ => Err(format!(
            "printer transition refused: {from}->{to} is not a legal printer-state move"
        )),
    }
}

/// Job state-transition model (RFC 8011 job-state 3..=9).
/// Terminal states (7 canceled, 8 aborted, 9 completed)
/// never leave; held jobs return to pending.
pub fn job_transition(from: i32, to: i32) -> Result<&'static str, String> {
    let legal = matches!(
        (from, to),
        (3, 4)
            | (3, 5)
            | (3, 7)
            | (4, 3)
            | (4, 7)
            | (5, 6)
            | (5, 7)
            | (5, 8)
            | (5, 9)
            | (6, 5)
            | (6, 7)
            | (6, 8)
    ) || (from == to && (3..=9).contains(&from));
    if legal {
        Ok(host_next::job_state_label(to))
    } else {
        Err(format!(
            "job transition refused: {}->{} is not a legal job-state move",
            host_next::job_state_label(from),
            host_next::job_state_label(to)
        ))
    }
}

/// Attribute-group depth parse: per-group attribute counts
/// and value-tag histogram. Names/values counted only;
/// additional values (zero-length name) attach to the
/// previous attribute. Total, capped, never panics.
pub fn ipp_group_counts(buf: &[u8]) -> Result<Vec<(u8, usize, usize)>, String> {
    if buf.len() < 9 || buf.len() > 1024 * 1024 {
        return Err("ipp groups refused: size outside caps".into());
    }
    let mut groups: Vec<(u8, usize, usize)> = Vec::new(); // tag, attrs, values
    let mut at = 8usize;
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
                return Err(format!("ipp groups refused: unknown group tag {tag:#04x}"));
            }
            groups.push((tag, 0, 0));
            if groups.len() > 256 {
                return Err("ipp groups refused: group count over cap".into());
            }
            continue;
        }
        let Some(group) = groups.last_mut() else {
            return Err("ipp groups refused: attribute before any group".into());
        };
        if at + 2 > buf.len() {
            return Err("ipp groups refused: truncated attribute".into());
        }
        let name_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if name_len > 256 || at + name_len + 2 > buf.len() {
            return Err("ipp groups refused: truncated name".into());
        }
        at += name_len;
        let value_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if value_len > 8192 || at + value_len > buf.len() {
            return Err("ipp groups refused: truncated value".into());
        }
        at += value_len;
        if name_len > 0 {
            group.1 += 1;
        }
        group.2 += 1;
        if group.2 > 4096 {
            return Err("ipp groups refused: value count over cap".into());
        }
    }
    if !ended {
        return Err("ipp groups refused: missing end-of-attributes".into());
    }
    Ok(groups)
}

fn ipp_fixture_response2() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]);
    out.extend_from_slice(&44i32.to_be_bytes());
    let attr = |out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]| {
        out.push(tag);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    };
    out.push(0x01);
    attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x04);
    attr(&mut out, 0x42, "printer-name", b"FixturePrinter");
    attr(&mut out, 0x23, "printer-state", &4i32.to_be_bytes());
    attr(&mut out, 0x44, "printer-state-reasons", b"toner-low");
    attr(&mut out, 0x44, "", b"media-empty");
    attr(&mut out, 0x21, "queued-job-count", &2i32.to_be_bytes());
    out.push(0x02);
    attr(&mut out, 0x21, "job-id", &21i32.to_be_bytes());
    attr(&mut out, 0x23, "job-state", &5i32.to_be_bytes());
    out.push(0x02);
    attr(&mut out, 0x21, "job-id", &22i32.to_be_bytes());
    attr(&mut out, 0x23, "job-state", &9i32.to_be_bytes());
    out.push(0x03);
    out
}

/// Real HTTP IPP framing against a scoped fake server:
/// bind 127.0.0.1:0 (ephemeral, loopback asserted), serve
/// one Get-Printer-Attributes request, validate the request
/// framing server-side, reply with the fixture IPP body,
/// parse it client-side. Timeouts and size caps throughout.
/// This is the only network the leg ever touches; a real
/// CUPS is never contacted and nothing prints/cancels.
pub fn ipp_localhost_roundtrip() -> Result<(u16, usize, usize), String> {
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
        // Read headers, then exactly Content-Length bytes.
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
        if !head
            .lines()
            .any(|l| l.eq_ignore_ascii_case("content-type: application/ipp"))
        {
            return Err("ipp fake server refused: content-type is not application/ipp".into());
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
        if body.len() != content_length {
            return Err("ipp fake server refused: body length mismatch".into());
        }
        // Validate the IPP request is the read-only op.
        if body.len() < 8 || u16::from_be_bytes([body[2], body[3]]) != 0x000b {
            return Err("ipp fake server refused: op is not Get-Printer-Attributes".into());
        }
        let reply_body = ipp_fixture_response2();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reply_body.len()
        );
        stream
            .write_all(reply.as_bytes())
            .and_then(|_| stream.write_all(&reply_body))
            .map_err(|e| format!("ipp fake server write: {e}"))?;
        Ok(content_length)
    });

    let request_body =
        crate::host_deep::ipp_encode_request(0x000b, 44, "ipp://localhost/printers/fixture")?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2))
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
    let sent = server
        .join()
        .map_err(|_| "ipp fake server thread panicked".to_string())??;
    let (status, body_len) = host_next::ipp_http_framing_parse(&raw)?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("ipp localhost refused: no header terminator")?
        + 4;
    let parsed = host_next::ipp_parse_deep(&raw[split..split + body_len])?;
    Ok((status, sent, parsed.attribute_count))
}

pub fn ipp_localhost_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let roundtrip = ipp_localhost_roundtrip();
    let fixture = ipp_fixture_response2();
    let groups = ipp_group_counts(&fixture).unwrap_or_default();
    let group_text: Vec<String> = groups
        .iter()
        .map(|(tag, attrs, values)| format!("group{tag:#04x}:{attrs}a/{values}v"))
        .collect();
    let printer_ok = printer_transition(3, 4).is_ok()
        && printer_transition(4, 5).is_ok()
        && printer_transition(5, 3).is_ok();
    let printer_bad = printer_transition(5, 4).is_err();
    let job_ok = job_transition(3, 5).is_ok()
        && job_transition(5, 6).is_ok()
        && job_transition(6, 5).is_ok()
        && job_transition(5, 9).is_ok();
    let job_bad = job_transition(9, 5).is_err() && job_transition(7, 3).is_err();
    let rows = vec![
        match &roundtrip {
            Ok((status, sent, attrs)) => format!(
                "ipp-localhost:127.0.0.1 ephemeral fake server (HTTP {status}, {sent}B req, {attrs} attrs)"
            ),
            Err(e) => format!(
                "ipp-localhost:unavailable ({e}); fixture parse executed, labelled"
            ),
        },
        format!(
            "ipp-groups:{}",
            group_text.join(" ")
        ),
        format!(
            "ipp-transitions:printer/job legal={printer_ok}/{job_ok}, illegal={printer_bad}/{job_bad}"
        ),
        "ipp-scope:read-only op only; no real CUPS, nothing printed/cancelled".to_string(),
        "ipp-live:real CUPS/IPP printer proof is owed real-host proof".to_string(),
    ];
    journal(
        state_dir,
        "ipp-localhost",
        "proof",
        &format!("localhost fake-server roundtrip ok={}", roundtrip.is_ok()),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: logind lock/seat depth

/// Inhibitor fd model: logind returns an fd per inhibitor;
/// closing it releases the lock, dup shares it. Delay locks
/// expire after the model timeout; block locks hold until
/// every fd closes. Who/why strings are counted, not kept.
#[derive(Clone, Debug, Default)]
pub struct InhibitorFdModel {
    // fd -> (what, mode, taken_at)
    pub fds: BTreeMap<i32, (String, String, i64)>,
    pub next_fd: i32,
}

pub const INHIBITOR_DELAY_TIMEOUT_SECS: i64 = 5;

impl InhibitorFdModel {
    pub fn take(&mut self, what: &str, mode: &str, now: i64) -> Result<i32, String> {
        if !matches!(what, "sleep" | "shutdown" | "idle" | "handle-power-key") {
            return Err(format!("inhibitor refused: what={what} is not allowlisted"));
        }
        if !matches!(mode, "block" | "delay") {
            return Err(format!("inhibitor refused: mode={mode} is not allowlisted"));
        }
        if self.fds.len() >= 64 {
            return Err("inhibitor refused: fd cap reached".into());
        }
        self.next_fd += 1;
        let fd = 100 + self.next_fd;
        self.fds
            .insert(fd, (what.to_string(), mode.to_string(), now));
        Ok(fd)
    }
    pub fn dup(&mut self, fd: i32) -> Result<i32, String> {
        let entry = self
            .fds
            .get(&fd)
            .cloned()
            .ok_or("inhibitor dup refused: unknown fd")?;
        self.next_fd += 1;
        let new_fd = 100 + self.next_fd;
        self.fds.insert(new_fd, entry);
        Ok(new_fd)
    }
    pub fn close(&mut self, fd: i32) -> bool {
        self.fds.remove(&fd).is_some()
    }
    /// Decision for an action at `now`: blocked while any
    /// block fd lives, delayed while a delay fd is inside
    /// its timeout window, else allowed.
    pub fn decision(&self, action: &str, now: i64) -> &'static str {
        let mut delayed = false;
        for (what, mode, taken_at) in self.fds.values() {
            if what == action {
                if mode == "block" {
                    return "blocked";
                }
                if now - taken_at < INHIBITOR_DELAY_TIMEOUT_SECS {
                    delayed = true;
                }
            }
        }
        if delayed {
            "delayed"
        } else {
            "allowed"
        }
    }
}

/// Idle-action model: warn at warn_secs, act at act_secs
/// unless activity resets the clock or an idle inhibitor
/// holds. Returns the modelled stage; nothing executes.
pub fn idle_action_model(
    idle_secs: u64,
    warn_secs: u64,
    act_secs: u64,
    idle_inhibited: bool,
) -> &'static str {
    if idle_inhibited {
        "inhibited"
    } else if idle_secs >= act_secs {
        "action-would-run"
    } else if idle_secs >= warn_secs {
        "warning-would-show"
    } else {
        "active"
    }
}

/// Seat-attach fixture model: seats with device-class
/// counts; attach/detach of known classes modelled,
/// unknown seat/class refused. Device paths never kept.
#[derive(Clone, Debug, Default)]
pub struct SeatModel {
    pub seats: BTreeMap<String, BTreeMap<String, usize>>,
}

pub const SEAT_DEVICE_CLASSES: &[&str] = &["display", "keyboard", "pointer", "touch", "audio"];

impl SeatModel {
    pub fn from_fixture(text: &str) -> Self {
        let mut model = SeatModel::default();
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 3 && parts[0].starts_with("seat") {
                if let Ok(count) = parts[2].parse::<usize>() {
                    if SEAT_DEVICE_CLASSES.contains(&parts[1]) {
                        model
                            .seats
                            .entry(parts[0].to_string())
                            .or_default()
                            .insert(parts[1].to_string(), count);
                    }
                }
            }
        }
        model
    }
    pub fn attach(&mut self, seat: &str, class: &str) -> Result<usize, String> {
        if !SEAT_DEVICE_CLASSES.contains(&class) {
            return Err(format!("seat attach refused: class {class} is not known"));
        }
        let devices = self
            .seats
            .get_mut(seat)
            .ok_or_else(|| format!("seat attach refused: unknown seat {seat}"))?;
        let count = devices.entry(class.to_string()).or_insert(0);
        *count += 1;
        Ok(*count)
    }
    pub fn detach(&mut self, seat: &str, class: &str) -> Result<usize, String> {
        let devices = self
            .seats
            .get_mut(seat)
            .ok_or_else(|| format!("seat detach refused: unknown seat {seat}"))?;
        let count = devices
            .get_mut(class)
            .ok_or_else(|| format!("seat detach refused: no {class} on {seat}"))?;
        if *count == 0 {
            return Err(format!("seat detach refused: no {class} left on {seat}"));
        }
        *count -= 1;
        Ok(*count)
    }
}

const SEAT_FIXTURE: &str = "\
seat0 display 2
seat0 keyboard 1
seat0 pointer 1
seat0 audio 1
seat1 display 1
seat1 keyboard 1
seat1 touch 1
";

/// Session lock state machine (model only; no lock, unlock
/// or credential handling exists). Unlocking is a state the
/// greeter would own; this model only tracks transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionLockState {
    Unlocked,
    Locking,
    Locked,
    Unlocking,
}

pub fn session_lock_advance(
    state: SessionLockState,
    event: &str,
) -> Result<SessionLockState, String> {
    use SessionLockState::*;
    match (state, event) {
        (Unlocked, "lock-request") => Ok(Locking),
        (Locking, "lock-complete") => Ok(Locked),
        (Locking, "lock-failed") => Ok(Unlocked),
        (Locked, "unlock-request") => Ok(Unlocking),
        (Unlocking, "unlock-complete") => Ok(Unlocked),
        (Unlocking, "unlock-failed") => Ok(Locked),
        _ => Err(format!(
            "session lock transition refused: {event} is not legal from {state:?}"
        )),
    }
}

pub fn session_lockseat_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let mut inhibitors = InhibitorFdModel::default();
    let sleep_fd = inhibitors.take("sleep", "block", now)?;
    let sleep_dup = inhibitors.dup(sleep_fd)?;
    let delay_fd = inhibitors.take("shutdown", "delay", now)?;
    let blocked = inhibitors.decision("sleep", now);
    let delayed_now = inhibitors.decision("shutdown", now);
    let delayed_later = inhibitors.decision("shutdown", now + INHIBITOR_DELAY_TIMEOUT_SECS + 1);
    inhibitors.close(sleep_fd);
    let still_blocked = inhibitors.decision("sleep", now);
    inhibitors.close(sleep_dup);
    let released = inhibitors.decision("sleep", now);
    inhibitors.close(delay_fd);
    let bad_what_refused = inhibitors.take("poweroff", "block", now).is_err();
    debug_assert!(bad_what_refused);

    let idle_stages = [
        idle_action_model(10, 240, 300, false),
        idle_action_model(250, 240, 300, false),
        idle_action_model(400, 240, 300, false),
        idle_action_model(400, 240, 300, true),
    ];

    let mut seats = SeatModel::from_fixture(SEAT_FIXTURE);
    let attached = seats.attach("seat1", "pointer").unwrap_or(0);
    let detached = seats.detach("seat0", "audio").unwrap_or(99);
    let unknown_seat_refused = seats.attach("seat9", "pointer").is_err();
    let unknown_class_refused = seats.attach("seat0", "printer").is_err();
    let seat_count = seats.seats.len();

    let mut lock = SessionLockState::Unlocked;
    let mut lock_path = Vec::new();
    for event in [
        "lock-request",
        "lock-complete",
        "unlock-request",
        "unlock-failed",
        "unlock-request",
        "unlock-complete",
    ] {
        lock = session_lock_advance(lock, event)?;
        lock_path.push(format!("{lock:?}"));
    }
    let illegal_refused =
        session_lock_advance(SessionLockState::Unlocked, "unlock-complete").is_err();
    debug_assert!(illegal_refused);

    write_scoped(
        &state_dir.join("session-lockseat/state.txt"),
        &format!(
            "session-lockseat v1\nseats={seat_count}\nlock_final={lock:?}\ninhibitor_fds_open={}\n",
            inhibitors.fds.len()
        ),
    )?;
    let rows = vec![
        format!(
            "session-lockseat:fds sleep {blocked}/{still_blocked}/{released}, delay {delayed_now}/{delayed_later}"
        ),
        format!(
            "session-idle-action:{}",
            idle_stages.join(" -> ")
        ),
        format!(
            "session-seats:{seat_count} seats, attach->{attached} detach->{detached}, unknown={unknown_seat_refused}/{unknown_class_refused}"
        ),
        format!(
            "session-lock:{}",
            lock_path.join(" -> ")
        ),
        "session-live:real logind/seat/lock proof is owed real-host proof".to_string(),
    ];
    journal(
        state_dir,
        "session-lockseat",
        "proof",
        "inhibitor fd/idle/seat/lock models executed in scoped state",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: AT-SPI events depth

/// One modelled AT-SPI event. Node identity is a fixture
/// index; names/text contents are never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtSpiEvent {
    pub kind: &'static str, // focus | state-change | selection | announcement
    pub node: usize,
    pub detail: &'static str,
    pub at_ms: u64,
}

/// Coalesce an event stream: consecutive duplicate
/// focus/state events for the same node collapse, focus
/// moves keep only the latest target per burst window, and
/// announcements always pass through. Returns (kept,
/// coalesced).
pub fn atspi_coalesce(events: &[AtSpiEvent], burst_ms: u64) -> (Vec<AtSpiEvent>, usize) {
    let mut kept: Vec<AtSpiEvent> = Vec::new();
    let mut coalesced = 0usize;
    for event in events {
        if event.kind == "focus" {
            // A newer focus inside the burst replaces the
            // pending one instead of queueing both.
            if let Some(last) = kept.last_mut() {
                if last.kind == "focus" && event.at_ms.saturating_sub(last.at_ms) <= burst_ms {
                    *last = event.clone();
                    coalesced += 1;
                    continue;
                }
            }
        }
        if kept.last().is_some_and(|last| {
            last.kind == event.kind && last.node == event.node && last.detail == event.detail
        }) {
            coalesced += 1;
            continue;
        }
        kept.push(event.clone());
    }
    (kept, coalesced)
}

const ATSPI_EVENT_FIXTURE: &str = "\
focus 3 gained 0
focus 5 gained 40
focus 7 gained 80
state-change 7 checked 120
state-change 7 checked 130
selection 9 changed 200
announcement 0 polite 260
focus 7 gained 900
";

pub fn parse_atspi_events(text: &str) -> Vec<AtSpiEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 4 {
            continue;
        }
        let kind: &'static str = match parts[0] {
            "focus" => "focus",
            "state-change" => "state-change",
            "selection" => "selection",
            "announcement" => "announcement",
            _ => continue,
        };
        let detail: &'static str = match parts[2] {
            "gained" => "gained",
            "checked" => "checked",
            "changed" => "changed",
            "polite" => "polite",
            "assertive" => "assertive",
            _ => continue,
        };
        if let (Ok(node), Ok(at_ms)) = (parts[1].parse::<usize>(), parts[3].parse::<u64>()) {
            if out.len() < 4096 {
                out.push(AtSpiEvent {
                    kind,
                    node,
                    detail,
                    at_ms,
                });
            }
        }
    }
    out
}

/// Text-interface model (org.a11y.atspi.Text): character
/// count, caret offset and selection ranges only. The text
/// itself is never stored, read or surfaced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtSpiTextModel {
    pub character_count: usize,
    pub caret_offset: usize,
    pub selections: Vec<(usize, usize)>,
}

impl AtSpiTextModel {
    pub fn set_caret(&mut self, offset: usize) -> Result<(), String> {
        if offset > self.character_count {
            return Err("atspi text refused: caret past end of text".into());
        }
        self.caret_offset = offset;
        Ok(())
    }
    pub fn add_selection(&mut self, start: usize, end: usize) -> Result<(), String> {
        if start > end || end > self.character_count {
            return Err("atspi text refused: selection range outside text".into());
        }
        if self.selections.len() >= 16 {
            return Err("atspi text refused: selection cap reached".into());
        }
        self.selections.push((start, end));
        Ok(())
    }
    pub fn selected_chars(&self) -> usize {
        self.selections.iter().map(|(s, e)| e - s).sum()
    }
    /// Word-boundary model over lengths only: given word
    /// lengths, the word range containing an offset.
    pub fn word_range_at(word_lengths: &[usize], offset: usize) -> Option<(usize, usize)> {
        let mut start = 0usize;
        for len in word_lengths {
            let end = start + len;
            if offset < end {
                return Some((start, end));
            }
            start = end + 1; // single-space separator model
        }
        None
    }
}

/// Action-interface plan (org.a11y.atspi.Action): actions
/// can be listed and planned, never performed from here.
pub fn atspi_action_plan(actions: &[&str], requested: &str) -> Result<Vec<String>, String> {
    if actions.len() > 32 {
        return Err("atspi action refused: action count over cap".into());
    }
    if !actions.contains(&requested) {
        return Err(format!(
            "atspi action refused: {requested:?} is not an action of this node ({} available)",
            actions.len()
        ));
    }
    Ok(vec![
        format!(
            "plan:action {requested:?} would be invoked via org.a11y.atspi.Action.DoAction on the host"
        ),
        "plan:execution is host/screen-reader owned; this leg never performs actions or injects input".to_string(),
    ])
}

pub fn a11y_events_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let events = parse_atspi_events(ATSPI_EVENT_FIXTURE);
    let (kept, coalesced) = atspi_coalesce(&events, 250);
    let focus_targets: Vec<String> = kept
        .iter()
        .filter(|e| e.kind == "focus")
        .map(|e| e.node.to_string())
        .collect();

    let mut text = AtSpiTextModel {
        character_count: 128,
        ..Default::default()
    };
    text.set_caret(42)?;
    text.add_selection(10, 25)?;
    text.add_selection(60, 64)?;
    let caret_refused = text.set_caret(999).is_err();
    let selection_refused = text.add_selection(90, 200).is_err();
    let word = AtSpiTextModel::word_range_at(&[5, 4, 7, 3], 11).unwrap_or((0, 0));

    let plan = atspi_action_plan(&["click", "press", "toggle"], "click")?;
    let unknown_action_refused = atspi_action_plan(&["click"], "delete").is_err();

    write_scoped(
        &state_dir.join("a11y-events/state.txt"),
        &format!(
            "a11y-events v1\nevents={} kept={} coalesced={}\ntext_chars={} caret={} selected={}\n",
            events.len(),
            kept.len(),
            coalesced,
            text.character_count,
            text.caret_offset,
            text.selected_chars()
        ),
    )?;
    let rows = vec![
        format!(
            "a11y-events:{} fixture events, {} kept, {coalesced} coalesced, focus {}",
            events.len(),
            kept.len(),
            focus_targets.join("->")
        ),
        format!(
            "a11y-text:{} chars, caret {}, {} selected, word {}..{}, overflow={}/{}",
            text.character_count,
            text.caret_offset,
            text.selected_chars(),
            word.0,
            word.1,
            caret_refused,
            selection_refused
        ),
        format!(
            "a11y-action:{} plan rows, unknown refused={unknown_action_refused}; plan only",
            plan.len()
        ),
        "a11y-live:real AT-SPI/screen-reader proof owed; fixture only, labelled".to_string(),
    ];
    journal(
        state_dir,
        "a11y-events",
        "proof",
        &format!(
            "{} events modelled, {} kept, text/action models executed",
            events.len(),
            kept.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 8: kiosk/IME gate depth

/// Scoped kiosk app registry: allowlisted app ids with a
/// launch class. The launch gate decides allow/deny with a
/// reason for every request; nothing launches from here.
#[derive(Clone, Debug, Default)]
pub struct KioskRegistry {
    pub apps: BTreeMap<String, String>, // id -> class
}

pub const KIOSK_APP_CLASSES: &[&str] = &["assigned", "allowed", "blocked"];

impl KioskRegistry {
    pub fn from_text(text: &str) -> Self {
        let mut registry = KioskRegistry::default();
        for line in text.lines() {
            if let Some((id, class)) = line.split_once('=') {
                let (id, class) = (id.trim(), class.trim());
                if !id.is_empty()
                    && id.len() <= 128
                    && KIOSK_APP_CLASSES.contains(&class)
                    && registry.apps.len() < 256
                {
                    registry.apps.insert(id.to_string(), class.to_string());
                }
            }
        }
        registry
    }
    pub fn to_text(&self) -> String {
        self.apps
            .iter()
            .map(|(id, class)| format!("{id}={class}\n"))
            .collect()
    }
    /// Launch-gate decision. Assigned app always allowed;
    /// allowed class allowed; blocked and unknown denied.
    pub fn gate(&self, app_id: &str) -> (&'static str, &'static str) {
        match self.apps.get(app_id).map(String::as_str) {
            Some("assigned") => ("allow", "assigned kiosk app"),
            Some("allowed") => ("allow", "allowlisted app"),
            Some("blocked") => ("deny", "blocked by kiosk policy"),
            _ => ("deny", "not in the scoped kiosk registry"),
        }
    }
}

/// IME candidate/commit model: composition and candidate
/// lengths only. Typed content is never retained: commit
/// and cancel both clear the composition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImeCommitModel {
    pub composition_len: usize,
    pub candidates: Vec<usize>, // candidate lengths only
    pub selected: usize,
    pub committed_total: usize,
    pub cancelled_total: usize,
}

impl ImeCommitModel {
    pub fn compose(&mut self, len: usize) -> Result<(), String> {
        if len > 256 {
            return Err("ime refused: composition over length cap".into());
        }
        self.composition_len = len;
        Ok(())
    }
    pub fn set_candidates(&mut self, lengths: &[usize]) -> Result<(), String> {
        if lengths.len() > 32 || lengths.iter().any(|l| *l > 256) {
            return Err("ime refused: candidate set over caps".into());
        }
        self.candidates = lengths.to_vec();
        self.selected = 0;
        Ok(())
    }
    pub fn select_next(&mut self) {
        if !self.candidates.is_empty() {
            self.selected = (self.selected + 1) % self.candidates.len();
        }
    }
    /// Commit the selected candidate: returns its length and
    /// clears all composition state.
    pub fn commit(&mut self) -> Result<usize, String> {
        let len = *self
            .candidates
            .get(self.selected)
            .ok_or("ime commit refused: no candidate selected")?;
        self.committed_total += len;
        self.composition_len = 0;
        self.candidates.clear();
        self.selected = 0;
        Ok(len)
    }
    pub fn cancel(&mut self) {
        self.cancelled_total += self.composition_len;
        self.composition_len = 0;
        self.candidates.clear();
        self.selected = 0;
    }
}

/// Exit-gesture timing model: the admin exit gesture is a
/// corner sequence held inside a timing window. Too fast
/// (accidental), too slow (stale) and wrong order refuse.
pub fn exit_gesture_model(
    corners: &[&str],
    hold_ms: u64,
    total_ms: u64,
) -> Result<&'static str, String> {
    const SEQUENCE: [&str; 4] = ["top-left", "top-right", "bottom-right", "bottom-left"];
    if corners != SEQUENCE {
        return Err("exit gesture refused: corner sequence does not match".into());
    }
    if hold_ms < 800 {
        return Err("exit gesture refused: hold too short (accidental-touch guard)".into());
    }
    if total_ms > 10_000 {
        return Err("exit gesture refused: gesture window expired".into());
    }
    Ok("exit-gesture-accepted-model")
}

pub fn kiosk_gate_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let registry_path = state_dir.join("kiosk-gate/registry.txt");
    if !registry_path.is_file() {
        write_scoped(
            &registry_path,
            "crabby.kiosk-demo=assigned\ncrabby.files=allowed\ncrabby.terminal=blocked\n",
        )?;
    }
    let text = std::fs::read_to_string(&registry_path)
        .map_err(|e| format!("kiosk registry read failed: {e}"))?;
    let registry = KioskRegistry::from_text(&text);
    let mut decisions = Vec::new();
    for app in [
        "crabby.kiosk-demo",
        "crabby.files",
        "crabby.terminal",
        "org.example.unknown",
    ] {
        let (decision, reason) = registry.gate(app);
        let _ = reason;
        decisions.push(format!(
            "{}:{decision}",
            app.strip_prefix("crabby.").unwrap_or(app)
        ));
    }

    let mut ime = ImeCommitModel::default();
    ime.compose(4)?;
    ime.set_candidates(&[3, 5, 4])?;
    ime.select_next();
    let committed = ime.commit()?;
    let cleared = ime.composition_len == 0 && ime.candidates.is_empty();
    ime.compose(6)?;
    ime.cancel();
    let cancel_cleared = ime.composition_len == 0;
    let oversize_refused = ime.compose(9999).is_err();

    let gesture_ok = exit_gesture_model(
        &["top-left", "top-right", "bottom-right", "bottom-left"],
        1200,
        4000,
    )
    .is_ok();
    let gesture_fast_refused = exit_gesture_model(
        &["top-left", "top-right", "bottom-right", "bottom-left"],
        100,
        400,
    )
    .is_err();
    let gesture_order_refused = exit_gesture_model(
        &["top-right", "top-left", "bottom-right", "bottom-left"],
        1200,
        4000,
    )
    .is_err();
    let gesture_slow_refused = exit_gesture_model(
        &["top-left", "top-right", "bottom-right", "bottom-left"],
        1200,
        60_000,
    )
    .is_err();

    let rows = vec![
        format!(
            "kiosk-gate:{} apps registered; {}",
            registry.apps.len(),
            decisions.join("; ")
        ),
        format!(
            "ime-commit:committed {committed} chars, cleared={cleared}/{cancel_cleared}, oversize={oversize_refused}"
        ),
        format!(
            "kiosk-exit:valid={gesture_ok}, refused={gesture_fast_refused}/{gesture_order_refused}/{gesture_slow_refused}"
        ),
        "kiosk-live:real lockdown/IME/exit proof is owed real-host proof".to_string(),
    ];
    journal(
        state_dir,
        "kiosk-gate",
        "proof",
        &format!(
            "launch gate over {} registry app(s), IME commit and exit-gesture models executed",
            registry.apps.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess seam

pub fn agent_assess5(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-inotify-plan" => "assess:inotify watch over the scoped corpus (real kernel events, overflow rescan, polling fallback) executes host-side; agents see counts only and cannot watch, build or query the index",
        "dbus-signals-plan" => "assess:D-Bus signal match-rule validation, subscription model and PropertiesChanged/NameOwnerChanged fixture parsing execute host-side; agents cannot subscribe to signals or call bus methods",
        "wayland-xdg-plan" => "assess:Wayland xdg event sequence, configure/ack machine, fractional-scale and clipboard-offer models execute host-side from fixtures; agents cannot bind globals, ack configures or read the clipboard",
        "wasm-interp-plan" => "assess:fuel-metered WASM interpreter subset for first-party generated test modules executes host-side with capability gating and trap handling; agents cannot execute extension or third-party code",
        "ipp-localhost-plan" => "assess:IPP job/printer transition models, attribute-group parsing and HTTP framing against a 127.0.0.1 ephemeral fake server execute host-side; agents cannot print, cancel or contact printers",
        "session-lockseat-plan" => "assess:inhibitor fd model, idle-action model, seat-attach fixture model and session lock state machine execute host-side in scoped state; agents cannot take locks, attach seats, lock/unlock or change power state",
        "a11y-events-plan" => "assess:AT-SPI focus/state-change event coalescing, text-interface lengths model and action-interface plan execute host-side from fixtures; agents cannot read the accessibility tree, perform actions or inject input",
        "kiosk-gate-plan" => "assess:kiosk launch gate over the scoped registry, IME candidate commit model and exit-gesture timing model execute host-side; agents cannot launch apps, compose text or exit lockdown",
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
            "cb-hn2-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next32_inotify_real_events_overflow_fallback() {
        // Synthetic parse incl. overflow + truncated tail.
        let mut raw = Vec::new();
        for (mask, name) in [(IN_CREATE, "a.txt"), (IN_Q_OVERFLOW, "")] {
            raw.extend_from_slice(&1i32.to_le_bytes());
            raw.extend_from_slice(&mask.to_le_bytes());
            raw.extend_from_slice(&7u32.to_le_bytes());
            let padded = (name.len() + 4) / 4 * 4;
            raw.extend_from_slice(&(padded as u32).to_le_bytes());
            raw.extend_from_slice(name.as_bytes());
            raw.resize(raw.len() + (padded - name.len()), 0);
        }
        raw.extend_from_slice(&[0u8; 5]); // truncated tail
        let events = inotify_parse_events(&raw);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind(), "create");
        assert_eq!(events[0].name_len, 5);
        let (counts, overflow) = inotify_batch(&events);
        assert!(overflow);
        assert_eq!(counts.get("overflow"), Some(&1));

        let dir = temp_dir("inotify");
        let rows = inotify_watch_proof(&dir, 3000).unwrap();
        assert!(rows[0].starts_with("inotify-watch:"), "{rows:?}");
        #[cfg(target_os = "linux")]
        assert!(rows[0].contains("real inotify"), "{rows:?}");
        assert!(rows[1].contains("rescan-required=true"), "{rows:?}");
        assert!(rows[2].starts_with("inotify-fallback:"), "{rows:?}");
        assert!(rows.iter().all(|r| !r.contains("alpha.txt")), "{rows:?}");
        let counts = inotify_watch_counts(&dir);
        assert!(counts[0].contains("live="), "{counts:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(INOTIFY_STATE_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let journal = std::fs::read_to_string(dir.join(crate::host_exec::JOURNAL_FILE)).unwrap();
        assert!(journal.contains("indexer-inotify|proof|"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_dbus_signals_rules_fixtures_owner() {
        let ok = dbus_validate_match_rule(
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',path='/org/freedesktop/DBus'",
        )
        .unwrap();
        assert_eq!(ok.member, "NameOwnerChanged");
        for bad in [
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',eavesdrop='true'",
            "type='method_call',interface='org.freedesktop.login1.Manager',member='Reboot'",
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0path='/org/'",
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',path='/org/example'",
            "type=signal,interface='org.freedesktop.DBus',member='NameOwnerChanged'",
        ] {
            assert!(dbus_validate_match_rule(bad).is_err(), "{bad}");
        }
        let mut model = SubscriptionModel::default();
        model
            .subscribe("type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'")
            .unwrap();
        assert!(model
            .subscribe("type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'")
            .is_err());
        assert!(model.delivers(
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            "/org/freedesktop/login1"
        ));
        assert!(!model.delivers(
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "/org/freedesktop/DBus"
        ));
        model
            .unsubscribe("type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'")
            .unwrap();
        assert!(model
            .unsubscribe("type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'")
            .is_err());

        let fixture = dbus_fixture_properties_changed(40);
        let msg = dbus_wire::parse_message(&fixture).unwrap();
        assert_eq!(msg.signature, "sa{sv}as");
        let (interface, changed, invalidated) =
            dbus_parse_properties_changed(&msg.body, msg.body_offset).unwrap();
        assert_eq!(interface, "org.freedesktop.login1.Manager");
        assert_eq!(changed.len(), 2);
        assert!(changed
            .iter()
            .any(|(n, v)| n == "IdleHint" && *v == host_next::DbusVariant::Bool(true)));
        assert_eq!(invalidated, 1);
        for cut in 0..fixture.len() {
            if let Some(msg) = dbus_wire::parse_message(&fixture[..cut]) {
                let _ = dbus_parse_properties_changed(&msg.body, msg.body_offset);
            }
        }

        let owner = dbus_fixture_name_owner_changed(41, "org.freedesktop.login1", "", ":1.42");
        let msg = dbus_wire::parse_message(&owner).unwrap();
        let (name, had_old, has_new) =
            dbus_parse_name_owner_changed(&msg.body, msg.body_offset).unwrap();
        assert_eq!(name, "org.freedesktop.login1");
        assert_eq!(owner_change_kind(had_old, has_new), "appeared");
        assert_eq!(owner_change_kind(true, false), "vanished");
        assert_eq!(owner_change_kind(true, true), "changed-owner");

        let dir = temp_dir("dbus-signals");
        let rows = dbus_signals_rows(&dir, &|_| None, 3100);
        assert!(rows[0].contains("5 allowlisted"), "{rows:?}");
        assert!(rows[0].contains("5 of 5"), "{rows:?}");
        assert!(rows[1].contains("2 changed"), "{rows:?}");
        assert!(
            rows.iter().any(|r| r.starts_with("dbus-live:unavailable")),
            "{rows:?}"
        );
        assert!(rows.iter().all(|r| !r.contains(":1.42")), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_wayland_xdg_configure_scale_clipboard() {
        let mut surface = XdgSurfaceModel::default();
        surface.configure(10, 1280, 720).unwrap();
        assert!(surface.ack(9).is_err());
        surface.ack(10).unwrap();
        assert!(surface.ack(10).is_err());
        assert!(surface.configure(10, 800, 600).is_err());
        assert!(surface.mapped());
        surface.configure(11, 0, 0).unwrap();
        assert!(!surface.mapped());
        surface.ack(11).unwrap();
        assert_eq!(fractional_scale_logical(120, 1920, 1080), Ok((1920, 1080)));
        assert_eq!(fractional_scale_logical(180, 2560, 1440), Ok((1707, 960)));
        assert!(fractional_scale_logical(0, 100, 100).is_err());
        assert!(fractional_scale_logical(481, 100, 100).is_err());

        let mut offer = ClipboardOfferModel::default();
        offer.offer("text/plain").unwrap();
        offer.offer("application/x-custom").unwrap();
        assert_eq!(offer.accept("text/plain", 128), Ok(128));
        assert!(offer.accept("application/x-custom", 1).is_err());
        assert!(offer.accept("image/png", 1).is_err()); // not offered
        offer.offer("image/png").unwrap();
        assert!(offer.accept("image/png", CLIPBOARD_MAX_BYTES + 1).is_err());

        let dir = temp_dir("wayland-xdg");
        let rows = wayland_xdg_rows(&dir, &|_| None, 3200);
        assert!(rows[0].contains("2560x1440"), "{rows:?}");
        assert!(rows[0].contains("pong=true"), "{rows:?}");
        assert!(rows[1].contains("mapped=true"), "{rows:?}");
        assert!(rows[2].contains("1707x960"), "{rows:?}");
        assert!(
            rows.iter()
                .any(|r| r.starts_with("wayland-live:unavailable")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_wasm_interp_fuel_gate_traps() {
        let add = wasm_interpret(&wasm_first_party_module("add"), 1000).unwrap();
        assert_eq!(add.result, Some(42));
        let capability = wasm_interpret(&wasm_first_party_module("capability"), 1000).unwrap();
        assert_eq!(capability.result, Some(7));
        assert_eq!(capability.capability_calls, vec!["panel_log"]);
        assert_eq!(
            wasm_interpret(&wasm_first_party_module("denied"), 1000),
            Err(WasmTrap::CapabilityDenied("announce".to_string()))
        );
        assert_eq!(
            wasm_interpret(&wasm_first_party_module("loop-fuel"), 50),
            Err(WasmTrap::OutOfFuel)
        );
        let looped = wasm_interpret(&wasm_first_party_module("loop-fuel"), 100_000).unwrap();
        assert_eq!(looped.result, Some(200));
        assert_eq!(
            wasm_interpret(&wasm_first_party_module("grow"), 1000),
            Err(WasmTrap::MemoryCap)
        );
        assert_eq!(
            wasm_interpret(&wasm_first_party_module("trap"), 1000),
            Err(WasmTrap::Unreachable)
        );
        // Valid but not first-party: never executes.
        assert_eq!(
            wasm_interpret(&host_next::wasm_test_module("good"), 1000),
            Err(WasmTrap::NotFirstParty)
        );
        assert_eq!(
            wasm_interpret(b"not wasm", 1000),
            Err(WasmTrap::NotFirstParty)
        );

        let dir = temp_dir("wasm-interp");
        let rows = wasm_interp_proof(&dir, 3300).unwrap();
        assert!(rows[0].contains("result=42"), "{rows:?}");
        assert!(rows[1].contains("capability-denied:announce"), "{rows:?}");
        assert!(rows[2].contains("out-of-fuel"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("ext-runtime/interp-audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_ipp_localhost_roundtrip_transitions_groups() {
        let (status, sent, attrs) = ipp_localhost_roundtrip().unwrap();
        assert_eq!(status, 200);
        assert!(sent > 0);
        assert_eq!(attrs, 10);
        let groups = ipp_group_counts(&ipp_fixture_response2()).unwrap();
        assert_eq!(groups.len(), 4);
        assert_eq!(groups[1], (0x04, 4, 5)); // printer group + extra value
        assert!(ipp_group_counts(&[0u8; 4]).is_err());
        assert!(printer_transition(3, 4).is_ok());
        assert!(printer_transition(5, 4).is_err());
        assert!(printer_transition(9, 3).is_err());
        assert!(job_transition(3, 4).is_ok());
        assert!(job_transition(4, 3).is_ok());
        assert!(job_transition(9, 3).is_err());
        assert!(job_transition(8, 5).is_err());

        let dir = temp_dir("ipp-localhost");
        let rows = ipp_localhost_rows(&dir, 3400);
        assert!(rows[0].contains("127.0.0.1 ephemeral"), "{rows:?}");
        assert!(rows[0].contains("HTTP 200"), "{rows:?}");
        assert!(
            rows.iter().all(|r| !r.contains("FixturePrinter")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_session_lockseat_fd_idle_seat_lock() {
        let mut model = InhibitorFdModel::default();
        let fd = model.take("sleep", "block", 100).unwrap();
        let dup = model.dup(fd).unwrap();
        assert_eq!(model.decision("sleep", 100), "blocked");
        assert!(model.close(fd));
        assert_eq!(model.decision("sleep", 100), "blocked");
        assert!(model.close(dup));
        assert_eq!(model.decision("sleep", 100), "allowed");
        assert!(!model.close(fd));
        let delay = model.take("idle", "delay", 100).unwrap();
        assert_eq!(model.decision("idle", 102), "delayed");
        assert_eq!(
            model.decision("idle", 100 + INHIBITOR_DELAY_TIMEOUT_SECS),
            "allowed"
        );
        assert!(model.close(delay));
        assert!(model.take("reboot", "block", 0).is_err());
        assert!(model.take("sleep", "force", 0).is_err());

        assert_eq!(idle_action_model(0, 240, 300, false), "active");
        assert_eq!(
            idle_action_model(240, 240, 300, false),
            "warning-would-show"
        );
        assert_eq!(idle_action_model(300, 240, 300, false), "action-would-run");
        assert_eq!(idle_action_model(9999, 240, 300, true), "inhibited");

        let mut seats = SeatModel::from_fixture(SEAT_FIXTURE);
        assert_eq!(seats.seats.len(), 2);
        assert_eq!(seats.attach("seat1", "pointer"), Ok(1));
        assert_eq!(seats.detach("seat0", "display"), Ok(1));
        assert!(seats.attach("seat9", "pointer").is_err());
        assert!(seats.attach("seat0", "printer").is_err());
        assert!(seats.detach("seat1", "audio").is_err());

        let mut lock = SessionLockState::Unlocked;
        for event in ["lock-request", "lock-complete"] {
            lock = session_lock_advance(lock, event).unwrap();
        }
        assert_eq!(lock, SessionLockState::Locked);
        assert!(session_lock_advance(lock, "lock-request").is_err());
        assert!(session_lock_advance(SessionLockState::Unlocked, "unlock-complete").is_err());

        let dir = temp_dir("lockseat");
        let rows = session_lockseat_rows(&dir, 3500).unwrap();
        assert!(rows[0].starts_with("session-lockseat:"), "{rows:?}");
        assert!(rows[2].contains("2 seats"), "{rows:?}");
        assert!(rows[3].contains("Unlocked"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_a11y_events_text_action() {
        let events = parse_atspi_events(ATSPI_EVENT_FIXTURE);
        assert_eq!(events.len(), 8);
        let (kept, coalesced) = atspi_coalesce(&events, 250);
        assert_eq!(coalesced, 3); // 2 focus bursts + 1 duplicate state
        assert_eq!(kept.len(), 5);
        assert_eq!(kept.iter().filter(|e| e.kind == "focus").count(), 2);
        let mut text = AtSpiTextModel {
            character_count: 20,
            ..Default::default()
        };
        text.set_caret(20).unwrap();
        assert!(text.set_caret(21).is_err());
        text.add_selection(2, 5).unwrap();
        assert_eq!(text.selected_chars(), 3);
        assert!(text.add_selection(5, 2).is_err());
        assert_eq!(AtSpiTextModel::word_range_at(&[5, 4, 7], 6), Some((6, 10)));
        assert_eq!(AtSpiTextModel::word_range_at(&[5], 99), None);
        assert!(atspi_action_plan(&["click"], "click").is_ok());
        assert!(atspi_action_plan(&["click"], "delete").is_err());

        let dir = temp_dir("a11y-events");
        let rows = a11y_events_rows(&dir, 3600).unwrap();
        assert!(
            rows[0].contains("8 fixture events, 5 kept, 3 coalesced"),
            "{rows:?}"
        );
        assert!(rows[1].contains("128 chars, caret 42"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_kiosk_gate_ime_exit_gesture() {
        let registry = KioskRegistry::from_text(
            "crabby.kiosk-demo=assigned\ncrabby.files=allowed\ncrabby.terminal=blocked\nbad line\nx=unknown-class\n",
        );
        assert_eq!(registry.apps.len(), 3);
        assert_eq!(registry.gate("crabby.kiosk-demo").0, "allow");
        assert_eq!(registry.gate("crabby.files").0, "allow");
        assert_eq!(registry.gate("crabby.terminal").0, "deny");
        assert_eq!(registry.gate("org.example.unknown").0, "deny");
        assert_eq!(KioskRegistry::from_text(&registry.to_text()).apps.len(), 3);

        let mut ime = ImeCommitModel::default();
        ime.compose(4).unwrap();
        ime.set_candidates(&[3, 5, 4]).unwrap();
        ime.select_next();
        ime.select_next();
        ime.select_next(); // wraps to first
        assert_eq!(ime.commit(), Ok(3));
        assert_eq!(ime.composition_len, 0);
        assert!(ime.commit().is_err());
        ime.compose(6).unwrap();
        ime.cancel();
        assert_eq!(ime.cancelled_total, 6);
        assert!(ime.compose(9999).is_err());

        let sequence = ["top-left", "top-right", "bottom-right", "bottom-left"];
        assert!(exit_gesture_model(&sequence, 1200, 4000).is_ok());
        assert!(exit_gesture_model(&sequence, 100, 400).is_err());
        assert!(exit_gesture_model(&sequence, 1200, 60_000).is_err());
        assert!(exit_gesture_model(&["top-left"], 1200, 4000).is_err());

        let dir = temp_dir("kiosk-gate");
        let rows = kiosk_gate_proof(&dir, 3700).unwrap();
        assert!(rows[0].contains("terminal:deny"), "{rows:?}");
        assert!(rows[1].contains("committed 5 chars"), "{rows:?}");
        assert!(rows[2].contains("valid=true"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("kiosk-gate/registry.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next32_agent_assess5_plan_only() {
        for op in [
            "indexer-inotify-plan",
            "dbus-signals-plan",
            "wayland-xdg-plan",
            "wasm-interp-plan",
            "ipp-localhost-plan",
            "session-lockseat-plan",
            "a11y-events-plan",
            "kiosk-gate-plan",
        ] {
            let rows = agent_assess5(op).unwrap().unwrap();
            assert!(rows[0].starts_with("assess:"), "{op}");
        }
        for op in [
            "indexer-inotify-start",
            "dbus-subscribe",
            "dbus-addmatch",
            "wayland-ack",
            "wayland-clipboard-read",
            "wasm-run",
            "wasm-execute",
            "ipp-print",
            "ipp-cancel",
            "session-lock",
            "session-unlock",
            "seat-attach",
            "a11y-do-action",
            "a11y-inject",
            "kiosk-launch",
            "kiosk-exit",
            "ime-commit",
            "power-off",
            "unlock",
        ] {
            assert!(agent_assess5(op).is_none(), "{op} must not assess");
        }
    }
}
