//! Session persistence + workspace overview for the WM model.
//!
//! The shell could switch workspaces and Alt-Tab, but nothing
//! survived a shell restart: workspace names/layouts, window
//! placement, MRU and focus were rebuilt from scratch. This
//! module serializes the model (workspaces, monitors, windows,
//! focus/MRU/z-order, focus policy, layout config) to a
//! tolerant tab-separated text format and restores it with
//! repair: duplicate ids, dangling workspace/monitor/focus
//! references and garbled lines are dropped or re-homed and
//! reported, never panicked on and never half-applied.
//!
//! Honest limit: this restores the *model*. Real windows are
//! re-matched by the host (EWMH sync / compositor) after
//! restore; a restored window whose app is gone is a model
//! entry the next sync removes, exactly like a stale EWMH row.
//! Window titles/apps are stored because the model needs them;
//! no window contents ever are.

use std::path::Path;

use crate::model::{
    FocusPolicy, Geo, LayoutConfig, LayoutKind, Monitor, Placement, SnapZone, Window, WindowState,
    Wm, Workspace, MAX_WORKSPACES,
};
use crate::shell::{
    sanitize_display_text, MAX_APP_CHARS, MAX_COORDINATE, MAX_MONITOR_NAME_CHARS, MAX_TITLE_CHARS,
    MAX_WORKSPACE_NAME_CHARS,
};

/// Bounds on restored state: a session file is untrusted input,
/// so entry counts are capped well above any real desktop
/// rather than letting a hostile file force unbounded memory.
pub const MAX_RESTORED_MONITORS: usize = 16;
pub const MAX_RESTORED_WINDOWS: usize = 1024;

pub const WM_SESSION_HEADER: &str = "crabby-wm-session\t1";

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(c),
        }
    }
    out
}

fn unesc(s: &str) -> Option<String> {
    // Strict canonical form: the serializer only emits
    // %25/%09/%0A/%0D (uppercase) and leaves other Unicode
    // raw. Anything else — invalid UTF-8 percent bytes,
    // lowercase or non-canonical escapes, a bare `%` — is
    // not a name this writer produced; the line refuses
    // instead of lossy-repairing into an aliased label that
    // can restore "clean".
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(match hex {
                "25" => b'%',
                "09" => b'\t',
                "0A" => b'\n',
                "0D" => b'\r',
                _ => return None,
            });
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    (esc(&decoded) == s).then_some(decoded)
}

/// Canonical restored id: decimal, no sign/leading zero,
/// never 0 (the missing-monitor sentinel) and never near
/// u64::MAX, where the allocator would saturate and hand
/// the same live id out again.
fn parse_id(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u64>()
        .ok()
        .filter(|id| *id > 0 && *id < u64::MAX - 1_000_000)
}

fn canon_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

fn canon_i32(s: &str) -> Option<i32> {
    canon_i64(s).and_then(|v| i32::try_from(v).ok())
}

fn canon_u32(s: &str) -> Option<u32> {
    canon_i64(s).and_then(|v| u32::try_from(v).ok())
}

fn canon_usize(s: &str) -> Option<usize> {
    canon_i64(s).and_then(|v| usize::try_from(v).ok())
}

/// Exact bool tag as written; anything else drops the record
/// instead of silently reading as false.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn state_tag(s: WindowState) -> &'static str {
    match s {
        WindowState::Normal => "normal",
        WindowState::Minimized => "minimized",
        WindowState::Maximized => "maximized",
        WindowState::Fullscreen => "fullscreen",
    }
}

fn parse_state(s: &str) -> Option<WindowState> {
    match s {
        "normal" => Some(WindowState::Normal),
        "minimized" => Some(WindowState::Minimized),
        "maximized" => Some(WindowState::Maximized),
        "fullscreen" => Some(WindowState::Fullscreen),
        _ => None,
    }
}

fn zone_tag(z: SnapZone) -> &'static str {
    match z {
        SnapZone::LeftHalf => "left-half",
        SnapZone::RightHalf => "right-half",
        SnapZone::TopHalf => "top-half",
        SnapZone::BottomHalf => "bottom-half",
        SnapZone::TopLeft => "top-left",
        SnapZone::TopRight => "top-right",
        SnapZone::BottomLeft => "bottom-left",
        SnapZone::BottomRight => "bottom-right",
        SnapZone::LeftThird => "left-third",
        SnapZone::CenterThird => "center-third",
        SnapZone::RightThird => "right-third",
        SnapZone::LeftTwoThirds => "left-two-thirds",
        SnapZone::RightTwoThirds => "right-two-thirds",
        SnapZone::Center => "center",
        SnapZone::Maximize => "maximize",
    }
}

fn parse_zone(s: &str) -> Option<SnapZone> {
    Some(match s {
        "left-half" => SnapZone::LeftHalf,
        "right-half" => SnapZone::RightHalf,
        "top-half" => SnapZone::TopHalf,
        "bottom-half" => SnapZone::BottomHalf,
        "top-left" => SnapZone::TopLeft,
        "top-right" => SnapZone::TopRight,
        "bottom-left" => SnapZone::BottomLeft,
        "bottom-right" => SnapZone::BottomRight,
        "left-third" => SnapZone::LeftThird,
        "center-third" => SnapZone::CenterThird,
        "right-third" => SnapZone::RightThird,
        "left-two-thirds" => SnapZone::LeftTwoThirds,
        "right-two-thirds" => SnapZone::RightTwoThirds,
        "center" => SnapZone::Center,
        "maximize" => SnapZone::Maximize,
        _ => return None,
    })
}

fn placement_tag(p: Placement) -> String {
    match p {
        Placement::Tiled => "tiled".into(),
        Placement::Floating => "floating".into(),
        Placement::Snapped(z) => format!("snapped:{}", zone_tag(z)),
    }
}

fn parse_placement(s: &str) -> Option<Placement> {
    match s {
        "tiled" => Some(Placement::Tiled),
        "floating" => Some(Placement::Floating),
        _ => s
            .strip_prefix("snapped:")
            .and_then(parse_zone)
            .map(Placement::Snapped),
    }
}

fn policy_tag(p: FocusPolicy) -> &'static str {
    match p {
        FocusPolicy::ClickToFocus => "click",
        FocusPolicy::FollowsMouse => "follows",
        FocusPolicy::Sloppy => "sloppy",
        FocusPolicy::FollowsMouseDelayed => "delayed",
    }
}

fn parse_policy(s: &str) -> Option<FocusPolicy> {
    match s {
        "click" => Some(FocusPolicy::ClickToFocus),
        "follows" => Some(FocusPolicy::FollowsMouse),
        "sloppy" => Some(FocusPolicy::Sloppy),
        "delayed" => Some(FocusPolicy::FollowsMouseDelayed),
        _ => None,
    }
}

fn geo_fields(g: Geo) -> String {
    format!("{}\t{}\t{}\t{}", g.x, g.y, g.w, g.h)
}

fn parse_geo(parts: &[&str]) -> Option<Geo> {
    if parts.len() != 4 {
        return None;
    }
    Some(Geo::new(
        canon_i32(parts[0])?,
        canon_i32(parts[1])?,
        canon_i32(parts[2])?,
        canon_i32(parts[3])?,
    ))
}

fn bool_tag(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

/// Serialize the whole WM model. Deterministic order
/// (workspaces, monitors, windows, then focus/MRU/z) so a
/// save/load/save cycle is byte-stable.
pub fn serialize_wm(wm: &Wm) -> String {
    let mut out = String::from(WM_SESSION_HEADER);
    out.push('\n');
    out.push_str(&format!(
        "policy\t{}\nlayout\t{}\t{}\t{}\t{}\n",
        policy_tag(wm.focus_policy),
        wm.layout_cfg.gap,
        wm.layout_cfg.outer_gap,
        wm.layout_cfg.master_ratio_milli,
        wm.layout_cfg.master_count
    ));
    for ws in &wm.workspaces {
        out.push_str(&format!(
            "workspace\t{}\t{}\t{}\n",
            ws.id,
            esc(&ws.name),
            ws.layout.label()
        ));
    }
    for m in &wm.monitors {
        out.push_str(&format!(
            "monitor\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            m.id,
            esc(&m.name),
            geo_fields(m.rect),
            geo_fields(m.work_area),
            m.scale_milli,
            bool_tag(m.primary),
            m.workspace
        ));
    }
    for w in &wm.windows {
        out.push_str(&format!(
            "window\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            w.id,
            esc(&w.title),
            esc(&w.app),
            w.workspace,
            w.monitor,
            state_tag(w.state),
            state_tag(w.prev_state),
            placement_tag(w.placement),
            geo_fields(w.rect),
            geo_fields(w.restore_rect),
            w.min_w,
            w.min_h,
            bool_tag(w.always_on_top),
            bool_tag(w.sticky),
            bool_tag(w.urgent)
        ));
    }
    if let Some(f) = wm.focused {
        out.push_str(&format!("focused\t{f}\n"));
    }
    let ids = |v: &[u64]| {
        v.iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    out.push_str(&format!("mru\t{}\nz\t{}\n", ids(&wm.mru), ids(&wm.z_order)));
    out
}

/// What restore had to repair, for the status line / log.
/// Empty means a clean restore.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub dropped_lines: usize,
    pub duplicate_ids: usize,
    pub rehomed_windows: usize,
    pub dropped_refs: usize,
    /// Values that had to be clamped/sanitised to be usable,
    /// and duplicate singleton lines that were ignored.
    pub clamped_values: usize,
}

impl RestoreReport {
    pub fn is_clean(&self) -> bool {
        *self == RestoreReport::default()
    }
    pub fn summary(&self) -> String {
        if self.is_clean() {
            return "session restored cleanly".into();
        }
        format!(
            "session restored with repairs: {} garbled lines dropped, {} duplicate ids, \
             {} windows re-homed, {} dangling references dropped, {} values clamped",
            self.dropped_lines,
            self.duplicate_ids,
            self.rehomed_windows,
            self.dropped_refs,
            self.clamped_values
        )
    }
}

/// Restore a WM model from `serialize_wm` text. A missing or
/// foreign header yields a fresh default model plus a report
/// counting the input as dropped (never a half-applied file).
pub fn deserialize_wm(text: &str) -> (Wm, RestoreReport) {
    let mut report = RestoreReport::default();
    // Exact writer framing (proof170): LF lines, final LF, no
    // blank lines; plus proof12 size cap. Refuse whole
    // instead of lines() repairing into a clean restore.
    if text.len() as u64 > MAX_SESSION_BYTES
        || (!text.is_empty()
            && (text.contains('\r') || !text.ends_with('\n') || text.contains("\n\n")))
    {
        report.dropped_lines = text.lines().count();
        return (Wm::new(), report);
    }
    let mut lines = text.lines();
    match lines.next() {
        Some(h) if h == WM_SESSION_HEADER => {}
        _ => {
            report.dropped_lines = text.lines().count();
            return (Wm::new(), report);
        }
    }
    let mut wm = Wm::new();
    wm.windows.clear();
    wm.workspaces.clear();
    wm.monitors.clear();
    wm.focused = None;
    wm.mru.clear();
    wm.z_order.clear();

    let mut focused: Option<u64> = None;
    let mut mru: Vec<u64> = Vec::new();
    let mut z: Vec<u64> = Vec::new();
    let mut seen_singletons: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_any_singletons: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Singleton records: first wins; an appended duplicate must
    // not override policy/layout/focus/order, and is counted.
    let mut seen_singleton: Vec<&str> = Vec::new();

    let all_lines: Vec<&str> = lines.collect();
    if all_lines.len() > 8192 {
        // Truncation is a repair, never clean (proof14).
        report.dropped_lines += all_lines.len() - 8192;
    }
    // Raw CR never appears in serializer output (fields
    // escape it): a CRLF file is a repair, not clean
    // (proof19).
    report.clamped_values += text.matches('\r').count();
    for line in all_lines.into_iter().take(8192) {
        if line.is_empty() {
            // Blank lines are not serializer output either.
            report.dropped_lines += 1;
            continue;
        }
        if line.len() > 8192 {
            report.dropped_lines += 1;
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        // Duplicate singleton lines: first *valid* wins
        // (proof19), later ones are counted as repairs
        // instead of silently winning. A garbage first
        // line must not claim the slot and block the valid
        // value behind it.
        if let Some(key) = parts.first().copied() {
            if matches!(key, "policy" | "layout" | "focused" | "mru" | "z") {
                seen_any_singletons.insert(key);
                let valid = match key {
                    "policy" => parts.len() == 2 && parse_policy(parts[1]).is_some(),
                    "layout" => {
                        parts.len() == 5
                            && canon_i32(parts[1]).is_some()
                            && canon_i32(parts[2]).is_some()
                            && canon_u32(parts[3]).is_some()
                            && canon_usize(parts[4]).is_some()
                    }
                    "focused" => parts.len() == 2 && parse_id(parts[1]).is_some(),
                    _ => parts.len() == 2 && parse_ids(parts[1]).is_some(),
                };
                if valid && !seen_singletons.insert(key) {
                    // Counted in both buckets (main): proof7
                    // tracked ignored duplicates as
                    // clamped/repaired, main as dropped lines.
                    report.clamped_values += 1;
                    report.dropped_lines += 1;
                    continue;
                }
            }
        }
        match parts.first().copied() {
            Some("policy") if parts.len() == 2 => {
                if seen_singleton.contains(&"policy") {
                    report.dropped_lines += 1;
                } else {
                    match parse_policy(parts[1]) {
                        Some(p) => {
                            seen_singleton.push("policy");
                            wm.focus_policy = p;
                        }
                        None => report.dropped_lines += 1,
                    }
                }
            }
            Some("layout") if parts.len() == 5 => {
                let parsed = (
                    canon_i32(parts[1]),
                    canon_i32(parts[2]),
                    canon_u32(parts[3]),
                    canon_usize(parts[4]),
                );
                if seen_singleton.contains(&"layout") {
                    report.dropped_lines += 1;
                } else if let (Some(gap), Some(outer), Some(ratio), Some(count)) = parsed {
                    seen_singleton.push("layout");
                    if !(0..=64).contains(&gap)
                        || !(0..=64).contains(&outer)
                        || !(100..=900).contains(&ratio)
                        || !(1..=8).contains(&count)
                    {
                        report.clamped_values += 1;
                    }
                    wm.layout_cfg = LayoutConfig {
                        gap: gap.clamp(0, 64),
                        outer_gap: outer.clamp(0, 64),
                        master_ratio_milli: ratio.clamp(100, 900),
                        master_count: count.clamp(1, 8),
                    };
                } else {
                    report.dropped_lines += 1;
                }
            }
            Some("workspace") if parts.len() == 4 => {
                let (Some(id), Some(layout), Some(raw_name)) = (
                    parse_id(parts[1]),
                    LayoutKind::from_label(parts[3]).filter(|l| l.label() == parts[3]),
                    unesc(parts[2]),
                ) else {
                    report.dropped_lines += 1;
                    continue;
                };
                if wm.workspaces.len() >= MAX_WORKSPACES {
                    report.dropped_lines += 1;
                    continue;
                }
                if wm.workspaces.iter().any(|w| w.id == id) {
                    report.duplicate_ids += 1;
                    continue;
                }
                let name = sanitize_display_text(&raw_name, MAX_WORKSPACE_NAME_CHARS);
                if name != raw_name || name.is_empty() {
                    report.clamped_values += 1;
                }
                wm.workspaces.push(Workspace {
                    id,
                    name: if name.is_empty() {
                        format!("{}", wm.workspaces.len() + 1)
                    } else {
                        name
                    },
                    layout,
                });
            }
            Some("monitor") if parts.len() == 14 => {
                let parsed = (
                    parse_id(parts[1]),
                    unesc(parts[2]),
                    parse_geo(&parts[3..7]),
                    parse_geo(&parts[7..11]),
                    canon_u32(parts[11]),
                    parse_bool(parts[12]),
                    parse_id(parts[13]),
                );
                let (
                    Some(id),
                    Some(raw_name),
                    Some(rect),
                    Some(work),
                    Some(scale),
                    Some(primary),
                    Some(ws),
                ) = parsed
                else {
                    report.dropped_lines += 1;
                    continue;
                };
                if wm.monitors.len() >= MAX_RESTORED_MONITORS {
                    report.dropped_lines += 1;
                    continue;
                }
                if wm.monitors.iter().any(|m| m.id == id) {
                    report.duplicate_ids += 1;
                    continue;
                }
                let name = sanitize_display_text(&raw_name, MAX_MONITOR_NAME_CHARS);
                if name != raw_name || name.is_empty() {
                    report.clamped_values += 1;
                }
                if rect.sanitized() != rect || work.sanitized() != work {
                    report.clamped_values += 1;
                }
                if scale.clamp(250, 4000) != scale {
                    report.clamped_values += 1;
                }
                if !matches!(parts[12], "0" | "1") {
                    report.clamped_values += 1;
                }
                wm.monitors.push(Monitor {
                    id,
                    name: if name.is_empty() {
                        "Display".into()
                    } else {
                        name
                    },
                    rect: rect.sanitized(),
                    work_area: work.sanitized(),
                    scale_milli: scale.clamp(250, 4000),
                    primary,
                    workspace: ws,
                });
            }
            Some("window") if parts.len() == 22 => {
                let parsed = (
                    parse_id(parts[1]),
                    unesc(parts[2]),
                    unesc(parts[3]),
                    parse_id(parts[4]),
                    parse_id(parts[5]),
                    parse_state(parts[6]),
                    parse_state(parts[7]),
                    parse_placement(parts[8]),
                    parse_geo(&parts[9..13]),
                    parse_geo(&parts[13..17]),
                    canon_i32(parts[17]),
                    canon_i32(parts[18]),
                    parse_bool(parts[19]),
                    parse_bool(parts[20]),
                    parse_bool(parts[21]),
                );
                let (
                    Some(id),
                    Some(raw_title),
                    Some(raw_app),
                    Some(ws),
                    Some(mon),
                    Some(state),
                    Some(prev),
                    Some(placement),
                    Some(rect),
                    Some(restore),
                    Some(min_w),
                    Some(min_h),
                    Some(always_on_top),
                    Some(sticky),
                    Some(urgent),
                ) = parsed
                else {
                    report.dropped_lines += 1;
                    continue;
                };
                if wm.windows.len() >= MAX_RESTORED_WINDOWS {
                    report.dropped_lines += 1;
                    continue;
                }
                if wm.windows.iter().any(|w| w.id == id) {
                    report.duplicate_ids += 1;
                    continue;
                }
                let title = sanitize_display_text(&raw_title, MAX_TITLE_CHARS);
                let app = sanitize_display_text(&raw_app, MAX_APP_CHARS);
                if title != raw_title || app != raw_app {
                    report.clamped_values += 1;
                }
                if rect.sanitized() != rect || restore.sanitized() != restore {
                    report.clamped_values += 1;
                }
                if min_w.clamp(0, MAX_COORDINATE) != min_w
                    || min_h.clamp(0, MAX_COORDINATE) != min_h
                {
                    report.clamped_values += 1;
                }
                if prev == WindowState::Minimized {
                    report.clamped_values += 1;
                }
                for b in [parts[19], parts[20], parts[21]] {
                    if !matches!(b, "0" | "1") {
                        report.clamped_values += 1;
                    }
                }
                wm.windows.push(Window {
                    id,
                    title,
                    app,
                    workspace: ws,
                    monitor: mon,
                    state,
                    // Restoring into Minimized is never valid.
                    prev_state: if prev == WindowState::Minimized {
                        WindowState::Normal
                    } else {
                        prev
                    },
                    placement,
                    rect: rect.sanitized(),
                    restore_rect: restore.sanitized(),
                    min_w: min_w.clamp(0, MAX_COORDINATE),
                    min_h: min_h.clamp(0, MAX_COORDINATE),
                    always_on_top,
                    sticky,
                    urgent,
                });
            }
            Some("focused") if parts.len() == 2 => {
                if seen_singleton.contains(&"focused") {
                    report.dropped_lines += 1;
                } else {
                    match parse_id(parts[1]) {
                        Some(id) => {
                            seen_singleton.push("focused");
                            focused = Some(id);
                        }
                        None => report.dropped_lines += 1,
                    }
                }
            }
            Some("mru") if parts.len() == 2 => {
                if seen_singleton.contains(&"mru") {
                    report.dropped_lines += 1;
                } else {
                    match parse_ids(parts[1]) {
                        Some(ids) => {
                            seen_singleton.push("mru");
                            mru = ids;
                        }
                        None => report.dropped_lines += 1,
                    }
                }
            }
            Some("z") if parts.len() == 2 => {
                if seen_singleton.contains(&"z") {
                    report.dropped_lines += 1;
                } else {
                    match parse_ids(parts[1]) {
                        Some(ids) => {
                            seen_singleton.push("z");
                            z = ids;
                        }
                        None => report.dropped_lines += 1,
                    }
                }
            }
            _ => report.dropped_lines += 1,
        }
    }

    // The serializer always emits policy/layout/mru/z; a
    // missing singleton is a truncated/damaged file, never a
    // clean restore just because defaults happen to match.
    // (`focused` is legitimately absent when nothing is focused.)
    for key in ["policy", "layout", "mru", "z"] {
        if !seen_any_singletons.contains(key) {
            report.dropped_lines += 1;
        }
    }
    // Repair: ids share one allocation space across kinds, so
    // an id used by two kinds is a collision even when each
    // kind is internally unique. Keep the first occurrence in
    // workspace -> monitor -> window order, drop later ones.
    {
        let mut seen: Vec<u64> = Vec::new();
        let mut keep = |id: u64, report: &mut RestoreReport| {
            if seen.contains(&id) {
                report.duplicate_ids += 1;
                false
            } else {
                seen.push(id);
                true
            }
        };
        wm.workspaces.retain(|w| keep(w.id, &mut report));
        wm.monitors.retain(|m| keep(m.id, &mut report));
        wm.windows.retain(|w| keep(w.id, &mut report));
    }
    // Repair: guarantee at least one workspace and monitor.
    // Fallback ids must not collide with restored ids (the old
    // fixed 1/2 could).
    let unused_id = |wm: &Wm| -> u64 {
        let mut candidate = 1u64;
        while wm.windows.iter().any(|w| w.id == candidate)
            || wm.workspaces.iter().any(|w| w.id == candidate)
            || wm.monitors.iter().any(|m| m.id == candidate)
        {
            candidate = candidate.saturating_add(1);
        }
        candidate
    };
    if wm.workspaces.is_empty() {
        let id = unused_id(&wm);
        wm.workspaces.push(Workspace {
            id,
            name: "1".into(),
            layout: LayoutKind::Floating,
        });
        report.rehomed_windows += 1;
    }
    if wm.monitors.is_empty() {
        let ws = wm.workspaces[0].id;
        let id = unused_id(&wm);
        wm.monitors.push(Monitor {
            id,
            name: "Primary display (model)".into(),
            rect: Geo::new(0, 0, 1920, 1080),
            work_area: Geo::new(0, 0, 1920, 1040),
            scale_milli: 1000,
            primary: true,
            workspace: ws,
        });
        report.rehomed_windows += 1;
    }
    // Exactly one primary monitor.
    let primaries = wm.monitors.iter().filter(|m| m.primary).count();
    if primaries != 1 {
        let mut first = true;
        for m in &mut wm.monitors {
            m.primary = first;
            first = false;
        }
        report.dropped_refs += 1;
    }
    let ws_ids: Vec<u64> = wm.workspaces.iter().map(|w| w.id).collect();
    let mon_ids: Vec<u64> = wm.monitors.iter().map(|m| m.id).collect();
    for m in &mut wm.monitors {
        if !ws_ids.contains(&m.workspace) {
            m.workspace = ws_ids[0];
            report.dropped_refs += 1;
        }
    }
    // A workspace is never shown on two monitors: later
    // monitors move to an unshown workspace when one exists.
    {
        let mut shown: Vec<u64> = Vec::new();
        for m in &mut wm.monitors {
            if shown.contains(&m.workspace) {
                if let Some(free) = ws_ids.iter().find(|id| !shown.contains(id)) {
                    m.workspace = *free;
                    report.dropped_refs += 1;
                } else {
                    // No free workspace: duplicate-shown stays,
                    // but it is damage, never a clean restore
                    // (proof21).
                    report.dropped_refs += 1;
                }
            }
            shown.push(m.workspace);
        }
    }
    for w in &mut wm.windows {
        if !ws_ids.contains(&w.workspace) {
            w.workspace = ws_ids[0];
            report.rehomed_windows += 1;
        }
        if !mon_ids.contains(&w.monitor) {
            w.monitor = mon_ids[0];
            report.rehomed_windows += 1;
        }
    }
    let win_ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
    let clean_ids = |ids: Vec<u64>, report: &mut RestoreReport| -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        for id in ids {
            if win_ids.contains(&id) && !out.contains(&id) {
                out.push(id);
            } else {
                report.dropped_refs += 1;
            }
        }
        out
    };
    wm.mru = clean_ids(mru, &mut report);
    wm.z_order = clean_ids(z, &mut report);
    // Every window appears in z-order (append missing on top)
    // and in the MRU. Each append is a repair and counted:
    // blanked/truncated mru/z lists while windows exist are
    // damage, never a clean restore.
    for id in &win_ids {
        if !wm.z_order.contains(id) {
            wm.z_order.push(*id);
            report.dropped_refs += 1;
        }
        if !wm.mru.contains(id) {
            wm.mru.push(*id);
            report.dropped_refs += 1;
        }
    }
    wm.focused = match focused {
        Some(id) if wm.window(id).is_some_and(|w| wm.is_visible(w)) => Some(id),
        Some(_) => {
            // Missing, minimized, or on a hidden workspace:
            // focus cannot rest there. Repair to the most
            // recent visible window (or none), counted.
            report.dropped_refs += 1;
            wm.mru
                .iter()
                .copied()
                .find(|id| wm.window(*id).is_some_and(|w| wm.is_visible(w)))
        }
        None => None,
    };
    if let Some(id) = wm.focused {
        if let Some(w) = wm.window_mut(id) {
            if w.urgent {
                // Focused+urgent is incoherent; clearing it is a
                // repair and must be counted (proof21).
                w.urgent = false;
                report.clamped_values += 1;
            }
        }
    }
    let max_id = wm
        .windows
        .iter()
        .map(|w| w.id)
        .chain(wm.workspaces.iter().map(|w| w.id))
        .chain(wm.monitors.iter().map(|m| m.id))
        .max()
        .unwrap_or(0);
    wm.ensure_next_id_above(max_id);
    (wm, report)
}

fn parse_ids(s: &str) -> Option<Vec<u64>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    // Bounded and strict (main): a bad/empty/non-canonical
    // token drops the whole record instead of being silently
    // skipped into a reordered MRU/z list; proof12 parse_id
    // also refuses 0 / near-u64::MAX allocator-poison ids.
    let parts: Vec<&str> = s.split(',').collect();
    if parts.len() > MAX_RESTORED_WINDOWS * 2 {
        return None;
    }
    parts.iter().map(|p| parse_id(p)).collect()
}

/// Cap on a session file (1024 windows with capped titles is
/// well under this); anything larger is planted/corrupt.
pub const MAX_SESSION_BYTES: u64 = 2 * 1024 * 1024;

pub fn save_wm(wm: &Wm, path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    // Never report success for a session load_wm would refuse
    // whole as oversized: check before touching the old file.
    let text = serialize_wm(wm);
    if text.len() as u64 > MAX_SESSION_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "serialized session is {} bytes, over the {MAX_SESSION_BYTES} load cap; refusing to save an unloadable session",
                text.len()
            ),
        ));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        // Refuse a symlinked config dir: the session file's
        // parent is our data dir, and create_dir_all + rename
        // through a link there writes the session wherever it
        // points, not where the caller named. Ancestors above
        // the config dir may legitimately be symlinks (macOS
        // /tmp -> /private/tmp, symlinked $HOME or
        // ~/.local/share), so the check is scoped to the
        // config dir itself; anything below it is the parent
        // of a deeper session path and is checked the same
        // way. Residual TOCTOU: the config dir could still be
        // swapped for a symlink between this check and the
        // rename by someone with write access to its parent;
        // the create-new temp + rename below at least never
        // follows a symlinked final file.
        if let Ok(md) = std::fs::symlink_metadata(parent) {
            if md.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("session parent {} is a symlink; refusing", parent.display()),
                ));
            }
        }
        std::fs::create_dir_all(parent)?;
    }
    // Unpredictable create-new temp (0600 on Unix): a
    // predictable `session.tmp` let a pre-planted symlink
    // redirect the write onto a victim file before rename.
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session".into());
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut last_err = None;
    for attempt in 0..16u32 {
        let tmp_name = format!(".{stem}.tmp-{}-{nonce}-{attempt}", std::process::id());
        let tmp = parent
            .map(|p| p.join(&tmp_name))
            .unwrap_or_else(|| std::path::PathBuf::from(&tmp_name));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let write = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                std::fs::rename(&tmp, path).inspect_err(|_| {
                    let _ = std::fs::remove_file(&tmp);
                })?;
                // Durability: fsync the parent so the rename
                // itself survives a crash, not just the bytes.
                #[cfg(unix)]
                if let Some(parent) = parent {
                    if let Ok(dir) = std::fs::File::open(parent) {
                        let _ = dir.sync_all();
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("could not create temp session file")))
}

pub fn load_wm(path: &Path) -> (Wm, RestoreReport) {
    // Bounded, no-follow, regular-file only: a planted huge
    // file or symlink/FIFO must not be slurped or block at
    // shell startup; oversized refuses whole (fresh default).
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let corrupt = || {
        (
            Wm::new(),
            RestoreReport {
                dropped_lines: 1,
                ..RestoreReport::default()
            },
        )
    };
    let mut file = match options.open(path) {
        Ok(f) => f,
        // Missing is a clean fresh start; any other open
        // failure is corrupt, not clean (proof14).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Wm::new(), RestoreReport::default());
        }
        Err(_) => return corrupt(),
    };
    match file.metadata() {
        Ok(md) if md.is_file() && md.len() <= MAX_SESSION_BYTES => {}
        _ => return corrupt(),
    }
    let mut buf = Vec::new();
    if file
        .by_ref()
        .take(MAX_SESSION_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_SESSION_BYTES
    {
        return corrupt();
    }
    match String::from_utf8(buf) {
        Ok(text) => deserialize_wm(&text),
        Err(_) => corrupt(),
    }
}

// ---------- workspace overview + Alt-Tab filtering ----------

/// One workspace card in the Task View / overview surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceCard {
    pub workspace: u64,
    pub name: String,
    pub layout: LayoutKind,
    pub window_count: usize,
    pub urgent_count: usize,
    pub focused_title: Option<String>,
    /// True when a monitor currently shows this workspace.
    pub active: bool,
}

pub fn workspace_overview(wm: &Wm) -> Vec<WorkspaceCard> {
    wm.workspaces
        .iter()
        .map(|ws| {
            let wins = wm.windows_on(ws.id);
            WorkspaceCard {
                workspace: ws.id,
                name: sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS),
                layout: ws.layout,
                window_count: wins.len(),
                urgent_count: wins.iter().filter(|w| w.urgent).count(),
                focused_title: wm
                    .focused
                    .and_then(|id| wm.window(id))
                    .filter(|w| w.workspace == ws.id)
                    .map(|w| sanitize_display_text(&w.title, crate::shell::MAX_LABEL_CHARS)),
                active: wm.monitors.iter().any(|m| m.workspace == ws.id),
            }
        })
        .collect()
}

/// Alt-Tab typeahead: filter MRU window ids by title/app
/// substring (case-insensitive), preserving MRU order. An
/// empty query returns the full MRU list.
pub fn alt_tab_filter(wm: &Wm, query: &str) -> Vec<u64> {
    // Cap the query: typeahead never needs more than a title.
    let q: String = sanitize_display_text(query, MAX_TITLE_CHARS).to_lowercase();
    // A non-empty raw query that sanitises empty (spoof-only)
    // matches nothing (proof24), not the full MRU.
    if q.is_empty() && !query.trim().is_empty() {
        return Vec::new();
    }
    // Forged MRU duplicates/dangling ids are one/no window
    // (proof23), and matching is against the sanitised
    // label the user actually sees.
    let mut seen = std::collections::HashSet::new();
    wm.mru
        .iter()
        .copied()
        .filter(|id| seen.insert(*id))
        .filter(|id| match wm.window(*id) {
            Some(w) => {
                q.is_empty()
                    || sanitize_display_text(&w.title, MAX_TITLE_CHARS)
                        .to_lowercase()
                        .contains(&q)
                    || sanitize_display_text(&w.app, MAX_TITLE_CHARS)
                        .to_lowercase()
                        .contains(&q)
            }
            None => false,
        })
        .collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_restore_report_counts_clamps_sanitise_and_bool_repairs() {
        let text = format!(
            "{WM_SESSION_HEADER}\n\
             workspace\t10\tCode\u{202e}\tGrid\n\
             monitor\t20\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t99999\tyes\t10\n\
             window\t30\tTerm\u{202e}\txterm\t10\t20\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t-5\t0\t0\t0\tyes\n\
             focused\t30\n\
             mru\t30\n\
             z\t30\n"
        );
        let (_wm, report) = deserialize_wm(&text);
        assert!(!report.is_clean(), "repaired restore claimed clean");
        // Union with main's canonical bool grammar
        // (chief-call): `yes` bools now drop the monitor/
        // window records whole instead of counting as
        // clamped repairs; the workspace-name sanitise is
        // still counted, and the report is never clean.
        assert!(report.clamped_values >= 1, "{report:?}");
        assert!(report.dropped_lines >= 2, "{report:?}");
    }
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn session_round_trip_is_byte_stable() {
        let wm = demo_wm();
        let text = serialize_wm(&wm);
        let (back, report) = deserialize_wm(&text);
        assert!(report.is_clean(), "{}", report.summary());
        assert_eq!(serialize_wm(&back), text);
        assert_eq!(back.windows.len(), wm.windows.len());
        assert_eq!(back.focused, wm.focused);
        assert_eq!(back.mru, wm.mru);
    }

    #[test]
    fn restore_repairs_dangling_refs_and_duplicates() {
        let text = format!(
            "{WM_SESSION_HEADER}\n\
             workspace\t10\tCode\tGrid\n\
             workspace\t10\tDupe\tGrid\n\
             monitor\t20\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t1000\t1\t99\n\
             window\t30\tTerm\txterm\t77\t88\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t0\t0\t0\n\
             focused\t12345\n\
             mru\t30,999\n\
             z\t30\n\
             garbled line\n"
        );
        let (wm, report) = deserialize_wm(&text);
        assert_eq!(wm.workspaces.len(), 1);
        assert_eq!(wm.windows.len(), 1);
        assert_eq!(wm.windows[0].workspace, 10);
        assert_eq!(wm.windows[0].monitor, 20);
        assert_eq!(wm.monitors[0].workspace, 10);
        assert_eq!(wm.focused, Some(30));
        assert_eq!(wm.mru, vec![30]);
        assert!(report.duplicate_ids >= 1);
        assert!(report.dropped_lines >= 1);
        assert!(report.rehomed_windows >= 1);
    }

    #[test]
    fn foreign_file_yields_fresh_model() {
        let (wm, report) = deserialize_wm("hello\nworld\n");
        assert_eq!(wm.workspaces.len(), 1);
        assert_eq!(report.dropped_lines, 2);
        let (wm2, _) = deserialize_wm("");
        assert_eq!(wm2.monitors.len(), 1);
    }

    #[test]
    fn restored_ids_do_not_collide_with_new_allocations() {
        let wm = demo_wm();
        let max_before = wm.windows.iter().map(|w| w.id).max().unwrap_or(0);
        let (mut back, _) = deserialize_wm(&serialize_wm(&wm));
        let ws = back.workspaces[0].id;
        let mon = back.monitors[0].id;
        let new_id = back.add_window("New", "app", ws, mon).unwrap();
        assert!(new_id > max_before);
        assert_eq!(back.windows.iter().filter(|w| w.id == new_id).count(), 1);
    }

    #[test]
    fn restore_hostile_escapes_and_names_never_panic() {
        // Foreign escapes ("%\u{e9}x", "%C3%A9") are not escapes
        // esc() writes: those records drop, never panic and
        // never launder into a name. "%25" is the written form.
        let text = format!(
            "{WM_SESSION_HEADER}\n\
             workspace\t10\t100%25\u{202E}Code\tGrid\n\
             workspace\t11\tcaf%C3%A9\tGrid\n\
             monitor\t20\tMain\u{200B}\t-2147483648\t0\t2147483647\t1080\t0\t0\t-5\t1040\t99999\t1\t10\n\
             window\t30\tT\u{1B}[31m\tx\t10\t20\tminimized\tminimized\tfloating\t2147483647\t0\t-1\t2147483647\t0\t0\t800\t600\t-9\t99999999\t0\t0\t1\n\
             focused\t30\n\
             mru\t30\n\
             z\t30\n"
        );
        let (wm, _report) = deserialize_wm(&text);
        assert_eq!(wm.workspaces.len(), 1);
        assert_eq!(wm.workspaces[0].name, "100%Code");
        assert!(wm.monitors[0].rect.is_plausible());
        assert!(wm.monitors[0].work_area.is_plausible());
        assert_eq!(wm.monitors[0].scale_milli, 4000);
        let w = &wm.windows[0];
        assert!(w.rect.is_plausible());
        assert_eq!(w.prev_state, WindowState::Normal);
        assert!(!w.title.contains('\u{1B}'));
        // Focus cannot rest on the minimized window.
        assert_eq!(wm.focused, None);
    }

    #[test]
    fn restore_caps_counts_and_cross_kind_ids() {
        let mut text = format!("{WM_SESSION_HEADER}\n");
        for i in 0..(MAX_WORKSPACES + 5) {
            text.push_str(&format!("workspace\t{}\tW{i}\tGrid\n", 100 + i));
        }
        // Monitor reusing a workspace id, window reusing it too.
        text.push_str("monitor\t100\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t1000\t1\t100\n");
        text.push_str(
            "window\t100\tT\tx\t100\t100\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t0\t0\t0\n",
        );
        let (wm, report) = deserialize_wm(&text);
        assert_eq!(wm.workspaces.len(), MAX_WORKSPACES);
        assert!(report.dropped_lines >= 5);
        assert!(report.duplicate_ids >= 2);
        // Fallback monitor was created with a non-colliding id.
        assert_eq!(wm.monitors.len(), 1);
        assert!(!wm.workspaces.iter().any(|w| w.id == wm.monitors[0].id));
        assert!(crate::shell::is_healthy(&crate::shell::diagnose(&wm)));
    }

    #[test]
    fn proof41_strict_escapes_canonical_bool_and_singleton_first_wins() {
        let text = format!(
            "{WM_SESSION_HEADER}\n\
             policy\tsloppy\npolicy\tclick\n\
             layout\t4\t8\t600\t2\nlayout\t9\t9\t900\t8\n\
             workspace\t10\tCode\tGrid\n\
             workspace\t011\tLeading\tGrid\n\
             workspace\t12\tcaf%C3%A9\tGrid\n\
             monitor\t20\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t1000\t1\t10\n\
             window\t30\tA\ta\t10\t20\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t0\t0\t0\n\
             window\t31\tB\tb\t10\t20\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t2\t0\t0\n\
             window\t32\tC\tc\t10\t20\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t0\t0\t0\n\
             focused\t30\nfocused\t32\n\
             mru\t32,30\nmru\t30,32\n\
             z\t30,32\nz\t32,30\n"
        );
        let (wm, report) = deserialize_wm(&text);
        assert_eq!(wm.focus_policy, FocusPolicy::Sloppy);
        assert_eq!(wm.layout_cfg.gap, 4);
        assert_eq!(wm.workspaces.len(), 1, "{:?}", wm.workspaces);
        assert_eq!(wm.windows.len(), 2);
        assert_eq!(wm.focused, Some(30));
        assert_eq!(wm.mru, vec![32, 30]);
        assert_eq!(wm.z_order, vec![30, 32]);
        assert!(report.dropped_lines >= 5, "{report:?}");
        // Bad id token drops the whole mru record, counted.
        let text2 = format!(
            "{WM_SESSION_HEADER}\nworkspace\t10\tCode\tGrid\n\
             monitor\t20\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t1000\t1\t10\n\
             window\t30\tA\ta\t10\t20\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t0\t0\t0\n\
             mru\t30,junk\nz\t+30\n"
        );
        let (_wm, report) = deserialize_wm(&text2);
        assert!(report.dropped_lines >= 2, "{report:?}");
    }

    #[test]
    fn overview_and_alt_tab_filter() {
        let wm = demo_wm();
        let cards = workspace_overview(&wm);
        assert_eq!(cards.len(), wm.workspaces.len());
        assert!(cards.iter().any(|c| c.active));
        assert_eq!(
            cards.iter().map(|c| c.window_count).sum::<usize>(),
            wm.windows.len()
        );
        let all = alt_tab_filter(&wm, "");
        assert_eq!(all, wm.mru);
        let none = alt_tab_filter(&wm, "zzz-no-such-window");
        assert!(none.is_empty());
        if let Some(first) = wm.mru.first().and_then(|id| wm.window(*id)) {
            let q = first.app.chars().take(2).collect::<String>();
            assert!(alt_tab_filter(&wm, &q).contains(&first.id));
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn unesc_percent_before_multibyte_never_panics() {
        // Proof12: non-canonical escapes refuse, never repair.
        assert_eq!(unesc("%a\u{e9}"), None);
        assert_eq!(unesc("caf%C3%A9"), None);
        assert_eq!(unesc("caf\u{e9}"), Some("caf\u{e9}".into()));
        assert_eq!(unesc("%25%09"), Some("%\t".into()));
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof170_session_framing_exact_writer_form() {
        let text = serialize_wm(&demo_wm());
        for bad in [
            text.replace('\n', "\r\n"),
            text.trim_end_matches('\n').to_string(),
            text.replacen('\n', "\n\n", 1),
        ] {
            let (wm, report) = deserialize_wm(&bad);
            assert!(!report.is_clean(), "{report:?}");
            assert!(
                wm.windows.is_empty(),
                "framing violation must not half-apply"
            );
        }
        let alias = format!("{WM_SESSION_HEADER}\nworkspace\t10\tCode\tgrid\n");
        let (wm, report) = deserialize_wm(&alias);
        assert!(!report.is_clean());
        assert!(!wm.workspaces.iter().any(|w| w.id == 10));
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof7_save_does_not_follow_predictable_tmp_symlink() {
        let dir = std::env::temp_dir().join(format!("crabby-proof7-wm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        let path = dir.join("session.txt");
        std::os::unix::fs::symlink(&victim, dir.join("session.tmp")).unwrap();
        save_wm(&Wm::new(), &path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "victim\n",
            "save overwrote symlink target via predictable temp"
        );
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof7_load_oversized_session_is_bounded() {
        let dir = std::env::temp_dir().join(format!("crabby-proof7-wm2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.txt");
        let mut text = serialize_wm(&Wm::new());
        text.push_str("workspace\t99\tExtra\tBSP\n");
        text.push_str(&"x".repeat(4 * 1024 * 1024));
        std::fs::write(&path, &text).unwrap();
        let (wm, _report) = load_wm(&path);
        // Oversized file refused whole: fresh default WM, not a
        // prefix parse of a planted multi-MB file.
        assert_eq!(wm.workspaces.len(), Wm::new().workspaces.len());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_restore_report_not_clean_after_clamp_or_duplicate_singleton() {
        let text = serialize_wm(&Wm::new());
        let clamped = text.replacen("layout\t", "layout\t9999\t", 1);
        // serialize emits layout with 4 fields; rebuild explicitly:
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        for line in &mut lines {
            if line.starts_with("layout\t") {
                *line = "layout\t9999\t0\t500\t1".to_string();
            }
        }
        let _ = clamped;
        let (_, report) = deserialize_wm(&lines.join("\n"));
        assert!(!report.is_clean(), "clamped layout reported clean");
        let dup = format!("{text}policy\t{}\n", "click");
        let (_, report2) = deserialize_wm(&dup);
        assert!(!report2.is_clean(), "duplicate singleton reported clean");
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-proof9-wm-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[test]
    fn proof9_save_refuses_oversize_session_it_could_not_load() {
        let dir = tmpdir("oversize");
        let path = dir.join("session.txt");
        std::fs::write(&path, "previous-good").unwrap();
        let mut wm = crate::model::demo_wm();
        let proto = wm.windows[0].clone();
        for i in 0..4000u64 {
            let mut w = proto.clone();
            w.id = 100_000 + i;
            w.title = "t".repeat(600);
            wm.windows.push(w);
        }
        assert!(serialize_wm(&wm).len() as u64 > MAX_SESSION_BYTES);
        assert!(save_wm(&wm, &path).is_err(), "unloadable session saved Ok");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous-good");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn proof9_save_refuses_symlinked_parent() {
        let dir = tmpdir("linkparent");
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let wm = crate::model::demo_wm();
        assert!(save_wm(&wm, &link.join("session.txt")).is_err());
        assert!(!victim.join("session.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn proof9r_save_allows_symlinked_ancestor_above_config_dir() {
        // Legit setups symlink ancestors above our data dir
        // (macOS /tmp -> /private/tmp, symlinked $HOME or
        // ~/.local/share): only the config dir itself (the
        // session file's parent) and below are checked.
        let dir = tmpdir("linkancestor");
        let real = dir.join("real");
        let config = real.join("crabby-shell");
        std::fs::create_dir_all(&config).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let wm = crate::model::demo_wm();
        save_wm(&wm, &link.join("crabby-shell").join("session.txt")).unwrap();
        assert!(config.join("session.txt").exists());
        // A symlinked component at/below the config dir (here
        // the session's immediate parent inside it) refuses.
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, config.join("sub")).unwrap();
        assert!(save_wm(&wm, &config.join("sub").join("session.txt")).is_err());
        assert!(!victim.join("session.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_restore_noncanonical_escapes_and_ids_refused() {
        let text = format!("{WM_SESSION_HEADER}\nworkspace\t1\t%FF%FE\tmaster-stack\nworkspace\t0\tZero\tmaster-stack\nworkspace\t+010\tPlus\tmaster-stack\nworkspace\t18446744073709551615\tMax\tmaster-stack\nworkspace\t2\tcaf%C3%A9\tmaster-stack\n");
        let (wm, report) = deserialize_wm(&text);
        // Only the guaranteed fallback workspace remains.
        assert_eq!(wm.workspaces.len(), 1, "hostile workspaces restored");
        assert_eq!(
            (wm.workspaces[0].id, wm.workspaces[0].name.as_str()),
            (1, "1")
        );
        assert!(!report.is_clean());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_corrupt_session_load_is_not_clean() {
        let dir = std::env::temp_dir().join(format!("crabby-wm-proof14-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.txt");
        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        let (_wm, report) = load_wm(&path);
        assert!(!report.is_clean(), "non-UTF8 session reported clean/fresh");
        // Truncation past the line cap is counted, not clean.
        let mut text = serialize_wm(&Wm::new());
        for _ in 0..9000 {
            text.push_str("junk\n");
        }
        let (_wm, report) = deserialize_wm(&text);
        assert!(!report.is_clean(), "9000 junk lines reported clean");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_missing_singletons_and_junk_id_tokens_not_clean() {
        let text = serialize_wm(&Wm::new());
        let (_wm, report) = deserialize_wm(&text);
        assert!(report.is_clean(), "baseline not clean: {report:?}");
        // Deleting any singleton line the serializer always
        // emits is damage, even when the default it falls
        // back to happens to match: restore must not call
        // the truncated file clean.
        for key in ["policy", "layout", "mru", "z"] {
            let truncated: String = text
                .lines()
                .filter(|l| l.split('\t').next() != Some(key))
                .map(|l| format!("{l}\n"))
                .collect();
            let (_wm, report) = deserialize_wm(&truncated);
            assert!(
                !report.is_clean(),
                "session with {key} line deleted restored clean"
            );
        }
        // Junk tokens inside mru/z are dropped refs, not
        // silently filtered into a clean restore.
        for (from, to) in [
            ("mru\t\n", "mru\tjunk,also-junk\n"),
            ("mru\t\n", "mru\t01\n"),
            ("z\t\n", "z\tjunk\n"),
            ("z\t\n", "z\t+1\n"),
        ] {
            assert!(text.contains(from), "fixture shape changed: {text:?}");
            let (_wm, report) = deserialize_wm(&text.replacen(from, to, 1));
            assert!(
                !report.is_clean(),
                "{to:?} junk tokens dropped but restore reported clean"
            );
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn proof17_blank_mru_z_and_hidden_focus_not_clean() {
        let wm = demo_wm();
        let text = serialize_wm(&wm);
        // Blanking the mru/z lists while windows exist is
        // damage the restore repairs by re-appending every
        // window; it must not report a clean restore.
        let blanked: String = text
            .lines()
            .map(|l| {
                if l.starts_with("mru\t") {
                    "mru\t".to_string()
                } else if l.starts_with("z\t") {
                    "z\t".to_string()
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let (_back, report) = deserialize_wm(&blanked);
        assert!(
            !report.is_clean(),
            "blanked mru/z restored clean: {report:?}"
        );
        // Focus persisted onto a hidden-workspace window is a
        // repair, and restored focus must rest somewhere
        // visible (or nowhere), never on the hidden window.
        let discord = wm
            .windows
            .iter()
            .find(|w| w.app == "Discord")
            .expect("demo Discord window")
            .id;
        assert!(
            !wm.is_visible(wm.window(discord).unwrap()),
            "fixture: Discord should start hidden"
        );
        let refocused: String = text
            .lines()
            .map(|l| {
                if l.starts_with("focused\t") {
                    format!("focused\t{discord}")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let (back, report) = deserialize_wm(&refocused);
        assert!(
            !report.is_clean(),
            "hidden-workspace focus restored clean: {report:?}"
        );
        if let Some(id) = back.focused {
            assert!(
                back.window(id).is_some_and(|w| back.is_visible(w)),
                "restored focus on hidden window {id}"
            );
        }
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_garbage_singleton_does_not_block_valid_one() {
        // The singleton claim was taken before validity: a
        // garbage policy line made the valid one a "duplicate
        // repair" and focus policy silently stayed default.
        let text = format!("{WM_SESSION_HEADER}\npolicy\tgarbage\npolicy\tfollows\nmru\t\nz\t\n");
        let (wm, report) = deserialize_wm(&text);
        assert_eq!(wm.focus_policy, FocusPolicy::FollowsMouse);
        assert!(!report.is_clean(), "garbage line not counted");
    }

    #[test]
    fn proof19_blank_lines_and_crlf_are_not_clean() {
        // The serializer emits neither blank lines nor CRLF;
        // both restored as "clean" repairs-free.
        let text = serialize_wm(&Wm::new());
        let with_blank = text.replacen('\n', "\n\n", 1);
        let (_wm, report) = deserialize_wm(&with_blank);
        assert!(!report.is_clean(), "blank lines restored clean");
        let crlf = text.replace('\n', "\r\n");
        let (_wm, report) = deserialize_wm(&crlf);
        assert!(!report.is_clean(), "CRLF restored clean");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_focused_urgent_repair_is_not_clean() {
        let text = format!(
            "{WM_SESSION_HEADER}\npolicy\tclick\nlayout\t10\t10\t550\t1\nworkspace\t10\tCode\tGrid\nmonitor\t20\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t1000\t1\t10\nwindow\t30\tTerm\txterm\t10\t20\tnormal\tnormal\tfloating\t0\t0\t800\t600\t0\t0\t800\t600\t0\t0\t0\t0\t1\nfocused\t30\nmru\t30\nz\t30\n"
        );
        let (wm, report) = deserialize_wm(&text);
        assert!(
            !report.is_clean(),
            "silent urgent-clear reported clean: {report:?}"
        );
        assert!(!wm.window(30).unwrap().urgent);
    }
    #[test]
    fn proof21_duplicate_shown_no_free_workspace_is_not_clean() {
        let text = format!(
            "{WM_SESSION_HEADER}\npolicy\tclick\nlayout\t10\t10\t550\t1\nworkspace\t10\tCode\tGrid\nmonitor\t20\tMain\t0\t0\t1920\t1080\t0\t0\t1920\t1040\t1000\t1\t10\nmonitor\t21\tSide\t1920\t0\t1920\t1080\t1920\t0\t1920\t1040\t1000\t0\t10\nmru\t\nz\t\n"
        );
        let (_wm, report) = deserialize_wm(&text);
        assert!(
            !report.is_clean(),
            "unrepairable duplicate-shown reported clean: {report:?}"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof23_alt_tab_filter_dedupes_and_matches_sanitised_title() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.windows[0].title = "Re\u{200b}al".into();
        wm.mru = vec![id, id, 999_999];
        assert_eq!(alt_tab_filter(&wm, ""), vec![id]);
        assert_eq!(alt_tab_filter(&wm, "real"), vec![id]);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    use crate::demo_wm;
    #[test]
    fn proof24_alt_tab_filter_spoof_only_query_matches_nothing() {
        let wm = demo_wm();
        assert!(
            alt_tab_filter(&wm, "\u{202e}\u{200b}").is_empty(),
            "spoof-only query returned full MRU"
        );
        assert!(
            !alt_tab_filter(&wm, "").is_empty(),
            "empty query should list MRU"
        );
    }
}
