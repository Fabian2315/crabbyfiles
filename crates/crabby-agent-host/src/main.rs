//! Crabby Agent Host — the GUI approval window for the Crabby
//! semantic action bus, hosting MCP over stdio on a side thread.
//!
//!   crabby-agent-host [--theme light|dark|glass] [--demo]
//!                     [--render out.png] [host options...]
//!
//! Host options are exactly `crabby-agent-mcp`'s (grants, roots,
//! audit, capability flags); see `--help`. Two differences:
//! live suite-app hosting is ON by default here (`--no-live`
//! opts out to demo/empty facades), and confirmation-gated
//! mutations defer to this window instead of expiring: the
//! agent gets a plan + single-use token, the human approves or
//! denies here, and the agent re-presents the token to execute
//! exactly once before expiry. The agent channel has no
//! approval verb; nothing in this window is agent-reachable.
//!
//! Three views share the window: Approvals (the gate),
//! Audit (filter/search/timeline over the trail, JSON/CSV
//! export with secret redaction), and Policy simulator
//! (pure allow/deny/confirm prediction under what-if grants;
//! no execution, no audit entry, no token). Tab or F1/F2/F3
//! switches views; `--view approvals|audit|policy` picks the
//! start view (and the `--render` screenshot view).
//!
//! Stdout is MCP-protocol-only; diagnostics go to stderr.
//! Keyboard: A approve, D deny, Up/Down select, T cycle theme
//! (Approvals/Policy), typing filters the Audit view. Enter
//! deliberately does nothing: approving must be a deliberate
//! key, not a reflex.

use std::io::{stdin, stdout, BufReader};
use std::path::PathBuf;
use std::time::Duration;

use chrome::{Btn, Hits, Pal, Text, CRAB, STATUS_H, TITLE_H};
use crabby_agent::bus::{ActionDescriptor, AuditEntry, AuditOutcome};
use crabby_agent::live::SharedHost;
use crabby_agent::{
    default_audit_file, export_entries, now_unix, simulate_descriptor, usage, ApproverAssumption,
    CheckStatus, ExportFormat, ExportOptions, HostOptions, Json, PolicyDecision, SimulationContext,
    TokenAssumption,
};
use crabby_agent_host::{
    demo_audit_entries, demo_descriptors, demo_requests, encode_png_argb, format_hhmm_utc,
    fully_shown, sanitize_display, sanitize_display_bounded, wrap_text, AuditViewState,
    OutcomeFilter, RequestView, GRANT_PRESETS,
};
use crabby_suite_ui::chrome;
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Approvals,
    Audit,
    Policy,
}

struct App {
    view: View,
    audit_entries: Vec<AuditEntry>,
    audit_state: AuditViewState,
    descriptors: Vec<ActionDescriptor>,
    policy_selected: usize,
    registry_preset: usize,
    session_preset: usize,
    approver_idx: usize,
    token_idx: usize,
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    live: bool,
    actor: String,
    grants: Vec<String>,
    action_count: usize,
    requests: Vec<RequestView>,
    selected: usize,
    /// Set by the last detail-panel draw: every approvable field
    /// was actually on screen at the current window size.
    /// `decide` refuses approval when false (fail closed before
    /// the first draw and after a shrink-resize).
    detail_fully_visible: bool,
    /// Token of the request the last detail draw showed in
    /// full. Visibility is bound to that exact request: if the
    /// queue shifts (expiry/refresh) and a different request
    /// lands at the selected index, the stale flag must not
    /// approve a request the human never saw.
    detail_visible_token: Option<String>,
    audit: Vec<String>,
    shared: Option<SharedHost>,
}

impl App {
    fn refresh(&mut self) {
        let now = now_unix();
        if let Some(shared) = &self.shared {
            self.requests = shared
                .pending_requests(now)
                .iter()
                .map(RequestView::from_request)
                .collect();
            // Audit tail lines embed agent-influenced text; sanitize
            // before they reach the window like every other field.
            self.audit = shared
                .audit_tail(4)
                .iter()
                .map(|line| sanitize_display_bounded(line, 512).0)
                .collect();
            self.action_count = shared.action_count();
            self.audit_entries = shared.audit_snapshot();
            // Keep descriptors fresh (registry content can change
            // under the same ids: availability, sensitivity,
            // confirmation flags), preserving selection by id.
            let selected_id = self
                .descriptors
                .get(self.policy_selected)
                .map(|d| d.id.clone());
            self.descriptors = shared.descriptors_snapshot();
            self.policy_selected = selected_id
                .and_then(|id| self.descriptors.iter().position(|d| d.id == id))
                .or_else(|| self.descriptors.iter().position(|d| d.id == "files.copy"))
                .unwrap_or(0);
        }
        if self.selected >= self.requests.len() {
            self.selected = self.requests.len().saturating_sub(1);
        }
        if self.detail_visible_token.as_deref()
            != self.requests.get(self.selected).map(|r| r.token.as_str())
        {
            self.detail_fully_visible = false;
            self.detail_visible_token = None;
        }
    }

    fn decide(&mut self, approve: bool) {
        let Some(request) = self.requests.get(self.selected).cloned() else {
            return;
        };
        let decide_now = now_unix();
        if approve
            && (!self.detail_fully_visible
                || self.detail_visible_token.as_deref() != Some(request.token.as_str()))
        {
            self.status = format!(
                "Approval unavailable for {}: not everything is visible at this window size. Enlarge the window, or deny it.",
                request.action_id
            );
            return;
        }
        if approve && !request.approvable_at(decide_now) {
            // Never approve what the panel cannot show in full,
            // an expired token, or a malformed plan binding.
            // Deny remains available; the token stays unapproved.
            self.status = format!(
                "Approval unavailable for {}: {}. Deny it, or decide via host policy.",
                request.action_id,
                request.approval_blockers(decide_now).join("; ")
            );
            return;
        }
        if self.demo {
            self.requests.remove(self.selected);
            self.status = format!(
                "Demo: {} {} (nothing executed; demo requests are seeded)",
                if approve { "approved" } else { "denied" },
                request.action_id
            );
            self.selected = self.selected.min(self.requests.len().saturating_sub(1));
            return;
        }
        let Some(shared) = &self.shared else { return };
        let now = now_unix();
        let result = if approve {
            shared.approve(&request.token, now)
        } else {
            shared.deny(&request.token, now)
        };
        self.status = match result {
            Ok(()) if approve => format!(
                "Approved {}. The agent must re-present its token before expiry to execute once.",
                request.action_id
            ),
            Ok(()) => format!(
                "Denied {}. The token can no longer execute.",
                request.action_id
            ),
            Err(e) => format!(
                "Could not {} {}: {e}",
                if approve { "approve" } else { "deny" },
                request.action_id
            ),
        };
        self.refresh();
    }

    fn export_audit(&mut self, format: ExportFormat) {
        let mut options = ExportOptions::default();
        options.sensitive_actions = self
            .descriptors
            .iter()
            .filter(|d| d.sensitive || d.host_confirmation_only)
            .map(|d| d.id.clone())
            .collect();
        let text = export_entries(
            &self.audit_entries,
            &self.audit_state.filter(),
            format,
            &options,
            now_unix(),
        );
        // Exclusive-create a fresh file: never follow a planted
        // symlink in the cwd and never silently overwrite an
        // earlier export. Owner-only permissions on Unix.
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let filtered = self.audit_state.summary(&self.audit_entries).total;
        let mut attempt = 0u32;
        let result = loop {
            let name = if attempt == 0 {
                format!(
                    "crabby-agent-audit-export-{}.{}",
                    now_unix(),
                    format.extension()
                )
            } else {
                format!(
                    "crabby-agent-audit-export-{}-{attempt}.{}",
                    now_unix(),
                    format.extension()
                )
            };
            let path = dir.join(name);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(mut file) => {
                    use std::io::Write;
                    break match file
                        .write_all(text.as_bytes())
                        .and_then(|()| file.sync_all())
                    {
                        Ok(()) => Ok(path),
                        Err(e) => {
                            // Do not leave a partial audit export
                            // behind to be mistaken for a complete one.
                            drop(file);
                            let _ = std::fs::remove_file(&path);
                            Err((path, e))
                        }
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(e) => break Err((path, e)),
            }
        };
        self.status = match result {
            Ok(path) => format!(
                "Exported {filtered} filtered entries to {} (secrets and home paths redacted{})",
                path.display(),
                if self.demo { "; DEMO DATA" } else { "" }
            ),
            Err((path, e)) => format!("Export to {} failed: {e}", path.display()),
        };
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            return;
        };
        self.activate(&id);
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("request:") {
            if let Ok(i) = n.parse::<usize>() {
                self.selected = i.min(self.requests.len().saturating_sub(1));
            }
            return;
        }
        if let Some(name) = id.strip_prefix("view:") {
            self.view = match name {
                "audit" => View::Audit,
                "policy" => View::Policy,
                _ => View::Approvals,
            };
            return;
        }
        if let Some(name) = id.strip_prefix("outcome:") {
            self.audit_state.outcome = OutcomeFilter::ALL
                .into_iter()
                .find(|o| o.label() == name)
                .unwrap_or(OutcomeFilter::All);
            self.audit_state.selected = 0;
            return;
        }
        if let Some(n) = id.strip_prefix("audit-row:") {
            if let Ok(i) = n.parse::<usize>() {
                self.audit_state.selected = i;
            }
            return;
        }
        if let Some(n) = id.strip_prefix("policy-action:") {
            if let Ok(i) = n.parse::<usize>() {
                self.policy_selected = i;
            }
            return;
        }
        for (prefix, slot) in [
            ("registry-preset:", &mut self.registry_preset),
            ("session-preset:", &mut self.session_preset),
            ("approver:", &mut self.approver_idx),
            ("token:", &mut self.token_idx),
        ] {
            if let Some(n) = id.strip_prefix(prefix) {
                if let Ok(i) = n.parse::<usize>() {
                    *slot = i;
                }
                return;
            }
        }
        match id {
            "approve" => self.decide(true),
            "deny" => self.decide(false),
            "export-json" => self.export_audit(ExportFormat::Json),
            "export-csv" => self.export_audit(ExportFormat::Csv),
            "audit-order" => {
                self.audit_state.newest_first = !self.audit_state.newest_first;
                self.audit_state.selected = 0;
            }
            "audit-clear" => {
                self.audit_state.query.clear();
                self.audit_state.outcome = OutcomeFilter::All;
                self.audit_state.selected = 0;
            }
            _ => {}
        }
    }
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Agent Host",
        "Approval window and MCP host for the semantic action bus",
        app.kind,
        &pal,
        &mut app.hits,
    );

    let margin = 16.0;
    draw_tabs(
        app,
        text,
        &mut p,
        margin,
        TITLE_H + 10.0,
        w - margin * 2.0,
        &pal,
        glass,
    );
    let top = TITLE_H + 58.0;
    if app.view == View::Audit {
        draw_audit_view(
            app,
            text,
            &mut p,
            margin,
            top,
            w - margin * 2.0,
            h - STATUS_H - top - 12.0,
            &pal,
            glass,
        );
        draw_status(app, text, &mut p, w, h, &pal);
        return;
    }
    if app.view == View::Policy {
        draw_policy_view(
            app,
            text,
            &mut p,
            margin,
            top,
            w - margin * 2.0,
            h - STATUS_H - top - 12.0,
            &pal,
            glass,
        );
        draw_status(app, text, &mut p, w, h, &pal);
        return;
    }
    let audit_h = 92.0;
    let content_h = h - STATUS_H - top - audit_h - 26.0;
    let queue_w = 308.0;
    draw_queue(
        app, text, &mut p, margin, top, queue_w, content_h, &pal, glass,
    );
    let detail_x = margin + queue_w + 14.0;
    draw_detail(
        app,
        text,
        &mut p,
        detail_x,
        top,
        w - detail_x - margin,
        content_h,
        &pal,
        glass,
    );
    draw_audit(
        app,
        text,
        &mut p,
        margin,
        top + content_h + 12.0,
        w - margin * 2.0,
        audit_h,
        &pal,
        glass,
    );

    draw_status(app, text, &mut p, w, h, &pal);
}

fn draw_status(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let right = if app.demo {
        "DEMO DATA - seeded requests, nothing executes".to_string()
    } else {
        format!(
            "{} actions - actor {} - {} - grants {}",
            app.action_count,
            sanitize_display_bounded(&app.actor, 64).0,
            if app.live {
                "live app state"
            } else {
                "demo app state (--no-live)"
            },
            if app.grants.is_empty() {
                "none (deny by default)".to_string()
            } else {
                sanitize_display_bounded(&app.grants.join(", "), 256).0
            }
        )
    };
    chrome::draw_statusbar(
        text,
        p,
        w,
        h,
        &sanitize_display_bounded(&app.status, 256).0,
        &right,
        app.kind,
        pal,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_queue(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let r = Rect::new(x, y, w, h);
    chrome::card(p, r, pal, glass);
    chrome::heading(text, p, "Pending approvals", x + 16.0, y + 30.0, pal);
    let count = app.requests.len();
    let pill = format!("{count} waiting");
    let pw = text.width(&pill, 11.5) + 20.0;
    let pr = Rect::new(x + w - pw - 14.0, y + 14.0, pw, 24.0);
    p.rounded_rect(pr, 12.0, if count > 0 { CRAB } else { pal.chip });
    text.draw_center(
        p,
        &pill,
        pr.x() + pw / 2.0,
        y + 30.0,
        11.5,
        if count > 0 { Color::WHITE } else { pal.muted },
        true,
    );

    if count == 0 {
        let lines = text.wrap(
            "No agent is waiting for approval. Confirmation-gated mutations will appear here with their exact plan and arguments before anything executes.",
            13.0,
            w - 32.0,
            6,
        );
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 16.0,
                y + 66.0 + i as f32 * 20.0,
                13.0,
                pal.muted,
            );
        }
        let lines = text.wrap(
            "Connect an MCP client to this process over stdio. Grants are deny-by-default and come from launch flags only.",
            12.5,
            w - 32.0,
            5,
        );
        let base = y + 66.0 + 6.0 * 20.0 + 14.0;
        for (i, line) in lines.iter().enumerate() {
            text.draw(p, line, x + 16.0, base + i as f32 * 19.0, 12.5, pal.faint);
        }
        return;
    }

    let now = now_unix();
    let mut cy = y + 52.0;
    for (i, request) in app.requests.iter().enumerate() {
        if cy + 74.0 > y + h - 10.0 {
            text.draw(
                p,
                &format!("+ {} more waiting", count - i),
                x + 16.0,
                cy + 18.0,
                12.5,
                pal.muted,
            );
            break;
        }
        let row = Rect::new(x + 10.0, cy, w - 20.0, 68.0);
        let selected = i == app.selected;
        if selected {
            p.rounded_rect(row, 10.0, pal.card_sel);
            p.border(row, 10.0, 1.4, CRAB);
        } else if row.contains(app.hover) {
            p.rounded_rect(row, 10.0, pal.hover);
        }
        // Warning dot: a gated mutation is waiting on a human.
        p.rounded_rect(Rect::new(row.x() + 14.0, cy + 16.0, 10.0, 10.0), 5.0, CRAB);
        let title = text.fit(&request.action_id, 14.5, w - 110.0);
        text.draw_bold(p, &title, row.x() + 34.0, cy + 26.0, 14.5, pal.ink);
        let left = request.seconds_left(now);
        let expiry = format!("{left}s");
        text.draw_right(
            p,
            &expiry,
            row.right() - 14.0,
            cy + 26.0,
            12.5,
            if left <= 20 { pal.danger } else { pal.muted },
            left <= 20,
        );
        let sub = text.fit(
            &format!("{} - {}", request.actor, request.description),
            12.5,
            w - 64.0,
        );
        text.draw(p, &sub, row.x() + 34.0, cy + 48.0, 12.5, pal.muted);
        app.hits.push(row, format!("request:{i}"));
        cy += 76.0;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_detail(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let r = Rect::new(x, y, w, h);
    chrome::card(p, r, pal, glass);
    // Reading surface stays opaque even in Glass.
    let inner = Rect::new(x + 1.0, y + 1.0, w - 2.0, h - 2.0);
    if glass {
        p.rounded_rect(inner, 11.0, pal.paper);
    }

    let Some(request) = app.requests.get(app.selected).cloned() else {
        app.detail_fully_visible = false;
        app.detail_visible_token = None;
        chrome::heading(text, p, "Nothing to approve", x + 20.0, y + 34.0, pal);
        let lines = text.wrap(
            "When an agent asks for a confirmation-gated mutation, this panel shows the exact actor, action, plan and arguments. Approving here does not execute anything by itself: it arms the agent's single-use, plan-bound token, and the agent must re-present it before expiry. Denying kills the token.",
            13.5,
            w - 40.0,
            8,
        );
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 20.0,
                y + 68.0 + i as f32 * 21.0,
                13.5,
                pal.muted,
            );
        }
        let lines = text.wrap(
            "Read-only and ungated granted actions run without a prompt and are recorded in the audit log below. Every mutation returns an undo token where an exact inverse exists.",
            13.0,
            w - 40.0,
            6,
        );
        let base = y + 68.0 + 8.0 * 21.0 + 16.0;
        for (i, line) in lines.iter().enumerate() {
            text.draw(p, line, x + 20.0, base + i as f32 * 20.0, 13.0, pal.faint);
        }
        return;
    };

    let now = now_unix();
    let left = request.seconds_left(now);
    chrome::heading(text, p, "Approval requested", x + 20.0, y + 34.0, pal);
    let expiry = format!("expires in {left}s");
    text.draw_right(
        p,
        &expiry,
        x + w - 20.0,
        y + 34.0,
        13.0,
        if left <= 20 { pal.danger } else { pal.muted },
        left <= 20,
    );

    let mut cy = y + 62.0;
    let field = |p: &mut Painter, label: &str, value: &str, cy: f32, bold: bool| {
        text.draw(p, label, x + 20.0, cy, 11.5, pal.faint);
        let shown = text.fit(value, 14.0, w - 150.0);
        if bold {
            text.draw_bold(p, &shown, x + 130.0, cy, 14.0, pal.ink);
        } else {
            text.draw(p, &shown, x + 130.0, cy, 14.0, pal.ink);
        }
    };
    let mut fully_visible = text.fit(&request.actor, 14.0, w - 150.0) == request.actor
        && text.fit(&request.action_id, 14.0, w - 150.0) == request.action_id;
    field(p, "ACTOR", &request.actor, cy, false);
    cy += 26.0;
    field(p, "ACTION", &request.action_id, cy, true);
    cy += 26.0;
    field(
        p,
        "PLAN HASH",
        &format!("{}...", request.plan_hash_short),
        cy,
        false,
    );
    cy += 34.0;

    text.draw(p, "WHAT WILL HAPPEN", x + 20.0, cy, 11.5, pal.faint);
    cy += 22.0;
    let description_lines = text.wrap(&request.description, 14.0, w - 40.0, 3);
    fully_visible &= fully_shown(&request.description, &description_lines);
    for line in &description_lines {
        text.draw(p, line, x + 20.0, cy, 14.0, pal.ink);
        cy += 21.0;
    }
    cy += 8.0;
    text.draw(p, "PLAN", x + 20.0, cy, 11.5, pal.faint);
    cy += 22.0;
    let plan_lines = text.wrap(&request.plan, 13.5, w - 40.0, 3);
    fully_visible &= fully_shown(&request.plan, &plan_lines);
    for line in &plan_lines {
        text.draw(p, line, x + 20.0, cy, 13.5, pal.ink);
        cy += 20.0;
    }
    cy += 10.0;
    text.draw(
        p,
        if request.arguments_truncated {
            "ARGUMENTS (TRUNCATED - see label in text)"
        } else {
            "ARGUMENTS (EXACT)"
        },
        x + 20.0,
        cy,
        11.5,
        if request.arguments_truncated {
            pal.danger
        } else {
            pal.faint
        },
    );
    cy += 10.0;
    // Arguments box: opaque field surface, mono-feel via size.
    let btn_h = 48.0;
    let box_h = (y + h - btn_h - 28.0 - cy).max(60.0);
    let box_r = Rect::new(x + 20.0, cy, w - 40.0, box_h);
    p.rounded_rect(box_r, 9.0, pal.field);
    p.border(box_r, 9.0, 1.0, pal.border);
    let cols = ((w - 64.0) / 7.4) as usize;
    let max_lines = ((box_h - 20.0) / 19.0) as usize;
    let lines = wrap_text(&request.arguments, cols, max_lines);
    fully_visible &= fully_shown(&request.arguments, &lines);
    app.detail_fully_visible = fully_visible;
    app.detail_visible_token = if fully_visible {
        Some(request.token.clone())
    } else {
        None
    };
    let shown_chars: usize = lines.iter().map(|l| l.chars().count()).sum();
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            line,
            x + 32.0,
            cy + 26.0 + i as f32 * 19.0,
            13.0,
            pal.ink,
        );
    }
    if shown_chars + lines.len() < request.arguments.chars().count() {
        text.draw(
            p,
            "[more argument text below the fold - approval unavailable, deny or use host policy]",
            x + 32.0,
            cy + box_h - 10.0,
            11.5,
            pal.danger,
        );
    }

    // Approve / Deny with generous padding; deny is never the
    // accent-styled reflex target.
    let btn_y = y + h - btn_h - 16.0;
    let btn_w = ((w - 56.0) / 2.0).min(280.0);
    let deny_r = Rect::new(x + 20.0, btn_y, btn_w, btn_h);
    let approve_r = Rect::new(x + w - 20.0 - btn_w, btn_y, btn_w, btn_h);
    chrome::button(
        text,
        p,
        deny_r,
        "Deny  (D)",
        Btn::Danger,
        pal,
        deny_r.contains(app.hover),
        15.0,
    );
    let approvable = request.approvable_at(now) && fully_visible;
    chrome::button(
        text,
        p,
        approve_r,
        if approvable {
            "Approve  (A)"
        } else {
            "Approve unavailable - not fully visible"
        },
        if approvable {
            Btn::Accent
        } else {
            Btn::Disabled
        },
        pal,
        approvable && approve_r.contains(app.hover),
        15.0,
    );
    app.hits.push(deny_r, "deny");
    if approvable {
        app.hits.push(approve_r, "approve");
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_audit(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let r = Rect::new(x, y, w, h);
    chrome::card(p, r, pal, glass);
    if glass {
        p.rounded_rect(
            Rect::new(x + 1.0, y + 1.0, w - 2.0, h - 2.0),
            11.0,
            pal.paper,
        );
    }
    text.draw_bold(p, "Recent audit", x + 16.0, y + 26.0, 13.0, pal.ink);
    if app.audit.is_empty() {
        text.draw(
            p,
            if app.demo {
                "Demo mode: no host, no audit log."
            } else {
                "No agent activity yet this session. Attempts, approvals and denials are recorded here and in the persistent audit log."
            },
            x + 16.0,
            y + 52.0,
            12.5,
            pal.muted,
        );
        return;
    }
    for (i, line) in app.audit.iter().take(3).enumerate() {
        let shown = text.fit(line, 12.5, w - 32.0);
        text.draw(
            p,
            &shown,
            x + 16.0,
            y + 50.0 + i as f32 * 19.0,
            12.5,
            pal.muted,
        );
    }
}

// ---------------------------------------------------------------
// Tab bar + Audit viewer + Policy simulator rendering.
// Reading surfaces stay opaque in Glass (pal.paper), agent-
// influenced text arrives pre-sanitized from the view model,
// and every control is a generous hit target.
// ---------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn draw_tabs(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    pal: &Pal,
    glass: bool,
) {
    let tabs = [
        (View::Approvals, "Approvals", "view:approvals"),
        (View::Audit, "Audit log", "view:audit"),
        (View::Policy, "Policy simulator", "view:policy"),
    ];
    let mut cx = x;
    for (view, label, id) in tabs {
        let tw = text.width(label, 13.5) + 44.0;
        let r = Rect::new(cx, y, tw, 36.0);
        let selected = app.view == view;
        if selected {
            p.rounded_rect(r, 10.0, pal.accent);
            text.draw_center(p, label, cx + tw / 2.0, y + 23.0, 13.5, pal.on_accent, true);
        } else {
            if glass {
                p.rounded_rect(r, 10.0, pal.paper);
            } else {
                p.rounded_rect(r, 10.0, pal.chip);
            }
            if r.contains(app.hover) {
                p.rounded_rect(r, 10.0, pal.hover);
            }
            p.border(r, 10.0, 1.0, pal.border);
            text.draw_center(p, label, cx + tw / 2.0, y + 23.0, 13.5, pal.ink, false);
        }
        app.hits.push(r, id);
        cx += tw + 10.0;
    }
    let hint = match app.view {
        View::Approvals => "A approve  -  D deny  -  Tab switch view  -  T theme",
        View::Audit => "Type to search  -  Up/Down select  -  Tab switch view",
        View::Policy => "What-if only: nothing executes  -  Tab switch view  -  T theme",
    };
    text.draw_right(p, hint, x + w, y + 23.0, 12.0, pal.faint, false);
}

fn outcome_color(outcome: AuditOutcome, pal: &Pal) -> Color {
    match outcome {
        AuditOutcome::Completed => pal.good,
        AuditOutcome::Denied => pal.danger,
        AuditOutcome::DryRun => pal.info,
        AuditOutcome::Failed => pal.warn,
        AuditOutcome::Approved => pal.accent,
    }
}

#[allow(clippy::too_many_arguments)]
fn pill(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    label: &str,
    selected: bool,
    id: &str,
    pal: &Pal,
) -> f32 {
    let w = text.width(label, 12.0) + 24.0;
    let r = Rect::new(x, y, w, 30.0);
    if selected {
        p.rounded_rect(r, 15.0, pal.accent);
        text.draw_center(p, label, x + w / 2.0, y + 20.0, 12.0, pal.on_accent, true);
    } else {
        p.rounded_rect(r, 15.0, pal.chip);
        if r.contains(app.hover) {
            p.rounded_rect(r, 15.0, pal.hover);
        }
        p.border(r, 15.0, 1.0, pal.border);
        text.draw_center(p, label, x + w / 2.0, y + 20.0, 12.0, pal.ink, false);
    }
    app.hits.push(r, id);
    w
}

#[allow(clippy::too_many_arguments)]
fn draw_audit_view(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let rows = app.audit_state.rows(&app.audit_entries);
    app.audit_state.clamp_selection(rows.len());
    let summary = app.audit_state.summary(&app.audit_entries);
    let buckets = app.audit_state.timeline(&app.audit_entries, 28);

    // Summary strip: outcome counts for the current filter.
    let stats: [(&str, usize, Color); 6] = [
        ("Entries", summary.total, pal.ink),
        ("Completed", summary.completed, pal.good),
        ("Denied", summary.denied, pal.danger),
        ("Dry-run", summary.dry_run, pal.info),
        ("Approved", summary.approved, pal.accent),
        ("Failed", summary.failed, pal.warn),
    ];
    let stat_w = (w - 5.0 * 10.0) / 6.0;
    for (i, (label, count, color)) in stats.iter().enumerate() {
        let r = Rect::new(x + i as f32 * (stat_w + 10.0), y, stat_w, 62.0);
        chrome::card(p, r, pal, glass);
        if glass {
            p.rounded_rect(
                Rect::new(r.x() + 1.0, r.y() + 1.0, stat_w - 2.0, 60.0),
                11.0,
                pal.paper,
            );
        }
        text.draw_bold(
            p,
            &count.to_string(),
            r.x() + 16.0,
            r.y() + 32.0,
            22.0,
            *color,
        );
        text.draw(p, label, r.x() + 16.0, r.y() + 52.0, 12.0, pal.muted);
    }

    // Timeline: bucketed activity, denied segment in danger.
    let tl_y = y + 74.0;
    let tl_h = 92.0;
    let tl = Rect::new(x, tl_y, w, tl_h);
    chrome::card(p, tl, pal, glass);
    if glass {
        p.rounded_rect(
            Rect::new(x + 1.0, tl_y + 1.0, w - 2.0, tl_h - 2.0),
            11.0,
            pal.paper,
        );
    }
    text.draw_bold(p, "Timeline (UTC)", x + 16.0, tl_y + 24.0, 13.0, pal.ink);
    let denied_note = format!(
        "{} denied of {} shown ({:.0}%)",
        summary.denied,
        summary.total,
        summary.denied_rate() * 100.0
    );
    text.draw_right(
        p,
        &denied_note,
        x + w - 16.0,
        tl_y + 24.0,
        12.0,
        pal.muted,
        false,
    );
    if buckets.is_empty() {
        text.draw(
            p,
            "No entries match the current filter.",
            x + 16.0,
            tl_y + 56.0,
            13.0,
            pal.muted,
        );
    } else {
        let chart_x = x + 16.0;
        let chart_w = w - 32.0;
        let chart_base = tl_y + tl_h - 22.0;
        let chart_top = tl_y + 34.0;
        let max_total = buckets.iter().map(|b| b.total).max().unwrap_or(1).max(1) as f32;
        let slot = chart_w / buckets.len() as f32;
        let bar_w = (slot * 0.62).clamp(3.0, 34.0);
        for (i, bucket) in buckets.iter().enumerate() {
            let bx = chart_x + i as f32 * slot + (slot - bar_w) / 2.0;
            let total_h = ((bucket.total as f32 / max_total) * (chart_base - chart_top)).max(6.0);
            if bucket.total > 0 {
                let denied_h = (bucket.denied as f32 / max_total) * (chart_base - chart_top);
                let ok_h = (total_h - denied_h).max(0.0);
                if ok_h > 0.0 {
                    p.rounded_rect(
                        Rect::new(bx, chart_base - total_h, bar_w, ok_h),
                        3.0,
                        pal.info,
                    );
                }
                if denied_h > 0.0 {
                    p.rounded_rect(
                        Rect::new(bx, chart_base - denied_h, bar_w, denied_h),
                        3.0,
                        pal.danger,
                    );
                }
            } else {
                p.rounded_rect(Rect::new(bx, chart_base - 2.0, bar_w, 2.0), 1.0, pal.border);
            }
        }
        if let (Some(first), Some(last)) = (buckets.first(), buckets.last()) {
            text.draw(
                p,
                &format_hhmm_utc(first.start_unix),
                chart_x,
                tl_y + tl_h - 6.0,
                11.0,
                pal.faint,
            );
            text.draw_right(
                p,
                &format_hhmm_utc(last.start_unix),
                x + w - 16.0,
                tl_y + tl_h - 6.0,
                11.0,
                pal.faint,
                false,
            );
        }
    }

    // Controls: search, outcome chips, order, export.
    let ctl_y = tl_y + tl_h + 12.0;
    let search_w = 300.0;
    let search = Rect::new(x, ctl_y, search_w, 36.0);
    p.rounded_rect(search, 9.0, pal.field);
    p.border(search, 9.0, 1.0, pal.border_strong);
    let query_label = if app.audit_state.query.is_empty() {
        "Search actor, action, detail...".to_string()
    } else {
        format!("{}|", sanitize_display(&app.audit_state.query))
    };
    let shown = text.fit(&query_label, 13.0, search_w - 28.0);
    text.draw(
        p,
        &shown,
        x + 14.0,
        ctl_y + 23.0,
        13.0,
        if app.audit_state.query.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    let mut cx = x + search_w + 12.0;
    for outcome in OutcomeFilter::ALL {
        let pw = pill(
            app,
            text,
            p,
            cx,
            ctl_y + 3.0,
            outcome.label(),
            app.audit_state.outcome == outcome,
            &format!("outcome:{}", outcome.label()),
            pal,
        );
        cx += pw + 8.0;
    }
    // Export + order controls, right aligned.
    let export_w = 118.0;
    let csv_r = Rect::new(x + w - export_w, ctl_y, export_w, 36.0);
    let json_r = Rect::new(x + w - export_w * 2.0 - 10.0, ctl_y, export_w, 36.0);
    chrome::button(
        text,
        p,
        json_r,
        "Export JSON",
        Btn::Normal,
        pal,
        json_r.contains(app.hover),
        13.0,
    );
    chrome::button(
        text,
        p,
        csv_r,
        "Export CSV",
        Btn::Normal,
        pal,
        csv_r.contains(app.hover),
        13.0,
    );
    app.hits.push(json_r, "export-json");
    app.hits.push(csv_r, "export-csv");

    // Table (left) + detail (right).
    let table_y = ctl_y + 50.0;
    let table_h = y + h - table_y;
    let detail_w = 360.0;
    let table_w = w - detail_w - 14.0;
    let table = Rect::new(x, table_y, table_w, table_h);
    chrome::card(p, table, pal, glass);
    if glass {
        p.rounded_rect(
            Rect::new(x + 1.0, table_y + 1.0, table_w - 2.0, table_h - 2.0),
            11.0,
            pal.paper,
        );
    }
    // Column header.
    let col_time = x + 16.0;
    let col_action = x + 150.0;
    let col_outcome = x + 330.0;
    let col_detail = x + 442.0;
    for (label, cx) in [
        ("TIME (UTC)", col_time),
        ("ACTION", col_action),
        ("OUTCOME", col_outcome),
        ("DETAIL", col_detail),
    ] {
        text.draw(p, label, cx, table_y + 24.0, 11.0, pal.faint);
    }
    let order_label = if app.audit_state.newest_first {
        "Newest first"
    } else {
        "Oldest first"
    };
    text.draw_right(
        p,
        order_label,
        x + table_w - 16.0,
        table_y + 24.0,
        11.5,
        pal.muted,
        false,
    );
    let order_r = Rect::new(x + table_w - 130.0, table_y + 6.0, 122.0, 26.0);
    app.hits.push(order_r, "audit-order");

    let row_h = 36.0;
    let visible = (((table_h - 40.0) / row_h) as usize).max(1);
    let start = if app.audit_state.selected >= visible {
        app.audit_state.selected - visible + 1
    } else {
        0
    };
    if rows.is_empty() {
        let lines = text.wrap(
            "No audit entries match. Clear the search or pick another outcome. Attempts, approvals, denials and dry-runs are recorded here as the agent works.",
            13.0, table_w - 32.0, 4,
        );
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 16.0,
                table_y + 64.0 + i as f32 * 20.0,
                13.0,
                pal.muted,
            );
        }
    }
    for (vi, row) in rows.iter().skip(start).take(visible).enumerate() {
        let i = start + vi;
        let ry = table_y + 36.0 + vi as f32 * row_h;
        let rr = Rect::new(x + 8.0, ry, table_w - 16.0, row_h - 4.0);
        if i == app.audit_state.selected {
            p.rounded_rect(rr, 8.0, pal.card_sel);
            p.border(rr, 8.0, 1.2, CRAB);
        } else if rr.contains(app.hover) {
            p.rounded_rect(rr, 8.0, pal.hover);
        }
        let time_short = row.time_label.get(5..16).unwrap_or(&row.time_label);
        text.draw(p, time_short, col_time, ry + 21.0, 12.0, pal.muted);
        let action = text.fit(&row.action_id, 13.0, col_outcome - col_action - 14.0);
        text.draw_bold(p, &action, col_action, ry + 21.0, 13.0, pal.ink);
        let color = outcome_color(row.outcome, pal);
        p.rounded_rect(Rect::new(col_outcome, ry + 8.0, 9.0, 9.0), 4.5, color);
        text.draw(
            p,
            row.outcome.label(),
            col_outcome + 16.0,
            ry + 21.0,
            12.5,
            color,
        );
        let detail = text.fit(&row.detail, 12.5, x + table_w - col_detail - 18.0);
        text.draw(p, &detail, col_detail, ry + 21.0, 12.5, pal.muted);
        app.hits.push(rr, format!("audit-row:{i}"));
    }
    if summary.total > rows.len() {
        // Row rendering is capped; say so instead of silently
        // omitting older filtered entries (export covers all).
        text.draw_right(
            p,
            &format!(
                "showing latest {} of {} filtered rows; export covers all",
                rows.len(),
                summary.total
            ),
            x + table_w - 16.0,
            table_y + table_h - 10.0,
            11.5,
            pal.faint,
            false,
        );
    } else if rows.len() > visible {
        text.draw_right(
            p,
            &format!("{} of {} rows", visible.min(rows.len()), rows.len()),
            x + table_w - 16.0,
            table_y + table_h - 10.0,
            11.5,
            pal.faint,
            false,
        );
    }

    // Detail pane.
    let dx = x + table_w + 14.0;
    let detail = Rect::new(dx, table_y, detail_w, table_h);
    chrome::card(p, detail, pal, glass);
    if glass {
        p.rounded_rect(
            Rect::new(dx + 1.0, table_y + 1.0, detail_w - 2.0, table_h - 2.0),
            11.0,
            pal.paper,
        );
    }
    chrome::heading(text, p, "Entry detail", dx + 18.0, table_y + 30.0, pal);
    if let Some(row) = rows.get(app.audit_state.selected) {
        let mut cy = table_y + 62.0;
        let field = |p: &mut Painter, label: &str, value: &str, cy: f32| {
            text.draw(p, label, dx + 18.0, cy, 11.0, pal.faint);
            let shown = text.fit(value, 13.5, detail_w - 130.0);
            text.draw(p, &shown, dx + 112.0, cy, 13.5, pal.ink);
        };
        field(p, "SEQ", &row.seq.to_string(), cy);
        cy += 25.0;
        field(p, "TIME", &row.time_label, cy);
        cy += 25.0;
        field(p, "ACTOR", &row.actor, cy);
        cy += 25.0;
        field(p, "ACTION", &row.action_id, cy);
        cy += 25.0;
        field(p, "OUTCOME", row.outcome.label(), cy);
        cy += 25.0;
        if let Some(hash) = &row.hash_short {
            field(p, "HASH", &format!("{hash}..."), cy);
            cy += 25.0;
        }
        if let Some(undo) = &row.undo_id {
            field(p, "UNDO", undo, cy);
            cy += 25.0;
        }
        cy += 10.0;
        text.draw(p, "DETAIL", dx + 18.0, cy, 11.0, pal.faint);
        cy += 22.0;
        for line in text.wrap(&row.detail, 13.0, detail_w - 36.0, 6) {
            text.draw(p, &line, dx + 18.0, cy, 13.0, pal.ink);
            cy += 20.0;
        }
        cy += 12.0;
        for line in text.wrap(
            "Exports redact secrets and home paths, and force sensitive-action details to outcome codes. The persistent log is hash-chained; export verifies the chain first.",
            12.0, detail_w - 36.0, 5,
        ) {
            text.draw(p, &line, dx + 18.0, cy, 12.0, pal.faint);
            cy += 18.0;
        }
        // Filtered-trail breakdown fills the pane usefully.
        cy += 14.0;
        text.draw(p, "TOP APPS (FILTERED)", dx + 18.0, cy, 11.0, pal.faint);
        cy += 22.0;
        for (app_name, count) in summary.by_app.iter().take(5) {
            text.draw(
                p,
                &sanitize_display_bounded(app_name, 64).0,
                dx + 18.0,
                cy,
                13.0,
                pal.ink,
            );
            text.draw_right(
                p,
                &count.to_string(),
                dx + detail_w - 18.0,
                cy,
                13.0,
                pal.muted,
                false,
            );
            // Proportional bar under the label row.
            let frac = *count as f32 / summary.total.max(1) as f32;
            p.rounded_rect(
                Rect::new(dx + 18.0, cy + 6.0, (detail_w - 36.0) * frac, 5.0),
                2.5,
                pal.info,
            );
            cy += 30.0;
        }
        cy += 6.0;
        text.draw(p, "ACTORS (FILTERED)", dx + 18.0, cy, 11.0, pal.faint);
        cy += 22.0;
        for (actor, count) in summary.by_actor.iter().take(3) {
            let shown = text.fit(
                &sanitize_display_bounded(actor, 64).0,
                13.0,
                detail_w - 90.0,
            );
            text.draw(p, &shown, dx + 18.0, cy, 13.0, pal.ink);
            text.draw_right(
                p,
                &count.to_string(),
                dx + detail_w - 18.0,
                cy,
                13.0,
                pal.muted,
                false,
            );
            cy += 22.0;
        }
    } else {
        text.draw(
            p,
            "Select a row to inspect it.",
            dx + 18.0,
            table_y + 62.0,
            13.0,
            pal.muted,
        );
    }
}

const APPROVER_LABELS: [&str; 3] = ["Pending (GUI)", "Auto-approve", "Auto-deny"];
const TOKEN_LABELS: [&str; 9] = [
    "No token",
    "Pending",
    "Approved",
    "Denied",
    "Expired",
    "Consumed",
    "Wrong sess.",
    "Mismatch",
    "Unknown",
];

fn approver_assumption(idx: usize) -> ApproverAssumption {
    match idx {
        1 => ApproverAssumption::AutoApprove,
        2 => ApproverAssumption::AutoDeny,
        _ => ApproverAssumption::Pending,
    }
}

fn token_assumption(idx: usize) -> TokenAssumption {
    match idx {
        1 => TokenAssumption::Pending,
        2 => TokenAssumption::Approved,
        3 => TokenAssumption::Denied,
        4 => TokenAssumption::Expired,
        5 => TokenAssumption::Consumed,
        6 => TokenAssumption::WrongSession,
        7 => TokenAssumption::PlanMismatch,
        8 => TokenAssumption::Unknown,
        _ => TokenAssumption::None,
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_policy_view(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    if app.policy_selected >= app.descriptors.len() {
        app.policy_selected = app.descriptors.len().saturating_sub(1);
    }
    // Action list (left).
    let list_w = 330.0;
    let list = Rect::new(x, y, list_w, h);
    chrome::card(p, list, pal, glass);
    if glass {
        p.rounded_rect(
            Rect::new(x + 1.0, y + 1.0, list_w - 2.0, h - 2.0),
            11.0,
            pal.paper,
        );
    }
    chrome::heading(text, p, "Action", x + 16.0, y + 30.0, pal);
    text.draw_right(
        p,
        &format!("{} actions", app.descriptors.len()),
        x + list_w - 16.0,
        y + 30.0,
        12.0,
        pal.muted,
        false,
    );
    let row_h = 40.0;
    let visible = (((h - 56.0) / row_h) as usize).max(1);
    let start = if app.policy_selected >= visible {
        app.policy_selected - visible + 1
    } else {
        0
    };
    for (vi, desc) in app.descriptors.iter().skip(start).take(visible).enumerate() {
        let i = start + vi;
        let ry = y + 44.0 + vi as f32 * row_h;
        let rr = Rect::new(x + 8.0, ry, list_w - 16.0, row_h - 4.0);
        if i == app.policy_selected {
            p.rounded_rect(rr, 8.0, pal.card_sel);
            p.border(rr, 8.0, 1.2, CRAB);
        } else if rr.contains(app.hover) {
            p.rounded_rect(rr, 8.0, pal.hover);
        }
        let title = text.fit(
            &sanitize_display_bounded(&desc.id, 128).0,
            13.5,
            list_w - 48.0,
        );
        text.draw_bold(
            p,
            &title,
            x + 20.0,
            ry + 18.0,
            13.5,
            if desc.available { pal.ink } else { pal.faint },
        );
        let badges = [
            if !desc.available {
                Some("unavailable")
            } else {
                None
            },
            if desc.sensitive {
                Some("sensitive")
            } else {
                None
            },
            if desc.host_confirmation_only {
                Some("host-only")
            } else {
                None
            },
            if desc.mutates {
                Some("mutates")
            } else {
                Some("read")
            },
            if desc.requires_confirmation {
                Some("confirm")
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("  -  ");
        text.draw(p, &badges, x + 20.0, ry + 33.0, 11.0, pal.muted);
        app.hits.push(rr, format!("policy-action:{i}"));
    }

    // Context + decision (right).
    let dx = x + list_w + 14.0;
    let dw = w - list_w - 14.0;
    let panel = Rect::new(dx, y, dw, h);
    chrome::card(p, panel, pal, glass);
    if glass {
        p.rounded_rect(
            Rect::new(dx + 1.0, y + 1.0, dw - 2.0, h - 2.0),
            11.0,
            pal.paper,
        );
    }
    let Some(desc) = app.descriptors.get(app.policy_selected).cloned() else {
        text.draw(
            p,
            "No actions registered.",
            dx + 20.0,
            y + 40.0,
            14.0,
            pal.muted,
        );
        return;
    };
    let registry_grants: Vec<String> = GRANT_PRESETS
        [app.registry_preset.min(GRANT_PRESETS.len() - 1)]
    .1
    .iter()
    .map(|s| s.to_string())
    .collect();
    let session_grants: Vec<String> = GRANT_PRESETS
        [app.session_preset.min(GRANT_PRESETS.len() - 1)]
    .1
    .iter()
    .map(|s| s.to_string())
    .collect();
    let undo_desc = if desc.id == "bus.undo" {
        app.descriptors.iter().find(|d| d.id == "files.copy")
    } else {
        None
    };
    let ctx = SimulationContext {
        registry_grants: Some(registry_grants.clone()),
        session_grants: Some(session_grants),
        approver: approver_assumption(app.approver_idx),
        token: token_assumption(app.token_idx),
        undo_original: undo_desc.map(|d| d.id.clone()),
        ..Default::default()
    };
    let sim = simulate_descriptor(
        &desc.id,
        Some(&desc),
        undo_desc,
        &Json::obj(vec![]),
        &registry_grants,
        &ctx,
    );

    let mut cy = y + 30.0;
    chrome::heading(text, p, "What-if context", dx + 20.0, cy, pal);
    text.draw_right(
        p,
        "Simulation only - grants here change nothing live",
        dx + dw - 20.0,
        cy,
        12.0,
        pal.faint,
        false,
    );
    cy += 16.0;
    let preset_row = |app: &mut App,
                      p: &mut Painter,
                      label: &str,
                      selected: usize,
                      prefix: &str,
                      cy: f32|
     -> f32 {
        text.draw(p, label, dx + 20.0, cy + 20.0, 11.5, pal.faint);
        let mut cx = dx + 128.0;
        let mut row_y = cy;
        for (i, (name, _)) in GRANT_PRESETS.iter().enumerate() {
            let pw = text.width(name, 12.0) + 24.0;
            if cx + pw > dx + dw - 16.0 {
                cx = dx + 128.0;
                row_y += 38.0;
            }
            pill(
                app,
                text,
                p,
                cx,
                row_y,
                name,
                i == selected,
                &format!("{prefix}{i}"),
                pal,
            );
            cx += pw + 8.0;
        }
        row_y + 40.0
    };
    cy = preset_row(
        app,
        p,
        "REGISTRY",
        app.registry_preset,
        "registry-preset:",
        cy,
    );
    cy = preset_row(app, p, "SESSION", app.session_preset, "session-preset:", cy);

    let chip_row = |app: &mut App,
                    p: &mut Painter,
                    label: &str,
                    labels: &[&str],
                    selected: usize,
                    prefix: &str,
                    cy: f32|
     -> f32 {
        text.draw(p, label, dx + 20.0, cy + 20.0, 11.5, pal.faint);
        let mut cx = dx + 128.0;
        let mut row_y = cy;
        for (i, name) in labels.iter().enumerate() {
            let pw = text.width(name, 12.0) + 24.0;
            if cx + pw > dx + dw - 16.0 {
                cx = dx + 128.0;
                row_y += 38.0;
            }
            pill(
                app,
                text,
                p,
                cx,
                row_y,
                name,
                i == selected,
                &format!("{prefix}{i}"),
                pal,
            );
            cx += pw + 8.0;
        }
        row_y + 40.0
    };
    cy = chip_row(
        app,
        p,
        "APPROVER",
        &APPROVER_LABELS,
        app.approver_idx,
        "approver:",
        cy,
    );
    cy = chip_row(app, p, "TOKEN", &TOKEN_LABELS, app.token_idx, "token:", cy);

    // Decision banner.
    cy += 6.0;
    let (decision_label, decision_color) = match sim.decision {
        PolicyDecision::Allow => ("ALLOW", pal.good),
        PolicyDecision::Deny => ("DENY", pal.danger),
        PolicyDecision::Confirm => ("CONFIRM", pal.warn),
    };
    let banner = Rect::new(dx + 20.0, cy, dw - 40.0, 56.0);
    p.rounded_rect(banner, 12.0, pal.field);
    p.border(banner, 12.0, 1.4, decision_color);
    p.rounded_rect(
        Rect::new(dx + 36.0, cy + 18.0, 28.0, 28.0),
        14.0,
        decision_color,
    );
    text.draw_bold(
        p,
        decision_label,
        dx + 80.0,
        cy + 40.0,
        24.0,
        decision_color,
    );
    let reason_x = dx + 80.0 + text.width(decision_label, 24.0) + 22.0;
    let reason_lines = text.wrap(
        &sanitize_display_bounded(&sim.reason, 512).0,
        13.5,
        dx + dw - 36.0 - reason_x,
        3,
    );
    for (i, line) in reason_lines.iter().enumerate() {
        text.draw(
            p,
            line,
            reason_x,
            cy + 26.0 + i as f32 * 19.0,
            13.5,
            pal.ink,
        );
    }
    cy += 70.0;

    // Check trace.
    text.draw(
        p,
        "WHY - GATE CHECKS IN ORDER",
        dx + 20.0,
        cy,
        11.0,
        pal.faint,
    );
    cy += 10.0;
    for check in &sim.checks {
        if cy + 40.0 > y + h - 34.0 {
            text.draw(
                p,
                "+ more checks below the fold",
                dx + 20.0,
                cy + 18.0,
                12.0,
                pal.faint,
            );
            break;
        }
        let (dot, status_label) = match check.status {
            CheckStatus::Pass => (pal.good, "pass"),
            CheckStatus::Fail => (pal.danger, "fail"),
            CheckStatus::Info => (pal.info, "info"),
            CheckStatus::Unknown => (pal.warn, "unknown"),
        };
        p.rounded_rect(Rect::new(dx + 22.0, cy + 7.0, 10.0, 10.0), 5.0, dot);
        text.draw_bold(p, check.name, dx + 44.0, cy + 17.0, 13.0, pal.ink);
        text.draw(
            p,
            status_label,
            dx + 44.0 + text.width(check.name, 13.0) + 12.0,
            cy + 17.0,
            11.5,
            dot,
        );
        let lines = text.wrap(
            &sanitize_display_bounded(&check.detail, 512).0,
            12.5,
            dw - 88.0,
            2,
        );
        let mut ly = cy + 33.0;
        for line in &lines {
            text.draw(p, line, dx + 44.0, ly, 12.5, pal.muted);
            ly += 15.0;
        }
        cy = ly + 1.0;
    }
    text.draw(
        p,
        "No execution, no audit entry, no token issued or consumed, no approver called.",
        dx + 20.0,
        y + h - 16.0,
        12.0,
        pal.faint,
    );
}

struct GuiArgs {
    theme: Option<ThemeKind>,
    view: View,
    render: Option<String>,
    demo: bool,
    no_live: bool,
    help: bool,
    host_args: Vec<String>,
}

fn parse_gui_args(args: &[String]) -> Result<GuiArgs, String> {
    let mut out = GuiArgs {
        theme: None,
        view: View::Approvals,
        render: None,
        demo: false,
        no_live: false,
        help: false,
        host_args: Vec::new(),
    };
    let mut seen: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            // Everything after `--` is a host option verbatim,
            // even if it spells a GUI flag.
            out.host_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Boolean GUI flags take no value: `--demo=false` must
        // not silently mean demo (fail closed on operator intent).
        if inline.is_some() && matches!(key.as_str(), "--help" | "-h" | "--demo" | "--no-live") {
            return Err(format!("{key} takes no value"));
        }
        if matches!(
            key.as_str(),
            "--help" | "-h" | "--demo" | "--no-live" | "--view" | "--theme" | "--render"
        ) {
            let canon = if key == "-h" { "--help" } else { key.as_str() };
            if seen.iter().any(|k| k == canon) {
                return Err(format!("duplicate {canon}"));
            }
            seen.push(canon.to_string());
        }
        // A value-taking flag must not swallow the next flag.
        let take_value =
            |inline: Option<String>, i: &mut usize, flag: &str| -> Result<String, String> {
                match inline {
                    // Inline form matches separate form: a
                    // flag-shaped value is not a value.
                    Some(v) if v.starts_with('-') => Err(format!("{flag} needs a value, got {v}")),
                    Some(v) if !v.is_empty() => Ok(v),
                    Some(_) => Err(format!("{flag} needs a non-empty value")),
                    None => {
                        *i += 1;
                        let v = args
                            .get(*i)
                            .cloned()
                            .ok_or_else(|| format!("{flag} needs a value"))?;
                        if v.starts_with('-') {
                            return Err(format!("{flag} needs a value, got {v}"));
                        }
                        Ok(v)
                    }
                }
            };
        match key.as_str() {
            "--help" | "-h" => out.help = true,
            "--demo" => out.demo = true,
            "--view" => {
                let v = take_value(inline, &mut i, "--view")?;
                out.view = match v.as_str() {
                    "approvals" => View::Approvals,
                    "audit" => View::Audit,
                    "policy" => View::Policy,
                    _ => return Err(format!("unknown view {v:?} (approvals|audit|policy)")),
                };
            }
            "--no-live" => out.no_live = true,
            "--theme" => {
                let v = take_value(inline, &mut i, "--theme")?;
                out.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => {
                out.render = Some(take_value(inline, &mut i, "--render")?);
            }
            _ => {
                // Host option: pass through verbatim (including
                // its value, which HostOptions::parse consumes).
                out.host_args.push(arg.clone());
            }
        }
        i += 1;
    }
    if out.help && (seen.len() > 1 || !out.host_args.is_empty()) {
        return Err("--help takes no other options".into());
    }
    // Fail closed on combinations that would silently ignore
    // operator intent: demo/render seed their own state, so host
    // grants/roots passed alongside must not look applied.
    if (out.demo || out.render.is_some()) && !out.host_args.is_empty() {
        return Err(
            "host options are not accepted with --demo/--render (nothing would apply them)".into(),
        );
    }
    if (out.demo || out.render.is_some()) && out.no_live {
        return Err("--no-live is meaningless with --demo/--render".into());
    }
    Ok(out)
}

fn help_text() -> String {
    format!(
        "Crabby Agent Host - GUI approval window + MCP stdio hosting\n\n\
         Usage: crabby-agent-host [--theme light|dark|glass] [--demo]\n\
         \x20                        [--view approvals|audit|policy]\n\
         \x20                        [--render out.png] [--no-live] [host options]\n\n\
         \x20 --theme <name>  Start in Light, Dark or Glass (default light;\n\
         \x20                 env CRABBY_AGENT_HOST_THEME works too)\n\
         \x20 --demo          Seeded pending requests, labelled DEMO DATA;\n\
         \x20                 no host, no MCP, nothing executes\n\
         \x20 --render <path> Render one frame headlessly to a PNG and exit\n\
         \x20                 (demo state)\n\
         \x20 --view <name>   Start view: approvals, audit (filter/search/\n\
         \x20                 timeline, JSON/CSV export), or policy\n\
         \x20                 (pure allow/deny/confirm simulator)\n\
         \x20 --no-live       Host demo/empty app facades instead of the\n\
         \x20                 real suite stores (live hosting is the\n\
         \x20                 default in this window; --live-dir still works)\n\n\
         Confirmation-gated mutations defer to this window: approve or\n\
         deny with the buttons or A/D keys; the agent then re-presents\n\
         its single-use token to execute once before expiry. Stdout is\n\
         MCP-protocol-only. --preapprove-confirmations is refused here:\n\
         with a window attached, the human is the approver (use\n\
         crabby-agent-mcp for unattended operation).\n\n{}",
        usage()
    )
}

fn main() {
    platform::enable_dpi_awareness();
    let raw: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(v) => v,
        Err(_) => {
            eprintln!("crabby-agent-host: arguments must be valid UTF-8");
            std::process::exit(2);
        }
    };
    let gui = match parse_gui_args(&raw) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("crabby-agent-host: {e}");
            std::process::exit(2);
        }
    };
    if gui.help {
        eprintln!("{}", help_text());
        return;
    }
    let kind = match gui.theme {
        Some(t) => t,
        None => match std::env::var("CRABBY_AGENT_HOST_THEME") {
            Ok(v) => match chrome::theme_from_str(&v) {
                Some(t) => t,
                None => {
                    eprintln!(
                        "crabby-agent-host: unknown CRABBY_AGENT_HOST_THEME {v:?} (light|dark|glass)"
                    );
                    std::process::exit(2);
                }
            },
            Err(std::env::VarError::NotPresent) => ThemeKind::Light,
            Err(std::env::VarError::NotUnicode(_)) => {
                eprintln!("crabby-agent-host: CRABBY_AGENT_HOST_THEME must be valid UTF-8");
                std::process::exit(2);
            }
        },
    };
    let demo = gui.demo || gui.render.is_some();
    let text = Text::load();

    let mut app = App {
        view: gui.view,
        audit_entries: if demo {
            demo_audit_entries(now_unix())
        } else {
            Vec::new()
        },
        audit_state: AuditViewState::new(),
        descriptors: if demo { demo_descriptors() } else { Vec::new() },
        policy_selected: 2, // files.copy in the demo set
        registry_preset: 3, // readonly + files.copy
        session_preset: 3,
        approver_idx: 0,
        token_idx: 0,
        kind,
        hover: Point::new(-10.0, -10.0),
        hits: Hits::default(),
        status: if demo {
            "Demo data: seeded approval requests. Approve/deny executes nothing.".into()
        } else {
            "Waiting for an MCP client on stdio. Grants are deny-by-default.".into()
        },
        demo,
        live: !gui.no_live,
        actor: "agent".into(),
        grants: Vec::new(),
        action_count: 0,
        requests: if demo {
            demo_requests(now_unix())
        } else {
            Vec::new()
        },
        selected: 0,
        detail_fully_visible: false,
        detail_visible_token: None,
        audit: Vec::new(),
        shared: None,
    };

    if !demo {
        let mut opts = match HostOptions::parse(&gui.host_args) {
            Ok(opts) => opts,
            Err(e) => {
                eprintln!("crabby-agent-host: {e}");
                std::process::exit(2);
            }
        };
        if opts.preapprove_confirmations {
            eprintln!(
                "crabby-agent-host: --preapprove-confirmations is refused with the approval \
                 window attached; use crabby-agent-mcp for unattended operation"
            );
            std::process::exit(2);
        }
        if gui.no_live {
            opts.live = false;
            opts.live_dir = None;
        } else {
            opts.live = true;
        }
        app.live = opts.live;
        app.actor = opts.actor.clone();
        app.grants = opts.grants.clone();
        if opts.audit_file.is_none() && !opts.no_audit_file {
            match default_audit_file() {
                Some(path) => {
                    if let Some(parent) = path.parent() {
                        if let Err(e) = std::fs::create_dir_all(parent) {
                            eprintln!(
                                "crabby-agent-host: cannot create audit dir {}: {e} \
                                 (pass --audit-file or --no-audit-file)",
                                parent.display()
                            );
                            std::process::exit(2);
                        }
                    }
                    opts.audit_file = Some(path);
                }
                None => {
                    eprintln!(
                        "crabby-agent-host: no per-user data directory for the audit log \
                         (pass --audit-file or --no-audit-file)"
                    );
                    std::process::exit(2);
                }
            }
        }
        let host = match opts.build_host() {
            Ok(h) => h,
            Err(e) => {
                eprintln!("crabby-agent-host: {e}");
                std::process::exit(2);
            }
        };
        let shared = SharedHost::new(host);
        let session = match shared.open_session(opts.actor.clone(), opts.grants.clone()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("crabby-agent-host: {e}");
                std::process::exit(2);
            }
        };
        eprintln!(
            "crabby-agent-host: {} actions, actor={:?}, grants={:?} (deny by default), \
             live={}, audit={}",
            shared.action_count(),
            opts.actor,
            opts.grants,
            opts.live,
            opts.audit_file
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "in-memory only (--no-audit-file)".to_string())
        );
        app.action_count = shared.action_count();
        let mcp_host = shared.clone();
        std::thread::spawn(move || {
            // Bound one MCP frame before read_line can buffer an
            // unbounded hostile line (JSON cap + framing slack).
            let input = crabby_agent_host::BoundedLineReader::new(
                BufReader::new(stdin()),
                crabby_agent::json::MAX_JSON_BYTES + 4096,
            );
            if let Err(e) = mcp_host.serve_mcp_stdio(&session, input, stdout(), &now_unix) {
                eprintln!("crabby-agent-host: MCP stdio ended: {e}");
            }
        });
        app.shared = Some(shared);
        app.refresh();
    }

    if let Some(path) = &gui.render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Some(parent) = PathBuf::from(path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        // Never write through a planted symlink at the render
        // destination, and never panic on an unwritable path.
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            eprintln!("crabby-agent-host: refusing to render through symlinked path {path}");
            std::process::exit(2);
        }
        if let Err(e) = std::fs::write(path, png) {
            eprintln!("crabby-agent-host: cannot write screenshot {path}: {e}");
            std::process::exit(2);
        }
        eprintln!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Agent Host".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-agent-host: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    let mut last_refresh = std::time::Instant::now();
    loop {
        match window.next_event(Duration::from_millis(200)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Tab => {
                        app.view = match app.view {
                            View::Approvals => View::Audit,
                            View::Audit => View::Policy,
                            View::Policy => View::Approvals,
                        };
                    }
                    PKey::F(1) => app.view = View::Approvals,
                    PKey::F(2) => app.view = View::Audit,
                    PKey::F(3) => app.view = View::Policy,
                    PKey::Char(c) if app.view == View::Audit && !c.is_control() => {
                        app.audit_state.push_query_char(c);
                        app.audit_state.selected = 0;
                    }
                    PKey::Space if app.view == View::Audit => {
                        app.audit_state.push_query_char(' ');
                        app.audit_state.selected = 0;
                    }
                    PKey::Backspace if app.view == View::Audit => {
                        app.audit_state.query.pop();
                        app.audit_state.selected = 0;
                    }
                    PKey::Escape if app.view == View::Audit => {
                        app.audit_state.query.clear();
                        app.audit_state.selected = 0;
                    }
                    PKey::Char(c)
                        if app.view == View::Approvals && c.eq_ignore_ascii_case(&'a') =>
                    {
                        app.decide(true)
                    }
                    PKey::Char(c)
                        if app.view == View::Approvals && c.eq_ignore_ascii_case(&'d') =>
                    {
                        app.decide(false)
                    }
                    PKey::Char(c) if c.eq_ignore_ascii_case(&'t') => {
                        app.kind = match app.kind {
                            ThemeKind::Light => ThemeKind::Dark,
                            ThemeKind::Dark => ThemeKind::Glass,
                            ThemeKind::Glass => ThemeKind::Light,
                        };
                        app.status = format!("{} theme", chrome::theme_name(app.kind));
                    }
                    PKey::Up => match app.view {
                        View::Approvals => app.selected = app.selected.saturating_sub(1),
                        View::Audit => {
                            app.audit_state.selected = app.audit_state.selected.saturating_sub(1)
                        }
                        View::Policy => app.policy_selected = app.policy_selected.saturating_sub(1),
                    },
                    PKey::Down => match app.view {
                        View::Approvals => {
                            if app.selected + 1 < app.requests.len() {
                                app.selected += 1;
                            }
                        }
                        View::Audit => {
                            let count = app.audit_state.rows(&app.audit_entries).len();
                            if app.audit_state.selected + 1 < count {
                                app.audit_state.selected += 1;
                            }
                        }
                        View::Policy => {
                            if app.policy_selected + 1 < app.descriptors.len() {
                                app.policy_selected += 1;
                            }
                        }
                    },
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
        }
        if last_refresh.elapsed() >= Duration::from_millis(500) {
            last_refresh = std::time::Instant::now();
            let before = app.requests.len();
            app.refresh();
            if app.requests.len() != before && !app.requests.is_empty() {
                app.status = format!(
                    "{} approval request(s) waiting. Review the exact plan and arguments, then Approve (A) or Deny (D).",
                    app.requests.len()
                );
            }
            dirty = true; // countdowns tick
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
}

#[cfg(test)]
mod proof66_tests {
    use super::*;

    fn demo_app() -> App {
        App {
            view: View::Approvals,
            audit_entries: Vec::new(),
            audit_state: AuditViewState::new(),
            descriptors: Vec::new(),
            policy_selected: 0,
            registry_preset: 0,
            session_preset: 0,
            approver_idx: 0,
            token_idx: 0,
            kind: ThemeKind::Light,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status: String::new(),
            demo: true,
            live: false,
            actor: "agent".into(),
            grants: Vec::new(),
            action_count: 0,
            requests: demo_requests(now_unix()),
            selected: 0,
            detail_fully_visible: false,
            detail_visible_token: None,
            audit: Vec::new(),
            shared: None,
        }
    }

    #[test]
    fn proof66_visibility_from_another_request_must_not_approve() {
        // The detail panel showed request 0 in full; then the
        // queue shifted (expiry/refresh) so a different, unseen
        // request sits at the selected index. A stale
        // fully-visible flag must not approve the unseen one.
        let mut app = demo_app();
        app.detail_fully_visible = true;
        let unseen = app.requests.remove(0);
        assert_eq!(app.requests[0].action_id, "files.trash");
        let _ = unseen;
        app.decide(true);
        assert_eq!(
            app.requests.len(),
            1,
            "unseen request was approved: {}",
            app.status
        );
        // Once that exact request has been shown in full (the
        // draw binds visibility to its token), approval works.
        app.detail_visible_token = Some(app.requests[0].token.clone());
        app.decide(true);
        assert_eq!(
            app.requests.len(),
            0,
            "seen request not approved: {}",
            app.status
        );
    }

    #[test]
    fn proof66_gui_args_reject_ignored_or_flag_shaped_values() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Inline form must match separate form: a flag-shaped
        // render value is not a path the operator meant.
        assert!(parse_gui_args(&args(&["--render=--demo"])).is_err());
        // --no-live with --render would be silently ignored
        // (render seeds demo state), like --demo already rejects.
        assert!(parse_gui_args(&args(&["--render", "out.png", "--no-live"])).is_err());
        assert!(parse_gui_args(&args(&["--render", "out.png"])).is_ok());
        assert!(parse_gui_args(&args(&["--no-live"])).is_ok());
    }
}

#[cfg(test)]
mod proof86_tests {
    use super::*;

    #[test]
    fn proof86_gui_args_help_and_flag_shaped_values() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(parse_gui_args(&args(&["--help", "--demo"])).is_err());
        assert!(parse_gui_args(&args(&["--help", "--grant", "*"])).is_err());
        assert!(parse_gui_args(&args(&["--help"])).is_ok());
        assert!(parse_gui_args(&args(&["--render", "-x.png"])).is_err());
        assert!(parse_gui_args(&args(&["--view", "-audit"])).is_err());
        assert!(parse_gui_args(&args(&["--render", "out.png"])).is_ok());
    }
}
